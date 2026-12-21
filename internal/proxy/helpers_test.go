package proxy

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	boundHost = "api.example.com"
	secret    = "not-a-key-but-test-value"
	prefix    = "Bearer "
)

// testCA is a root of this test's own and a leaf it signs for names.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "proxy test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

func (ca *testCA) leaf(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// seen is one request as the host received it.
type seen struct {
	method, uri, host string
	header            http.Header
	body              []byte
	bodyErr           error // reading the body to its end
	te                []string
	cl                int64
}

// upstream is a TLS test server standing for the bound host; it records
// what reaches it.
type upstream struct {
	srv *httptest.Server
	ca  *testCA
	mu  sync.Mutex
	got []seen
}

func newUpstream(t *testing.T, h http.HandlerFunc, names ...string) *upstream {
	t.Helper()
	return newUpstreamWith(t, h, nil, names...)
}

// newUpstreamWith is newUpstream with setup run on the server before it
// starts.
func newUpstreamWith(t *testing.T, h http.HandlerFunc, setup func(*httptest.Server), names ...string) *upstream {
	t.Helper()
	if len(names) == 0 {
		names = []string{boundHost}
	}
	u := &upstream{ca: newCA(t)}
	u.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		u.mu.Lock()
		u.got = append(u.got, seen{method: r.Method, uri: r.RequestURI, host: r.Host, header: r.Header.Clone(), body: b, bodyErr: err,
			te: r.TransferEncoding, cl: r.ContentLength})
		u.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(b))
		h(w, r)
	}))
	u.srv.TLS = &tls.Config{Certificates: []tls.Certificate{u.ca.leaf(t, names...)}}
	if setup != nil {
		setup(u.srv)
	}
	u.srv.StartTLS()
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) requests() []seen {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]seen(nil), u.got...)
}

// binding is the test binding: Authorization: Bearer <secret>, on bytes
// of its own the test can check after Close.
func binding(value string) Binding {
	return Binding{Host: boundHost, Header: []byte("Authorization"), Prefix: []byte(prefix), Value: []byte(value),
		ExpiresAt: time.Now().Add(time.Minute)}
}

// openFor opens a proxy on b whose host is u (its root trusted, its
// address dialled).
func openFor(t *testing.T, u *upstream, b Binding) *Proxy {
	t.Helper()
	p, err := Open(b, Options{roots: u.ca.pool, dialAddr: u.srv.Listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// client is an agent's HTTP client: no proxy, no compression asked.
var client = &http.Client{Transport: &http.Transport{Proxy: nil, DisableCompression: true}, Timeout: 30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// raw sends text to the proxy's listener as it is and reads one answer.
func raw(t *testing.T, p *Proxy, text string) (*http.Response, []byte) {
	t.Helper()
	c, err := net.Dial("tcp", p.listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, text); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("reading the answer: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

// token is the proxy's "/<token>/".
func token(p *Proxy) string { return string(p.path) }

func noSecret(t *testing.T, what, s string) {
	t.Helper()
	if strings.Contains(s, secret) {
		t.Errorf("%s holds the value: %q", what, s)
	}
}

// setClock makes f the time of day the proxy judges expiry by (nil: the
// real one).
func setClock(f func() time.Time) {
	if f == nil {
		testClock.Store(nil)
		return
	}
	testClock.Store(&f)
}
