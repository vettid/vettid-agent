// Package proxy is the connector's local proxy for an API key
// (AGENT-PLAN §4.9 "Proxy", AG13 way 3): a listener on 127.0.0.1 that
// takes plain HTTP requests for base_url + path from the agent and sends
// each to https://<host>/ + path, with the item's header added, over TLS
// verified for that host. The agent never sees the value: it is written
// only into the request to the bound host, and every response is
// redacted before the agent reads it.
//
// HTTP is parsed only by net/http (the request by its server, the
// response by http.ReadResponse); anything unusual it lets through is
// refused against a fail-closed allowlist, never emulated. The request
// sent on is framed by this package from what net/http parsed, so how
// the agent framed its request (chunked or not, folded or not) never
// reaches the host.
package proxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits (§4.9 "Forwarding").
const (
	MaxRequestBody  = 16 << 20
	MaxResponseBody = 64 << 20
	RequestTimeout  = 120 * time.Second
	// maxHeaderBytes bounds a request's head (chosen; not in the spec):
	// an API request's headers are small.
	maxHeaderBytes = 64 << 10
	// readHeaderTimeout bounds how long the agent may take to send a
	// request's head (chosen; not in the spec).
	readHeaderTimeout = 30 * time.Second
	// tokenBytes is the token's length before base64url (§4.9).
	tokenBytes = 32
)

// Binding is what a proxy sends: the bound host and the item's header,
// prefix and value (VAULT-MESSAGING §10.11), until ExpiresAt. Open takes
// the header, prefix and value: from then on the proxy owns them and
// zeroes them when it closes.
type Binding struct {
	// Host is the bound host: a lower-case DNS name with an optional
	// :port (443 when absent), as request.ProxyHostProblem accepts it.
	Host string
	// Header is the header's name; the proxy sends Header: Prefix+Value.
	Header, Prefix, Value []byte
	ExpiresAt             time.Time
}

// Options are a proxy's settings. The unexported fields are for this
// package's tests: a member's build never sets them.
type Options struct {
	Log *slog.Logger

	// roots replaces the system roots (a test's own root).
	roots *x509.CertPool
	// dialAddr is the address dialled in place of the host's (a test
	// server); the TLS name and Host stay the bound host's.
	dialAddr string
}

// ErrBinding: the binding is not one a proxy can use.
var ErrBinding = errors.New("proxy: the binding is not valid")

// Proxy is one open proxy. Its base URL is the only way in.
type Proxy struct {
	log      *slog.Logger
	ln       net.Listener
	srv      *http.Server
	listen   string // "127.0.0.1:<port>", the only Host accepted
	base     string // base_url
	path     []byte // "/<token>/", compared in constant time
	hostName string // the bound host's name
	hostPort string // its port ("443" when absent)
	hostHdr  string // the Host sent: the name, with the port unless 443
	expires  time.Time
	opts     Options

	ctx    context.Context
	cancel context.CancelFunc
	timer  *time.Timer

	mu       sync.Mutex
	closed   bool
	inflight sync.WaitGroup
	done     chan struct{}

	// The secret and its redaction; read by requests in flight, zeroed by
	// Close once none is.
	header, prefix, value []byte
	red                   *redactor
}

// Open opens a proxy for b on a random port of 127.0.0.1. On success the
// proxy owns b's header, prefix and value; on an error the caller still
// does. It closes at b.ExpiresAt, or at Close.
func Open(b Binding, o Options) (*Proxy, error) {
	name, port, ok := splitHost(b.Host)
	if !ok || !validHeaderName(b.Header) || !headerSafe(b.Prefix) || !headerSafe(b.Value) ||
		!b.ExpiresAt.After(time.Now()) {
		return nil, ErrBinding
	}
	if o.Log == nil {
		o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	tok := make([]byte, tokenBytes)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{
		log: o.Log, ln: ln, listen: ln.Addr().String(), hostName: name, hostPort: port, hostHdr: name,
		expires: b.ExpiresAt, opts: o, done: make(chan struct{}),
		header: b.Header, prefix: b.Prefix, value: b.Value,
	}
	if port != "443" {
		p.hostHdr = net.JoinHostPort(name, port)
	}
	token := base64.RawURLEncoding.EncodeToString(tok)
	clear(tok)
	p.path = []byte("/" + token + "/")
	p.base = "http://" + p.listen + "/" + token + "/"
	p.red = newRedactor(b.Prefix, b.Value)
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.srv = &http.Server{
		Handler:                      p,
		ReadHeaderTimeout:            readHeaderTimeout,
		MaxHeaderBytes:               maxHeaderBytes,
		DisableGeneralOptionsHandler: true, // OPTIONS * is refused here, not answered by net/http
		ErrorLog:                     log.New(io.Discard, "", 0),
		BaseContext:                  func(net.Listener) context.Context { return p.ctx },
	}
	go func() { _ = p.srv.Serve(ln) }()
	// Under the lock: the timer may fire, and Close read p.timer, before
	// AfterFunc has returned.
	p.mu.Lock()
	p.timer = time.AfterFunc(time.Until(b.ExpiresAt), p.Close)
	p.mu.Unlock()
	p.log.Info("proxy opened", "host", b.Host, "expires_at", b.ExpiresAt.UTC().Format(time.RFC3339))
	return p, nil
}

// BaseURL is base_url (§4.9): http://127.0.0.1:<port>/<token>/. It holds
// the token: it goes to the agent and nowhere else (never a log).
func (p *Proxy) BaseURL() string { return p.base }

// ExpiresAt is when the proxy closes by itself.
func (p *Proxy) ExpiresAt() time.Time { return p.expires }

// Done is closed once the proxy has closed and its value is zeroed.
func (p *Proxy) Done() <-chan struct{} { return p.done }

// Close closes the listener and every connection, ends the requests in
// flight, waits for them, and then zeroes the header, the prefix, the
// value and their redaction forms. It is safe to call more than once and
// from any goroutine but a request's own.
func (p *Proxy) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		<-p.done
		return
	}
	p.closed = true
	timer := p.timer
	p.mu.Unlock()
	timer.Stop()
	p.cancel()
	_ = p.srv.Close()
	p.inflight.Wait()
	clear(p.header)
	clear(p.prefix)
	clear(p.value)
	p.red.clear()
	p.log.Info("proxy closed")
	close(p.done)
}

// enter counts a request in flight, unless the proxy is closing.
func (p *Proxy) enter() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.inflight.Add(1)
	return true
}

// splitHost splits a bound host into its name and port (443 when
// absent). The host was checked by the request client; this checks only
// what the proxy relies on.
func splitHost(h string) (name, port string, ok bool) {
	name, port = h, "443"
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		name, port = h[:i], h[i+1:]
	}
	n, err := strconv.Atoi(port)
	if name == "" || err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port || strings.ContainsAny(name, "/@[]") ||
		strings.ToLower(name) != name || net.ParseIP(name) != nil {
		return "", "", false
	}
	return name, port, true
}

// validHeaderName reports whether h is an HTTP token of 1 to 64 bytes
// (the binding's rule, VAULT-MESSAGING §10.11; the request client
// checked the rest).
func validHeaderName(h []byte) bool {
	if len(h) == 0 || len(h) > 64 {
		return false
	}
	for _, c := range h {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

// headerSafe reports whether b can go in a header's value: visible ASCII
// and spaces only.
func headerSafe(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// tokenMatch reports, in time that does not depend on where they differ,
// whether target starts with the proxy's "/<token>/".
func (p *Proxy) tokenMatch(target string) bool {
	if len(target) < len(p.path) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(target[:len(p.path)]), p.path) == 1
}
