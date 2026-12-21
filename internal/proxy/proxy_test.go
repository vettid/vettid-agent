package proxy

import (
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestForward: a request for base_url + path goes to https://<host>/ +
// path, with the method, query, body and end-to-end headers; the item's
// header is added, the agent's copies of it (any case) dropped, as are
// hop-by-hop and Proxy-* headers and any named in Connection; Host is the
// bound host and Accept-Encoding identity. The answer comes back.
func TestForward(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Answer", "yes")
		w.WriteHeader(201)
		_, _ = io.WriteString(w, "created")
	})
	p := openFor(t, u, binding(secret))
	if !strings.HasPrefix(p.BaseURL(), "http://127.0.0.1:") || !strings.HasSuffix(p.BaseURL(), "/") {
		t.Fatalf("base_url %q", p.BaseURL())
	}
	tok := strings.TrimSuffix(p.BaseURL()[strings.LastIndex(strings.TrimSuffix(p.BaseURL(), "/"), "/")+1:], "/")
	if b, err := base64.RawURLEncoding.DecodeString(tok); err != nil || len(b) != 32 {
		t.Fatalf("token %q: %d bytes, %v", tok, len(b), err)
	}
	req, _ := http.NewRequest("POST", p.BaseURL()+"v1/messages?stream=false&x=%2F", strings.NewReader(`{"a":1}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Anthropic-Version", "2023-06-01")
	req.Header.Set("Authorization", "Bearer agent-made")
	req.Header.Add("authorization", "Bearer agent-made-2")
	req.Header.Set("Proxy-Authorization", "x")
	req.Header.Set("Proxy-Foo", "x")
	req.Header.Set("Keep-Alive", "timeout=5")
	req.Header.Set("Connection", "X-Hop")
	req.Header.Set("X-Hop", "dropped")
	req.Header.Set("Te", "trailers")
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 201 || string(body) != "created" || resp.Header.Get("X-Answer") != "yes" ||
		resp.ContentLength != -1 || len(resp.TransferEncoding) != 1 {
		t.Fatalf("answer %d %q %v", resp.StatusCode, body, resp.Header)
	}
	got := u.requests()
	if len(got) != 1 {
		t.Fatalf("%d requests reached the host", len(got))
	}
	g := got[0]
	if g.method != "POST" || g.uri != "/v1/messages?stream=false&x=%2F" || g.host != boundHost || string(g.body) != `{"a":1}` {
		t.Errorf("the host got %s %s Host %s body %q", g.method, g.uri, g.host, g.body)
	}
	if v := g.header.Values("Authorization"); len(v) != 1 || v[0] != prefix+secret {
		t.Errorf("Authorization at the host: %d values", len(v))
	}
	want := map[string]string{"Content-Type": "application/json", "Anthropic-Version": "2023-06-01", "Accept-Encoding": "identity"}
	for k, v := range want {
		if g.header.Get(k) != v {
			t.Errorf("%s at the host: %q", k, g.header.Get(k))
		}
	}
	for _, k := range []string{"Proxy-Authorization", "Proxy-Foo", "Keep-Alive", "X-Hop", "Te"} {
		if _, ok := g.header[k]; ok {
			t.Errorf("%s reached the host", k)
		}
	}
	if g.header.Get("Connection") != "" && !strings.EqualFold(g.header.Get("Connection"), "close") {
		t.Errorf("Connection at the host: %q", g.header.Get("Connection"))
	}
}

// TestForwardFraming: the request sent on is framed by the proxy: a body
// of known length with Content-Length, one sent chunked with
// Transfer-Encoding: chunked; a POST without a body gets
// Content-Length: 0, a GET none.
func TestForwardFraming(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {})
	p := openFor(t, u, binding(secret))
	tp := token(p)
	for _, text := range []string{
		"POST " + tp + "a HTTP/1.1\r\nHost: " + p.listen + "\r\nContent-Length: 3\r\n\r\nabc",
		"POST " + tp + "b HTTP/1.1\r\nHost: " + p.listen + "\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n",
		"POST " + tp + "c HTTP/1.1\r\nHost: " + p.listen + "\r\nContent-Length: 0\r\n\r\n",
		"GET " + tp + "d HTTP/1.1\r\nHost: " + p.listen + "\r\n\r\n",
	} {
		if resp, _ := raw(t, p, text); resp.StatusCode != 200 {
			t.Fatalf("%q: %d", text, resp.StatusCode)
		}
	}
	got := u.requests()
	if len(got) != 4 {
		t.Fatalf("%d requests", len(got))
	}
	checks := []struct {
		body string
		te   bool
		cl   int64
	}{{"abc", false, 3}, {"abc", true, -1}, {"", false, 0}, {"", false, 0}}
	for i, c := range checks {
		g := got[i]
		if string(g.body) != c.body || (len(g.te) > 0) != c.te || g.cl != c.cl {
			t.Errorf("request %d: body %q te %v cl %d", i, g.body, g.te, g.cl)
		}
	}
}

// TestRefused: each request the proxy refuses gets its status (403 with
// no detail for who sent it, 405 for its form, 400 or 413 with a code
// for its framing or size) and reaches nothing.
func TestRefused(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {})
	p := openFor(t, u, binding(secret))
	tp, host := token(p), "Host: "+p.listen+"\r\n"
	_, port, _ := net.SplitHostPort(p.listen)
	cases := []struct {
		name, text string
		status     int
		code       string
	}{
		{"wrong token", "GET /" + strings.Repeat("A", 43) + "/x HTTP/1.1\r\n" + host + "\r\n", 403, ""},
		{"no token", "GET /x HTTP/1.1\r\n" + host + "\r\n", 403, ""},
		{"token without slash", "GET " + strings.TrimSuffix(tp, "/") + " HTTP/1.1\r\n" + host + "\r\n", 403, ""},
		{"token and more", "GET " + strings.TrimSuffix(tp, "/") + "x/y HTTP/1.1\r\n" + host + "\r\n", 403, ""},
		{"token, then a query", "GET " + strings.TrimSuffix(tp, "/") + "?a=/ HTTP/1.1\r\n" + host + "\r\n", 403, ""},
		{"token's start", "GET " + tp[:10] + " HTTP/1.1\r\n" + host + "\r\n", 403, ""},
		{"token in other case", "GET " + strings.ToUpper(tp) + "x HTTP/1.1\r\n" + host + "\r\n", 403, ""},
		{"Host localhost", "GET " + tp + "x HTTP/1.1\r\nHost: localhost:" + port + "\r\n\r\n", 403, ""},
		{"Host without port", "GET " + tp + "x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", 403, ""},
		{"Host other port", "GET " + tp + "x HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n", 403, ""},
		{"Host bound host", "GET " + tp + "x HTTP/1.1\r\nHost: " + boundHost + "\r\n\r\n", 403, ""},
		{"Host attacker", "GET " + tp + "x HTTP/1.1\r\nHost: evil.example:" + port + "\r\n\r\n", 403, ""},
		{"HTTP/1.0 no Host", "GET " + tp + "x HTTP/1.0\r\n\r\n", 403, ""},
		{"Origin", "GET " + tp + "x HTTP/1.1\r\n" + host + "Origin: https://evil.example\r\n\r\n", 403, ""},
		{"Origin null", "GET " + tp + "x HTTP/1.1\r\n" + host + "Origin: null\r\n\r\n", 403, ""},
		{"Origin empty", "GET " + tp + "x HTTP/1.1\r\n" + host + "Origin:\r\n\r\n", 403, ""},
		{"Sec-Fetch-Mode", "GET " + tp + "x HTTP/1.1\r\n" + host + "Sec-Fetch-Mode: no-cors\r\n\r\n", 403, ""},
		{"CONNECT", "CONNECT " + boundHost + ":443 HTTP/1.1\r\nHost: " + boundHost + ":443\r\n\r\n", 405, ""},
		{"CONNECT with token", "CONNECT " + tp + " HTTP/1.1\r\n" + host + "\r\n", 405, ""},
		{"absolute-form", "GET http://" + p.listen + tp + "x HTTP/1.1\r\n" + host + "\r\n", 405, ""},
		{"absolute-form https", "GET https://" + boundHost + "/x HTTP/1.1\r\n" + host + "\r\n", 405, ""},
		{"asterisk-form", "OPTIONS * HTTP/1.1\r\n" + host + "\r\n", 405, ""},
		{"TRACE", "TRACE " + tp + "x HTTP/1.1\r\n" + host + "\r\n", 405, ""},
		{"lower-case method", "get " + tp + "x HTTP/1.1\r\n" + host + "\r\n", 405, ""},
		{"unknown method", "PROPFIND " + tp + "x HTTP/1.1\r\n" + host + "\r\n", 405, ""},
		{"HTTP/2 preface", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 405, ""},
		{"Upgrade", "GET " + tp + "x HTTP/1.1\r\n" + host + "Upgrade: websocket\r\n\r\n", 405, ""},
		{"Connection upgrade", "GET " + tp + "x HTTP/1.1\r\n" + host + "Connection: keep-alive, Upgrade\r\n\r\n", 405, ""},
		{"h2c upgrade", "GET " + tp + "x HTTP/1.1\r\n" + host + "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n", 405, ""},
		{"trailer", "POST " + tp + "x HTTP/1.1\r\n" + host + "Transfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n", 400, "request_refused"},
		{"too large", "POST " + tp + "x HTTP/1.1\r\n" + host + "Content-Length: 16777217\r\n\r\n", 413, "request_too_large"},
	}
	for _, c := range cases {
		resp, body := raw(t, p, c.text)
		if resp.StatusCode != c.status {
			t.Errorf("%s: %d, want %d", c.name, resp.StatusCode, c.status)
			continue
		}
		want := ""
		if c.code != "" {
			want = `{"code":"` + c.code + `"}`
		}
		if string(body) != want {
			t.Errorf("%s: body %q, want %q", c.name, body, want)
		}
	}
	if n := len(u.requests()); n != 0 {
		t.Fatalf("%d refused requests reached the host", n)
	}
}

// TestNetHTTPRefuses: what net/http itself refuses never reaches the
// proxy's handler, nor the host: a duplicate Host, differing
// Content-Lengths, a CR or NUL in a value, an invalid header name, a
// transfer coding other than chunked, a malformed Content-Length, and a
// head over the limit.
func TestNetHTTPRefuses(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {})
	p := openFor(t, u, binding(secret))
	tp, host := token(p), "Host: "+p.listen+"\r\n"
	for name, c := range map[string]struct {
		text   string
		status int
	}{
		"duplicate Host":      {"GET " + tp + "x HTTP/1.1\r\n" + host + host + "\r\n", 400},
		"Host and other Host": {"GET " + tp + "x HTTP/1.1\r\n" + host + "Host: evil.example\r\n\r\n", 400},
		"differing CL":        {"POST " + tp + "x HTTP/1.1\r\n" + host + "Content-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", 400},
		"CR in a value":       {"GET " + tp + "x HTTP/1.1\r\n" + host + "X-A: 1\rX-B: 2\r\n\r\n", 400},
		"NUL in a value":      {"GET " + tp + "x HTTP/1.1\r\n" + host + "X-A: 1\x002\r\n\r\n", 400},
		"space before colon":  {"GET " + tp + "x HTTP/1.1\r\n" + host + "X-A : 1\r\n\r\n", 400},
		"TE gzip":             {"POST " + tp + "x HTTP/1.1\r\n" + host + "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", 501},
		"TE identity":         {"POST " + tp + "x HTTP/1.1\r\n" + host + "Transfer-Encoding: identity\r\n\r\n", 501},
		"TE twice":            {"POST " + tp + "x HTTP/1.1\r\n" + host + "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 501},
		"CL +3":               {"POST " + tp + "x HTTP/1.1\r\n" + host + "Content-Length: +3\r\n\r\nabc", 400},
		"CL hex":              {"POST " + tp + "x HTTP/1.1\r\n" + host + "Content-Length: 0x3\r\n\r\nabc", 400},
		"Host with a path":    {"GET " + tp + "x HTTP/1.1\r\nHost: 127.0.0.1/x\r\n\r\n", 400},
		"no Host in 1.1":      {"GET " + tp + "x HTTP/1.1\r\n\r\n", 400},
		"head over the limit": {"GET " + tp + "x HTTP/1.1\r\n" + host + "X-Big: " + strings.Repeat("a", maxHeaderBytes+4096) + "\r\n\r\n", 431},
	} {
		resp, _ := raw(t, p, c.text)
		if resp.StatusCode != c.status {
			t.Errorf("%s: %d, want %d", name, resp.StatusCode, c.status)
		}
	}
	if n := len(u.requests()); n != 0 {
		t.Fatalf("%d requests reached the host", n)
	}
}

// TestNetHTTPNormalizes: what net/http accepts and normalizes reaches
// the host only as the proxy frames it: an obs-fold as one value joined
// with a space; Transfer-Encoding with Content-Length as the chunked body
// alone (Content-Length dropped), sent on with one framing; bare LF line
// ends and chunk extensions as a plain request; two equal
// Content-Lengths as one. A change in net/http that
// let any of them through as sent fails here.
func TestNetHTTPNormalizes(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {})
	p := openFor(t, u, binding(secret))
	tp, host := token(p), "Host: "+p.listen+"\r\n"
	texts := []string{
		"GET " + tp + "fold HTTP/1.1\r\n" + host + "X-A: 1\r\n  folded\r\n\r\n",
		"POST " + tp + "tecl HTTP/1.1\r\n" + host + "Transfer-Encoding: chunked\r\nContent-Length: 30\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
		"GET " + tp + "lf HTTP/1.1\nHost: " + p.listen + "\nX-B: 2\n\n",
		"POST " + tp + "ext HTTP/1.1\r\n" + host + "Transfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n0\r\n\r\n",
		"POST " + tp + "twocl HTTP/1.1\r\n" + host + "Content-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
	}
	for _, text := range texts {
		if resp, _ := raw(t, p, text); resp.StatusCode != 200 {
			t.Fatalf("%q: %d", text, resp.StatusCode)
		}
	}
	got := u.requests()
	if len(got) != 5 {
		t.Fatalf("%d requests", len(got))
	}
	if g := got[4]; string(g.body) != "abc" || g.cl != 3 || len(g.header.Values("Content-Length")) > 1 {
		t.Errorf("two equal Content-Lengths at the host: body %q cl %d %v", g.body, g.cl, g.header.Values("Content-Length"))
	}
	if v := got[0].header.Values("X-A"); len(v) != 1 || v[0] != "1 folded" {
		t.Errorf("obs-fold at the host: %q", v)
	}
	if g := got[1]; string(g.body) != "abc" || len(g.te) != 1 || g.cl != -1 || g.header.Get("Content-Length") != "" {
		t.Errorf("TE with CL at the host: body %q te %v cl %d", g.body, g.te, g.cl)
	}
	if v := got[2].header.Get("X-B"); v != "2" {
		t.Errorf("bare LF at the host: X-B %q", v)
	}
	if g := got[3]; string(g.body) != "abc" {
		t.Errorf("chunk extension at the host: %q", g.body)
	}
}

// TestOpenRefuses: a binding a proxy cannot use is refused, and nothing
// listens.
func TestOpenRefuses(t *testing.T) {
	for name, mod := range map[string]func(*Binding){
		"no host":               func(b *Binding) { b.Host = "" },
		"IP host":               func(b *Binding) { b.Host = "127.0.0.1" },
		"upper case":            func(b *Binding) { b.Host = "API.example.com" },
		"bad port":              func(b *Binding) { b.Host = "api.example.com:0" },
		"path":                  func(b *Binding) { b.Host = "api.example.com/x" },
		"no header":             func(b *Binding) { b.Header = nil },
		"header space":          func(b *Binding) { b.Header = []byte("X Y") },
		"header colon":          func(b *Binding) { b.Header = []byte("X:") },
		"value CR LF":           func(b *Binding) { b.Value = []byte("a\r\nX-Evil: 1") },
		"prefix LF":             func(b *Binding) { b.Prefix = []byte("B\n") },
		"value non-ASCII":       func(b *Binding) { b.Value = []byte("é") },
		"expired":               func(b *Binding) { b.ExpiresAt = time.Now().Add(-time.Second) },
		"Accept-Encoding":       func(b *Binding) { b.Header = []byte("accept-encoding") },
		"Accept-Encoding, case": func(b *Binding) { b.Header = []byte("ACCEPT-Encoding") },
		"Cookie":                func(b *Binding) { b.Header = []byte("Cookie") },
		"Host":                  func(b *Binding) { b.Header = []byte("Host") },
		"Transfer-Encoding":     func(b *Binding) { b.Header = []byte("transfer-encoding") },
		"host's problem":        func(b *Binding) { b.Host = "api..example.com" },
		"Content-Length":        func(b *Binding) { b.Header = []byte("Content-Length") },
		"too long":              func(b *Binding) { b.Header = []byte(strings.Repeat("a", 65)) },
	} {
		b := binding(secret)
		mod(&b)
		if p, err := Open(b, Options{}); err != ErrBinding || p != nil {
			t.Errorf("%s: %v, %v", name, p, err)
		}
	}
	// Names the proxy drops from the agent's request are only the agent's
	// copies: a binding may use them.
	for _, h := range []string{"Expect", "Origin", "Proxy-X", "Referer", "X-Api-Key"} {
		b := binding(secret)
		b.Header = []byte(h)
		p, err := Open(b, Options{})
		if err != nil {
			t.Errorf("%s: %v", h, err)
			continue
		}
		p.Close()
	}
}

// TestCertificate: a host whose certificate is not valid for the bound
// host, or not from a trusted root, is never sent the request: 502
// certificate_invalid.
func TestCertificate(t *testing.T) {
	for name, mk := range map[string]func(*testing.T) (*upstream, Options){
		"another name": func(t *testing.T) (*upstream, Options) {
			u := newUpstream(t, func(http.ResponseWriter, *http.Request) {}, "other.example.com")
			return u, Options{roots: u.ca.pool, dialAddr: u.srv.Listener.Addr().String()}
		},
		"untrusted root": func(t *testing.T) (*upstream, Options) {
			u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
			return u, Options{roots: newCA(t).pool, dialAddr: u.srv.Listener.Addr().String()}
		},
	} {
		u, o := mk(t)
		p, err := Open(binding(secret), o)
		if err != nil {
			t.Fatal(err)
		}
		resp, body := raw(t, p, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
		if resp.StatusCode != 502 || string(body) != `{"code":"certificate_invalid"}` {
			t.Errorf("%s: %d %s", name, resp.StatusCode, body)
		}
		p.Close()
		if n := len(u.requests()); n != 0 {
			t.Errorf("%s: %d requests reached the host", name, n)
		}
	}
}

// TestUnreachable: a host that cannot be reached is 502
// host_unreachable.
func TestUnreachable(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	p, err := Open(binding(secret), Options{roots: newCA(t).pool, dialAddr: addr})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	resp, body := raw(t, p, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
	if resp.StatusCode != 502 || string(body) != `{"code":"host_unreachable"}` {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
}

// TestRequestTimeout: a request the host does not answer within the
// limit is 504 host_timeout.
func TestRequestTimeout(t *testing.T) {
	requestTimeout = 300 * time.Millisecond
	t.Cleanup(func() { requestTimeout = RequestTimeout })
	release := make(chan struct{})
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) { <-release })
	t.Cleanup(func() { close(release) })
	p := openFor(t, u, binding(secret))
	resp, body := raw(t, p, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
	if resp.StatusCode != 504 || string(body) != `{"code":"host_timeout"}` {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
}

// TestRequestBodyLimit: a chunked body over MaxRequestBody is 413
// request_too_large; one at the limit goes through.
func TestRequestBodyLimit(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	const limit = 16 << 20
	for _, n := range []int{limit, limit + 1} {
		req, _ := http.NewRequest("POST", p.BaseURL()+"up", io.NopCloser(bytes.NewReader(make([]byte, n))))
		req.ContentLength = -1 // chunked
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := 200
		if n > limit {
			want = 413
		}
		if resp.StatusCode != want {
			t.Errorf("%d bytes: %d %s", n, resp.StatusCode, b)
		}
	}
}

// TestNoProxyVariables: HTTPS_PROXY and the like are not followed: the
// proxy dials the host itself.
func TestNoProxyVariables(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {})
	p := openFor(t, u, binding(secret))
	if resp, _ := raw(t, p, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n"); resp.StatusCode != 200 {
		t.Errorf("%d", resp.StatusCode)
	}
}

// TestTLSVersion: a host that offers TLS 1.0 and 1.1 only is not used.
func TestTLSVersion(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	u.srv.TLS.MinVersion = 0x0301 // TLS 1.0
	u.srv.TLS.MaxVersion = 0x0302 // TLS 1.1
	p := openFor(t, u, binding(secret))
	resp, _ := raw(t, p, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
	if resp.StatusCode != 502 || len(u.requests()) != 0 {
		t.Errorf("%d, %d requests", resp.StatusCode, len(u.requests()))
	}
}
