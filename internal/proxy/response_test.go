package proxy

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// get sends GET base_url + path through the proxy as an agent's client
// would, and returns the answer and its body.
func get(t *testing.T, p *Proxy, path string) (*http.Response, string) {
	t.Helper()
	resp, err := client.Get(p.BaseURL() + path)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

// TestRedirects: a Location on the same host is rewritten to base_url
// (the same name in any case and with a trailing dot, the default port
// made explicit, relative forms resolved); any other host, scheme, port
// or user info, or two Locations, turn the answer into 502
// redirect_refused (§4.9). Redirects are never followed.
func TestRedirects(t *testing.T) {
	var loc []string
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Location"] = loc
		w.WriteHeader(302)
	})
	p := openFor(t, u, binding(secret))
	base := strings.TrimSuffix(p.BaseURL(), "/")
	same := map[string]string{
		"/v2/y?z=1":                          base + "/v2/y?z=1",
		"y":                                  base + "/v1/y",
		"../up":                              base + "/up",
		"https://api.example.com/p":          base + "/p",
		"https://API.Example.COM./p?q":       base + "/p?q",
		"https://api.example.com:443/p#frag": base + "/p",
		"//api.example.com/p":                base + "/p",
		"https://api.example.com":            base + "/",
		"https://api.example.com?q":          base + "/?q",
		// Relative references resolved as written (RFC 3986 §5.2).
		"./c%2fd?x":   base + "/v1/c%2fd?x",
		"a|b":         base + "/v1/a|b",
		"../x/./y/..": base + "/x/",
		"?q=1":        base + "/v1/x?q=1",
		"":            base + "/v1/x",
		// The path and query as written, not re-encoded.
		"/a|b/%7e?q=|&r=%41":              base + "/a|b/%7e?q=|&r=%41",
		"https://api.example.com/a|b?%2F": base + "/a|b?%2F",
	}
	for l, want := range same {
		loc = []string{l}
		resp, _ := get(t, p, "v1/x")
		if resp.StatusCode != 302 || resp.Header.Get("Location") != want {
			t.Errorf("%q: %d %q, want %q", l, resp.StatusCode, resp.Header.Get("Location"), want)
		}
	}
	for _, l := range [][]string{
		{"https://evil.example/p"}, {"http://api.example.com/p"}, {"https://api.example.com:8443/p"},
		{"https://user@api.example.com/p"}, {"https://api.example.com.evil.example/p"}, {"//evil.example/p"},
		{"ftp://api.example.com/p"}, {"/a", "/b"}, {"https://api.example.com%2Eevil.example/"},
	} {
		loc = l
		resp, body := get(t, p, "v1/x")
		if resp.StatusCode != 502 || body != `{"code":"redirect_refused"}` || resp.Header.Get("Location") != "" {
			t.Errorf("%q: %d %q %q", l, resp.StatusCode, body, resp.Header.Get("Location"))
		}
	}
	// On an answer that is not a redirect, a Location for another host
	// is dropped, not a 502 (the action may be done); two are 502 on any
	// status; one on the same host is rewritten.
	var loc2 []string
	u2 := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Location"] = loc2
		w.WriteHeader(201)
	})
	p2 := openFor(t, u2, binding(secret))
	for _, l := range []string{"https://evil.example/created", "//other.example/", "https://user@api.example.com/p"} {
		loc2 = []string{l}
		if resp, _ := get(t, p2, "x"); resp.StatusCode != 201 || resp.Header.Get("Location") != "" {
			t.Errorf("201 with %q: %d %q", l, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	loc2 = []string{"/a", "/b"}
	if resp, body := get(t, p2, "x"); resp.StatusCode != 502 || body != `{"code":"redirect_refused"}` {
		t.Errorf("201 with two: %d %q", resp.StatusCode, body)
	}
	loc2 = []string{"/created/1"}
	if resp, _ := get(t, p2, "x"); resp.StatusCode != 201 || resp.Header.Get("Location") != strings.TrimSuffix(p2.BaseURL(), "/")+"/created/1" {
		t.Errorf("201 on the same host: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// TestRedirectPort: on a host bound with a port, only that port is the
// same host.
func TestRedirectPort(t *testing.T) {
	p := &Proxy{hostName: "api.example.com", hostPort: "8443", hostHdr: "api.example.com:8443", base: "http://127.0.0.1:1/T/"}
	if s, ok := p.rewriteLocation("https://api.example.com:8443/a", "/x"); !ok || s != "/a" {
		t.Errorf("same port: %q %v", s, ok)
	}
	if s, ok := p.rewriteLocation("/a", "/x"); !ok || s != "/a" {
		t.Errorf("relative: %q %v", s, ok)
	}
	for _, l := range []string{"https://api.example.com/a", "https://api.example.com:443/a"} {
		if _, ok := p.rewriteLocation(l, "/x"); ok {
			t.Errorf("%q passed", l)
		}
	}
}

// TestEncodedResponse: an answer with a Content-Encoding other than
// identity cannot be scanned: 502 encoded_response. identity passes.
func TestEncodedResponse(t *testing.T) {
	var enc string
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", enc)
		_, _ = io.WriteString(w, "body")
	})
	p := openFor(t, u, binding(secret))
	for _, e := range []string{"gzip", "br", "deflate", "zstd", "identity, gzip", "x-custom"} {
		enc = e
		if resp, body := get(t, p, "x"); resp.StatusCode != 502 || body != `{"code":"encoded_response"}` {
			t.Errorf("%q: %d %s", e, resp.StatusCode, body)
		}
	}
	for _, e := range []string{"identity", "IDENTITY", ""} {
		enc = e
		if resp, body := get(t, p, "x"); resp.StatusCode != 200 || body != "body" {
			t.Errorf("%q: %d %s", e, resp.StatusCode, body)
		}
	}
}

// echoes are the texts an answer might carry the secret in: the value;
// the prefix and value; their base64, hex, percent and JSON forms; the
// value as HTTP trims it.
func echoes(value string) map[string]string {
	whole := prefix + value
	return map[string]string{
		"value":              value,
		"whole":              whole,
		"base64 value":       base64.StdEncoding.EncodeToString([]byte(value)),
		"base64 whole":       base64.StdEncoding.EncodeToString([]byte(whole)),
		"base64url whole":    base64.RawURLEncoding.EncodeToString([]byte(whole)),
		"hex value":          hex.EncodeToString([]byte(value)),
		"HEX value":          strings.ToUpper(hex.EncodeToString([]byte(value))),
		"percent whole":      url.QueryEscape(whole),
		"trimmed value":      strings.Trim(value, " \t"),
		"base64 trimmed":     base64.StdEncoding.EncodeToString([]byte(strings.Trim(value, " \t"))),
		"trimmed whole":      strings.Trim(whole, " \t"),
		"base64 trimmed all": base64.StdEncoding.EncodeToString([]byte(strings.Trim(whole, " \t"))),
	}
}

// TestRedactsEchoes: every form of the value, of the prefix and value,
// and of each as HTTP trims it, is replaced in the answer's headers and
// body, whether the body has a length or is streamed, also when the
// stream splits every occurrence across its pieces; a stream gives
// exactly what the whole body gives; Content-Length is the redacted
// body's. A header whose name holds the value is dropped.
func TestRedactsEchoes(t *testing.T) {
	for _, value := range []string{secret, " " + secret + "  ", secret + " x", "ab"} {
		redactsEchoes(t, value)
	}
}

func redactsEchoes(t *testing.T, value string) {
	all := echoes(value)
	for name, echo := range all {
		whole := ""
		for _, mode := range []string{"length", "stream"} {
			text := "start " + echo + " end"
			u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Echo", "h "+echo+" h")
				w.Header().Set("X-"+hex.EncodeToString([]byte(value)), "1")
				if mode == "length" {
					_, _ = io.WriteString(w, text)
					return
				}
				f := w.(http.Flusher)
				// One byte at a time: every occurrence is split.
				for i := range len(text) {
					_, _ = io.WriteString(w, text[i:i+1])
					f.Flush()
				}
			})
			p := openFor(t, u, binding(value))
			resp, body := get(t, p, "x")
			if resp.StatusCode != 200 {
				t.Fatalf("%s %s: %d", name, mode, resp.StatusCode)
			}
			if mode == "length" {
				whole = body
			} else if body != whole {
				t.Errorf("value %q, %s: the stream gave %q, the whole body %q", value, name, body, whole)
			}
			h := resp.Header.Get("X-Echo")
			for _, got := range []string{body, h} {
				if !strings.Contains(got, "[REDACTED]") {
					t.Errorf("value %q, %s %s: nothing replaced in %q", value, name, mode, got)
				}
				for en, e := range all {
					if len(strings.Trim(e, " \t")) >= 4 && strings.Contains(got, e) {
						t.Errorf("value %q, %s %s: %q holds the %s", value, name, mode, got, en)
					}
				}
			}
			for k := range resp.Header {
				if strings.Contains(strings.ToLower(k), hex.EncodeToString([]byte(value))) || strings.Contains(k, "REDACTED") {
					t.Errorf("%s %s: header name %q passed", name, mode, k)
				}
			}
			if resp.ContentLength != -1 || len(resp.TransferEncoding) != 1 {
				t.Errorf("%s %s: Content-Length %d, Transfer-Encoding %q", name, mode, resp.ContentLength, resp.TransferEncoding)
			}
			p.Close()
		}
	}
}

// TestStreamEndsWithValue: a stream that ends with a form of the value
// that could still grow (unpadded base64, held back until more comes),
// sent a byte at a time, has it redacted at its end too.
func TestStreamEndsWithValue(t *testing.T) {
	text := "a " + base64.RawStdEncoding.EncodeToString([]byte(prefix+secret))
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		f := w.(http.Flusher)
		for i := range len(text) {
			_, _ = io.WriteString(w, text[i:i+1])
			f.Flush()
		}
	})
	p := openFor(t, u, binding(secret))
	if resp, body := get(t, p, "x"); resp.StatusCode != 200 || body != "a [REDACTED]" {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
}

// TestStreamPassesOn: a streamed answer reaches the agent piece by
// piece, not only at its end (server-sent events), trailing by the
// redaction window: what it holds back is the window's size.
func TestStreamPassesOn(t *testing.T) {
	next := make(chan struct{})
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		f := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: one\n\n: "+strings.Repeat("x", 4096)+"\n\n")
		f.Flush()
		<-next
		_, _ = io.WriteString(w, "data: two\n\n")
	})
	p := openFor(t, u, binding(secret))
	resp, err := client.Get(p.BaseURL() + "events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || line != "data: one\n" {
		t.Fatalf("first event: %q %v", line, err)
	}
	close(next)
	rest, _ := io.ReadAll(br)
	if string(rest) != "\n: "+strings.Repeat("x", 4096)+"\n\ndata: two\n\n" {
		t.Errorf("rest %q", rest)
	}
}

// TestHopByHopResponse: hop-by-hop headers of the answer, Proxy-* ones
// and those its Connection names are not passed back. (The answer is
// written raw: Go's server would rewrite its Connection. A Connection
// that also lists close is removed by http.ReadResponse, names and all,
// so the names it lists cannot be seen; they are passed back redacted
// like any header.)
func TestHopByHopResponse(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		c, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = brw.WriteString("HTTP/1.1 200 OK\r\nConnection: X-Hop\r\nX-Hop: 1\r\nKeep-Alive: timeout=5\r\n" +
			"Proxy-Authenticate: Basic\r\nProxy-Other: 1\r\nUpgrade: h2c\r\nX-Kept: 1\r\nContent-Length: 2\r\n\r\nok")
		_ = brw.Flush()
		c.Close()
	})
	p := openFor(t, u, binding(secret))
	resp, _ := get(t, p, "x")
	for _, k := range []string{"X-Hop", "Keep-Alive", "Proxy-Authenticate", "Proxy-Other", "Upgrade"} {
		if _, ok := resp.Header[k]; ok {
			t.Errorf("%s passed back", k)
		}
	}
	if resp.Header.Get("X-Kept") != "1" {
		t.Error("an end-to-end header was dropped")
	}
}

// TestInterimAndUpgrade: 1xx answers before the final one are skipped;
// 101 Switching Protocols is 502 upgrade_refused.
func TestInterimAndUpgrade(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hints" {
			w.Header().Set("Link", "</a.css>; rel=preload")
			w.WriteHeader(103)
			_, _ = io.WriteString(w, "final")
			return
		}
		c, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = brw.Flush()
		c.Close()
	})
	p := openFor(t, u, binding(secret))
	if resp, body := get(t, p, "hints"); resp.StatusCode != 200 || body != "final" {
		t.Errorf("103: %d %q", resp.StatusCode, body)
	}
	if resp, body := get(t, p, "up"); resp.StatusCode != 502 || body != `{"code":"upgrade_refused"}` {
		t.Errorf("101: %d %q", resp.StatusCode, body)
	}
}

// TestResponseLimit: an answer whose Content-Length passes
// MaxResponseBody is 502 response_too_large before any of it is read; a
// stream that passes it is cut off.
func TestResponseLimit(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/declared" {
			w.Header().Set("Content-Length", "67108865")
			w.WriteHeader(200)
			return
		}
		f := w.(http.Flusher)
		chunk := make([]byte, 1<<20)
		for range 65 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			f.Flush()
		}
	})
	p := openFor(t, u, binding(secret))
	if resp, body := get(t, p, "declared"); resp.StatusCode != 502 || body != `{"code":"response_too_large"}` {
		t.Errorf("declared: %d %q", resp.StatusCode, body)
	}
	resp, err := client.Get(p.BaseURL() + "stream")
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err == nil || n > MaxResponseBody {
		t.Errorf("a stream past the limit: %d bytes, %v", n, err)
	}
}

// TestHeadAndNoBody: HEAD, 204 and 304 answers pass back with no body
// and no Content-Length; an empty 200 goes back chunked (§4.9 "Echoes").
func TestHeadAndNoBody(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/204":
			w.WriteHeader(204)
		case "/304":
			w.WriteHeader(304)
		case "/empty":
			w.Header().Set("Content-Length", "0")
		default:
			_, _ = io.WriteString(w, "body")
		}
	})
	p := openFor(t, u, binding(secret))
	resp, err := client.Head(p.BaseURL() + "x")
	if err != nil || resp.StatusCode != 200 || resp.ContentLength != -1 || resp.Header.Get("Content-Length") != "" {
		t.Fatalf("HEAD: %v %v", resp, err)
	}
	resp.Body.Close()
	for _, s := range []string{"204", "304"} {
		if resp, body := get(t, p, s); resp.Status[:3] != s || body != "" || resp.Header.Get("Content-Length") != "" {
			t.Errorf("%s: %d %q %v", s, resp.StatusCode, body, resp.Header)
		}
	}
	if resp, body := get(t, p, "empty"); resp.StatusCode != 200 || body != "" || resp.ContentLength != -1 ||
		len(resp.TransferEncoding) != 1 {
		t.Errorf("empty: %d %q %d %q", resp.StatusCode, body, resp.ContentLength, resp.TransferEncoding)
	}
}

// TestClose: Close closes the listener, zeroes the header, the prefix and
// the value it was given, and closes Done; the base URL answers no more.
// A proxy closes by itself at ExpiresAt.
func TestClose(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	b := binding(secret)
	p := openFor(t, u, b)
	if resp, _ := get(t, p, "x"); resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	p.Close()
	select {
	case <-p.Done():
	default:
		t.Fatal("Done not closed")
	}
	for _, buf := range [][]byte{b.Header, b.Prefix, b.Value} {
		if strings.Trim(string(buf), "\x00") != "" {
			t.Errorf("left after Close: %q", buf)
		}
	}
	if _, err := client.Get(p.BaseURL() + "x"); err == nil {
		t.Error("the base URL still answers")
	}
	p.Close() // twice is fine

	b2 := binding(secret)
	b2.ExpiresAt = time.Now().Add(300 * time.Millisecond)
	p2 := openFor(t, u, b2)
	select {
	case <-p2.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy did not close at its expiry")
	}
	if strings.Trim(string(b2.Value), "\x00") != "" {
		t.Error("the value was left at expiry")
	}
	if _, err := client.Get(p2.BaseURL() + "x"); err == nil {
		t.Error("an expired proxy still answers")
	}
}

// TestCloseInFlight: Close during a request ends it, waits for it, and
// only then zeroes the value.
func TestCloseInFlight(t *testing.T) {
	ended := make(chan struct{})
	served = func() { close(ended) }
	t.Cleanup(func() { served = func() {} })
	arrived := make(chan struct{})
	release := make(chan struct{})
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {
		close(arrived)
		<-release
	})
	t.Cleanup(func() { close(release) })
	b := binding(secret)
	p := openFor(t, u, b)
	errc := make(chan error, 1)
	go func() {
		resp, err := client.Get(p.BaseURL() + "slow")
		if err == nil {
			_, err = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		errc <- err
	}()
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the request did not reach the host")
	}
	done := make(chan struct{})
	go func() { p.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not end the request in flight")
	}
	select {
	case <-ended:
	default:
		t.Error("Close returned before the request in flight ended")
	}
	if strings.Trim(string(b.Value), "\x00") != "" {
		t.Error("the value was left")
	}
	<-errc
}
