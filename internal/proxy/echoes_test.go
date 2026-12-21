package proxy

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCharset: an answer whose Content-Type names a charset redaction
// does not know, or whose body starts with a UTF-16 or UTF-32 byte-order
// mark (of known length or streamed), is 502 encoded_response; the four
// known charsets, in any case, pass.
func TestCharset(t *testing.T) {
	// The case, set by the test and read by the host's handler, which
	// may still be writing the last answer when the proxy has refused it.
	var mu sync.Mutex
	var cCtype, cBody string
	var cStream bool
	set := func(ct, b string, s bool) {
		mu.Lock()
		cCtype, cBody, cStream = ct, b, s
		mu.Unlock()
	}
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ctype, body, stream := cCtype, cBody, cStream
		mu.Unlock()
		switch ctype {
		case "":
		case "none":
			w.Header()["Content-Type"] = nil // no Content-Type at all (net/http would sniff one)
		case "empty":
			w.Header()["Content-Type"] = []string{""}
		case "two":
			w.Header()["Content-Type"] = []string{"text/plain", "text/plain"}
		default:
			w.Header().Set("Content-Type", ctype)
		}
		if stream {
			_, _ = io.WriteString(w, body[:1])
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, body[1:])
			return
		}
		_, _ = io.WriteString(w, body)
	})
	p := openFor(t, u, binding(secret))
	for _, c := range []struct{ ctype, body string }{
		{"text/plain; charset=utf-16", "ab"},
		{"application/json; charset=UTF-16LE", "ab"},
		{"text/plain; charset=utf-7", "ab"},
		{"text/plain; charset=shift_jis", "ab"},
		{"text/plain; charset=\"ebcdic\"", "ab"},
		{"text/plain; charset", "ab"},
		{"text/plain;charset=utf-16;;", "ab"},
		{"text/plain;charset=utf-8;;", "ab"},
		{"application/json;;", "ab"},
		{"text/plain; charset=utf-8 x", "ab"},
		{"text/plain; charset=utf-8; charset=utf-8", "ab"},
		{"text/plain; charset=utf-16; charset*=utf-8''utf-8", "ab"},
		{"text/plain; charset*=utf-8''utf-8", "ab"},
		{"text/plain; CHARSET*0=utf-8", "ab"},
		{"text/plain; charset=Shift_JIS", "ab"},
		{"text/plain; charset=utf-7", "ab"},
		{"empty", "ab"},
		{"two", "ab"},
		{"", "\xFF\xFEa\x00"},
		{"", "\xFE\xFF\x00a"},
		{"", "\x00\x00\xFE\xFF\x00\x00\x00a"},
		{"", "\xFF\xFE\x00\x00a\x00\x00\x00"},
	} {
		for _, s := range []bool{false, true} {
			set(c.ctype, c.body, s)
			if resp, got := get(t, p, "x"); resp.StatusCode != 502 || got != `{"code":"encoded_response"}` {
				t.Errorf("%q %q stream %v: %d %q", c.ctype, c.body, s, resp.StatusCode, got)
			}
		}
	}
	for _, ct := range []string{"text/plain; charset=utf-8", "text/plain; charset=US-ASCII", "text/html; charset=iso-8859-1",
		"text/plain; charset=Windows-1252", "application/json", "", "none",
		"text/plain; charset=utf8", `text/plain; charset="UTF-8"`, "text/plain; charset=latin1", "text/plain; charset=CP1252",
		"text/plain; charset=us-ascii", "text/plain; charset=ascii", "text/plain; charset=ISO_8859-1",
		"text/plain; charset=ibm819", "text/plain; charset=ANSI_X3.4-1968", `text/plain; q="a;charset=x"; charset=utf-8`} {
		for _, s := range []bool{false, true} {
			set(ct, "plain text", s)
			if resp, got := get(t, p, "x"); resp.StatusCode != 200 || got != "plain text" {
				t.Errorf("%q stream %v: %d %q", ct, s, resp.StatusCode, got)
			}
		}
	}
}

// TestHashesDropped: no answer carries Content-MD5, Digest,
// Content-Digest or Repr-Digest, whether redaction changed it or not, of
// known length or streamed; ETag passes (§4.9 "Never passed back").
func TestHashesDropped(t *testing.T) {
	var body string
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		for _, k := range []string{"ETag", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest"} {
			w.Header().Set(k, "h")
		}
		if r.URL.Path == "/stream" {
			w.(http.Flusher).Flush()
		}
		_, _ = io.WriteString(w, body)
	})
	p := openFor(t, u, binding(secret))
	hashes := func(h http.Header) int {
		n := 0
		for _, k := range []string{"Content-Md5", "Digest", "Content-Digest", "Repr-Digest"} {
			n += len(h.Values(k))
		}
		return n
	}
	for _, b := range []string{"nothing secret", "echo " + secret} {
		body = b
		for _, path := range []string{"whole", "stream"} {
			if resp, _ := get(t, p, path); hashes(resp.Header) != 0 || resp.Header.Get("ETag") != "h" {
				t.Errorf("%q %s: %v", b, path, resp.Header)
			}
		}
	}
}

// TestNoTrailersBack: the host's trailers are never passed back.
func TestNoTrailersBack(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Sum")
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "body")
		w.Header().Set("X-Sum", "1")
	})
	p := openFor(t, u, binding(secret))
	resp, err := client.Get(p.BaseURL() + "x")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "body" || len(resp.Trailer) != 0 || resp.Header.Get("Trailer") != "" {
		t.Errorf("%q, trailers %v, header %v", b, resp.Trailer, resp.Header)
	}
}

// TestLocationStatuses: only 300, 301, 302, 303, 307 and 308 are
// redirects: on 304, 305 and 201 a foreign Location is dropped and the
// answer passes.
func TestLocationStatuses(t *testing.T) {
	var status int
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://evil.example/")
		w.WriteHeader(status)
	})
	p := openFor(t, u, binding(secret))
	for _, s := range []int{300, 301, 302, 303, 307, 308} {
		status = s
		if resp, _ := get(t, p, "x"); resp.StatusCode != 502 {
			t.Errorf("%d: %d", s, resp.StatusCode)
		}
	}
	for _, s := range []int{201, 304, 305} {
		status = s
		if resp, _ := get(t, p, "x"); resp.StatusCode != s || resp.Header.Get("Location") != "" {
			t.Errorf("%d: %d %q", s, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

// TestCheckOrder: form (405), sender (403), expiry (503 proxy_closed),
// requests in flight (503 proxy_busy), header names (400), in that order.
func TestCheckOrder(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	b := binding(secret)
	p := openFor(t, u, b)
	tp := token(p)
	if resp, _ := raw(t, p, "TRACE /nope HTTP/1.1\r\nHost: evil.example\r\n\r\n"); resp.StatusCode != 405 {
		t.Errorf("form before sender: %d", resp.StatusCode)
	}
	if resp, _ := raw(t, p, "GET /nope HTTP/1.1\r\nHost: "+p.listen+"\r\nX_Bad: 1\r\n\r\n"); resp.StatusCode != 403 {
		t.Errorf("sender before names: %d", resp.StatusCode)
	}
	setClock(func() time.Time { return b.ExpiresAt })
	t.Cleanup(func() { setClock(nil) })
	if resp, _ := raw(t, p, "GET /nope HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n"); resp.StatusCode != 403 {
		t.Errorf("sender before expiry: %d", resp.StatusCode)
	}
	if resp, body := raw(t, p, "GET "+tp+"x HTTP/1.1\r\nHost: "+p.listen+"\r\nX_Bad: 1\r\n\r\n"); resp.StatusCode != 503 ||
		string(body) != `{"code":"proxy_closed"}` {
		t.Errorf("expiry before names: %d %q", resp.StatusCode, body)
	}
}

// TestBusyAfterSender: a request refused as from the wrong sender is not
// counted in flight, so a flood of them never makes the proxy busy.
func TestBusyAfterSender(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	for range 3 * maxInFlight {
		if resp, _ := raw(t, p, "GET /nope HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n"); resp.StatusCode != 403 {
			t.Fatalf("%d", resp.StatusCode)
		}
	}
	p.mu.Lock()
	busy := p.busy
	p.mu.Unlock()
	if busy != 0 {
		t.Errorf("%d counted in flight", busy)
	}
	if resp, _ := get(t, p, "x"); resp.StatusCode != 200 {
		t.Errorf("%d", resp.StatusCode)
	}
}

// TestCheckClock: CheckClock closes a proxy once the time of day reaches
// ExpiresAt (equal counts), and not before.
func TestCheckClock(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	b := binding(secret)
	p := openFor(t, u, b)
	t.Cleanup(func() { setClock(nil) })
	setClock(func() time.Time { return b.ExpiresAt.Add(-time.Millisecond) })
	if p.CheckClock() {
		t.Fatal("closed early")
	}
	setClock(func() time.Time { return b.ExpiresAt })
	if !p.CheckClock() {
		t.Fatal("not closed at ExpiresAt")
	}
	select {
	case <-p.Done():
	default:
		t.Fatal("Done not closed")
	}
	if strings.Trim(string(b.Value), "\x00") != "" {
		t.Error("the value was left")
	}
}

// TestTimerCapped: the timer that closes a proxy runs no longer than the
// seconds asked, whatever ExpiresAt says; an ExpiresAt more than the
// seconds asked plus 5 minutes ahead opens no proxy.
func TestTimerCapped(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	b := binding(secret)
	b.Seconds = 60
	b.ExpiresAt = time.Now().Add(5 * time.Minute)
	p := openFor(t, u, b)
	if p.life > 60*time.Second || p.life < 59*time.Second {
		t.Errorf("the timer runs %v for 60 s asked", p.life)
	}
	b.Seconds = 0
	b.ExpiresAt = time.Now().Add(2 * time.Minute)
	if p := openFor(t, u, b); p.life > 2*time.Minute || p.life < 119*time.Second {
		t.Errorf("the timer runs %v for an ExpiresAt 2 min ahead", p.life)
	}
	for name, c := range map[string]struct {
		seconds int
		ahead   time.Duration
		ok      bool
	}{
		"default, at the bound":   {0, 900*time.Second + 5*time.Minute - time.Second, true},
		"default, past the bound": {0, 900*time.Second + 5*time.Minute + time.Second, false},
		"60 s, at the bound":      {60, 60*time.Second + 5*time.Minute - time.Second, true},
		"60 s, past the bound":    {60, 60*time.Second + 5*time.Minute + time.Second, false},
		"negative seconds":        {-1, time.Minute, false},
		"59 s":                    {59, 30 * time.Second, false},
		"3,600 s":                 {3600, time.Hour, true},
		"3,601 s":                 {3601, time.Hour, false},
	} {
		b := binding(secret)
		b.Seconds, b.ExpiresAt = c.seconds, time.Now().Add(c.ahead)
		p, err := Open(b, Options{roots: u.ca.pool, dialAddr: u.srv.Listener.Addr().String()})
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if p != nil {
			p.Close()
		}
	}
}

// TestCutAnswer: a stream that ends before its own end (the host's
// connection drops) is aborted to the agent, and the start of the value
// the redaction window was holding is never sent.
func TestCutAnswer(t *testing.T) {
	half := secret[:len(secret)/2]
	u := rawUpstream(t, func(*http.Request) string {
		return "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"5\r\ndata \r\n" + strconvHex(len(half)) + "\r\n" + half + "\r\n"
	})
	p := openFor(t, u, binding(secret))
	resp, err := client.Get(p.BaseURL() + "x")
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err == nil {
		t.Error("a cut answer ended normally")
	}
	if strings.Contains(string(b), half[:4]) {
		t.Errorf("the held bytes were sent: %q", b)
	}
}

func strconvHex(n int) string { return strings.ToUpper(strconv.FormatInt(int64(n), 16)) }

// TestStreamReadLimit: a stream is cut once 64 MiB have been read from
// the host, even when redaction shrinks what is written (an echo of the
// value, many times over).
func TestStreamReadLimit(t *testing.T) {
	const max = 64 << 20
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat(secret, (1<<20)/len(secret)))
		f := w.(http.Flusher)
		for sent := 0; sent <= max; sent += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			f.Flush()
		}
	})
	p := openFor(t, u, binding(secret))
	resp, err := client.Get(p.BaseURL() + "x")
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err == nil {
		t.Error("a stream past the read limit ended normally")
	}
}
