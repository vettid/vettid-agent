package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestAnswerUnreadable: once the TLS handshake is done and before the
// final answer's head is written, an answer the proxy cannot read as
// HTTP/1.1 is 502 response_unreadable, not host_unreachable (§4.9
// "Echoes"): a status line in another version, none at all, a response
// transfer coding other than chunked, a malformed head. An interim
// answer in another version is skipped like any other.
func TestAnswerUnreadable(t *testing.T) {
	var text string
	u := rawUpstream(t, func(*http.Request) string { return text })
	p := openFor(t, u, binding(secret))
	for name, a := range map[string]string{
		"1.0":                 "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok",
		"0.9":                 "HTTP/0.9 200 OK\r\nContent-Length: 2\r\n\r\nok",
		"1.2":                 "HTTP/1.2 200 OK\r\nContent-Length: 2\r\n\r\nok",
		"2.0":                 "HTTP/2.0 200 OK\r\nContent-Length: 2\r\n\r\nok",
		"no status line":      "ok\r\n\r\n",
		"TE gzip":             "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nok",
		"TE gzip, chunked":    "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
		"malformed head":      "HTTP/1.1 200 OK\r\nNo colon here\r\n\r\nok",
		"bad status":          "HTTP/1.1 2x0 OK\r\nContent-Length: 2\r\n\r\nok",
		"nothing":             "",
		"status 99":           "HTTP/1.1 099 Odd\r\nContent-Length: 2\r\n\r\nok",
		"status 600":          "HTTP/1.1 600 Odd\r\nContent-Length: 2\r\n\r\nok",
		"status 999":          "HTTP/1.1 999 Odd\r\nContent-Length: 2\r\n\r\nok",
		"status 0":            "HTTP/1.1 000 Odd\r\nContent-Length: 2\r\n\r\nok",
		"status 99, then 200": "HTTP/1.1 099 Odd\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
	} {
		text = a
		if resp, got := get(t, p, "x"); resp.StatusCode != 502 || got != `{"code":"response_unreadable"}` {
			t.Errorf("%s: %d %q", name, resp.StatusCode, got)
		}
	}
	text = "HTTP/1.0 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	if resp, got := get(t, p, "x"); resp.StatusCode != 200 || got != "ok" {
		t.Errorf("1.0 interim: %d %q", resp.StatusCode, got)
	}
}

// TestReasonPhrase: the host's reason phrase never reaches the agent;
// the proxy writes the standard one.
func TestReasonPhrase(t *testing.T) {
	u := rawUpstream(t, func(*http.Request) string {
		return "HTTP/1.1 404 " + secret + " not here\r\nContent-Length: 2\r\n\r\nno"
	})
	p := openFor(t, u, binding(secret))
	resp, _ := raw(t, p, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
	if resp.Status != "404 Not Found" {
		t.Errorf("%q", resp.Status)
	}
}

// TestHostClosesDuringBody: a host that closes the connection while the
// request body is being sent gives 502 response_unreadable.
func TestHostClosesDuringBody(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		c, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			c.Close()
		}
	})
	p := openFor(t, u, binding(secret))
	resp, err := client.Post(p.BaseURL()+"up", "application/octet-stream",
		io.LimitReader(zeros{}, 8<<20))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 502 || string(b) != `{"code":"response_unreadable"}` {
		t.Errorf("%d %q", resp.StatusCode, b)
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}

// TestMalformedChunk: a malformed chunked body from the agent gives 502
// response_unreadable, and the host never gets the end of the body.
func TestMalformedChunk(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.ReadAll(r.Body) })
	p := openFor(t, u, binding(secret))
	resp, body := raw(t, p, "POST "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+
		"\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nzz\r\n")
	if resp.StatusCode != 502 || string(body) != `{"code":"response_unreadable"}` {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
	for _, g := range u.requests() {
		if g.bodyErr == nil {
			t.Errorf("the host got a whole body: %q", g.body)
		}
	}
}

// TestExpect: the proxy answers 100-continue itself and never sends
// Expect on; an empty Expect passes; an Expect with another first line
// gets net/http's 417, before the token is looked at.
func TestExpect(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.ReadAll(r.Body) })
	p := openFor(t, u, binding(secret))
	c, err := net.Dial("tcp", p.listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, "POST "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+
		"\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 100 {
		t.Fatalf("%v %v", resp, err)
	}
	_, _ = io.WriteString(c, "abc")
	if resp, err = http.ReadResponse(br, nil); err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	resp, _ = raw(t, p, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\nExpect:\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Errorf("empty Expect: %d", resp.StatusCode)
	}
	got := u.requests()
	if len(got) != 2 || string(got[0].body) != "abc" {
		t.Fatalf("%d requests reached the host", len(got))
	}
	for _, g := range got {
		if _, ok := g.header["Expect"]; ok {
			t.Errorf("Expect reached the host: %q", g.header["Expect"])
		}
	}
	for _, tp := range []string{token(p), "/nope/"} {
		if resp, _ := raw(t, p, "GET "+tp+"x HTTP/1.1\r\nHost: "+p.listen+"\r\nExpect: x\r\n\r\n"); resp.StatusCode != 417 {
			t.Errorf("Expect: x at %q: %d", tp, resp.StatusCode)
		}
	}
}

// TestLibraryAnswers: GET in HTTP/2.0 gets net/http's 505, and OPTIONS *
// the proxy's 405 (net/http's own OPTIONS * answer is off).
func TestLibraryAnswers(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	if resp, _ := raw(t, p, "GET "+token(p)+"x HTTP/2.0\r\nHost: "+p.listen+"\r\n\r\n"); resp.StatusCode != 505 {
		t.Errorf("HTTP/2.0: %d", resp.StatusCode)
	}
	if resp, _ := raw(t, p, "OPTIONS * HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n"); resp.StatusCode != 405 {
		t.Errorf("OPTIONS *: %d", resp.StatusCode)
	}
	if n := len(u.requests()); n != 0 {
		t.Errorf("%d requests reached the host", n)
	}
}

// TestHeadDeclaringHuge: a HEAD answer declaring a body over
// MaxResponseBody passes (it carries none), without the length.
func TestHeadDeclaringHuge(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(MaxResponseBody+1))
	})
	p := openFor(t, u, binding(secret))
	resp, err := client.Head(p.BaseURL() + "x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Length") != "" {
		t.Errorf("%d %v", resp.StatusCode, resp.Header)
	}
	resp, body := raw(t, p, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
	if resp.StatusCode != 502 || string(body) != `{"code":"response_too_large"}` {
		t.Errorf("GET: %d %q", resp.StatusCode, body)
	}
}

// TestClosedWhileWaiting: a request waiting on the host when the proxy
// closes (Close, and the timer at expires_at) gets 503 proxy_closed.
func TestClosedWhileWaiting(t *testing.T) {
	for _, how := range []string{"Close", "expires_at"} {
		t.Run(how, func(t *testing.T) {
			arrived := make(chan struct{}, 1)
			release := make(chan struct{})
			u := newUpstream(t, func(http.ResponseWriter, *http.Request) {
				arrived <- struct{}{}
				<-release
			})
			t.Cleanup(func() { close(release) })
			b := binding(secret)
			if how == "expires_at" {
				b.ExpiresAt = time.Now().Add(time.Second)
			}
			p := openFor(t, u, b)
			go func() {
				select {
				case <-arrived:
					if how == "Close" {
						p.Close()
					}
				case <-time.After(10 * time.Second):
				}
			}()
			resp, body := raw(t, p, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
			if resp.StatusCode != 503 || string(body) != `{"code":"proxy_closed"}` {
				t.Errorf("%d %q", resp.StatusCode, body)
			}
			select {
			case <-p.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("the proxy did not close")
			}
		})
	}
}

// TestMinuteCheck: with no request, the clock check closes a proxy whose
// expires_at the time of day has reached, though its timer has not fired
// (as after a sleep).
func TestMinuteCheck(t *testing.T) {
	clockEvery = 20 * time.Millisecond
	t.Cleanup(func() { clockEvery = time.Minute })
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	b := binding(secret)
	p := openFor(t, u, b)
	select {
	case <-p.Done():
		t.Fatal("closed before its time")
	case <-time.After(100 * time.Millisecond):
	}
	setClock(func() time.Time { return b.ExpiresAt })
	t.Cleanup(func() { setClock(nil) })
	select {
	case <-p.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the clock check did not close the proxy")
	}
}

// TestEmptyStream: an empty streamed answer (chunked, or ended by the
// close) still goes back chunked, with no Content-Length.
func TestEmptyStream(t *testing.T) {
	var text string
	u := rawUpstream(t, func(*http.Request) string { return text })
	p := openFor(t, u, binding(secret))
	for _, a := range []string{
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
	} {
		text = a
		resp, body := raw(t, p, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
		if resp.StatusCode != 200 || len(body) != 0 || resp.Header.Get("Content-Length") != "" ||
			len(resp.TransferEncoding) != 1 {
			t.Errorf("%q: %d %q %v %q", a, resp.StatusCode, body, resp.Header, resp.TransferEncoding)
		}
	}
}

// TestClosedWhileUploading: an agent whose body stalls when the proxy
// closes gets 503 proxy_closed, not a cut connection.
func TestClosedWhileUploading(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {})
	p := openFor(t, u, binding(secret))
	go func() {
		// The test host reads the whole body before its handler runs, so
		// the request is in flight, waiting on the agent, by then.
		time.Sleep(300 * time.Millisecond)
		p.Close()
	}()
	resp, body := raw(t, p, "POST "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\nContent-Length: 10\r\n\r\nab")
	if resp.StatusCode != 503 || string(body) != `{"code":"proxy_closed"}` {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
}

// TestLocationRedactedFirst: a Location is redacted as received, before
// it is resolved: resolving "./" segments could break up an echo of the
// value that redaction would no longer find.
func TestLocationRedactedFirst(t *testing.T) {
	const value = "tok/./en-4271"
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "q/"+value)
		w.WriteHeader(302)
	})
	p := openFor(t, u, binding(value))
	resp, _ := raw(t, p, "GET "+token(p)+"v1/x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
	if l := resp.Header.Get("Location"); resp.StatusCode != 302 || strings.Contains(l, "en-4271") {
		t.Errorf("%d %q", resp.StatusCode, l)
	}
}
