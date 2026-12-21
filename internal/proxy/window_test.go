package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestPauseSameBytes: a host writes agent-chosen bytes at the end of a
// flushed write and pauses; what the agent has got by then is the same
// whether those bytes start the value or not (§4.9 "Redaction": the hold
// does not depend on the bytes).
func TestPauseSameBytes(t *testing.T) {
	filler := strings.Repeat("0123456789", 40)
	var mu sync.Mutex
	var guess string
	release := make(chan struct{})
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		g := guess
		mu.Unlock()
		_, _ = io.WriteString(w, filler+g)
		w.(http.Flusher).Flush()
		<-release
	})
	t.Cleanup(func() { close(release) }) // before the host's Close, which waits for its handlers
	p := openFor(t, u, binding(secret))
	got := func(g string) string {
		mu.Lock()
		guess = g
		mu.Unlock()
		c, err := net.Dial("tcp", p.listen)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
		var all []byte
		buf := make([]byte, 4096)
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		for {
			n, err := c.Read(buf)
			all = append(all, buf[:n]...)
			if err != nil {
				break
			}
		}
		_, body, _ := strings.Cut(string(all), "\r\n\r\n")
		return body
	}
	for _, k := range []int{1, 4, 9} {
		a, b := got(secret[:k]), got(strings.Repeat("#", k))
		if a != b || a == "" {
			t.Fatalf("%d bytes: a start of the value gave %q, other bytes %q", k, a, b)
		}
	}
}

// TestDeclaredLengthCut: an answer whose declared length is not reached
// is cut once its head is written (the agent sees an incomplete answer,
// and the window's held bytes are never sent); one that fails within its
// first 4 bytes, before the head, is 502 response_unreadable, as is a
// stream whose first chunk is malformed.
func TestDeclaredLengthCut(t *testing.T) {
	half := secret[:len(secret)/2]
	var text string
	u := rawUpstream(t, func(*http.Request) string { return text })
	p := openFor(t, u, binding(secret))
	body := strings.Repeat("d", 600) + half
	text = "HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(body)+100) + "\r\n\r\n" + body
	resp, err := client.Get(p.BaseURL() + "x")
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err == nil || strings.Contains(string(b), half[:4]) {
		t.Errorf("short body: %v, %d bytes, held bytes sent: %v", err, len(b), strings.Contains(string(b), half[:4]))
	}
	for _, a := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
	} {
		text = a
		if resp, got := get(t, p, "x"); resp.StatusCode != 502 || got != `{"code":"response_unreadable"}` {
			t.Errorf("%q: %d %q", a, resp.StatusCode, got)
		}
	}
}

// TestRefusedBodyNotDrained: an answer refused after its head (here a
// content coding) is not read to its end: the connection to the host is
// closed first, and the request's slot is free at once.
func TestRefusedBodyNotDrained(t *testing.T) {
	ended := make(chan struct{}, 1)
	served = func() { ended <- struct{}{} }
	t.Cleanup(func() { served = func() {} })
	release := make(chan struct{})
	// Written raw, with no Connection: close (Go's server would add
	// one, and a body is then closed without being read to its end).
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		c, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = brw.WriteString("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: " + strconv.Itoa(32<<20) + "\r\n\r\n")
		_, _ = brw.Write(make([]byte, 1<<20))
		_ = brw.Flush()
		<-release
	})
	t.Cleanup(func() { close(release) })
	p := openFor(t, u, binding(secret))
	// The agent keeps its connection open: only the proxy can end the
	// request.
	c, err := net.Dial("tcp", p.listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 502 || string(body) != `{"code":"encoded_response"}` {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("the request did not end: its refused body was being read")
	}
}

// TestHeaderNameFolded: a response header whose name holds the value in
// another case (net/http canonicalizes names) is dropped.
func TestHeaderNameFolded(t *testing.T) {
	u := rawUpstream(t, func(*http.Request) string {
		return "HTTP/1.1 200 OK\r\nX-" + secret + ": 1\r\nX-Ok: 2\r\nContent-Length: 0\r\n\r\n"
	})
	p := openFor(t, u, binding(secret))
	resp, _ := get(t, p, "x")
	for k := range resp.Header {
		if strings.Contains(strings.ToLower(k), secret) {
			t.Errorf("header %q passed", k)
		}
	}
	if resp.Header.Get("X-Ok") != "2" {
		t.Errorf("%v", resp.Header)
	}
}

// TestTargetCharacters: a target with a character RFC 3986 does not
// allow in a path or query is 400 (request_refused, or net/http's own
// 400 for what it refuses first: a bad escape, a control byte) and
// reaches nothing; the ones it allows pass as written.
func TestTargetCharacters(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	for _, target := range []string{"a{b", "a}b", "a|b", "a^b", "a`b", "a\"b", "a<b", "a>b", "a" + string(rune(0xe9)) + "b",
		"a%zz", "a%4", "a%", "a" + string([]byte{0x7f}) + "b", "a\\b", "a[b", "a]b", "a[]?x=1", "a?x={1}", "a?x=1|2",
		"a?x=" + string(rune(0xe9)), "a?x=\"y\"", "a?x=^", "a?x=\\", "a?x=<", "a?x=>", "a?x=`", "a?x=" + string([]byte{0x7f}),
		// An encoded "?" opens no query.
		"a%3Fb[", "a%3f]"} {
		resp, body := raw(t, p, "GET "+token(p)+target+" HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
		if resp.StatusCode != 400 || string(body) != `{"code":"request_refused"}` && !strings.HasPrefix(string(body), "400 Bad Request") {
			t.Errorf("%q: %d %q", target, resp.StatusCode, body)
		}
	}
	if n := len(u.requests()); n != 0 {
		t.Fatalf("%d requests reached the host", n)
	}
	ok := "a-._~!$&'()*+,;=:@/b?c=%2F%2f&d=/?&expand[]=x&filter[name]=y"
	if resp, _ := raw(t, p, "GET "+token(p)+ok+" HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n"); resp.StatusCode != 200 {
		t.Fatalf("%q: %d", ok, resp.StatusCode)
	}
	if g := u.requests(); len(g) != 1 || g[0].uri != "/"+ok {
		t.Errorf("%v", g)
	}
}

// TestServerErrorsPass: a host's 500 and 599 pass through as they are.
func TestServerErrorsPass(t *testing.T) {
	var text string
	u := rawUpstream(t, func(*http.Request) string { return text })
	p := openFor(t, u, binding(secret))
	for _, code := range []int{500, 599} {
		text = "HTTP/1.1 " + strconv.Itoa(code) + " Odd\r\nContent-Length: 4\r\n\r\noops"
		if resp, body := get(t, p, "x"); resp.StatusCode != code || body != "oops" {
			t.Errorf("%d: %d %q", code, resp.StatusCode, body)
		}
	}
}

// TestRequestVersion: a request in HTTP/1.2 or later (net/http takes
// them as 1.1) gets 505 and reaches nothing.
func TestRequestVersion(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	for _, v := range []string{"HTTP/1.2", "HTTP/1.9"} {
		if resp, _ := raw(t, p, "GET "+token(p)+"x "+v+"\r\nHost: "+p.listen+"\r\n\r\n"); resp.StatusCode != 505 {
			t.Errorf("%s: %d", v, resp.StatusCode)
		}
	}
	if n := len(u.requests()); n != 0 {
		t.Fatalf("%d requests reached the host", n)
	}
}

// TestALPNOffered: the proxy's ClientHello offers http/1.1 alone.
func TestALPNOffered(t *testing.T) {
	var mu sync.Mutex
	var offered [][]string
	u := newUpstreamWith(t, func(http.ResponseWriter, *http.Request) {}, func(s *httptest.Server) {
		s.TLS.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			offered = append(offered, slices.Clone(h.SupportedProtos))
			mu.Unlock()
			return nil, nil
		}
	})
	p := openFor(t, u, binding(secret))
	get(t, p, "x")
	mu.Lock()
	defer mu.Unlock()
	if len(offered) != 1 || !slices.Equal(offered[0], []string{"http/1.1"}) {
		t.Errorf("offered %q", offered)
	}
}

// TestClosedBeforeTimeout: when the proxy has closed and the deadline has
// passed too, the answer is 503 proxy_closed, not 504.
func TestClosedBeforeTimeout(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	p.Close()
	w := httptest.NewRecorder()
	p.refuseAfter(ctx, w, refuseUnreadable)
	if w.Code != 503 || w.Body.String() != `{"code":"proxy_closed"}` {
		t.Errorf("%d %q", w.Code, w.Body.String())
	}
	p2 := openFor(t, u, binding(secret))
	w = httptest.NewRecorder()
	p2.refuseAfter(ctx, w, refuseUnreadable)
	if w.Code != 504 || w.Body.String() != `{"code":"host_timeout"}` {
		t.Errorf("deadline alone: %d %q", w.Code, w.Body.String())
	}
}

// TestNoMonotonic: the time of day expiry is judged by carries no
// monotonic reading (a clock set while the machine sleeps is seen).
func TestNoMonotonic(t *testing.T) {
	if s := now().String(); strings.Contains(s, "m=") {
		t.Errorf("%s", s)
	}
}

// TestZeroedAfterInFlight: Close zeroes the value only once the requests
// in flight have ended: as each ends, the value is still there.
func TestZeroedAfterInFlight(t *testing.T) {
	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-release
	})
	t.Cleanup(func() { close(release) })
	b := binding(secret)
	p := openFor(t, u, b)
	var mu sync.Mutex
	var whole []bool
	served = func() {
		mu.Lock()
		whole = append(whole, strings.Trim(string(b.Value), "\x00") != "")
		mu.Unlock()
	}
	t.Cleanup(func() { served = func() {} })
	go func() {
		<-arrived
		p.Close()
	}()
	if resp, _ := raw(t, p, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n"); resp.StatusCode != 503 {
		t.Errorf("%d", resp.StatusCode)
	}
	<-p.Done()
	mu.Lock()
	defer mu.Unlock()
	if len(whole) != 1 || !whole[0] {
		t.Errorf("value whole as the request ended: %v", whole)
	}
	if strings.Trim(string(b.Value), "\x00") != "" {
		t.Error("the value was left after Close")
	}
}

// TestZeroedAfterGrace: a request that is still ending past closeGrace
// (here its last step is slow) is waited for: Close zeroes the value only
// after it, though every connection was cut at closeGrace.
func TestZeroedAfterGrace(t *testing.T) {
	closeGrace = 100 * time.Millisecond
	t.Cleanup(func() { closeGrace = time.Second })
	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-release
	})
	t.Cleanup(func() { close(release) })
	b := binding(secret)
	p := openFor(t, u, b)
	whole := make(chan bool, 1)
	served = func() {
		time.Sleep(5 * closeGrace)
		whole <- strings.Trim(string(b.Value), "\x00") != ""
	}
	t.Cleanup(func() { served = func() {} })
	go func() {
		<-arrived
		p.Close()
	}()
	go func() { _, _ = client.Get(p.BaseURL() + "x") }()
	<-p.Done()
	select {
	case w := <-whole:
		if !w {
			t.Error("the value was zeroed before the request ended")
		}
	default:
		t.Fatal("Close returned before the request ended")
	}
	if strings.Trim(string(b.Value), "\x00") != "" {
		t.Error("the value was left after Close")
	}
}

// TestCutsHoldBack: a streamed answer cut at the deadline, at Close or
// past 64 MiB never sends the bytes the window held: here the start of
// the value, written just before the cut.
func TestCutsHoldBack(t *testing.T) {
	half := secret[:len(secret)/2]
	for _, how := range []string{"deadline", "Close", "64 MiB"} {
		t.Run(how, func(t *testing.T) {
			if how == "deadline" {
				requestTimeout = 700 * time.Millisecond
				t.Cleanup(func() { requestTimeout = RequestTimeout })
			}
			release := make(chan struct{})
			written := make(chan struct{}, 1)
			u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
				f := w.(http.Flusher)
				if how == "64 MiB" {
					chunk := []byte(strings.Repeat("d", 1<<20))
					for range 63 {
						_, _ = w.Write(chunk)
					}
					_, _ = w.Write(chunk[:1<<20-len(half)])
					_, _ = io.WriteString(w, half+"!")
					f.Flush()
					<-release
					return
				}
				_, _ = io.WriteString(w, strings.Repeat("d", 600)+half)
				f.Flush()
				written <- struct{}{}
				<-release
			})
			t.Cleanup(func() { close(release) })
			p := openFor(t, u, binding(secret))
			if how == "Close" {
				go func() {
					<-written
					time.Sleep(200 * time.Millisecond)
					p.Close()
				}()
			}
			resp, err := client.Get(p.BaseURL() + "x")
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(bufio.NewReader(resp.Body))
			resp.Body.Close()
			if err == nil {
				t.Error("the answer ended normally")
			}
			if strings.Contains(string(b), half[:4]) {
				t.Error("the held bytes were sent")
			}
		})
	}
}
