package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestDroppedRequestHeaders: the headers §4.9 lists as never passed are
// dropped in any case and the request still goes; a name with anything
// but letters, digits and "-" (each dropped name spelled with "_" among
// them) is refused (400 request_refused) and reaches nothing. Other
// end-to-end headers pass.
func TestDroppedRequestHeaders(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	tp, host := token(p), "Host: "+p.listen+"\r\n"
	dropped := []string{
		"Range", "If-Range", "Referer", "Cookie", "Cookie2", "Forwarded", "Via", "X-Real-IP", "Accept-Charset",
		"Want-Digest", "Want-Content-Digest", "Want-Repr-Digest", "Max-Forwards",
		"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Proxy-Foo", "Keep-Alive",
		"X-Host", "X-Original-Host", "X-HTTP-Host-Override", "X-Original-URL", "X-Rewrite-URL",
		"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override",
		"range", "REFERER", "x-forwarded-for", "x-real-ip", "COOKIE2", "authorization",
		"x-original-url", "X-Http-Method-Override", "ACCEPT-CHARSET", "want-digest", "FORWARDED", "if-RANGE",
	}
	for _, name := range dropped {
		resp, _ := raw(t, p, "GET "+tp+"x HTTP/1.1\r\n"+host+name+": 1\r\n\r\n")
		if resp.StatusCode != 200 {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	got := u.requests()
	if len(got) != len(dropped) {
		t.Fatalf("%d requests reached the host", len(got))
	}
	for i, g := range got {
		if v := g.header.Values(dropped[i]); len(v) != 0 && !(strings.EqualFold(dropped[i], "authorization") && v[0] == prefix+secret) {
			t.Errorf("%s reached the host: %q", dropped[i], v)
		}
	}
	for _, name := range []string{
		"Range_", "If_Range", "X_Forwarded_For", "X-Forwarded_For", "Cookie_", "Referer_", "X_Real_IP",
		"X.Dot", "X~Tilde", "X+Plus", "X!Bang",
	} {
		resp, body := raw(t, p, "GET "+tp+"x HTTP/1.1\r\n"+host+name+": 1\r\n\r\n")
		if resp.StatusCode != 400 || string(body) != `{"code":"request_refused"}` {
			t.Errorf("%s: %d %s", name, resp.StatusCode, body)
		}
	}
	if n := len(u.requests()); n != len(dropped) {
		t.Fatalf("%d refused requests reached the host", n-len(dropped))
	}
	// The name check runs before anything is dropped: a dropped header
	// with a bad name still refuses the request.
	if resp, _ := raw(t, p, "GET "+tp+"x HTTP/1.1\r\n"+host+"Proxy_Foo: 1\r\n\r\n"); resp.StatusCode != 400 {
		t.Errorf("Proxy_Foo: %d", resp.StatusCode)
	}
	resp, _ := raw(t, p, "GET "+tp+"x HTTP/1.1\r\n"+host+"X-GitHub-Api-Version: 2022-11-28\r\nIdempotency-Key: k1\r\nX-Forwarded: 1\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("ordinary headers: %d", resp.StatusCode)
	}
	g := u.requests()[len(u.requests())-1]
	if g.header.Get("X-Github-Api-Version") != "2022-11-28" || g.header.Get("Idempotency-Key") != "k1" || g.header.Get("X-Forwarded") != "1" {
		t.Errorf("headers at the host: %v", g.header)
	}
}

// TestTwoRangeEcho: a host that echoes the request's credential header
// cannot be made to give it back in parts: Range never reaches it, and a
// part (206; multipart/byteranges; a Content-Range in bytes, or one that
// does not parse, or two) is 502 partial_response. A Content-Range in
// another unit passes.
func TestTwoRangeEcho(t *testing.T) {
	var cr []string
	var status int
	var ctype string
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			t.Error("Range reached the host")
		}
		w.Header()["Content-Range"] = cr
		if ctype != "" {
			w.Header().Set("Content-Type", ctype)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, r.Header.Get("Authorization")[:10])
	})
	p := openFor(t, u, binding(secret))
	for _, c := range []struct {
		cr     []string
		status int
		ctype  string
	}{
		{nil, 206, ""},
		{[]string{"bytes 0-9/31"}, 200, ""},
		{[]string{"BYTES 0-9/31"}, 200, ""},
		{[]string{"Bytes 0-9/31"}, 200, ""},
		{[]string{"bytes"}, 200, ""},
		{[]string{" 0-9/31"}, 200, ""},
		{[]string{"items 0-9/31", "items 10-19/31"}, 200, ""},
		{nil, 200, "multipart/byteranges; boundary=x"},
	} {
		cr, status, ctype = c.cr, c.status, c.ctype
		req, _ := http.NewRequest("GET", p.BaseURL()+"echo", nil)
		req.Header.Set("Range", "bytes=0-12")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 502 || string(b) != `{"code":"partial_response"}` || resp.Header.Get("Content-Range") != "" {
			t.Errorf("%v %d %q: %d %q", c.cr, c.status, c.ctype, resp.StatusCode, b)
		}
	}
	cr, status, ctype = []string{"items 0-9/31"}, 200, ""
	if resp, _ := get(t, p, "page"); resp.StatusCode != 200 || resp.Header.Get("Content-Range") != "items 0-9/31" {
		t.Errorf("items: %d %q", resp.StatusCode, resp.Header.Get("Content-Range"))
	}
}

// rawUpstream answers every request with text, written as it is.
func rawUpstream(t *testing.T, text func(r *http.Request) string) *upstream {
	return newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		c, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = brw.WriteString(text(r))
		_ = brw.Flush()
		c.Close()
	})
}

// TestResponseHeadLimit: the host's heads, an interim one included, may
// be maxResponseHead bytes together; one byte more is 502
// response_too_large.
func TestResponseHeadLimit(t *testing.T) {
	const limit = 1 << 20
	interim := "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
	final := func(size int) string {
		start := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Pad: "
		end := "\r\n\r\n"
		return start + strings.Repeat("a", size-len(interim)-len(start)-len(end)) + end
	}
	u := rawUpstream(t, func(r *http.Request) string {
		size := limit
		if r.URL.Path == "/over" {
			size++
		}
		return interim + final(size) + "ok"
	})
	p := openFor(t, u, binding(secret))
	if resp, body := get(t, p, "at"); resp.StatusCode != 200 || body != "ok" {
		t.Errorf("at the limit: %d %.40q", resp.StatusCode, body)
	}
	if resp, body := get(t, p, "over"); resp.StatusCode != 502 || body != `{"code":"response_too_large"}` {
		t.Errorf("past the limit: %d %.40q", resp.StatusCode, body)
	}
}

// TestInterimLimit: eight interim answers before the final one pass;
// nine are 502 response_unreadable. None is passed back.
func TestInterimLimit(t *testing.T) {
	u := rawUpstream(t, func(r *http.Request) string {
		n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		return strings.Repeat("HTTP/1.1 103 Early Hints\r\n\r\n", n) + "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	})
	p := openFor(t, u, binding(secret))
	if resp, body := get(t, p, "8"); resp.StatusCode != 200 || body != "ok" {
		t.Errorf("8: %d %q", resp.StatusCode, body)
	}
	if resp, body := get(t, p, "9"); resp.StatusCode != 502 || body != `{"code":"response_unreadable"}` {
		t.Errorf("9: %d %q", resp.StatusCode, body)
	}
}

// TestExpiredByClock: once the clock passes expires_at, a request is
// refused (503 proxy_closed) and the proxy closes, though its timer has
// not fired (it does not run while the machine sleeps).
func TestExpiredByClock(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	b := binding(secret)
	p := openFor(t, u, b)
	p2 := openFor(t, u, binding(secret))
	if resp, _ := get(t, p, "x"); resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	setClock(func() time.Time { return b.ExpiresAt.Add(time.Second) })
	t.Cleanup(func() { setClock(nil) })
	if resp, body := get(t, p, "x"); resp.StatusCode != 503 || body != `{"code":"proxy_closed"}` {
		t.Errorf("past expiry: %d %q", resp.StatusCode, body)
	}
	// A POST whose body the proxy never reads still gets its 503 whole:
	// the proxy's closing does not reset the connection under it.
	resp, err := client.Post(p2.BaseURL()+"x", "text/plain", strings.NewReader(strings.Repeat("b", 64<<10)))
	if err != nil {
		t.Fatalf("POST past expiry: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 503 || string(body) != `{"code":"proxy_closed"}` {
		t.Errorf("POST past expiry: %d %q", resp.StatusCode, body)
	}
	select {
	case <-p.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the proxy did not close")
	}
	if len(u.requests()) != 1 {
		t.Errorf("%d requests reached the host", len(u.requests()))
	}
	if strings.Trim(string(b.Value), "\x00") != "" {
		t.Error("the value was left")
	}
}

// TestInFlightLimit: at most maxInFlight requests are in flight; one
// more is 503 proxy_busy, and the others go on.
func TestInFlightLimit(t *testing.T) {
	const limit = 8
	arrived := make(chan struct{}, limit)
	release := make(chan struct{})
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-release
	})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	p := openFor(t, u, binding(secret))
	var wg sync.WaitGroup
	codes := make(chan int, limit)
	for range limit {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := client.Get(p.BaseURL() + "slow")
			if err != nil {
				codes <- 0
				return
			}
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			codes <- resp.StatusCode
		}()
	}
	for range limit {
		select {
		case <-arrived:
		case <-time.After(10 * time.Second):
			t.Fatal("the requests did not reach the host")
		}
	}
	if resp, body := raw(t, p, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n"); resp.StatusCode != 503 ||
		string(body) != `{"code":"proxy_busy"}` {
		t.Errorf("one more: %d %q", resp.StatusCode, body)
	}
	close(release)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 200 {
			t.Errorf("a request in flight: %d", c)
		}
	}
}

// TestSlowUpload: an agent that stops sending its body gets 504
// host_timeout by the request's deadline (whichever side was slow), and
// the request ends.
func TestSlowUpload(t *testing.T) {
	requestTimeout = 500 * time.Millisecond
	t.Cleanup(func() { requestTimeout = RequestTimeout })
	ended := make(chan struct{}, 1)
	served = func() { ended <- struct{}{} }
	t.Cleanup(func() { served = func() {} })
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	c, err := net.Dial("tcp", p.listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, "POST "+token(p)+"up HTTP/1.1\r\nHost: "+p.listen+"\r\nContent-Length: 10\r\n\r\nab")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 504 || string(b) != `{"code":"host_timeout"}` {
		t.Errorf("%d %q", resp.StatusCode, b)
	}
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the request did not end")
	}
}

// TestStalledReader: an agent that stops reading a streamed answer does
// not hold the request past its deadline.
func TestStalledReader(t *testing.T) {
	requestTimeout = 500 * time.Millisecond
	t.Cleanup(func() { requestTimeout = RequestTimeout })
	ended := make(chan struct{}, 1)
	served = func() { ended <- struct{}{} }
	t.Cleanup(func() { served = func() {} })
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		f := w.(http.Flusher)
		chunk := make([]byte, 64<<10)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := w.Write(chunk); err != nil {
				return
			}
			f.Flush()
		}
	})
	p := openFor(t, u, binding(secret))
	c, err := net.Dial("tcp", p.listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "GET "+token(p)+"stream HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
	// Never read.
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Fatal("the request did not end")
	}
}

// TestHeaderAndIdleTimeouts: a connection that does not finish its
// request head within readHeaderTimeout, or carries no request for
// idleTimeout after one, is closed.
func TestHeaderAndIdleTimeouts(t *testing.T) {
	readHeaderTimeout, idleTimeout = 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { readHeaderTimeout, idleTimeout = 30*time.Second, 30*time.Second })
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	closed := func(c net.Conn) bool {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := io.ReadAll(c)
		var ne net.Error
		return err == nil || !(errors.As(err, &ne) && ne.Timeout())
	}
	c, err := net.Dial("tcp", p.listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "GET "+token(p)+"x HTTP/1.1\r\nHost: ")
	if !closed(c) {
		t.Error("a half-sent head kept its connection")
	}
	c2, err := net.Dial("tcp", p.listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_, _ = io.WriteString(c2, "GET "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
	br := bufio.NewReader(c2)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Error("an idle connection sent more")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Error("an idle connection was kept")
	}
}

// TestALPN: the proxy asks only for http/1.1, so a host that also offers
// h2 speaks HTTP/1.1 to it.
func TestALPN(t *testing.T) {
	var proto string
	u := newUpstreamWith(t, func(w http.ResponseWriter, r *http.Request) { proto = r.Proto }, func(s *httptest.Server) {
		s.EnableHTTP2 = true
		s.TLS.NextProtos = []string{"h2", "http/1.1"}
	})
	p := openFor(t, u, binding(secret))
	if resp, _ := get(t, p, "x"); resp.StatusCode != 200 || proto != "HTTP/1.1" {
		t.Errorf("%d over %q", resp.StatusCode, proto)
	}
}

// TestUndeclaredTrailer: trailers sent after a chunked body without
// being declared are refused (400), and the host never gets the end of
// the body.
func TestUndeclaredTrailer(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	resp, body := raw(t, p, "POST "+token(p)+"x HTTP/1.1\r\nHost: "+p.listen+"\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n")
	if resp.StatusCode != 400 || string(body) != `{"code":"request_refused"}` {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
	for _, g := range u.requests() {
		if g.bodyErr == nil {
			t.Errorf("the host got the whole body: %q", g.body)
		}
	}
}

// TestTimeoutCut: a body of known length the host stops sending is 504
// host_timeout at the deadline.
func TestTimeoutCut(t *testing.T) {
	requestTimeout = 500 * time.Millisecond
	t.Cleanup(func() { requestTimeout = RequestTimeout })
	release := make(chan struct{})
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "10")
		_, _ = io.WriteString(w, "ab")
		w.(http.Flusher).Flush()
		<-release
	})
	t.Cleanup(func() { close(release) }) // before the server's own cleanup
	p := openFor(t, u, binding(secret))
	if resp, body := get(t, p, "x"); resp.StatusCode != 504 || body != `{"code":"host_timeout"}` {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
}

// TestRedactedOutputLimit: an answer that redaction would make longer
// than MaxResponseBody (a one-byte value echoed millions of times) is
// 502 response_too_large when its length is known, and cut off when
// streamed.
func TestRedactedOutputLimit(t *testing.T) {
	const max = 64 << 20
	n := max/len("[REDACTED]") + 1
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		data := strings.Repeat("Z", n)
		if r.URL.Path == "/whole" {
			w.Header().Set("Content-Length", strconv.Itoa(n))
			_, _ = io.WriteString(w, data)
			return
		}
		f := w.(http.Flusher)
		for i := 0; i < n; i += 1 << 20 {
			_, _ = io.WriteString(w, data[i:min(n, i+1<<20)])
			f.Flush()
		}
	})
	p := openFor(t, u, binding("Z"))
	for _, path := range []string{"whole", "stream"} {
		resp, err := client.Get(p.BaseURL() + path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err == nil || got > max {
			t.Errorf("%s: %d bytes, %v", path, got, err)
		}
	}
}

// TestHeadZeroed: the buffer a request's head is written from, the only
// one holding the item's header line, is zeroed once written.
func TestHeadZeroed(t *testing.T) {
	var heads [][]byte
	var mu sync.Mutex
	sentHead = func(b []byte) { mu.Lock(); heads = append(heads, b); mu.Unlock() }
	t.Cleanup(func() { sentHead = func([]byte) {} })
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	if resp, _ := get(t, p, "x"); resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(heads) != 1 {
		t.Fatalf("%d heads", len(heads))
	}
	if strings.Trim(string(heads[0]), "\x00") != "" {
		t.Errorf("the head was left: %d bytes", len(heads[0]))
	}
}

// TestRedactorCleared: Close clears the redaction forms.
func TestRedactorCleared(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	if p.red.set.Empty() {
		t.Fatal("no forms")
	}
	p.Close()
	if !p.red.set.Empty() {
		t.Error("the forms were left")
	}
}

// TestLocationRedacted: a same-host Location is redacted as received,
// and again once rewritten to base_url (§4.9: so a value that appears in
// the base is replaced there too).
func TestLocationRedacted(t *testing.T) {
	var loc string
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", loc)
		w.WriteHeader(302)
	})
	p := openFor(t, u, binding(secret))
	base := strings.TrimSuffix(p.BaseURL(), "/")
	loc = "/next?key=" + secret
	if resp, _ := get(t, p, "x"); resp.Header.Get("Location") != base+"/next?key=[REDACTED]" {
		t.Errorf("echo: %q", resp.Header.Get("Location"))
	}
	loc = "https://" + boundHost + "/next?key=" + secret
	if resp, _ := get(t, p, "x"); resp.Header.Get("Location") != base+"/next?key=[REDACTED]" {
		t.Errorf("absolute echo: %q", resp.Header.Get("Location"))
	}
	p2 := openFor(t, u, binding("127"))
	loc = "/next"
	want := strings.Replace(strings.TrimSuffix(p2.BaseURL(), "/"), "127", "[REDACTED]", 1) + "/next"
	if resp, _ := raw(t, p2, "GET "+token(p2)+"x HTTP/1.1\r\nHost: "+p2.listen+"\r\n\r\n"); resp.Header.Get("Location") != want {
		t.Errorf("a value in the base: %q, want %q", resp.Header.Get("Location"), want)
	}
}

// TestTargetFragment: a target with a fragment, which HTTP does not
// send, is 400 request_refused and reaches nothing.
func TestTargetFragment(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	for _, target := range []string{"x?q=1#frag", "x#", "#"} {
		resp, body := raw(t, p, "GET "+token(p)+target+" HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
		if resp.StatusCode != 400 || string(body) != `{"code":"request_refused"}` {
			t.Errorf("%q: %d %q", target, resp.StatusCode, body)
		}
	}
	if g := u.requests(); len(g) != 0 {
		t.Errorf("reached the host: %v", g)
	}
}
