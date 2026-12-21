package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
// whether those bytes start the value, the whole field, or the base64 or
// hex of either, or not (§4.9 "Redaction": the hold does not depend on
// the bytes).
func TestPauseSameBytes(t *testing.T) {
	filler := strings.Repeat("0123456789", 40)
	var mu sync.Mutex
	var parts []string
	release := make(chan struct{})
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ps := parts
		mu.Unlock()
		for i, part := range ps {
			if i > 0 {
				time.Sleep(20 * time.Millisecond)
			}
			_, _ = io.WriteString(w, part)
			w.(http.Flusher).Flush()
		}
		<-release
	})
	t.Cleanup(func() { close(release) }) // before the host's Close, which waits for its handlers
	p := openFor(t, u, binding(secret))
	r := newRedactor([]byte(prefix), []byte(secret))
	defer r.clear()
	hold := r.hold()
	// got has the host write the parts, then pause, and reads what the
	// agent is sent before the pause: all but the last hold bytes,
	// redacted, then nothing more.
	got := func(ps ...string) string {
		mu.Lock()
		parts = ps
		mu.Unlock()
		all := strings.Join(ps, "")
		filler := string(r.all([]byte(all[:len(all)-hold])))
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
		body := make([]byte, len(filler))
		if _, err := io.ReadFull(resp.Body, body); err != nil {
			t.Fatalf("%q: %v", all, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		if n, _ := resp.Body.Read(make([]byte, 1)); n != 0 {
			t.Fatalf("%q: more was sent before the pause", all)
		}
		return string(body)
	}
	held := filler + secret + strings.Repeat("_", hold-1) // the value, held: it ends within the hold
	for _, form := range encodedStarts(secret) {
		for _, k := range []int{1, len(form) / 2, len(form) - 1} {
			a, b := got(filler+form[:k]), got(filler+strings.Repeat("#", k))
			if a != b || a == "" {
				t.Fatalf("%d bytes of %q: a start gave %q, other bytes %q", k, form, a, b)
			}
			// After a held occurrence, written first: the guess releases it.
			a, b = got(held, form[:k]), got(held, strings.Repeat("#", k))
			if a != b || !strings.Contains(a, "[REDACTED]") {
				t.Fatalf("after a held run, %d bytes of %q: a start gave %q, other bytes %q", k, form, a, b)
			}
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
// allow in a path or query is 400 request_refused and reaches nothing;
// one net/http refuses first (a space or a control in the path or the
// query, a bad escape in the path) gets its plain 400, with no code. The
// ones allowed pass as written.
func TestTargetCharacters(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	p := openFor(t, u, binding(secret))
	send := func(target string) (*http.Response, []byte) {
		return raw(t, p, "GET "+token(p)+target+" HTTP/1.1\r\nHost: "+p.listen+"\r\n\r\n")
	}
	for _, target := range []string{"a{b", "a}b", "a|b", "a^b", "a`b", "a\"b", "a<b", "a>b", "a" + string(rune(0xe9)) + "b",
		"a\\b", "a[b", "a]b", "a[]?x=1", "a?x={1}", "a?x=1|2",
		"a?x=" + string(rune(0xe9)), "a?x=\"y\"", "a?x=^", "a?x=\\", "a?x=<", "a?x=>", "a?x=`", "a?x=%zz",
		// An encoded "?" opens no query.
		"a%3Fb[", "a%3f]"} {
		if resp, body := send(target); resp.StatusCode != 400 || string(body) != `{"code":"request_refused"}` {
			t.Errorf("%q: %d %q", target, resp.StatusCode, body)
		}
	}
	for _, target := range []string{"a b", "a?x=1 2", "a\tb", "a?x=\t", "a\x01b", "a?x=\x01", "a\x7fb", "a?x=\x7f",
		"a%zz", "a%4", "a%"} {
		if resp, body := send(target); resp.StatusCode != 400 || !strings.HasPrefix(string(body), "400 Bad Request") {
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

// TestPlainTarget: plainTarget itself, for what net/http lets through to
// it and what it refuses first: in the path and in the query, every
// control, DEL, a space, a byte past ASCII and each character RFC 3986
// does not allow are refused; what it allows passes.
func TestPlainTarget(t *testing.T) {
	var bad []string
	for c := 0; c < 0x20; c++ {
		bad = append(bad, string(rune(c)))
	}
	bad = append(bad, "\x7f", " ", "\x80", "\xff", "{", "}", "|", "^", "`", "\"", "<", ">", "\\", "#", "%", "%4", "%zz", "%g0")
	for _, b := range bad {
		for _, target := range []string{"/t/a" + b + "z", "/t/a?x=" + b} {
			if plainTarget(target) {
				t.Errorf("%q passed", target)
			}
		}
	}
	for _, target := range []string{"/t/a[b", "/t/a]b", "/t/a%3Fb[", "/t/a%3f]"} {
		if plainTarget(target) {
			t.Errorf("%q passed", target)
		}
	}
	for _, target := range []string{"/t/a-._~!$&'()*+,;=:@/b", "/t/a?x=[]&y[z]=1&w=?/:@", "/t/%2F%2f?q=%41", "/t/", "/t/a??"} {
		if !plainTarget(target) {
			t.Errorf("%q refused", target)
		}
	}
}

// overlapBodies are the bodies of chained, overlapping forms the
// overlap cases use: for the field "Bearer <value>", its unpadded base64
// B (starting and ending with "Q") then B less its first byte; hex copies
// of a value whose hex starts and ends with "5", overlapping by a digit;
// the JSON form of a value starting and ending with a backslash, chained;
// and a value that repeats itself, back to back.
func overlapBodies(t *testing.T) []struct{ prefix, value, body string } {
	t.Helper()
	var cases []struct{ prefix, value, body string }
	for _, v := range []string{"abcdeqwP", "k3yValuead"} {
		b := base64.RawStdEncoding.EncodeToString([]byte(prefix + v))
		if b[0] != 'Q' || b[len(b)-1] != 'Q' {
			t.Fatalf("B is %q", b)
		}
		cases = append(cases, struct{ prefix, value, body string }{prefix, v, b + b[1:]})
	}
	h := hex.EncodeToString([]byte("Zk3yU"))
	cases = append(cases, struct{ prefix, value, body string }{"", "Zk3yU", h + h[1:] + h[1:]})
	j, _ := json.Marshal(`\ntok9X\`)
	js := strings.Trim(string(j), `"`)
	cases = append(cases, struct{ prefix, value, body string }{"", `\ntok9X\`, js + js[1:] + js[1:]})
	cases = append(cases, struct{ prefix, value, body string }{"", "abcabcabcabc", strings.Repeat("abcabcabcabc", 3)})
	return cases
}

// TestStreamOverlapExact: for each overlap case, a first read ending at
// every byte and the rest in one piece give exactly what redacting the
// whole body gives (one mark for the run): a later occurrence that
// overlaps one already found never passes in part.
func TestStreamOverlapExact(t *testing.T) {
	for _, c := range overlapBodies(t) {
		r := newRedactor([]byte(c.prefix), []byte(c.value))
		want := string(r.all([]byte(c.body)))
		if strings.Count(want, "[REDACTED]") != 1 {
			t.Fatalf("%q: the whole body gives %q", c.body, want)
		}
		for first := 1; first < len(c.body); first++ {
			s := newStream(r, len(c.body))
			a, err1 := s.feed([]byte(c.body[:first]))
			b, err2 := s.feed([]byte(c.body[first:]))
			got := string(a) + string(b) + string(ended(t, s))
			if err1 != nil || err2 != nil || got != want {
				t.Errorf("%q, first read %d: %q (%v %v), want %q", c.body, first, got, err1, err2, want)
			}
		}
		r.clear()
	}
}

// TestOverlapEndToEnd: a host that writes the first part of an overlap
// case, flushes and pauses, then writes the rest: the agent gets exactly
// what redacting the whole body gives.
func TestOverlapEndToEnd(t *testing.T) {
	for _, c := range overlapBodies(t) {
		var mu sync.Mutex
		first := 0
		u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			n := first
			mu.Unlock()
			_, _ = io.WriteString(w, c.body[:n])
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
			_, _ = io.WriteString(w, c.body[n:])
		})
		b := binding(c.value)
		b.Prefix = []byte(c.prefix)
		p := openFor(t, u, b)
		r := newRedactor([]byte(c.prefix), []byte(c.value))
		want := string(r.all([]byte(c.body)))
		r.clear()
		for n := 5; n < len(c.body); n += 3 {
			mu.Lock()
			first = n
			mu.Unlock()
			if resp, got := get(t, p, "x"); resp.StatusCode != 200 || got != want {
				t.Errorf("%q, first part %d: %d %q, want %q", c.body, n, resp.StatusCode, got, want)
			}
		}
	}
}

// TestRunTooLongCut: an answer with a run of overlapping occurrences too
// long to hold is cut, and none of the run is sent.
func TestRunTooLongCut(t *testing.T) {
	runRoom = 1024
	t.Cleanup(func() { runRoom = 64 << 10 })
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/end" {
			// Held from the first part; the rest ends the body, within
			// the hold, so only the stream's end finds it too long. The
			// flush and the pause make the first part a read of its own,
			// so the rest reaches the stream only at end(), not in the
			// same step.
			_, _ = io.WriteString(w, "start "+strings.Repeat("a", runRoom-24))
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
			_, _ = io.WriteString(w, strings.Repeat("a", 26))
			return
		}
		_, _ = io.WriteString(w, "start "+strings.Repeat("a", 200<<10))
	})
	p := openFor(t, u, binding("aaaa"))
	for _, path := range []string{"long", "end"} {
		resp, err := client.Get(p.BaseURL() + path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		// Cut: what came is the text before the run, or nothing if the
		// cut came before it was flushed; never a byte of the run.
		if err == nil || string(got) != "start " && len(got) != 0 {
			t.Errorf("%s: %v, got %.40q", path, err, got)
		}
	}
}

// TestOpenLongFormBound: Open opens a binding whose longest form is
// exactly runRoom long and refuses one a byte longer, the longest form
// of the value alone or of the whole field; a refused binding's forms
// are cleared.
func TestOpenLongFormBound(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	opts := Options{roots: u.ca.pool, dialAddr: u.srv.Listener.Addr().String()}
	t.Cleanup(func() { runRoom = 64 << 10; refusedForms = func(*redactor) {} })
	var refused []*redactor
	refusedForms = func(r *redactor) { refused = append(refused, r) }
	longest := func(pre, value string) int {
		r := newRedactor([]byte(pre), []byte(value))
		defer r.clear()
		return r.set.Longest()
	}
	for _, c := range []struct{ name, prefix, value string }{
		{"value", "", strings.Repeat("<", 40)},
		{"field", "Bearer-long-prefix-" + strings.Repeat("p", 60) + " ", "v"},
	} {
		n := longest(c.prefix, c.value)
		if c.name == "field" && n <= longest("", c.value) {
			t.Fatalf("the field's form is not the longest: %d", n)
		}
		for _, room := range []int{n, n - 1} {
			runRoom = room
			b := binding(c.value)
			b.Prefix = []byte(c.prefix)
			refused = nil
			p, err := Open(b, opts)
			if room == n {
				if err != nil {
					t.Errorf("%s at runRoom %d: %v", c.name, room, err)
				} else {
					p.Close()
				}
				continue
			}
			if err != ErrBinding || len(refused) != 1 || !refused[0].set.Empty() {
				t.Errorf("%s past runRoom %d: %v, refused %d", c.name, room, err, len(refused))
			}
		}
	}
}

// TestOpenLongForm: a value one of whose forms is longer than a stream
// can hold as one run (here the JSON form of "<", 6 bytes each) is
// refused at Open; one just short of it opens.
func TestOpenLongForm(t *testing.T) {
	u := newUpstream(t, func(http.ResponseWriter, *http.Request) {})
	b := binding(strings.Repeat("<", 11<<10))
	if p, err := Open(b, Options{roots: u.ca.pool, dialAddr: u.srv.Listener.Addr().String()}); err != ErrBinding || p != nil {
		t.Errorf("11 KiB of <: %v", err)
	}
	b = binding(strings.Repeat("<", 10<<10))
	p, err := Open(b, Options{roots: u.ca.pool, dialAddr: u.srv.Listener.Addr().String()})
	if err != nil {
		t.Fatalf("10 KiB of <: %v", err)
	}
	p.Close()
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
