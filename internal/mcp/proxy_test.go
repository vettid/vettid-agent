package mcp

import (
	"context"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/leash/request"
)

const proxyArgs = `{"item_id":"` + testItem + `","field_id":"api_key","host":"api.example.com","seconds":120}`

// fakeProxies records the calls and answers with open, closeFn and
// status.
type fakeProxies struct {
	mu      sync.Mutex
	calls   []ProxyCall
	closed  []string
	open    func(ProxyCall) (*ProxyOutcome, error)
	closeFn func(string) error
	status  func(id string) (*ProxyOutcome, bool, error)
}

func (f *fakeProxies) Open(_ context.Context, c ProxyCall) (*ProxyOutcome, error) {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	return f.open(c)
}

func (f *fakeProxies) Close(u string) error {
	f.mu.Lock()
	f.closed = append(f.closed, u)
	f.mu.Unlock()
	if f.closeFn == nil {
		return nil
	}
	return f.closeFn(u)
}

func (f *fakeProxies) Status(_ context.Context, id string) (*ProxyOutcome, bool, error) {
	if f.status == nil {
		return nil, false, nil
	}
	return f.status(id)
}

func (f *fakeProxies) seen() ([]ProxyCall, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls), slices.Clone(f.closed)
}

var testExpires = time.Date(2026, 12, 21, 15, 4, 5, 678_900_000, time.FixedZone("x", 3600))

func opened(c ProxyCall) (*ProxyOutcome, error) {
	return &ProxyOutcome{Open: &ProxyOpen{BaseURL: "http://127.0.0.1:5000/tok/", Host: c.Host, ExpiresAt: testExpires}}, nil
}

// TestProxyOutsideTheService: the connector in the agent's own account
// lists both proxy tools after the run tool (AG13's order) and answers
// every call to them separate_account_required, sending nothing to the
// vault and running no BeforeCall.
func TestProxyOutsideTheService(t *testing.T) {
	var before atomic.Int32
	f := &fakeRequests{}
	s := newSession(t, f, func(o *Options) { o.BeforeCall = func() { before.Add(1) } })
	s.init()
	names, _ := listTools(t, s)
	if i := slices.Index(names, ToolRunWithSecret); i < 0 || !slices.Equal(names[i+1:i+3], []string{ToolOpenProxy, ToolCloseProxy}) {
		t.Fatalf("tools %v", names)
	}
	wantText := TextSeparateAccountNotHere
	if runtime.GOOS == "windows" {
		wantText = TextSeparateAccountRequired
	}
	for i, c := range []struct{ tool, args string }{
		{ToolOpenProxy, proxyArgs}, {ToolOpenProxy, `{}`}, {ToolCloseProxy, `{"base_url":"http://127.0.0.1:1/x/"}`}, {ToolCloseProxy, `{}`},
	} {
		sc, isErr := s.toolCall(10+i, c.tool, c.args)
		if !isErr || sc["code"] != CodeSeparateAccountRequired || sc["message"] != wantText {
			t.Errorf("%s %s: %v (error %v)", c.tool, c.args, sc, isErr)
		}
	}
	if seen := f.seen(); len(seen) != 0 {
		t.Errorf("sent to the vault: %v", seen)
	}
	if n := before.Load(); n != 0 {
		t.Errorf("BeforeCall ran %d times", n)
	}
}

// TestProxyNotListedInTheService: without Proxies (no opening before the
// administrator check is wired), a server in the service lists neither
// tool and refuses a call to either as an unknown tool.
func TestProxyNotListedInTheService(t *testing.T) {
	f := &fakeRequests{}
	s := newSession(t, f, func(o *Options) { o.InService = true })
	s.init()
	names, _ := listTools(t, s)
	if slices.Contains(names, ToolOpenProxy) || slices.Contains(names, ToolCloseProxy) {
		t.Fatalf("tools %v", names)
	}
	for i, c := range []struct{ tool, args string }{{ToolOpenProxy, proxyArgs}, {ToolCloseProxy, `{"base_url":"x"}`}} {
		s.send(`{"jsonrpc":"2.0","id":` + string(rune('2'+i)) + `,"method":"tools/call","params":{"name":"` + c.tool + `","arguments":` + c.args + `}}`)
		if raw := s.recvRaw(); !strings.Contains(string(raw), `"unknown tool"`) {
			t.Errorf("%s: %s", c.tool, raw)
		}
	}
	if seen := f.seen(); len(seen) != 0 {
		t.Errorf("sent to the vault: %v", seen)
	}
}

// TestProxyInTheService: with Proxies both tools are listed after the
// run tool; open_proxy asks Proxies with the call's arguments (seconds 0
// when absent), BeforeCall runs for it and not for close_proxy, which
// asks the vault nothing; the open answer is {status, base_url, host,
// expires_at} with expires_at in UTC with milliseconds; a pending one
// has the proxy's pending text whatever text came with it; errors carry
// their code and text.
func TestProxyInTheService(t *testing.T) {
	var before atomic.Int32
	p := &fakeProxies{open: opened}
	s := newSession(t, &fakeRequests{}, func(o *Options) {
		o.InService, o.Proxies = true, p
		o.BeforeCall = func() { before.Add(1) }
	})
	s.init()
	names, _ := listTools(t, s)
	want := []string{ToolListAvailable, ToolExecuteAction, ToolOpenProxy, ToolCloseProxy, ToolRequestSecret, ToolCheckStatus, ToolConnectionInfo}
	if !slices.Equal(names, want) {
		t.Fatalf("tools %v, want %v", names, want)
	}
	sc, isErr := s.toolCall(10, ToolOpenProxy, proxyArgs)
	if isErr || sc["status"] != "ok" || sc["base_url"] != "http://127.0.0.1:5000/tok/" || sc["host"] != "api.example.com" ||
		sc["expires_at"] != "2026-12-21T14:04:05.678Z" || len(sc) != 4 {
		t.Fatalf("answer %v (error %v)", sc, isErr)
	}
	if n := before.Load(); n != 1 {
		t.Errorf("BeforeCall ran %d times, want 1", n)
	}
	s.toolCall(11, ToolOpenProxy, `{"item_id":"`+testItem+`","field_id":"k","host":"api.example.com:8443"}`)
	calls, _ := p.seen()
	wantCalls := []ProxyCall{{ItemID: testItem, FieldID: "api_key", Host: "api.example.com", Seconds: 120},
		{ItemID: testItem, FieldID: "k", Host: "api.example.com:8443"}}
	if !slices.Equal(calls, wantCalls) {
		t.Errorf("calls %+v, want %+v", calls, wantCalls)
	}

	p.open = func(ProxyCall) (*ProxyOutcome, error) {
		return &ProxyOutcome{Pending: &RunPending{RequestID: "01JB2Z6V9K3M4N5P6Q7R8S9XYZ", Waiting: true, Text: "anything"}}, nil
	}
	if sc, isErr := s.toolCall(12, ToolOpenProxy, proxyArgs); isErr || sc["status"] != "pending" ||
		sc["request_id"] != "01JB2Z6V9K3M4N5P6Q7R8S9XYZ" || sc["waiting_for_approval"] != true || sc["message"] != request.TextProxyPending {
		t.Errorf("pending: %v (error %v)", sc, isErr)
	}
	for i, e := range []*request.Error{
		{Code: CodeProxyLimit, Text: TextProxyLimit}, request.ErrProtocol, request.ErrSuspended, {Code: "denied", Text: "Declined."},
	} {
		p.open = func(ProxyCall) (*ProxyOutcome, error) { return nil, e }
		if sc, isErr := s.toolCall(20+i, ToolOpenProxy, proxyArgs); !isErr || sc["code"] != e.Code || sc["message"] != e.Text {
			t.Errorf("%v: %v (error %v)", e, sc, isErr)
		}
	}
	for i, o := range []*ProxyOutcome{nil, {}, {Pending: &RunPending{}, Open: &ProxyOpen{}}} {
		p.open = func(ProxyCall) (*ProxyOutcome, error) { return o, nil }
		if sc, isErr := s.toolCall(30+i, ToolOpenProxy, proxyArgs); !isErr || sc["code"] != "internal_error" {
			t.Errorf("outcome %+v: %v", o, sc)
		}
	}

	before.Store(0)
	if sc, isErr := s.toolCall(40, ToolCloseProxy, `{"base_url":"http://127.0.0.1:5000/tok/"}`); isErr || sc["status"] != "ok" || len(sc) != 1 {
		t.Errorf("close: %v (error %v)", sc, isErr)
	}
	p.closeFn = func(string) error { return &request.Error{Code: CodeProxyNotFound, Text: TextProxyNotFound} }
	if sc, isErr := s.toolCall(41, ToolCloseProxy, `{"base_url":"http://127.0.0.1:5000/other/"}`); !isErr || sc["code"] != CodeProxyNotFound ||
		sc["message"] != TextProxyNotFound {
		t.Errorf("close, not found: %v (error %v)", sc, isErr)
	}
	if _, closed := p.seen(); !slices.Equal(closed, []string{"http://127.0.0.1:5000/tok/", "http://127.0.0.1:5000/other/"}) {
		t.Errorf("closed %v", closed)
	}
	if n := before.Load(); n != 0 {
		t.Errorf("BeforeCall ran %d times for close_proxy", n)
	}
}

// TestProxyBadArguments: arguments outside the schema's types or bounds,
// or a host item.proxy would refuse, are bad_request, and Proxies is not
// asked.
func TestProxyBadArguments(t *testing.T) {
	p := &fakeProxies{open: opened}
	s := newSession(t, &fakeRequests{}, func(o *Options) { o.InService, o.Proxies = true, p })
	s.init()
	item := `"item_id":"` + testItem + `"`
	for i, args := range []string{
		`{}`,
		`{"field_id":"k","host":"api.example.com"}`,
		`{` + item + `,"host":"api.example.com"}`,
		`{` + item + `,"field_id":"k"}`,
		`{"item_id":"x","field_id":"k","host":"api.example.com"}`,
		`{` + item + `,"field_id":"a b","host":"api.example.com"}`,
		`{` + item + `,"field_id":"k","host":"API.example.com"}`,
		`{` + item + `,"field_id":"k","host":"localhost"}`,
		`{` + item + `,"field_id":"k","host":"https://api.example.com"}`,
		`{` + item + `,"field_id":"k","host":"api.example.com/x"}`,
		`{` + item + `,"field_id":"k","host":null}`,
		`{` + item + `,"field_id":"k","host":"api.example.com","seconds":59}`,
		`{` + item + `,"field_id":"k","host":"api.example.com","seconds":3601}`,
		`{` + item + `,"field_id":"k","host":"api.example.com","seconds":60.5}`,
		`{` + item + `,"field_id":"k","host":"api.example.com","seconds":"60"}`,
		`{` + item + `,"field_id":"k","host":"api.example.com","seconds":null}`,
		`{` + item + `,"field_id":"k","host":"api.example.com","other":1}`,
		`{` + item + `,"field_id":"k","host":"api.example.com","host":"b.example.com"}`,
		`{` + item + `,"field_id":"k","host":"api.example.com","Host":"api.example.com"}`,
		`{` + item + `,"field_id":"k","host":"api.example.co\ud800"}`,
	} {
		if sc, isErr := s.toolCall(10+i, ToolOpenProxy, args); !isErr || sc["code"] != "bad_request" {
			t.Errorf("%s: %v (error %v)", args, sc, isErr)
		}
	}
	for i, args := range []string{`{}`, `{"base_url":null}`, `{"base_url":1}`, `{"base_url":"` + strings.Repeat("a", maxBaseURL+1) + `"}`,
		`{"base_url":"a","x":1}`, `{"base_url":"a","base_url":"b"}`} {
		if sc, isErr := s.toolCall(50+i, ToolCloseProxy, args); !isErr || sc["code"] != "bad_request" {
			t.Errorf("close %s: %v (error %v)", args, sc, isErr)
		}
	}
	if calls, closed := p.seen(); len(calls) != 0 || len(closed) != 0 {
		t.Errorf("Proxies asked: %v %v", calls, closed)
	}
	// The bounds themselves pass.
	for i, sec := range []string{"60", "3600"} {
		if sc, isErr := s.toolCall(70+i, ToolOpenProxy, `{`+item+`,"field_id":"k","host":"api.example.com","seconds":`+sec+`}`); isErr {
			t.Errorf("seconds %s: %v", sec, sc)
		}
	}
	if sc, isErr := s.toolCall(80, ToolCloseProxy, `{"base_url":"`+strings.Repeat("a", maxBaseURL)+`"}`); isErr {
		t.Errorf("close at the bound: %v", sc)
	}
}

// TestProxyCheckStatus: leash.check_status asks Proxies (after Runs); a
// proxy it keeps is answered by it (pending, open, or its error), and
// only an id it does not know goes to the request client.
func TestProxyCheckStatus(t *testing.T) {
	const kept, other = "01JB2Z6V9K3M4N5P6Q7R8S9XY0", "01JB2Z6V9K3M4N5P6Q7R8S9XY1"
	var answer func() (*ProxyOutcome, error)
	p := &fakeProxies{status: func(id string) (*ProxyOutcome, bool, error) {
		if id != kept {
			return nil, false, nil
		}
		o, err := answer()
		return o, true, err
	}}
	reqs := &fakeRequests{status: func(string) (*request.Outcome, error) {
		return &request.Outcome{Pending: true, RequestID: other, Text: request.TextInFlight}, nil
	}}
	s := newSession(t, reqs, func(o *Options) { o.InService, o.Proxies = true, p })
	s.init()
	args := func(id string) string { return `{"request_id":"` + id + `"}` }

	answer = func() (*ProxyOutcome, error) {
		return &ProxyOutcome{Pending: &RunPending{RequestID: kept, Waiting: true, Text: "anything"}}, nil
	}
	if sc, isErr := s.toolCall(20, ToolCheckStatus, args(kept)); isErr || sc["status"] != "pending" || sc["message"] != request.TextProxyPending {
		t.Errorf("pending: %v %v", sc, isErr)
	}
	answer = func() (*ProxyOutcome, error) { return opened(ProxyCall{Host: "api.example.com"}) }
	if sc, isErr := s.toolCall(21, ToolCheckStatus, args(kept)); isErr || sc["status"] != "ok" || sc["base_url"] != "http://127.0.0.1:5000/tok/" {
		t.Errorf("open: %v %v", sc, isErr)
	}
	answer = func() (*ProxyOutcome, error) {
		return nil, &request.Error{Code: CodeProxyNotFound, Text: TextProxyNotFound}
	}
	if sc, isErr := s.toolCall(22, ToolCheckStatus, args(kept)); !isErr || sc["code"] != CodeProxyNotFound {
		t.Errorf("ended: %v %v", sc, isErr)
	}
	if got := reqs.calls; len(got) != 0 {
		t.Errorf("the request client was asked for a kept proxy: %+v", got)
	}
	if sc, isErr := s.toolCall(24, ToolCheckStatus, args(other)); isErr || sc["status"] != "pending" || sc["message"] != request.TextInFlight {
		t.Errorf("other: %v %v", sc, isErr)
	}
	if got := reqs.calls; len(got) != 1 || got[0].reqID != other {
		t.Errorf("calls %+v", got)
	}
}
