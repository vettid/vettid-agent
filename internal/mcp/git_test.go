package mcp

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/leash/request"
)

type fakeGit struct {
	mu       sync.Mutex
	calls    []GitCall
	transfer func(GitCall) (*GitOutcome, error)
	// transferCtx, when set, is used instead of transfer, with the
	// call's context.
	transferCtx func(context.Context, GitCall) (*GitOutcome, error)
	status      func(string) (*GitOutcome, bool, error)
	dropped     []string
}

func (f *fakeGit) Discard(_ context.Context, ref string) {
	f.mu.Lock()
	f.dropped = append(f.dropped, ref)
	f.mu.Unlock()
}

func (f *fakeGit) droppedRefs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.dropped)
}

func (f *fakeGit) Transfer(ctx context.Context, c GitCall) (*GitOutcome, error) {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	if f.transferCtx != nil {
		return f.transferCtx(ctx, c)
	}
	return f.transfer(c)
}

func (f *fakeGit) Status(_ context.Context, id string) (*GitOutcome, bool, error) {
	if f.status == nil {
		return nil, false, nil
	}
	return f.status(id)
}

func (f *fakeGit) seen() []GitCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

const (
	gitID    = "0123456789abcdef0123456789abcdef01234567"
	gitRef   = "00112233445566778899aabbccddeeff"
	gitPush  = `{"item_id":"` + testItem + `","field_id":"token","op":"push","url":"https://git.example.com/o/r.git","branch":"agent/x","id":"` + gitID + `","bundle_ref":"` + gitRef + `"}`
	gitFetch = `{"item_id":"` + testItem + `","field_id":"token","op":"fetch","url":"https://git.example.com/o/r.git","branch":"main","have":["` + gitID + `"]}`
)

func pushed(c GitCall) (*GitOutcome, error) {
	return &GitOutcome{Answer: &GitAnswer{Op: c.Op, OK: true, Pushed: c.ID}}, nil
}

// TestGitNotListed: outside the service, and in it without GitTransfers
// (transfers off, the default), the tool is not listed, a call is an
// unknown tool, and nothing is asked of the vault.
func TestGitNotListed(t *testing.T) {
	for _, inService := range []bool{false, true} {
		f := &fakeRequests{}
		s := newSession(t, f, func(o *Options) { o.InService = inService })
		s.init()
		names, _ := listTools(t, s)
		if slices.Contains(names, ToolGitTransfer) {
			t.Fatalf("in service %v: tools %v", inService, names)
		}
		s.send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"` + ToolGitTransfer + `","arguments":` + gitPush + `}}`)
		raw := string(s.recvRaw())
		if inService && !strings.Contains(raw, `"unknown tool"`) || !inService && !strings.Contains(raw, "separate_account_required") && !strings.Contains(raw, `"unknown tool"`) {
			t.Errorf("in service %v: %s", inService, raw)
		}
		if seen := f.seen(); len(seen) != 0 {
			t.Errorf("sent to the vault: %v", seen)
		}
	}
}

// TestGitInTheService: with GitTransfers the tool is listed after the
// proxy tools; a push and a fetch reach it with their arguments
// (timeout 600 when absent); the answer is the spec's shape, with no
// status member; a refusal is ok false with its error and reason;
// pending and errors as other tools'.
func TestGitInTheService(t *testing.T) {
	g := &fakeGit{transfer: pushed}
	s := newSession(t, &fakeRequests{}, func(o *Options) { o.InService, o.GitTransfers = true, g })
	s.init()
	names, _ := listTools(t, s)
	want := []string{ToolListAvailable, ToolExecuteAction, ToolGitTransfer, ToolRequestSecret, ToolCheckStatus, ToolConnectionInfo}
	if !slices.Equal(names, want) {
		t.Fatalf("tools %v, want %v", names, want)
	}
	sc, isErr := s.toolCall(10, ToolGitTransfer, gitPush)
	if isErr || sc["op"] != "push" || sc["ok"] != true || sc["pushed"] != gitID || len(sc) != 3 {
		t.Fatalf("push: %v (error %v)", sc, isErr)
	}
	g.transfer = func(c GitCall) (*GitOutcome, error) {
		return &GitOutcome{Answer: &GitAnswer{Op: "fetch", OK: true, UpToDate: true, Tip: gitID}}, nil
	}
	if sc, isErr := s.toolCall(11, ToolGitTransfer, gitFetch); isErr || sc["up_to_date"] != true || sc["tip"] != gitID || len(sc) != 4 {
		t.Errorf("fetch: %v (error %v)", sc, isErr)
	}
	calls := g.seen()
	wantCalls := []GitCall{
		{ItemID: testItem, FieldID: "token", Op: "push", URL: "https://git.example.com/o/r.git", Branch: "agent/x", ID: gitID, BundleRef: gitRef, Seconds: 600},
		{ItemID: testItem, FieldID: "token", Op: "fetch", URL: "https://git.example.com/o/r.git", Branch: "main", Have: []string{gitID}, Seconds: 600},
	}
	if len(calls) != 2 || !equalCall(calls[0], wantCalls[0]) || !equalCall(calls[1], wantCalls[1]) {
		t.Errorf("calls %+v, want %+v", calls, wantCalls)
	}
	g.transfer = func(c GitCall) (*GitOutcome, error) {
		return &GitOutcome{Answer: &GitAnswer{Op: "push", Error: "maybe_pushed", Reason: "the time limit passed"}}, nil
	}
	if sc, isErr := s.toolCall(12, ToolGitTransfer, gitPush); isErr || sc["ok"] != false || sc["error"] != "maybe_pushed" ||
		sc["reason"] != "the time limit passed" {
		t.Errorf("maybe_pushed: %v (error %v)", sc, isErr)
	}
	g.transfer = func(GitCall) (*GitOutcome, error) {
		return &GitOutcome{Pending: &RunPending{RequestID: "01JB2Z6V9K3M4N5P6Q7R8S9XYZ", Waiting: true, Text: "Asked."}}, nil
	}
	if sc, isErr := s.toolCall(13, ToolGitTransfer, gitPush); isErr || sc["status"] != "pending" || sc["request_id"] != "01JB2Z6V9K3M4N5P6Q7R8S9XYZ" {
		t.Errorf("pending: %v (error %v)", sc, isErr)
	}
	g.transfer = func(GitCall) (*GitOutcome, error) { return nil, &request.Error{Code: "denied", Text: "Declined."} }
	if sc, isErr := s.toolCall(14, ToolGitTransfer, gitPush); !isErr || sc["code"] != "denied" {
		t.Errorf("denied: %v (error %v)", sc, isErr)
	}
	for i, o := range []*GitOutcome{nil, {}, {Pending: &RunPending{}, Answer: &GitAnswer{}}} {
		g.transfer = func(GitCall) (*GitOutcome, error) { return o, nil }
		if sc, isErr := s.toolCall(20+i, ToolGitTransfer, gitPush); !isErr || sc["code"] != "internal_error" {
			t.Errorf("outcome %+v: %v", o, sc)
		}
	}

	// check_status reaches a transfer GitTransfers kept.
	g.status = func(id string) (*GitOutcome, bool, error) {
		return &GitOutcome{Answer: &GitAnswer{Op: "push", OK: true, Pushed: gitID}}, id == "01JB2Z6V9K3M4N5P6Q7R8S9XYZ", nil
	}
	if sc, isErr := s.toolCall(30, ToolCheckStatus, `{"request_id":"01JB2Z6V9K3M4N5P6Q7R8S9XYZ"}`); isErr || sc["pushed"] != gitID {
		t.Errorf("check_status: %v (error %v)", sc, isErr)
	}
}

// TestGitBadArguments: each rule refuses with bad_request before
// GitTransfers is asked; the form rules name themselves.
func TestGitBadArguments(t *testing.T) {
	g := &fakeGit{transfer: pushed}
	s := newSession(t, &fakeRequests{}, func(o *Options) { o.InService, o.GitTransfers = true, g })
	s.init()
	base := func(op, extra string) string {
		return `{"item_id":"` + testItem + `","field_id":"token","op":"` + op + `","url":"https://git.example.com/r","branch":"main"` + extra + `}`
	}
	push := `,"id":"` + gitID + `","bundle_ref":"` + gitRef + `"`
	if s, _ := s.toolCall(1, ToolGitTransfer, base("push", push)); s["ok"] != true {
		t.Fatalf("the base push: %v", s)
	}
	n := len(g.seen())
	for i, c := range []struct{ name, args, rule string }{
		{"http", strings.Replace(base("fetch", ""), "https://", "http://", 1), "https"},
		{"user in URL", strings.Replace(base("fetch", ""), "https://", "https://u@", 1), "user"},
		{"query", strings.Replace(base("fetch", ""), "/r\"", "/r?x\"", 1), "query"},
		{"trailing /", strings.Replace(base("fetch", ""), "/r\"", "/r/\"", 1), "trailing"},
		{"bad branch", strings.Replace(base("fetch", ""), `"main"`, `"a..b"`, 1), ".."},
		{"refs/heads", strings.Replace(base("fetch", ""), `"main"`, `"x.lock"`, 1), ".lock"},
		{"op", base("pull", ""), "op"},
		{"push without id", base("push", `,"bundle_ref":"`+gitRef+`"`), "id and bundle"},
		{"push without bundle", base("push", `,"id":"`+gitID+`"`), "id and bundle"},
		{"push with have", base("push", push+`,"have":[]`), "have"},
		{"fetch with id", base("fetch", `,"id":"`+gitID+`"`), "push only"},
		{"fetch with bundle", base("fetch", `,"bundle":"C:\\b"`), "push only"},
		{"upper-case id", base("push", strings.Replace(push, gitID, strings.ToUpper(gitID), 1)), "hex"},
		{"short id", base("push", strings.Replace(push, gitID, gitID[:39], 1)), "hex"},
		{"relative bundle", base("push", `,"id":"`+gitID+`","bundle":"x.bundle"`), "stub"},
		{"unclean bundle", base("push", `,"id":"`+gitID+`","bundle":"C:\\b\\..\\x.bundle"`), "stub"},
		{"a path past the stub", base("push", `,"id":"`+gitID+`","bundle":"C:\\b\\x.bundle"`), "stub"},
		{"a path and a ref", base("push", push+`,"bundle":"C:\\b\\x.bundle"`), "stub"},
		{"a bad ref", base("push", `,"id":"`+gitID+`","bundle_ref":"ABC"`), "reference"},
		{"fetch with a ref", base("fetch", `,"bundle_ref":"`+gitRef+`"`), "push only"},
		{"17 haves", base("fetch", `,"have":[`+strings.TrimSuffix(strings.Repeat(`"`+gitID+`",`, 17), ",")+`]`), "16"},
		{"a have twice", base("fetch", `,"have":["`+gitID+`","`+gitID+`"]`), "once"},
		{"a bad have", base("fetch", `,"have":["HEAD"]`), "hex"},
		{"timeout 0", base("fetch", `,"timeout_seconds":0`), "600"},
		{"timeout 601", base("fetch", `,"timeout_seconds":601`), "600"},
		{"unknown member", base("fetch", `,"path":"x"`), ""},
		{"null url", strings.Replace(base("fetch", ""), `"https://git.example.com/r"`, "null", 1), ""},
		{"bad item", strings.Replace(base("fetch", ""), testItem, "x", 1), ""},
	} {
		sc, isErr := s.toolCall(10+i, ToolGitTransfer, c.args)
		msg, _ := sc["message"].(string)
		if !isErr || sc["code"] != "bad_request" || !strings.Contains(msg, c.rule) {
			t.Errorf("%s: %v (error %v)", c.name, sc, isErr)
		}
	}
	if got := len(g.seen()); got != n {
		t.Errorf("GitTransfers was asked %d more times", got-n)
	}
}

func equalCall(a, b GitCall) bool {
	return a.ItemID == b.ItemID && a.FieldID == b.FieldID && a.Op == b.Op && a.URL == b.URL && a.Branch == b.Branch &&
		a.ID == b.ID && a.BundleRef == b.BundleRef && slices.Equal(a.Have, b.Have) && a.Seconds == b.Seconds
}

// TestGitRefusedDropsBundle: a push refused before GitTransfers is asked
// (its form, the rate limit, the calls in flight) drops the bundle it
// named at once; a call that reaches Transfer, or another tool, doesn't.
func TestGitRefusedDropsBundle(t *testing.T) {
	block := make(chan struct{})
	g := &fakeGit{transfer: func(c GitCall) (*GitOutcome, error) {
		if c.Op == "fetch" {
			<-block
		}
		return pushed(c)
	}}
	s := newSession(t, &fakeRequests{}, func(o *Options) {
		o.InService, o.GitTransfers = true, g
		// 4 calls, MaxInFlight fetches and 1 refused beyond them; the
		// next is over the rate.
		o.Burst, o.Rate = MaxInFlight+5, 0.001
	})
	released := false
	t.Cleanup(func() {
		if !released {
			close(block)
		}
	})
	s.init()
	// Reached Transfer: nothing dropped here.
	if sc, isErr := s.toolCall(1, ToolGitTransfer, gitPush); isErr || sc["ok"] != true {
		t.Fatalf("a good push: %v", sc)
	}
	// Its form: refused, its bundle dropped.
	bad := strings.Replace(gitPush, `"agent/x"`, `"a..b"`, 1)
	if sc, isErr := s.toolCall(2, ToolGitTransfer, bad); !isErr || sc["code"] != "bad_request" {
		t.Fatalf("a bad push: %v", sc)
	}
	// Another tool, and a reference not in its form: nothing.
	s.toolCall(3, ToolConnectionInfo, `{"bundle_ref":"`+gitRef+`"}`)
	s.toolCall(4, ToolGitTransfer, strings.Replace(bad, gitRef, "ABC", 1))
	if got := g.droppedRefs(); !slices.Equal(got, []string{gitRef}) {
		t.Fatalf("after the form refusal: %v", got)
	}
	// The calls in flight: MaxInFlight fetches wait in Transfer.
	for i := 0; i < MaxInFlight; i++ {
		s.send(`{"jsonrpc":"2.0","id":` + itoa(100+i) + `,"method":"tools/call","params":{"name":"` + ToolGitTransfer + `","arguments":` + gitFetch + `}}`)
	}
	for deadline := time.Now().Add(5 * time.Second); len(g.seen()) < MaxInFlight+1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d calls in flight", len(g.seen())-1)
		}
	}
	other := "ffeeddccbbaa99887766554433221100"
	s.send(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"` + ToolGitTransfer + `","arguments":` + strings.Replace(gitPush, gitRef, other, 1) + `}}`)
	if raw := s.recvRaw(); !bytes.Contains(raw, []byte(`rate_limited_local`)) {
		t.Fatalf("beyond the calls in flight: %s", raw)
	}
	if got := g.droppedRefs(); !slices.Equal(got, []string{gitRef, other}) {
		t.Fatalf("after the calls in flight: %v", got)
	}
	close(block)
	released = true
	for i := 0; i < MaxInFlight; i++ {
		s.recvRaw()
	}
	// The rate limit: the burst is spent.
	third := "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"
	if sc, isErr := s.toolCall(10, ToolGitTransfer, strings.Replace(gitPush, gitRef, third, 1)); !isErr || sc["code"] != "rate_limited_local" {
		t.Fatalf("over the rate: %v", sc)
	}
	if got := g.droppedRefs(); !slices.Equal(got, []string{gitRef, other, third}) {
		t.Fatalf("after the rate limit: %v", got)
	}
	// Another tool refused for the rate, with a bundle_ref member: nothing.
	if sc, isErr := s.toolCall(11, ToolConnectionInfo, `{"bundle_ref":"`+gitRef+`"}`); !isErr || sc["code"] != "rate_limited_local" {
		t.Fatalf("another tool over the rate: %v", sc)
	}
	if got := g.droppedRefs(); len(got) != 3 {
		t.Fatalf("after another tool's refusal: %v", got)
	}
}
