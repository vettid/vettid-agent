package mcp

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestGitNotOutsideTheService: GitTransfers given to a server that is
// not in the service (the plain connector) don't make the tool appear:
// it is not listed, a call is not run, and nothing reaches GitTransfers
// or the vault.
func TestGitNotOutsideTheService(t *testing.T) {
	f := &fakeRequests{}
	g := &fakeGit{transfer: pushed}
	s := newSession(t, f, func(o *Options) { o.InService, o.GitTransfers = false, g })
	s.init()
	names, _ := listTools(t, s)
	if slices.Contains(names, ToolGitTransfer) {
		t.Fatalf("tools %v", names)
	}
	s.send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"` + ToolGitTransfer + `","arguments":` + gitPush + `}}`)
	if raw := string(s.recvRaw()); !strings.Contains(raw, "separate_account_required") && !strings.Contains(raw, `"unknown tool"`) {
		t.Fatalf("a call: %s", raw)
	}
	g.mu.Lock()
	calls := len(g.calls)
	g.mu.Unlock()
	if calls != 0 {
		t.Fatalf("GitTransfers called %d times", calls)
	}
	if seen := f.seen(); len(seen) != 0 {
		t.Fatalf("sent to the vault: %v", seen)
	}
}

// A push refused because its id is in progress drops the bundle it
// named, and so does one canceled while it runs (once it returns); the
// call in progress keeps its own. The call in progress returns only
// when its own context ends (the cancel itself, not the cancel line's
// being read), or after a time limit.
func TestGitDuplicateAndCanceledDropBundle(t *testing.T) {
	entered := make(chan struct{}, 4)
	g := &fakeGit{transferCtx: func(ctx context.Context, c GitCall) (*GitOutcome, error) {
		entered <- struct{}{}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Second):
			return pushed(c)
		}
	}}
	s := newSession(t, &fakeRequests{}, func(o *Options) { o.InService, o.GitTransfers = true, g })
	// Run before the session's own cleanup: an answer nobody reads
	// fails its write rather than holding the session's end.
	t.Cleanup(func() { s.outW.Close() })
	s.init()
	s.send(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + ToolGitTransfer + `","arguments":` + gitPush + `}}`)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the call did not reach Transfer")
	}
	other := "ffeeddccbbaa99887766554433221100"
	s.send(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + ToolGitTransfer + `","arguments":` + strings.Replace(gitPush, gitRef, other, 1) + `}}`)
	if raw := s.recvRaw(); !bytes.Contains(raw, []byte("in progress")) {
		t.Fatalf("the same id again: %s", raw)
	}
	if got := g.droppedRefs(); !slices.Equal(got, []string{other}) {
		t.Fatalf("after the refused duplicate: %v", got)
	}
	s.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`)
	for deadline := time.Now().Add(5 * time.Second); len(g.droppedRefs()) < 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("after the cancel: %v", g.droppedRefs())
		}
	}
	if got := g.droppedRefs(); !slices.Equal(got, []string{other, gitRef}) {
		t.Fatalf("after the cancel: %v", got)
	}
}

// dropBundle drops nothing where transfers don't run: outside the
// service, or in it without GitTransfers, a git_transfer refusal touches
// no upload, whatever GitTransfers is given.
func TestDropBundleOnlyWhereGitRuns(t *testing.T) {
	args := []byte(gitPush)
	for _, tc := range []struct {
		inService, withGit bool
		drops              bool
	}{
		{false, true, false},
		{true, false, false},
		{true, true, true},
	} {
		g := &fakeGit{transfer: pushed}
		o := Options{InService: tc.inService}
		if tc.withGit {
			o.GitTransfers = g
		}
		s := New(o)
		gitTool := &tool{def: toolDef{Name: ToolGitTransfer}}
		s.dropBundle(t.Context(), gitTool, args)
		if got := len(g.droppedRefs()) == 1; got != tc.drops {
			t.Errorf("in service %v, with GitTransfers %v: dropped %v", tc.inService, tc.withGit, g.droppedRefs())
		}
	}
}
