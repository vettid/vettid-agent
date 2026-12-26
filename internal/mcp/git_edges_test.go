package mcp

import (
	"slices"
	"strings"
	"testing"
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
