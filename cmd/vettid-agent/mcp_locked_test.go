package main

import (
	"context"
	"io"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/vettid/vettid-agent/internal/leash/request"
)

// TestMCPLockedVault (AGENT-PLAN §4.4, R33 AC7): the vault is locked
// while the connector has a live access session. A tool call gets no
// sign from it by the answer deadline and answers vault_unreachable with
// the §11 text and its request_id; the request stays in flight.
// leash.connection_info then shows the session as unknown, not active.
// At the unlock the vault reads the request and answers it, and
// leash.check_status collects the answer; the next tool call checks the
// session with vault.status and it is active again. These are the same
// on every platform (CI runs them on all three).
func TestMCPLockedVault(t *testing.T) {
	v := newVault(t)
	dir := pairedDir(t, v)
	fakeAgentVault(t, v)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	withTestMCP(t, v, inR)
	mcpRequestOptions = func(o *request.Options) { o.Wait = 2 * time.Second }
	t.Cleanup(func() { mcpRequestOptions = nil })
	var errOut syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"mcp", "--state-dir", dir}, outW, &errOut)
		outW.Close()
	}()
	client := sdk.NewClient(&sdk.Implementation{Name: "vettid-agent-test", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cs, err := client.Connect(ctx, &sdk.IOTransport{Reader: outR, Writer: inW}, nil)
	if err != nil {
		t.Fatalf("connect: %v (stderr %s)", err, errOut.String())
	}
	defer func() {
		_ = cs.Close()
		inW.Close()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Error("mcp did not exit")
		}
	}()
	info := func() map[string]any {
		sc, isErr := callTool(t, cs, "leash.connection_info", nil)
		if isErr {
			t.Fatalf("connection_info: %v", sc)
		}
		return sc
	}

	if sc, isErr := callTool(t, cs, "leash.list_available", nil); isErr {
		t.Fatalf("list_available: %v (stderr %s)", sc, errOut.String())
	}
	if sc := info(); sc["access_session"] != "active" || sc["access_session_until"] == nil {
		t.Fatalf("before the lock: %v", sc)
	}

	v.SetLocked(true)
	// What the vault sent before it locked is collected first: that is
	// contact, and a request sent before it arrives is not in silence.
	for end := time.Now().Add(5 * time.Second); v.Pending() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the mailbox did not drain")
		}
	}
	// ... and its contact is recorded once its batch is saved: wait until
	// last_contact has stayed put for half a second.
	for end, last, since := time.Now().Add(10*time.Second), info()["last_contact"], time.Now(); time.Since(since) < 500*time.Millisecond; time.Sleep(20 * time.Millisecond) {
		if lc := info()["last_contact"]; lc != last {
			last, since = lc, time.Now()
		}
		if time.Now().After(end) {
			t.Fatal("last_contact kept moving")
		}
	}
	start := time.Now()
	sc, isErr := callTool(t, cs, "leash.list_available", nil)
	took := time.Since(start)
	reqID, _ := sc["request_id"].(string)
	if !isErr || sc["code"] != "vault_unreachable" || reqID == "" ||
		sc["message"] != "Your vault did not answer. It may be locked; unlock it on your phone." {
		t.Fatalf("list_available while locked: %v", sc)
	}
	if took < 2*time.Second || took > 10*time.Second {
		t.Errorf("answered after %v, want the 2 s wait", took)
	}
	sc = info()
	for end := time.Now().Add(5 * time.Second); sc["access_session"] != "unknown" && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		sc = info()
	}
	if sc["access_session"] != "unknown" || sc["access_session_until"] != nil || sc["grants_confirmed"] != false {
		t.Fatalf("connection_info while locked: %v", sc)
	}
	if sc, isErr := callTool(t, cs, "leash.check_status", map[string]any{"request_id": reqID}); !isErr ||
		sc["code"] != "vault_unreachable" || sc["request_id"] != reqID {
		t.Fatalf("check_status while locked: %v", sc)
	}

	statuses := func() (n, asks int) {
		for _, typ := range v.Received() {
			switch typ {
			case "vault.status":
				n++
			case "device.session.request":
				asks++
			}
		}
		return n, asks
	}
	before, _ := statuses()
	v.SetLocked(false)
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		sc, isErr = callTool(t, cs, "leash.check_status", map[string]any{"request_id": reqID})
		if sc["code"] != "vault_unreachable" && sc["status"] != "pending" {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("no answer after the unlock: %v", sc)
		}
	}
	if items, _ := sc["items"].([]any); isErr || len(items) != 1 {
		t.Fatalf("check_status after the unlock: %v", sc)
	}
	if sc, isErr := callTool(t, cs, "leash.list_available", nil); isErr {
		t.Fatalf("list_available after the unlock: %v", sc)
	}
	if sc := info(); sc["access_session"] != "active" {
		t.Fatalf("after the unlock: %v", sc)
	}
	// The session was checked with vault.status, and nothing asked the
	// phone for access.
	if n, asks := statuses(); n <= before || asks != 0 {
		t.Errorf("vault.status %d (before the unlock %d), device.session.request %d", n, before, asks)
	}
}
