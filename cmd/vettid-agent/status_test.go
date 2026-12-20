package main

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/protect"
	"github.com/vettid/vettid-agent/internal/state"
)

func withTestStatus(t *testing.T) {
	statusResolve = func(string) state.Protector { return cmdTestProtector{} }
	t.Cleanup(func() { statusResolve = nil })
}

// TestStatusPaired: status shows the pairing without secrets.
func TestStatusPaired(t *testing.T) {
	v := newVault(t)
	dir := pairedDir(t, v)
	withTestStatus(t)
	var out, errOut bytes.Buffer
	if rc := run([]string{"status", "--state-dir", dir}, &out, &errOut); rc != 0 {
		t.Fatalf("exit %d: %s", rc, errOut.String())
	}
	o := out.String()
	for _, w := range []string{"Paired: yes", "Access session: not known yet", `Paired: yes, as "Agent`, "Read without taking the state directory's lock"} {
		if !strings.Contains(o, w) {
			t.Errorf("lacks %q:\n%s", w, o)
		}
	}
	for _, secret := range []string{"seed", "token", "v4.public", "sessions"} {
		if strings.Contains(strings.ToLower(o), secret) {
			t.Errorf("output mentions %q:\n%s", secret, o)
		}
	}
}

// TestStatusWhileMCPRuns: status reads the state while `mcp` holds the
// lock, and `mcp` keeps it (a second mcp is still refused).
func TestStatusWhileMCPRuns(t *testing.T) {
	v := newVault(t)
	dir := pairedDir(t, v)
	pr, pw := io.Pipe()
	withTestMCP(t, v, pr)
	withTestStatus(t)
	done := make(chan int, 1)
	go func() { done <- run([]string{"mcp", "--state-dir", dir}, &bytes.Buffer{}, &bytes.Buffer{}) }()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(strings.Join(v.Received(), ","), "vault.status") {
		if time.Now().After(deadline) {
			t.Fatal("mcp did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var out, errOut bytes.Buffer
	if rc := run([]string{"status", "--state-dir", dir}, &out, &errOut); rc != 0 || !strings.Contains(out.String(), "Paired: yes") {
		t.Fatalf("status: %d %s %s", rc, out.String(), errOut.String())
	}
	if _, err := state.Open(dir); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("the lock was lost: %v", err)
	}
	pw.Close()
	if rc := <-done; rc != 0 {
		t.Errorf("mcp exit %d", rc)
	}
}

func TestStatusNotPaired(t *testing.T) {
	var out, errOut bytes.Buffer
	dir := filepath.Join(t.TempDir(), "absent")
	if rc := run([]string{"status", "--state-dir", dir}, &out, &errOut); rc != 0 || !strings.Contains(out.String(), "Not paired") {
		t.Errorf("exit %d: %s %s", rc, out.String(), errOut.String())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("status created the directory")
	}
	if rc := run([]string{"status"}, &out, &errOut); rc != 2 {
		t.Errorf("no --state-dir: %d", rc)
	}
}

// TestStatusSanitizes: stored strings (name, device id, vault id) are
// shown without control or format characters.
func TestStatusSanitizes(t *testing.T) {
	withTestStatus(t)
	dir := filepath.Join(t.TempDir(), "state")
	s, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	dev := `{"role":"agent","name":"evil\u001b[2J\nPaired: forged","device_id":"d\u202eevil","vault_id":"v\r\u200bx"}`
	rec := `{"v":1,"phase":"paired","device":` + dev + `,"access":{"state":"none"}}`
	if err := s.Create(cmdTestProtector{}, []byte(rec)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	var out, errOut bytes.Buffer
	if rc := run([]string{"status", "--state-dir", dir}, &out, &errOut); rc != 0 {
		t.Fatalf("exit %d: %s", rc, errOut.String())
	}
	o := out.String()
	if strings.ContainsAny(o, "\x1b\r\u202e\u200b") || strings.Count(o, "\nPaired:") != 1 {
		t.Errorf("unsanitized output:\n%q", o)
	}
	if !strings.Contains(o, `"evil[2JPaired: forged"`) {
		t.Errorf("name not shown cleaned:\n%s", o)
	}
}

// TestStatusDPAPINotices: for keys protected by DPAPI, status shows how
// far the account's DPAPI keys reach (owner decision, 2026-10-18); for
// another protector it does not ask.
func TestStatusDPAPINotices(t *testing.T) {
	asked := 0
	statusDPAPINotices = func() []string { asked++; return []string{protect.TextDPAPIDomain, protect.TextDPAPIRoaming} }
	t.Cleanup(func() { statusDPAPINotices = protect.DPAPINotices })
	rec := &pairing.Record{Phase: pairing.PhasePaired, Device: []byte(`{"name":"a","device_id":"d","vault_id":"v"}`)}
	now := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)

	var out bytes.Buffer
	writeStatus(&out, "dir", &state.View{Protector: protect.DPAPIName, CreatedAt: now}, rec, now)
	want := "Keys: protected by Windows DPAPI for this user, bound to this computer\n  " + protect.TextDPAPIDomain + "\n  " + protect.TextDPAPIRoaming + "\n"
	if !strings.Contains(out.String(), want) || asked != 1 {
		t.Errorf("dpapi:\n%s", out.String())
	}

	out.Reset()
	writeStatus(&out, "dir", &state.View{Protector: "tpm", CreatedAt: now}, rec, now)
	if strings.Contains(out.String(), protect.TextDPAPIDomain) || asked != 1 {
		t.Errorf("tpm:\n%s", out.String())
	}
}

// Status says runs and proxies are off for the connector in the agent's
// account only: the service's status (writeStatusView with runsOff
// false) has its own lines for runs, which work there.
func TestStatusRunsOffOnlyInAgentAccount(t *testing.T) {
	rec := &pairing.Record{Phase: pairing.PhasePaired, Device: []byte(`{"name":"a","device_id":"d","vault_id":"v"}`)}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	view := &state.View{Protector: "tpm", CreatedAt: now}
	const lock = "Read without taking the state directory's lock"

	var out bytes.Buffer
	writeStatus(&out, "dir", view, rec, now)
	if o := out.String(); !strings.Contains(o, mcp.TextRunsOff+"\n"+lock) {
		t.Errorf("agent's account:\n%s", o)
	}

	out.Reset()
	writeStatusView(&out, "dir", view, rec, now, "", false)
	if o := out.String(); strings.Contains(o, "Runs and proxies are off") || !strings.Contains(o, "Paired: yes") || !strings.Contains(o, lock) {
		t.Errorf("service:\n%s", o)
	}
}

// The service's status of a paired pairing (serviceHost.status) does not
// say runs and proxies are off; its slot lines say what runs do.
func TestServiceStatusPairedNoRunsOff(t *testing.T) {
	v := newVault(t)
	dir := pairedDir(t, v)
	h := &serviceHost{Dir: dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		resolve:   func(string) state.Protector { return cmdTestProtector{} },
		SlotLines: func() []string { return []string{"Run slot 1: free."} }}
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		h.status(server, false)
	}()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	if err := channel.SendRequest(client, channel.Request{}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code, err := channel.Relay(client, &out)
	o := out.String()
	if err != nil || code != 0 || !strings.Contains(o, "Paired: yes") || !strings.Contains(o, "Run slot 1: free.") ||
		strings.Contains(o, "Runs and proxies are off") {
		t.Errorf("status: %d %v\n%s", code, err, o)
	}
}
