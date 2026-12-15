//go:build windows && runtest

package main

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

func init() { e2eTaskHold = realTaskHold }

// realTaskHold: with both run accounts' deny entries removed, a real run
// is refused and the service holds runs; the hold is kept in its store,
// so a restart of the service still holds them (AGENT-SEPARATE-ACCOUNT
// §3). The upgrade that follows ends it.
func realTaskHold(t *testing.T, s *mgr.Service, n string, sids map[int]*windows.SID) {
	for _, sid := range sids {
		if err := taskdeny.Remove(sid); err != nil {
			t.Fatal(err)
		}
	}
	start := func() {
		t.Helper()
		if st, err := s.Query(); err == nil && st.State == svc.Running {
			return
		}
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		waitRunning(t, s)
	}
	start()
	text, code, err := testRunErr(n, channel.TestRunRequest{Program: `C:\Windows\System32\cmd.exe`, Args: []string{"/d", "/c", "exit 0"}})
	if err != nil || !strings.Contains(text, "not denied scheduled tasks") {
		t.Fatalf("a run with the entries removed: exit %d, %v: %s", code, err, text)
	}
	held := func(when string) {
		t.Helper()
		rc, sout, serr := runAs(t, nil, "status", "--name", n)
		for _, want := range []string{"Run slot 1: out of use: runs are held: a run was refused", "Run slot 2: out of use: runs are held: a run was refused"} {
			if !strings.Contains(sout, want) {
				t.Errorf("status %s lacks %q: exit %d\nstdout %s\nstderr %s", when, want, rc, sout, serr)
			}
		}
	}
	// Kept across a restart.
	stopService(t, s)
	start()
	held("after a restart")
	stopService(t, s)
}
