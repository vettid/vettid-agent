//go:build linux && runtest

package main

// Root tests of the hidden-path check made once more just before a run's
// program starts (AGENT-LINUX-CHECKER §8): the real helper unit, with the
// runtest seams of the run helper (see hidden_runtest_linux.go) that point
// its guard at a tree of the test's own, silence the watches' events so that
// only this last check can find what shows through, and hold the run after
// the connector's go. Run as root with VETTID_TEST_LINUX_ROOT=1.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// lastCheckHelper is a helper whose guard watches a tree of the test's own,
// with its nodes made, and whose unit has the seams given.
func lastCheckHelper(t *testing.T, seams ...string) (*hEnv, string) {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	tree := "/run/vtlc-" + randHex(t, 4)
	sys := filepath.Join(tree, "systemd")
	if err := os.MkdirAll(filepath.Join(sys, "inaccessible/dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tree) })
	bindHidden(t, filepath.Join(sys, "inaccessible/sock"), "io.systemd")
	env := "Environment=VETTID_TEST_HIDDEN=" + strings.Join(append([]string{"tree=" + tree, "noevents"}, seams...), ",")
	h := setupHelperWith(t, func(lines []string) []string {
		var out []string
		for _, l := range lines {
			out = append(out, l)
			if l == "[Service]" {
				out = append(out, env)
			}
		}
		return out
	})
	return h, sys
}

// Something that shows through between the connector's go and the program's
// start, found by the last check alone: the run ends with hidden_path and no
// `started`, its launcher is gone, and the helper exits 0 having latched.
func TestRootRunHelperHiddenLastCheckFindsANewSocket(t *testing.T) {
	gate := "/run/vettid-policycheck/vtlc-gate-" + randHex(t, 4)
	h, sys := lastCheckHelper(t, "gate="+gate)
	t.Cleanup(func() { os.Remove(gate + ".at"); os.Remove(gate + ".go") })
	done := make(chan []outcome, 1)
	go func() { done <- h.connector("steps", "VT_STEPS=whoami") }()
	waitFor(t, "the run to wait before its last check", 30*time.Second, func() bool {
		_, err := os.Lstat(gate + ".at")
		return err == nil
	})
	if n := h.runProcs(); n == 0 {
		t.Errorf("no launcher while the run waits")
	}
	bindHidden(t, filepath.Join(sys, "vt-"+randHex(t, 3)+".sock"), "io.systemd.Manager")
	if err := os.WriteFile(gate+".go", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var res []outcome
	select {
	case res = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the run did not end")
	}
	if len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, "showed through") {
		t.Fatalf("the run: %+v", res)
	}
	waitFor(t, "the run's processes to be gone", 20*time.Second, func() bool { return h.runProcs() == 0 })
	h.helperExitedClean(t)
}

// A last check that is not whole (the guard's lock is held past its bound)
// refuses the run as not checked, with no latch: the member sees the budget
// text, not hidden_path.
func TestRootRunHelperHiddenLastCheckNotWholeRefusesWithoutLatch(t *testing.T) {
	h, _ := lastCheckHelper(t, "holdlast=2500")
	res := h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, "could not finish checking") {
		t.Fatalf("the run: %+v", res)
	}
	if strings.Contains(res[0].Err, "showed through") {
		t.Errorf("a latch: %q", res[0].Err)
	}
	if n := h.runProcs(); n != 0 {
		t.Errorf("%d processes left", n)
	}
}
