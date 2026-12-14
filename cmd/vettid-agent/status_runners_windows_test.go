//go:build windows

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

type runnerAnswer struct {
	found    bool
	problems []string
	err      error
}

// The elevated status names a run account that is not as installed or
// can't be read back, with exit status 1; a missing one is left to the
// sweep; not elevated, nothing is read.
func TestStatusRunnerAccounts(t *testing.T) {
	old := runnerAccount
	t.Cleanup(func() { runnerAccount = old })
	answers := map[int]runnerAnswer{}
	runnerAccount = func(n string, slot int) (string, bool, []string, error) {
		if n != "work" {
			t.Errorf("asked about %s", n)
		}
		a := answers[slot]
		return "vtdr-0000aaaa-" + string(rune('0'+slot)), a.found, a.problems, a.err
	}
	check := func(elevated bool) (int, string, string) {
		var out, errOut bytes.Buffer
		rc := statusRunnerAccounts("work", elevated, &out, &errOut)
		return rc, out.String(), errOut.String()
	}
	answers[1], answers[2] = runnerAnswer{found: true}, runnerAnswer{found: true}
	if rc, out, errOut := check(true); rc != 0 || out != "" || errOut != "" {
		t.Errorf("as installed: %d %q %q", rc, out, errOut)
	}
	answers[2] = runnerAnswer{found: true, problems: []string{"it is shown on the sign-in screen", "its account rights are [a], not [b]"}}
	rc, out, _ := check(true)
	if want := "Run account vtdr-0000aaaa-2 (slot 2) is not as installed: it is shown on the sign-in screen; its account rights are [a], not [b].\n"; rc != 1 || out != want {
		t.Errorf("not as installed: %d %q", rc, out)
	}
	if rc, out, errOut := check(false); rc != 0 || out != "" || errOut != "" {
		t.Errorf("not elevated: %d %q %q", rc, out, errOut)
	}
	answers[2] = runnerAnswer{}
	if rc, out, _ := check(true); rc != 0 || out != "" {
		t.Errorf("missing: %d %q", rc, out)
	}
	answers[1] = runnerAnswer{found: true, err: errors.New("access denied")}
	if rc, _, errOut := check(true); rc != 1 || !strings.Contains(errOut, "the run account vtdr-0000aaaa-1 (slot 1) could not be read back: access denied") {
		t.Errorf("unreadable: %d %q", rc, errOut)
	}
}
