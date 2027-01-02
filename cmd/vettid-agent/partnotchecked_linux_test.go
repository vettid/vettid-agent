//go:build linux

package main

import (
	"testing"

	"github.com/vettid/vettid-agent/internal/runhelper"
)

// The two texts, word for word, for each thing that can't be checked.
func TestTextPartNotCheckedWords(t *testing.T) {
	cases := []struct{ what, first, still string }{
		{"polkit's settings",
			"The connector could not check polkit's settings just now, so this was refused. Try again in a minute.",
			"The connector still could not check polkit's settings, so this was refused. Ask your administrator to run, in a terminal where no agent runs: /usr/bin/sudo /usr/local/libexec/vettid-agent/vettid-agent status --name work"},
		{"the account files",
			"The connector could not check the account files just now, so this was refused. Try again in a minute.",
			"The connector still could not check the account files, so this was refused. Ask your administrator to run, in a terminal where no agent runs: /usr/bin/sudo /usr/local/libexec/vettid-agent/vettid-agent status --name work"},
		{"where the computer's groups come from",
			"The connector could not check where the computer's groups come from just now, so this was refused. Try again in a minute.",
			"The connector still could not check where the computer's groups come from, so this was refused. Ask your administrator to run, in a terminal where no agent runs: /usr/bin/sudo /usr/local/libexec/vettid-agent/vettid-agent status --name work"},
		{"a program that polkit can run as an administrator",
			"The connector could not check a program that polkit can run as an administrator just now, so this was refused. Try again in a minute.",
			"The connector still could not check a program that polkit can run as an administrator, so this was refused. Ask your administrator to run, in a terminal where no agent runs: /usr/bin/sudo /usr/local/libexec/vettid-agent/vettid-agent status --name work"},
		{"this connector's version against the last check",
			"The connector could not check this connector's version against the last check just now, so this was refused. Try again in a minute.",
			"The connector still could not check this connector's version against the last check, so this was refused. Ask your administrator to run, in a terminal where no agent runs: /usr/bin/sudo /usr/local/libexec/vettid-agent/vettid-agent status --name work"},
		{"the result of the last administrator check",
			"The connector could not check the result of the last administrator check just now, so this was refused. Try again in a minute.",
			"The connector still could not check the result of the last administrator check, so this was refused. Ask your administrator to run, in a terminal where no agent runs: /usr/bin/sudo /usr/local/libexec/vettid-agent/vettid-agent status --name work"},
	}
	whats := []string{whatPolkit, whatAccounts, whatGroupsFrom, whatHelpers, whatVersion, whatResult}
	for i, c := range cases {
		if whats[i] != c.what {
			t.Errorf("the constant %q, the approved %q", whats[i], c.what)
		}
		if got := textPartNotChecked(c.what, false, "work"); got != c.first {
			t.Errorf("first text for %q:\n%q", c.what, got)
		}
		if got := textPartNotChecked(c.what, true, "work"); got != c.still {
			t.Errorf("second text for %q:\n%q", c.what, got)
		}
	}
	// The name is the pairing's.
	if got := textPartNotChecked(whatPolkit, true, "other"); got[len(got)-len("--name other"):] != "--name other" {
		t.Errorf("%q", got)
	}
}

// Each code of the comparison says what it is about.
func TestPartNotCheckedMapping(t *testing.T) {
	want := map[string]string{
		runhelper.CodePartMissing:          "the result of the last administrator check",
		runhelper.CodePartUnread:           "the result of the last administrator check",
		runhelper.CodePartNotChecked:       "polkit's settings",
		runhelper.CodePartPending:          "the result of the last administrator check",
		runhelper.CodePartBuild:            "this connector's version against the last check",
		runhelper.CodePartSubgidNotChecked: "the account files",
		runhelper.CodePartSubgidOverlap:    "the account files",
		runhelper.CodePartSubgidUndecided:  "the account files",
		runhelper.CodePartGroupSources:     "where the computer's groups come from",
		runhelper.CodePartView:             "the result of the last administrator check",
	}
	if len(partWhats) != len(want) {
		t.Errorf("%d codes mapped, %d approved", len(partWhats), len(want))
	}
	for code, what := range want {
		got, still, ok := partNotChecked([]string{code})
		if !ok || got != what || still {
			t.Errorf("%s: %q %v %v", code, got, still, ok)
		}
		got, still, ok = partNotChecked([]string{code, runhelper.CodePartStill})
		if !ok || got != what || !still {
			t.Errorf("%s with still: %q %v %v", code, got, still, ok)
		}
	}
	// Other codes name nothing, and the second reason alone is not one.
	for _, r := range [][]string{nil, {"external:policycheck"}, {"checker:timeout"}, {runhelper.CodePartStill}, {"external:part_unknown"}} {
		if what, _, ok := partNotChecked(r); ok || what != "" {
			t.Errorf("%v: %q", r, what)
		}
	}
}

// While external:policycheck stands, every code of the comparison, with or
// without the second reason, is refused with "not available in this build":
// the two texts are not shown. The helper's facts are kept all the same, for
// the lifting of the hold.
func TestPartTextsNotShownWhileTheHoldStands(t *testing.T) {
	for code := range partWhats {
		for _, extra := range [][]string{nil, {runhelper.CodePartStill}} {
			lr := newAdminRuns()
			lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, append([]string{code}, extra...)...))
			if err := lr.gate(); err == nil || err.Error() != textAdminNotAvailable {
				t.Errorf("%s %v: %v", code, extra, err)
			}
			lr.mu.Lock()
			what, still := lr.partWhat, lr.partStill
			lr.mu.Unlock()
			if what != partWhats[code] || still != (len(extra) == 1) {
				t.Errorf("%s %v: kept %q %v", code, extra, what, still)
			}
		}
	}
}

// What the member reads once the hold is lifted (buildHold no longer matches
// the codes): the first text, then the second. A clear or another kind of
// not-checked result takes it away.
func TestPartTextsShownWhenTheHoldIsLifted(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, runhelper.CodePartBuild))
	lr.mu.Lock()
	lr.noChecker = false // the hold's match removed
	first := lr.notCheckedText()
	lr.mu.Unlock()
	if first != textPartNotChecked(whatVersion, false, "work") {
		t.Errorf("%q", first)
	}
	lr.applyAdmin(adminMsgGen(2, runhelper.AdminNotChecked, runhelper.CodePartBuild, runhelper.CodePartStill))
	lr.mu.Lock()
	lr.noChecker = false
	second := lr.notCheckedText()
	lr.mu.Unlock()
	if second != textPartNotChecked(whatVersion, true, "work") {
		t.Errorf("%q", second)
	}
	// A result of another kind takes the text away.
	lr.applyAdmin(adminMsgGen(3, runhelper.AdminNotChecked, "checker:timeout"))
	lr.mu.Lock()
	if lr.partWhat != "" || lr.partStill {
		t.Errorf("%q %v", lr.partWhat, lr.partStill)
	}
	lr.mu.Unlock()
	lr.applyAdmin(adminMsgGen(4, runhelper.AdminNotChecked, runhelper.CodePartView))
	lr.applyAdmin(adminMsgGen(5, runhelper.AdminClear))
	lr.mu.Lock()
	if lr.partWhat != "" || lr.partStill {
		t.Errorf("after a clear: %q %v", lr.partWhat, lr.partStill)
	}
	lr.mu.Unlock()
}

// An admin result takes the not-checked text away, as a clear does: the
// newest answer is the member's to read.
func TestPartTextsGoWithAnAdminResult(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, runhelper.CodePartView, runhelper.CodePartStill))
	lr.mu.Lock()
	if lr.partWhat == "" || !lr.partStill {
		t.Fatalf("not kept: %q %v", lr.partWhat, lr.partStill)
	}
	lr.mu.Unlock()
	lr.applyAdmin(adminMsgGen(2, runhelper.AdminAdmin, "sudo_nopasswd"))
	lr.mu.Lock()
	defer lr.mu.Unlock()
	if lr.partWhat != "" || lr.partStill {
		t.Errorf("after an admin result: %q %v", lr.partWhat, lr.partStill)
	}
}
