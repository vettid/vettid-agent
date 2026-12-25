//go:build windows

package runstart

import (
	"errors"
	"testing"

	"github.com/vettid/vettid-agent/internal/launcher"
)

// The service decides on the launcher's report of the working folder: its
// final path is in CwdWithin, case ignored (refused when empty), and in
// CwdEntry and CwdShared with case kept, the drive letter aside (else
// StepCwdCase); a read-only run needs the read-only check reported as made
// (else the launcher's report) and finding no write right.
func TestCheckCwdReport(t *testing.T) {
	for _, c := range []struct {
		name string
		s    Spec
		rep  launcher.Report
		step string
	}{
		{"work folder", Spec{Cwd: `C:\r\work`, CwdWithin: `C:\r\work`}, launcher.Report{CwdFinal: `C:\R\Work`}, ""},
		{"work folder elsewhere", Spec{Cwd: `C:\r\work`, CwdWithin: `C:\r\work`}, launcher.Report{CwdFinal: `C:\r\other`}, StepCwdOutside},
		{"no folder to be in", Spec{Cwd: `C:\r\work`}, launcher.Report{CwdFinal: `C:\r\work`}, StepCwdOutside},
		{"below the entry", Spec{Cwd: `C:\m\p\src`, CwdWithin: `C:\m\p`}, launcher.Report{CwdFinal: `C:\m\p\src`}, ""},
		{"outside the entry", Spec{Cwd: `C:\m\p\src`, CwdWithin: `C:\m\p`}, launcher.Report{CwdFinal: `C:\m\q\src`}, StepCwdOutside},
		// These two fail if Cwd is used in place of CwdWithin.
		{"beside the cwd, in the entry", Spec{Cwd: `C:\m\p\src`, CwdWithin: `C:\m\p`}, launcher.Report{CwdFinal: `C:\m\p\lib`}, ""},
		{"in the cwd, outside the entry", Spec{Cwd: `C:\m\p`, CwdWithin: `C:\m\p\src`}, launcher.Report{CwdFinal: `C:\m\p`}, StepCwdOutside},
		{"an entry not clean", Spec{Cwd: `C:\m\p`, CwdWithin: `C:`}, launcher.Report{CwdFinal: `C:\m\p`}, StepCwdOutside},
		// The entry and the shared folder, with case kept.
		{"in the entry and the share", Spec{Cwd: `C:\m\proj\a`, CwdWithin: `C:\m\proj\a`, CwdEntry: `C:\m\proj\a`, CwdShared: `C:\m\proj`}, launcher.Report{CwdFinal: `C:\m\proj\a`}, ""},
		{"the drive letter in another case", Spec{Cwd: `C:\m\proj\a`, CwdWithin: `C:\m\proj\a`, CwdEntry: `c:\m\proj\a`, CwdShared: `C:\m\proj`}, launcher.Report{CwdFinal: `c:\m\proj\a`}, ""},
		{"below both, in another case", Spec{Cwd: `C:\m\proj\a\src`, CwdWithin: `C:\m\proj\a`, CwdEntry: `C:\m\proj\a`, CwdShared: `C:\m\proj`}, launcher.Report{CwdFinal: `C:\m\proj\a\SRC`}, ""},
		{"in another case of the share", Spec{Cwd: `C:\m\PROJ\a`, CwdWithin: `C:\m\proj\a`, CwdEntry: `C:\m\PROJ\a`, CwdShared: `C:\m\proj`}, launcher.Report{CwdFinal: `C:\m\PROJ\a`}, StepCwdCase},
		{"in another case of the entry", Spec{Cwd: `C:\m\proj\a`, CwdWithin: `C:\m\proj\a`, CwdEntry: `C:\m\proj\a`, CwdShared: `C:\m\proj`}, launcher.Report{CwdFinal: `C:\m\proj\A`}, StepCwdCase},
		{"outside in more than case", Spec{Cwd: `C:\m\proj\a`, CwdWithin: `C:\m\proj\a`, CwdEntry: `C:\m\proj\a`, CwdShared: `C:\m\proj`}, launcher.Report{CwdFinal: `C:\m\PROJ\b`}, StepCwdOutside},
		{"no final path", Spec{Cwd: `C:\r\work`, CwdWithin: `C:\r\work`}, launcher.Report{}, StepCwdOutside},
		{"read only, checked", Spec{Cwd: `C:\m\p`, CwdWithin: `C:\m\p`, ReadOnly: true}, launcher.Report{CwdFinal: `C:\m\p`, ReadOnlyChecked: true}, ""},
		{"read only, not checked", Spec{Cwd: `C:\m\p`, CwdWithin: `C:\m\p`, ReadOnly: true}, launcher.Report{CwdFinal: `C:\m\p`}, StepLauncherReport},
		{"read only, writable", Spec{Cwd: `C:\m\p`, CwdWithin: `C:\m\p`, ReadOnly: true}, launcher.Report{CwdFinal: `C:\m\p`, ReadOnlyChecked: true, WriteGranted: true}, StepReadOnlyWrite},
		{"writable, not asked", Spec{Cwd: `C:\m\p`, CwdWithin: `C:\m\p`}, launcher.Report{CwdFinal: `C:\m\p`, WriteGranted: true}, ""},
	} {
		err := checkCwdReport(&c.s, &c.rep)
		var e *Error
		switch {
		case c.step == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.step != "" && (!errors.As(err, &e) || e.Step != c.step):
			t.Errorf("%s: %v, want step %s", c.name, err, c.step)
		}
	}
	if Class(StepCwdOutside) != launcher.ClassCwd || Class(StepReadOnlyWrite) != launcher.ClassCwd || Class(StepCwdCase) != launcher.ClassCwd {
		t.Error("the three steps are not the working folder's")
	}
}

// A final report that says other than the accepted early one of the
// working folder is the launcher's report; one that says the same, or a
// run with no early report, passes.
func TestSameCwdReport(t *testing.T) {
	early := &launcher.Report{CwdFinal: `C:\m\p`, ReadOnlyChecked: true}
	for _, c := range []struct {
		name  string
		early *launcher.Report
		final launcher.Report
		ok    bool
	}{
		{"the same", early, launcher.Report{CwdFinal: `C:\m\p`, ReadOnlyChecked: true}, true},
		{"no early report", nil, launcher.Report{CwdFinal: `C:\m\q`}, true},
		{"another path", early, launcher.Report{CwdFinal: `C:\m\q`, ReadOnlyChecked: true}, false},
		{"another case", early, launcher.Report{CwdFinal: `C:\m\P`, ReadOnlyChecked: true}, false},
		{"the check not made", early, launcher.Report{CwdFinal: `C:\m\p`}, false},
		{"write found", early, launcher.Report{CwdFinal: `C:\m\p`, ReadOnlyChecked: true, WriteGranted: true}, false},
	} {
		err := sameCwdReport(c.early, &c.final)
		var e *Error
		switch {
		case c.ok && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case !c.ok && (!errors.As(err, &e) || e.Step != StepLauncherReport):
			t.Errorf("%s: %v, want the launcher's report", c.name, err)
		}
	}
}
