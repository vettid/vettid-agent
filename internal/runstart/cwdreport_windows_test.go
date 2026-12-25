//go:build windows

package runstart

import (
	"errors"
	"testing"

	"github.com/vettid/vettid-agent/internal/launcher"
)

// The service decides on the launcher's report of the working folder: its
// final path is in CwdWithin (refused when empty), and a read-only run needs
// the read-only check run and finding no write right.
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
		// The shared folder, with case kept.
		{"in the share", Spec{Cwd: `C:\m\proj\a`, CwdWithin: `C:\m\proj\a`, CwdShared: `C:\m\proj`}, launcher.Report{CwdFinal: `C:\m\proj\a`}, ""},
		{"in another case of the share", Spec{Cwd: `C:\m\PROJ\a`, CwdWithin: `C:\m\proj\a`, CwdShared: `C:\m\proj`}, launcher.Report{CwdFinal: `C:\m\PROJ\a`}, StepCwdOutside},
		{"no final path", Spec{Cwd: `C:\r\work`, CwdWithin: `C:\r\work`}, launcher.Report{}, StepCwdOutside},
		{"read only, checked", Spec{Cwd: `C:\m\p`, CwdWithin: `C:\m\p`, ReadOnly: true}, launcher.Report{CwdFinal: `C:\m\p`, ReadOnlyChecked: true}, ""},
		{"read only, not checked", Spec{Cwd: `C:\m\p`, CwdWithin: `C:\m\p`, ReadOnly: true}, launcher.Report{CwdFinal: `C:\m\p`}, StepReadOnlyWrite},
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
	if Class(StepCwdOutside) != launcher.ClassCwd || Class(StepReadOnlyWrite) != launcher.ClassCwd {
		t.Error("the two steps are not the working folder's")
	}
}
