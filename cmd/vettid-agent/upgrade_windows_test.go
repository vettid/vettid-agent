//go:build windows

package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	installer "github.com/vettid/vettid-agent/internal/install"
)

// reinstallErr is an error that says to uninstall and install again, as
// upgrade's refusals are: its text alone.
type reinstallErr string

func (e reinstallErr) Error() string        { return string(e) }
func (e reinstallErr) Is(target error) bool { return target == installer.ErrNeedsReinstall }

func TestRunUpgrade(t *testing.T) {
	for _, c := range []struct {
		name      string
		args      []string
		elevated  bool
		u         installer.Upgraded
		err       error
		code      int
		calls     int
		out, eout string
	}{
		{name: "no name", args: []string{"--upgrade"}, elevated: true, code: 2, eout: "Usage:"},
		{name: "with a member", args: []string{"--upgrade", "--name", "work", "--member", "agent"}, elevated: true, code: 2, eout: "Usage:"},
		{name: "bad name", args: []string{"--upgrade", "--name", "Work"}, elevated: true, code: 2, eout: "lowercase"},
		{name: "not elevated", args: []string{"--upgrade", "--name", "work"}, code: 1, eout: "needs an administrator"},
		{name: "done", args: []string{"--upgrade", "--name", "work"}, elevated: true, calls: 1, code: 0,
			u:   installer.Upgraded{Replaced: []string{`C:\PF\VettID\work\vettid-agent.exe`}},
			out: "Replaced C:\\PF\\VettID\\work\\vettid-agent.exe.\nUpgraded pairing work. The run accounts have new passwords, their scheduled-task entries were checked again, and runs are no longer held.\n"},
		{name: "done, a hold ended", args: []string{"--upgrade", "--name", "work"}, elevated: true, calls: 1, code: 0,
			u:   installer.Upgraded{Replaced: []string{`C:\PF\VettID\work\vettid-agent.exe`}, Answered: "Stored.\nThe hold on runs is ended from the service's next start.\n"},
			out: "Replaced C:\\PF\\VettID\\work\\vettid-agent.exe.\nThe service answered: Stored.\nThe hold on runs is ended from the service's next start.\nUpgraded pairing work."},
		{name: "stopped", args: []string{"--upgrade", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: the service could not be confirmed stopped (x)", installer.ErrUpgradeStopped),
			out: "Pairing work was not upgraded: its program is as it was. Once the reason is dealt with, run the upgrade again.\n", eout: "confirmed stopped"},
		// The record not whole: the error says what to do, so the closing
		// line does not offer the upgrade again.
		{name: "record not whole", args: []string{"--upgrade", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: %w", installer.ErrUpgradeStopped, reinstallErr("the record of this install's run accounts, C:\\PF\\VettID\\work\\runners.sid, is missing, so they can't be told from someone else's. Nothing was changed. Run uninstall, then install and pair again")),
			out: "Pairing work was not upgraded: its program is as it was.\n", eout: "vettid-agent install: the connector was not upgraded: the record of this install's run accounts, C:\\PF\\VettID\\work\\runners.sid, is missing, so they can't be told from someone else's. Nothing was changed. Run uninstall, then install and pair again\n"},
		{name: "a run account not there", args: []string{"--upgrade", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: %w", installer.ErrUpgradeStopped, reinstallErr("the run account vtdr-00e13ed7-2 is not there. Nothing was changed. Run uninstall, then install and pair again")),
			out: "Pairing work was not upgraded: its program is as it was.\n", eout: "vettid-agent install: the connector was not upgraded: the run account vtdr-00e13ed7-2 is not there. Nothing was changed. Run uninstall, then install and pair again\n"},
		{name: "stopped, with a note", args: []string{"--upgrade", "--name", "work"}, elevated: true, calls: 1, code: 1,
			u:   installer.Upgraded{Note: "The member-check service x is marked for deletion, but Windows still lists it."},
			err: fmt.Errorf("%w: the member refused", installer.ErrUpgradeStopped),
			out: "The member-check service x is marked for deletion, but Windows still lists it.\nPairing work was not upgraded: its program is as it was."},
		{name: "no start, with a note", args: []string{"--upgrade", "--name", "work"}, elevated: true, calls: 1, code: 1,
			u:   installer.Upgraded{Note: "still listed"},
			err: fmt.Errorf("%w: the service did not start", installer.ErrUpgradeNoStart),
			out: "still listed\nPairing work was not upgraded: the new program"},
		{name: "stopped, held", args: []string{"--upgrade", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: errors.Join(fmt.Errorf("%w: x", installer.ErrUpgradeStopped), fmt.Errorf("%w: the start", installer.ErrUpgradeRunsHeld)),
			out: "Pairing work was not upgraded: its program is as it was, but its runs stay held. Once the reason is dealt with, run the upgrade again.\n", eout: "the start"},
		{name: "half", args: []string{"--upgrade", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: x; and putting the old files back failed: y", installer.ErrUpgradeHalf),
			out: "upgrade failed part way: the connector's start is disabled and its runs are held.", eout: "putting the old files back failed"},
		{name: "no start", args: []string{"--upgrade", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: the service did not start; the old files were put back", installer.ErrUpgradeNoStart),
			out: "Pairing work was not upgraded: the new program does not start as its connector, so the old one was put back and the connector is as it was.\n", eout: "did not start"},
		{name: "unknown", args: []string{"--upgrade", "--name", "work"}, elevated: true, calls: 1, code: 1,
			u:   installer.Upgraded{Replaced: []string{`C:\PF\VettID\work\vettid-agent.exe`}},
			err: fmt.Errorf("%w: %w: its answer was lost", installer.ErrUpgradeUnknown, installer.ErrHandOverNoAnswer),
			out: "whether it holds the run accounts' new passwords is not known. Its runs stay held: run the upgrade again.\n", eout: "answer was lost"},
		{name: "runs held", args: []string{"--upgrade", "--name", "work"}, elevated: true, calls: 1, code: 1,
			u:   installer.Upgraded{Replaced: []string{`C:\PF\VettID\work\vettid-agent.exe`}, Later: []string{`C:\PF\VettID\work\vettid-agent.exe.old`}},
			err: fmt.Errorf("%w: the service kept its hold on runs: z", errors.Join(installer.ErrUpgradeRunsHeld)),
			out: "vettid-agent.exe.old, the old version, is removed when the computer restarts (it is in use).\nPairing work is upgraded, but its runs stay held. Once the reason is dealt with, run the upgrade again.\n", eout: "kept its hold"},
	} {
		t.Run(c.name, func(t *testing.T) {
			oldU, oldE, oldP := installUpgrade, uninstallElevated, installProgram
			t.Cleanup(func() { installUpgrade, uninstallElevated, installProgram = oldU, oldE, oldP })
			calls := 0
			installUpgrade = func(o installer.UpgradeOptions) (installer.Upgraded, error) {
				calls++
				if o.Name != "work" || o.Program != `C:\new\vettid-agent.exe` || o.SendRunners == nil || o.CheckMember == nil || o.Say == nil {
					t.Errorf("options %+v", o)
				} else {
					o.Say("Looking for a domain controller of vt.lab…")
				}
				return c.u, c.err
			}
			uninstallElevated = func() bool { return c.elevated }
			installProgram = func() (string, error) { return `C:\new\vettid-agent.exe`, nil }
			var out, eout bytes.Buffer
			if code := runInstall(c.args, &out, &eout); code != c.code {
				t.Errorf("exit %d, want %d\nout: %s\nerr: %s", code, c.code, out.String(), eout.String())
			}
			if calls != c.calls {
				t.Errorf("upgrade ran %d times, want %d", calls, c.calls)
			}
			if calls > 0 && !strings.HasPrefix(out.String(), "Looking for a domain controller of vt.lab…\n") {
				t.Errorf("the upgrade's line is not shown first:\n%s", out.String())
			}
			if !strings.Contains(out.String(), c.out) {
				t.Errorf("out does not say %q:\n%s", c.out, out.String())
			}
			if !strings.Contains(eout.String(), c.eout) {
				t.Errorf("err does not say %q:\n%s", c.eout, eout.String())
			}
		})
	}
}

func TestRunRepair(t *testing.T) {
	for _, c := range []struct {
		name      string
		args      []string
		elevated  bool
		u         installer.Upgraded
		err       error
		code      int
		calls     int
		out, eout string
	}{
		{name: "with --upgrade", args: []string{"--repair", "--upgrade", "--name", "work"}, elevated: true, code: 2, eout: "Usage:"},
		{name: "no name", args: []string{"--repair"}, elevated: true, code: 2, eout: "Usage:"},
		{name: "with a member", args: []string{"--repair", "--name", "work", "--member", "agent"}, elevated: true, code: 2, eout: "Usage:"},
		{name: "not elevated", args: []string{"--repair", "--name", "work"}, code: 1, eout: "repairing needs an administrator"},
		{name: "done", args: []string{"--repair", "--name", "work"}, elevated: true, calls: 1,
			u:   installer.Upgraded{Answered: "The hold on runs is ended from the service's next start."},
			out: "The service answered: The hold on runs is ended from the service's next start.\nRepaired pairing work. The run accounts have new passwords, their scheduled-task entries were checked again, and runs are no longer held.\n"},
		{name: "stopped", args: []string{"--repair", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: the service could not be confirmed stopped (x)", installer.ErrRepairStopped),
			out: "Pairing work was not repaired: no password or file was changed, and its runs are as they were.", eout: "confirmed stopped"},
		{name: "record not whole", args: []string{"--repair", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: %w", installer.ErrRepairStopped, reinstallErr("the record of this install's run accounts, C:\\PF\\VettID\\work\\runners.sid, is missing, so they can't be told from someone else's. Nothing was changed. Run uninstall, then install and pair again")),
			out: "Pairing work was not repaired: no password or file was changed, and its runs are as they were.\n", eout: "vettid-agent install: the connector was not repaired: the record of this install's run accounts, C:\\PF\\VettID\\work\\runners.sid, is missing, so they can't be told from someone else's. Nothing was changed. Run uninstall, then install and pair again\n"},
		{name: "stopped, held", args: []string{"--repair", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: errors.Join(fmt.Errorf("%w: x", installer.ErrRepairStopped), fmt.Errorf("%w: the start", installer.ErrRepairRunsHeld)),
			out: "Pairing work's runs stay held. Once the reason is dealt with, run the repair again.\n", eout: "the start"},
		{name: "no start", args: []string{"--repair", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: it did not respond", installer.ErrRepairNoStart),
			out: "Pairing work was not repaired: its connector does not start", eout: "did not respond"},
		{name: "half", args: []string{"--repair", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: x", installer.ErrRepairHalf),
			out: "Pairing work's repair failed part way: the connector's start is disabled and its runs are held."},
		{name: "unknown", args: []string{"--repair", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: %w: lost", installer.ErrRepairUnknown, installer.ErrHandOverNoAnswer),
			out: "whether it holds them is not known. Its runs stay held: run the repair again.\n", eout: "lost"},
		{name: "runs held", args: []string{"--repair", "--name", "work"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: kept its hold", installer.ErrRepairRunsHeld),
			out: "Pairing work's runs stay held. Once the reason is dealt with, run the repair again.\n", eout: "kept its hold"},
		{name: "regranted", args: []string{"--repair", "--name", "work"}, elevated: true, calls: 1,
			u:   installer.Upgraded{Regranted: true},
			out: "Gave the service's account back its right \"Replace a process level token\" (SeAssignPrimaryTokenPrivilege), which had been taken off.\nRepaired pairing work."},
		{name: "regranted, not taken off again", args: []string{"--repair", "--name", "work"}, elevated: true, calls: 1, code: 1,
			u:   installer.Upgraded{Regranted: true},
			err: fmt.Errorf("%w: %w; and the right SeAssignPrimaryTokenPrivilege this repair gave the service's account could not be taken off again (x)", installer.ErrRepairRunsHeld, fmt.Errorf("%w: y", installer.ErrRepairNoStart)),
			out: "Gave the service's account back its right \"Replace a process level token\" (SeAssignPrimaryTokenPrivilege), which had been taken off.\nPairing work's runs stay held. Once the reason is dealt with, run the repair again.\n", eout: "could not be taken off again (x)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			oldR, oldU, oldE, oldP := installRepair, installUpgrade, uninstallElevated, installProgram
			t.Cleanup(func() { installRepair, installUpgrade, uninstallElevated, installProgram = oldR, oldU, oldE, oldP })
			installProgram = func() (string, error) { return `C:\PF\VettID\work\vettid-agent.exe`, nil }
			calls := 0
			installRepair = func(o installer.RepairOptions) (installer.Upgraded, error) {
				calls++
				if o.Name != "work" || o.Program != `C:\PF\VettID\work\vettid-agent.exe` || o.SendRunners == nil || o.CheckMember == nil || o.Say == nil {
					t.Errorf("options %+v", o)
					return c.u, c.err
				}
				o.Say("Looking for a domain controller of vt.lab…")
				return c.u, c.err
			}
			installUpgrade = func(installer.UpgradeOptions) (installer.Upgraded, error) {
				t.Error("an upgrade ran")
				return installer.Upgraded{}, nil
			}
			uninstallElevated = func() bool { return c.elevated }
			var out, eout bytes.Buffer
			if code := runInstall(c.args, &out, &eout); code != c.code {
				t.Errorf("exit %d, want %d\nout: %s\nerr: %s", code, c.code, out.String(), eout.String())
			}
			if calls != c.calls {
				t.Errorf("repair ran %d times, want %d", calls, c.calls)
			}
			if calls > 0 && !strings.HasPrefix(out.String(), "Looking for a domain controller of vt.lab…\n") {
				t.Errorf("the line said first: %q", out.String())
			}
			if !strings.Contains(out.String(), c.out) {
				t.Errorf("out does not say %q:\n%s", c.out, out.String())
			}
			if !strings.Contains(eout.String(), c.eout) {
				t.Errorf("err does not say %q:\n%s", c.eout, eout.String())
			}
		})
	}
}
