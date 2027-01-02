//go:build windows

package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	installer "github.com/vettid/vettid-agent/internal/install"
)

// fakeSharesFound, when set, are the shared folders the fake uninstall
// tells of as found.
var fakeSharesFound []string

func fakeUninstallCmd(t *testing.T, elevated bool, answer string, u installer.Uninstalled, err error) *int {
	t.Helper()
	oldRun, oldE, oldIn := uninstallRun, uninstallElevated, installStdin
	t.Cleanup(func() { uninstallRun, uninstallElevated, installStdin = oldRun, oldE, oldIn })
	calls := 0
	uninstallRun = func(o installer.UninstallOptions) (installer.Uninstalled, error) {
		calls++
		if o.Name != "work" || o.Forget == nil {
			t.Errorf("options %+v", o)
		}
		if o.SharesFound != nil && len(fakeSharesFound) > 0 {
			o.SharesFound(fakeSharesFound)
		}
		return u, err
	}
	uninstallElevated = func() bool { return elevated }
	installStdin = strings.NewReader(answer)
	return &calls
}

// The texts for an account left as it is, by slot, as uninstall prints
// them.
const (
	textUntouchedByName1 = "The account vtdr-00e13ed7-1 (S-1-5-21-1-2-3-2001) was not touched: no record of this install says the connector made it. If it is a run account of this pairing, delete it: net user vtdr-00e13ed7-1 /delete. If it isn't, give it another name.\n"
	textUntouchedByName2 = "The account vtdr-00e13ed7-2 (S-1-5-21-1-2-3-2002) was not touched: no record of this install says the connector made it. If it is a run account of this pairing, delete it: net user vtdr-00e13ed7-2 /delete. If it isn't, give it another name.\n"
	textRenamed2         = "The run account the connector made as vtdr-00e13ed7-2 (S-1-5-21-1-2-3-2002) is now named PC\\old-runner, and was not touched: it keeps its rights (to sign in as a batch job, and the denials of local, network and Remote Desktop sign-in), its scheduled-task deny entries and its entries on shared folders. If it is no longer in use, delete it: net user \"old-runner\" /delete.\n"
)

func TestRunUninstall(t *testing.T) {
	for _, c := range []struct {
		name      string
		args      []string
		elevated  bool
		answer    string
		u         installer.Uninstalled
		err       error
		code      int
		calls     int
		out, eout string
	}{
		{name: "no name", args: nil, elevated: true, code: 2, eout: "Usage:"},
		{name: "bad name", args: []string{"--name", "Work"}, elevated: true, code: 2, eout: "lowercase"},
		{name: "not elevated", args: []string{"--name", "work"}, code: 1, eout: "needs an administrator"},
		{name: "declined", args: []string{"--name", "work"}, elevated: true, answer: "n\n", code: 1, out: "Nothing was removed."},
		{name: "done", args: []string{"--name", "work"}, elevated: true, answer: "y\n", calls: 1, code: 0,
			u:   installer.Uninstalled{Forgot: "Forgotten.", Ended: 2, Removed: []string{"the service vettid-agent-work"}},
			out: "The service answered: Forgotten.\nEnded 2 processes of the run accounts.\nRemoved the service vettid-agent-work.\nUninstalled the connector for pairing work."},
		{name: "stopped", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: the service could not be confirmed stopped (x)", installer.ErrUninstallStopped),
			out: "This uninstall removed nothing. Once the reason is dealt with, run uninstall again. The vault is not told: remove the agent in the VettID app as well.\n", eout: "confirmed stopped"},
		{name: "stopped after a failed forget, keys to overwrite", args: []string{"--name", "work", "--yes", "--keys-overwrite"}, elevated: true, calls: 1, code: 1,
			u:   installer.Uninstalled{Forgot: "no answer", NotForgotten: "no answer", Disabled: true},
			err: fmt.Errorf("%w: the run accounts changed while this uninstall ran: x", installer.ErrUninstallStopped),
			out: "The service did not confirm that it deleted the pairing's keys (no answer), and this uninstall has not overwritten them. Nothing else was removed. The service's start is disabled. Once the reason is dealt with, run uninstall again with --keys-overwrite. The vault is not told: remove the agent in the VettID app as well.\n", eout: "run accounts changed"},
		{name: "stopped at forget", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 1,
			err: fmt.Errorf("%w: %w: no answer", installer.ErrUninstallStopped, installer.ErrKeysNotDeleted),
			out: "It is not confirmed that the pairing's keys were deleted. Nothing else was removed. Once the reason is dealt with, run uninstall again; or run it with --keys-overwrite to overwrite the pairing's keys as an administrator and go on. The vault is not told: remove the agent in the VettID app as well.\n"},
		{name: "stopped after forget", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 1,
			u:   installer.Uninstalled{Forgotten: true, Disabled: true},
			err: fmt.Errorf("%w: the run accounts' processes could not all be confirmed ended (x)", installer.ErrUninstallStopped),
			out: "The service deleted the pairing's keys and state; nothing else was removed yet. The service's start is disabled. The vault still lists the agent: remove it in the VettID app. Once the reason is dealt with, run uninstall again to remove the rest."},
		{name: "stopped after nothing to forget", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 1,
			u:   installer.Uninstalled{Forgotten: true, Disabled: true, Forgot: textNothingToForget},
			err: fmt.Errorf("%w: the run accounts' processes could not all be confirmed ended (x)", installer.ErrUninstallStopped),
			out: "The service held no pairing's keys; nothing else was removed yet. The service's start is disabled"},
		{name: "stopped at the stop, disabled", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 1,
			u:   installer.Uninstalled{Disabled: true},
			err: fmt.Errorf("%w: the service could not be confirmed stopped (x)", installer.ErrUninstallStopped),
			out: "This uninstall removed nothing. The service's start is disabled. Once the reason is dealt with, run uninstall again. The vault is not told: remove the agent in the VettID app as well.\n"},
		{name: "overwritten", args: []string{"--name", "work", "--yes", "--keys-overwrite"}, elevated: true, calls: 1, code: 0,
			u:   installer.Uninstalled{NotForgotten: "its service is not there", Overwritten: true},
			out: "The service did not confirm that it deleted the pairing's keys (its service is not there).\nThe pairing's keys and state were overwritten by this uninstall, not deleted by the service.\nUninstalled the connector for pairing work. The vault still lists the agent: remove it in the VettID app."},
		{name: "left", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 1,
			u:   installer.Uninstalled{Left: []string{"the service vettid-agent-work (access denied)"}, Later: []string{`C:\PF\VettID\work`}},
			err: installer.ErrUninstallLeft,
			out: "C:\\PF\\VettID\\work is removed when the computer restarts (it is in use).\nInstalling pairing work again waits until then.", eout: "  the service vettid-agent-work (access denied)"},
		// Accounts left as they were: named last, with the way out for
		// each, and an exit code of their own (option b, GC #36358).
		{name: "accounts untouched", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 3,
			u: installer.Uninstalled{Removed: []string{"the service vettid-agent-work"},
				Untouched: []installer.UntouchedAccount{{Name: "vtdr-00e13ed7-1", SID: "S-1-5-21-1-2-3-2001"}, {Name: "vtdr-00e13ed7-2", SID: "S-1-5-21-1-2-3-2002", Now: `PC\old-runner`}}},
			err: installer.ErrAccountsUntouched,
			out: "Removed the service vettid-agent-work.\n" +
				textUntouchedByName1 +
				textRenamed2 +
				"Pairing work can't be installed again while an account has one of its run accounts' names.\n" +
				"Uninstalled the connector for pairing work, except for what is named above. The vault still lists the agent: remove it in the VettID app.\n"},
		{name: "record not trusted", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 3,
			u: installer.Uninstalled{RecordUnread: `C:\PF\VettID\work\runners.sid can't be read (it is owned by S-1-5-21-9)`,
				Untouched: []installer.UntouchedAccount{{Name: "vtdr-00e13ed7-1", SID: "S-1-5-21-1-2-3-2001"}}},
			err: installer.ErrAccountsUntouched,
			out: "The record of the run accounts' SIDs C:\\PF\\VettID\\work\\runners.sid can't be read (it is owned by S-1-5-21-9), so it vouches for no account. Rights and scheduled-task deny entries of run accounts already deleted may be left on their SIDs, which name no account.\n" +
				"The account vtdr-00e13ed7-1 (S-1-5-21-1-2-3-2001) was not touched: the record of this install's run accounts can't be trusted, so it can't be told from someone else's. If it is a run account of this pairing, delete it: net user vtdr-00e13ed7-1 /delete. If it isn't, give it another name.\n" +
				"Pairing work can't be installed again while an account has one of its run accounts' names.\n" +
				"Uninstalled the connector for pairing work, except for what is named above. The vault still lists the agent: remove it in the VettID app.\n"},
		{name: "record not trusted, no account", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 3,
			u:   installer.Uninstalled{RecordUnread: `C:\PF\VettID\work\runners.sid can't be read (x)`},
			err: installer.ErrAccountsUntouched,
			out: "The record of the run accounts' SIDs C:\\PF\\VettID\\work\\runners.sid can't be read (x), so it vouches for no account. Rights and scheduled-task deny entries of run accounts already deleted may be left on their SIDs, which name no account.\n" +
				"Uninstalled the connector for pairing work, except for what is named above. The vault still lists the agent: remove it in the VettID app.\n"},
		// A name an administrator chose, with characters a command line
		// reads: no command shown.
		{name: "renamed, not a plain name", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 3,
			u:   installer.Uninstalled{Untouched: []installer.UntouchedAccount{{Name: "vtdr-00e13ed7-2", SID: "S-1-5-21-1-2-3-2002", Now: `PC\run%TEMP%$(x)`}}},
			err: installer.ErrAccountsUntouched,
			out: "The run account the connector made as vtdr-00e13ed7-2 (S-1-5-21-1-2-3-2002) is now named PC\\run%TEMP%$(x), and was not touched: it keeps its rights (to sign in as a batch job, and the denials of local, network and Remote Desktop sign-in), its scheduled-task deny entries and its entries on shared folders. If it is no longer in use, delete it in Computer Management, under Local Users and Groups (its name holds characters a command line could take for more than a name, so no command is shown).\n" +
				"Uninstalled the connector for pairing work, except for what is named above. The vault still lists the agent: remove it in the VettID app.\n"},
		{name: "folders", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 3,
			u:   installer.Uninstalled{Unattributed: []string{`D:\a`, `D:\b`}},
			err: installer.ErrAccountsUntouched,
			out: "Entries for an account named above, or for a run account whose SID is not known, may be left on these shared folders: D:\\a; D:\\b. An administrator takes them off by hand, in each folder's Properties, Security.\n" +
				"Uninstalled the connector for pairing work, except for what is named above. The vault still lists the agent: remove it in the VettID app.\n"},
		{name: "renamed during the run", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 3,
			u:   installer.Uninstalled{Untouched: []installer.UntouchedAccount{{Name: "vtdr-00e13ed7-1", SID: "S-1-5-21-1-2-3-2001", Now: `PC\moved`, During: true}}},
			err: installer.ErrAccountsUntouched,
			out: "The run account the connector made as vtdr-00e13ed7-1 (S-1-5-21-1-2-3-2001) was renamed PC\\moved while uninstall ran, and was then left as it is: its processes were ended, and its entries on shared folders may have been taken off; its rights (to sign in as a batch job, and the denials of local, network and Remote Desktop sign-in) and its scheduled-task deny entries stay. If it is no longer in use, delete it: net user \"moved\" /delete.\n" +
				"Uninstalled the connector for pairing work, except for what is named above. The vault still lists the agent: remove it in the VettID app.\n"},
		// Two SIDs in turn at one name: both said, and no command.
		{name: "stopped, another SID at the name", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 1,
			u:   installer.Uninstalled{Untouched: []installer.UntouchedAccount{{Name: "vtdr-00e13ed7-2", SID: "S-1-5-21-1-2-3-2002", Changed: true, Then: "S-1-5-21-1-2-3-2777"}}},
			err: fmt.Errorf("%w: the run accounts changed", installer.ErrUninstallStopped),
			out: "This uninstall removed nothing. Once the reason is dealt with, run uninstall again. The vault is not told: remove the agent in the VettID app as well.\n" +
				"The account vtdr-00e13ed7-2 (S-1-5-21-1-2-3-2002) was not touched, and while uninstall ran the name came to have the SID S-1-5-21-1-2-3-2777, so which account has it is not known and no command is shown: an administrator checks the accounts in Computer Management, under Local Users and Groups.\n" +
				"Pairing work can't be installed again while an account has one of its run accounts' names.\n"},
		{name: "stopped, the name gone", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 1,
			u:   installer.Uninstalled{Untouched: []installer.UntouchedAccount{{Name: "vtdr-00e13ed7-2", SID: "S-1-5-21-1-2-3-2002", Changed: true}}},
			err: fmt.Errorf("%w: the run accounts changed", installer.ErrUninstallStopped),
			out: "This uninstall removed nothing. Once the reason is dealt with, run uninstall again. The vault is not told: remove the agent in the VettID app as well.\n" +
				"The account vtdr-00e13ed7-2 (S-1-5-21-1-2-3-2002) was not touched, and while uninstall ran no account had the name any more, so which account has it is not known and no command is shown: an administrator checks the accounts in Computer Management, under Local Users and Groups.\n"},
		{name: "left and untouched", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 1,
			u:   installer.Uninstalled{Left: []string{"the service vettid-agent-work (access denied)"}, Untouched: []installer.UntouchedAccount{{Name: "vtdr-00e13ed7-2", SID: "S-1-5-21-1-2-3-2002"}}},
			err: installer.ErrUninstallLeft,
			out: "The vault still lists the agent: remove it in the VettID app.\n" + textUntouchedByName2 + "Pairing work can't be installed again while an account has one of its run accounts' names.\n", eout: "  the service vettid-agent-work (access denied)"},
		// Stopped: the accounts found so far are named, without a word
		// of being finished.
		{name: "stopped, untouched", args: []string{"--name", "work", "--yes"}, elevated: true, calls: 1, code: 1,
			u:   installer.Uninstalled{Untouched: []installer.UntouchedAccount{{Name: "vtdr-00e13ed7-2", SID: "S-1-5-21-1-2-3-2002"}}},
			err: fmt.Errorf("%w: the service could not be confirmed stopped (x)", installer.ErrUninstallStopped),
			out: "This uninstall removed nothing. Once the reason is dealt with, run uninstall again. The vault is not told: remove the agent in the VettID app as well.\n" + textUntouchedByName2 + "Pairing work can't be installed again while an account has one of its run accounts' names.\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := fakeUninstallCmd(t, c.elevated, c.answer, c.u, c.err)
			var out, eout bytes.Buffer
			if code := runUninstall(c.args, &out, &eout); code != c.code {
				t.Errorf("exit %d, want %d\nout: %s\nerr: %s", code, c.code, out.String(), eout.String())
			}
			if *calls != c.calls {
				t.Errorf("uninstall ran %d times, want %d", *calls, c.calls)
			}
			// What is left as it was is said last.
			if (len(c.u.Untouched) > 0 || c.u.RecordUnread != "" || len(c.u.Unattributed) > 0) && !strings.HasSuffix(out.String(), c.out) {
				t.Errorf("not said last:\n%s", out.String())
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

// The shared folders are shown as soon as uninstall finds them, and at
// the end, each path whole: two long ones that differ only in the middle
// are told apart.
func TestRunUninstallFoldersWhole(t *testing.T) {
	long := strings.Repeat("x", 400)
	a, b := `D:\`+long+`\a\`+long, `D:\`+long+`\b\`+long
	fakeSharesFound = []string{a, b}
	t.Cleanup(func() { fakeSharesFound = nil })
	fakeUninstallCmd(t, true, "", installer.Uninstalled{Unattributed: []string{a, b}}, installer.ErrAccountsUntouched)
	var out, eout bytes.Buffer
	if code := runUninstall([]string{"--name", "work", "--yes"}, &out, &eout); code != 3 {
		t.Fatalf("exit %d: %s %s", code, out.String(), eout.String())
	}
	got := out.String()
	if !strings.Contains(got, "This pairing's run accounts were given access to these shared folders: "+a+"; "+b+".\n") ||
		!strings.Contains(got, "may be left on these shared folders: "+a+"; "+b+". An administrator") {
		t.Errorf("out: %s", got)
	}
	if i, j := strings.Index(got, "were given access"), strings.Index(got, "may be left"); i < 0 || j < i {
		t.Errorf("the folders found are not shown first: %s", got)
	}
}
