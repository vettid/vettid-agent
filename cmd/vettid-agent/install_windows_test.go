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

// fakeInstall replaces install's seams: the member resolves to bob, the
// checks pass unless checkErr is set, and the install is recorded.
type fakeInstall struct {
	checkErr, runErr error
	note             string
	ran              []installer.Options
}

func withFakeInstall(t *testing.T, answer string) *fakeInstall {
	t.Helper()
	f := &fakeInstall{}
	oldR, oldC, oldRun, oldP, oldIn := installResolve, installCheck, installRun, installProgram, installStdin
	t.Cleanup(func() {
		installResolve, installCheck, installRun, installProgram, installStdin = oldR, oldC, oldRun, oldP, oldIn
	})
	installResolve = func(name string) (installer.Member, error) {
		if name != "bob" {
			return installer.Member{}, fmt.Errorf("%w: no account %q", installer.ErrNotUser, name)
		}
		return installer.Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"}, nil
	}
	installCheck = func(installer.Member) error { return f.checkErr }
	installProgram = func() (string, error) { return `C:\build\vettid-agent.exe`, nil }
	installRun = func(o installer.Options) (installer.Installed, error) {
		f.ran = append(f.ran, o)
		in := installer.Installed{Service: "vettid-agent-" + o.Name, ProgramDir: `C:\Program Files\VettID\` + o.Name,
			Program: `C:\Program Files\VettID\` + o.Name + `\vettid-agent.exe`, Config: `C:\ProgramData\VettID\agent\` + o.Name + ".json", RunConfig: `C:\ProgramData\VettID\agent\` + o.Name + ".run.json", Launcher: true,
			Runners: []string{"vtdr-0000aaaa-1", "vtdr-0000aaaa-2"}, Note: f.note,
			Shortcuts: []string{`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\VettID\Pair ` + o.Name + `.lnk`,
				`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\VettID\Forget ` + o.Name + `.lnk`}}
		if errors.Is(f.runErr, installer.ErrRunnersNotStored) || errors.Is(f.runErr, installer.ErrRunnersUnknown) {
			// Installed, and the error says runs stay off.
			return in, f.runErr
		}
		if f.runErr != nil {
			// As Install: nothing installed, its note kept.
			return installer.Installed{Note: f.note}, f.runErr
		}
		return in, nil
	}
	installStdin = strings.NewReader(answer)
	return f
}

func TestInstallCommand(t *testing.T) {
	const account = `the account PC\bob (S-1-5-21-1-2-3-1001)`
	for _, c := range []struct {
		name     string
		args     []string
		answer   string
		checkErr error
		runErr   error
		rc       int
		ran      bool
		out, err string
	}{
		{name: "no flags", args: nil, rc: 2, err: "Usage: vettid-agent install"},
		{name: "no member", args: []string{"--name", "work"}, rc: 2, err: "Usage:"},
		{name: "an extra argument", args: []string{"--name", "work", "--member", "bob", "x"}, rc: 2, err: "Usage:"},
		{name: "a reserved name", args: []string{"--name", "com0", "--member", "bob"}, rc: 2, err: `"com0" is not a pairing's name`},
		{name: "no such account", args: []string{"--name", "work", "--member", "eve"}, rc: 1, err: "eve is not a user account on this computer"},
		{name: "an administrator", args: []string{"--name", "work", "--member", "bob"}, checkErr: installer.ErrAdministrator, rc: 1, err: `PC\bob is an administrator on this computer.`},
		{name: "answered no", args: []string{"--name", "work", "--member", "bob"}, answer: "n\n", rc: 1, out: account + ".\nIs this the account the agent runs in? Install it? [y/N] Nothing was installed.\n"},
		{name: "no answer", args: []string{"--name", "work", "--member", "bob"}, answer: "", rc: 1, out: "Nothing was installed."},
		{name: "answered yes", args: []string{"--name", "work", "--member", "bob"}, answer: " Yes \n", rc: 0, ran: true, out: "Installed the service vettid-agent-work"},
		{name: "--yes", args: []string{"--name", "work", "--member", "bob", "--yes"}, rc: 0, ran: true, out: account},
		{name: "the run accounts", args: []string{"--name", "work", "--member", "bob", "--yes"}, rc: 0, ran: true, out: "Made the run accounts vtdr-0000aaaa-1 and vtdr-0000aaaa-2.\n"},
		{name: "the shortcuts", args: []string{"--name", "work", "--member", "bob", "--yes"}, rc: 0, ran: true,
			out: `Made the Start menu shortcuts in C:\ProgramData\Microsoft\Windows\Start Menu\Programs\VettID: "Pair work" and "Forget work". Each asks for an administrator's consent; before giving it, select "Show more details" and check that the program is C:\Program Files\VettID\work\vettid-agent.exe.` + "\n"},
		{name: "the hand-over failed", args: []string{"--name", "work", "--member", "bob", "--yes"},
			runErr: fmt.Errorf("%w: handing over the runner passwords: the service refused them", installer.ErrRunnersNotStored), rc: 1, ran: true,
			out: "Installed the service vettid-agent-work",
			err: "The connector is installed, but it can't run programs yet: its run accounts' passwords could not be handed to its service (handing over the runner passwords: the service refused them). Runs stay held until they are; this release can't hand them over again."},
		{name: "the hand-over's outcome unknown", args: []string{"--name", "work", "--member", "bob", "--yes"},
			runErr: fmt.Errorf("%w: its answer was lost; asking it again: pipe busy", installer.ErrRunnersUnknown), rc: 1, ran: true,
			out: `"C:\Program Files\VettID\work\vettid-agent.exe" status --name work`,
			err: "whether its run accounts' passwords reached its service is not known (its answer was lost; asking it again: pipe busy). Runs work only if they did."},
		{name: "a name in use", args: []string{"--name", "work", "--member", "bob", "--yes"}, runErr: fmt.Errorf("%w: the service vettid-agent-work exists", installer.ErrInstalled), rc: 1, ran: true,
			err: "A connector of this name is already installed on this computer (the service vettid-agent-work exists)."},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := withFakeInstall(t, c.answer)
			f.checkErr, f.runErr = c.checkErr, c.runErr
			var out, errOut bytes.Buffer
			rc := run(append([]string{"install"}, c.args...), &out, &errOut)
			if rc != c.rc || (len(f.ran) > 0) != c.ran || !strings.Contains(out.String(), c.out) || !strings.Contains(errOut.String(), c.err) {
				t.Errorf("exit %d (want %d), ran %v (want %v)\nstdout %q\nstderr %q", rc, c.rc, len(f.ran) > 0, c.ran, out.String(), errOut.String())
			}
			if c.ran && (f.ran[0].Name != "work" || f.ran[0].Member.SID != "S-1-5-21-1-2-3-1001" || f.ran[0].Program != `C:\build\vettid-agent.exe` || f.ran[0].SendRunners == nil || f.ran[0].RunnersStored == nil) {
				t.Errorf("installed %+v", f.ran[0])
			}
		})
	}
}

// --yes still prints the account and its SID; without it, nothing is
// installed until the person answers.
func TestInstallPrintsAccountEitherWay(t *testing.T) {
	f := withFakeInstall(t, "")
	var out, errOut bytes.Buffer
	if rc := run([]string{"install", "--name", "work", "--member", "bob", "--yes"}, &out, &errOut); rc != 0 {
		t.Fatalf("exit %d: %s", rc, errOut.String())
	}
	if !strings.Contains(out.String(), `PC\bob (S-1-5-21-1-2-3-1001)`) || strings.Contains(out.String(), "[y/N]") || len(f.ran) != 1 {
		t.Errorf("stdout %q", out.String())
	}
	if !strings.Contains(out.String(), `"C:\Program Files\VettID\work\vettid-agent.exe" pair --name work`) {
		t.Errorf("no pair line: %q", out.String())
	}
}

// A failed hand-over prints what was installed, the refusal, how to see
// whether runs are held (by the installed program's path, with a command
// this release has), and the pair line: the pairing works without runs.
// A note is printed after a good install.
func TestInstallHandOverOutput(t *testing.T) {
	f := withFakeInstall(t, "")
	f.runErr = fmt.Errorf("%w: starting the service: it stopped at once", installer.ErrRunnersNotStored)
	var out, errOut bytes.Buffer
	if rc := run([]string{"install", "--name", "work", "--member", "bob", "--yes"}, &out, &errOut); rc != 1 {
		t.Fatalf("exit %d", rc)
	}
	for _, want := range []string{"Made the run accounts", `"C:\Program Files\VettID\work\vettid-agent.exe" status --name work`, `"C:\Program Files\VettID\work\vettid-agent.exe" pair --name work`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout lacks %q: %q", want, out.String())
		}
	}
	if strings.Contains(out.String()+errOut.String(), "uninstall") || strings.Contains(out.String()+errOut.String(), "--upgrade") {
		t.Errorf("names a command this release lacks: %q %q", out.String(), errOut.String())
	}
	f = withFakeInstall(t, "")
	f.note = "The service could not be stopped after the hand-over."
	out.Reset()
	if rc := run([]string{"install", "--name", "work", "--member", "bob", "--yes"}, &out, &errOut); rc != 0 || !strings.Contains(out.String(), f.note+"\n") {
		t.Errorf("exit %d, stdout %q", rc, out.String())
	}
}

// A refused install prints its note (a check service Windows still
// lists) before the refusal.
func TestInstallRefusedKeepsNote(t *testing.T) {
	f := withFakeInstall(t, "")
	f.note = "The member-check service x is marked for deletion, but Windows still lists it."
	f.runErr = fmt.Errorf("%w: %w", installer.ErrInstallFailed, errors.New("the member's token"))
	var out, errOut bytes.Buffer
	if rc := run([]string{"install", "--name", "work", "--member", "bob", "--yes"}, &out, &errOut); rc != 1 || !strings.Contains(out.String(), f.note+"\n") {
		t.Errorf("exit %d\nstdout %q\nstderr %q", rc, out.String(), errOut.String())
	}
}
