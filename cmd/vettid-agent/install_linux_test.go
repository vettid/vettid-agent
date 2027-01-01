//go:build linux && linuxinstall

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
	installer "github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/syscred"
)

// fakeInstallSystem is a computer that passes every check, or fails one.
type fakeInstallSystem struct {
	euid   int
	kernel string
}

const passwdText = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n"

func (f fakeInstallSystem) Euid() int { return f.euid }
func (f fakeInstallSystem) ReadFile(p string) ([]byte, error) {
	switch p {
	case "/etc/passwd":
		return []byte(passwdText), nil
	case "/etc/group":
		return []byte("root:x:0:\nalice:x:1000:\n"), nil
	case "/proc/sys/kernel/core_pattern":
		return []byte("core\n"), nil
	case "/proc/sys/vm/memfd_noexec":
		return []byte("0\n"), nil
	}
	return nil, errors.New("no such file")
}
func (f fakeInstallSystem) Stat(p string, _ bool) (installer.FileStat, bool, error) {
	switch p {
	case "/usr/bin/systemctl", "/usr/bin/pkaction", "/usr/bin/dpkg":
		return installer.FileStat{Regular: true, Exec: true, Size: 1}, true, nil
	case "/var/lib/dpkg/status", "/etc/passwd", "/etc/group", "/proc/sys/kernel/core_pattern", "/proc/sys/vm/memfd_noexec":
		return installer.FileStat{Regular: true, Size: 1}, true, nil
	}
	return installer.FileStat{}, false, nil
}
func (f fakeInstallSystem) ReadDir(string) ([]string, error) { return nil, nil }
func (f fakeInstallSystem) KernelRelease() (string, error)   { return f.kernel, nil }
func (f fakeInstallSystem) CgroupV2() (bool, error)          { return true, nil }
func (f fakeInstallSystem) Output(prog string, _ ...string) (string, int, error) {
	switch prog {
	case "/usr/bin/systemctl":
		return "systemd 255 (255.4)\n", 0, nil
	case "/usr/bin/pkaction":
		return "pkaction version 124\n", 0, nil
	}
	return "", 1, nil
}
func (f fakeInstallSystem) HasTPM2() (syscred.Kind, error) { return syscred.TPMUsable, nil }
func (f fakeInstallSystem) TrialSeal(string) error         { return nil }
func (f fakeInstallSystem) PrivateMqueue() (bool, error)   { return true, nil }
func (f fakeInstallSystem) NoSwap() (bool, error)          { return true, nil }
func (f fakeInstallSystem) CheckRunPaths(p []string) ([]string, error) {
	return p, nil
}

// countMaker is a computer that install makes things on: every call is
// counted, and the one named in fail gives an error.
type countMaker struct {
	calls []string
	fail  string
	next  uint32
}

func (m *countMaker) rec(k string) error {
	m.calls = append(m.calls, k)
	if strings.HasPrefix(k, m.fail) && m.fail != "" {
		return errors.New("refused")
	}
	return nil
}
func (m *countMaker) LockInstall() (func() error, error) {
	if err := m.rec("LockInstall"); err != nil {
		return nil, err
	}
	return func() error { return m.rec("UnlockInstall") }, nil
}
func (m *countMaker) RemoveLock(string) error { return m.rec("RemoveLock") }
func (m *countMaker) CheckTools() error       { return m.rec("CheckTools") }
func (m *countMaker) AddGroup(n string) (uint32, error) {
	m.next++
	return m.next, m.rec("AddGroup " + n)
}
func (m *countMaker) AddUser(n string) (uint32, uint32, error) {
	m.next++
	return m.next, m.next, m.rec("AddUser " + n)
}
func (m *countMaker) AddToGroup(u, g string) error      { return m.rec("AddToGroup") }
func (m *countMaker) RemoveFromGroup(u, g string) error { return m.rec("RemoveFromGroup") }
func (m *countMaker) RemoveUser(n string) error         { return m.rec("RemoveUser") }
func (m *countMaker) RemoveGroup(n string) error        { return m.rec("RemoveGroup") }
func (m *countMaker) MakeFolder(f installer.FolderSpec) (bool, error) {
	return true, m.rec("MakeFolder")
}
func (m *countMaker) RemoveFolder(string) error { return m.rec("RemoveFolder") }
func (m *countMaker) MakeLock(string) (bool, error) {
	return true, m.rec("MakeLock")
}
func (m *countMaker) MakeFile(string, []byte, uint32, uint32, uint32) error {
	return m.rec("MakeFile")
}
func (m *countMaker) CopyProgram(string) (bool, error) { return true, m.rec("CopyProgram") }
func (m *countMaker) RemoveFile(string) error          { return m.rec("RemoveFile") }
func (m *countMaker) CheckApart(string, channel.ServiceConfig, uint32) error {
	return m.rec("CheckApart")
}

var theMaker = &countMaker{}

func runWith(t *testing.T, sys fakeInstallSystem, stdin string, args ...string) (int, string, string) {
	t.Helper()
	oldSys, oldIn, oldMk := installSystem, installStdin, installMaker
	defer func() { installSystem, installStdin, installMaker = oldSys, oldIn, oldMk }()
	installSystem, installStdin, installMaker = sys, strings.NewReader(stdin), theMaker
	var out, errOut bytes.Buffer
	code := runInstall(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

const stubText = "vettid-agent install: not yet available on this system\n"

func TestInstallTaggedBuild(t *testing.T) {
	*theMaker = countMaker{}
	good := fakeInstallSystem{kernel: "6.8.0"}
	// Everything passes and is confirmed: the stub's text and exit 2.
	code, out, errOut := runWith(t, good, "", "--name", "work", "--member", "alice", "--yes")
	if code != 2 || errOut != stubText || !strings.Contains(out, "(uid 1000)") {
		t.Errorf("yes: %d %q %q", code, out, errOut)
	}
	code, _, errOut = runWith(t, good, "y\n", "--name", "work", "--member", "alice")
	if code != 2 || errOut != stubText {
		t.Errorf("answered y: %d %q", code, errOut)
	}
	// --upgrade is refused until a later part.
	code, out, errOut = runWith(t, good, "", "--upgrade", "--name", "work")
	if code != 2 || errOut != stubText || out != "" {
		t.Errorf("upgrade: %d %q %q", code, out, errOut)
	}
	// A no, a refusal and a usage error do not say "not yet available".
	code, out, errOut = runWith(t, good, "n\n", "--name", "work", "--member", "alice")
	if code != 1 || !strings.HasSuffix(out, "Nothing was installed.\n") || errOut != "" {
		t.Errorf("no: %d %q %q", code, out, errOut)
	}
	code, _, errOut = runWith(t, fakeInstallSystem{kernel: "5.13.0"}, "", "--name", "work", "--member", "alice", "--yes")
	if code != 1 || !strings.Contains(errOut, "Linux 5.14 or later (this is 5.13.0)") {
		t.Errorf("refusal: %d %q", code, errOut)
	}
	code, _, errOut = runWith(t, fakeInstallSystem{euid: 1000, kernel: "6.8.0"}, "", "--name", "work", "--member", "alice", "--yes")
	if code != 1 || errOut != "vettid-agent install: Run this as an administrator (with sudo).\n" {
		t.Errorf("not root: %d %q", code, errOut)
	}
	if code, _, _ := runWith(t, good, ""); code != 2 {
		t.Errorf("usage: %d", code)
	}
	// Uninstall keeps the stub text.
	var o, e bytes.Buffer
	if code := runUninstall(nil, &o, &e); code != 2 || e.String() != "vettid-agent uninstall: not yet available on this system\n" {
		t.Errorf("uninstall: %d %q", code, e.String())
	}
}

// Nothing is made before the person agreed, or when a check refuses, or for
// --upgrade; after the confirmation the accounts, folders and files are made;
// a step that fails ends the command with its text and not the stub's.
func TestInstallMakesOnlyAfterTheConfirmation(t *testing.T) {
	good := fakeInstallSystem{kernel: "6.8.0"}
	for name, tc := range map[string]struct {
		sys   fakeInstallSystem
		stdin string
		args  []string
	}{
		"answered no":     {good, "n\n", []string{"--name", "work", "--member", "alice"}},
		"no answer":       {good, "", []string{"--name", "work", "--member", "alice"}},
		"a check refuses": {fakeInstallSystem{kernel: "5.13.0"}, "", []string{"--name", "work", "--member", "alice", "--yes"}},
		"not root":        {fakeInstallSystem{euid: 1000, kernel: "6.8.0"}, "", []string{"--name", "work", "--member", "alice", "--yes"}},
		"upgrade":         {good, "", []string{"--upgrade", "--name", "work"}},
		"usage":           {good, "", nil},
	} {
		*theMaker = countMaker{}
		runWith(t, tc.sys, tc.stdin, tc.args...)
		if len(theMaker.calls) != 0 {
			t.Errorf("%s: made %v", name, theMaker.calls)
		}
	}
	*theMaker = countMaker{}
	code, _, errOut := runWith(t, good, "y\n", "--name", "work", "--member", "alice")
	if code != 2 || errOut != stubText || len(theMaker.calls) == 0 || theMaker.calls[0] != "LockInstall" || theMaker.calls[1] != "CheckTools" || theMaker.calls[len(theMaker.calls)-2] != "CheckApart" || theMaker.calls[len(theMaker.calls)-1] != "UnlockInstall" {
		t.Errorf("answered y: %d %q %v", code, errOut, theMaker.calls)
	}
	// A step that fails: its text, exit 1, and what was made is undone.
	*theMaker = countMaker{fail: "CopyProgram"}
	code, out, errOut := runWith(t, good, "", "--name", "work", "--member", "alice", "--yes")
	if code != 1 || !strings.HasPrefix(errOut, "vettid-agent install: The connector could not copy the program to /usr/local/libexec/vettid-agent/vettid-agent (refused).") ||
		strings.Contains(errOut, "not yet available") || !strings.Contains(out, "(uid 1000)") {
		t.Errorf("a failed step: %d %q %q", code, out, errOut)
	}
	if last := theMaker.calls[len(theMaker.calls)-2]; last != "RemoveUser" || theMaker.calls[len(theMaker.calls)-1] != "UnlockInstall" {
		t.Errorf("not undone: %v", theMaker.calls)
	}
}
