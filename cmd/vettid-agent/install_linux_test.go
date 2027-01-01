//go:build linux && linuxinstall

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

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

func runWith(t *testing.T, sys fakeInstallSystem, stdin string, args ...string) (int, string, string) {
	t.Helper()
	oldSys, oldIn := installSystem, installStdin
	defer func() { installSystem, installStdin = oldSys, oldIn }()
	installSystem, installStdin = sys, strings.NewReader(stdin)
	var out, errOut bytes.Buffer
	code := runInstall(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

const stubText = "vettid-agent install: not yet available on this system\n"

func TestInstallTaggedBuild(t *testing.T) {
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
