//go:build linux

package runhelper

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An absent varlink.json is "not checked" on an installed unit and is the
// old no-judging state anywhere else (AGENT-LINUX-CHECKER §8).
func TestVarlinkAbsentIsMissingOnAnInstalledUnit(t *testing.T) {
	old := helperInstalled
	t.Cleanup(func() { helperInstalled = old })
	const name = "vtnofile"
	if _, st := ReadVarlinkFile(name); st != VarlinkAbsent {
		t.Skip("this computer has a file for the test pairing")
	}
	helperInstalled = func(n string) bool { return n == name }
	if _, st := readVarlinkState(name); st != VarlinkMissing {
		t.Errorf("installed, no file: state %v", st)
	}
	helperInstalled = func(string) bool { return false }
	if _, st := readVarlinkState(name); st != VarlinkAbsent {
		t.Errorf("not installed, no file: state %v", st)
	}
}

func TestInstalledMarkerIsTheUnitFile(t *testing.T) {
	if got, want := ServiceUnitPath("work"), "/etc/systemd/system/vettid-runhelper-work.service"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
	dir := t.TempDir()
	unit := filepath.Join(dir, "u.service")
	if installedAt(unit) {
		t.Error("an absent unit counts as installed")
	}
	if err := os.WriteFile(unit, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !installedAt(unit) {
		t.Error("a unit file is not installed")
	}
	// A doubt (here: a file in the place of a folder) counts as installed.
	if !installedAt(filepath.Join(unit, "x")) {
		t.Error("a path that can't be looked at counts as absent")
	}
}

// The guard refuses with its own code, does not latch, and leaves the hidden
// list the two fixed paths.
func TestHiddenMissingFileRefuses(t *testing.T) {
	h := newHiddenTree(t)
	h.cfg.State = VarlinkMissing
	g, fired := h.start()
	if c := g.Check(time.Time{}); c != HiddenNoFile {
		t.Fatalf("%q", c)
	}
	expectQuiet(t, fired)
	if len(g.hidden) != 2 {
		t.Errorf("hidden list %v", g.hidden)
	}
	// A socket on neither list is not asked: the judging is off.
	sockAt(t, h.sys("resolve/x.sock")).Close()
	if c := g.Check(time.Time{}); c != HiddenNoFile {
		t.Errorf("%q", c)
	}
}

// At a run start the code is merged into the administrator check's answer, as
// the other hidden-path codes are.
func TestHiddenMissingFileIsNotCheckedAtARunStart(t *testing.T) {
	tr := newHiddenTree(t)
	tr.cfg.State = VarlinkMissing
	h := New(Config{Cleaners: [2]*Cleaner{testCleaner(t, uint32(os.Getuid())), testCleaner(t, uint32(os.Getuid()))},
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Admin: func(uint32) AdminResult { return AdminResult{Result: AdminClear, Gen: 3} }, Hidden: NewHiddenGuard(tr.cfg)})
	defer h.Close()
	r := h.admin(false)
	if r.Result != AdminNotChecked || len(r.Reasons) == 0 || r.Reasons[0] != HiddenNoFile {
		t.Errorf("%+v", r)
	}
	if h.hiddenCode() != "" {
		t.Errorf("latched")
	}
}
