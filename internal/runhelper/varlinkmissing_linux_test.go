//go:build linux

package runhelper

import (
	"io"
	"log/slog"
	"os"
	"testing"
	"time"
)

// With the seam on, an absent varlink.json is "not checked"; with it off (the
// runtest build's default) it is the state with no judging
// (AGENT-LINUX-CHECKER §8, "The file as built").
func TestVarlinkAbsentSeam(t *testing.T) {
	old := absentVarlinkIsMissing
	t.Cleanup(func() { absentVarlinkIsMissing = old })
	const name = "vtnofile"
	if _, st := ReadVarlinkFile(name); st != VarlinkAbsent {
		t.Skip("this computer has a file for the test pairing")
	}
	absentVarlinkIsMissing = true
	if _, st := readVarlinkState(name); st != VarlinkMissing {
		t.Errorf("seam on, no file: state %v", st)
	}
	absentVarlinkIsMissing = false
	if _, st := readVarlinkState(name); st != VarlinkAbsent {
		t.Errorf("seam off, no file: state %v", st)
	}
}

// The guard refuses with its own code, does not latch, and leaves the hidden
// list the four fixed paths (the bus, systemd's private socket, the Manager's
// and userdb, all absent under the unit's tmpfs).
func TestHiddenMissingFileRefuses(t *testing.T) {
	h := newHiddenTree(t)
	h.cfg.State = VarlinkMissing
	g, fired := h.start()
	if c := g.Check(time.Time{}); c != HiddenNoFile {
		t.Fatalf("%q", c)
	}
	expectQuiet(t, fired)
	if len(g.hidden) != 4 {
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
