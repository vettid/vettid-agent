//go:build linux

package runhelper

// The unit's tmpfs over /run/systemd (AGENT-LINUX-RUNTIME §6): /run/systemd/
// private, io.systemd.Manager and userdb are hidden by not being there, and
// what is there that is not one of the empty nodes shows through.

import (
	"os"
	"testing"
	"time"
)

// Under the tmpfs the three paths are absent, which is hidden: the guard is
// clear, with the nodes readable or not (they are only read to compare).
func TestHiddenAbsentIsHidden(t *testing.T) {
	for name, nodes := range map[string]bool{"nodes readable": true, "nodes unreadable": false} {
		h := newHiddenTree(t)
		if !nodes {
			if err := os.RemoveAll(h.sys("inaccessible")); err != nil {
				t.Fatal(err)
			}
		}
		g, fired := h.start()
		if c := g.Check(time.Time{}); c != "" {
			t.Errorf("%s: %q", name, c)
		}
		expectQuiet(t, fired)
	}
}

// A path of the three that is there and is not one of the nodes shows
// through: the unit is not the one with the tmpfs (an old unit, which leaves
// /run/systemd and its userdb folder in view), and every run is refused.
func TestHiddenTmpfsPathsShowingThroughLatch(t *testing.T) {
	cases := map[string]func(h *hiddenTree){
		"private as a socket":  func(h *hiddenTree) { sockAt(t, h.sys("private")).Close() },
		"Manager as a socket":  func(h *hiddenTree) { sockAt(t, h.sys("io.systemd.Manager")).Close() },
		"userdb as the folder": func(h *hiddenTree) { _ = os.Mkdir(h.sys("userdb"), 0o755) },
	}
	for name, mk := range cases {
		h := newHiddenTree(t)
		mk(h)
		g, fired := h.start()
		expectFired(t, fired, HiddenShown)
		if c := g.Check(time.Time{}); c != HiddenShown {
			t.Errorf("%s: %q", name, c)
		}
	}
}

// With the nodes not readable, a path that is there cannot be compared with
// them: not checked, as before (fail closed), and still no latch.
func TestHiddenTmpfsPathsWithNoNodesRefuse(t *testing.T) {
	h := newHiddenTree(t)
	if err := os.RemoveAll(h.sys("inaccessible")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(h.sys("userdb"), 0o755); err != nil {
		t.Fatal(err)
	}
	g, fired := h.start()
	if c := g.Check(time.Time{}); c != HiddenNodes {
		t.Errorf("%q", c)
	}
	expectQuiet(t, fired)
}

// The folders the unit shows are still judged: a socket under resolve that
// serves what it must not, and is on neither list, is hidden; one the file
// lists as hidden and that shows through latches.
func TestHiddenShownFoldersAreStillJudged(t *testing.T) {
	h := newHiddenTree(t)
	h.cfg.File, h.cfg.State = VarlinkFile{V: 1}, VarlinkValid
	g, fired := h.start()
	if c := g.Check(time.Time{}); c != "" {
		t.Fatalf("%q", c)
	}
	fakeVarlink(t, h.sys("resolve/io.systemd.Resolve.Monitor"), infoBad)
	expectFired(t, fired, HiddenNewSock)
	if c := g.Check(time.Time{}); c != HiddenNewSock {
		t.Errorf("%q", c)
	}
}
