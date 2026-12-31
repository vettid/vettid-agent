//go:build linux

package checker

import (
	"os"
	"path/filepath"
	"testing"
)

// Each owner check of the alternatives step alone: with one thing owned by
// someone else and the rest root's, the step is refused. As root, with
// VETTID_TEST_LINUX_ROOT=1.
func TestRootJudgeLinksAlternativesOwnerEachAlone(t *testing.T) {
	rootTest(t)
	const other = 65534
	f, c := altFixture(t)
	c.AltOwner = 0
	// the fixture's folders and files are root's here, since the test is
	step := linkStep{path: altDir + "/x.policy", target: actionsDir + "/x.server.choice"}
	if !c.altCounts(step) {
		t.Fatal("the fixture was refused")
	}
	for name, p := range map[string]string{
		"the link":          filepath.Join(f.root, altDir, "x.policy"),
		"/etc/alternatives": filepath.Join(f.root, "etc/alternatives"),
		"/etc":              filepath.Join(f.root, "etc"),
	} {
		if err := os.Lchown(p, other, -1); err != nil {
			t.Fatal(err)
		}
		if c.altCounts(step) {
			t.Errorf("%s owned by someone else, and the step counted", name)
		}
		if err := os.Lchown(p, 0, -1); err != nil {
			t.Fatal(err)
		}
		if !c.altCounts(step) {
			t.Errorf("%s restored, and the step was refused", name)
		}
	}
	// the unit's file
	c.AltWatched = nil
	unit := filepath.Join(c.Root, PolicyWatchUnit)
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	enableAltWatch(t, c)
	if err := os.WriteFile(unit, []byte("[Path]\nPathChanged=%f\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !c.altWatched() {
		t.Fatal("the unit was refused")
	}
	if err := os.Chown(unit, other, -1); err != nil {
		t.Fatal(err)
	}
	if c.altWatched() {
		t.Error("the unit's file owned by someone else, and the watch counted")
	}
	if c.altCounts(step) {
		t.Error("the unit's file owned by someone else, and the step counted")
	}
}
