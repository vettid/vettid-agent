package run

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// withServiceRules sets serviceRules for one test, with adminOnlyAt
// replaced by fake.
func withServiceRules(t *testing.T, fake func(string, bool) error) {
	t.Helper()
	oldRules, oldAt, oldEntries := serviceRules.Load(), adminOnlyAt, folderEntriesAt
	serviceRules.Store(true)
	adminOnlyAt = fake
	folderEntriesAt = func(string) error { return nil }
	t.Cleanup(func() { serviceRules.Store(oldRules); adminOnlyAt = oldAt; folderEntriesAt = oldEntries })
}

// Under the service rules a program's folder is checked for its other
// files; without them it isn't.
func TestServiceRulesFolderEntries(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "tools")
	prog := filepath.Join(folder, "tool")
	withServiceRules(t, func(string, bool) error { return nil })
	var listed string
	folderEntriesAt = func(dir string) error { listed = dir; return errors.New("helper.dll is owned by S-1-5-21-1") }
	if err := programUnchangeable(prog); err == nil || listed != folder || !strings.Contains(err.Error(), "helper.dll") {
		t.Fatalf("%q %v", listed, err)
	}
	serviceRules.Store(false)
	oldW := writableAt
	writableAt = func(string, bool) (bool, error) { return false, nil }
	t.Cleanup(func() { writableAt = oldW })
	listed = ""
	if err := programUnchangeable(prog); err != nil || listed != "" {
		t.Fatalf("same-account mode: %q %v", listed, err)
	}
}

// Under the separate-account rules the walk asks adminOnlyAt, never the
// token check (writableAt): every level, with the same parent levels.
func TestServiceRulesWalk(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "tools")
	prog := filepath.Join(folder, "tool")
	oldW := writableAt
	writableAt = func(string, bool) (bool, error) {
		t.Fatal("the token check was used under the service rules")
		return false, nil
	}
	t.Cleanup(func() { writableAt = oldW })
	var seen []string
	withServiceRules(t, func(p string, parent bool) error {
		if parent {
			seen = append(seen, p+" parent")
		} else {
			seen = append(seen, p)
		}
		return nil
	})
	if err := programUnchangeable(prog); err != nil {
		t.Fatal(err)
	}
	// The program and its own folder get the full rule, the rest the
	// parent rule, up to the root.
	if len(seen) < 3 || seen[0] != prog || seen[1] != folder || seen[2] != filepath.Dir(folder)+" parent" {
		t.Fatalf("levels %q", seen)
	}
	if last := seen[len(seen)-1]; !strings.HasSuffix(last, " parent") || filepath.Dir(strings.TrimSuffix(last, " parent")) != strings.TrimSuffix(last, " parent") {
		t.Fatalf("the walk stopped before the root: %q", seen)
	}
}

// A refusal names the level and says what is needed.
func TestServiceRulesRefusal(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "tools")
	prog := filepath.Join(folder, "tool")
	withServiceRules(t, func(p string, _ bool) error {
		if p == folder {
			return errors.New("can be changed by S-1-5-32-545 (access 0x2)")
		}
		return nil
	})
	err := programUnchangeable(prog)
	if err == nil || !strings.Contains(err.Error(), "its folder "+folder+" can be changed by S-1-5-32-545") ||
		!strings.Contains(err.Error(), "only an administrator can change") {
		t.Fatalf("%v", err)
	}
}

// Under the service rules a pin no longer stands in for the check: the
// pinned program is checked as any other (AGENT-PLAN §4.9).
func TestServiceRulesCheckPinnedPrograms(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tool")
	oldPlain := checkPlain
	checkPlain = func(string) error { return nil }
	t.Cleanup(func() { checkPlain = oldPlain })
	withServiceRules(t, func(string, bool) error { return errors.New("can be changed by S-1-5-11 (access 0x2)") })
	if _, err := checked(p, p); err == nil || !strings.Contains(err.Error(), "S-1-5-11") {
		t.Fatalf("a pinned program in a folder others can change: %v", err)
	}
	serviceRules.Store(false)
	if got, err := checked(p, p); err != nil || got != p {
		t.Fatalf("same-account mode, pinned: %q %v", got, err)
	}
}
