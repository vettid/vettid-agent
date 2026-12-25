package run

import (
	"errors"
	"os"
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

// AdminOnlyFolders uses the separate-account rule whether or not the
// service rules are set: the folder itself with the full rule, every
// folder above it with the parent rule, up to the root; a refusal names
// the level; a path that is not clean and absolute is refused unchecked.
func TestAdminOnlyFolders(t *testing.T) {
	// The temporary folder by its full name: a CI runner's may hold a
	// short name (RUNNER~1), which AdminOnlyFolders refuses.
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(tmp, "VettID", "work")
	oldRules, oldAt, oldW, oldEntries := serviceRules.Load(), adminOnlyAt, writableAt, installEntriesAt
	t.Cleanup(func() {
		serviceRules.Store(oldRules)
		adminOnlyAt, writableAt, installEntriesAt = oldAt, oldW, oldEntries
	})
	var listed []string
	installEntriesAt = func(d string) error { listed = append(listed, d); return nil }
	serviceRules.Store(false)
	writableAt = func(string, bool) (bool, error) {
		t.Fatal("the token check was used")
		return false, nil
	}
	var seen []string
	adminOnlyAt = func(p string, parent bool) error {
		if parent {
			seen = append(seen, p+" parent")
		} else {
			seen = append(seen, p)
		}
		return nil
	}
	if err := AdminOnlyFolders(dir); err != nil {
		t.Fatal(err)
	}
	if len(seen) < 3 || seen[0] != dir || seen[1] != filepath.Dir(dir)+" parent" {
		t.Fatalf("levels %q", seen)
	}
	last := strings.TrimSuffix(seen[len(seen)-1], " parent")
	if filepath.Dir(last) != last {
		t.Fatalf("the walk stopped before the root: %q", seen)
	}
	if serviceRules.Load() {
		t.Fatal("AdminOnlyFolders set the service rules")
	}
	// The files already in the folder are checked, after the walk.
	if len(listed) != 1 || listed[0] != dir {
		t.Fatalf("entries checked in %q", listed)
	}
	installEntriesAt = func(string) error { return errors.New("helper.dll is owned by S-1-5-21-1") }
	if err := AdminOnlyFolders(dir); err == nil || !strings.Contains(err.Error(), "helper.dll") {
		t.Fatalf("a file in the folder: %v", err)
	}
	installEntriesAt = func(string) error { return nil }

	adminOnlyAt = func(p string, _ bool) error {
		if p == filepath.Dir(dir) {
			return errors.New("can be changed by S-1-5-32-545 (access 0x40)")
		}
		return nil
	}
	err = AdminOnlyFolders(dir)
	if err == nil || !strings.Contains(err.Error(), "its folder "+filepath.Dir(dir)+" can be changed by S-1-5-32-545") {
		t.Fatalf("a parent others can replace: %v", err)
	}
	adminOnlyAt = func(p string, _ bool) error {
		if p == dir {
			return errors.New("is owned by S-1-5-21-1")
		}
		return nil
	}
	if err := AdminOnlyFolders(dir); err == nil || !strings.HasPrefix(err.Error(), dir+" is owned by") {
		t.Fatalf("the folder itself: %v", err)
	}

	adminOnlyAt = func(string, bool) error { t.Fatal("checked a bad path"); return nil }
	for _, bad := range []string{"relative", dir + string(filepath.Separator), filepath.Join(dir, "..", "work") + string(filepath.Separator) + "."} {
		if err := AdminOnlyFolders(bad); err == nil || !strings.Contains(err.Error(), "clean absolute") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// Names Windows reads as another folder are refused unchecked.
	for _, bad := range []string{dir + ".", dir + " ", filepath.Join(dir, "x.", "y"), filepath.Join(dir, "a ", "b"),
		dir + "::$INDEX_ALLOCATION", filepath.Join(filepath.Dir(dir), "VETTID~1", "work")} {
		if err := AdminOnlyFolders(bad); err == nil || !strings.Contains(err.Error(), "full name") {
			t.Errorf("%q: %v", bad, err)
		}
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

// AdminOnlyAncestors checks every level, the named folder included, with
// the rule for a folder above, up to the root, and never what the named
// folder holds; an unsafe level is refused by name.
func TestAdminOnlyAncestors(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(tmp, "Program Files")
	oldAt, oldEntries := adminOnlyAt, installEntriesAt
	t.Cleanup(func() { adminOnlyAt, installEntriesAt = oldAt, oldEntries })
	installEntriesAt = func(d string) error {
		t.Errorf("the entries of %s were checked", d)
		return nil
	}
	var seen []string
	adminOnlyAt = func(p string, parent bool) error {
		if !parent {
			t.Errorf("%s checked as the folder itself", p)
		}
		seen = append(seen, p)
		return nil
	}
	if err := AdminOnlyAncestors(dir); err != nil {
		t.Fatal(err)
	}
	if len(seen) < 2 || seen[0] != dir || filepath.Dir(seen[len(seen)-1]) != seen[len(seen)-1] {
		t.Fatalf("levels %q", seen)
	}
	adminOnlyAt = func(p string, _ bool) error {
		if p == tmp {
			return errors.New("can be changed by S-1-5-32-545")
		}
		return nil
	}
	if err := AdminOnlyAncestors(dir); err == nil || !strings.Contains(err.Error(), "its folder "+tmp+" can be changed") {
		t.Errorf("an unsafe folder above: %v", err)
	}
	if err := AdminOnlyAncestors("relative"); err == nil {
		t.Error("a relative path was accepted")
	}
}

// TestAdminOnlyTree: after AdminOnlyFolders' walk up from the root, every
// plain folder below the root, at any depth, gets the rule for the
// folder itself and its entries checked; a refusal deep in the tree is
// the tree's, and a tree with more entries than the bound is refused.
func TestAdminOnlyTree(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(tmp, "Git")
	deep := filepath.Join(root, "ucrt64", "libexec", "git-core")
	for _, d := range []string{deep, filepath.Join(root, "cmd"), filepath.Join(root, "etc")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(deep, "git-remote-https.exe"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	oldAt, oldEntries, oldMax := adminOnlyAt, installEntriesAt, maxTreeEntries
	t.Cleanup(func() { adminOnlyAt, installEntriesAt, maxTreeEntries = oldAt, oldEntries, oldMax })
	checked := map[string]bool{}
	adminOnlyAt = func(p string, parent bool) error {
		if !parent {
			checked[p] = true
		}
		return nil
	}
	listed := map[string]bool{}
	installEntriesAt = func(d string) error { listed[d] = true; return nil }
	if err := AdminOnlyTree(root); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{root, filepath.Join(root, "cmd"), filepath.Join(root, "etc"), filepath.Join(root, "ucrt64"),
		filepath.Join(root, "ucrt64", "libexec"), deep} {
		if !checked[d] || !listed[d] {
			t.Errorf("%s: folder checked %v, entries checked %v", d, checked[d], listed[d])
		}
	}
	installEntriesAt = func(d string) error {
		if d == deep {
			return errors.New("git-remote-https.exe is owned by S-1-5-21-1")
		}
		return nil
	}
	if err := AdminOnlyTree(root); err == nil || !strings.Contains(err.Error(), "git-remote-https.exe") {
		t.Fatalf("a file deep in the tree: %v", err)
	}
	installEntriesAt = func(string) error { return nil }
	adminOnlyAt = func(p string, parent bool) error {
		if p == filepath.Join(root, "ucrt64", "libexec") {
			return errors.New("can be changed by S-1-5-32-545 (access 0x2)")
		}
		return nil
	}
	if err := AdminOnlyTree(root); err == nil || !strings.Contains(err.Error(), "libexec can be changed") {
		t.Fatalf("a folder deep in the tree: %v", err)
	}
	adminOnlyAt = func(string, bool) error { return nil }
	maxTreeEntries = 4
	if err := AdminOnlyTree(root); err == nil || !strings.Contains(err.Error(), "too many to check") {
		t.Fatalf("a tree over the bound: %v", err)
	}
}
