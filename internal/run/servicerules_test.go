package run

import (
	"context"
	"errors"
	"io/fs"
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

// TestAdminOnlyTree: the folders above the root get the rule for a
// folder above; the root and every entry below it, at any depth, files
// and folders alike, get the full rule; the walk goes on past a refused
// entry and counts them all; a tree over the bound is refused.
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
	helper := filepath.Join(deep, "git-remote-https.exe")
	hosts := filepath.Join(root, "etc", "hosts")
	services := filepath.Join(root, "etc", "services")
	for _, f := range []string{helper, hosts, services} {
		if err := os.WriteFile(f, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldAt, oldMax := adminOnlyAt, maxTreeEntries
	t.Cleanup(func() { adminOnlyAt, maxTreeEntries = oldAt, oldMax })
	full, above := map[string]bool{}, map[string]bool{}
	adminOnlyAt = func(p string, parent bool) error {
		if parent {
			above[p] = true
		} else {
			full[p] = true
		}
		return nil
	}
	if err := AdminOnlyTree(context.Background(), root, nil); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{root, filepath.Join(root, "cmd"), filepath.Join(root, "etc"), filepath.Join(root, "ucrt64"),
		filepath.Join(root, "ucrt64", "libexec"), deep, helper, hosts, services} {
		if !full[p] {
			t.Errorf("%s was not checked by the full rule", p)
		}
	}
	if !above[tmp] || full[tmp] {
		t.Errorf("the folder above the root: full %v, above %v", full[tmp], above[tmp])
	}
	adminOnlyAt = func(p string, parent bool) error {
		if p == hosts || p == services || p == helper {
			return errors.New("is owned by S-1-5-21-1")
		}
		return nil
	}
	err = AdminOnlyTree(context.Background(), root, nil)
	var te *TreeError
	if !errors.As(err, &te) || te.Count != 3 || len(te.Refused) != 3 {
		t.Fatalf("three files refused: %v", err)
	}
	if !strings.Contains(err.Error(), "3 entries of "+root) {
		t.Errorf("the refusal: %v", err)
	}
	adminOnlyAt = func(p string, parent bool) error {
		if p == filepath.Join(root, "ucrt64", "libexec") {
			return errors.New("can be changed by S-1-5-32-545 (access 0x2)")
		}
		if p == helper {
			t.Errorf("a folder that was refused was walked")
		}
		return nil
	}
	if err := AdminOnlyTree(context.Background(), root, nil); !errors.As(err, &te) || te.Count != 1 || te.Refused[0].Path != filepath.Join(root, "ucrt64", "libexec") {
		t.Fatalf("a folder deep in the tree: %v", err)
	}
	adminOnlyAt = func(string, bool) error { return nil }
	maxTreeEntries = 4
	if err := AdminOnlyTree(context.Background(), root, nil); err == nil || !strings.Contains(err.Error(), "too many to check") {
		t.Fatalf("a tree over the bound: %v", err)
	}
}

// TestAdminOnlyTreeStops: a context ended before the walk checks
// nothing; one ended during it stops it between two entries; either
// way the error is the context's, never a pass and never a refusal.
func TestAdminOnlyTreeStops(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(tmp, "Git")
	for _, d := range []string{"a", "b", "c", "d"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldAt := adminOnlyAt
	t.Cleanup(func() { adminOnlyAt = oldAt })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	checked := 0
	adminOnlyAt = func(string, bool) error { checked++; return nil }
	if err := AdminOnlyTree(ctx, root, nil); !errors.Is(err, context.Canceled) || checked != 0 {
		t.Fatalf("ended before: %v, %d checked", err, checked)
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	below := 0
	adminOnlyAt = func(p string, parent bool) error {
		if !parent && p != root {
			below++
			if below == 2 {
				cancel()
			}
		}
		return nil
	}
	if err := AdminOnlyTree(ctx, root, nil); !errors.Is(err, context.Canceled) || below != 2 {
		t.Fatalf("ended during: %v, %d entries below the root checked", err, below)
	}
	// Ended during the last entry: the walk is over, and still no pass.
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	adminOnlyAt = func(p string, parent bool) error {
		if p == filepath.Join(root, "d") {
			cancel()
		}
		return nil
	}
	if err := AdminOnlyTree(ctx, root, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("ended at the last entry: %v", err)
	}
}

// TestAdminOnlyTreeSkip: an entry skip names is passed by, never
// opened, only when it lacks the directory attribute; a folder of such a
// name is checked and walked like any other, and so is an entry whose
// attributes can't be read.
func TestAdminOnlyTreeSkip(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(tmp, "Git")
	etc := filepath.Join(root, "etc")
	if err := os.MkdirAll(filepath.Join(etc, "services"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"hosts", "mtab", "gitconfig", filepath.Join("services", "inner")} {
		if err := os.WriteFile(filepath.Join(etc, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldAt, oldDir := adminOnlyAt, dirAttributeAt
	t.Cleanup(func() { adminOnlyAt, dirAttributeAt = oldAt, oldDir })
	checked := map[string]bool{}
	skip := func(rel string) bool {
		for _, n := range []string{"hosts", "mtab", "services"} {
			if rel == filepath.Join("etc", n) {
				return true
			}
		}
		return false
	}
	// Every file is refused; the root and the folders pass, so the walk
	// goes on.
	adminOnlyAt = func(p string, parent bool) error {
		if !parent {
			checked[p] = true
		}
		if fi, err := os.Lstat(p); parent || (err == nil && fi.IsDir()) {
			return nil
		}
		return errors.New("is owned by S-1-5-21-1")
	}
	// mtab's attributes can't be read: it is checked.
	dirAttributeAt = func(e fs.DirEntry) (bool, error) {
		if e.Name() == "mtab" {
			return false, errors.New("access denied")
		}
		return dirAttribute(e)
	}
	err = AdminOnlyTree(context.Background(), root, skip)
	var te *TreeError
	if !errors.As(err, &te) || te.Count != 3 {
		t.Fatalf("AdminOnlyTree: %v; want etc\\mtab, etc\\gitconfig and etc\\services\\inner refused", err)
	}
	if checked[filepath.Join(etc, "hosts")] {
		t.Error("etc\\hosts, a file of a skipped name, was checked")
	}
	for _, p := range []string{etc, filepath.Join(etc, "gitconfig"), filepath.Join(etc, "mtab"),
		filepath.Join(etc, "services"), filepath.Join(etc, "services", "inner")} {
		if !checked[p] {
			t.Errorf("%s was not checked", p)
		}
	}
}
