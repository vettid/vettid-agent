package install

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/share"
)

// withShares makes the pairing's state folder and records shared folders
// of the names given.
func withShares(t *testing.T, f *fakeUninstall, names ...string) []string {
	t.Helper()
	if err := os.Mkdir(f.state(), 0o755); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	var out []string
	for _, n := range names {
		out = append(out, filepath.Join(root, n))
	}
	f.shares = out
	f.shareErr = map[string]error{}
	f.busy = map[string]int{}
	return out
}

func leftWith(u Uninstalled, s string) string {
	for _, l := range u.Left {
		if strings.Contains(l, s) {
			return l
		}
	}
	return ""
}

// Every share's entries are removed after the sweep, while the state
// folder (and its record) and the run accounts are still there.
func TestUninstallSharesOrder(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a", "b")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil {
		t.Fatalf("Uninstall: %v (left %v)", err, u.Left)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "sweep 2 unshare a unshare b state undeny 1 remove 1") {
		t.Errorf("steps: %s", got)
	}
	for _, d := range ds {
		if !strings.Contains(strings.Join(u.Removed, "\n"), "the shared folder entries on "+d) {
			t.Errorf("%s not named as removed: %v", d, u.Removed)
		}
	}
}

// A folder that is gone, among several: the others are still done, and
// "left" names it with its path, why, what remains by SID, that it gives
// nobody access once the accounts are gone, and how to own the files.
func TestUninstallShareMissingAmongSeveral(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a", "b", "c")
	f.shareErr[ds[1]] = windows.ERROR_FILE_NOT_FOUND
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) {
		t.Fatalf("Uninstall: %v, want ErrUninstallLeft", err)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "unshare a unshare b unshare c state undeny 1 remove 1 undeny 2 remove 2") {
		t.Errorf("steps: %s", got)
	}
	l := leftWith(u, ds[1])
	for _, want := range []string{ds[1], "cannot find the file", "S-1-5-21-1-2-3-2001 and S-1-5-21-1-2-3-2002", "files inside that those accounts own", "give nobody access", `takeown /f "` + ds[1] + `" /r /d y`} {
		if !strings.Contains(l, want) {
			t.Errorf("left for the missing folder lacks %q: %q", want, l)
		}
	}
	if leftWith(u, ds[0]) != "" || leftWith(u, ds[2]) != "" {
		t.Errorf("a folder removed is named as left: %v", u.Left)
	}
}

// A busy folder is tried again before it counts as left.
func TestUninstallShareBusy(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.busy[ds[0]] = 2
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil {
		t.Fatalf("Uninstall: %v (left %v)", err, u.Left)
	}
	if got := strings.Count(strings.Join(f.log, " "), "unshare a"); got != 3 {
		t.Errorf("tried %d times, want 3", got)
	}
	f2 := newFakeUninstall(t)
	ds = withShares(t, f2, "a")
	f2.busy[ds[0]] = 9
	u, _ = Uninstall(UninstallOptions{Name: "work", Forget: f2.forget})
	if got := strings.Count(strings.Join(f2.log, " "), "unshare a"); got != 4 {
		t.Errorf("tried %d times, want 4", got)
	}
	if !strings.Contains(leftWith(u, ds[0]), "being used by another process") {
		t.Errorf("left: %v", u.Left)
	}
}

// An uninstall that ends between two removals leaves the record, and a
// rerun tries every share again.
func TestUninstallSharesCutShortRerun(t *testing.T) {
	f := newFakeUninstall(t)
	withShares(t, f, "a", "b")
	undo := shareUndo
	shareUndo = func(folder string, a share.Accounts, own []string) error {
		err := undo(folder, a, own)
		if filepath.Base(folder) == "a" {
			panic("killed")
		}
		return err
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	}()
	if _, err := os.Lstat(f.state()); err != nil {
		t.Fatalf("the state folder, with the record: %v", err)
	}
	shareUndo = undo
	f.log = nil
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil {
		t.Fatalf("rerun: %v (left %v)", err, u.Left)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "unshare a unshare b state") {
		t.Errorf("rerun steps: %s", got)
	}
}

// A run account that can't be deleted: the entries left still give it
// access, and the text says so, not that they give nobody access.
func TestUninstallShareAccountKept(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.shareErr[ds[0]] = errors.New("access denied")
	f.denyErr = errors.New("no")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	l := leftWith(u, ds[0])
	if !strings.Contains(l, "still give them access") || strings.Contains(l, "nobody") || strings.Contains(l, "takeown") {
		t.Errorf("left: %q", l)
	}
}

// A damaged record: uninstall goes on, and says shared folders may still
// hold entries for the two SIDs.
func TestUninstallSharesUnread(t *testing.T) {
	f := newFakeUninstall(t)
	withShares(t, f)
	f.sharesErr = share.ErrBadRecord
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) {
		t.Fatalf("Uninstall: %v, want ErrUninstallLeft", err)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "state undeny 1 remove 1 undeny 2 remove 2") {
		t.Errorf("steps: %s", got)
	}
	l := leftWith(u, "record of shared folders")
	for _, want := range []string{"not of its form", "S-1-5-21-1-2-3-2001 and S-1-5-21-1-2-3-2002", "give nobody access"} {
		if !strings.Contains(l, want) {
			t.Errorf("left lacks %q: %q", want, l)
		}
	}
}

// readShares: none with no state folder or no record; a record read
// with the backup privilege where the process has it.
func TestReadSharesNone(t *testing.T) {
	dir := t.TempDir()
	rs, err := readShares(filepath.Join(dir, "gone"))
	if err != nil && !strings.Contains(err.Error(), "SeBackupPrivilege") {
		t.Fatalf("no state folder: %v", err)
	}
	if err != nil {
		t.Skip("not elevated: the backup privilege is needed")
	}
	if len(rs) != 0 {
		t.Errorf("records %v", rs)
	}
	if rs, err := readShares(dir); err != nil || len(rs) != 0 {
		t.Errorf("no record: %v %v", rs, err)
	}
	if err := os.WriteFile(filepath.Join(dir, share.FileName), []byte(`{"shares":[{"folder":"C:\\x","write":false,"state":"final"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if rs, err := readShares(dir); err != nil || len(rs) != 1 || rs[0].Folder != `C:\x` {
		t.Errorf("a record: %v %v", rs, err)
	}
	if err := os.WriteFile(filepath.Join(dir, share.FileName), []byte(`{`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readShares(dir); !errors.Is(err, share.ErrBadRecord) {
		t.Errorf("a damaged record: %v", err)
	}
}

// The list of shares left holds every folder before the first removal,
// loses each once its removal is finished, and goes once all are removed.
func TestUninstallSharesListed(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a", "b")
	want := map[string][]string{ds[0]: {ds[0], ds[1]}, ds[1]: {ds[1]}}
	undo := shareUndo
	shareUndo = func(folder string, a share.Accounts, own []string) error {
		if f.left == nil || strings.Join(f.left.Folders, "|") != strings.Join(want[folder], "|") {
			t.Errorf("at the removal of %s the list holds %+v", filepath.Base(folder), f.left)
		} else if f.left.Member != "S-1-5-21-1-2-3-1001" || f.left.Runners[0] != f.sids[1].String() || f.left.Runners[1] != f.sids[2].String() {
			t.Errorf("the list names %+v", f.left)
		}
		return undo(folder, a, own)
	}
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil {
		t.Fatalf("Uninstall: %v (left %v)", err, u.Left)
	}
	if f.left != nil {
		t.Errorf("the list is left: %+v", f.left)
	}
}

// Killed after the state folder is removed (step 4) with a share left:
// a rerun finds it in the list, removes its entries, and removes the
// list.
func TestUninstallSharesKilledAfterState(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a", "b")
	f.shareErr[ds[1]] = errors.New("access denied")
	deny := taskDenyRemove
	taskDenyRemove = func(*windows.SID) error { panic("killed") }
	func() {
		defer func() { _ = recover() }()
		_, _ = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	}()
	taskDenyRemove = deny
	if _, err := os.Lstat(f.state()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the state folder: %v, want it removed", err)
	}
	if f.left == nil || len(f.left.Folders) != 1 || f.left.Folders[0] != ds[1] {
		t.Fatalf("the list after the kill: %+v", f.left)
	}
	delete(f.shareErr, ds[1])
	f.log = nil
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil {
		t.Fatalf("rerun: %v (left %v)", err, u.Left)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "unshare b") || strings.Contains(got, "unshare a") {
		t.Errorf("rerun steps: %s", got)
	}
	if f.left != nil {
		t.Errorf("the list after the rerun: %+v", f.left)
	}
}

// A list that can't be written: no share's entries are removed, and the
// state folder, with their record, is kept.
func TestUninstallSharesListNotWritten(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.leftWriteErr = errors.New("disk full")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if got := strings.Join(f.log, " "); strings.Contains(got, "unshare") {
		t.Errorf("removed with no list: %s", got)
	}
	if _, err := os.Lstat(f.state()); err != nil {
		t.Errorf("the state folder: %v, want it kept", err)
	}
	if l := leftWith(u, ds[0]); !strings.Contains(l, "could not be written") {
		t.Errorf("left: %v", u.Left)
	}
}

// A run account kept with a share left: the list is kept, and named.
func TestUninstallSharesListKept(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.shareErr[ds[0]] = errors.New("access denied")
	f.denyErr = errors.New("no")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if f.left == nil || leftWith(u, sharesLeftName) == "" {
		t.Errorf("the list: %+v; left %v", f.left, u.Left)
	}
}

// A rerun checks the list's SIDs: a slot's account with another SID now
// refuses; a listed SID with no account now is used only if it names no
// account at all.
func TestUninstallSharesListSIDs(t *testing.T) {
	listed := func(f *fakeUninstall, d string) {
		f.left = &sharesLeft{Runners: []string{"S-1-5-21-1-2-3-2001", "S-1-5-21-1-2-3-2002"}, Member: "S-1-5-21-1-2-3-1001", Folders: []string{d}}
	}
	t.Run("another SID now", func(t *testing.T) {
		f := newFakeUninstall(t)
		d := filepath.Join(t.TempDir(), "a")
		listed(f, d)
		f.sids[2], _ = windows.StringToSid("S-1-5-21-1-2-3-2999")
		saved := recordRead
		t.Cleanup(func() { recordRead = saved })
		recordRead = func(string) (map[int]*windows.SID, error) { return f.sids, nil }
		u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
		if got := strings.Join(f.log, " "); strings.Contains(got, "unshare") {
			t.Errorf("removed: %s", got)
		}
		if l := leftWith(u, d); !strings.Contains(l, "S-1-5-21-1-2-3-2999") {
			t.Errorf("left: %v", u.Left)
		}
	})
	t.Run("account gone, SID names another", func(t *testing.T) {
		f := newFakeUninstall(t)
		d := filepath.Join(t.TempDir(), "a")
		listed(f, d)
		delete(f.sids, 2)
		f.sidsThere = map[string]bool{"S-1-5-21-1-2-3-2002": true}
		u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
		if got := strings.Join(f.log, " "); strings.Contains(got, "unshare") {
			t.Errorf("removed: %s", got)
		}
		if l := leftWith(u, d); !strings.Contains(l, "now names another account") {
			t.Errorf("left: %v", u.Left)
		}
	})
	t.Run("account gone, SID names none", func(t *testing.T) {
		f := newFakeUninstall(t)
		d := filepath.Join(t.TempDir(), "a")
		listed(f, d)
		gone := f.sids[2]
		delete(f.sids, 2)
		undo := shareUndo
		shareUndo = func(folder string, a share.Accounts, own []string) error {
			if !a.Runners[1].Equals(gone) {
				t.Errorf("slot 2 unshared for %v", a.Runners[1])
			}
			f.sids[2] = gone // for the fake's own check
			defer delete(f.sids, 2)
			return undo(folder, a, own)
		}
		u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
		if err != nil {
			t.Fatalf("Uninstall: %v (left %v)", err, u.Left)
		}
		if got := strings.Join(f.log, " "); !strings.Contains(got, "unshare a") {
			t.Errorf("steps: %s", got)
		}
	})
}

// A share command holds the share lock: uninstall stops, changing
// nothing.
func TestUninstallShareLocked(t *testing.T) {
	f := newFakeUninstall(t)
	withShares(t, f, "a")
	f.shareLocked = true
	_, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallStopped) || !errors.Is(err, ErrShareLocked) {
		t.Fatalf("Uninstall: %v", err)
	}
	if got := strings.Join(f.log, " "); got != "lock unlock" {
		t.Errorf("steps: %s", got)
	}
}

// The list's form: two runners, a member, folders, all as SIDs and paths.
func TestParseSharesLeft(t *testing.T) {
	good := `{"runners":["S-1-5-21-1-2-3-2001","S-1-5-21-1-2-3-2002"],"member":"S-1-5-21-1-2-3-1001","folders":["C:\\x"]}`
	if _, err := parseSharesLeft("f", []byte(good)); err != nil {
		t.Fatalf("good: %v", err)
	}
	for _, b := range []string{`{`, `{}`, `null`,
		`{"runners":["S-1-5-21-1-2-3-2001"],"member":"S-1-5-21-1-2-3-1001","folders":[]}`,
		`{"runners":["S-1-5-21-1-2-3-2001","x"],"member":"S-1-5-21-1-2-3-1001","folders":[]}`,
		`{"runners":["S-1-5-21-1-2-3-2001","S-1-5-21-1-2-3-2002"],"member":"","folders":[]}`,
		`{"runners":["S-1-5-21-1-2-3-2001","S-1-5-21-1-2-3-2002"],"member":"S-1-5-21-1-2-3-1001"}`,
		`{"runners":["S-1-5-21-1-2-3-2001","S-1-5-21-1-2-3-2002"],"member":"S-1-5-21-1-2-3-1001","folders":[""]}`,
	} {
		if _, err := parseSharesLeft("f", []byte(b)); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
}
