package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runner"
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
	if got := strings.Join(f.log, " "); !strings.Contains(got, "sweep 2 unshare a unshare b state remove 1 undeny 1 unright S-1-5-21-1-2-3-2001") {
		t.Errorf("steps: %s", got)
	}
	for _, d := range ds {
		if !strings.Contains(strings.Join(u.Removed, "\n"), "the shared folder entries on "+d) {
			t.Errorf("%s not named as removed: %v", d, u.Removed)
		}
	}
}

// A folder that is gone, among several: the others are still done, and
// "left" names it with its path, why, each run account by its SID and
// that its entries give nobody access once it is gone, what else may be
// left, and no command to run.
func TestUninstallShareMissingAmongSeveral(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a", "b", "c")
	f.shareErr[ds[1]] = windows.ERROR_FILE_NOT_FOUND
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) {
		t.Fatalf("Uninstall: %v, want ErrUninstallLeft", err)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "unshare a unshare b unshare c state remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 remove 2 undeny 2 unright S-1-5-21-1-2-3-2002") {
		t.Errorf("steps: %s", got)
	}
	l := leftWith(u, ds[1])
	for _, want := range []string{ds[1], "cannot find the file", "slot 1 (S-1-5-21-1-2-3-2001) is deleted, so its entries give nobody access",
		"slot 2 (S-1-5-21-1-2-3-2002) is deleted", "OWNER RIGHTS", "files the run accounts owned", "A folder moved out of it before keeps the entries it had"} {
		if !strings.Contains(l, want) {
			t.Errorf("left for the missing folder lacks %q: %q", want, l)
		}
	}
	if strings.Contains(l, "takeown") || strings.Contains(l, "uninstall again") {
		t.Errorf("left for the missing folder: %q", l)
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
	shareUndo = func(folder string, a share.Accounts, own []string, until time.Time) (bool, error) {
		had, err := undo(folder, a, own, until)
		if filepath.Base(folder) == "a" {
			panic("killed")
		}
		return had, err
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

// A run account that can't be deleted (slot 1 here): its entries left
// still give it access, and the text says so of it alone; the other's,
// deleted, give nobody access; the list is kept, so a rerun is offered.
func TestUninstallShareAccountKept(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.shareErr[ds[0]] = errors.New("access denied")
	f.removeErr = errors.New("no")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	l := leftWith(u, ds[0])
	if !strings.Contains(l, "slot 1 (S-1-5-21-1-2-3-2001) was not deleted, so its entries still give it access") ||
		!strings.Contains(l, "slot 2 (S-1-5-21-1-2-3-2002) is deleted, so its entries give nobody access") ||
		strings.Contains(l, "takeown") || !strings.Contains(l, "Run uninstall again") {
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
	if got := strings.Join(f.log, " "); !strings.Contains(got, "state remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 remove 2 undeny 2 unright S-1-5-21-1-2-3-2002") {
		t.Errorf("steps: %s", got)
	}
	l := leftWith(u, "record of shared folders")
	for _, want := range []string{"not of its form", "S-1-5-21-1-2-3-2001", "S-1-5-21-1-2-3-2002", "give nobody access"} {
		if !strings.Contains(l, want) {
			t.Errorf("left lacks %q: %q", want, l)
		}
	}
}

// readShares: none with no state folder or no record; a record read
// with the backup privilege where the process has it.
func TestReadSharesNone(t *testing.T) {
	dir := t.TempDir()
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _ := sd.Owner()
	rs, err := readShares(filepath.Join(dir, "gone"), owner)
	if err != nil && !strings.Contains(err.Error(), "SeBackupPrivilege") {
		t.Fatalf("no state folder: %v", err)
	}
	if err != nil {
		t.Skip("not elevated: the backup privilege is needed")
	}
	if len(rs) != 0 {
		t.Errorf("records %v", rs)
	}
	if rs, err := readShares(dir, owner); err != nil || len(rs) != 0 {
		t.Errorf("no record: %v %v", rs, err)
	}
	if err := os.WriteFile(filepath.Join(dir, share.FileName), []byte(`{"shares":[{"folder":"C:\\x","write":false,"state":"final"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if rs, err := readShares(dir, owner); err != nil || len(rs) != 1 || rs[0].Folder != `C:\x` {
		t.Errorf("a record: %v %v", rs, err)
	}
	if err := os.WriteFile(filepath.Join(dir, share.FileName), []byte(`{`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readShares(dir, owner); !errors.Is(err, share.ErrBadRecord) {
		t.Errorf("a damaged record: %v", err)
	}
	// A state folder another account owns is not read.
	other, _ := windows.StringToSid("S-1-5-21-1-2-3-4444")
	if _, err := readShares(dir, other); err == nil || !strings.Contains(err.Error(), "owned by") {
		t.Errorf("a state folder of another owner: %v", err)
	}
}

// The list of shares left holds every folder before the first removal,
// loses each once its removal is finished, and goes once all are removed.
func TestUninstallSharesListed(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a", "b")
	want := map[string][]string{ds[0]: {ds[0], ds[1]}, ds[1]: {ds[1]}}
	undo := shareUndo
	shareUndo = func(folder string, a share.Accounts, own []string, until time.Time) (bool, error) {
		if f.left == nil || strings.Join(f.left.Folders, "|") != strings.Join(want[folder], "|") {
			t.Errorf("at the removal of %s the list holds %+v", filepath.Base(folder), f.left)
		} else if f.left.Member != "S-1-5-21-1-2-3-1001" || f.left.Runners[0] != f.sids[1].String() || f.left.Runners[1] != f.sids[2].String() {
			t.Errorf("the list names %+v", f.left)
		}
		return undo(folder, a, own, until)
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
// state folder, with their record, is kept while a run account is left;
// with the accounts deleted, it is removed as before (their entries then
// give them nothing), and no rerun is offered.
func TestUninstallSharesListNotWritten(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.leftWriteErr = errors.New("disk full")
	f.removeErr = errors.New("no")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if got := strings.Join(f.log, " "); strings.Contains(got, "unshare") {
		t.Errorf("removed with no list: %s", got)
	}
	if _, err := os.Lstat(f.state()); err != nil {
		t.Errorf("the state folder: %v, want it kept", err)
	}
	if l := leftWith(u, ds[0]); !strings.Contains(l, "could not be written") || !strings.Contains(l, "Run uninstall again") {
		t.Errorf("left: %v", u.Left)
	}

	f = newFakeUninstall(t)
	ds = withShares(t, f, "a")
	f.leftWriteErr = errors.New("disk full")
	u, _ = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if _, err := os.Lstat(f.state()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the state folder with the accounts deleted: %v, want it removed", err)
	}
	if l := leftWith(u, ds[0]); !strings.Contains(l, "give nobody access") || strings.Contains(l, "again") {
		t.Errorf("left: %v", u.Left)
	}
}

// A run account kept with a share left: the list is kept, and named.
func TestUninstallSharesListKept(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.shareErr[ds[0]] = errors.New("access denied")
	f.removeErr = errors.New("no")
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
		// Slot 2's account is under another name now: left as it is,
		// its entries too; slot 1's are taken off, and the folder is
		// named. Nothing else is kept.
		undo := shareUndo
		shareUndo = func(folder string, a share.Accounts, own []string, until time.Time) (bool, error) {
			if a.Runners[1] != nil || !a.Runners[0].Equals(f.sids[1]) {
				t.Errorf("unshared for %v", a.Runners)
			}
			return undo(folder, a, own, until)
		}
		u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
		if got := strings.Join(f.log, " "); !strings.Contains(got, "unshare a") || !strings.Contains(got, " delete ") {
			t.Errorf("steps: %s", got)
		}
		if !errors.Is(err, ErrAccountsUntouched) || len(u.Left) > 0 || !slices.Equal(u.Unattributed, []string{d}) || len(u.Untouched) != 1 || u.Untouched[0].Now == "" {
			t.Errorf("Uninstall: %v, left %v, unattributed %v, untouched %+v", err, u.Left, u.Unattributed, u.Untouched)
		}
		notTouched(t, f, mustSID(t, "S-1-5-21-1-2-3-2002"))
		if _, err := os.Lstat(f.state()); !errors.Is(err, os.ErrNotExist) || f.programThere() {
			t.Errorf("kept: the state folder %v, the program folder %v", err, f.programThere())
		}
	})
	t.Run("account gone, SID names none", func(t *testing.T) {
		f := newFakeUninstall(t)
		d := filepath.Join(t.TempDir(), "a")
		listed(f, d)
		gone := f.sids[2]
		delete(f.sids, 2)
		undo := shareUndo
		shareUndo = func(folder string, a share.Accounts, own []string, until time.Time) (bool, error) {
			if !a.Runners[1].Equals(gone) {
				t.Errorf("slot 2 unshared for %v", a.Runners[1])
			}
			f.sids[2] = gone // for the fake's own check
			defer delete(f.sids, 2)
			return undo(folder, a, own, until)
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
		`{"runners":["S-1-5-21-1-2-3-2001","S-1-5-21-1-2-3-2001"],"member":"S-1-5-21-1-2-3-1001","folders":["C:\\x"]}`,
		`{"runners":["S-1-5-21-1-2-3-2001","S-1-5-21-1-2-3-2002"],"member":"S-1-5-21-1-2-3-2002","folders":["C:\\x"]}`,
	} {
		if _, err := parseSharesLeft("f", []byte(b)); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
}

// busy: sharing and lock violations as Windows errors or NT statuses,
// wrapped, and another program's oplock; not a denial or a deadline.
func TestBusy(t *testing.T) {
	for _, e := range []error{windows.ERROR_SHARING_VIOLATION, windows.ERROR_LOCK_VIOLATION, windows.STATUS_SHARING_VIOLATION,
		windows.STATUS_FILE_LOCK_CONFLICT, share.ErrOplocked} {
		if !busy(fmt.Errorf("x: opening it: %w", e)) {
			t.Errorf("%v not busy", e)
		}
	}
	for _, e := range []error{windows.ERROR_ACCESS_DENIED, windows.STATUS_ACCESS_DENIED, share.ErrOutOfTime, nil} {
		if busy(e) {
			t.Errorf("%v busy", e)
		}
	}
}

// A folder busy in the walk (an NT status from inside it) is tried again.
func TestUninstallShareBusyInside(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	undo := shareUndo
	tries := 0
	shareUndo = func(folder string, a share.Accounts, own []string, until time.Time) (bool, error) {
		if tries++; tries < 3 {
			return false, fmt.Errorf("x\\y: opening it: %w", windows.STATUS_SHARING_VIOLATION)
		}
		return undo(folder, a, own, until)
	}
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil || tries != 3 || leftWith(u, ds[0]) != "" {
		t.Errorf("Uninstall: %v, %d tries, left %v", err, tries, u.Left)
	}
}

// The shares' part is bounded: a folder not reached in time is named as
// left, the walk gets the deadline, and the uninstall goes on.
func TestUninstallSharesTimeLimit(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a", "b")
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	shareNow = func() time.Time { return now }
	shareTime = time.Minute
	undo := shareUndo
	var got time.Time
	shareUndo = func(folder string, a share.Accounts, own []string, until time.Time) (bool, error) {
		got = until
		now = now.Add(2 * time.Minute) // the first folder takes it all
		return undo(folder, a, own, until)
	}
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !got.Equal(time.Date(2026, 12, 24, 0, 1, 0, 0, time.UTC)) {
		t.Errorf("the walk's deadline %v", got)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "unshare a") || strings.Contains(got, "unshare b") {
		t.Errorf("steps: %s", got)
	}
	if l := leftWith(u, ds[1]); !strings.Contains(l, "ran out") {
		t.Errorf("left: %v", u.Left)
	}
}

// The member can't be read, and a run account can't be deleted: the
// folder is known only from the record, so the state folder is kept, and
// a rerun still finds the folder.
func TestUninstallSharesMemberUnreadKeepsState(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	member := shareMember
	shareMember = func(string) (*windows.SID, error) { return nil, errors.New("no configuration") }
	f.removeErr = errors.New("no")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if _, err := os.Lstat(f.state()); err != nil {
		t.Fatalf("the state folder: %v, want it kept", err)
	}
	if l := leftWith(u, ds[0]); !strings.Contains(l, "member could not be read") || !strings.Contains(l, "Run uninstall again") {
		t.Errorf("left: %v", u.Left)
	}
	shareMember = member
	f.removeErr = nil
	f.log = nil
	if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil {
		t.Fatalf("rerun: %v (left %v)", err, u.Left)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "unshare a") {
		t.Errorf("rerun steps: %s", got)
	}
}

// A record that can't be opened (not one of a bad form) keeps the state
// folder while a run account is left, and says a rerun helps; with the
// accounts deleted it is removed, and no rerun is offered.
func TestUninstallSharesRecordNotOpened(t *testing.T) {
	f := newFakeUninstall(t)
	withShares(t, f)
	f.sharesErr = windows.ERROR_ACCESS_DENIED
	f.removeErr = errors.New("no")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if _, err := os.Lstat(f.state()); err != nil {
		t.Errorf("the state folder: %v, want it kept", err)
	}
	if l := leftWith(u, "record of shared folders, which"); !strings.Contains(l, "Run uninstall again") {
		t.Errorf("left: %v", u.Left)
	}
	f = newFakeUninstall(t)
	withShares(t, f)
	f.sharesErr = windows.ERROR_ACCESS_DENIED
	u, _ = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if _, err := os.Lstat(f.state()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the state folder: %v, want it removed", err)
	}
	if l := leftWith(u, "record of shared folders, which"); l == "" || strings.Contains(l, "again") {
		t.Errorf("left: %v", u.Left)
	}
}

// A first uninstall (no list) with a run account already gone: the SID
// install recorded is used only if it names no account now.
func TestUninstallSharesRecordedSID(t *testing.T) {
	for _, there := range []bool{false, true} {
		f := newFakeUninstall(t)
		ds := withShares(t, f, "a")
		gone := f.sids[2]
		saved := recordRead
		recorded := map[int]*windows.SID{1: f.sids[1], 2: gone}
		recordRead = func(string) (map[int]*windows.SID, error) { return recorded, nil }
		delete(f.sids, 2)
		f.sidsThere = map[string]bool{gone.String(): there}
		undo := shareUndo
		var used *windows.SID
		shareUndo = func(folder string, a share.Accounts, own []string, until time.Time) (bool, error) {
			used = a.Runners[1]
			f.sids[2] = gone // for the fake's own check
			defer delete(f.sids, 2)
			return undo(folder, a, own, until)
		}
		u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
		recordRead = saved
		switch {
		case !there && (used == nil || !used.Equals(gone)):
			t.Errorf("names none: slot 2 unshared for %v (left %v)", used, u.Left)
		case there && (used != nil || !slices.Equal(u.Unattributed, ds) || len(u.Left) > 0):
			t.Errorf("names another: unshared for %v, left %v, unattributed %v", used, u.Left, u.Unattributed)
		}
	}
}

// A list an earlier uninstall left that can't be read is moved aside,
// untouched, and a new one written; one that can't be moved aside is
// kept as it is, nothing is removed, and the state folder is kept while
// a run account is left.
func TestUninstallSharesListUnread(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.leftReadErr = fmt.Errorf("x is not of its form: %w", errBadList)
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !f.aside || !strings.Contains(strings.Join(f.log, " "), "unshare a") {
		t.Errorf("aside %v, steps %s", f.aside, strings.Join(f.log, " "))
	}
	if leftWith(u, asideSharesLeftName) == "" || !errors.Is(err, ErrUninstallLeft) {
		t.Errorf("the list moved aside is not named: %v %v", err, u.Left)
	}

	f = newFakeUninstall(t)
	ds = withShares(t, f, "a")
	f.leftReadErr = fmt.Errorf("x is not of its form: %w", errBadList)
	f.asideErr = errors.New("access denied")
	f.removeErr = errors.New("no")
	writes := f.leftWrites
	u, _ = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if strings.Contains(strings.Join(f.log, " "), "unshare") || f.leftWrites != writes {
		t.Errorf("steps %s, %d writes", strings.Join(f.log, " "), f.leftWrites-writes)
	}
	if _, err := os.Lstat(f.state()); err != nil {
		t.Errorf("the state folder: %v, want it kept", err)
	}
	if l := leftWith(u, ds[0]); !strings.Contains(l, "nor moved aside") {
		t.Errorf("left: %v", u.Left)
	}
}

// A rewrite of the list that fails after a removal is said.
func TestUninstallSharesListStale(t *testing.T) {
	f := newFakeUninstall(t)
	withShares(t, f, "a", "b")
	undo := shareUndo
	shareUndo = func(folder string, a share.Accounts, own []string, until time.Time) (bool, error) {
		f.leftWriteErr = errors.New("disk full") // the first write went
		return undo(folder, a, own, until)
	}
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if leftWith(u, "could not be rewritten") == "" {
		t.Errorf("left: %v", u.Left)
	}
}

// The connector's own folders that can't be read stop every removal,
// named per folder, and keep the state folder while a run account is
// left.
func TestUninstallSharesOwnUnread(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	shareOwn = func() ([]string, error) { return nil, errors.New("no") }
	f.removeErr = errors.New("no")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if strings.Contains(strings.Join(f.log, " "), "unshare") || !strings.Contains(leftWith(u, ds[0]), "own folders could not be read") {
		t.Errorf("steps %s, left %v", strings.Join(f.log, " "), u.Left)
	}
	if _, err := os.Lstat(f.state()); err != nil {
		t.Errorf("the state folder: %v, want it kept", err)
	}
}

// The member against the list: another one refuses; with the
// configuration gone, the listed one is used.
func TestUninstallSharesListMember(t *testing.T) {
	listed := func(f *fakeUninstall, d string) {
		f.left = &sharesLeft{Runners: []string{f.sids[1].String(), f.sids[2].String()}, Member: "S-1-5-21-1-2-3-1001", Folders: []string{d}}
	}
	f := newFakeUninstall(t)
	d := filepath.Join(t.TempDir(), "a")
	listed(f, d)
	other, _ := windows.StringToSid("S-1-5-21-1-2-3-1999")
	shareMember = func(string) (*windows.SID, error) { return other, nil }
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if strings.Contains(strings.Join(f.log, " "), "unshare") || !strings.Contains(leftWith(u, d), "S-1-5-21-1-2-3-1999") {
		t.Errorf("another member: steps %s, left %v", strings.Join(f.log, " "), u.Left)
	}
	f = newFakeUninstall(t)
	listed(f, d)
	shareMember = func(string) (*windows.SID, error) { return nil, errors.New("gone") }
	if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil || !strings.Contains(strings.Join(f.log, " "), "unshare a") {
		t.Errorf("configuration gone: %v, steps %s, left %v", err, strings.Join(f.log, " "), u.Left)
	}
}

// finishSharesLeft keeps a list that is there while an account is left
// and the record was not read; removes it once the accounts are gone.
func TestFinishSharesLeftKeeps(t *testing.T) {
	saved := sharesLeftRemove
	t.Cleanup(func() { sharesLeftRemove = saved })
	removed := 0
	sharesLeftRemove = func(string) error { removed++; return nil }
	var u Uninstalled
	finishSharesLeft(&u, `C:\p`, sharesUndone{Listed: true, Unread: "x"}, false)
	if removed != 0 || len(u.Left) != 1 {
		t.Errorf("kept: %d removals, left %v", removed, u.Left)
	}
	finishSharesLeft(&u, `C:\p`, sharesUndone{Listed: true, Unread: "x"}, true)
	if removed != 1 {
		t.Errorf("accounts gone: %d removals", removed)
	}
}

// A reason carries no advice to run a command again, nor share's advice
// to share another folder (reportShares says whether a rerun helps); a
// folder's name is shown with its control and bidirectional characters
// as codes.
func TestUninstallTexts(t *testing.T) {
	// share's own errors, as its walk and Hold make them.
	for _, c := range []struct {
		err  error
		want string
	}{
		{&share.RunnerOwnedError{Folder: "x"}, "x is owned by one of this pairing's run accounts, so a run could change its access whatever share writes; make yourself its owner, or replace the folder with one you make"},
		{&share.LinkedOwnedError{Path: "y"}, "y is owned by a run account and has more than one name (a hard link), so it is not changed; delete it from the folder"},
		{&share.LinkedError{Path: "y", Owner: "o"}, "y has more than one name (a hard link) and is owned by o, not the member, so it is not changed; move it out of the folder"},
		{&share.OtherMemberError{Folder: "w"}, "w is shared with another member's pairing; remove that share first (share --remove for this pairing clears this unfinished one)"},
		{fmt.Errorf("z: %w", share.ErrChanging), "z: names in it keep changing (renamed or removed while share went through it)"},
		{share.ErrLink, "it is a link or another reparse point (a junction, a symbolic link, a mount point or a cloud folder); uninstall does not go through it"},
		{fmt.Errorf("a: %w", share.ErrTooDeep), "a: folders nested deeper than 512; uninstall does not go deeper"},
		{share.ErrTooManyEntries, "more than 1000000 entries inside"},
		{&share.PathError{Asked: `C:\a`, Final: `D:\b`}, `its real path is now D:\b, not the one recorded (a folder above it is a link, or a drive letter is substituted); uninstall does not go through it`},
		{share.ErrDriveRoot, "it is now a drive's root; uninstall does not change it"},
	} {
		if got := uninstallWhy(c.err); got != c.want {
			t.Errorf("why %q: %q, want %q", c.err, got, c.want)
		}
	}
	// Whatever the error, no advice to share again or to run share again
	// is left.
	for _, e := range []error{share.ErrTooManyEntries, share.ErrTooDeep, share.ErrChanging, share.ErrLink, share.ErrDriveRoot, &share.PathError{Final: "x"},
		&share.LinkedOwnedError{}, &share.LinkedError{}, &share.RunnerOwnedError{}, &share.OtherMemberError{}} {
		if got := uninstallWhy(e); strings.Contains(got, "share it") || strings.Contains(got, "share a folder") || strings.Contains(got, "run share") ||
			strings.Contains(got, "run the command") || strings.Contains(got, "run this command") || strings.Contains(got, "instead") {
			t.Errorf("why %q: %q", e, got)
		}
	}
	long := strings.Repeat(`C:\a\`, 300) + ": the cause at the end"
	if got := []rune(displayText(long)); len(got) != maxDisplay || !strings.HasPrefix(string(got), `C:\a\`) || !strings.HasSuffix(string(got), "the cause at the end") || !strings.Contains(string(got), "…") {
		t.Errorf("cut: %d %q", len(got), string(got))
	}
	if got := displayText("short"); got != "short" {
		t.Errorf("short: %q", got)
	}
	if got := displayPath("C:\\a\u202eb\x07c\u2028d é"); got != `C:\a\u{202e}b\u{7}c\u{2028}d é` {
		t.Errorf("display: %q", got)
	}
	var e error = &shareLockedError{lock: `C:\ProgramData\VettID\share.lock`}
	if !errors.Is(e, ErrShareLocked) || strings.Contains(e.Error(), "another share command") || !strings.Contains(e.Error(), "run uninstall again") {
		t.Errorf("lock text: %v", e)
	}
}

// A final share's folder whose own list holds no run-account entry is
// done, and named as perhaps not the folder that was shared.
func TestUninstallShareNoEntries(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a", "b")
	f.noEntries = map[string]bool{ds[1]: true}
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if got := strings.Join(f.log, " "); !strings.Contains(got, "unshare a unshare b") {
		t.Errorf("steps: %s", got)
	}
	if l := leftWith(u, ds[1]); !strings.Contains(l, "may not be the folder that was shared") {
		t.Errorf("left: %v", u.Left)
	}
	if leftWith(u, ds[0]) != "" {
		t.Errorf("a folder with entries named: %v", u.Left)
	}
}

// A first try that clears the folder's own list, then meets a busy item
// inside, and a retry that finds no entry and succeeds: the folder is
// done, and not named as perhaps the wrong one.
func TestUninstallShareBusyThenDone(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	tries := 0
	shareUndo = func(string, share.Accounts, []string, time.Time) (bool, error) {
		if tries++; tries == 1 {
			return true, fmt.Errorf("x: %w", windows.STATUS_SHARING_VIOLATION)
		}
		return false, nil
	}
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil || tries != 2 || len(u.Left) != 0 {
		t.Errorf("Uninstall: %v, %d tries, left %v", err, tries, u.Left)
	}
	if !slices.Contains(u.Removed, "the shared folder entries on "+ds[0]) {
		t.Errorf("removed %v", u.Removed)
	}
}

// After an earlier uninstall's list, a folder with no run-account entry
// is not named: that uninstall may have cleared it.
func TestUninstallShareNoEntriesAfterList(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.left = &sharesLeft{Runners: []string{f.sids[1].String(), f.sids[2].String()}, Member: "S-1-5-21-1-2-3-1001", Folders: []string{ds[0]}}
	f.noEntries = map[string]bool{ds[0]: true}
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil || leftWith(u, "may not be the folder") != "" {
		t.Errorf("Uninstall: %v, left %v", err, u.Left)
	}
}

// A reason holds names from inside the share: it is shown with control
// and bidirectional characters as codes, and a long one is cut.
func TestUninstallShareReasonEscaped(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	long := strings.Repeat("d", 3000)
	f.shareErr[ds[0]] = fmt.Errorf("inside\\a\u202ebad\u0085\x1b[31m\\%s: opening it: %w", long, windows.ERROR_ACCESS_DENIED)
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	l := leftWith(u, ds[0])
	if !strings.Contains(l, `\u{202e}`) || !strings.Contains(l, `\u{85}`) || !strings.Contains(l, `\u{1b}`) || !strings.Contains(l, "…") {
		t.Errorf("left: %.300q", l)
	}
	if strings.ContainsAny(l, "\u202e\u0085\x1b") || strings.Contains(l, long) {
		t.Errorf("a raw character or the whole long name: %.300q", l)
	}
}

// The last rewrite removes the list: it is then not named, and no rerun
// is offered for it, even with the record unread and a run account left.
func TestUninstallSharesListGoneAtEnd(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.left = &sharesLeft{Runners: []string{f.sids[1].String(), f.sids[2].String()}, Member: "S-1-5-21-1-2-3-1001", Folders: []string{ds[0]}}
	f.sharesErr = fmt.Errorf("x: %w", share.ErrBadRecord)
	f.removeErr = errors.New("no")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if f.left != nil {
		t.Errorf("the list is still there: %+v", f.left)
	}
	if leftWith(u, sharesLeftName) != "" {
		t.Errorf("left names the list: %v", u.Left)
	}
	if l := leftWith(u, "record of shared folders, which"); l == "" || strings.Contains(l, "Run uninstall again") {
		t.Errorf("left: %v", u.Left)
	}
}

// A run account gone before whose SID can't be looked up: not said to
// give nobody access, and what is needed for a rerun is kept, as for an
// account left. (One whose SID names another account is left as it is,
// and keeps nothing: TestUninstallSharesListSIDs.)
func TestUninstallSharesSIDStillThere(t *testing.T) {
	for _, c := range []struct {
		name  string
		there bool
		err   error
		want  string
		out   string
	}{
		{"not looked up", false, errors.New("the lookup failed"), "could not be looked up", "Once the SID S-1-5-21-1-2-3-2002 of slot 2's run account can be looked up, run uninstall again."},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeUninstall(t)
			ds := withShares(t, f, "a")
			gone := f.sids[2]
			saved := recordRead
			t.Cleanup(func() { recordRead = saved })
			recordRead = func(string) (map[int]*windows.SID, error) { return map[int]*windows.SID{1: f.sids[1], 2: gone}, nil }
			delete(f.sids, 2)
			f.sidsThere = map[string]bool{gone.String(): c.there}
			f.sidThereErr = c.err
			u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
			l := leftWith(u, ds[0])
			if !strings.Contains(l, "slot 2 is gone, but its SID "+gone.String()+" "+c.want) || strings.Contains(l, "slot 2 ("+gone.String()+") is deleted") {
				t.Errorf("left: %q", l)
			}
			// The way out is said for the slot; a plain rerun, which
			// would fail the same way, is not offered.
			if !strings.Contains(l, c.out) || strings.Contains(l, "Run uninstall again") {
				t.Errorf("the way out: %q", l)
			}
			if _, err := os.Lstat(f.state()); err != nil {
				t.Errorf("the state folder: %v, want it kept", err)
			}
		})
	}
}

// A share's entries left with an account under a run account's name that
// no record vouches for: said of that account, with the way out by hand,
// and no rerun offered for it.
func TestUninstallShareUntouchedAccount(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.rec = map[int]*windows.SID{1: f.sids[1]}
	f.shareErr[ds[0]] = errors.New("access denied")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	name, _ := runner.Name("work", 2)
	l := leftWith(u, ds[0])
	if !strings.Contains(l, "The account "+name+" (S-1-5-21-1-2-3-2002) has the name of slot 2's run account, and no record of this install vouches for it, so it was left as it is and entries for it may give it access: an administrator takes them off by hand, in the folder's Properties, Security.") ||
		strings.Contains(l, "Run uninstall again") || strings.Contains(l, "slot 2 (S-1-5-21-1-2-3-2002) was not deleted") {
		t.Errorf("left: %q", l)
	}
}

// The record can't be opened and the list can't be read nor moved aside:
// no folder is known, yet the state folder is kept while a run account
// is left, and a rerun with both readable finds the folder.
func TestUninstallSharesBothUnreadKeep(t *testing.T) {
	f := newFakeUninstall(t)
	withShares(t, f, "a")
	f.sharesErr = windows.ERROR_ACCESS_DENIED
	f.left = &sharesLeft{}
	f.leftReadErr = fmt.Errorf("x: %w", errBadList)
	f.asideErr = errors.New("access denied")
	f.removeErr = errors.New("no")
	Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if _, err := os.Lstat(f.state()); err != nil {
		t.Fatalf("the state folder: %v, want it kept", err)
	}
	f.sharesErr, f.leftReadErr, f.left, f.removeErr, f.log = nil, nil, nil, nil, nil
	if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil || !strings.Contains(strings.Join(f.log, " "), "unshare a") {
		t.Errorf("rerun: %v, steps %s, left %v", err, strings.Join(f.log, " "), u.Left)
	}
}

// A list that can't be read for a passing reason is read again, then
// kept where it is, never moved aside, and nothing is removed.
func TestUninstallSharesListReadAgain(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.left = &sharesLeft{}
	f.leftReadErr = fmt.Errorf("x: %w", windows.ERROR_SHARING_VIOLATION)
	f.removeErr = errors.New("no")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if f.leftReads != 1+len(shareRetries) || f.aside || strings.Contains(strings.Join(f.log, " "), "unshare") {
		t.Errorf("%d reads, aside %v, steps %s", f.leftReads, f.aside, strings.Join(f.log, " "))
	}
	if !strings.Contains(leftWith(u, ds[0]), "can't be read now") {
		t.Errorf("left: %v", u.Left)
	}
	if _, err := os.Lstat(f.state()); err != nil {
		t.Errorf("the state folder: %v, want it kept", err)
	}
}

// A list moved aside before is named on every uninstall, for an
// administrator to look at and delete, saying it keeps the program folder.
func TestUninstallSharesAsideNamed(t *testing.T) {
	f := newFakeUninstall(t)
	f.asideThere = []string{filepath.Join(f.pf, "VettID", "work", asideSharesLeftName)}
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if l := leftWith(u, asideSharesLeftName); !strings.Contains(l, "an administrator looks at it and deletes it") || !strings.Contains(l, "install of this pairing's name is refused") {
		t.Errorf("left: %v", u.Left)
	}
}

// The run accounts' and the member's SIDs must differ before the list is
// written: one naming a SID twice would be refused when read.
func TestUninstallSharesSameSIDs(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	shareMember = func(string) (*windows.SID, error) { return f.sids[1], nil }
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if f.leftWrites != 0 || !strings.Contains(leftWith(u, ds[0]), "not three different SIDs") {
		t.Errorf("%d writes, left %v", f.leftWrites, u.Left)
	}
}

// slotGoneBefore makes slot 2's run account gone by its name, with its
// SID, recorded (record) or not, naming another account (there) or not
// looked up.
func slotGoneBefore(t *testing.T, f *fakeUninstall, record, there bool) *windows.SID {
	t.Helper()
	gone := f.sids[2]
	f.rec = map[int]*windows.SID{1: f.sids[1]}
	if record {
		f.rec[2] = gone
	}
	delete(f.sids, 2)
	f.sidsThere = map[string]bool{gone.String(): there}
	if !there {
		f.sidThereErr = errors.New("the lookup failed")
	}
	return gone
}

// A run account gone by its name, with no share: one whose SID names an
// account under another name is left as it is and named (with that name),
// and nothing is kept for it: the record of the SIDs goes, and so does
// the program folder, so the name can be installed again; a rerun finds
// nothing to do. One whose SID can't be looked up keeps the record, says
// so, and a rerun once the lookup works removes what is left of it by
// that SID.
func TestUninstallGoneAccountNoShares(t *testing.T) {
	t.Run("names another", func(t *testing.T) {
		f := newFakeUninstall(t)
		gone := slotGoneBefore(t, f, true, true)
		u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
		name, _ := runner.Name("work", 2)
		if !errors.Is(err, ErrAccountsUntouched) || len(u.Left) > 0 || len(u.Untouched) != 1 ||
			u.Untouched[0] != (UntouchedAccount{Name: name, SID: gone.String(), Now: `PC\renamed`}) {
			t.Fatalf("Uninstall: %v, left %q, untouched %+v", err, u.Left, u.Untouched)
		}
		if got := strings.Join(f.log, " "); !strings.Contains(got, "sweep 1 ") || strings.Contains(got, "undeny 2") || strings.Contains(got, "remove 2") || strings.Contains(got, "unright "+gone.String()) {
			t.Errorf("steps: %s", got)
		}
		// Nothing is kept for it (the lead's decision 1, GC #36369):
		// named once, then it is the administrator's.
		if f.programThere() {
			t.Error("the program folder is still there")
		}
		delete(f.sids, 1)
		f.log = nil
		if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil || len(u.Left) > 0 {
			t.Errorf("rerun: %v, left %q", err, u.Left)
		}
	})
	t.Run("not looked up", func(t *testing.T) {
		f := newFakeUninstall(t)
		gone := slotGoneBefore(t, f, true, false)
		u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
		if !errors.Is(err, ErrUninstallLeft) || !strings.Contains(leftWith(u, "gone by its name: its SID could not be looked up (the lookup failed)"), "the record of the run accounts' SIDs is kept; once the SID can be looked up, run uninstall again") {
			t.Fatalf("Uninstall: %v, left %q", err, u.Left)
		}
		if leftWith(u, sidRecordName+" (kept while a run account is left)") == "" || !f.programThere() {
			t.Errorf("the record not kept: %q", u.Left)
		}
		f.log, f.sidThereErr = nil, nil
		if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil || len(u.Left) > 0 {
			t.Errorf("rerun: %v, left %q", err, u.Left)
		}
		if got := strings.Join(f.log, " "); !strings.Contains(got, "sweep 2 remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 undeny 2 unright "+gone.String()+" remove 2") {
			t.Errorf("rerun steps: %s", got)
		}
		if f.programThere() {
			t.Error("rerun: the program folder is still there")
		}
	})
}

// With only an earlier uninstall's list (no record of the shares, no
// record of the SIDs), a run account gone by its name whose SID, as the
// list names it, can't be looked up: the list is kept, its folder named
// with the slot, the SID and the way out, and a rerun keeps it again.
// One whose SID names an account is left as it is: the other's entries
// are taken off, the folder is named, and nothing is kept.
func TestUninstallGoneAccountListOnly(t *testing.T) {
	t.Run("there=true", func(t *testing.T) {
		f := newFakeUninstall(t)
		d := filepath.Join(t.TempDir(), "a")
		f.left = &sharesLeft{Runners: []string{f.sids[1].String(), f.sids[2].String()}, Member: "S-1-5-21-1-2-3-1001", Folders: []string{d}}
		gone := slotGoneBefore(t, f, false, true)
		u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
		if !errors.Is(err, ErrAccountsUntouched) || len(u.Left) > 0 || !slices.Equal(u.Unattributed, []string{d}) || f.left != nil {
			t.Errorf("Uninstall: %v, left %q, unattributed %v, list %+v", err, u.Left, u.Unattributed, f.left)
		}
		notTouched(t, f, gone)
	})
	for _, there := range []bool{false} {
		t.Run(fmt.Sprint("there=", there), func(t *testing.T) {
			f := newFakeUninstall(t)
			d := filepath.Join(t.TempDir(), "a")
			f.left = &sharesLeft{Runners: []string{f.sids[1].String(), f.sids[2].String()}, Member: "S-1-5-21-1-2-3-1001", Folders: []string{d}}
			gone := slotGoneBefore(t, f, false, there)
			for run := 1; run <= 2; run++ {
				u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
				if err == nil {
					t.Fatalf("run %d: no error, left %q", run, u.Left)
				}
				if f.left == nil || !slices.Contains(f.left.Folders, d) {
					t.Fatalf("run %d: the list is %+v, want it kept with %s", run, f.left, d)
				}
				l := leftWith(u, d)
				if !strings.Contains(l, "slot 2 is gone, but its SID "+gone.String()) || strings.Contains(l, "Run uninstall again") {
					t.Errorf("run %d: %q", run, l)
				}
				if leftWith(u, sharesLeftName) == "" {
					t.Errorf("run %d: the list is not named as kept: %q", run, u.Left)
				}
			}
		})
	}
}

// A folder by the list's name is a bad list, never a passing error, and
// is moved aside as one.
func TestSharesLeftIsFolder(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, sharesLeftName), 0o755); err != nil {
		t.Fatal(err)
	}
	if l, err := readSharesLeft(dir); !errors.Is(err, errBadList) {
		t.Fatalf("a folder: %+v %v, want errBadList", l, err)
	}
	if aside, err := asideSharesLeft(dir); err != nil || aside != filepath.Join(dir, asideSharesLeftName) {
		t.Errorf("moved aside: %q %v", aside, err)
	}
}

// A bad list that can't be moved aside, with no folder known: the reason
// is said.
func TestUninstallSharesNotAsideSaid(t *testing.T) {
	f := newFakeUninstall(t)
	f.left = &sharesLeft{}
	f.leftReadErr = fmt.Errorf("x: %w", errBadList)
	f.asideErr = errors.New("the move was refused")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if l := leftWith(u, "could not be moved aside"); !strings.Contains(l, "the move was refused") {
		t.Errorf("left: %q", u.Left)
	}
}

// A rewrite of the list that fails, then a later one that goes: the list
// names only what is left, and is not said to be stale.
func TestUninstallSharesListStaleThenGood(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a", "b")
	undo := shareUndo
	shareUndo = func(folder string, a share.Accounts, own []string, until time.Time) (bool, error) {
		// The write after a fails, the one after b goes.
		if folder == ds[0] {
			f.leftWriteErr = errors.New("disk full")
		} else {
			f.leftWriteErr = nil
		}
		return undo(folder, a, own, until)
	}
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if l := leftWith(u, "could not be rewritten"); l != "" {
		t.Errorf("left: %q", l)
	}
}

// A list moved aside by this uninstall is named once, with what to do.
func TestUninstallSharesAsideNamedOnce(t *testing.T) {
	f := newFakeUninstall(t)
	f.left = &sharesLeft{}
	f.leftReadErr = fmt.Errorf("x: %w", errBadList)
	f.asideThere = []string{filepath.Join(f.pf, "VettID", "work", asideSharesLeftName)}
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	n := 0
	for _, l := range u.Left {
		if strings.Contains(l, asideSharesLeftName) {
			n++
			if !strings.Contains(l, "install of this pairing's name is refused") {
				t.Errorf("left: %q", l)
			}
		}
	}
	if !f.aside || n != 1 {
		t.Errorf("moved aside %v, named %d times: %q", f.aside, n, u.Left)
	}
}

// The state folder's errors, which may name files the service's account
// chose, are shown escaped.
func TestUninstallStateErrorEscaped(t *testing.T) {
	f := newFakeUninstall(t)
	if err := os.Mkdir(f.state(), 0o755); err != nil {
		t.Fatal(err)
	}
	f.stateErr = errors.New("cannot remove a\u202eb\x1b[2Jc")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	l := leftWith(u, "the state folder")
	if !strings.Contains(l, `a\u{202e}b\u{1b}[2Jc`) || strings.ContainsAny(l, "\u202e\x1b") {
		t.Errorf("left: %q", l)
	}
}

// The slot's lookup note is shown escaped.
func TestUninstallSlotNoteEscaped(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	slotGoneBefore(t, f, true, false)
	f.sidThereErr = errors.New("lookup a\u202eb failed")
	u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	l := leftWith(u, ds[0])
	if !strings.Contains(l, `could not be looked up (lookup a\u{202e}b failed)`) || strings.Contains(l, "\u202e") {
		t.Errorf("left: %q", l)
	}
}

// Two records whose folders differ only in case (in a folder that keeps
// case) are two folders: uninstall removes the entries of both.
func TestUninstallSharesCaseKept(t *testing.T) {
	f := newFakeUninstall(t)
	withShares(t, f, "proj", "PROJ")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	steps := strings.Join(f.log, " ")
	if err != nil || !strings.Contains(steps, "unshare proj") || !strings.Contains(steps, "unshare PROJ") {
		t.Errorf("Uninstall: %v, steps %s, left %q", err, steps, u.Left)
	}
}

// An account left as it is never keeps anything else (the lead's
// decision 1, GC #36369), with a shared folder recorded: for no record, a
// damaged one, one without slot 2, and slot 2's run account under
// another name, each with the keys deleted by the service or (forget
// failed) overwritten with --keys-overwrite, the keys and state, the
// service, the configuration, the program and the record go; the
// outcome is its own, and the folder is named.
func TestUninstallUntouchedKeepsNothing(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(f *fakeUninstall)
	}{
		{"no record", func(f *fakeUninstall) { f.rec = nil }},
		{"damaged record", func(f *fakeUninstall) {
			f.recErr = errors.New(filepath.Join(f.pf, "VettID", "work", sidRecordName) + ": it is not of its form")
		}},
		{"slot 2 missing", func(f *fakeUninstall) { f.rec = map[int]*windows.SID{1: f.sids[1]} }},
		{"renamed", func(f *fakeUninstall) {
			s := f.sids[2]
			delete(f.sids, 2)
			f.named = map[string]string{s.String(): `PC\old-runner`}
			f.sidsThere = map[string]bool{s.String(): true}
		}},
	} {
		for _, overwrite := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, overwrite %v", c.name, overwrite), func(t *testing.T) {
				f := newFakeUninstall(t)
				ds := withShares(t, f, "a")
				c.set(f)
				if overwrite {
					f.forgetErr = errors.New("no answer")
				}
				u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget, KeysOverwrite: overwrite})
				if !errors.Is(err, ErrAccountsUntouched) || len(u.Left) > 0 || len(u.Untouched) == 0 || !slices.Equal(u.Unattributed, ds) {
					t.Fatalf("Uninstall: %v, left %q, untouched %+v, unattributed %v", err, u.Left, u.Untouched, u.Unattributed)
				}
				got := strings.Join(f.log, " ")
				state := " state "
				if overwrite {
					state = " state-overwrite "
				}
				if !strings.Contains(got, state) || !strings.Contains(got, " delete event ") || u.Overwritten != overwrite {
					t.Errorf("steps: %s (overwritten %v)", got, u.Overwritten)
				}
				if _, err := os.Lstat(f.state()); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the state folder: %v", err)
				}
				if _, err := os.Lstat(f.cfg); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the configuration: %v", err)
				}
				if f.programThere() {
					t.Error("the program folder, with the record, is still there")
				}
				// With no run account's SID known, no folder is touched
				// (and no list of shares left is written).
				if (c.name == "no record" || c.name == "damaged record") && strings.Contains(got, "unshare") {
					t.Errorf("unshared with no SID known: %s", got)
				}
			})
		}
	}
	// A share's removal refused as well: named as left, but nothing is
	// kept for it, since a rerun would change nothing.
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.rec = map[int]*windows.SID{1: f.sids[1]}
	f.shareErr[ds[0]] = windows.ERROR_ACCESS_DENIED
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) || leftWith(u, ds[0]) == "" || leftWith(u, sidRecordName) != "" || f.programThere() {
		t.Errorf("a refused share too: %v, left %q, program %v", err, u.Left, f.programThere())
	}
}

// A shared folder that can't be reached keeps neither the keys nor the
// service, also with a run account left: it is named, with the SIDs.
func TestUninstallShareUnreachableKeepsNoKeys(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.shareErr[ds[0]] = windows.ERROR_PATH_NOT_FOUND
	f.removeErr = errors.New("in use")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) {
		t.Fatalf("Uninstall: %v", err)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, " state ") || !strings.Contains(got, " delete event ") {
		t.Errorf("steps: %s", got)
	}
	if _, err := os.Lstat(f.state()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the state folder: %v", err)
	}
	if l := leftWith(u, ds[0]); !strings.Contains(l, "S-1-5-21-1-2-3-2001") || !strings.Contains(l, "S-1-5-21-1-2-3-2002") {
		t.Errorf("left: %q", l)
	}
}

// The one rule for the folders named: an account left as it is, for
// whatever reason, has every shared folder known named once, and the
// folders are told as soon as they are known, before any is done.
func TestUninstallFoldersNamed(t *testing.T) {
	other, _ := windows.StringToSid("S-1-5-21-1-2-3-2999")
	for _, c := range []struct {
		name string
		set  func(f *fakeUninstall)
	}{
		// Deleted and made again under its name, then shared: no SID
		// unknown, yet its entries may be there.
		{"another SID than recorded", func(f *fakeUninstall) { f.rec = map[int]*windows.SID{1: f.sids[1], 2: other} }},
		{"renamed during the run", func(f *fakeUninstall) { f.renameOnRemove = true }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeUninstall(t)
			ds := withShares(t, f, "a", "b")
			c.set(f)
			var found []string
			u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget, SharesFound: func(d []string) {
				found = d
				f.log = append(f.log, "found")
			}})
			if !errors.Is(err, ErrAccountsUntouched) || len(u.Left) > 0 || !slices.Equal(u.Unattributed, ds) || !slices.Equal(found, ds) {
				t.Fatalf("Uninstall: %v, left %q, unattributed %v, found %v", err, u.Left, u.Unattributed, found)
			}
			if got := strings.Join(f.log, " "); !strings.Contains(got, "found unshare a unshare b") {
				t.Errorf("steps: %s", got)
			}
		})
	}
}

// A folder with an entry only for the account whose SID is not known:
// not "held no entry for the run accounts", and the exit is that of an
// account left (status 3).
func TestUninstallShareOnlyUnknownEntry(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.rec = map[int]*windows.SID{1: f.sids[1]}
	f.noEntries = map[string]bool{ds[0]: true}
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrAccountsUntouched) || len(u.Left) > 0 || !slices.Equal(u.Unattributed, ds) {
		t.Fatalf("Uninstall: %v, left %q, unattributed %v", err, u.Left, u.Unattributed)
	}
	// With both SIDs known, it is said.
	f = newFakeUninstall(t)
	ds = withShares(t, f, "a")
	f.noEntries = map[string]bool{ds[0]: true}
	if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); !errors.Is(err, ErrUninstallLeft) || leftWith(u, "held no entry for the run accounts") == "" {
		t.Errorf("both known: %v, left %q", err, u.Left)
	}
}
