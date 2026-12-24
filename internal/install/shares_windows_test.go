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
