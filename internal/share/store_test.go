package share

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustLoad(t *testing.T, dir string) []Record {
	t.Helper()
	rs, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func one(t *testing.T, dir string) Record {
	t.Helper()
	rs := mustLoad(t, dir)
	if len(rs) != 1 {
		t.Fatalf("records: %+v, want one", rs)
	}
	return rs[0]
}

// No file is no share.
func TestLoadNone(t *testing.T) {
	if rs := mustLoad(t, t.TempDir()); rs != nil {
		t.Errorf("no file: %+v", rs)
	}
}

// A share is recorded pending before its list is written, and is usable
// only once finished; an unfinished one stays pending.
func TestBeginFinishShare(t *testing.T) {
	dir := t.TempDir()
	prior, err := Begin(dir, `C:\a`, false, false)
	if err != nil || prior.State != "" {
		t.Fatalf("Begin: %+v %v", prior, err)
	}
	if r := one(t, dir); r != (Record{Folder: `C:\a`, Write: false, State: Pending}) || r.Usable() {
		t.Errorf("after Begin: %+v (usable %v)", r, r.Usable())
	}
	if err := Finish(dir, `C:\a`, false, false); err != nil {
		t.Fatal(err)
	}
	if r := one(t, dir); r != (Record{Folder: `C:\a`, State: Final}) || !r.Usable() {
		t.Errorf("after Finish: %+v", r)
	}
}

// A change of mode is recorded, until confirmed, as whichever grants more:
// a switch from write to read-only cut short still says write.
func TestBeginKeepsTheWiderMode(t *testing.T) {
	dir := t.TempDir()
	if _, err := Begin(dir, `C:\a`, true, false); err != nil {
		t.Fatal(err)
	}
	if err := Finish(dir, `C:\a`, true, false); err != nil {
		t.Fatal(err)
	}
	prior, err := Begin(dir, `C:\a`, false, false)
	if err != nil || prior != (Record{Folder: `C:\a`, Write: true, State: Final}) {
		t.Fatalf("Begin read-only: %+v %v", prior, err)
	}
	if r := one(t, dir); !r.Write || r.State != Pending {
		t.Errorf("switch to read-only, unconfirmed: %+v", r)
	}
	if err := Finish(dir, `C:\a`, false, false); err != nil {
		t.Fatal(err)
	}
	if r := one(t, dir); r.Write || r.State != Final {
		t.Errorf("switch to read-only, confirmed: %+v", r)
	}
	// From read-only to write: write at once.
	if _, err := Begin(dir, `C:\a`, true, false); err != nil {
		t.Fatal(err)
	}
	if r := one(t, dir); !r.Write || r.State != Pending {
		t.Errorf("switch to write, unconfirmed: %+v", r)
	}
}

// A removal keeps the record, marked, until the client confirms; a removal
// of a folder with no record is recorded too, as possibly granting write.
func TestBeginFinishRemove(t *testing.T) {
	dir := t.TempDir()
	if _, err := Begin(dir, `C:\a`, false, false); err != nil {
		t.Fatal(err)
	}
	if err := Finish(dir, `C:\a`, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := Begin(dir, `C:\a`, false, true); err != nil {
		t.Fatal(err)
	}
	if r := one(t, dir); r.State != Removing || r.Write || r.Usable() {
		t.Errorf("removing: %+v", r)
	}
	if err := Finish(dir, `C:\a`, false, true); err != nil {
		t.Fatal(err)
	}
	if rs := mustLoad(t, dir); len(rs) != 0 {
		t.Errorf("removed: %+v", rs)
	}
	if _, err := Begin(dir, `C:\b`, false, true); err != nil {
		t.Fatal(err)
	}
	if r := one(t, dir); r != (Record{Folder: `C:\b`, Write: true, State: Removing}) {
		t.Errorf("removing an unrecorded folder: %+v", r)
	}
}

// Finish changes nothing when the record is not the one Begin made.
func TestFinishRefusesAChangedRecord(t *testing.T) {
	dir := t.TempDir()
	if err := Finish(dir, `C:\a`, false, false); err == nil {
		t.Error("Finish with no record")
	}
	if _, err := Begin(dir, `C:\a`, false, true); err != nil {
		t.Fatal(err)
	}
	if err := Finish(dir, `C:\a`, false, false); err == nil {
		t.Error("Finish of a share over a removal")
	}
	if r := one(t, dir); r.State != Removing {
		t.Errorf("after a refused Finish: %+v", r)
	}
}

// At most MaxShares; a folder already recorded doesn't count again.
func TestMaxShares(t *testing.T) {
	dir := t.TempDir()
	for i := range MaxShares {
		if _, err := Begin(dir, fmt.Sprintf(`C:\f%d`, i), false, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Begin(dir, `C:\one-more`, false, false); !errors.Is(err, ErrTooMany) {
		t.Errorf("one more: %v", err)
	}
	if _, err := Begin(dir, `C:\f0`, true, false); err != nil {
		t.Errorf("a recorded folder again: %v", err)
	}
	// A removal of a folder with no record passes the limit by one, and
	// the record is still read; a second such removal, or a share, is
	// refused then; once it finishes, the record is back to MaxShares.
	if _, err := Begin(dir, `C:\unrecorded`, false, true); err != nil {
		t.Fatalf("a removal at the limit: %v", err)
	}
	if rs := mustLoad(t, dir); len(rs) != MaxShares+1 {
		t.Fatalf("records: %d", len(rs))
	}
	if _, err := Begin(dir, `C:\another`, false, true); !errors.Is(err, ErrTooMany) {
		t.Errorf("a second removal past the limit: %v", err)
	}
	if _, err := Begin(dir, `C:\another`, false, false); !errors.Is(err, ErrTooMany) {
		t.Errorf("a share past the limit: %v", err)
	}
	if err := Finish(dir, `C:\unrecorded`, false, true); err != nil {
		t.Fatal(err)
	}
	if rs := mustLoad(t, dir); len(rs) != MaxShares {
		t.Errorf("records after the removal: %d", len(rs))
	}
}

// A record not of its form is refused, not taken for none.
func TestLoadRefusesABadRecord(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":     `{`,
		"no folder":    `{"shares":[{"folder":"","write":false,"state":"final"}]}`,
		"a bad state":  `{"shares":[{"folder":"C:\\a","write":false,"state":"done"}]}`,
		"a duplicate":  `{"shares":[{"folder":"C:\\a","write":false,"state":"final"},{"folder":"C:\\a","write":true,"state":"pending"}]}`,
		"an extra key": `{"shares":[]}x`,
		"empty object": `{}`,
		"null":         `null`,
		"null shares":  `{"shares":null}`,
		"no write":     `{"shares":[{"folder":"C:\\a","state":"final"}]}`,
		"null write":   `{"shares":[{"folder":"C:\\a","write":null,"state":"final"}]}`,
		"string write": `{"shares":[{"folder":"C:\\a","write":"false","state":"final"}]}`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); !errors.Is(err, ErrBadRecord) {
			t.Errorf("%s: %v, want ErrBadRecord", name, err)
		}
	}
}

// The file saved after the last removal (no shares) loads as none.
func TestLoadAfterLastRemoval(t *testing.T) {
	dir := t.TempDir()
	if _, err := Begin(dir, `C:\a`, false, false); err != nil {
		t.Fatal(err)
	}
	if err := Finish(dir, `C:\a`, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := Begin(dir, `C:\a`, false, true); err != nil {
		t.Fatal(err)
	}
	if err := Finish(dir, `C:\a`, false, true); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, FileName))
	rs, err := Load(dir)
	if err != nil || len(rs) != 0 {
		t.Errorf("after the last removal (%s): %v %v", b, rs, err)
	}
}

// A share inside a shared folder, or holding one, is refused, and so is
// a removal of such a folder without a record of its own; the same
// folder again, and its removal, are not.
func TestBeginRefusesNested(t *testing.T) {
	dir := t.TempDir()
	outer := filepath.Join(string(filepath.Separator)+"x", "outer")
	if _, err := Begin(dir, outer, false, false); err != nil {
		t.Fatal(err)
	}
	var ne *NestedError
	if _, err := Begin(dir, filepath.Join(outer, "inner"), false, false); !errors.As(err, &ne) || !ne.Inside {
		t.Errorf("inside: %v", err)
	}
	if _, err := Begin(dir, filepath.Dir(outer), true, false); !errors.As(err, &ne) || ne.Inside {
		t.Errorf("holding: %v", err)
	}
	if _, err := Begin(dir, outer+"-sibling", false, false); err != nil {
		t.Errorf("a sibling with the same start: %v", err)
	}
	if _, err := Begin(dir, outer, true, false); err != nil {
		t.Errorf("the same folder again: %v", err)
	}
	if _, err := Begin(dir, filepath.Join(outer, "inner"), false, true); !errors.As(err, &ne) || !ne.Inside {
		t.Errorf("a removal inside: %v", err)
	}
	if _, err := Begin(dir, filepath.Dir(outer), false, true); !errors.As(err, &ne) || ne.Inside {
		t.Errorf("a removal holding: %v", err)
	}
	if _, err := Begin(dir, outer, false, true); err != nil {
		t.Errorf("the removal of the share: %v", err)
	}
}

// status reads the record while shares are recorded and finished: every
// change goes through, and every read succeeds. (It shows the failure on
// Windows, where a read that has the file open makes the rename fail;
// elsewhere TestLoadWaitsForSave shows the lock.)
func TestLoadDuringChanges(t *testing.T) {
	dir := t.TempDir()
	stop := make(chan struct{})
	readErr := make(chan error, 1)
	go func() {
		defer close(readErr)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := Load(dir); err != nil {
				readErr <- err
				return
			}
		}
	}()
	for i := range 100 {
		folder := fmt.Sprintf(`C:\f%d`, i%3)
		if _, err := Begin(dir, folder, i%2 == 0, false); err != nil {
			close(stop)
			t.Fatalf("Begin %d: %v", i, err)
		}
		if err := Finish(dir, folder, i%2 == 0, false); err != nil {
			close(stop)
			t.Fatalf("Finish %d: %v", i, err)
		}
	}
	close(stop)
	if err := <-readErr; err != nil {
		t.Errorf("Load: %v", err)
	}
}

// A record whose folder differs only in case and has the same identity is
// the same folder renamed: it is changed, under the new spelling (prior
// is the old record); with another identity, or none, it is another
// folder.
func TestBeginRenamedInCase(t *testing.T) {
	dir := t.TempDir()
	id, other := FolderID(1, 2, 3), FolderID(1, 2, 4)
	if _, err := BeginAs(dir, `C:\m\Proj`, id, true, false); err != nil {
		t.Fatal(err)
	}
	if err := Finish(dir, `C:\m\Proj`, true, false); err != nil {
		t.Fatal(err)
	}
	prior, err := BeginAs(dir, `C:\m\proj`, id, false, false)
	if err != nil || prior.Folder != `C:\m\Proj` || !prior.Write {
		t.Fatalf("renamed: %+v %v", prior, err)
	}
	if err := Finish(dir, `C:\m\proj`, false, false); err != nil {
		t.Fatal(err)
	}
	if rs := mustLoad(t, dir); len(rs) != 1 || rs[0].Folder != `C:\m\proj` || rs[0].Write || rs[0].ID != id {
		t.Fatalf("records: %+v", rs)
	}
	if _, err := BeginAs(dir, `C:\m\PROJ`, other, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := BeginAs(dir, `C:\m\pROJ`, "", false, false); err != nil {
		t.Fatal(err)
	}
	if rs := mustLoad(t, dir); len(rs) != 3 {
		t.Errorf("another identity, or none, is another folder: %+v", rs)
	}
}

// An identity not of its form is refused when read.
func TestParseRefusesBadID(t *testing.T) {
	for _, id := range []string{"x", FolderID(1, 2, 3) + "0", "0000000100000002000000003"} {
		b := fmt.Sprintf(`{"shares":[{"folder":"C:\\a","write":false,"state":"final","id":%q}]}`, id)
		if _, err := Parse([]byte(b)); !errors.Is(err, ErrBadRecord) {
			t.Errorf("%q: %v", id, err)
		}
	}
}

// With MaxShares shares and an unfinished removal of a folder with no
// record, sharing that folder is refused: it would be share 65.
func TestMaxSharesRemovalThenShare(t *testing.T) {
	dir := t.TempDir()
	for i := range MaxShares {
		if _, err := Begin(dir, fmt.Sprintf(`C:\f%d`, i), false, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Begin(dir, `C:\x`, false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := Begin(dir, `C:\x`, false, false); !errors.Is(err, ErrTooMany) {
		t.Errorf("a share of the folder being removed, past the limit: %v", err)
	}
	// Below the limit it may become a share again.
	if err := Finish(dir, `C:\f0`, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := Begin(dir, `C:\f0`, false, true); err != nil {
		t.Fatal(err)
	}
	if err := Finish(dir, `C:\f0`, false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := Begin(dir, `C:\x`, false, false); err != nil {
		t.Errorf("a share of it below the limit: %v", err)
	}
}

// The largest record a share can make, 64 final shares of 4,096-byte
// folders whose every byte is escaped in JSON, is written; removing one
// of them (final to removing, a longer state) still goes through, and so
// does its finish. A record over the bound is never written.
func TestRecordFull(t *testing.T) {
	dir := t.TempDir()
	folder := func(n int) string {
		f := fmt.Sprintf(`C:\%02d`, n)
		return f + strings.Repeat("&", 4096-len(f))
	}
	for n := 0; n < MaxShares; n++ {
		if _, err := Begin(dir, folder(n), true, false); err != nil {
			t.Fatalf("share %d: %v", n, err)
		}
		if err := Finish(dir, folder(n), true, false); err != nil {
			t.Fatalf("finish %d: %v", n, err)
		}
	}
	if _, err := Begin(dir, folder(7), false, true); err != nil {
		t.Fatalf("removing one of a full record: %v", err)
	}
	if err := Finish(dir, folder(7), false, true); err != nil {
		t.Fatalf("finishing the removal: %v", err)
	}
	if rs := mustLoad(t, dir); len(rs) != MaxShares-1 {
		t.Errorf("records: %d, want %d", len(rs), MaxShares-1)
	}
	big := make([]Record, 0, 2*MaxShares)
	for n := 0; n < 2*MaxShares; n++ {
		big = append(big, Record{Folder: folder(n), State: Final})
	}
	if err := save(dir, big); !errors.Is(err, ErrRecordFull) {
		t.Errorf("an oversized record: %v, want ErrRecordFull", err)
	}
	if rs := mustLoad(t, dir); len(rs) != MaxShares-1 {
		t.Errorf("after the refused save: %d records", len(rs))
	}
}

// A read of the record never runs while a change is between its write
// and its rename: it waits for the lock (on every system; on Windows a
// read there would make the rename fail).
func TestLoadWaitsForSave(t *testing.T) {
	dir := t.TempDir()
	if _, err := Begin(dir, `C:\a`, false, false); err != nil {
		t.Fatal(err)
	}
	ran := 0
	t.Cleanup(func() { saveHook = nil })
	saveHook = func() {
		ran++
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = Load(dir)
		}()
		select {
		case <-done:
			t.Error("Load ran while a save was between its write and its rename")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err := Finish(dir, `C:\a`, false, false); err != nil {
		t.Fatal(err)
	}
	saveHook = nil
	if ran != 1 {
		t.Fatalf("the hook ran %d times", ran)
	}
}
