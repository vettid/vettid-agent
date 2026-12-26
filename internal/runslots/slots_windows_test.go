package runslots

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// Records is the durable record store runstart's start writes.
var _ runstart.Recorder = (*Records)(nil)

const childEnv = "VETTID_RUNSLOTS_TEST_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) == "1" {
		// A stand-in for a launcher a crash left: it waits to be ended.
		time.Sleep(2 * time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const testLogon = "S-1-5-5-0-77"

func selfSID(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

func config(t *testing.T) Config {
	t.Helper()
	base := t.TempDir()
	c := Config{RunsDir: filepath.Join(base, "runs"), RecordsDir: filepath.Join(base, "records"), ServiceSID: selfSID(t)}
	if err := os.Mkdir(c.RunsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return c
}

// records opens the records' folder as the service does (it makes it).
func records(t *testing.T, c Config) *Records {
	t.Helper()
	r, err := NewRecords(c.RecordsDir, c.ServiceSID)
	if err != nil {
		t.Fatalf("NewRecords: %v", err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func open(t *testing.T, c Config) *Slots {
	t.Helper()
	s, err := Open(c)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func wantState(t *testing.T, s *Slots, n int, want State) Status {
	t.Helper()
	st := s.Status()[n-1]
	if st.Slot != n || st.State != want {
		t.Fatalf("slot %d: %v (%s), want %v", n, st.State, st.Reason, want)
	}
	return st
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var n []string
	for _, e := range es {
		n = append(n, e.Name())
	}
	return n
}

func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
}

func setPathList(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestRecords(t *testing.T) {
	c := config(t)
	r := records(t, c)
	if rec, err := r.read(1); rec != nil || err != nil {
		t.Fatalf("no record: %+v, %v", rec, err)
	}
	if err := r.Creating(1); err != nil {
		t.Fatal(err)
	}
	if rec, err := r.read(1); err != nil || rec == nil || !rec.Creating || rec.PID != 0 {
		t.Fatalf("after Creating: %+v, %v", rec, err)
	}
	ft := windows.Filetime{HighDateTime: 7, LowDateTime: 9}
	if err := r.Created(1, 1234, ft); err != nil {
		t.Fatal(err)
	}
	if rec, err := r.read(1); err != nil || rec.PID != 1234 || rec.Created != 7<<32|9 {
		t.Fatalf("after Created: %+v, %v", rec, err)
	}
	if n := entries(t, c.RecordsDir); len(n) != 1 || n[0] != "slot1.record" {
		t.Errorf("the records' folder holds %v", n)
	}
	if err := r.Clear(1); err != nil {
		t.Fatal(err)
	}
	if err := r.Clear(1); err != nil {
		t.Fatalf("clearing a cleared record: %v", err)
	}
	if rec, _ := r.read(1); rec != nil {
		t.Fatalf("after Clear: %+v", rec)
	}
	for _, bad := range []int{0, 3, -1} {
		if err := r.Creating(bad); !errors.Is(err, ErrBadSlot) {
			t.Errorf("slot %d: %v", bad, err)
		}
	}
	if err := r.Created(1, 1234, windows.Filetime{}); err == nil {
		t.Error("Created with no creation time")
	}
	if err := r.Created(1, 0, ft); err == nil {
		t.Error("Created with no process id")
	}
	// Only the two forms written are records; anything else is an error.
	for _, bad := range []string{
		`{"creating":true,"pid":1234}`,
		`{"creating":true,"created":5}`,
		`{"creating":false}`,
		`{"creating":true,"other":1}`,
		`{"creating":true}{"creating":true}`,
		`{"creating":true}}`,
		`{"creating":true} x`,
		`{"Creating":true}`,
		`{"creating":true,"PID":1234,"created":5}`,
		`{"creating":false,"creating":true}`,
		`[{"creating":true}]`,
		`{"creating":true,"pid":null}`,
		`{"creating":true,"pid":null,"created":null}`,
		`{"creating":true,"pid":0,"created":0}`,
		`{"created":5,"creating":true,"pid":1234}`,
		`{ "creating":true}`,
		`{"creating":true}` + "\n",
		`not a record`,
	} {
		if err := os.WriteFile(filepath.Join(c.RecordsDir, "slot1.record"), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if rec, err := r.read(1); err == nil {
			t.Errorf("%s read as %+v", bad, rec)
		}
	}
	// A record that is a folder, or a link, is not read through.
	if err := r.Clear(1); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(c.RecordsDir, "slot1.record"), 0o700); err != nil {
		t.Fatal(err)
	}
	if rec, err := r.read(1); err == nil {
		t.Errorf("a folder read as %+v", rec)
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte(`{"creating":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, filepath.Join(c.RecordsDir, "slot1.record.x")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(c.RecordsDir, "slot1.record.x"), filepath.Join(c.RecordsDir, "slot2.record")); err != nil {
		t.Fatal(err)
	}
	if rec, err := r.read(2); err == nil {
		t.Errorf("a hard link read as %+v", rec)
	}
	if err := r.Clear(2); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(target); err != nil || len(b) == 0 {
		t.Errorf("the hard link's other name: %q, %v", b, err)
	}
	if err := os.Symlink(target, filepath.Join(c.RecordsDir, "slot2.record")); err == nil {
		if rec, err := r.read(2); err == nil {
			t.Errorf("a link read as %+v", rec)
		}
	} else {
		t.Logf("no symbolic link here (%v); the folder case stands", err)
	}
}

// The records' folder is made with the service's protected list; a
// folder already there with another list, or one that overlaps the runs'
// folder, is refused.
func TestRecordsFolder(t *testing.T) {
	c := config(t)
	records(t, c).Close()
	assertList(t, c.RecordsDir, runfolders.BaseList(c.ServiceSID))
	other := filepath.Join(filepath.Dir(c.RunsDir), "plain")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if r, err := NewRecords(other, c.ServiceSID); err == nil {
		r.Close()
		t.Error("a records' folder with an inherited list was taken")
	}
	for _, dir := range []string{c.RunsDir, filepath.Join(c.RunsDir, "1"), filepath.Join(c.RunsDir, "x"), filepath.Dir(c.RunsDir)} {
		cc := c
		cc.RecordsDir = dir
		if s, err := Open(cc); err == nil {
			s.Close()
			t.Errorf("records in %s were taken", dir)
		}
	}
}

func assertList(t *testing.T, path, want string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	got, err := launcher.NormalList(sd.String())
	if err != nil {
		t.Fatal(err)
	}
	w, err := launcher.NormalList(want)
	if err != nil {
		t.Fatal(err)
	}
	if got != w {
		t.Errorf("%s's list: %s, want %s", path, got, w)
	}
}

// A record whose launcher's identity is incomplete (an id without a
// creation time) is not taken as "another creation time": the slot stays
// out of use, the process is left alone, and the record is kept.
func TestOpenIncompleteRecord(t *testing.T) {
	c := config(t)
	cmd, _ := child(t)
	records(t, c)
	if err := os.WriteFile(filepath.Join(c.RecordsDir, "slot1.record"),
		[]byte(fmt.Sprintf(`{"creating":true,"pid":%d}`, cmd.Process.Pid)), 0o600); err != nil {
		t.Fatal(err)
	}
	s := open(t, c)
	wantState(t, s, 1, OutOfUse)
	wantState(t, s, 2, Free)
	if exited(cmd, 300*time.Millisecond) {
		t.Fatal("the process named by an incomplete record was ended")
	}
	if _, err := os.Lstat(filepath.Join(c.RecordsDir, "slot1.record")); err != nil {
		t.Errorf("the record is gone: %v", err)
	}
	s.Tidy()
	wantState(t, s, 1, OutOfUse)
}

// child starts a stand-in launcher and returns it with its creation
// time.
func child(t *testing.T) (*exec.Cmd, windows.Filetime) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), childEnv+"=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	var c, e, k, u windows.Filetime
	if err := windows.GetProcessTimes(h, &c, &e, &k, &u); err != nil {
		t.Fatal(err)
	}
	return cmd, c
}

func exited(cmd *exec.Cmd, within time.Duration) bool {
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(within):
		return false
	}
}

// A recorded launcher still alive at the service's start is ended, its
// end confirmed, and only then is the record cleared and the slot used.
func TestOpenEndsARecordedLauncher(t *testing.T) {
	c := config(t)
	cmd, created := child(t)
	r := records(t, c)
	if err := r.Created(1, uint32(cmd.Process.Pid), created); err != nil {
		t.Fatal(err)
	}
	s := open(t, c)
	if !exited(cmd, 5*time.Second) {
		t.Fatal("the recorded launcher is still running")
	}
	if rec, _ := r.read(1); rec != nil {
		t.Errorf("the record is still there: %+v", rec)
	}
	wantState(t, s, 1, Free)
	wantState(t, s, 2, Free)
}

// The id holding a process with another creation time: the launcher is
// gone; the record is cleared without an end, and that process is left
// alone.
func TestOpenAnotherCreationTime(t *testing.T) {
	c := config(t)
	cmd, created := child(t)
	created.LowDateTime++
	r := records(t, c)
	if err := r.Created(2, uint32(cmd.Process.Pid), created); err != nil {
		t.Fatal(err)
	}
	s := open(t, c)
	if exited(cmd, 300*time.Millisecond) {
		t.Fatal("a process with another creation time was ended")
	}
	if rec, _ := r.read(2); rec != nil {
		t.Errorf("the record is still there: %+v", rec)
	}
	wantState(t, s, 2, Free)
}

// A record without an id (the create never returned) keeps the slot out
// of use, key/ removed but the other folders kept, until the record is
// cleared (by the elevated sweep); a record that cannot be read does
// too.
func TestOpenUnresolvedRecords(t *testing.T) {
	c := config(t)
	// A run's folders left by the crash, with a key file.
	fs, err := runfolders.OpenSlot(filepath.Join(c.RunsDir, "1"), c.ServiceSID)
	if err != nil {
		t.Fatal(err)
	}
	run, err := fs.Prepare(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := run.GrantRun(testLogon); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(run.KeyPath(), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs.Close()
	r := records(t, c)
	if err := r.Creating(1); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.RecordsDir, "slot2.record"), []byte("not a record"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := open(t, c)
	st := wantState(t, s, 1, OutOfUse)
	if !strings.Contains(st.Reason, "no process id") {
		t.Errorf("slot 1's reason: %s", st.Reason)
	}
	wantState(t, s, 2, OutOfUse)
	slot1 := filepath.Join(c.RunsDir, "1")
	if _, err := os.Lstat(filepath.Join(slot1, runfolders.Key)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("key is still there: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(slot1, runfolders.Work)); err != nil {
		t.Errorf("work was removed while the record is unresolved: %v", err)
	}
	s.Tidy()
	wantState(t, s, 1, OutOfUse)
	// The sweep clears the records; then the slots are tidied and used.
	for _, n := range []int{1, 2} {
		if err := r.Clear(n); err != nil {
			t.Fatal(err)
		}
	}
	s.Tidy()
	wantState(t, s, 1, Free)
	wantState(t, s, 2, Free)
	if n := entries(t, slot1); len(n) != 0 {
		t.Errorf("slot 1 holds %v after its start pass", n)
	}
}

// The start pass removes a slot's leftovers before it is used, a key/
// planted with a key file and a junction to a folder outside included;
// the junction's target is left as it was.
func TestOpenStartPass(t *testing.T) {
	c := config(t)
	fs, err := runfolders.OpenSlot(filepath.Join(c.RunsDir, "2"), c.ServiceSID)
	if err != nil {
		t.Fatal(err)
	}
	run, err := fs.Prepare(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := run.GrantRun(testLogon); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(run.KeyPath(), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	junction(t, filepath.Join(run.Path(runfolders.Work), "j"), outside)
	fs.Close()
	s := open(t, c)
	wantState(t, s, 2, Free)
	if n := entries(t, filepath.Join(c.RunsDir, "2")); len(n) != 0 {
		t.Errorf("slot 2 holds %v after the start pass", n)
	}
	if b, err := os.ReadFile(keep); err != nil || string(b) != "keep" {
		t.Errorf("the junction's target: %q, %v", b, err)
	}
}

func TestTakeAndDone(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l1, err := s.Take(false)
	if err != nil || l1.Slot() != 1 {
		t.Fatalf("first Take: %v, %v", l1, err)
	}
	l2, err := s.Take(true)
	if err != nil || l2.Slot() != 2 {
		t.Fatalf("second Take: %v, %v", l2, err)
	}
	if l2.Folders.KeyPath() == "" {
		t.Error("a lease taken for the key file has no key path")
	}
	wantState(t, s, 1, InUse)
	if _, err := s.Take(false); !errors.Is(err, ErrNoFreeSlot) {
		t.Fatalf("a third Take: %v", err)
	}
	if _, err := l1.Done(nil, nil); err != nil {
		t.Fatalf("Done: %v", err)
	}
	if _, err := l1.Done(nil, nil); err == nil {
		t.Error("a lease was done twice")
	}
	wantState(t, s, 1, Free)
	if n := entries(t, filepath.Join(c.RunsDir, "1")); len(n) != 0 {
		t.Errorf("slot 1 holds %v after Done", n)
	}
	l3, err := s.Take(false)
	if err != nil || l3.Slot() != 1 {
		t.Fatalf("Take after Done: %v, %v", l3, err)
	}
}

// A copy of a lease kept past its Done cannot end the slot's next run.
func TestStaleLease(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	stale := *l
	if _, err := l.Done(nil, nil); err != nil {
		t.Fatal(err)
	}
	next, err := s.Take(false)
	if err != nil || next.Slot() != 1 {
		t.Fatalf("Take: %v, %v", next, err)
	}
	if _, err := stale.Done(nil, nil); err == nil {
		t.Fatal("a stale lease ended the slot's next run")
	}
	wantState(t, s, 1, InUse)
	if _, err := os.Lstat(next.Folders.Path(runfolders.Work)); err != nil {
		t.Errorf("the next run's work: %v", err)
	}
	if _, err := next.Done(nil, nil); err != nil {
		t.Fatalf("the current lease's Done: %v", err)
	}
	wantState(t, s, 1, Free)
}

// A key/ that became a link keeps its slot out of use through every
// Tidy and a restart, until Repaired: found at the run's end, and found
// by Open's start pass.
func TestKeyLinkKeepsSlotOutOfUse(t *testing.T) {
	c := config(t)
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	junction(t, filepath.Join(c.RunsDir, "1", runfolders.Key), outside)
	if _, err := l.Done(nil, nil); !errors.Is(err, runfolders.ErrKeyWasLink) {
		t.Fatalf("Done: %v, want ErrKeyWasLink", err)
	}
	for i := 0; i < 2; i++ {
		st := wantState(t, s, 1, OutOfUse)
		if !strings.Contains(st.Reason, "repaired") {
			t.Errorf("the reason: %s", st.Reason)
		}
		s.Tidy()
	}
	s.Close()
	// After a restart the mark still holds.
	s = open(t, c)
	wantState(t, s, 1, OutOfUse)
	wantState(t, s, 2, Free)
	if err := s.Repaired(1); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, 1, Free)
	// Planted before the service's start: the start pass finds it.
	s.Close()
	junction(t, filepath.Join(c.RunsDir, "2", runfolders.Key), outside)
	s = open(t, c)
	wantState(t, s, 1, Free)
	wantState(t, s, 2, OutOfUse)
	s.Tidy()
	wantState(t, s, 2, OutOfUse)
	if err := s.Repaired(2); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, 2, Free)
	if b, err := os.ReadFile(keep); err != nil || string(b) != "keep" {
		t.Errorf("the junction's target: %q, %v", b, err)
	}
}

// A *runstart.Error with Pending is the cleanup Done retries; once its
// Finish succeeds (here there is nothing left to retry), the slot is
// tidied and free.
func TestDoneRefusalFinished(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	refusal := &runstart.Error{Step: runstart.StepLauncherResume, Pending: true, Err: errors.New("a refusal")}
	if _, err := l.Done(nil, refusal); err != nil {
		t.Fatalf("Done: %v", err)
	}
	wantState(t, s, 1, Free)
}

// A started run whose end cannot be confirmed keeps the slot out of use
// through every Tidy; key/ is removed at once.
func TestDoneUnconfirmedEnd(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Folders.GrantRun(testLogon); err != nil {
		t.Fatal(err)
	}
	// A run whose job cannot be ended (no job at all).
	if _, err := l.Done(&runstart.Run{}, nil); err == nil {
		t.Fatal("Done freed a slot whose run's end is not confirmed")
	}
	for i := 0; i < 2; i++ {
		st := wantState(t, s, 1, OutOfUse)
		if !strings.Contains(st.Reason, "end is not confirmed") {
			t.Errorf("the reason: %s", st.Reason)
		}
		s.Tidy()
	}
	slot := filepath.Join(c.RunsDir, "1")
	if _, err := os.Lstat(filepath.Join(slot, runfolders.Key)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("key is still there: %v", err)
	}
}

// What the removal cannot remove keeps the slot out of use, named; once
// it can be removed, Tidy frees the slot.
func TestDoneLeft(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(l.Folders.Path(runfolders.Tmp), "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(private, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	setPathList(t, private, "D:P")
	_, err = l.Done(nil, nil)
	var left runfolders.Left
	if !errors.As(err, &left) || left.Folder != runfolders.Tmp {
		t.Fatalf("Done: %v, want Left{tmp}", err)
	}
	wantState(t, s, 1, OutOfUse)
	setPathList(t, private, "D:P(A;OICI;FA;;;"+selfSID(t)+")")
	s.Tidy()
	wantState(t, s, 1, Free)
}

func markFile(c Config, n int) string {
	return filepath.Join(c.RecordsDir, fmt.Sprintf("slot%d.keymark", n))
}

func wantThere(t *testing.T, path string, there bool) {
	t.Helper()
	_, err := os.Lstat(path)
	switch {
	case there && err != nil:
		t.Errorf("%s: %v, want it there", filepath.Base(path), err)
	case !there && !errors.Is(err, os.ErrNotExist):
		t.Errorf("%s: %v, want it gone", filepath.Base(path), err)
	}
}

// The key mark is written before key/ is deleted: a crash right after
// the mark is written leaves the link and the mark, and the restart
// keeps the slot out of use, removes the link, and waits for Repaired.
func TestKeyMarkKeptBeforeDelete(t *testing.T) {
	c := config(t)
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(c.RunsDir, "1", runfolders.Key)
	junction(t, key, outside)
	crash := errors.New("a crash after the mark is written")
	keyMarkKept = func() { panic(crash) }
	func() {
		defer func() {
			keyMarkKept = nil
			if r := recover(); r != crash {
				t.Fatalf("Done: recovered %v, want the crash", r)
			}
		}()
		l.Done(nil, nil)
	}()
	wantThere(t, key, true)
	wantThere(t, markFile(c, 1), true)
	s.Close()
	s = open(t, c)
	st := wantState(t, s, 1, OutOfUse)
	if !strings.Contains(st.Reason, "repaired") {
		t.Errorf("the reason: %s", st.Reason)
	}
	wantThere(t, key, false)
	s.Tidy()
	wantState(t, s, 1, OutOfUse)
	if err := s.Repaired(1); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, 1, Free)
	if b, err := os.ReadFile(keep); err != nil || string(b) != "keep" {
		t.Errorf("the junction's target: %q, %v", b, err)
	}
}

// A key mark that cannot be written keeps key/ where it is (the
// evidence) and the slot out of use; once it can be written, Tidy writes
// it, then removes key/, and the mark holds through a restart.
func TestKeyMarkWriteFails(t *testing.T) {
	c := config(t)
	outside := t.TempDir()
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(c.RunsDir, "1", runfolders.Key)
	junction(t, key, outside)
	full := errors.New("the disk is full")
	writeKeyMark = func(*runfolders.Store, string, []byte) error { return full }
	defer func() { writeKeyMark = (*runfolders.Store).Write }()
	if _, err := l.Done(nil, nil); !errors.Is(err, runfolders.ErrKeyWasLink) || !errors.Is(err, full) {
		t.Fatalf("Done: %v, want ErrKeyWasLink and the write's error", err)
	}
	for i := 0; i < 2; i++ {
		st := wantState(t, s, 1, OutOfUse)
		if !strings.Contains(st.Reason, "could not be kept") {
			t.Errorf("the reason: %s", st.Reason)
		}
		wantThere(t, key, true)
		wantThere(t, markFile(c, 1), false)
		s.Tidy()
	}
	writeKeyMark = (*runfolders.Store).Write
	s.Tidy()
	st := wantState(t, s, 1, OutOfUse)
	if !strings.Contains(st.Reason, "repaired") || strings.Contains(st.Reason, "could not be kept") {
		t.Errorf("the reason: %s", st.Reason)
	}
	wantThere(t, key, false)
	wantThere(t, markFile(c, 1), true)
	s.Close()
	s = open(t, c)
	wantState(t, s, 1, OutOfUse)
	if err := s.Repaired(1); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, 1, Free)
}

// failEnds makes the next n run ends fail, then succeed with exit code
// 7, counting the calls.
func failEnds(t *testing.T, n int) *int {
	t.Helper()
	calls := 0
	orig := endRun
	endRun = func(*runstart.Run) (runstart.EndResult, error) {
		calls++
		if calls <= n {
			return runstart.EndResult{}, errors.New("the job is not confirmed empty")
		}
		return runstart.EndResult{ExitCode: 7, Exited: true}, nil
	}
	t.Cleanup(func() { endRun = orig })
	return &calls
}

// A run's end that fails in Done is retried by Tidy, not again by Done;
// what Tidy's end found is in Status (a copy) until the next Take.
func TestDoneLateEnd(t *testing.T) {
	c := config(t)
	s := open(t, c)
	calls := failEnds(t, 1)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Done(&runstart.Run{}, nil); err == nil {
		t.Fatal("Done freed a slot whose run's end failed")
	}
	if *calls != 1 {
		t.Errorf("Done ended the run %d times, want once", *calls)
	}
	if st := wantState(t, s, 1, OutOfUse); st.LateEnd != nil {
		t.Errorf("a late end before Tidy: %+v", st.LateEnd)
	}
	st := s.Tidy()[0]
	if st.State != Free || *calls != 2 {
		t.Fatalf("after Tidy: %v (%s), %d ends", st.State, st.Reason, *calls)
	}
	if st.LateEnd == nil || st.LateEnd.ExitCode != 7 || !st.LateEnd.Exited {
		t.Fatalf("the late end: %+v", st.LateEnd)
	}
	st.LateEnd.ExitCode = 9
	if got := s.Status()[0].LateEnd; got == nil || got.ExitCode != 7 {
		t.Errorf("Status gave the slot's own late end: %+v", got)
	}
	if _, err := s.Take(false); err != nil {
		t.Fatal(err)
	}
	if got := s.Status()[0].LateEnd; got != nil {
		t.Errorf("a late end after the next Take: %+v", got)
	}
}

// A key/ found a link while the run's end is pending (ClearKey alone)
// marks the slot: once the end is confirmed it stays out of use, its
// other folders kept, until Repaired.
func TestKeyLinkWhileEndPending(t *testing.T) {
	c := config(t)
	outside := t.TempDir()
	s := open(t, c)
	calls := failEnds(t, 1)
	l, err := s.Take(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Folders.GrantRun(testLogon); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(c.RunsDir, "1")
	key := filepath.Join(slot, runfolders.Key)
	if err := os.RemoveAll(key); err != nil {
		t.Fatal(err)
	}
	junction(t, key, outside)
	_, err = l.Done(&runstart.Run{}, nil)
	if !errors.Is(err, runfolders.ErrKeyWasLink) {
		t.Fatalf("Done: %v, want ErrKeyWasLink", err)
	}
	st := wantState(t, s, 1, OutOfUse)
	if !strings.Contains(st.Reason, "repaired") || !strings.Contains(st.Reason, "end is not confirmed") {
		t.Errorf("the reason: %s", st.Reason)
	}
	wantThere(t, key, false)
	wantThere(t, markFile(c, 1), true)
	s.Tidy()
	if *calls != 2 {
		t.Errorf("%d ends, want 2", *calls)
	}
	st = wantState(t, s, 1, OutOfUse)
	if !strings.Contains(st.Reason, "repaired") || strings.Contains(st.Reason, "end is not confirmed") {
		t.Errorf("the reason: %s", st.Reason)
	}
	wantThere(t, filepath.Join(slot, runfolders.Work), true)
	if err := s.Repaired(1); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, 1, Free)
	if n := entries(t, slot); len(n) != 0 {
		t.Errorf("slot 1 holds %v after Repaired", n)
	}
}

// Live: a slot taken whose start has not returned is a create in
// progress; a started run's job is live until Done, and a run whose end
// Done could not confirm stays live until Tidy confirms it; a job that
// cannot be read is an error, never "nothing live".
func TestLive(t *testing.T) {
	c := config(t)
	s := open(t, c)
	jobs := map[*runstart.Run][]runstart.JobProcess{}
	var readErr error
	orig := jobProcessesOf
	jobProcessesOf = func(r *runstart.Run) ([]runstart.JobProcess, error) { return jobs[r], readErr }
	t.Cleanup(func() { jobProcessesOf = orig })
	calls := failEnds(t, 1)

	wantLive := func(creating []int, n int) Live {
		t.Helper()
		lv, err := s.Live()
		if err != nil {
			t.Fatalf("Live: %v", err)
		}
		if fmt.Sprint(lv.Creating) != fmt.Sprint(creating) || len(lv.Jobs) != n {
			t.Fatalf("Live: %+v, want creating %v and %d job processes", lv, creating, n)
		}
		return lv
	}
	wantLive(nil, 0)
	l1, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	wantLive([]int{1}, 0)
	run := &runstart.Run{}
	jobs[run] = []runstart.JobProcess{{PID: 100, Created: 7}, {PID: 101, Created: 8}}
	if err := l1.Started(run); err != nil {
		t.Fatal(err)
	}
	lv := wantLive(nil, 2)
	if lv.Jobs[0] != (runstart.JobProcess{PID: 100, Created: 7}) {
		t.Errorf("the job's processes: %+v", lv.Jobs)
	}
	l2, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	wantLive([]int{2}, 2)
	readErr = errors.New("a process of the job cannot be opened")
	if _, err := s.Live(); err == nil {
		t.Error("Live answered with a job it could not read")
	}
	readErr = nil
	if err := l2.Started(nil); err != nil { // its start was refused
		t.Fatal(err)
	}
	wantLive(nil, 2)
	if _, err := l2.Done(nil, nil); err != nil {
		t.Fatal(err)
	}
	// Run 1's end fails in Done: its job stays live until Tidy confirms it.
	if _, err := l1.Done(run, nil); err == nil {
		t.Fatal("Done freed a slot whose run's end failed")
	}
	wantLive(nil, 2)
	if *calls != 1 {
		t.Fatalf("%d ends", *calls)
	}
	s.Tidy()
	wantLive(nil, 0)
	// A lease already done cannot mark a start.
	if err := l1.Started(run); err == nil {
		t.Error("a done lease marked a start")
	}
}

// A slot made unusable (its runner refused the stored password) stays
// out of use through Tidy, says why, and Take uses the other slot.
func TestUnusable(t *testing.T) {
	c := config(t)
	s := open(t, c)
	why := errors.New("the runner account refused its stored password")
	if err := s.Unusable(1, why); err != nil {
		t.Fatal(err)
	}
	st := wantState(t, s, 1, OutOfUse)
	if !strings.Contains(st.Reason, "refused its stored password") {
		t.Errorf("slot 1's reason: %q", st.Reason)
	}
	s.Tidy()
	wantState(t, s, 1, OutOfUse)
	l, err := s.Take(false)
	if err != nil || l.Slot() != 2 {
		t.Fatalf("Take with slot 1 unusable: %v", err)
	}
	if err := s.Unusable(2, why); err == nil {
		t.Error("a slot in use made unusable")
	}
	if _, err := l.Done(nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 3} {
		if err := s.Unusable(n, why); err == nil {
			t.Errorf("Unusable(%d): no error", n)
		}
	}
	if err := s.Unusable(2, nil); err == nil {
		t.Error("Unusable without a reason: no error")
	}
}

// An unusable slot that also holds a crash's record: once the record is
// gone, Tidy goes on (the run folders are removed) and only the unusable
// reason keeps it out of use.
func TestUnusableTidiesOn(t *testing.T) {
	c := config(t)
	// A run's folders left by the crash.
	fs, err := runfolders.OpenSlot(filepath.Join(c.RunsDir, "1"), c.ServiceSID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Prepare(false); err != nil {
		t.Fatal(err)
	}
	fs.Close()
	r := records(t, c)
	if err := r.Creating(1); err != nil {
		t.Fatal(err)
	}
	s := open(t, c)
	why := errors.New("the runner account refused its stored password")
	if err := s.Unusable(1, why); err != nil {
		t.Fatal(err)
	}
	st := wantState(t, s, 1, OutOfUse)
	if !strings.Contains(st.Reason, "refused its stored password") || !strings.Contains(st.Reason, "no process id") {
		t.Errorf("slot 1 unusable with a record: %q", st.Reason)
	}
	slot1 := filepath.Join(c.RunsDir, "1")
	if _, err := os.Lstat(filepath.Join(slot1, runfolders.Work)); err != nil {
		t.Fatalf("work was removed while the record is unresolved: %v", err)
	}
	if err := r.Clear(1); err != nil {
		t.Fatal(err)
	}
	s.Tidy()
	st = wantState(t, s, 1, OutOfUse)
	if st.Reason != why.Error() {
		t.Errorf("slot 1 once the record is gone: %q, want only %q", st.Reason, why)
	}
	if n := entries(t, slot1); len(n) != 0 {
		t.Errorf("the unusable slot 1 still holds %v after Tidy", n)
	}
}

// Tidy's waits are made without the lock: while a Tidy waits on slot 1's
// run end, Status, Take and Done of the other slot go on, a second Tidy
// skips slot 1 (no second end of it), Live answers that the jobs cannot
// all be read, and Unusable and Repaired of slot 1 return at once,
// leaving the Tidy to apply them. When the wait ends, slot 1's run is
// ended once and the slot is out of use for the reason Unusable gave.
func TestTidyWaitsOutsideLock(t *testing.T) {
	c := config(t)
	s := open(t, c)
	calls := failEnds(t, 1)
	l1, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l1.Done(&runstart.Run{}, nil); err == nil {
		t.Fatal("Done with its end failing: no error")
	}
	wantState(t, s, 1, OutOfUse)
	entered, release := make(chan struct{}), make(chan struct{})
	ends := 0
	endRun = func(*runstart.Run) (runstart.EndResult, error) {
		*calls++
		ends++
		close(entered)
		<-release
		return runstart.EndResult{}, nil
	}
	done := make(chan []Status)
	go func() { done <- s.Tidy() }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Tidy did not start slot 1's end")
	}
	quick := func(what string, f func()) {
		t.Helper()
		ok := make(chan struct{})
		go func() { f(); close(ok) }()
		select {
		case <-ok:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waited on the Tidy", what)
		}
	}
	quick("Status", func() { s.Status() })
	quick("a second Tidy", func() { s.Tidy() })
	var l2 *Lease
	quick("Take", func() { l2, err = s.Take(false) })
	if err != nil || l2.Slot() != 2 {
		t.Fatalf("Take during the Tidy: %v", err)
	}
	quick("Live", func() {
		if _, err := s.Live(); err == nil || !strings.Contains(err.Error(), "being ended") {
			t.Errorf("Live during the Tidy: %v, want that slot 1's run is being ended", err)
		}
	})
	quick("Done of slot 2", func() {
		if _, err := l2.Done(nil, nil); err != nil {
			t.Errorf("Done of slot 2: %v", err)
		}
	})
	// Unusable and Repaired of the slot being tidied: no second tidy of
	// it (no second end), the Tidy under way applies them.
	quick("Unusable during the Tidy", func() {
		if err := s.Unusable(1, errors.New("its runner refused the password")); err != nil {
			t.Errorf("Unusable during the Tidy: %v", err)
		}
	})
	quick("Repaired during the Tidy", func() {
		if err := s.Repaired(1); err != nil {
			t.Errorf("Repaired during the Tidy: %v", err)
		}
	})
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the Tidy did not end")
	}
	if ends != 1 {
		t.Errorf("slot 1's run was ended %d times, want once", ends)
	}
	if st := wantState(t, s, 1, OutOfUse); st.Reason != "its runner refused the password" {
		t.Errorf("slot 1 after the Tidy, made unusable during it: %q", st.Reason)
	}
	wantState(t, s, 2, Free)
}

// DoneUnusable ends the lease and makes the slot unusable in one step:
// the slot is never free, and a Take finds the other slot; without a
// reason it is refused.
func TestDoneUnusable(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.DoneUnusable(nil, nil, nil); err == nil {
		t.Error("DoneUnusable without a reason: no error")
	}
	why := errors.New("its runner refused the password")
	if _, err := l.DoneUnusable(nil, nil, why); err == nil || !strings.Contains(err.Error(), "refused the password") {
		t.Errorf("DoneUnusable: %v, want the reason", err)
	}
	if st := wantState(t, s, 1, OutOfUse); st.Reason != why.Error() {
		t.Errorf("slot 1: %q", st.Reason)
	}
	l2, err := s.Take(false)
	if err != nil || l2.Slot() != 2 {
		t.Fatalf("Take after DoneUnusable: %v", err)
	}
	if _, err := l.DoneUnusable(nil, nil, why); err == nil {
		t.Error("a done lease's DoneUnusable: no error")
	}
}

// AfterEnd's function runs once, after a confirmed end and while the
// run's folders are still there; never for an end not confirmed (nor
// when Tidy confirms it later), and never for a refused start.
func TestAfterEnd(t *testing.T) {
	c := config(t)
	s := open(t, c)
	calls := failEnds(t, 1)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	l.AfterEnd(func(*runfolders.Run) { ran++ })
	l.Done(&runstart.Run{}, nil)
	s.Tidy()
	if ran != 0 || *calls < 2 {
		t.Errorf("an end not confirmed in Done: AfterEnd ran %d times (ends %d)", ran, *calls)
	}
	wantState(t, s, 1, Free)

	l, err = s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	present := false
	l.AfterEnd(func(r *runfolders.Run) {
		ran++
		_, err := os.Stat(r.Path(runfolders.Out))
		present = err == nil
	})
	if _, err := l.Done(&runstart.Run{}, nil); err != nil {
		t.Fatal(err)
	}
	if ran != 1 || !present {
		t.Errorf("a confirmed end: AfterEnd ran %d times, work\\out there %v", ran, present)
	}

	l, err = s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	l.AfterEnd(func(*runfolders.Run) { ran++ })
	l.Done(nil, errors.New("refused"))
	if ran != 1 {
		t.Errorf("a refused start: AfterEnd ran")
	}
}

// HoldForShare: refused while a run is live or a slot's last run is not
// confirmed ended, with nothing changed; a slot out of use only as
// unusable doesn't refuse it; while it holds, Take refuses; after the
// release runs start again.
func TestHoldForShare(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	// Only reserved: the hold is taken, and the reservation's start is
	// then refused.
	release, err := s.HoldForShare()
	if err != nil {
		t.Fatalf("with a slot only reserved: %v", err)
	}
	if err := l.Arm(); !errors.Is(err, ErrHeldForShare) {
		t.Errorf("Arm while held: %v, want ErrHeldForShare", err)
	}
	release()
	if err := l.Arm(); err != nil {
		t.Fatalf("Arm: %v", err)
	}
	var busy *ShareBusyError
	if _, err := s.HoldForShare(); !errors.As(err, &busy) || !busy.Live || busy.Slot != 1 {
		t.Errorf("with a run armed: %v", err)
	}
	if l2, err := s.Take(false); err != nil {
		t.Errorf("Take after a refused hold: %v", err)
	} else if _, err := l2.Done(nil, nil); err != nil {
		t.Fatal(err)
	}
	// A run whose end can't be confirmed (no job at all).
	if err := l.Folders.GrantRun(testLogon); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Done(&runstart.Run{}, nil); err == nil {
		t.Fatal("Done confirmed an end")
	}
	if _, err := s.HoldForShare(); !errors.As(err, &busy) || busy.Live || busy.Slot != 1 {
		t.Errorf("with an unconfirmed end: %v", err)
	}

	// Slot 1 unusable only (its password refused): no refusal.
	c2 := config(t)
	s2 := open(t, c2)
	if err := s2.Unusable(1, errors.New("refused its stored password")); err != nil {
		t.Fatal(err)
	}
	release, err = s2.HoldForShare()
	if err != nil {
		t.Fatalf("with a slot only unusable: %v", err)
	}
	if _, err := s2.Take(false); !errors.Is(err, ErrHeldForShare) {
		t.Errorf("Take while held: %v, want ErrHeldForShare", err)
	}
	if _, err := s2.HoldForShare(); !errors.Is(err, ErrHeldForShare) {
		t.Errorf("a second hold: %v", err)
	}
	release()
	release() // twice is fine
	l3, err := s2.Take(false)
	if err != nil || l3.Slot() != 2 {
		t.Fatalf("Take after the release: %v", err)
	}
	if _, err := l3.Done(nil, nil); err != nil {
		t.Fatal(err)
	}
}

// Arm and HoldForShare race: either the hold is refused (the slot armed)
// or Arm is (the slots held), never both taken.
func TestArmAndHoldRace(t *testing.T) {
	c := config(t)
	s := open(t, c)
	for i := 0; i < 200; i++ {
		l, err := s.Take(false)
		if err != nil {
			t.Fatal(err)
		}
		var armErr, holdErr error
		var release func()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); armErr = l.Arm() }()
		go func() { defer wg.Done(); release, holdErr = s.HoldForShare() }()
		wg.Wait()
		if (armErr == nil) == (holdErr == nil) {
			t.Fatalf("round %d: Arm %v, HoldForShare %v: want exactly one refused", i, armErr, holdErr)
		}
		if release != nil {
			release()
		}
		if _, err := l.Done(nil, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// EndOne keeps the lease: the slot stays in use with its folders, no
// other Take gets it, and the next run can be armed; Done ends it as
// usual. A lease already done is refused.
func TestEndOneKeepsTheLease(t *testing.T) {
	c := config(t)
	s := open(t, c)
	calls := failEnds(t, 0)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	work := l.Folders.Path(runfolders.Work)
	if err := os.WriteFile(filepath.Join(work, "kept"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := l.Arm(); err != nil {
			t.Fatalf("Arm %d: %v", i, err)
		}
		if err := l.Started(&runstart.Run{}); err != nil {
			t.Fatal(err)
		}
		res, err := l.EndOne(&runstart.Run{}, nil, nil)
		if err != nil || !res.Exited || res.ExitCode != 7 {
			t.Fatalf("EndOne %d: %+v, %v", i, res, err)
		}
		wantState(t, s, 1, InUse)
		if live, err := s.Live(); err != nil || len(live.Jobs) != 0 {
			t.Fatalf("a run reported live after its end: %+v, %v", live, err)
		}
	}
	if *calls != 3 {
		t.Fatalf("%d ends", *calls)
	}
	if _, err := os.Stat(filepath.Join(work, "kept")); err != nil {
		t.Fatalf("work/ was not kept between runs: %v", err)
	}
	l2, err := s.Take(false)
	if err != nil || l2.Slot() != 2 {
		t.Fatalf("Take: %v, %v; want slot 2", l2, err)
	}
	if _, err := s.Take(false); !errors.Is(err, ErrNoFreeSlot) {
		t.Fatalf("a third Take: %v", err)
	}
	if _, err := l.Done(nil, nil); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, 1, Free)
	if _, err := l.EndOne(nil, nil, nil); err == nil {
		t.Fatal("EndOne after Done")
	}
}

// A run's end EndOne can't confirm ends the lease as Done would: the
// slot out of use, work/ kept, no further run; Tidy frees it once the
// end is confirmed.
func TestEndOneUnconfirmed(t *testing.T) {
	c := config(t)
	s := open(t, c)
	failEnds(t, 2) // EndOne's try and Done's
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.EndOne(&runstart.Run{}, nil, nil); !errors.Is(err, ErrEndNotConfirmed) {
		t.Fatalf("EndOne: %v", err)
	}
	wantState(t, s, 1, OutOfUse)
	if err := l.Arm(); err == nil {
		t.Fatal("a run armed after an unconfirmed end")
	}
	if _, err := l.EndOne(nil, nil, nil); err == nil {
		t.Fatal("EndOne after the lease was done")
	}
	if _, err := os.Lstat(filepath.Join(c.RunsDir, "1", runfolders.Work)); err != nil {
		t.Fatalf("work/ removed with the end unconfirmed: %v", err)
	}
	s.Tidy()
	wantState(t, s, 1, Free)
}

// An end that panics is an end not confirmed: the slots' lock is free
// (Status answers), the slot out of use. The reason given as unusable is
// kept: once the end is confirmed, Tidy keeps the slot out of use for
// it.
func TestEndOnePanicsAndUnusable(t *testing.T) {
	c := config(t)
	s := open(t, c)
	orig := endRun
	t.Cleanup(func() { endRun = orig })
	panics := 1
	endRun = func(*runstart.Run) (runstart.EndResult, error) {
		if panics > 0 {
			panics--
			panic("an end that panics")
		}
		return runstart.EndResult{JobEmpty: true, JobEnded: true}, nil
	}
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	reason := errors.New("the runner's password was refused")
	if _, err := l.EndOne(&runstart.Run{}, nil, reason); !errors.Is(err, ErrEndNotConfirmed) {
		t.Fatalf("EndOne: %v", err)
	}
	done := make(chan struct{})
	go func() { s.Status(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the slots' lock is held after a panic in the end")
	}
	s.Tidy()
	wantState(t, s, 1, OutOfUse)
	st := s.Status()[0]
	if !strings.Contains(st.Reason, reason.Error()) {
		t.Fatalf("the slot's reason: %v; want it to keep %q", st.Reason, reason)
	}
}

// Config.Runners gives each slot's folder its runner's stat entry, and
// none for a slot without one; opened again with none, every slot folder
// has BaseList again.
func TestOpenRunnersStatEntries(t *testing.T) {
	c := config(t)
	const a = "S-1-5-21-1111111111-2222222222-3333333333-1001"
	c.Runners = [Count]string{a, ""}
	s, err := Open(c)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	for n, want := range map[int]string{1: runfolders.SlotList(c.ServiceSID, a), 2: runfolders.BaseList(c.ServiceSID)} {
		if got, w := slotListOf(t, c, n), normal(t, want); got != w {
			t.Errorf("slot %d: %s, want %s", n, got, w)
		}
	}
	c.Runners = [Count]string{}
	s, err = Open(c)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	for n := 1; n <= Count; n++ {
		if got, w := slotListOf(t, c, n), normal(t, runfolders.BaseList(c.ServiceSID)); got != w {
			t.Errorf("slot %d after none: %s", n, got)
		}
	}
}

func slotListOf(t *testing.T, c Config, n int) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(filepath.Join(c.RunsDir, strconv.Itoa(n)), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return normal(t, sd.String())
}

func normal(t *testing.T, sddl string) string {
	t.Helper()
	n, err := launcher.NormalList(sddl)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A run's end that panics in EndOne and again in its fallback (Done)
// leaves the slot out of use, never in use under a lease that is done,
// and the lock free; Tidy ends the run later and frees the slot.
func TestEndOneSecondPanic(t *testing.T) {
	c := config(t)
	s := open(t, c)
	orig := endRun
	t.Cleanup(func() { endRun = orig })
	calls := 0
	endRun = func(*runstart.Run) (runstart.EndResult, error) {
		calls++
		if calls <= 2 {
			panic("an end that panics")
		}
		return runstart.EndResult{JobEmpty: true, JobEnded: true}, nil
	}
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.EndOne(&runstart.Run{}, nil, nil); !errors.Is(err, ErrEndNotConfirmed) {
		t.Fatalf("EndOne: %v", err)
	}
	if calls != 2 {
		t.Fatalf("%d ends; want EndOne's and Done's", calls)
	}
	wantState(t, s, 1, OutOfUse)
	if err := l.Arm(); err == nil {
		t.Fatal("the lease was armed after its end")
	}
	if st := s.Tidy()[0]; st.State != Free || calls != 3 {
		t.Fatalf("after Tidy: %v (%s), %d ends", st.State, st.Reason, calls)
	}
}

// A panic in Tidy's end of a run keeps the slot out of use, for the next
// Tidy.
func TestTidyEndPanics(t *testing.T) {
	c := config(t)
	s := open(t, c)
	calls := failEnds(t, 1)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Done(&runstart.Run{}, nil); err == nil {
		t.Fatal("Done freed a slot whose run's end failed")
	}
	orig := endRun
	endRun = func(r *runstart.Run) (runstart.EndResult, error) {
		*calls++
		panic("an end that panics")
	}
	if st := s.Tidy()[0]; st.State != OutOfUse {
		t.Fatalf("after a panicking Tidy: %v", st.State)
	}
	endRun = orig
	if st := s.Tidy()[0]; st.State != Free {
		t.Fatalf("after Tidy: %v (%s)", st.State, st.Reason)
	}
}

// Done without a run, for a lease whose run was marked started and never
// ended (its caller stopped between the start and the end), ends that
// run: the slot is never freed while it may run.
func TestDoneEndsAStartedRun(t *testing.T) {
	c := config(t)
	s := open(t, c)
	orig := endRun
	t.Cleanup(func() { endRun = orig })
	run := &runstart.Run{}
	var ended []*runstart.Run
	endRun = func(r *runstart.Run) (runstart.EndResult, error) {
		ended = append(ended, r)
		return runstart.EndResult{JobEmpty: true, JobEnded: true}, nil
	}
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Started(run); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Done(nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(ended) != 1 || ended[0] != run {
		t.Fatalf("ended %v; want the started run once", ended)
	}
	// After an EndOne that confirmed it, Done ends nothing more.
	l, err = s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Started(run); err != nil {
		t.Fatal(err)
	}
	if _, err := l.EndOne(run, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Done(nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(ended) != 2 {
		t.Fatalf("%d ends; want EndOne's only", len(ended))
	}
}

// A panic in the work after a run's end keeps the slot out of use, with
// the lock free.
func TestAfterEndPanics(t *testing.T) {
	c := config(t)
	s := open(t, c)
	orig := endRun
	t.Cleanup(func() { endRun = orig })
	endRun = func(*runstart.Run) (runstart.EndResult, error) {
		return runstart.EndResult{JobEmpty: true, JobEnded: true}, nil
	}
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	l.AfterEnd(func(*runfolders.Run) { panic("a copy-back that panics") })
	if _, err := l.Done(&runstart.Run{}, nil); err == nil {
		t.Fatal("Done freed the slot")
	}
	st := wantState(t, s, 1, OutOfUse)
	if !strings.Contains(st.Reason, "panicked") {
		t.Fatalf("the reason: %s", st.Reason)
	}
	if st := s.Tidy()[0]; st.State != OutOfUse {
		t.Fatalf("after Tidy: %v", st.State)
	}
}
