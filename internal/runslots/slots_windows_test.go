package runslots

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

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
	for _, d := range []string{c.RunsDir, c.RecordsDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return c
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
	r, err := NewRecords(c.RecordsDir)
	if err != nil {
		t.Fatal(err)
	}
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
	r, _ := NewRecords(c.RecordsDir)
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
	r, _ := NewRecords(c.RecordsDir)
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
	r, _ := NewRecords(c.RecordsDir)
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

// fakeFinish is a refused start's cleanup that fails until ok is set.
type fakeFinish struct{ ok bool }

func (f *fakeFinish) Finish() error {
	if f.ok {
		return nil
	}
	return errors.New("the job is not confirmed ended")
}

// A refused start whose cleanup is pending: key/ goes at once, the other
// folders wait, the slot is out of use until the cleanup finishes.
func TestDonePendingRefusal(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Folders.GrantRun(testLogon); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.Folders.KeyPath(), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeFinish{}
	l.sl.refusal = f // as Done records a *runstart.Error with Pending
	if _, err := l.Done(nil, nil); err == nil {
		t.Fatal("Done with a pending cleanup freed the slot")
	}
	wantState(t, s, 1, OutOfUse)
	slot := filepath.Join(c.RunsDir, "1")
	if _, err := os.Lstat(filepath.Join(slot, runfolders.Key)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("key is still there: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(slot, runfolders.Work)); err != nil {
		t.Errorf("work was removed while the cleanup is pending: %v", err)
	}
	s.Tidy()
	wantState(t, s, 1, OutOfUse)
	f.ok = true
	s.Tidy()
	wantState(t, s, 1, Free)
	if n := entries(t, slot); len(n) != 0 {
		t.Errorf("slot 1 holds %v after Tidy", n)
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
