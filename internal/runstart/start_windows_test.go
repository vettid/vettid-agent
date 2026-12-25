//go:build windows

package runstart

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

// TestStartRefusesAnIncompleteSpec: without Folders or Record, or with an
// unknown Way, Start refuses before anything is made.
func TestStartRefusesAnIncompleteSpec(t *testing.T) {
	var calls []string
	f, r := testFolders{calls: &calls}, testRecord{calls: &calls}
	for _, s := range []Spec{
		{Record: r, CwdWithin: `C:\r\work`},
		{Folders: f, CwdWithin: `C:\r\work`},
		{Folders: f, Record: r},
		{Folders: f, Record: r, Cwd: `C:\r\work`},
		{Folders: f, Record: r, CwdWithin: `C:\r\work`, Way: WayStdin + 1},
		{Folders: f, Record: r, CwdWithin: `C:\r\work`, Way: -1},
	} {
		if run, err := Start(s); run != nil || !errors.Is(err, errBadSpec) {
			t.Errorf("Start(%+v) = %v, %v; want %v", s, run, err, errBadSpec)
		}
	}
	if len(calls) != 0 {
		t.Errorf("calls %v, want none", calls)
	}
}

// TestErrorText: a program that started is said to be stopped only once
// its end is confirmed; while the cleanup is pending the safe-start text
// with "the resume" is shown.
func TestErrorText(t *testing.T) {
	for _, c := range []struct {
		e    Error
		want string
	}{
		{Error{Step: StepCwdAfterResume, Started: true}, TextStopped},
		{Error{Step: StepCwdAfterResume, Started: true, Pending: true}, "The program could not be started safely (the resume)."},
		{Error{Step: StepSecretWrite, Started: true, Pending: true}, "The program could not be started safely (the resume)."},
		{Error{Step: launcher.StepCwdEntriesDenied}, launcher.TextEntriesDenied},
		{Error{Step: StepLauncherGone, Pending: true}, "The program could not be started safely (the lock)."},
	} {
		if got, ok := c.e.Text(); got != c.want || !ok {
			t.Errorf("%+v: Text() = %q, %v; want %q", c.e, got, ok, c.want)
		}
	}
}

// TestErrorFinish: Finish runs the pending cleanup again until it
// succeeds, then clears Pending; with nothing pending it does nothing.
func TestErrorFinish(t *testing.T) {
	tries := 0
	e := &Error{Step: StepCwdAfterResume, Started: true, Pending: true, Err: errors.New("x")}
	e.retry = func() error {
		tries++
		if tries < 2 {
			return errors.New("still pending")
		}
		return nil
	}
	if err := e.Finish(); err == nil || !e.Pending {
		t.Fatalf("first Finish: %v, pending %v", err, e.Pending)
	}
	if err := e.Finish(); err != nil || e.Pending {
		t.Fatalf("second Finish: %v, pending %v", err, e.Pending)
	}
	if err := e.Finish(); err != nil || tries != 2 {
		t.Fatalf("third Finish: %v, tries %d", err, tries)
	}
	if got, _ := e.Text(); got != TextStopped {
		t.Errorf("after Finish: %q", got)
	}
}

// startChild starts a short-lived child (cmd /c exit) and returns its
// id, creation time and a handle the test keeps.
func startChild(t *testing.T) (uint32, windows.Filetime, windows.Handle) {
	t.Helper()
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/d", "/c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	created, err := creationTime(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	return uint32(cmd.Process.Pid), created, h
}

// TestLauncherGone: an exited process kept by a handle is still there
// (errStillThere); with another creation time it is not the launcher;
// once the last handle is closed it is gone.
func TestLauncherGone(t *testing.T) {
	pid, created, h := startChild(t)
	if err := launcherGone(pid, created); !errors.Is(err, errStillThere) {
		t.Errorf("kept by a handle: %v, want %v", err, errStillThere)
	}
	other := created
	other.LowDateTime++
	if err := launcherGone(pid, other); err != nil {
		t.Errorf("another creation time: %v, want gone", err)
	}
	// After the last handle's close the exited process can stay visible
	// for a moment, so this read goes through the service's own bounded
	// re-read (waitGone, goneWait), as step 9's check does.
	windows.CloseHandle(h)
	if _, err := waitGone(func() error { return launcherGone(pid, created) }, goneWait); err != nil {
		t.Errorf("after the last handle's close: %v, want gone within %v", err, goneWait)
	}
}

// TestWaitGone: the re-read passes when the check passes within the
// bound, refuses at once on another error, refuses at the bound while
// still there, and refuses a pass seen only after the bound.
func TestWaitGone(t *testing.T) {
	other := errors.New("another failure")
	n := 0
	if _, err := waitGone(func() error {
		n++
		if n < 3 {
			return errStillThere
		}
		return nil
	}, time.Second); err != nil || n != 3 {
		t.Errorf("gone on the third read: %v, %d reads", err, n)
	}
	n = 0
	if _, err := waitGone(func() error { n++; return other }, time.Second); !errors.Is(err, other) || n != 1 {
		t.Errorf("another error: %v, %d reads; want it at once", err, n)
	}
	if _, err := waitGone(func() error { return errStillThere }, 50*time.Millisecond); !errors.Is(err, errStillThere) {
		t.Errorf("still there at the bound: %v", err)
	}
	if _, err := waitGone(func() error { time.Sleep(80 * time.Millisecond); return nil }, 50*time.Millisecond); err == nil {
		t.Error("a pass seen after the bound was taken")
	}
}

// TestCleanupKeepsTheProgramUntilTheWorker: after a refusal that
// followed the resume, the program's handle is released only once the
// job's end is confirmed and the check's worker has returned; until then
// the cleanup is pending, and a later call finishes it.
func TestCleanupKeepsTheProgramUntilTheWorker(t *testing.T) {
	saved := workerWait
	workerWait = 50 * time.Millisecond
	defer func() { workerWait = saved }()
	job, err := newJob()
	if err != nil {
		t.Fatal(err)
	}
	var proc windows.Handle
	if err := windows.DuplicateHandle(windows.CurrentProcess(), windows.CurrentProcess(), windows.CurrentProcess(), &proc, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		t.Fatal(err)
	}
	worker := make(chan struct{})
	held := &fakeHeld{link: true, tag: 0xA000000C}
	st := &starter{job: job, checked: worker, proc: proc, held: held}
	if err := st.cleanup(); err == nil || st.proc == 0 || st.job != 0 || held.events != nil {
		t.Fatalf("with the worker running: %v, proc %#x, job %#x, held %v; want pending, the program's handle and the folder kept, the job closed", err, st.proc, st.job, held.events)
	}
	close(worker)
	if err := st.cleanup(); err != nil || st.proc != 0 || st.held != nil {
		t.Fatalf("after the worker returned: %v, proc %#x, held %v", err, st.proc, st.held)
	}
	// The folder is read for a link before its close, once.
	if want := []string{"link", "close"}; !slices.Equal(held.events, want) {
		t.Errorf("the held folder's events %v, want %v", held.events, want)
	}
	if !st.link || st.tag != 0xA000000C {
		t.Errorf("the link read: %v, %#x", st.link, st.tag)
	}
}

// fakeHeld records the order of what is done to a held folder.
type fakeHeld struct {
	link    bool
	tag     uint32
	linkErr error
	events  []string
}

func (f *fakeHeld) BecameLink() (bool, uint32, error) {
	f.events = append(f.events, "link")
	return f.link, f.tag, f.linkErr
}
func (f *fakeHeld) EntryName() string { return "f.txt" }
func (f *fakeHeld) Close() error {
	f.events = append(f.events, "close")
	return nil
}

// TestAfterCreate: a disable after the create that can't be verified
// holds further creates (assignHeld), keeps the create's error beside its
// own, and the next create is refused while it is not verified.
func TestAfterCreate(t *testing.T) {
	saved := disableCheck
	defer func() { disableCheck = saved; assignHeld = false }()
	assignMu.Lock()
	defer assignMu.Unlock()
	disableErr := errors.New("not verified")
	disableCheck = func() error { return disableErr }
	createErr := errors.New("the create failed")
	err := afterCreate(createErr)
	if !errors.Is(err, createErr) || !errors.Is(err, disableErr) || !assignHeld {
		t.Fatalf("afterCreate: %v, held %v; want both errors and held", err, assignHeld)
	}
	if err := assignReady(); !errors.Is(err, disableErr) {
		t.Fatalf("the next create: %v; want refused", err)
	}
	disableCheck = func() error { return nil }
	if err := assignReady(); err != nil || assignHeld {
		t.Fatalf("verified: %v, held %v", err, assignHeld)
	}
	if err := afterCreate(nil); err != nil || assignHeld {
		t.Fatalf("a verified disable: %v, held %v", err, assignHeld)
	}
}

// TestWriteStdinCarriesTheJobsEnd: when the job can't be ended at the
// stdin timeout, the refusal says so.
func TestWriteStdinCarriesTheJobsEnd(t *testing.T) {
	savedWorker, savedStdin := workerWait, stdinWait
	workerWait, stdinWait = 50*time.Millisecond, 50*time.Millisecond
	defer func() { workerWait, stdinWait = savedWorker, savedStdin }()
	pipes, err := newStdPipes()
	if err != nil {
		t.Fatal(err)
	}
	// No job: ending it fails.
	st := &starter{pipes: pipes, s: Spec{Value: make([]byte, 4<<20)}, deadline: time.Now().Add(50 * time.Millisecond)}
	err = st.writeStdin()
	if err == nil || !strings.Contains(err.Error(), "ending the job") {
		t.Errorf("the refusal: %v; want the job's failed end said", err)
	}
	windows.CloseHandle(st.pipes.inR)
	st.pipes.inR = 0
	if err := st.cleanup(); err != nil {
		t.Fatalf("after the writer returned: %v", err)
	}
}

// flakyRecord fails Clear until fails reaches 0.
type flakyRecord struct {
	testRecord
	fails *int
}

func (f flakyRecord) Clear(slot int) error {
	if *f.fails > 0 {
		*f.fails--
		return errors.New("a failed clear")
	}
	return f.testRecord.Clear(slot)
}

// TestCleanupClearsTheRecordAgain: with no launcher made, a record not
// cleared is cleared by a later cleanup, so Finish can succeed.
func TestCleanupClearsTheRecordAgain(t *testing.T) {
	var calls []string
	fails := 1
	st := &starter{record: true, s: Spec{Record: flakyRecord{testRecord{&calls}, &fails}}}
	if err := st.cleanup(); err == nil || !st.record {
		t.Fatalf("first cleanup: %v, record %v; want pending", err, st.record)
	}
	if err := st.cleanup(); err != nil || st.record {
		t.Fatalf("second cleanup: %v, record %v; want done", err, st.record)
	}
}

// TestAssignHeld: after a disable that could not be verified, no launcher
// is created until a disable is: assignReady refuses while the privilege
// reads back enabled, and clears once it reads back disabled.
func TestAssignHeld(t *testing.T) {
	saved := privilegeEnabled
	defer func() { privilegeEnabled = saved; assignHeld = false }()
	assignMu.Lock()
	defer assignMu.Unlock()
	assignHeld = true
	privilegeEnabled = func() (bool, error) { return true, nil }
	if err := assignReady(); err == nil || !assignHeld {
		t.Fatalf("enabled: %v, held %v; want refused and held", err, assignHeld)
	}
	privilegeEnabled = func() (bool, error) { return false, nil }
	if err := assignReady(); err != nil || assignHeld {
		t.Fatalf("disabled: %v, held %v; want cleared", err, assignHeld)
	}
}

// TestWriteStdinBounded: a stdin value the program does not read is
// refused at the timeout; a writer still blocked keeps the pipe and the
// cleanup pending; once it returns, the cleanup finishes.
func TestWriteStdinBounded(t *testing.T) {
	savedWorker, savedStdin := workerWait, stdinWait
	workerWait, stdinWait = 50*time.Millisecond, 50*time.Millisecond
	defer func() { workerWait, stdinWait = savedWorker, savedStdin }()
	job, err := newJob()
	if err != nil {
		t.Fatal(err)
	}
	pipes, err := newStdPipes()
	if err != nil {
		t.Fatal(err)
	}
	value := make([]byte, 4<<20) // larger than any pipe buffer
	st := &starter{job: job, pipes: pipes, s: Spec{Value: value}, deadline: time.Now().Add(50 * time.Millisecond)}
	if err := st.writeStdin(); err == nil || st.stdinDone == nil {
		t.Fatalf("an unread value: %v, writer pending %v; want refused, the writer pending", err, st.stdinDone != nil)
	}
	if err := st.cleanup(); err == nil || st.pipes.inW == 0 {
		t.Fatalf("with the writer blocked: %v, the pipe's write end %#x; want pending, the pipe kept", err, st.pipes.inW)
	}
	// The reader goes: the write fails and the writer returns.
	windows.CloseHandle(st.pipes.inR)
	st.pipes.inR = 0
	if err := st.cleanup(); err != nil || st.stdinDone != nil {
		t.Fatalf("after the writer returned: %v", err)
	}
}

// TestEndErrorHasNoText: Run.End's pending error is not a refusal: no
// member text.
func TestEndErrorHasNoText(t *testing.T) {
	e := Error{Step: stepEnd, Started: true, Pending: true}
	if got, ok := e.Text(); got != "" || ok {
		t.Errorf("Text() = %q, %v", got, ok)
	}
}

// TestRefusedCarriesTheLink: a refusal's cleanup carries the held
// folder's link read onto the Error, at once, and, when it was left
// pending, after Finish; a failed read is carried as LinkErr, with the
// folder closed once.
func TestRefusedCarriesTheLink(t *testing.T) {
	saved := workerWait
	workerWait = 50 * time.Millisecond
	defer func() { workerWait = saved }()

	// At once.
	held := &fakeHeld{link: true, tag: 0x1234}
	st := &starter{held: held}
	e := &Error{Step: StepCwdAfterResume, Started: true, Err: errors.New("x")}
	st.refused(e)
	if e.Pending || !e.LinkRead || !e.BecameLink || e.Tag != 0x1234 {
		t.Errorf("at once: pending %v, read %v, link %v, tag %#x", e.Pending, e.LinkRead, e.BecameLink, e.Tag)
	}

	// Pending, then after Finish.
	worker := make(chan struct{})
	held = &fakeHeld{link: true, tag: 0x5678}
	st = &starter{held: held, checked: worker}
	e = &Error{Step: StepCwdAfterResume, Started: true, Err: errors.New("x")}
	st.refused(e)
	if !e.Pending || e.LinkRead || e.BecameLink || held.events != nil {
		t.Fatalf("with the worker running: pending %v, read %v, link %v, events %v", e.Pending, e.LinkRead, e.BecameLink, held.events)
	}
	close(worker)
	if err := e.Finish(); err != nil || e.Pending || !e.LinkRead || !e.BecameLink || e.Tag != 0x5678 {
		t.Errorf("after Finish: %v, pending %v, read %v, link %v, tag %#x", err, e.Pending, e.LinkRead, e.BecameLink, e.Tag)
	}

	// A failed read.
	readErr := errors.New("a failed read")
	held = &fakeHeld{linkErr: readErr}
	st = &starter{held: held}
	e = &Error{Step: StepProgramResume, Err: errors.New("x")}
	st.refused(e)
	if !errors.Is(e.LinkErr, readErr) || !e.LinkRead || e.BecameLink {
		t.Errorf("a failed read: link %v, err %v", e.BecameLink, e.LinkErr)
	}
	if want := []string{"link", "close"}; !slices.Equal(held.events, want) {
		t.Errorf("events %v, want %v", held.events, want)
	}
}

// TestCreateLauncherGuard: while a disable after an earlier create is not
// verified, createLauncher itself refuses, before anything is made.
func TestCreateLauncherGuard(t *testing.T) {
	saved := disableCheck
	defer func() { disableCheck = saved; assignHeld = false }()
	disableErr := errors.New("not verified")
	disableCheck = func() error { return disableErr }
	assignMu.Lock()
	assignHeld = true
	assignMu.Unlock()
	pi, err := createLauncher(createSpec{})
	if !errors.Is(err, disableErr) || pi.Process != 0 {
		t.Errorf("createLauncher: %v, process %#x; want the guard's refusal", err, pi.Process)
	}
}

// The password's bytes are cleared as soon as the logon returns, before
// anything else of the run: AfterLogon sees them cleared, with the
// logon's error number; the logon got them whole.
func TestPasswordClearedAtTheLogon(t *testing.T) {
	var calls []string
	orig, origDeny := logonUser, taskDenyCheck
	t.Cleanup(func() { logonUser, taskDenyCheck = orig, origDeny })
	taskDenyCheck = func(string) error { return nil }
	var got []byte
	logonUser = func(_ string, pw []byte) (windows.Token, uint32, error) {
		got = append([]byte(nil), pw...)
		return 0, 1326, errors.New("a test refusal")
	}
	pw := []byte("Aa1!-a-test-password")
	called := false
	s := Spec{Slot: 1, RunnerName: "vtdr-test-1", Password: pw, CwdWithin: `C:\r\work`, Folders: testFolders{calls: &calls}, Record: testRecord{calls: &calls},
		AfterLogon: func(code uint32, err error) {
			called = true
			for _, c := range pw {
				if c != 0 {
					t.Error("the password's bytes are not cleared when the logon returns")
					break
				}
			}
			if code != 1326 || err == nil {
				t.Errorf("AfterLogon(%d, %v), want the logon's 1326", code, err)
			}
		}}
	_, err := Start(s)
	var e *Error
	if !errors.As(err, &e) || e.Step != StepSignIn || e.Code != 1326 {
		t.Errorf("Start: %v, want the sign-in refusal", err)
	}
	if !called || string(got) != "Aa1!-a-test-password" {
		t.Errorf("AfterLogon called %v; the logon got the password whole: %v", called, string(got) == "Aa1!-a-test-password")
	}
}

// A runner not denied scheduled tasks, or whose deny can't be read, is
// refused before anything else of the run: no logon, nothing made, and
// no text for the member yet.
func TestTaskDenyRefused(t *testing.T) {
	var calls []string
	orig, origDeny := logonUser, taskDenyCheck
	t.Cleanup(func() { logonUser, taskDenyCheck = orig, origDeny })
	logonUser = func(string, []byte) (windows.Token, uint32, error) {
		t.Error("signed in")
		return 0, 0, errors.New("not to be called")
	}
	var asked string
	for _, deny := range []error{fmt.Errorf("%w: a test", taskdeny.ErrMissing), errors.New("the folder could not be read")} {
		taskDenyCheck = func(sid string) error { asked = sid; return deny }
		calls = nil
		s := Spec{Slot: 1, RunnerName: "vtdr-test-1", RunnerSID: "S-1-5-21-1-2-3-2001", Password: []byte("Aa1!-a-test-password"), CwdWithin: `C:\r\work`,
			Folders: testFolders{calls: &calls}, Record: testRecord{calls: &calls},
			AfterLogon: func(uint32, error) { t.Error("AfterLogon called") }}
		_, err := Start(s)
		var e *Error
		if !errors.As(err, &e) || e.Step != StepTaskDeny || !errors.Is(err, deny) || asked != "S-1-5-21-1-2-3-2001" {
			t.Errorf("Start: %v (asked for %q), want the task-deny refusal", err, asked)
		}
		if text, ok := MemberText(e.Step, 0); ok || text != "" {
			t.Errorf("member text %q", text)
		}
	}
	// The real check, for a SID that no folder denies, and for a malformed
	// SID.
	if err := checkTaskDeny("S-1-5-21-1-2-3-2001"); !errors.Is(err, taskdeny.ErrMissing) {
		t.Errorf("checkTaskDeny, undenied: %v", err)
	}
	if err := checkTaskDeny("not a SID"); err == nil || errors.Is(err, taskdeny.ErrMissing) {
		t.Errorf("checkTaskDeny, malformed: %v", err)
	}
}

// TestWriteStdinStopped: a closed Spec.Stop cuts the write short, long
// before the run's deadline: the job is ended and the write refused.
func TestWriteStdinStopped(t *testing.T) {
	savedWorker, savedStdin := workerWait, stdinWait
	workerWait, stdinWait = 50*time.Millisecond, 50*time.Millisecond
	defer func() { workerWait, stdinWait = savedWorker, savedStdin }()
	job, err := newJob()
	if err != nil {
		t.Fatal(err)
	}
	pipes, err := newStdPipes()
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	st := &starter{job: job, pipes: pipes, s: Spec{Value: make([]byte, 4<<20), Stop: stop}, deadline: time.Now().Add(time.Hour)}
	time.AfterFunc(100*time.Millisecond, func() { close(stop) })
	began := time.Now()
	err = st.writeStdin()
	if err == nil || !strings.Contains(err.Error(), "the service is stopping") {
		t.Errorf("a stopped write: %v", err)
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Errorf("refused after %v; want soon after the stop", took)
	}
	windows.CloseHandle(st.pipes.inR)
	st.pipes.inR = 0
	// The refusal says the stop cut the write, with the job's end
	// confirmed.
	e := &Error{Step: StepSecretWrite, Err: err}
	st.refused(e)
	if !e.StopCut || e.Pending || !e.JobEnded || e.Processes != 0 {
		t.Errorf("the refusal: stop cut %v, pending %v (%v), job ended %v, processes %d", e.StopCut, e.Pending, e.Err, e.JobEnded, e.Processes)
	}
}

// TestWriteStdinPastDeadline: a deadline already past refuses the write
// at once (a value the program does not read), saying so.
func TestWriteStdinPastDeadline(t *testing.T) {
	savedWorker, savedStdin := workerWait, stdinWait
	workerWait, stdinWait = 50*time.Millisecond, 50*time.Millisecond
	defer func() { workerWait, stdinWait = savedWorker, savedStdin }()
	job, err := newJob()
	if err != nil {
		t.Fatal(err)
	}
	pipes, err := newStdPipes()
	if err != nil {
		t.Fatal(err)
	}
	st := &starter{job: job, pipes: pipes, s: Spec{Value: make([]byte, 4<<20), Timeout: time.Hour}, deadline: time.Now().Add(-time.Second)}
	err = st.writeStdin()
	if err == nil || !strings.Contains(err.Error(), "within the run's time limit") {
		t.Errorf("a write past the deadline: %v", err)
	}
	windows.CloseHandle(st.pipes.inR)
	st.pipes.inR = 0
	// The deadline, not a stop: no StopCut.
	e := &Error{Step: StepSecretWrite, Err: err}
	st.refused(e)
	if e.StopCut || e.Pending {
		t.Errorf("the refusal: stop cut %v, pending %v (%v)", e.StopCut, e.Pending, e.Err)
	}
}
