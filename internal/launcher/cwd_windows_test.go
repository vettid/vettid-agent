//go:build windows

package launcher

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The working folder through the program's start (AGENT-SEPARATE-ACCOUNT
// 0.1.7 §3 (c)): the program holds the folder the launcher held, and the
// service's checks around the resume (cwdcheck_windows.go), with the test
// playing the service. Elevated, in CI's launcher step.

var procSuspendThread = windows.NewLazySystemDLL("kernel32.dll").NewProc("SuspendThread")

// readList is read and list for the run's logon SID, inherited.
func (w *world) readList() string {
	return fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;%s)", w.logon)
}

// mustID is path's id (fileID), the path followed.
func mustID(t *testing.T, path string) string {
	t.Helper()
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer windows.CloseHandle(h)
	id, err := fileID(h)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// launched starts a run and requires the program started.
func (w *world) launched(o runOpts) *launch {
	w.t.Helper()
	l := w.start(o)
	if l.exitCode != ExitOK || l.final.Failed() != "" || l.final.PID == 0 {
		w.t.Fatalf("launcher exit %d, report %+v", l.exitCode, l.final)
	}
	return l
}

// asService opens the program's process with exactly the service's entry
// (ServiceOnProgramProcess), as the service: the test's user is the run's
// service SID, and the open is made before SeDebugPrivilege is enabled,
// so the process's list is what grants it.
func asService(t *testing.T, l *launch) windows.Handle {
	t.Helper()
	h, err := windows.OpenProcess(ServiceOnProgramProcess, false, l.final.PID)
	if err != nil {
		t.Fatalf("opening the program with the service's entry %#x: %v", ServiceOnProgramProcess, err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
	return h
}

// resumeAsService resumes the program's first thread through the
// service's entry on it, requiring a suspend count of 1.
func resumeAsService(t *testing.T, l *launch) {
	t.Helper()
	th, err := windows.OpenThread(ServiceOnProgramThread, false, l.final.TID)
	if err != nil {
		t.Fatalf("opening the program's thread with the service's entry: %v", err)
	}
	defer windows.CloseHandle(th)
	if n, err := windows.ResumeThread(th); err != nil || n != 1 {
		t.Fatalf("resuming the program: %d, %v", n, err)
	}
}

// endJob ends the job, as the service does on a failed check before the
// resume, and requires it emptied.
func endJob(t *testing.T, l *launch) {
	t.Helper()
	if err := windows.TerminateJobObject(l.job, 1); err != nil {
		t.Fatalf("TerminateJobObject: %v", err)
	}
	jobEnded(t, l)
}

// jobEnded requires the job emptied (CwdAfterResume ends it on a failure).
func jobEnded(t *testing.T, l *launch) {
	t.Helper()
	if n := jobEmptied(t, l.job); n != 0 {
		t.Errorf("%d processes left in the job", n)
	}
}

// beforeResume runs the check before the resume; the service's duplicate
// it returns is closed when the test ends, if not before.
func beforeResume(t *testing.T, proc windows.Handle, rep *Report) (*HeldCwd, error) {
	t.Helper()
	c, err := CwdBeforeResume(proc, rep)
	if c != nil {
		t.Cleanup(func() { _ = c.Close() })
	}
	return c, err
}

// afterResume runs the check after the resume and requires its worker
// done (its handles closed) within a second of the decision.
func afterResume(t *testing.T, proc, job windows.Handle, rep *Report) error {
	t.Helper()
	done, err := CwdAfterResume(proc, job, rep)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Errorf("the check's worker did not return within a second of the decision")
	}
	return err
}

// delayRead sets the check's hook to wait for ready (at most 10 s)
// before its first read.
func delayRead(t *testing.T, ready <-chan struct{}) {
	cwdBeforeRead = func() {
		select {
		case <-ready:
		case <-time.After(10 * time.Second):
		}
	}
	t.Cleanup(func() { cwdBeforeRead = nil })
}

// removeJunction removes the junction left at dir, after the program.
func removeJunction(t *testing.T, dir string) {
	t.Cleanup(func() {
		if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Logf("removing the junction %s: %v", dir, err)
		}
	})
}

// TestCwdHeldByProgram: after the launcher's exit, with the program still
// suspended, a rename and a delete of the folder, a rename of its parent
// and a POSIX-semantics rename over it are refused; the service's checks
// pass through its own entry on the program's process; after the resume
// the program's "." is the folder checked.
func TestCwdHeldByProgram(t *testing.T) {
	w := newWorld(t)
	parent := filepath.Join(w.root, "p-"+randHex(t, 4))
	w.mkdir(parent, w.readList())
	dir := filepath.Join(parent, "cwd")
	w.mkdir(dir, w.readList())
	other := filepath.Join(parent, "other")
	w.mkdir(other, w.readList())
	id := mustID(t, dir)
	l := w.launched(runOpts{cwd: dir})
	if l.final.CwdID != id || l.final.CwdHandle == 0 {
		t.Errorf("the report's folder %s (handle %#x), want %s", l.final.CwdID, l.final.CwdHandle, id)
	}
	for _, c := range []struct {
		what string
		do   func() error
	}{
		{"a rename of the folder", func() error { return os.Rename(dir, dir+"-moved") }},
		{"a delete of the folder", func() error { return os.Remove(dir) }},
		{"a rename of its parent", func() error { return os.Rename(parent, parent+"-moved") }},
		{"a POSIX-semantics rename over it", func() error { return posixRenameOnto(other, dir) }},
	} {
		if err := c.do(); err == nil {
			t.Errorf("%s with the program suspended: allowed", c.what)
		} else {
			t.Logf("%s with the program suspended: %v", c.what, err)
		}
	}
	svc := asService(t, l)
	held, err := beforeResume(t, svc, l.final)
	if err != nil {
		t.Fatalf("the check before the resume: %v", err)
	}
	// A report that names another folder, or another handle, is refused.
	for what, change := range map[string]func(r *Report){
		"another id":      func(r *Report) { r.CwdID = mustID(t, w.work) },
		"no id":           func(r *Report) { r.CwdID = "" },
		"a zero id":       func(r *Report) { r.CwdID = strings.Repeat("0", 16) + ":" + strings.Repeat("0", 32) },
		"another path":    func(r *Report) { r.CwdFinal = w.work },
		"the path's case": func(r *Report) { r.CwdFinal = strings.ToUpper(r.CwdFinal) },
		"no handle":       func(r *Report) { r.CwdHandle = 0 },
		"another handle":  func(r *Report) { r.CwdHandle += 4 },
	} {
		r := *l.final
		change(&r)
		if _, err := beforeResume(t, svc, &r); err == nil {
			t.Errorf("the check before the resume, %s: passed", what)
		}
	}
	var after error
	f := w.finishAfter(l, func() { after = afterResume(t, svc, l.job, l.final) })
	if after != nil {
		t.Errorf("the check after the resume: %v", after)
	}
	if f.CwdID != id {
		t.Errorf("the program's . is %s, want the folder checked %s", f.CwdID, id)
	}
	// The run's end check: the folder did not become a link.
	if link, tag, err := held.BecameLink(); err != nil || link || tag != 0 {
		t.Errorf("the end check: link %v, tag %#x, %v", link, tag, err)
	}
}

// TestCwdHandleFailure: a failed duplicate of the held folder into the
// program (the hooks build's fault) is "the start": the program is ended,
// not reported, never resumed, and the job is empty.
func TestCwdHandleFailure(t *testing.T) {
	w := newWorld(t)
	l := w.start(runOpts{cwd: w.work, hooks: "cwd-handle-fail"})
	if l.exitCode != ExitFailed || l.final.Failed() != StepCwdHandle || l.final.PID != 0 || l.final.CwdHandle != 0 {
		t.Fatalf("exit %d, failed %q, pid %d, handle %#x; want exit %d at %q with no program", l.exitCode, l.final.Failed(), l.final.PID, l.final.CwdHandle, ExitFailed, StepCwdHandle)
	}
	if c := StepClass(l.final.Failed()); c != ClassStart {
		t.Errorf("class %q, want %q", c, ClassStart)
	}
	last := l.final.Steps[len(l.final.Steps)-1]
	if !strings.Contains(last.Error, "the program: ended") {
		t.Errorf("the step's error %q does not say the program ended", last.Error)
	}
	if n := jobEmptied(t, l.job); n != 0 {
		t.Errorf("%d processes left in the job", n)
	}
}

// TestCwdEntryFaults (the hooks build's faults): a listing of a listable
// folder that fails is "the start" (cwd_list), and an AccessCheck of an
// entry that fails rather than answers is "an access list" (cwd_rights);
// either refuses the run before the program exists, with an empty job.
func TestCwdEntryFaults(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct{ hook, step, class string }{
		{"cwd-list-fail", StepCwdList, ClassStart},
		{"entry-access-fail", StepCwdRights, ClassAccessList},
	} {
		t.Run(c.hook, func(t *testing.T) {
			w := w.on(t)
			dir := filepath.Join(w.root, "fault-"+randHex(t, 4))
			w.mkdir(dir, w.readList())
			w.mkfile(filepath.Join(dir, "f.txt"), w.readList())
			l := w.start(runOpts{cwd: dir, hooks: c.hook})
			if l.exitCode != ExitFailed || l.final.Failed() != c.step || l.final.PID != 0 {
				t.Errorf("exit %d, failed %q, pid %d; want exit %d at %q", l.exitCode, l.final.Failed(), l.final.PID, ExitFailed, c.step)
			}
			if got := StepClass(l.final.Failed()); got != c.class {
				t.Errorf("class %q, want %q", got, c.class)
			}
			if n := jobEmptied(t, l.job); n != 0 {
				t.Errorf("%d processes left in the job", n)
			}
		})
	}
}

// TestCwdJunctionBeforeCheck: an empty folder turned in place into a
// junction (by an open with FILE_WRITE_ATTRIBUTES only) while the program
// holds it is caught by the check before the resume, through the held
// handle; the program is never resumed and the service ends the job.
func TestCwdJunctionBeforeCheck(t *testing.T) {
	w := newWorld(t)
	dir := filepath.Join(w.root, "e-"+randHex(t, 4))
	w.mkdir(dir, w.readList())
	l := w.launched(runOpts{cwd: dir})
	svc := asService(t, l)
	if err := setJunction(dir, w.writable, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE); err != nil {
		t.Fatalf("turning the held, empty folder into a junction: %v", err)
	}
	removeJunction(t, dir)
	_, err := beforeResume(t, svc, l.final)
	if err == nil || !strings.Contains(err.Error(), "reparse point") {
		t.Errorf("the check before the resume: %v; want the junction refused", err)
	}
	// Never resumed: the first thread's suspend count is still 1.
	th, terr := windows.OpenThread(ServiceOnProgramThread, false, l.final.TID)
	if terr != nil {
		t.Fatal(terr)
	}
	n, _, serr := procSuspendThread.Call(uintptr(th))
	windows.CloseHandle(th)
	if n != 1 {
		t.Errorf("the program's suspend count %d (%v); want 1", int32(n), serr)
	}
	endJob(t, l)
}

// TestCwdJunctionAfterCheck: an empty folder turned in place into a
// junction after the check before the resume is followed by the loader;
// the check after the resume catches it, and the service ends the job.
func TestCwdJunctionAfterCheck(t *testing.T) {
	w := newWorld(t)
	dir := filepath.Join(w.root, "e-"+randHex(t, 4))
	w.mkdir(dir, w.readList())
	l := w.launched(runOpts{cwd: dir})
	svc := asService(t, l)
	held, err := beforeResume(t, svc, l.final)
	if err != nil {
		t.Fatalf("the check before the resume: %v", err)
	}
	if err := setJunction(dir, w.writable, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE); err != nil {
		t.Fatalf("turning the held, empty folder into a junction: %v", err)
	}
	removeJunction(t, dir)
	resumeAsService(t, l)
	start := time.Now()
	err = afterResume(t, svc, l.job, l.final)
	t.Logf("the check after the resume: %v, after %v", err, time.Since(start))
	if err == nil || !strings.Contains(err.Error(), "not the folder held") {
		t.Errorf("the check after the resume: %v; want the folder refused", err)
	}
	jobEnded(t, l)
	// The run's end check, after the job ends: the folder became a link.
	if link, tag, err := held.BecameLink(); err != nil || !link || tag != windows.IO_REPARSE_TAG_MOUNT_POINT {
		t.Errorf("the end check: link %v, tag %#x, %v; want the junction said", link, tag, err)
	}
	_ = held.Close()
}

// TestCwdNoHandle: no working-folder handle within CwdCheckLimit (here the
// program is never resumed, so its loader never sets one) fails the check
// after the resume at the limit, and the check ends the job.
func TestCwdNoHandle(t *testing.T) {
	w := newWorld(t)
	l := w.launched(runOpts{cwd: w.work})
	svc := asService(t, l)
	start := time.Now()
	err := afterResume(t, svc, l.job, l.final)
	took := time.Since(start)
	if !errors.Is(err, ErrCwdCheckLimit) || !strings.Contains(err.Error(), errNoHandle.Error()) || took < CwdCheckLimit || took > CwdCheckLimit+time.Second {
		t.Errorf("the check: %v after %v; want no handle at %v", err, took, CwdCheckLimit)
	}
	jobEnded(t, l)
}

// TestCwdChangedAtOnce: a program that changes its working folder before
// the check after the resume reads it (the check's hook delays the read
// until the program says it changed) is refused, and the error says why.
// The check reads the folder as it is when read, so a program that
// changes folder within about the first 2 ms is refused.
func TestCwdChangedAtOnce(t *testing.T) {
	w := newWorld(t)
	dir := filepath.Join(w.root, "c-"+randHex(t, 4))
	w.mkdir(dir, w.readList())
	w.mkdir(filepath.Join(dir, "sub"), w.readList())
	l := w.launched(runOpts{cwd: dir, extraEnv: map[string]string{chdirEnv: "sub"}})
	svc := asService(t, l)
	if _, err := beforeResume(t, svc, l.final); err != nil {
		t.Fatalf("the check before the resume: %v", err)
	}
	changed := make(chan struct{})
	go func() {
		b := make([]byte, 64)
		if n, _ := l.out.Read(b); strings.HasPrefix(string(b[:n]), "changed") {
			close(changed)
		}
	}()
	delayRead(t, changed)
	resumeAsService(t, l)
	err := afterResume(t, svc, l.job, l.final)
	t.Logf("the check after the program changed its folder: %v", err)
	select {
	case <-changed:
	default:
		t.Fatal("the program did not say it changed its folder")
	}
	if err == nil || !strings.Contains(err.Error(), "not the folder held") {
		t.Errorf("the check: %v; want the run refused", err)
	}
	jobEnded(t, l)
}

// TestCwdProgramExited: a program that exits before the check after the
// resume reads its folder (it exits at once; the check's hook delays the
// read until its exit) is refused, and the error is ErrProgramExited,
// told apart from a failed read.
func TestCwdProgramExited(t *testing.T) {
	w := newWorld(t)
	l := w.launched(runOpts{cwd: w.work, extraEnv: map[string]string{exitEnv: "1"}})
	svc := asService(t, l)
	if _, err := beforeResume(t, svc, l.final); err != nil {
		t.Fatalf("the check before the resume: %v", err)
	}
	gone := make(chan struct{})
	go func() {
		if ev, err := windows.WaitForSingleObject(svc, 10000); err == nil && ev == windows.WAIT_OBJECT_0 {
			close(gone)
		}
	}()
	delayRead(t, gone)
	resumeAsService(t, l)
	err := afterResume(t, svc, l.job, l.final)
	t.Logf("the check after the program's exit: %v", err)
	if !errors.Is(err, ErrProgramExited) {
		t.Errorf("the check: %v; want %v", err, ErrProgramExited)
	}
	jobEnded(t, l)
}

// TestCwdSharedMemberFolder: an honest run in a member's folder whose
// list grants the run's logon SID read and the service nothing (as a
// shared member folder: here not even Administrators) passes both checks.
// The service cannot open the folder by its path (the control), so the
// check before the resume goes through the program's hold.
func TestCwdSharedMemberFolder(t *testing.T) {
	w := newWorld(t)
	dir := filepath.Join(w.root, "member-"+randHex(t, 4))
	w.mkdir(dir, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;%s)", w.logon))
	// The service holds no backup or restore privilege; this elevated test
	// may (as on the CI runner), so they are disabled for the test.
	withoutPrivilege(t, "SeBackupPrivilege")
	withoutPrivilege(t, "SeRestorePrivilege")
	// (FILE_LIST_DIRECTORY: FILE_READ_ATTRIBUTES alone may come from the
	// parent's list right.)
	if h, err := windows.CreateFile(windows.StringToUTF16Ptr(dir), windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0); err == nil {
		windows.CloseHandle(h)
		t.Fatal("the control: the service opened the member's folder by its path")
	} else {
		t.Logf("the control: the service's open by the path: %v", err)
	}
	l := w.launched(runOpts{cwd: dir})
	svc := asService(t, l)
	held, err := beforeResume(t, svc, l.final)
	if err != nil {
		t.Fatalf("the check before the resume: %v", err)
	}
	var after error
	w.finishAfter(l, func() { after = afterResume(t, svc, l.job, l.final) })
	if after != nil {
		t.Errorf("the check after the resume: %v", after)
	}
	if link, tag, err := held.BecameLink(); err != nil || link || tag != 0 {
		t.Errorf("the end check: link %v, tag %#x, %v", link, tag, err)
	}
}

// TestCwdWow64: a 32-bit program (this package's tests built for 386).
// The check before the resume finds the 32-bit slot empty; the check after
// it reads the 32-bit process parameters, which the 32-bit loader sets,
// and sees the held folder; the program's "." is that folder. The native
// slot is logged beside it.
func TestCwdWow64(t *testing.T) {
	w := newWorld(t)
	prog := filepath.Join(w.bin, "program32.exe")
	cmd := exec.Command("go", "test", "-c", "-o", prog, ".")
	cmd.Env = append(os.Environ(), "GOARCH=386", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the 32-bit program: %v: %s", err, out)
	}
	l := w.launched(runOpts{cwd: w.work, program: prog})
	svc := asService(t, l)
	var wow bool
	if err := windows.IsWow64Process(svc, &wow); err != nil || !wow {
		t.Fatalf("the program is not a WoW64 process: %v, %v", wow, err)
	}
	if _, err := beforeResume(t, svc, l.final); err != nil {
		t.Errorf("the check before the resume: %v", err)
	}
	var after error
	f := w.finishAfter(l, func() {
		after = afterResume(t, svc, l.job, l.final)
		h32, e32 := curDirHandle32(svc)
		hn, en := curDirHandleNative(svc)
		t.Logf("after the check: the 32-bit slot %#x (%v), the native slot %#x (%v)", h32, e32, hn, en)
	})
	if after != nil {
		t.Errorf("the check after the resume: %v", after)
	}
	if id := mustID(t, w.work); f.CwdID != id {
		t.Errorf("the program's . is %s, want %s", f.CwdID, id)
	}
}

// setJunction makes the existing, empty folder dir a mount point to
// target in place (FSCTL_SET_REPARSE_POINT), through an open with access.
func setJunction(dir, target string, access uint32) error {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(dir), access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("opening it: %w", err)
	}
	defer windows.CloseHandle(h)
	sub := windows.StringToUTF16(`\??\` + target) // with its NUL
	prn := windows.StringToUTF16(target)
	path := append(append([]uint16{}, sub...), prn...)
	buf := make([]byte, 16+2*len(path))
	le := func(off int, v uint32, n int) {
		for i := 0; i < n; i++ {
			buf[off+i] = byte(v >> (8 * i))
		}
	}
	le(0, 0xA0000003, 4)              // IO_REPARSE_TAG_MOUNT_POINT
	le(4, uint32(8+2*len(path)), 2)   // ReparseDataLength
	le(8, 0, 2)                       // SubstituteNameOffset
	le(10, uint32(2*(len(sub)-1)), 2) // SubstituteNameLength
	le(12, uint32(2*len(sub)), 2)     // PrintNameOffset
	le(14, uint32(2*(len(prn)-1)), 2) // PrintNameLength
	copy(buf[16:], unsafe.Slice((*byte)(unsafe.Pointer(&path[0])), 2*len(path)))
	var n uint32
	return windows.DeviceIoControl(h, 0x900a4 /* FSCTL_SET_REPARSE_POINT */, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
}

// posixRenameOnto renames from onto to with FileRenameInfoEx,
// FILE_RENAME_REPLACE_IF_EXISTS|FILE_RENAME_POSIX_SEMANTICS.
func posixRenameOnto(from, to string) error {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(from), windows.DELETE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("opening the source: %w", err)
	}
	defer windows.CloseHandle(h)
	name := windows.StringToUTF16(to)
	// FILE_RENAME_INFO on 64-bit: Flags (4), pad (4), RootDirectory (8),
	// FileNameLength (4), FileName.
	buf := make([]byte, 20+2*len(name))
	*(*uint32)(unsafe.Pointer(&buf[0])) = 0x1 | 0x2 // REPLACE_IF_EXISTS | POSIX_SEMANTICS
	*(*uint32)(unsafe.Pointer(&buf[16])) = uint32(2 * (len(name) - 1))
	copy(buf[20:], unsafe.Slice((*byte)(unsafe.Pointer(&name[0])), 2*len(name)))
	return windows.SetFileInformationByHandle(h, 22 /* FileRenameInfoEx */, &buf[0], uint32(len(buf)))
}

// TestCwdRightsRefused: a folder whose traverse right the runner has only
// through CONSOLE LOGON (deny-only in the program's token) is held by the
// launcher, but the program's token is not granted ProgramFolderRights,
// so the run is refused at cwd_rights ("an access list") before the
// program exists.
func TestCwdRightsRefused(t *testing.T) {
	w := newWorld(t)
	dir := filepath.Join(w.root, "console-traverse")
	w.mkdir(dir, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x120089;;;%s)(A;OICI;0x20;;;S-1-2-1)", w.logon))
	l := w.start(runOpts{cwd: dir})
	if l.exitCode != ExitFailed || l.final.Failed() != StepCwdRights || l.final.PID != 0 {
		t.Fatalf("exit %d, failed %q, pid %d; want exit %d at %q with no program", l.exitCode, l.final.Failed(), l.final.PID, ExitFailed, StepCwdRights)
	}
	if c := StepClass(StepCwdRights); c != ClassAccessList {
		t.Errorf("class %q, want %q", c, ClassAccessList)
	}
	if n := jobEmptied(t, l.job); n != 0 {
		t.Errorf("%d processes left in the job", n)
	}
}

// withoutPrivilege disables a privilege of this process's token for the
// test and, if it was enabled, enables it again at the end.
func withoutPrivilege(t *testing.T, name string) {
	t.Helper()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
		t.Fatal(err)
	}
	set := func(attr uint32) (bool, error) {
		var tok windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
			return false, err
		}
		defer tok.Close()
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: attr}
		var prev windows.Tokenprivileges
		var n uint32
		if err := windows.AdjustTokenPrivileges(tok, false, &tp, uint32(unsafe.Sizeof(prev)), &prev, &n); err != nil {
			return false, err
		}
		return prev.PrivilegeCount == 1 && prev.Privileges[0].Attributes&windows.SE_PRIVILEGE_ENABLED != 0, nil
	}
	was, err := set(0)
	t.Logf("disabling %s: was enabled %v, %v", name, was, err)
	if err != nil && !errors.Is(err, windows.ERROR_NOT_ALL_ASSIGNED) {
		t.Fatalf("disabling %s: %v", name, err)
	}
	if was {
		t.Cleanup(func() { _, _ = set(windows.SE_PRIVILEGE_ENABLED) })
	}
}

// TestCwdEntryHeld (the hold of an entry): in a folder with a subfolder
// and a file, the launcher holds the subfolder and gives it to the
// program. With the launcher gone and the program suspended, the entry
// cannot be deleted, renamed or POSIX-deleted, the folder cannot become a
// junction or a symbolic link, and it cannot be renamed. The check before
// the resume takes the entry; a report naming another entry, or none, is
// refused. After the program has ended, the service still holds the
// entry, until its cleanup closes it. A folder with a file only holds the
// file.
func TestCwdEntryHeld(t *testing.T) {
	w := newWorld(t)
	enablePrivilege(t, "SeCreateSymbolicLinkPrivilege")
	for _, c := range []struct {
		name, held string
		busy       []string // entries held open for delete by another handle while the launcher runs
	}{
		{"a subfolder and a file", "sub", nil},
		{"a file only", "f.txt", nil},
		{"busy entries and a free file", "f.txt", []string{"a", "b", "c.txt"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := w.on(t)
			dir := filepath.Join(w.root, "entry-"+randHex(t, 4))
			w.mkdir(dir, w.readList())
			w.mkfile(filepath.Join(dir, "f.txt"), w.readList())
			if c.held == "sub" {
				w.mkdir(filepath.Join(dir, "sub"), w.readList())
			}
			var busy []windows.Handle
			for _, b := range c.busy {
				p := filepath.Join(dir, b)
				if filepath.Ext(b) == "" {
					w.mkdir(p, w.readList())
				} else {
					w.mkfile(p, w.readList())
				}
				busy = append(busy, openForDelete(t, p))
			}
			entry := filepath.Join(dir, c.held)
			id := mustID(t, entry)
			l := w.launched(runOpts{cwd: dir})
			kind := map[bool]string{true: EntryFolder, false: EntryFile}[c.held == "sub"]
			if l.final.CwdEntryID != id || l.final.CwdEntryHandle == 0 || l.final.CwdEntryNone != "" || l.final.CwdEntryKind != kind {
				t.Fatalf("the report's entry %s %q (handle %#x, none %q), want %s %s %q", l.final.CwdEntryID, l.final.CwdEntryKind, l.final.CwdEntryHandle, l.final.CwdEntryNone, c.held, id, kind)
			}
			// The access each handle in the program actually holds.
			svc := asService(t, l)
			for what, x := range map[string]struct {
				h    uint64
				want uint32
			}{
				"the folder's": {l.final.CwdHandle, ProgramFolderRights},
				"the entry's":  {l.final.CwdEntryHandle, map[bool]uint32{true: EntryFolderRights, false: EntryFileRights}[c.held == "sub"]},
			} {
				if got, err := grantedAccess(svc, windows.Handle(x.h)); err != nil || got != x.want {
					t.Errorf("%s handle in the program holds %#x (%v), want %#x", what, got, err, x.want)
				}
			}
			// Every other entry deleted: the held one keeps the folder
			// from being empty.
			for _, h := range busy {
				windows.CloseHandle(h)
			}
			others, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, o := range others {
				if o.Name() != c.held {
					if err := os.Remove(filepath.Join(dir, o.Name())); err != nil {
						t.Fatalf("deleting the other entry %s: %v", o.Name(), err)
					}
				}
			}
			other := filepath.Join(w.root, "other-"+randHex(t, 4)+".txt")
			w.mkfile(other, w.readList())
			attempts := func(when string) {
				type try struct {
					do   func() error
					want windows.Errno
				}
				tries := map[string]try{
					"a delete of the entry":                 {func() error { return os.Remove(entry) }, windows.ERROR_SHARING_VIOLATION},
					"a rename of the entry":                 {func() error { return os.Rename(entry, entry+"-moved") }, windows.ERROR_SHARING_VIOLATION},
					"a POSIX delete of the entry":           {func() error { return posixDelete(entry) }, windows.ERROR_SHARING_VIOLATION},
					"a junction on the folder":              {func() error { return setJunction(dir, w.writable, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE) }, windows.ERROR_DIR_NOT_EMPTY},
					"a symbolic-link reparse on the folder": {func() error { return setSymlinkReparse(dir, w.writable) }, windows.ERROR_DIR_NOT_EMPTY},
					"a rename of the folder":                {func() error { return os.Rename(dir, dir+"-moved") }, windows.ERROR_SHARING_VIOLATION},
				}
				if c.held == "f.txt" {
					tries["a rename over the entry"] = try{func() error { return posixRenameOnto(other, entry) }, windows.ERROR_SHARING_VIOLATION}
					tries["a link over the entry"] = try{func() error { return posixLinkOnto(other, entry) }, windows.ERROR_SHARING_VIOLATION}
				}
				for what, x := range tries {
					if err := x.do(); !errors.Is(err, x.want) {
						t.Errorf("%s %s: %v, want %v", what, when, err, x.want)
					}
				}
			}
			attempts("with the program suspended")
			for what, change := range map[string]func(r *Report){
				"another entry id":     func(r *Report) { r.CwdEntryID = mustID(t, w.work) },
				"another entry handle": func(r *Report) { r.CwdEntryHandle += 4 },
				"no entry, no reason":  func(r *Report) { r.CwdEntryHandle, r.CwdEntryID, r.CwdEntryKind = 0, "", "" },
				"another kind": func(r *Report) {
					r.CwdEntryKind = map[string]string{EntryFolder: EntryFile, EntryFile: EntryFolder}[r.CwdEntryKind]
				},
				"no kind":                func(r *Report) { r.CwdEntryKind = "" },
				"an entry, not listable": func(r *Report) { r.CwdListable = false },
				"an entry and a reason":  func(r *Report) { r.CwdEntryNone = NoEntryEmpty },
			} {
				r := *l.final
				change(&r)
				if c, err := CwdBeforeResume(svc, &r); err == nil {
					_ = c.Close()
					t.Errorf("the check before the resume, %s: passed", what)
				}
			}
			held, err := beforeResume(t, svc, l.final)
			if err != nil {
				t.Fatalf("the check before the resume: %v", err)
			}
			if !held.HoldsEntry() || held.EntryName() != c.held {
				t.Errorf("the service holds entry %v, named %q; want %q", held.HoldsEntry(), held.EntryName(), c.held)
			}
			var after error
			w.finishAfter(l, func() {
				after = afterResume(t, svc, l.job, l.final)
				attempts("during the run")
			})
			if after != nil {
				t.Errorf("the check after the resume: %v", after)
			}
			jobEnded(t, l)
			if err := os.Remove(entry); err == nil {
				t.Error("the entry deleted after the program's end, while the service holds it")
			}
			_ = held.Close()
			if err := os.Remove(entry); err != nil {
				t.Errorf("deleting the entry after the service's cleanup: %v", err)
			}
		})
	}
}

// TestCwdEntriesBusy: a working folder whose entries are each held open
// for delete by another handle (a subfolder and a file, one of them with
// a delete pending) refuses the run at StepCwdEntriesBusy, with
// NoEntryBusy in the report, no program and an empty job (owner decision
// a, GC #24215).
func TestCwdEntriesBusy(t *testing.T) {
	w := newWorld(t)
	dir := filepath.Join(w.root, "busy-"+randHex(t, 4))
	w.mkdir(dir, w.readList())
	w.mkdir(filepath.Join(dir, "a"), w.readList())
	w.mkfile(filepath.Join(dir, "b.txt"), w.readList())
	w.mkfile(filepath.Join(dir, "c.txt"), w.readList())
	for _, n := range []string{"a", "b.txt"} {
		h := openForDelete(t, filepath.Join(dir, n))
		t.Cleanup(func() { windows.CloseHandle(h) })
	}
	h := openForDelete(t, filepath.Join(dir, "c.txt"))
	t.Cleanup(func() { windows.CloseHandle(h) })
	if err := setDeletePending(h); err != nil {
		t.Fatal(err)
	}
	l := w.start(runOpts{cwd: dir})
	if l.exitCode != ExitFailed || l.final.Failed() != StepCwdEntriesBusy || l.final.PID != 0 || l.final.CwdEntryNone != NoEntryBusy {
		t.Errorf("exit %d, failed %q, pid %d, none %q; want exit %d at %q with %q", l.exitCode, l.final.Failed(), l.final.PID, l.final.CwdEntryNone, ExitFailed, StepCwdEntriesBusy, NoEntryBusy)
	}
	if n := jobEmptied(t, l.job); n != 0 {
		t.Errorf("%d processes left in the job", n)
	}
}

// TestCwdEntriesDenied: a working folder with entries none of which can
// be held is refused, never run unheld (owner decision a, GC #24385):
// entries the runner may not open, all of them, at StepCwdEntriesDenied
// with NoEntryDenied; with one of them held open for delete by another
// handle, at StepCwdEntriesBusy with NoEntryBusy. No program, an empty
// job.
func TestCwdEntriesDenied(t *testing.T) {
	w := newWorld(t)
	deny := "D:P(A;;FA;;;SY)(A;;FA;;;BA)" // the runner granted nothing
	for _, c := range []struct {
		name       string
		busy       bool
		step, none string
	}{
		{"all denied", false, StepCwdEntriesDenied, NoEntryDenied},
		{"busy and denied", true, StepCwdEntriesBusy, NoEntryBusy},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(w.root, "denied-"+randHex(t, 4))
			w.mkdir(dir, w.readList())
			w.mkdir(filepath.Join(dir, "a"), deny)
			w.mkfile(filepath.Join(dir, "b.txt"), deny)
			if c.busy {
				w.mkfile(filepath.Join(dir, "c.txt"), w.readList())
				h := openForDelete(t, filepath.Join(dir, "c.txt"))
				t.Cleanup(func() { windows.CloseHandle(h) })
			}
			l := w.start(runOpts{cwd: dir})
			if l.exitCode != ExitFailed || l.final.Failed() != c.step || l.final.PID != 0 || l.final.CwdEntryNone != c.none {
				t.Errorf("exit %d, failed %q, pid %d, none %q; want exit %d at %q with %q", l.exitCode, l.final.Failed(), l.final.PID, l.final.CwdEntryNone, ExitFailed, c.step, c.none)
			}
			if n := jobEmptied(t, l.job); n != 0 {
				t.Errorf("%d processes left in the job", n)
			}
		})
	}
}

// TestCwdEmptyVolumeRoot: the root of an empty volume (a small VHD,
// formatted FAT32 and given a free drive letter) as the working folder.
// A root has no "." or "..", so its first listing query finds nothing at
// all; the launcher reads that as empty, read to the end, and the check
// before the resume accepts it. The first query's error is logged.
func TestCwdEmptyVolumeRoot(t *testing.T) {
	requireElevated(t)
	letter := byte(0)
	drives, err := windows.GetLogicalDrives()
	if err != nil {
		t.Fatal(err)
	}
	for l := byte('Z'); l > 'L'; l-- {
		if drives&(1<<(l-'A')) == 0 {
			letter = l
			break
		}
	}
	if letter == 0 {
		t.Fatal("no free drive letter")
	}
	vhd := filepath.Join(t.TempDir(), "empty.vhdx")
	diskpart := func(script string) {
		t.Helper()
		f := vhd + ".txt" // not t.TempDir: this also runs in a cleanup
		if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("diskpart", "/s", f).CombinedOutput(); err != nil {
			t.Fatalf("diskpart: %v: %s", err, out)
		}
	}
	diskpart(strings.Join([]string{
		fmt.Sprintf(`create vdisk file="%s" maximum=64 type=expandable`, vhd),
		fmt.Sprintf(`select vdisk file="%s"`, vhd),
		"attach vdisk", "create partition primary", "format fs=fat32 quick label=EMPTY",
		fmt.Sprintf("assign letter=%c", letter), "",
	}, "\r\n"))
	t.Cleanup(func() {
		diskpart(strings.Join([]string{fmt.Sprintf(`select vdisk file="%s"`, vhd), "detach vdisk", ""}, "\r\n"))
	})
	root := string(letter) + `:\`
	// Windows may add its own folder on a new volume; the test needs the
	// root empty.
	if names, err := os.ReadDir(root); err == nil {
		for _, n := range names {
			if err := os.RemoveAll(filepath.Join(root, n.Name())); err != nil {
				t.Fatalf("emptying the root: %s: %v", n.Name(), err)
			}
		}
	}
	if names, err := os.ReadDir(root); err != nil || len(names) != 0 {
		t.Fatalf("the root is not empty: %d entries, %v", len(names), err)
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	h, _, _, err := holdFolder(root, tok)
	if err != nil {
		t.Fatal(err)
	}
	list, err := relativeOpen(h, "", windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE, folderHoldShare, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint64, 512)
	first := windows.GetFileInformationByHandleEx(list, windows.FileFullDirectoryRestartInfo, (*byte)(unsafe.Pointer(&buf[0])), uint32(8*len(buf)))
	windows.CloseHandle(list)
	t.Logf("the first listing query of the empty root: %v", first)
	e, none, ended, err := holdEntry(h, tok, true)
	windows.CloseHandle(h)
	if err != nil || e != nil || none != NoEntryEmpty || !ended {
		t.Fatalf("the hold of an entry: %v, %q, ended %v, %v; want %q, ended", e, none, ended, err, NoEntryEmpty)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	proc, _, job, rep := startHolding(t, tok, self, root, nil)
	defer windows.TerminateJobObject(job, 1)
	if rep.CwdFinal != root || rep.CwdEntryNone != NoEntryEmpty || !rep.CwdListEnded {
		t.Errorf("the report: final %q, none %q, ended %v", rep.CwdFinal, rep.CwdEntryNone, rep.CwdListEnded)
	}
	if _, err := beforeResume(t, proc, rep); err != nil {
		t.Errorf("the check before the resume: %v", err)
	}
}

// openForDelete opens p for DELETE, sharing everything, as another
// program holding it would.
func openForDelete(t *testing.T, p string) windows.Handle {
	t.Helper()
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(p), windows.DELETE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// setDeletePending marks the file of h for delete on its last close
// (FileDispositionInfo): until then a new open of it is refused.
func setDeletePending(h windows.Handle) error {
	del := uint32(1)
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&del)), 4)
}

// TestCwdEmptyFolderLinks is the control for the hold of an entry: with
// no entry held, an empty folder can be turned in place into a junction
// and into a symbolic link (FILE_WRITE_ATTRIBUTES; the symbolic link with
// the privilege for it).
func TestCwdEmptyFolderLinks(t *testing.T) {
	w := newWorld(t)
	enablePrivilege(t, "SeCreateSymbolicLinkPrivilege")
	for what, set := range map[string]func(dir string) error{
		"a junction": func(dir string) error {
			return setJunction(dir, w.writable, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE)
		},
		"a symbolic link": func(dir string) error { return setSymlinkReparse(dir, w.writable) },
	} {
		dir := filepath.Join(w.root, "empty-"+randHex(t, 4))
		w.mkdir(dir, w.readList())
		if err := set(dir); err != nil {
			t.Errorf("%s on an empty folder: %v", what, err)
		}
		if err := os.Remove(dir); err != nil {
			t.Errorf("removing %s: %v", what, err)
		}
	}
}

// grantedAccess reads the access held by the handle value h in proc,
// through a duplicate with the same access (ObjectBasicInformation).
func grantedAccess(proc, h windows.Handle) (uint32, error) {
	var dup windows.Handle
	if err := windows.DuplicateHandle(proc, h, windows.CurrentProcess(), &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return 0, err
	}
	defer windows.CloseHandle(dup)
	var info [14]uint32 // OBJECT_BASIC_INFORMATION: Attributes, GrantedAccess, ...
	if r, _, _ := procNtQueryObject.Call(uintptr(dup), 0, uintptr(unsafe.Pointer(&info[0])), unsafe.Sizeof(info), 0); r != 0 {
		return 0, windows.NTStatus(r)
	}
	return info[1], nil
}

var procNtQueryObject = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryObject")

// posixDelete deletes path with FileDispositionInfoEx,
// FILE_DISPOSITION_DELETE|FILE_DISPOSITION_POSIX_SEMANTICS.
func posixDelete(path string) error {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.DELETE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("opening it: %w", err)
	}
	defer windows.CloseHandle(h)
	flags := uint32(0x1 | 0x2)
	return windows.SetFileInformationByHandle(h, 21 /* FileDispositionInfoEx */, (*byte)(unsafe.Pointer(&flags)), 4)
}

// setSymlinkReparse sets a symbolic-link reparse point (to target) on the
// existing folder dir in place.
func setSymlinkReparse(dir, target string) error {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(dir), windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("opening it: %w", err)
	}
	defer windows.CloseHandle(h)
	sub := windows.StringToUTF16(`\??\` + target)
	prn := windows.StringToUTF16(target)
	sub, prn = sub[:len(sub)-1], prn[:len(prn)-1] // no NULs
	path := append(append([]uint16{}, sub...), prn...)
	buf := make([]byte, 20+2*len(path))
	le := func(off int, v uint32, n int) {
		for i := 0; i < n; i++ {
			buf[off+i] = byte(v >> (8 * i))
		}
	}
	le(0, 0xA000000C, 4)             // IO_REPARSE_TAG_SYMLINK
	le(4, uint32(12+2*len(path)), 2) // ReparseDataLength
	le(10, uint32(2*len(sub)), 2)    // SubstituteNameLength (offset 0)
	le(12, uint32(2*len(sub)), 2)    // PrintNameOffset
	le(14, uint32(2*len(prn)), 2)    // PrintNameLength
	copy(buf[20:], unsafe.Slice((*byte)(unsafe.Pointer(&path[0])), 2*len(path)))
	var n uint32
	return windows.DeviceIoControl(h, 0x900a4 /* FSCTL_SET_REPARSE_POINT */, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
}

// enablePrivilege enables a privilege of this process's token for the
// test, if held, and disables it again at the end.
func enablePrivilege(t *testing.T, name string) {
	t.Helper()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
		t.Fatal(err)
	}
	set := func(attr uint32) error {
		var tok windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES, &tok); err != nil {
			return err
		}
		defer tok.Close()
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: attr}
		return windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
	}
	t.Logf("enabling %s: %v", name, set(windows.SE_PRIVILEGE_ENABLED))
	t.Cleanup(func() { _ = set(0) })
}
