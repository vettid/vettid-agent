//go:build windows

package launcher

import (
	"errors"
	"fmt"
	"os"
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

// mustID is path's volume serial number and file index, the path followed.
func mustID(t *testing.T, path string) (uint32, uint64) {
	t.Helper()
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer windows.CloseHandle(h)
	vol, idx, err := fileID(h)
	if err != nil {
		t.Fatal(err)
	}
	return vol, idx
}

// launched starts a run in dir and requires the program started.
func (w *world) launched(dir string) *launch {
	w.t.Helper()
	l := w.start(runOpts{cwd: dir})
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

// endJob ends the job, as the service does on a failed check, and
// requires it emptied.
func endJob(t *testing.T, l *launch) {
	t.Helper()
	if err := windows.TerminateJobObject(l.job, 1); err != nil {
		t.Fatalf("TerminateJobObject: %v", err)
	}
	if n := jobEmptied(t, l.job); n != 0 {
		t.Errorf("%d processes left in the job", n)
	}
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
	vol, idx := mustID(t, dir)
	l := w.launched(dir)
	if l.final.CwdVolume != vol || l.final.CwdIndex != idx || l.final.CwdHandle == 0 {
		t.Errorf("the report's folder %d/%d (handle %#x), want %d/%d", l.final.CwdVolume, l.final.CwdIndex, l.final.CwdHandle, vol, idx)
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
	if err := CwdBeforeResume(svc, l.final); err != nil {
		t.Errorf("the check before the resume: %v", err)
	}
	// A report that names another folder, or another handle, is refused.
	for what, change := range map[string]func(r *Report){
		"another file index": func(r *Report) { r.CwdIndex++ },
		"another path":       func(r *Report) { r.CwdFinal = w.work },
		"no handle":          func(r *Report) { r.CwdHandle = 0 },
		"another handle":     func(r *Report) { r.CwdHandle += 4 },
	} {
		r := *l.final
		change(&r)
		if err := CwdBeforeResume(svc, &r); err == nil {
			t.Errorf("the check before the resume, %s: passed", what)
		}
	}
	var after error
	f := w.finishAfter(l, func() { after = CwdAfterResume(svc, l.final) })
	if after != nil {
		t.Errorf("the check after the resume: %v", after)
	}
	if f.CwdVolume != vol || f.CwdIndex != idx {
		t.Errorf("the program's . is %d/%d, want the folder checked %d/%d", f.CwdVolume, f.CwdIndex, vol, idx)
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

// TestCwdJunctionBeforeCheck: an empty folder turned in place into a
// junction (by an open with FILE_WRITE_ATTRIBUTES only) while the program
// holds it is caught by the check before the resume, through the held
// handle; the program is never resumed and the service ends the job.
func TestCwdJunctionBeforeCheck(t *testing.T) {
	w := newWorld(t)
	dir := filepath.Join(w.root, "e-"+randHex(t, 4))
	w.mkdir(dir, w.readList())
	l := w.launched(dir)
	svc := asService(t, l)
	if err := setJunction(dir, w.writable, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE); err != nil {
		t.Fatalf("turning the held, empty folder into a junction: %v", err)
	}
	removeJunction(t, dir)
	err := CwdBeforeResume(svc, l.final)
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
	l := w.launched(dir)
	svc := asService(t, l)
	if err := CwdBeforeResume(svc, l.final); err != nil {
		t.Fatalf("the check before the resume: %v", err)
	}
	if err := setJunction(dir, w.writable, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE); err != nil {
		t.Fatalf("turning the held, empty folder into a junction: %v", err)
	}
	removeJunction(t, dir)
	resumeAsService(t, l)
	start := time.Now()
	err := CwdAfterResume(svc, l.final)
	t.Logf("the check after the resume: %v, after %v", err, time.Since(start))
	if err == nil || !strings.Contains(err.Error(), "not the folder held") {
		t.Errorf("the check after the resume: %v; want the folder refused", err)
	}
	endJob(t, l)
}

// TestCwdNoHandle: no working-folder handle within CwdCheckLimit (here the
// program is never resumed, so its loader never sets one) fails the check
// after the resume, and the service ends the job.
func TestCwdNoHandle(t *testing.T) {
	w := newWorld(t)
	l := w.launched(w.work)
	svc := asService(t, l)
	start := time.Now()
	err := CwdAfterResume(svc, l.final)
	if took := time.Since(start); !errors.Is(err, errNoHandle) || took < CwdCheckLimit {
		t.Errorf("the check: %v after %v; want no handle after %v", err, took, CwdCheckLimit)
	}
	endJob(t, l)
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
