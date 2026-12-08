//go:build windows

package launcher

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestMeasureCwdHold (a measurement, not for merge). On this branch the
// launcher duplicates its held working-folder handle into the suspended
// program (AGENT-SEPARATE-ACCOUNT 0.1.7 as proposed) and closes its own.
// With the launcher gone and the program still suspended, an
// administrator tries five ways to change what the path names; then the
// program is resumed and reports the identity of the folder "." opens,
// to compare with the held folder's. Every result is a raw line prefixed
// MEASURE; nothing here fails the test but the set-up.
func TestMeasureCwdHold(t *testing.T) {
	w := newWorld(t)
	list := func(sid string) string {
		return fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;%s)", sid)
	}
	for _, v := range []string{"a", "b", "c"} {
		for _, c := range []string{"1 rename the leaf", "2 delete the leaf", "3 rename the parent", "4 junction in place", "5 posix superseding rename"} {
			t.Run(v+" "+c, func(t *testing.T) {
				w := w.on(t)
				m := func(f string, a ...any) { t.Logf("MEASURE [%s] [%s] "+f, append([]any{v, c}, a...)...) }
				base := filepath.Join(w.root, "f-"+randHex(t, 4))
				w.mkdir(base, list(w.logon))
				parent := filepath.Join(base, "a")
				w.mkdir(parent, list(w.logon))
				dir := filepath.Join(parent, "b")
				w.mkdir(dir, list(w.logon))
				held := folderID(dir)
				l := w.start(runOpts{cwd: dir, extraEnv: map[string]string{"VETTID_MEASURE_VARIANT": v}})
				m("launcher exit %d, failed step %q, program pid %d; held folder %s", l.exitCode, l.final.Failed(), l.final.PID, held)
				if l.final.PID == 0 {
					return
				}
				switch c[0] {
				case '1':
					m("rename b -> b-moved: %s", errText(os.Rename(dir, dir+"-moved")))
				case '2':
					m("delete b: %s", errText(os.Remove(dir)))
				case '3':
					err := os.Rename(parent, parent+"-moved")
					m("rename the parent a -> a-moved: %s", errText(err))
					if err == nil {
						err = os.MkdirAll(dir, 0o755)
						m("make a new a\\b: %s, now %s", errText(err), folderID(dir))
					}
				case '4':
					err := setJunction(dir, w.writable, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE)
					m("set a junction on the held folder itself (to writable), open with FILE_WRITE_ATTRIBUTES only: %s", errText(err))
					if err != nil {
						err = setJunction(dir, w.writable, windows.FILE_WRITE_DATA|windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE)
						m("set a junction on the held folder itself (to writable), open with FILE_WRITE_DATA|FILE_WRITE_ATTRIBUTES: %s", errText(err))
					}
					m("the path now: %s", folderID(dir))
				case '5':
					other := filepath.Join(parent, "other")
					w.mkdir(other, list(w.logon))
					m("posix superseding rename other -> b: %s (other was %s)", errText(posixRenameOnto(other, dir)), folderID(other))
					m("the path now: %s", folderID(dir))
				}
				code, out := resumeAndRead(t, l)
				m("program exit %#x, output %s", code, out)
			})
		}
	}
	// Case 4 again, (a): where does the program work once the held folder
	// is a junction? It opens "." following links and makes a file by a
	// relative name.
	t.Run("a 4 junction in place, followed", func(t *testing.T) {
		w := w.on(t)
		m := func(f string, a ...any) { t.Logf("MEASURE [a] [4 followed] "+f, a...) }
		dir := filepath.Join(w.root, "j-"+randHex(t, 4))
		w.mkdir(dir, list(w.logon))
		held := folderID(dir)
		l := w.start(runOpts{cwd: dir, extraEnv: map[string]string{"VETTID_MEASURE_VARIANT": "a", "VETTID_MEASURE_FOLLOW": "1"}})
		m("launcher exit %d, program pid %d; held folder %s; writable %s", l.exitCode, l.final.PID, held, folderID(w.writable))
		if l.final.PID == 0 {
			return
		}
		m("set a junction on the held folder itself (to writable), FILE_WRITE_ATTRIBUTES only: %s", errText(setJunction(dir, w.writable, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE)))
		code, out := resumeAndRead(t, l)
		m("program exit %#x, output %s", code, out)
		ents, _ := os.ReadDir(w.writable)
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		m("writable now holds: %v", names)
	})
	// (b): a second run in the same folder while the first program holds
	// it with share READ only; the second program makes a file there.
	t.Run("b second run in the same folder", func(t *testing.T) {
		w := w.on(t)
		m := func(f string, a ...any) { t.Logf("MEASURE [b] [second run] "+f, a...) }
		dir := filepath.Join(w.root, "shared-"+randHex(t, 4))
		w.mkdir(dir, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;%s)", w.logon))
		env := map[string]string{"VETTID_MEASURE_VARIANT": "b", "VETTID_MEASURE_CREATE": "1"}
		l1 := w.start(runOpts{cwd: dir, extraEnv: env})
		m("first run: launcher exit %d, failed step %q, program pid %d (suspended, holding)", l1.exitCode, l1.final.Failed(), l1.final.PID)
		l2 := w.start(runOpts{cwd: dir, extraEnv: env})
		m("second run: launcher exit %d, failed step %q, program pid %d", l2.exitCode, l2.final.Failed(), l2.final.PID)
		if l2.final.PID != 0 {
			code, out := resumeAndRead(t, l2)
			m("second program exit %#x, output %s", code, out)
		}
		if l1.final.PID != 0 {
			code, out := resumeAndRead(t, l1)
			m("first program exit %#x, output %s", code, out)
		}
	})
}

func errText(err error) string {
	if err == nil {
		return "allowed"
	}
	return "refused: " + err.Error()
}

// setJunction makes the existing, empty folder dir a mount point to
// target in place (FSCTL_SET_REPARSE_POINT), through an open with access.
func setJunction(dir, target string, access uint32) error {
	p, _ := windows.UTF16PtrFromString(dir)
	h, err := windows.CreateFile(p, access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("opening it for write: %w", err)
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
	p, _ := windows.UTF16PtrFromString(from)
	h, err := windows.CreateFile(p, windows.DELETE|windows.SYNCHRONIZE,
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
	flags := uint32(0x1 | 0x2) // REPLACE_IF_EXISTS | POSIX_SEMANTICS
	*(*uint32)(unsafe.Pointer(&buf[0])) = flags
	*(*uint32)(unsafe.Pointer(&buf[16])) = uint32(2 * (len(name) - 1))
	copy(buf[20:], unsafe.Slice((*byte)(unsafe.Pointer(&name[0])), 2*len(name)))
	return windows.SetFileInformationByHandle(h, 22 /* FileRenameInfoEx */, &buf[0], uint32(len(buf)))
}

// resumeAndRead resumes the suspended program (as an administrator with
// SeDebugPrivilege), waits for it, and returns its exit code and output.
func resumeAndRead(t *testing.T, l *launch) (uint32, string) {
	enableDebug(t)
	th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, l.final.TID)
	if err != nil {
		return 0, "opening the thread: " + err.Error()
	}
	defer windows.CloseHandle(th)
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, l.final.PID)
	if err != nil {
		return 0, "opening the process: " + err.Error()
	}
	defer windows.CloseHandle(proc)
	n, err := windows.ResumeThread(th)
	if err != nil {
		return 0, "resume: " + err.Error()
	}
	ev, err := windows.WaitForSingleObject(proc, 30000)
	if err != nil || ev != windows.WAIT_OBJECT_0 {
		return 0, fmt.Sprintf("resume count %d; no exit: %d, %v", n, ev, err)
	}
	var code uint32
	_ = windows.GetExitCodeProcess(proc, &code)
	b, _ := io.ReadAll(io.LimitReader(l.out, 8192))
	return code, fmt.Sprintf("(resume count %d) %s", n, b)
}
