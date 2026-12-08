//go:build windows

package launcher

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// TestMeasureCwdHold (a measurement, not for merge): the launcher holds
// the working folder without FILE_SHARE_DELETE only until it exits. With
// the launcher gone and the program still suspended, can the folder be
// renamed, and where does the program start if the path is then another
// folder, a junction, or nothing? The program reports its working
// folder's path and the identity of the folder "." opens. Every result is
// logged as a raw line prefixed MEASURE; nothing here fails the test but
// the set-up.
func TestMeasureCwdHold(t *testing.T) {
	w := newWorld(t)
	m := func(f string, a ...any) { t.Logf("MEASURE "+f, a...) }
	for _, c := range []string{"rename only", "another folder", "a junction", "missing"} {
		t.Run(c, func(t *testing.T) {
			w := w.on(t)
			m := func(f string, a ...any) { t.Logf("MEASURE [%s] "+f, append([]any{c}, a...)...) }
			dir := filepath.Join(w.root, "cwd-"+randHex(t, 4))
			w.mkdir(dir, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;%s)", w.logon))
			before := folderID(dir)
			l := w.start(runOpts{cwd: dir})
			m("launcher exit %d, failed step %q, cwd_final %s, program pid %d", l.exitCode, l.final.Failed(), l.final.CwdFinal, l.final.PID)
			m("folder before: %s", before)
			if l.final.PID == 0 {
				return
			}
			moved := dir + "-moved"
			err := os.Rename(dir, moved)
			m("rename %s -> %s with the program suspended: %v", filepath.Base(dir), filepath.Base(moved), errText(err))
			if err == nil {
				switch c {
				case "another folder":
					w.mkdir(dir, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;%s)", w.logon))
					m("put at the path: a new folder %s", folderID(dir))
				case "a junction":
					out, jerr := exec.Command("cmd", "/c", "mklink", "/J", dir, w.writable).CombinedOutput()
					m("put at the path: a junction to %s: %v %q; target %s", filepath.Base(w.writable), errText(jerr), out, folderID(w.writable))
				case "missing":
					m("left the path missing")
				}
			}
			code, out := resumeAndRead(t, l)
			m("program exit %#x, output %s", code, out)
			m("moved folder now: %s", folderID(moved))
		})
	}
	m("done")
}

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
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
