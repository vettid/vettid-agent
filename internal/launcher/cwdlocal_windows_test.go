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

// TestCwdChecksAsThisUser (any user): the service's two checks against a
// real child, started here (as this user) suspended in a folder, with the
// folder's held handle duplicated into it as the launcher does and this
// process's own handle closed. For the test binary and for it built for
// 386 (a WoW64 child): both checks pass on a plain folder; a junction set
// in place before the check before the resume is refused there; one set
// after it is refused by the check after the resume, which ends the job.
// The end check, after the job ends, says the folder became a link only
// in that last case.
func TestCwdChecksAsThisUser(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bins := map[string]string{"native": self}
	if testing.Short() {
		t.Log("-short: the 386 child is not built")
	} else {
		p := filepath.Join(t.TempDir(), "program32.exe")
		cmd := exec.Command("go", "test", "-c", "-o", p, ".")
		cmd.Env = append(os.Environ(), "GOARCH=386", "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("building the 386 program: %v: %s", err, out)
		}
		bins["386"] = p
	}
	for arch, bin := range bins {
		for _, junction := range []string{"none", "before the check", "after the check"} {
			t.Run(arch+" junction "+junction, func(t *testing.T) {
				root := longTempDir(t)
				dir := filepath.Join(root, "cwd")
				target := filepath.Join(root, "elsewhere")
				for _, d := range []string{dir, target} {
					if err := os.Mkdir(d, 0o755); err != nil {
						t.Fatal(err)
					}
				}
				proc, th, job, rep := startHolding(t, tok, bin, dir, nil)
				if junction == "before the check" {
					if err := setJunction(dir, target, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE); err != nil {
						t.Fatal(err)
					}
					removeAfter(t, job, proc, dir)
				}
				held, err := beforeResume(t, proc, rep)
				if junction == "before the check" {
					if err == nil || !strings.Contains(err.Error(), "reparse point") {
						t.Errorf("the check before the resume: %v; want the junction refused", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("the check before the resume: %v", err)
				}
				if junction == "after the check" {
					if err := setJunction(dir, target, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE); err != nil {
						t.Fatal(err)
					}
					removeAfter(t, job, proc, dir)
				}
				if n, err := windows.ResumeThread(th); err != nil || n != 1 {
					t.Fatalf("ResumeThread: %d, %v", n, err)
				}
				err = afterResume(t, proc, job, rep)
				t.Logf("the check after the resume: %v", err)
				if junction == "none" && err != nil {
					t.Errorf("the check after the resume: %v", err)
				}
				if junction == "after the check" {
					if err == nil || !strings.Contains(err.Error(), "not the folder held") {
						t.Errorf("the check after the resume: %v; want the folder refused", err)
					}
					if ev, err := windows.WaitForSingleObject(proc, 5000); err != nil || ev != windows.WAIT_OBJECT_0 {
						t.Errorf("the job was not ended: %d, %v", ev, err)
					}
				}
				// The run's end check, after the job ends.
				_ = windows.TerminateJobObject(job, 1)
				_, _ = windows.WaitForSingleObject(proc, 5000)
				link, err := held.BecameLink()
				if err != nil || link != (junction == "after the check") {
					t.Errorf("the end check: link %v, %v", link, err)
				}
				_ = held.Close()
			})
		}
	}
}

// removeAfter removes the junction at dir once the child is gone (it
// holds the folder, so not before).
func removeAfter(t *testing.T, job, proc windows.Handle, dir string) {
	t.Cleanup(func() {
		_ = windows.TerminateJobObject(job, 1)
		_, _ = windows.WaitForSingleObject(proc, 5000)
		if err := os.Remove(dir); err != nil {
			t.Errorf("removing the junction: %v", err)
		}
	})
}

// startHolding starts bin as this user, suspended, in dir, in a
// kill-on-close job, holds dir and duplicates the hold into it as the
// launcher does (ProgramFolderRights, its own handle closed), and returns
// the child's process (with the service's rights), thread, job and the
// report's working-folder fields.
func startHolding(t *testing.T, tok windows.Token, bin, dir string, extra map[string]string) (windows.Handle, windows.Handle, windows.Handle, *Report) {
	t.Helper()
	h, final, granted, err := holdFolder(dir, tok)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	id, err := fileID(h)
	if err != nil {
		t.Fatal(err)
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(job) })
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"SystemRoot": os.Getenv("SystemRoot"), programEnv: "1"}
	for k, v := range extra {
		vars[k] = v
	}
	env := envFor(vars)
	app, _ := windows.UTF16PtrFromString(bin)
	cl, _ := windows.UTF16FromString(`"` + bin + `"`)
	wd, _ := windows.UTF16PtrFromString(final)
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(app, &cl[0], nil, nil, false,
		windows.CREATE_SUSPENDED|windows.DETACHED_PROCESS|windows.CREATE_UNICODE_ENVIRONMENT, &env[0], wd, si, &pi); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Thread)
		windows.CloseHandle(pi.Process)
	})
	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		t.Fatal(err)
	}
	var dup windows.Handle
	if err := windows.DuplicateHandle(windows.CurrentProcess(), h, pi.Process, &dup, ProgramFolderRights, false, 0); err != nil {
		t.Fatal(err)
	}
	proc, err := windows.OpenProcess(ServiceOnProgramProcess, false, pi.ProcessId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(proc) })
	rep := &Report{CwdFinal: final, CwdID: id, CwdHandle: uint64(dup)}
	e, none, err := holdEntry(h, tok, granted&windows.FILE_LIST_DIRECTORY != 0)
	if err != nil {
		t.Fatal(err)
	}
	rep.CwdEntryNone = none
	if e != nil {
		var edup windows.Handle
		err := windows.DuplicateHandle(windows.CurrentProcess(), e.h, pi.Process, &edup, e.rights, false, 0)
		windows.CloseHandle(e.h)
		if err != nil {
			t.Fatal(err)
		}
		rep.CwdEntryHandle, rep.CwdEntryID = uint64(edup), e.id
	}
	return proc, pi.Thread, job, rep
}

// longTempDir is t.TempDir() by its long path: TEMP may be given by a
// short (8.3) name, which the hold refuses, as the final path differs.
func longTempDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	p, err := windows.UTF16FromString(d)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(&p[0], &buf[0], uint32(len(buf)))
	if err != nil || int(n) >= len(buf) {
		t.Fatalf("GetLongPathName %s: %d, %v", d, n, err)
	}
	return windows.UTF16ToString(buf[:n])
}

// TestCwdHookAsThisUser (any user): with the check's hook delaying its
// first read, a child that changes its folder at once is refused (the
// folder is not the one held), and one that exits at once gives
// ErrProgramExited; the check's worker returns, and the job is ended.
func TestCwdHookAsThisUser(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"changes its folder", "exits"} {
		t.Run(c, func(t *testing.T) {
			dir := filepath.Join(longTempDir(t), "cwd")
			if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			extra := map[string]string{exitEnv: "1"}
			if c == "changes its folder" {
				extra = map[string]string{chdirEnv: "sub"}
			}
			proc, th, job, rep := startHolding(t, tok, self, dir, extra)
			if _, err := beforeResume(t, proc, rep); err != nil {
				t.Fatalf("the check before the resume: %v", err)
			}
			ready := make(chan struct{})
			go func() {
				if c == "exits" {
					if ev, err := windows.WaitForSingleObject(proc, 10000); err == nil && ev == windows.WAIT_OBJECT_0 {
						close(ready)
					}
					return
				}
				// The child has no standard output here: wait until its
				// working-folder slot names sub.
				for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
					if h, err := curDirHandle(proc); err == nil && h != 0 {
						if p, err := folderOfHandle(proc, h); err == nil && strings.HasSuffix(p, `\sub`) {
							close(ready)
							return
						}
					}
				}
			}()
			delayRead(t, ready)
			if n, err := windows.ResumeThread(th); err != nil || n != 1 {
				t.Fatalf("ResumeThread: %d, %v", n, err)
			}
			err := afterResume(t, proc, job, rep)
			t.Logf("the check: %v", err)
			select {
			case <-ready:
			default:
				t.Fatalf("the child did not %s", c)
			}
			if c == "exits" && !errors.Is(err, ErrProgramExited) {
				t.Errorf("the check: %v; want %v", err, ErrProgramExited)
			}
			if c == "changes its folder" && (err == nil || !strings.Contains(err.Error(), "not the folder held")) {
				t.Errorf("the check: %v; want the folder refused", err)
			}
			if c == "changes its folder" {
				if ev, err := windows.WaitForSingleObject(proc, 5000); err != nil || ev != windows.WAIT_OBJECT_0 {
					t.Errorf("the job was not ended: %d, %v", ev, err)
				}
			}
		})
	}
}

// TestHoldEntry (any user, this user's token as the program's): the hold
// of an entry. An unlistable folder and an empty one hold none, saying
// why; a folder with a file and a subfolder holds the subfolder (the
// first subfolder before any file), and one with files only holds the
// first file; an entry the token may not open with the entry's rights is
// passed over. While held, the entry cannot be deleted, renamed or
// POSIX-deleted, and the folder cannot become a junction; after the
// close it can be deleted.
func TestHoldEntry(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := u.User.Sid.String()
	for _, c := range []struct {
		name     string
		make     func(dir string)
		listable bool
		want     string // the entry held, or the reason none is
	}{
		{"not listable", func(string) {}, false, NoEntryNotListable},
		{"empty", func(string) {}, true, NoEntryEmpty},
		{"a file and a subfolder", func(dir string) {
			mustWrite(t, filepath.Join(dir, "a.txt"))
			mustMkdir(t, filepath.Join(dir, "z"))
		}, true, "z"},
		{"files only", func(dir string) {
			mustWrite(t, filepath.Join(dir, "b.txt"))
			mustWrite(t, filepath.Join(dir, "c.txt"))
		}, true, "b.txt"},
		{"a subfolder passed over", func(dir string) {
			mustMkdir(t, filepath.Join(dir, "locked"))
			// READ_CONTROL and SYNCHRONIZE only: no traverse.
			if err := setObjectListByPath(filepath.Join(dir, "locked"), fmt.Sprintf("D:P(A;;0x120000;;;%s)", me)); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, filepath.Join(dir, "d.txt"))
		}, true, "d.txt"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(longTempDir(t), "cwd")
			mustMkdir(t, dir)
			c.make(dir)
			h, _, _, err := holdFolder(dir, tok)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(h)
			e, none, err := holdEntry(h, tok, c.listable)
			if err != nil {
				t.Fatal(err)
			}
			if e == nil {
				if none != c.want {
					t.Errorf("none held: %q, want %q", none, c.want)
				}
				return
			}
			entry := filepath.Join(dir, c.want)
			if id := mustID(t, entry); e.id != id || none != "" {
				t.Fatalf("held %s (none %q), want %s's id %s", e.id, none, c.want, id)
			}
			for what, do := range map[string]func() error{
				"delete":        func() error { return os.Remove(entry) },
				"rename":        func() error { return os.Rename(entry, entry+"-moved") },
				"POSIX delete":  func() error { return posixDelete(entry) },
				"junction":      func() error { return setJunction(dir, os.TempDir(), windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE) },
				"folder rename": func() error { return os.Rename(dir, dir+"-moved") },
			} {
				if err := do(); err == nil {
					t.Errorf("the entry held: %s allowed", what)
				}
			}
			windows.CloseHandle(e.h)
			if err := os.Remove(entry); err != nil {
				t.Errorf("deleting the entry after the close: %v", err)
			}
		})
	}
}

func mustWrite(t *testing.T, p string) {
	t.Helper()
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustMkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}
