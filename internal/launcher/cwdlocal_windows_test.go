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
				link, tag, err := held.BecameLink()
				if err != nil || link != (junction == "after the check") || link != (tag == windows.IO_REPARSE_TAG_MOUNT_POINT) {
					t.Errorf("the end check: link %v, tag %#x, %v", link, tag, err)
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
	rep := &Report{CwdFinal: final, CwdID: id, CwdHandle: uint64(dup), CwdListable: granted&windows.FILE_LIST_DIRECTORY != 0}
	e, none, ended, err := holdEntry(h, tok, granted&windows.FILE_LIST_DIRECTORY != 0)
	if err != nil {
		t.Fatal(err)
	}
	rep.CwdEntryNone, rep.CwdListEnded = none, ended
	if e != nil {
		var edup windows.Handle
		err := windows.DuplicateHandle(windows.CurrentProcess(), e.h, pi.Process, &edup, e.rights, false, 0)
		windows.CloseHandle(e.h)
		if err != nil {
			t.Fatal(err)
		}
		rep.CwdEntryHandle, rep.CwdEntryID, rep.CwdEntryKind = uint64(edup), e.id, e.kind()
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

// TestHoldEntry (any user, this user's token as the program's): the
// launcher's choice of entry, and what the hold stops. Each case's folder is held as the launcher holds it; once
// the entry is held every other entry is deleted, and then a delete, a
// rename, a POSIX delete, a rename and a link over a held file, a junction
// on the folder and a rename of the folder are each refused, with the
// error each gives.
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
	var opened []windows.Handle // opened by a case's make; closed before the others are deleted
	busy := func(p string) windows.Handle {
		h := openForDelete(t, p)
		opened = append(opened, h)
		return h
	}
	junctionAt := func(p string) {
		mustMkdir(t, p)
		if err := setJunction(p, os.TempDir(), windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE); err != nil {
			t.Fatal(err)
		}
	}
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
		{"a subfolder open for delete, then another", func(dir string) {
			mustMkdir(t, filepath.Join(dir, "a"))
			busy(filepath.Join(dir, "a"))
			mustMkdir(t, filepath.Join(dir, "b"))
		}, true, "b"},
		{"a file open for delete, then another", func(dir string) {
			mustWrite(t, filepath.Join(dir, "a.txt"))
			busy(filepath.Join(dir, "a.txt"))
			mustWrite(t, filepath.Join(dir, "b.txt"))
		}, true, "b.txt"},
		{"only an entry open for delete", func(dir string) {
			mustWrite(t, filepath.Join(dir, "a.txt"))
			busy(filepath.Join(dir, "a.txt"))
		}, true, NoEntryBusy},
		{"every entry open for delete or delete pending", func(dir string) {
			mustMkdir(t, filepath.Join(dir, "a"))
			busy(filepath.Join(dir, "a"))
			mustWrite(t, filepath.Join(dir, "b.txt"))
			busy(filepath.Join(dir, "b.txt"))
			mustWrite(t, filepath.Join(dir, "c.txt"))
			if err := setDeletePending(busy(filepath.Join(dir, "c.txt"))); err != nil {
				t.Fatal(err)
			}
		}, true, NoEntryBusy},
		{"busy entries and a free one", func(dir string) {
			mustMkdir(t, filepath.Join(dir, "a"))
			busy(filepath.Join(dir, "a"))
			mustMkdir(t, filepath.Join(dir, "b"))
			busy(filepath.Join(dir, "b"))
			mustWrite(t, filepath.Join(dir, "c.txt"))
			busy(filepath.Join(dir, "c.txt"))
			mustWrite(t, filepath.Join(dir, "d.txt"))
		}, true, "d.txt"},
		{"only a file with a delete pending", func(dir string) {
			mustWrite(t, filepath.Join(dir, "a.txt"))
			if err := setDeletePending(busy(filepath.Join(dir, "a.txt"))); err != nil {
				t.Fatal(err)
			}
		}, true, NoEntryBusy},
		{"a run of busy entries, then a free one", func(dir string) {
			for i := 0; i < 40; i++ {
				p := filepath.Join(dir, fmt.Sprintf("b%02d.txt", i))
				mustWrite(t, p)
				busy(p)
			}
			mustWrite(t, filepath.Join(dir, "z.txt"))
		}, true, "z.txt"},
		{"busy entries and a denied one", func(dir string) {
			mustWrite(t, filepath.Join(dir, "a.txt"))
			busy(filepath.Join(dir, "a.txt"))
			mustMkdir(t, filepath.Join(dir, "locked"))
			if err := setObjectListByPath(filepath.Join(dir, "locked"), fmt.Sprintf("D:P(A;;0x120000;;;%s)", me)); err != nil {
				t.Fatal(err)
			}
		}, true, NoEntryBusy},
		{"busy, denied and a free one", func(dir string) {
			mustWrite(t, filepath.Join(dir, "a.txt"))
			busy(filepath.Join(dir, "a.txt"))
			mustMkdir(t, filepath.Join(dir, "locked"))
			if err := setObjectListByPath(filepath.Join(dir, "locked"), fmt.Sprintf("D:P(A;;0x120000;;;%s)", me)); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, filepath.Join(dir, "z.txt"))
		}, true, "z.txt"},
		{"every entry denied", func(dir string) {
			mustMkdir(t, filepath.Join(dir, "locked"))
			if err := setObjectListByPath(filepath.Join(dir, "locked"), fmt.Sprintf("D:P(A;;0x120000;;;%s)", me)); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, filepath.Join(dir, "a.txt"))
			// READ_CONTROL and SYNCHRONIZE only: no read.
			if err := setObjectListByPath(filepath.Join(dir, "a.txt"), fmt.Sprintf("D:P(A;;0x120000;;;%s)", me)); err != nil {
				t.Fatal(err)
			}
		}, true, NoEntryDenied},
		{"denied entries and a junction", func(dir string) {
			mustWrite(t, filepath.Join(dir, "a.txt"))
			if err := setObjectListByPath(filepath.Join(dir, "a.txt"), fmt.Sprintf("D:P(A;;0x120000;;;%s)", me)); err != nil {
				t.Fatal(err)
			}
			junctionAt(filepath.Join(dir, "j"))
		}, true, NoEntryDenied},
		{"busy entries and a junction", func(dir string) {
			mustWrite(t, filepath.Join(dir, "a.txt"))
			busy(filepath.Join(dir, "a.txt"))
			junctionAt(filepath.Join(dir, "j"))
		}, true, NoEntryBusy},
		{"a junction passed over", func(dir string) {
			junctionAt(filepath.Join(dir, "a"))
			mustWrite(t, filepath.Join(dir, "b.txt"))
		}, true, "b.txt"},
		{"only a junction", func(dir string) {
			junctionAt(filepath.Join(dir, "a"))
		}, true, "a"},
		{"only junctions: .git, then folders, then rebuilt ones", func(dir string) {
			junctionAt(filepath.Join(dir, "build"))
			junctionAt(filepath.Join(dir, "src"))
			junctionAt(filepath.Join(dir, ".git"))
		}, true, ".git"},
		{"only junctions, the first busy", func(dir string) {
			junctionAt(filepath.Join(dir, "a"))
			junctionAt(filepath.Join(dir, "b"))
			busy(filepath.Join(dir, "a"))
		}, true, "b"},
		{"only junctions, all busy", func(dir string) {
			junctionAt(filepath.Join(dir, "a"))
			busy(filepath.Join(dir, "a"))
		}, true, NoEntryBusy},
		{"only junctions, all denied", func(dir string) {
			junctionAt(filepath.Join(dir, "a"))
			if err := setLinkListByPath(filepath.Join(dir, "a"), fmt.Sprintf("D:P(A;;0x120000;;;%s)", me)); err != nil {
				t.Fatal(err)
			}
		}, true, NoEntryDenied},
		{"only a link of an unmeasured class", func(dir string) {
			mustMkdir(t, filepath.Join(dir, "a"))
			if err := setGUIDReparse(filepath.Join(dir, "a"), 0x00001234); err != nil {
				t.Fatal(err)
			}
		}, true, NoEntryDenied},
		{".git before the others", func(dir string) {
			mustMkdir(t, filepath.Join(dir, "a"))
			mustMkdir(t, filepath.Join(dir, ".git"))
		}, true, ".git"},
		{"a rebuilt folder after the others", func(dir string) {
			mustMkdir(t, filepath.Join(dir, "build"))
			mustMkdir(t, filepath.Join(dir, "src"))
		}, true, "src"},
		{"a rebuilt folder before a file", func(dir string) {
			mustWrite(t, filepath.Join(dir, "a.txt"))
			mustMkdir(t, filepath.Join(dir, "Node_Modules"))
		}, true, "Node_Modules"},
	} {
		t.Run(c.name, func(t *testing.T) {
			opened = nil
			defer func() {
				for _, h := range opened {
					windows.CloseHandle(h)
				}
			}()
			dir := filepath.Join(longTempDir(t), "cwd")
			mustMkdir(t, dir)
			c.make(dir)
			h, _, _, err := holdFolder(dir, tok)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(h)
			e, none, _, err := holdEntry(h, tok, c.listable)
			if err != nil {
				t.Fatal(err)
			}
			if e == nil {
				if none != c.want {
					t.Errorf("none held: %q, want %q", none, c.want)
				}
				return
			}
			defer windows.CloseHandle(e.h)
			entry := filepath.Join(dir, c.want)
			if isReparse(t, entry) {
				if e.kind() != EntryLink || e.rights != EntryLinkRights {
					t.Errorf("a link held as %q with rights %#x, want %q with %#x", e.kind(), e.rights, EntryLink, EntryLinkRights)
				}
			} else if e.kind() == EntryLink {
				t.Errorf("an ordinary entry held as a link")
			}
			wantID := mustID
			if isReparse(t, entry) {
				wantID = mustLinkID
			}
			if id := wantID(t, entry); e.id != id || none != "" {
				t.Fatalf("held %s (none %q), want %s's id %s", e.id, none, c.want, id)
			}
			// Every other entry deleted: the held one keeps the folder
			// from being empty.
			for _, h := range opened {
				windows.CloseHandle(h)
			}
			opened = nil
			others, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, o := range others {
				if o.Name() != c.want {
					p := filepath.Join(dir, o.Name())
					_ = setObjectListByPath(p, fmt.Sprintf("D:P(A;;FA;;;%s)", me))
					if err := os.Remove(p); err != nil {
						t.Fatalf("deleting %s: %v", o.Name(), err)
					}
				}
			}
			isFile := filepath.Ext(c.want) == ".txt"
			other := filepath.Join(filepath.Dir(dir), "other.txt")
			mustWrite(t, other)
			type try struct {
				do   func() error
				want windows.Errno
			}
			tries := map[string]try{
				"delete":        {func() error { return os.Remove(entry) }, windows.ERROR_SHARING_VIOLATION},
				"rename":        {func() error { return os.Rename(entry, entry+"-moved") }, windows.ERROR_SHARING_VIOLATION},
				"POSIX delete":  {func() error { return posixDelete(entry) }, windows.ERROR_SHARING_VIOLATION},
				"junction":      {func() error { return setJunction(dir, os.TempDir(), windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE) }, windows.ERROR_DIR_NOT_EMPTY},
				"folder rename": {func() error { return os.Rename(dir, dir+"-moved") }, windows.ERROR_SHARING_VIOLATION},
			}
			if isFile {
				tries["rename over"] = try{func() error { return posixRenameOnto(other, entry) }, windows.ERROR_SHARING_VIOLATION}
				tries["link over"] = try{func() error { return posixLinkOnto(other, entry) }, windows.ERROR_SHARING_VIOLATION}
			}
			for what, x := range tries {
				err := x.do()
				if !errors.Is(err, x.want) {
					t.Errorf("the entry held, every other deleted: %s gave %v, want %v", what, err, x.want)
				}
			}
			windows.CloseHandle(e.h)
			if err := os.Remove(entry); err != nil {
				t.Errorf("deleting the entry after the close: %v", err)
			}
		})
	}
}

// mustLinkID is the file id of the link p itself, not of what it leads
// to.
func mustLinkID(t *testing.T, p string) string {
	t.Helper()
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(p), windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatalf("opening %s: %v", p, err)
	}
	defer windows.CloseHandle(h)
	id, err := fileID(h)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// isReparse says whether p itself is a reparse point.
func isReparse(t *testing.T, p string) bool {
	t.Helper()
	a, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(p))
	if err != nil {
		t.Fatal(err)
	}
	return a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// setLinkListByPath sets a protected list on the link p itself, not on
// what it leads to, with NtSetSecurityObject on the link's own handle
// (SetSecurityInfo, here, was refused with access denied).
func setLinkListByPath(p, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(p), windows.WRITE_DAC|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if r, _, _ := procNtSetSecurityObject.Call(uintptr(h), uintptr(windows.DACL_SECURITY_INFORMATION), uintptr(unsafe.Pointer(sd))); r != 0 {
		return windows.NTStatus(r)
	}
	return nil
}

var procNtSetSecurityObject = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtSetSecurityObject")

// posixLinkOnto links the file from to the name to, replacing it, with
// POSIX semantics (FileLinkInformationEx).
func posixLinkOnto(from, to string) error {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(from), windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("opening the source: %w", err)
	}
	defer windows.CloseHandle(h)
	name := windows.StringToUTF16(`\??\` + to)
	// FILE_LINK_INFORMATION_EX on 64-bit: Flags (4), pad (4),
	// RootDirectory (8), FileNameLength (4), FileName.
	buf := make([]uint64, (20+2*len(name)+7)/8)
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), 8*len(buf))
	*(*uint32)(unsafe.Pointer(&b[0])) = 0x1 | 0x2 // REPLACE_IF_EXISTS | POSIX_SEMANTICS
	*(*uint32)(unsafe.Pointer(&b[16])) = uint32(2 * (len(name) - 1))
	copy(b[20:], unsafe.Slice((*byte)(unsafe.Pointer(&name[0])), 2*len(name)))
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtSetInformationFile(h, &iosb, &b[0], uint32(len(b)), windows.FileLinkInformation); err != nil {
		return err.(windows.NTStatus).Errno()
	}
	return nil
}

// TestEntryOrder: the order candidates are tried in.
func TestEntryOrder(t *testing.T) {
	order, isDir := entryOrder([]string{"build", "src", ".GIT", "node_modules", "docs"}, []string{"a.txt", "b.txt"})
	want := []string{".GIT", "src", "docs", "build", "node_modules", "a.txt", "b.txt"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Errorf("order %v, want %v", order, want)
	}
	for i, d := range isDir {
		if d != (i < 5) {
			t.Errorf("%s: folder %v", order[i], d)
		}
	}
}

// TestHoldEntryListing (any user): a listing read across many batches and
// up to the cap of 4,096 entries. 4,095 files with long names (several
// batches) and a subfolder listed after them: the subfolder, the 4,096th
// entry, is held. One more file before it: the subfolder is the 4,097th,
// not read, and the first file is held instead.
func TestHoldEntryListing(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	dir := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, dir)
	pad := strings.Repeat("p", 60)
	name := func(i int) string { return fmt.Sprintf("f%04d-%s.txt", i, pad) }
	for i := 0; i < entryScanLimit-1; i++ {
		f, err := os.Create(filepath.Join(dir, name(i)))
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	mustMkdir(t, filepath.Join(dir, "zz"))
	hold := func() (string, string) {
		h, _, _, err := holdFolder(dir, tok)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(h)
		l, err := listEntries(h, entryScanLimit, entryLinkLimit, entryReadLimit)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("listed %d folders, %d files and %d links, ended %v", len(l.dirs), len(l.files), l.links, l.ended)
		e, none, _, err := holdEntry(h, tok, true)
		if err != nil || e == nil {
			t.Fatalf("none held: %q, %v", none, err)
		}
		defer windows.CloseHandle(e.h)
		return e.id, none
	}
	if id, _ := hold(); id != mustID(t, filepath.Join(dir, "zz")) {
		t.Errorf("4,096 entries: held %s, want the subfolder", id)
	}
	mustWrite(t, filepath.Join(dir, name(entryScanLimit-1)))
	if id, _ := hold(); id != mustID(t, filepath.Join(dir, name(0))) {
		t.Errorf("4,097 entries: held %s, want the first file", id)
	}
}

// TestHoldEntryLinksFirst (any user): reparse points do not count toward
// the 4,096 candidates. 4,096 junctions listed before a file: the file is
// held. With the whole read bounded lower (entryReadLimit), junctions
// that fill the bound before a file leave no ordinary entry seen, so a
// junction is held (0.1.8), and the listing is said not to have ended;
// so too with junctions only, at the bound and below it (read to the
// end).
func TestHoldEntryLinksFirst(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	links := func(dir string, n int) {
		for i := 0; i < n; i++ {
			p := filepath.Join(dir, fmt.Sprintf("j%04d", i))
			mustMkdir(t, p)
			if err := setJunction(p, os.TempDir(), windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE); err != nil {
				t.Fatal(err)
			}
		}
	}
	hold := func(dir string) (*heldEntry, string, bool) {
		h, _, _, err := holdFolder(dir, tok)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(h)
		e, none, ended, err := holdEntry(h, tok, true)
		if err != nil {
			t.Fatal(err)
		}
		if e != nil {
			windows.CloseHandle(e.h)
		}
		return e, none, ended
	}

	dir := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, dir)
	links(dir, entryScanLimit)
	mustWrite(t, filepath.Join(dir, "z.txt"))
	if e, none, ended := hold(dir); e == nil || e.id != mustID(t, filepath.Join(dir, "z.txt")) || !ended {
		t.Errorf("4,096 junctions, then a file: %v, %q, ended %v; want the file held", e, none, ended)
	}

	saved := entryReadLimit
	defer func() { entryReadLimit = saved }()
	entryReadLimit = 100
	bounded := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, bounded)
	links(bounded, 100)
	mustWrite(t, filepath.Join(bounded, "z.txt"))
	if e, none, ended := hold(bounded); e == nil || !e.link || ended {
		t.Errorf("100 junctions at a bound of 100, then a file: %v, %q, ended %v; want a junction held, not ended", e, none, ended)
	}
	if err := os.Remove(filepath.Join(bounded, "z.txt")); err != nil {
		t.Fatal(err)
	}
	if e, none, ended := hold(bounded); e == nil || !e.link || ended {
		t.Errorf("100 junctions only, at a bound of 100: %v, %q, ended %v; want a junction held, not ended", e, none, ended)
	}
	few := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, few)
	links(few, 99)
	if e, none, ended := hold(few); e == nil || !e.link || !ended {
		t.Errorf("99 junctions only, at a bound of 100: %v, %q, ended %v; want a junction held, ended", e, none, ended)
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

// TestCwdDeadlineAsThisUser (any user): the decision at the limit of the
// check after the resume. A result the worker finished after the deadline
// is refused even when it is ready together with the limit at the
// decision; one finished before the deadline is taken even when the
// decision is late.
func TestCwdDeadlineAsThisUser(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cwdCheckDone, cwdBeforeDecide, cwdBeforeSend = nil, nil, nil })
	for _, c := range []struct {
		name             string
		late, exit, send bool
	}{
		{"finished late true", true, false, false},
		{"finished late false", false, false, false},
		{"an exit finished late", true, true, false},
		{"finished in time, handed over late", true, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(longTempDir(t), "cwd")
			mustMkdir(t, dir)
			var extra map[string]string
			if c.exit {
				extra = map[string]string{exitEnv: "1"}
			}
			proc, th, job, rep := startHolding(t, tok, self, dir, extra)
			if _, err := beforeResume(t, proc, rep); err != nil {
				t.Fatalf("the check before the resume: %v", err)
			}
			cwdCheckDone, cwdBeforeDecide, cwdBeforeSend = nil, nil, nil
			switch {
			case c.send:
				// The result is stamped in time; only its handoff is
				// delayed, past the limit, which the decision is not.
				cwdBeforeSend = func() { time.Sleep(CwdCheckLimit + 300*time.Millisecond) }
			case c.late:
				cwdCheckDone = func() { time.Sleep(CwdCheckLimit + 100*time.Millisecond) }
				cwdBeforeDecide = func() { time.Sleep(CwdCheckLimit + 400*time.Millisecond) }
			default:
				cwdBeforeDecide = func() { time.Sleep(CwdCheckLimit + 400*time.Millisecond) }
			}
			if n, err := windows.ResumeThread(th); err != nil || n != 1 {
				t.Fatalf("ResumeThread: %d, %v", n, err)
			}
			if c.exit {
				// The child has exited before the check starts, so the
				// worker's (late) error is ErrProgramExited.
				if ev, err := windows.WaitForSingleObject(proc, 10000); err != nil || ev != windows.WAIT_OBJECT_0 {
					t.Fatalf("the child did not exit: %d, %v", ev, err)
				}
			} else {
				// The child's loader has set its folder before the check
				// starts, so the worker's time is its own, not the child's
				// start.
				for end := time.Now().Add(10 * time.Second); ; {
					if h, err := curDirHandle(proc); err == nil && h != 0 {
						break
					}
					if time.Now().After(end) {
						t.Fatal("the child's working-folder slot was not set within 10 s")
					}
					time.Sleep(time.Millisecond)
				}
			}
			err := afterResume(t, proc, job, rep)
			cwdCheckDone, cwdBeforeDecide, cwdBeforeSend = nil, nil, nil
			t.Logf("the check: %v", err)
			if c.late {
				if !errors.Is(err, ErrCwdCheckLimit) || errors.Is(err, ErrProgramExited) || strings.Contains(err.Error(), "%!") {
					t.Errorf("the check: %v; want only the limit to match", err)
				}
				if c.exit && !strings.Contains(err.Error(), ErrProgramExited.Error()) {
					t.Errorf("the check: %v; want the worker's late error said", err)
				}
				if ev, err := windows.WaitForSingleObject(proc, 5000); err != nil || ev != windows.WAIT_OBJECT_0 {
					t.Errorf("the job was not ended: %d, %v", ev, err)
				}
			} else if err != nil {
				t.Errorf("the check: %v; want it passed", err)
			}
		})
	}
}

// TestCwdEntryHardLink (any user): a held file with a second name
// outside the folder (a hard link, made before or after the name in the
// folder) passes the check before the resume, which requires the entry's
// final path to be in the folder, and names the entry by its name in the
// folder. While held, the name in the folder cannot be deleted.
func TestCwdEntryHardLink(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, outsideFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("outside name first %v", outsideFirst), func(t *testing.T) {
			root := longTempDir(t)
			dir, outside := filepath.Join(root, "cwd"), filepath.Join(root, "a-outside")
			mustMkdir(t, dir)
			mustMkdir(t, outside)
			in, out := filepath.Join(dir, "f.txt"), filepath.Join(outside, "f.txt")
			first, second := in, out
			if outsideFirst {
				first, second = out, in
			}
			mustWrite(t, first)
			if err := os.Link(first, second); err != nil {
				t.Fatal(err)
			}
			proc, _, _, rep := startHolding(t, tok, self, dir, nil)
			if rep.CwdEntryID != mustID(t, in) {
				t.Fatalf("held %q (none %q), want f.txt", rep.CwdEntryID, rep.CwdEntryNone)
			}
			for h, want := range map[uint64]uint32{rep.CwdHandle: ProgramFolderRights, rep.CwdEntryHandle: EntryFileRights} {
				if got, err := grantedAccess(proc, windows.Handle(h)); err != nil || got != want {
					t.Errorf("the handle %#x in the program holds %#x (%v), want %#x", h, got, err, want)
				}
			}
			held, err := beforeResume(t, proc, rep)
			if err != nil {
				t.Fatalf("the check before the resume: %v", err)
			}
			if held.EntryName() != "f.txt" {
				t.Errorf("the held entry's name %q, want f.txt", held.EntryName())
			}
			// The name in the folder, the one held, cannot be deleted, so
			// the folder stays non-empty; the other name can (measured:
			// NTFS checks delete sharing on the name opened).
			if err := os.Remove(in); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
				t.Errorf("deleting the held name while held: %v, want a sharing violation", err)
			}
			if err := os.Remove(out); err != nil {
				t.Errorf("deleting the other name while held: %v", err)
			}
			if _, err := os.Stat(in); err != nil {
				t.Errorf("the held name after the other's delete: %v", err)
			}
		})
	}
}

// TestCwdVolumeRoot (any user): a working folder that is a volume root
// (the temporary folder's drive, as `C:\`). Its final path ends in the
// separator; the entry held in it passes the check before the resume,
// whose parent compare takes the root's path without the separator.
func TestCwdVolumeRoot(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.VolumeName(longTempDir(t)) + `\`
	proc, _, _, rep := startHolding(t, tok, self, root, nil)
	t.Logf("root %s: final %s, entry %q %q, none %q", root, rep.CwdFinal, rep.CwdEntryID, rep.CwdEntryKind, rep.CwdEntryNone)
	if rep.CwdFinal != root {
		t.Errorf("the root's final path %q, want %q", rep.CwdFinal, root)
	}
	if rep.CwdEntryID == "" {
		t.Fatalf("no entry held in the root: %q", rep.CwdEntryNone)
	}
	// isVolumeRoot, which lets an empty first listing read as empty: the
	// root is one, a folder under it is not.
	for _, c := range []struct {
		path string
		want bool
	}{{root, true}, {longTempDir(t), false}} {
		h, _, _, err := holdFolder(c.path, tok)
		if err != nil {
			t.Fatal(err)
		}
		got, err := isVolumeRoot(h)
		windows.CloseHandle(h)
		if err != nil || got != c.want {
			t.Errorf("isVolumeRoot(%s) = %v, %v; want %v", c.path, got, err, c.want)
		}
	}
	if _, err := beforeResume(t, proc, rep); err != nil {
		t.Errorf("the check before the resume: %v", err)
	}
}

// TestHoldEntryAccessCheck (any user): an entry this user may open but
// the program's token is denied by the AccessCheck (a token restricted to
// the RESTRICTED SID, which the entry does not grant) is passed over for
// the next; an AccessCheck that fails rather than answers refuses the
// run (errEntryAccessCheck, "an access list"), denied or not.
func TestHoldEntryAccessCheck(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE|windows.TOKEN_ASSIGN_PRIMARY, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := u.User.Sid.String()
	restricted := restrictedTo(t, tok, "S-1-5-12")
	dir := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, dir)
	if err := setObjectListByPath(dir, fmt.Sprintf("D:P(A;OICI;FA;;;%s)(A;OICI;FA;;;RC)", me)); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "a.txt")) // this user only: denied to the program
	if err := setObjectListByPath(filepath.Join(dir, "a.txt"), fmt.Sprintf("D:P(A;;FA;;;%s)", me)); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "b.txt")) // inherits this user and RESTRICTED
	h, _, _, err := holdFolder(dir, tok)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	e, none, _, err := holdEntry(h, restricted, true)
	if err != nil || e == nil {
		t.Fatalf("none held: %q, %v", none, err)
	}
	windows.CloseHandle(e.h)
	if e.id != mustID(t, filepath.Join(dir, "b.txt")) {
		t.Errorf("held %s, want b.txt (a.txt denied by the check)", e.id)
	}
	// The denied entry alone: passed over, none held, denied, no error.
	if err := os.Remove(filepath.Join(dir, "b.txt")); err != nil {
		t.Fatal(err)
	}
	if e, none, _, err := holdEntry(h, restricted, true); err != nil || e != nil || none != NoEntryDenied {
		t.Errorf("only a denied entry: %v, %q, %v; want %q", e, none, err, NoEntryDenied)
	}
	// A failing check refuses.
	saved := entryAccess
	defer func() { entryAccess = saved }()
	entryAccess = func(windows.Handle, windows.Token) (uint32, error) { return 0, errors.New("a test fault") }
	if e, _, _, err := holdEntry(h, tok, true); e != nil || !errors.Is(err, errEntryAccessCheck) || errors.Is(err, errEntryList) {
		t.Errorf("a failing AccessCheck: %v, %v; want %v", e, err, errEntryAccessCheck)
	}
}

// restrictedTo makes a restricted copy of tok whose restricting SID list
// is the one SID sid.
func restrictedTo(t *testing.T, tok windows.Token, sid string) windows.Token {
	t.Helper()
	s, err := windows.StringToSid(sid)
	if err != nil {
		t.Fatal(err)
	}
	sa := windows.SIDAndAttributes{Sid: s}
	var out windows.Token
	if r, _, e := procCreateRestrictedToken.Call(uintptr(tok), 0, 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&out))); r == 0 {
		t.Fatalf("CreateRestrictedToken: %v", e)
	}
	t.Cleanup(func() { out.Close() })
	return out
}

// TestTryEntryReparse (any user): a reparse point is refused through the
// entry's own handle, even when it is named directly (not through a
// listing that marks it).
func TestTryEntryReparse(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	dir := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, filepath.Join(dir, "j"))
	if err := setJunction(filepath.Join(dir, "j"), os.TempDir(), windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE); err != nil {
		t.Fatal(err)
	}
	h, _, _, err := holdFolder(dir, tok)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if e, inUse, err := tryEntry(h, tok, "j", EntryFolderRights, windows.FILE_DIRECTORY_FILE); e != nil || inUse || err != nil {
		t.Errorf("the junction tried by its name: %v, %v, %v; want passed over", e, inUse, err)
	}
}

// TestHoldEntryAllBusyAtCap (any user): 4,096 entries, every one open for
// delete by another handle, and a free one listed after them: the free
// one is past the entries examined, so the run is refused as busy.
func TestHoldEntryAllBusyAtCap(t *testing.T) {
	if testing.Short() {
		t.Skip("-short: 4,096 files")
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	dir := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, dir)
	var open []windows.Handle
	defer func() {
		for _, h := range open {
			windows.CloseHandle(h)
		}
	}()
	for i := 0; i < entryScanLimit; i++ {
		p := filepath.Join(dir, fmt.Sprintf("f%04d.txt", i))
		mustWrite(t, p)
		open = append(open, openForDelete(t, p))
	}
	mustWrite(t, filepath.Join(dir, "z.txt"))
	h, _, _, err := holdFolder(dir, tok)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if e, none, _, err := holdEntry(h, tok, true); e != nil || err != nil || none != NoEntryBusy {
		t.Errorf("4,096 busy entries and a free one after: %v, %q, %v; want %q", e, none, err, NoEntryBusy)
	}
}

// TestBecameLinkOtherTag (any user): a folder given a reparse point whose
// tag is not a name surrogate (a third-party tag, with a GUID) reads as
// no link, with its tag.
func TestBecameLinkOtherTag(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	dir := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, dir)
	h, _, _, err := holdFolder(dir, tok)
	if err != nil {
		t.Fatal(err)
	}
	held := &HeldCwd{h: h}
	defer held.Close()
	const tag = 0x00000123 // not Microsoft's, not a name surrogate
	if err := setGUIDReparse(dir, tag); err != nil {
		t.Fatal(err)
	}
	defer deleteGUIDReparse(dir, tag)
	if link, got, err := held.BecameLink(); err != nil || link || got != tag {
		t.Errorf("BecameLink: %v, %#x, %v; want no link, tag %#x", link, got, err, tag)
	}
}

// setGUIDReparse and deleteGUIDReparse set and remove a third-party
// reparse point (REPARSE_GUID_DATA_BUFFER, no data) on dir.
func setGUIDReparse(dir string, tag uint32) error {
	return guidReparse(dir, tag, 0x900a4) // FSCTL_SET_REPARSE_POINT
}

func deleteGUIDReparse(dir string, tag uint32) error {
	return guidReparse(dir, tag, 0x900ac) // FSCTL_DELETE_REPARSE_POINT
}

func guidReparse(dir string, tag, code uint32) error {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(dir), windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	// Tag (4), ReparseDataLength (2), Reserved (2), ReparseGuid (16).
	buf := make([]byte, 24)
	*(*uint32)(unsafe.Pointer(&buf[0])) = tag
	copy(buf[8:], []byte{0x5a, 0x1d, 0x8e, 0x3c, 0x11, 0x22, 0x4f, 0x4b, 0x9b, 0x77, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06})
	var n uint32
	return windows.DeviceIoControl(h, code, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
}

// TestCwdJobEndFails (any user): when the check after the resume fails
// and ending the job fails too (a job handle without the right to end
// it), the error says both, and the run is refused.
func TestCwdJobEndFails(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, filepath.Join(dir, "sub"))
	proc, th, job, rep := startHolding(t, tok, self, dir, map[string]string{chdirEnv: "sub"})
	if _, err := beforeResume(t, proc, rep); err != nil {
		t.Fatalf("the check before the resume: %v", err)
	}
	var weak windows.Handle
	if err := windows.DuplicateHandle(windows.CurrentProcess(), job, windows.CurrentProcess(), &weak, 0x0004 /* JOB_OBJECT_QUERY */, false, 0); err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(weak)
	ready := make(chan struct{})
	go func() {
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
	err = afterResume(t, proc, weak, rep)
	t.Logf("the check: %v", err)
	if err == nil || !strings.Contains(err.Error(), "not the folder held") || !errors.Is(err, ErrJobNotEnded) {
		t.Errorf("the check: %v; want the mismatch and ErrJobNotEnded", err)
	}
	_ = windows.TerminateJobObject(job, 1)

	// The limit path: a child never resumed sets no handle, so the check
	// reaches its limit, and ending the job fails there too.
	dir2 := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, dir2)
	proc2, _, job2, rep2 := startHolding(t, tok, self, dir2, nil)
	if _, err := beforeResume(t, proc2, rep2); err != nil {
		t.Fatalf("the check before the resume: %v", err)
	}
	var weak2 windows.Handle
	if err := windows.DuplicateHandle(windows.CurrentProcess(), job2, windows.CurrentProcess(), &weak2, 0x0004 /* JOB_OBJECT_QUERY */, false, 0); err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(weak2)
	err = afterResume(t, proc2, weak2, rep2)
	t.Logf("the check at the limit: %v", err)
	if !errors.Is(err, ErrCwdCheckLimit) || !errors.Is(err, ErrJobNotEnded) {
		t.Errorf("the check at the limit: %v; want ErrCwdCheckLimit and ErrJobNotEnded", err)
	}
	_ = windows.TerminateJobObject(job2, 1)
}

// TestCwdReasonListability (any user): the check before the resume
// requires the reason none is held to agree with the report's
// listability: "not listable" only for a folder that is not, the other
// reasons only for one that is; "empty" only for a listing read to its
// end; "only reparse points" (0.1.8), busy and denied never.
func TestCwdReasonListability(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, dir)
	proc, _, _, rep := startHolding(t, tok, self, dir, nil)
	if rep.CwdEntryNone != NoEntryEmpty || !rep.CwdListable || !rep.CwdListEnded {
		t.Fatalf("the report: none %q, listable %v, ended %v", rep.CwdEntryNone, rep.CwdListable, rep.CwdListEnded)
	}
	for _, c := range []struct {
		none            string
		listable, ended bool
		pass            bool
	}{
		{NoEntryEmpty, true, true, true},
		{NoEntryEmpty, true, false, false},
		{NoEntryEmpty, false, true, false},
		{NoEntryNotListable, false, false, true},
		{NoEntryNotListable, true, false, false},
		{"none held: the folder holds only reparse points", false, true, false}, // the reason before 0.1.8
		{"none held: the folder holds only reparse points", true, true, false},
		{"none held: the folder holds only reparse points", true, false, false},
		{"none held: no entry could be held", true, true, false}, // the reason before GC #24385
		{NoEntryBusy, true, true, false},
		{NoEntryDenied, true, true, false},
		{NoEntryDenied, false, false, false},
	} {
		r := *rep
		r.CwdEntryNone, r.CwdListable, r.CwdListEnded = c.none, c.listable, c.ended
		held, err := CwdBeforeResume(proc, &r)
		if held != nil {
			_ = held.Close()
		}
		if (err == nil) != c.pass {
			t.Errorf("%q, listable %v, ended %v: %v; want passed %v", c.none, c.listable, c.ended, err, c.pass)
		}
	}
}

// TestHoldLinkRules (any user): which links are held when a folder holds
// only reparse points (0.1.8). Links of an unmeasured class listed first
// are passed over for a junction; on another file system (its name read
// through the held folder, not "NTFS") no link is held, "not openable";
// only the first entryLinkLimit links of a measured class are tried, so
// denied ones filling it refuse even with a holdable one after them.
func TestHoldLinkRules(t *testing.T) {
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
	// The links lead to an empty folder of the test's own.
	target := filepath.Join(longTempDir(t), "target")
	mustMkdir(t, target)
	junction := func(p string) {
		mustMkdir(t, p)
		if err := setJunction(p, target, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE); err != nil {
			t.Fatal(err)
		}
	}
	hold := func(dir string) (*heldEntry, string) {
		h, _, _, err := holdFolder(dir, tok)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(h)
		e, none, _, err := holdEntry(h, tok, true)
		if err != nil {
			t.Fatal(err)
		}
		if e != nil {
			windows.CloseHandle(e.h)
		}
		return e, none
	}

	dir := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, dir)
	for _, n := range []string{"a", "b"} {
		mustMkdir(t, filepath.Join(dir, n))
		if err := setGUIDReparse(filepath.Join(dir, n), 0x00001234); err != nil {
			t.Fatal(err)
		}
	}
	junction(filepath.Join(dir, "c"))
	if e, none := hold(dir); e == nil || e.id != mustLinkID(t, filepath.Join(dir, "c")) || !e.link {
		t.Errorf("unmeasured links, then a junction: %v, %q; want the junction held", e, none)
	}

	saved := volumeFS
	volumeFS = func(windows.Handle) (string, error) { return "ReFS", nil }
	e, none := hold(dir)
	volumeFS = func(windows.Handle) (string, error) { return "", errors.New("a test fault") }
	e2, none2 := hold(dir)
	volumeFS = saved
	if e != nil || none != NoEntryDenied || e2 != nil || none2 != NoEntryDenied {
		t.Errorf("a junction on ReFS: %v, %q; with the file system unread: %v, %q; want none, %q", e, none, e2, none2, NoEntryDenied)
	}

	savedLimit := entryLinkLimit
	defer func() { entryLinkLimit = savedLimit }()
	entryLinkLimit = 3
	bound := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, bound)
	for _, n := range []string{"a", "b", "c"} {
		junction(filepath.Join(bound, n))
		if err := setLinkListByPath(filepath.Join(bound, n), fmt.Sprintf("D:P(A;;0x120000;;;%s)", me)); err != nil {
			t.Fatal(err)
		}
	}
	junction(filepath.Join(bound, "d"))
	if e, none := hold(bound); e != nil || none != NoEntryDenied {
		t.Errorf("3 denied junctions at a bound of 3, then a holdable one: %v, %q; want none, %q", e, none, NoEntryDenied)
	}
	entryLinkLimit = 4
	if e, none := hold(bound); e == nil || e.id != mustLinkID(t, filepath.Join(bound, "d")) {
		t.Errorf("the same at a bound of 4: %v, %q; want d held", e, none)
	}
	// Links of an unmeasured class do not count toward the bound: two
	// listed first, at a bound of 1, still leave the junction held.
	entryLinkLimit = 1
	if e, none := hold(dir); e == nil || e.id != mustLinkID(t, filepath.Join(dir, "c")) {
		t.Errorf("unmeasured links, then a junction, at a bound of 1: %v, %q; want the junction held", e, none)
	}
}

// TestCwdLinkCheck (any user): the check before the resume for a held
// link (0.1.8). An unchanged link passes, with kind "link" and the
// program's copy holding FILE_READ_ATTRIBUTES|SYNCHRONIZE only; retargeted
// (the same class) it passes; its reparse point removed (an ordinary
// entry now, the same file id) or made a link of an unmeasured class, it
// is refused as no longer a link of a measured class; on a file system
// the service reads as other than "NTFS", or cannot read, as not on NTFS.
func TestCwdLinkCheck(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The links lead to empty folders of the test's own.
	target, other := filepath.Join(longTempDir(t), "target"), filepath.Join(longTempDir(t), "other")
	mustMkdir(t, target)
	mustMkdir(t, other)
	for _, c := range []struct {
		name   string
		change func(link string) error
		fs     string // the file system's name the service reads; "" a failed read
		refuse string // the refusal's cause, or "" for passed
	}{
		{"unchanged", func(string) error { return nil }, "NTFS", ""},
		{"retargeted", func(l string) error {
			return setJunction(l, other, windows.FILE_WRITE_DATA|windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE)
		}, "NTFS", ""},
		{"its reparse point removed", func(l string) error { return deleteMSReparse(l, windows.IO_REPARSE_TAG_MOUNT_POINT) }, "NTFS", "no longer a link of a measured class"},
		{"of an unmeasured class", func(l string) error {
			if err := deleteMSReparse(l, windows.IO_REPARSE_TAG_MOUNT_POINT); err != nil {
				return err
			}
			return setGUIDReparse(l, 0x00001234)
		}, "NTFS", "no longer a link of a measured class"},
		{"not on NTFS", func(string) error { return nil }, "ReFS", "not on NTFS"},
		{"the file system unread", func(string) error { return nil }, "", "not on NTFS"},
		{"a wider copy", func(string) error { return nil }, "NTFS", "rights beyond"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(longTempDir(t), "cwd")
			mustMkdir(t, dir)
			link := filepath.Join(dir, "l")
			mustMkdir(t, link)
			if err := setJunction(link, target, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE); err != nil {
				t.Fatal(err)
			}
			id := mustLinkID(t, link)
			proc, _, job, rep := startHolding(t, tok, self, dir, nil)
			// Before the folders' removal: the program ended (its copy of
			// the link closed), then the link removed as itself.
			t.Cleanup(func() {
				_ = windows.TerminateJobObject(job, 1)
				if ev, err := windows.WaitForSingleObject(proc, 10_000); ev != windows.WAIT_OBJECT_0 {
					t.Errorf("the program did not end: %d, %v", ev, err)
				}
				if err := os.Remove(link); err != nil {
					t.Errorf("removing the link: %v", err)
				}
			})
			if rep.CwdEntryKind != EntryLink || rep.CwdEntryID != id {
				t.Fatalf("the report: kind %q, id %s; want %q, %s", rep.CwdEntryKind, rep.CwdEntryID, EntryLink, id)
			}
			if got, err := grantedAccess(proc, windows.Handle(rep.CwdEntryHandle)); err != nil || got != EntryLinkRights {
				t.Errorf("the program's copy: %#x, %v; want %#x", got, err, EntryLinkRights)
			}
			if err := c.change(link); err != nil {
				t.Fatalf("the change: %v", err)
			}
			if c.name == "a wider copy" {
				// The report names a copy of the link put into the program
				// with READ_CONTROL beside the copy's rights.
				lh, err := windows.CreateFile(windows.StringToUTF16Ptr(link), EntryLinkRights|windows.READ_CONTROL,
					windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
					windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
				if err != nil {
					t.Fatal(err)
				}
				var wide windows.Handle
				err = windows.DuplicateHandle(windows.CurrentProcess(), lh, proc, &wide, 0, false, windows.DUPLICATE_SAME_ACCESS|windows.DUPLICATE_CLOSE_SOURCE)
				if err != nil {
					t.Fatal(err)
				}
				rep.CwdEntryHandle = uint64(wide)
			}
			if c.name == "its reparse point removed" && mustLinkID(t, link) != id {
				t.Fatal("the entry's id changed with its reparse point removed")
			}
			saved := volumeFS
			volumeFS = func(windows.Handle) (string, error) {
				if c.fs == "" {
					return "", errors.New("a test fault")
				}
				return c.fs, nil
			}
			held, err := CwdBeforeResume(proc, rep)
			volumeFS = saved
			if held != nil {
				if held.entryName != "l" {
					t.Errorf("the entry's name: %q", held.entryName)
				}
				_ = held.Close()
			}
			if c.refuse == "" && err != nil || c.refuse != "" && (err == nil || !strings.Contains(err.Error(), c.refuse)) {
				t.Errorf("CwdBeforeResume: %v; want refused for %q (\"\" passed)", err, c.refuse)
			}
		})
	}
}

// deleteMSReparse removes the reparse point of a Microsoft tag (a
// REPARSE_DATA_BUFFER header only) from p.
func deleteMSReparse(p string, tag uint32) error {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(p), windows.FILE_WRITE_DATA|windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	buf := make([]byte, 8)
	*(*uint32)(unsafe.Pointer(&buf[0])) = tag
	var n uint32
	return windows.DeviceIoControl(h, 0x900ac /* FSCTL_DELETE_REPARSE_POINT */, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
}

// TestTryLink (any user): tryLink on names the listing gave as links of a
// measured class. A link the launcher can open but the program's token
// is not granted the copy's rights on is passed over as denied; a name
// changed after the listing (made ordinary, given an unmeasured tag, or
// removed) is passed over, not held; a link opened without sharing by
// another is busy. holdLink over such a listing refuses as denied, or
// busy.
func TestTryLink(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	// The links lead to an empty folder of the test's own.
	target := filepath.Join(longTempDir(t), "target")
	mustMkdir(t, target)
	dir := filepath.Join(longTempDir(t), "cwd")
	mustMkdir(t, dir)
	for _, n := range []string{"held", "ordinary", "unmeasured", "busy"} {
		mustMkdir(t, filepath.Join(dir, n))
		if err := setJunction(filepath.Join(dir, n), target, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE); err != nil {
			t.Fatal(err)
		}
	}
	h, _, _, err := holdFolder(dir, tok)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)

	// Held: the program's token is granted the copy's rights.
	e, inUse, err := tryLink(h, tok, "held")
	if e == nil || inUse || err != nil || !e.link || e.rights != EntryLinkRights {
		t.Fatalf("a link: %+v, %v, %v; want held as a link", e, inUse, err)
	}
	windows.CloseHandle(e.h)

	// Denied to the program alone: a token restricted to the anonymous
	// SID, which the link's list does not name. The launcher's own open
	// of the same link succeeds.
	program := restrictedTo(t, tok, "S-1-5-7")
	lh, err := relativeOpen(h, "held", LinkHoldRights, folderHoldShare, 0)
	if err != nil {
		t.Fatalf("the launcher's open: %v", err)
	}
	windows.CloseHandle(lh)
	if e, inUse, err := tryLink(h, program, "held"); e != nil || inUse || err != nil {
		t.Errorf("a link the program's token is not granted: %v, %v, %v; want passed over", e, inUse, err)
	}
	if e, none, err := holdLink(h, program, listing{linkDirs: []string{"held"}}); e != nil || none != NoEntryDenied || err != nil {
		t.Errorf("holdLink, the program not granted: %v, %q, %v; want %q", e, none, err, NoEntryDenied)
	}

	// Changed after the listing.
	if err := deleteMSReparse(filepath.Join(dir, "ordinary"), windows.IO_REPARSE_TAG_MOUNT_POINT); err != nil {
		t.Fatal(err)
	}
	if err := deleteMSReparse(filepath.Join(dir, "unmeasured"), windows.IO_REPARSE_TAG_MOUNT_POINT); err != nil {
		t.Fatal(err)
	}
	if err := setGUIDReparse(filepath.Join(dir, "unmeasured"), 0x00001234); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"ordinary", "unmeasured", "gone"} {
		if e, inUse, err := tryLink(h, tok, n); e != nil || inUse || err != nil {
			t.Errorf("%s since the listing: %v, %v, %v; want passed over", n, e, inUse, err)
		}
	}
	if e, none, err := holdLink(h, tok, listing{linkDirs: []string{"ordinary", "unmeasured", "gone"}}); e != nil || none != NoEntryDenied || err != nil {
		t.Errorf("holdLink, every name changed: %v, %q, %v; want %q", e, none, err, NoEntryDenied)
	}

	// Busy: opened by another without sharing.
	other := openForDelete(t, filepath.Join(dir, "busy"))
	defer windows.CloseHandle(other)
	if e, inUse, err := tryLink(h, tok, "busy"); e != nil || !inUse || err != nil {
		t.Errorf("a busy link: %v, %v, %v; want busy", e, inUse, err)
	}
	if e, none, err := holdLink(h, tok, listing{linkDirs: []string{"busy", "gone"}}); e != nil || none != NoEntryBusy || err != nil {
		t.Errorf("holdLink, busy and gone: %v, %q, %v; want %q", e, none, err, NoEntryBusy)
	}
}
