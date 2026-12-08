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

// TestHoldEntry (any user, this user's token as the program's): the hold
// of an entry. An unlistable folder and an empty one hold none, saying
// why; a folder with a file and a subfolder holds the subfolder (the
// first subfolder before any file), and one with files only holds the
// first file; an entry the token may not open with the entry's rights is
// passed over. While held, the entry cannot be deleted, renamed or
// POSIX-deleted, and the folder cannot become a junction; after the
// close it can be deleted.
// TestHoldEntry (any user): the launcher's choice of entry, and what the
// hold stops. Each case's folder is held as the launcher holds it; once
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
		{"busy entries and a denied one", func(dir string) {
			mustWrite(t, filepath.Join(dir, "a.txt"))
			busy(filepath.Join(dir, "a.txt"))
			mustMkdir(t, filepath.Join(dir, "locked"))
			if err := setObjectListByPath(filepath.Join(dir, "locked"), fmt.Sprintf("D:P(A;;0x120000;;;%s)", me)); err != nil {
				t.Fatal(err)
			}
		}, true, NoEntryUnholdable},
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
		}, true, NoEntryOnlyLinks},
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
			defer windows.CloseHandle(e.h)
			entry := filepath.Join(dir, c.want)
			if id := mustID(t, entry); e.id != id || none != "" {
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
		dirs, files, links, err := listEntries(h, entryScanLimit)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("listed %d folders, %d files and %d links", len(dirs), len(files), links)
		e, none, err := holdEntry(h, tok, true)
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
	t.Cleanup(func() { cwdCheckDone, cwdBeforeDecide = nil, nil })
	for _, late := range []bool{true, false} {
		t.Run(fmt.Sprintf("finished late %v", late), func(t *testing.T) {
			dir := filepath.Join(longTempDir(t), "cwd")
			mustMkdir(t, dir)
			proc, th, job, rep := startHolding(t, tok, self, dir, nil)
			if _, err := beforeResume(t, proc, rep); err != nil {
				t.Fatalf("the check before the resume: %v", err)
			}
			cwdCheckDone = nil
			if late {
				cwdCheckDone = func() { time.Sleep(CwdCheckLimit + 100*time.Millisecond) }
			}
			cwdBeforeDecide = func() { time.Sleep(CwdCheckLimit + 400*time.Millisecond) }
			if n, err := windows.ResumeThread(th); err != nil || n != 1 {
				t.Fatalf("ResumeThread: %d, %v", n, err)
			}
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
			err := afterResume(t, proc, job, rep)
			cwdCheckDone, cwdBeforeDecide = nil, nil
			t.Logf("the check: %v", err)
			if late {
				if err == nil || !strings.Contains(err.Error(), "did not finish within") || strings.Contains(err.Error(), "%!") {
					t.Errorf("the check: %v; want the limit", err)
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
// final path to be in the folder.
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
			if _, err := beforeResume(t, proc, rep); err != nil {
				t.Errorf("the check before the resume: %v", err)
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
	if _, err := beforeResume(t, proc, rep); err != nil {
		t.Errorf("the check before the resume: %v", err)
	}
}
