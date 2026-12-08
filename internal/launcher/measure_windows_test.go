//go:build windows

package launcher

// (measurement branch, not for merge) M1 and M2 of GC #24152, for the
// owner's decision b on #24113: can the working folder be kept from
// becoming a junction (prevention), not only caught (detection)? Every
// result is a MEASURE line; nothing here fails but the set-up. The
// attacker is this elevated administrator: a superset of the other slot's
// run and of a user with delete rights on the folder's children, since
// the sharing checks apply whatever the identity.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const measureRuns = 30

// TestMeasureM1: an entry inside the folder held like the folder. With the
// program running (1.5 s), an administrator races, through the whole run:
// deleting, renaming and POSIX-deleting the entry, a junction (mount
// point) and a symbolic-link reparse point on the folder, and a rename of
// the folder. Variants: control (an entry, not held), m1 (an existing
// entry held), m1p (a file the launcher planted in the empty folder, held).
// Counted per run: whether each attempt succeeded at least once, during
// the run (the program still running after the attempt) or at or after
// its exit.
func TestMeasureM1(t *testing.T) {
	w := newWorld(t)
	enablePrivilege(t, "SeCreateSymbolicLinkPrivilege")
	for _, v := range []string{"control", "m1", "m1p"} {
		if testing.Short() {
			break
		}
		counts := map[string]int{}
		errs := map[string]map[string]int{}
		var sample string
		for i := 0; i < measureRuns; i++ {
			dir := filepath.Join(w.root, "m1-"+randHex(t, 4))
			w.mkdir(dir, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;%s)", w.logon))
			entry := filepath.Join(dir, "entry.txt")
			variant := v
			if v == "control" {
				variant = "a"
			}
			if v == "m1p" {
				entry = filepath.Join(dir, ".vettid-hold")
			} else {
				w.mkfile(entry, fmt.Sprintf("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;%s)", w.logon))
			}
			l := w.start(runOpts{cwd: dir, extraEnv: map[string]string{
				"VETTID_MEASURE_VARIANT": variant, "VETTID_MEASURE_ENTRY": entry,
				"VETTID_MEASURE_PROGRAM": "sleep", "VETTID_MEASURE_SLEEP_MS": "3000"}})
			if l.final.PID == 0 {
				counts["no program: "+l.final.Failed()]++
				continue
			}
			if sample == "" {
				sample = l.final.Measure
			}
			proc := resumeProgram(t, l)
			resumed := time.Now()
			done := map[string]bool{}
			attempts := []struct {
				kind string
				do   func() error
			}{
				{"entry delete", func() error { return os.Remove(entry) }},
				{"entry rename", func() error { return os.Rename(entry, entry+".moved") }},
				{"entry POSIX delete", func() error { return posixDelete(entry) }},
				{"junction on the folder", func() error {
					return setJunction(dir, w.writable, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE)
				}},
				{"symlink reparse on the folder", func() error { return setSymlinkReparse(dir, w.writable) }},
				{"folder rename", func() error { return os.Rename(dir, dir+"-moved") }},
			}
			for !exitedNow(proc) {
				for _, a := range attempts {
					if done[a.kind] {
						continue
					}
					if err := a.do(); err == nil {
						// Counted as during the run only within the first 2.5 s
						// after the resume, well before the program's exit at
						// 3 s: an exiting process's handles are closed before it
						// is signalled, so "still running" cannot tell.
						if time.Since(resumed) < 2500*time.Millisecond {
							done[a.kind+" (during the run)"] = true
						} else {
							done[a.kind+" (near or after the program's exit)"] = true
						}
						done[a.kind] = true
					} else {
						if errs[a.kind] == nil {
							errs[a.kind] = map[string]int{}
						}
						errs[a.kind][firstLine(err)]++
					}
				}
			}
			for k := range done {
				if strings.Contains(k, "(") {
					counts[k]++
				}
			}
			windows.CloseHandle(proc)
			if done["junction on the folder"] || done["symlink reparse on the folder"] {
				_ = os.Remove(dir)
			}
		}
		t.Logf("MEASURE [M1] [%s] runs %d; sample %q; succeeded at least once in a run: %v", v, measureRuns, sample, sorted(counts))
		for _, k := range sortedKeys(errs) {
			t.Logf("MEASURE [M1] [%s] refusals of %s: %v", v, k, sorted(errs[k]))
		}
	}
}

// TestMeasureM2: the launcher writes the folder's duplicate into the
// program's CurrentDirectory.Handle with the low bits 3 before it exits;
// the folder is then turned into a junction (to writable/) in place,
// either before the resume (set) or by a racer from just before the
// resume (raced). Where does the program's "." resolve, and a child's
// started with no working folder given? For the native program and a
// 32-bit one (m2: the native slot; m2-32: the 32-bit one, if made before
// the resume); control: nothing written.
func TestMeasureM2(t *testing.T) {
	w := newWorld(t)
	prog32 := filepath.Join(w.bin, "program32.exe")
	cmd := exec.Command("go", "test", "-c", "-o", prog32, ".")
	cmd.Env = append(os.Environ(), "GOARCH=386", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the 32-bit program: %v: %s", err, out)
	}
	target := mustID(t, w.writable)
	for _, c := range []struct{ name, variant, program string }{
		{"native control", "a", ""}, {"native m2", "m2", ""},
		{"32-bit control", "a", prog32}, {"32-bit m2", "m2", prog32}, {"32-bit m2-32", "m2-32", prog32},
	} {
		for _, timing := range []string{"set", "raced"} {
			counts := map[string]int{}
			var sample string
			for i := 0; i < measureRuns; i++ {
				dir := filepath.Join(w.root, "m2-"+randHex(t, 4))
				w.mkdir(dir, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;%s)", w.logon))
				held := mustID(t, dir)
				l := w.start(runOpts{cwd: dir, program: c.program, extraEnv: map[string]string{
					"VETTID_MEASURE_VARIANT": c.variant, "VETTID_MEASURE_PROGRAM": "report"}})
				if l.final.PID == 0 {
					counts["no program: "+l.final.Failed()]++
					continue
				}
				if sample == "" {
					sample = l.final.Measure
				}
				var set bool
				stop := make(chan struct{})
				racerDone := make(chan struct{})
				if timing == "set" {
					set = setJunction(dir, w.writable, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE) == nil
					close(racerDone)
				} else {
					go func() {
						defer close(racerDone)
						for {
							select {
							case <-stop:
								return
							default:
							}
							if setJunction(dir, w.writable, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE) == nil {
								set = true
								return
							}
						}
					}()
				}
				proc := resumeProgram(t, l)
				if ev, err := windows.WaitForSingleObject(proc, 30000); err != nil || ev != windows.WAIT_OBJECT_0 {
					counts["program did not exit"]++
				}
				windows.CloseHandle(proc)
				close(stop)
				<-racerDone
				out, _ := io.ReadAll(io.LimitReader(l.out, 16384))
				var f whereFacts
				if j := strings.Index(string(out), "{"); j < 0 || json.Unmarshal(out[j:], &f) != nil {
					counts["no report"]++
				} else {
					counts["program in "+place(f.CwdID, held, target, f.Err)]++
					if f.Child != nil {
						counts["child in "+place(f.Child.CwdID, held, target, f.Child.Err)]++
					} else {
						counts["child: "+f.ChildErr]++
					}
					if i < 2 {
						t.Logf("MEASURE [M2] [%s] [%s] run %d: junction set %v; program %+v; child %+v", c.name, timing, i, set, f, f.Child)
					}
				}
				if set {
					counts["junction set"]++
					_ = os.Remove(dir)
				}
			}
			t.Logf("MEASURE [M2] [%s] [%s] runs %d; launcher %q; %v", c.name, timing, measureRuns, sample, sorted(counts))
		}
	}
}

func place(id, held, target, err string) string {
	switch {
	case err != "":
		return "error: " + err
	case id == held:
		return "the held folder"
	case id == target:
		return "the junction's target"
	}
	return "another folder"
}

// resumeProgram resumes the program as an administrator and returns a
// SYNCHRONIZE handle to it.
func resumeProgram(t *testing.T, l *launch) windows.Handle {
	t.Helper()
	enableDebug(t)
	proc, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, l.final.PID)
	if err != nil {
		t.Fatalf("opening the program: %v", err)
	}
	th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, l.final.TID)
	if err != nil {
		t.Fatalf("opening the thread: %v", err)
	}
	defer windows.CloseHandle(th)
	if n, err := windows.ResumeThread(th); err != nil || n != 1 {
		t.Fatalf("resume: %d, %v", n, err)
	}
	return proc
}

func exitedNow(proc windows.Handle) bool {
	ev, err := windows.WaitForSingleObject(proc, 0)
	return err != nil || ev == windows.WAIT_OBJECT_0
}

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
	le(8, 0, 2)                      // SubstituteNameOffset
	le(10, uint32(2*len(sub)), 2)    // SubstituteNameLength
	le(12, uint32(2*len(sub)), 2)    // PrintNameOffset
	le(14, uint32(2*len(prn)), 2)    // PrintNameLength
	le(16, 0, 4)                     // Flags: absolute
	copy(buf[20:], unsafe.Slice((*byte)(unsafe.Pointer(&path[0])), 2*len(path)))
	var n uint32
	return windows.DeviceIoControl(h, 0x900a4 /* FSCTL_SET_REPARSE_POINT */, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
}

// enablePrivilege enables a privilege of this process's token, if held.
func enablePrivilege(t *testing.T, name string) {
	t.Helper()
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
		t.Fatal(err)
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
	t.Logf("MEASURE enabling %s: %v", name, err)
}

func firstLine(err error) string {
	s := err.Error()
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return s
}

func sorted(m map[string]int) string {
	var parts []string
	for _, k := range sortedKeys(m) {
		parts = append(parts, fmt.Sprintf("%s: %d", k, m[k]))
	}
	return "{" + strings.Join(parts, "; ") + "}"
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

