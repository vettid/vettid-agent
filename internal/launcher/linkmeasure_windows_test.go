//go:build windows && linkmeasure

package launcher

// Measurement (a) of card #24510 (AGENT-SEPARATE-ACCOUNT 0.1.8 §3 (c)):
// does a handle on a link, opened as the link and never followed, hold it?
// Not for merge: it is built only with the linkmeasure tag, which no other
// build uses, and run by its own workflow on windows-2025.
//
// For each class (file symbolic link, folder symbolic link, junction,
// volume mount point), each hold (none, the control; H1: the launcher's
// handle FILE_READ_ATTRIBUTES|SYNCHRONIZE; H2: with FILE_TRAVERSE, or
// FILE_READ_DATA for a file link), each operation and each actor (the
// administrator, the runner, the member), N times: a fresh working folder
// holding only the link, the hold, the operation from another process
// acting as the actor, then the checks after the hold ends (the link
// unchanged, its deletion working again). And for each class but the
// mount point, N times per hold: the hold opens a link whose target is
// missing, and one whose target is open with no sharing.
//
// Nothing here removes a tree with a recursive delete: a mount point of
// the system volume sits in it, and only safeRemove, which never goes
// into a reparse point, removes what it made.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runner"
)

const (
	lmFsctlSetReparse    = 0x000900a4
	lmFsctlGetReparse    = 0x000900a8
	lmFsctlDeleteReparse = 0x000900ac
	lmTagMountPoint      = 0xa0000003
	lmTagSymlink         = 0xa000000c
	lmFileDispositionEx  = 21 // FileDispositionInfoEx
	lmFileRenameEx       = 22 // FileRenameInfoEx
	lmHelperEnv          = "VETTID_LINKMEASURE_HELPER"
)

// The classes, holds, operations and actors measured.
var (
	lmClasses = []string{"file-symlink", "folder-symlink", "junction", "mount-point"}
	lmHolds   = []string{"none", "H1", "H2"}
	// The operations: the four of the plan (delete, rename, move out,
	// the folder made a junction after a delete), each delete and rename
	// also with POSIX semantics, and the link's own target changed or its
	// reparse point removed (recorded, judged in the erratum).
	lmOps    = []string{"delete", "delete-posix", "rename", "rename-posix", "move-out", "folder-junction", "set-target", "delete-reparse"}
	lmActors = []string{"admin", "runner", "member"}
)

// lmJudged are the operations a hold must refuse (the four of the plan,
// with their POSIX forms).
var lmJudged = map[string]bool{"delete": true, "delete-posix": true, "rename": true, "rename-posix": true, "move-out": true, "folder-junction": true}

func TestLinkMeasure(t *testing.T) {
	if os.Getenv(lmHelperEnv) != "" {
		t.Skip("the helper runs TestLinkMeasureHelper only")
	}
	// VETTID_LINKMEASURE_LOCAL=1: a smoke run as this user only, with the
	// classes it can make, to try the probe outside CI. Not a measurement.
	local := os.Getenv("VETTID_LINKMEASURE_LOCAL") == "1"
	if !local {
		requireElevated(t)
	}
	n := 30
	if s := os.Getenv("VETTID_LINKMEASURE_N"); s != "" {
		n, _ = strconv.Atoi(s)
	}
	base := filepath.Join(os.Getenv("SystemDrive")+`\`, "lm-"+randHex(t, 4))
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := safeRemove(base); err != nil {
			t.Errorf("removing %s: %v", base, err)
		}
	})

	// The runner and the member: two throwaway local users, the member
	// owning base, both granted full control under it (so a refusal is
	// the hold's, which the control without a hold shows).
	accts := map[string][2]string{} // actor -> name, password
	actors := lmActors
	if local {
		actors = []string{"admin"}
	}
	for i, actor := range actors[1:] {
		pairing := fmt.Sprintf("lm%d-%s", i, randHex(t, 3))
		acct, pw, err := runner.Create(pairing, 1)
		if err != nil {
			t.Fatalf("runner.Create (%s): %v", actor, err)
		}
		t.Cleanup(func() {
			if err := runner.Remove(pairing, 1); err != nil {
				t.Errorf("runner.Remove (%s): %v", actor, err)
			}
		})
		accts[actor] = [2]string{acct.Name, string(pw)}
		grant := acct.Name + ":(OI)(CI)F"
		if out, err := exec.Command("icacls", base, "/grant", grant).CombinedOutput(); err != nil {
			t.Fatalf("icacls /grant %s: %v: %s", actor, err, out)
		}
	}
	if !local {
		if out, err := exec.Command("icacls", base, "/setowner", accts["member"][0]).CombinedOutput(); err != nil {
			t.Fatalf("icacls /setowner: %v: %s", err, out)
		}
	}

	helpers := map[string]*lmHelper{}
	for _, actor := range actors {
		h := startHelper(t, actor, accts[actor])
		helpers[actor] = h
	}

	vol, err := systemVolume()
	if err != nil {
		t.Fatalf("the system volume's name: %v", err)
	}
	t.Logf("mount points mount %s", vol)

	// The classes this run can make (all of them in CI, where a class
	// that can't be made fails the run).
	classes := lmClasses
	if local {
		classes = nil
		for _, class := range lmClasses {
			dir := filepath.Join(base, "try-"+class)
			_, err := makeLink(dir, class, vol)
			if rerr := safeRemove(dir); rerr != nil {
				t.Fatalf("removing %s: %v", dir, rerr)
			}
			if err != nil {
				t.Logf("local: %s skipped: %v", class, err)
				continue
			}
			classes = append(classes, class)
		}
	}
	var followClasses []string
	for _, c := range classes {
		if c != "mount-point" {
			followClasses = append(followClasses, c)
		}
	}

	type key struct{ class, hold, op, actor string }
	results := map[key]map[string]int{}
	after := map[key]map[string]int{}
	add := func(m map[key]map[string]int, k key, r string) {
		if m[k] == nil {
			m[k] = map[string]int{}
		}
		m[k][r]++
	}
	iter := 0
	for _, class := range classes {
		for _, hold := range lmHolds {
			for _, op := range lmOps {
				for _, actor := range actors {
					for range n {
						iter++
						dir := filepath.Join(base, fmt.Sprintf("i%06d", iter))
						l, err := makeLink(dir, class, vol)
						if err != nil {
							t.Fatalf("%s: making the link: %v", class, err)
						}
						var h windows.Handle
						if hold != "none" {
							if h, err = holdLink(l.path, holdRights(hold, l.isDir)); err != nil {
								add(results, key{class, hold, op, actor}, "hold-failed:"+errName(err))
								if rerr := safeRemove(dir); rerr != nil {
									t.Fatalf("removing %s: %v", dir, rerr)
								}
								continue
							}
						}
						r := helpers[actor].do(t, op, l)
						if h != 0 {
							// "Done" while held with the link still there is a
							// delete pending, not a refusal.
							if r == "done" && (op == "delete" || op == "delete-posix") && exists(l.path) {
								r = "delete-pending"
							}
						}
						add(results, key{class, hold, op, actor}, r)
						if h != 0 {
							windows.CloseHandle(h)
							add(after, key{class, hold, op, actor}, l.afterHold())
						}
						if err := safeRemove(dir); err != nil {
							t.Fatalf("removing %s: %v", dir, err)
						}
					}
				}
			}
		}
	}

	// Never followed: a missing target and one open with no sharing.
	type fkey struct{ class, hold, target string }
	followed := map[fkey]map[string]int{}
	for _, class := range followClasses {
		for _, hold := range []string{"H1", "H2"} {
			for _, target := range []string{"missing", "locked"} {
				for range n {
					iter++
					dir := filepath.Join(base, fmt.Sprintf("i%06d", iter))
					l, err := makeLink(dir, class, vol)
					if err != nil {
						t.Fatalf("%s: making the link: %v", class, err)
					}
					var lock windows.Handle
					var before time.Time
					switch target {
					case "missing":
						if err := removeTarget(l); err != nil {
							t.Fatalf("removing the target: %v", err)
						}
					case "locked":
						before = lastAccess(l.target)
						if lock, err = lockTarget(l); err != nil {
							t.Fatalf("locking the target: %v", err)
						}
					}
					h, err := holdLink(l.path, holdRights(hold, l.isDir))
					r := "opened"
					if err != nil {
						r = "refused:" + errName(err)
					} else {
						windows.CloseHandle(h)
					}
					if lock != 0 {
						windows.CloseHandle(lock)
						if !before.IsZero() && !lastAccess(l.target).Equal(before) {
							r += ",target-accessed"
						}
					}
					m := followed[fkey{class, hold, target}]
					if m == nil {
						m = map[string]int{}
						followed[fkey{class, hold, target}] = m
					}
					m[r]++
					if err := safeRemove(dir); err != nil {
						t.Fatalf("removing %s: %v", dir, err)
					}
				}
			}
		}
	}

	// The tables.
	var b strings.Builder
	fmt.Fprintf(&b, "\nMEASUREMENT (a), N=%d per row; results: count of each outcome\n", n)
	fmt.Fprintf(&b, "%-15s %-4s %-16s %-7s %-55s %s\n", "class", "hold", "operation", "actor", "outcome of the operation", "after the hold ends")
	for _, class := range classes {
		for _, hold := range lmHolds {
			for _, op := range lmOps {
				for _, actor := range actors {
					k := key{class, hold, op, actor}
					fmt.Fprintf(&b, "%-15s %-4s %-16s %-7s %-55s %s\n", class, hold, op, actor, counts(results[k]), counts(after[k]))
				}
			}
		}
	}
	fmt.Fprintf(&b, "\nNEVER FOLLOWED, N=%d per row\n", n)
	for _, class := range followClasses {
		for _, hold := range []string{"H1", "H2"} {
			for _, target := range []string{"missing", "locked"} {
				fmt.Fprintf(&b, "%-15s %-4s target %-8s %s\n", class, hold, target, counts(followed[fkey{class, hold, target}]))
			}
		}
	}

	// The verdicts, by the pass rules: a hold passes for a class when every
	// judged operation is refused (not done, not a delete pending) in all N
	// by every actor, the control has each done in all N, the link is
	// unchanged and deletable after every hold of a refused operation, and
	// (but the mount point) both targets open. A class failing 1 of N in
	// any of them is not held.
	fmt.Fprintf(&b, "\nVERDICTS\n")
	for _, class := range classes {
		for _, hold := range []string{"H1", "H2"} {
			var why []string
			for op := range lmJudged {
				for _, actor := range actors {
					k := key{class, hold, op, actor}
					if c := results[k]; c["done"]+c["delete-pending"] > 0 || total(c) != n || failedHold(c) > 0 {
						why = append(why, fmt.Sprintf("%s by %s: %s", op, actor, counts(c)))
					}
					if a := after[k]; a["unchanged,deleted"] != n {
						why = append(why, fmt.Sprintf("%s by %s, after: %s", op, actor, counts(a)))
					}
					if c := results[key{class, "none", op, actor}]; c["done"] != n {
						why = append(why, fmt.Sprintf("control %s by %s: %s", op, actor, counts(c)))
					}
				}
			}
			if class != "mount-point" {
				for _, target := range []string{"missing", "locked"} {
					if c := followed[fkey{class, hold, target}]; c["opened"] != n {
						why = append(why, fmt.Sprintf("target %s: %s", target, counts(c)))
					}
				}
			}
			sort.Strings(why)
			v := "PASS"
			if len(why) > 0 {
				v = "FAIL: " + strings.Join(why, "; ")
			}
			fmt.Fprintf(&b, "%-15s %-4s %s\n", class, hold, v)
		}
	}
	t.Log(b.String())
}

func total(c map[string]int) int {
	s := 0
	for _, v := range c {
		s += v
	}
	return s
}

func failedHold(c map[string]int) int {
	s := 0
	for k, v := range c {
		if strings.HasPrefix(k, "hold-failed") {
			s += v
		}
	}
	return s
}

func counts(c map[string]int) string {
	if len(c) == 0 {
		return "-"
	}
	var ks []string
	for k := range c {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var parts []string
	for _, k := range ks {
		parts = append(parts, fmt.Sprintf("%s=%d", k, c[k]))
	}
	return strings.Join(parts, " ")
}

// holdRights is the launcher's handle's access for hold: H1 attributes
// and synchronize only; H2 with a right the sharing check counts.
func holdRights(hold string, isDir bool) uint32 {
	r := uint32(windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
	if hold == "H2" {
		if isDir {
			r |= windows.FILE_TRAVERSE
		} else {
			r |= windows.FILE_READ_DATA
		}
	}
	return r
}

// holdLink opens the link itself, never following it, sharing read and
// write and never delete.
func holdLink(path string, rights uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, rights, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

// lmLink is one working folder holding only a link, and what it needs.
type lmLink struct {
	class   string
	dir     string // the iteration's folder
	work    string // the working folder
	path    string // the link
	isDir   bool
	target  string // the link's target ("" for a mount point)
	target2 string // another target, for set-target
	jtarget string // an empty folder, for folder-junction
	out     string // a folder outside the working folder
	orig    []byte // the link's reparse data as made
}

func makeLink(dir, class, vol string) (*lmLink, error) {
	l := &lmLink{class: class, dir: dir, work: filepath.Join(dir, "work"), out: filepath.Join(dir, "out")}
	l.path = filepath.Join(l.work, "L")
	for _, d := range []string{dir, l.work, l.out, filepath.Join(dir, "t"), filepath.Join(dir, "t2"), filepath.Join(dir, "j")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, err
		}
	}
	l.jtarget = filepath.Join(dir, "j")
	l.target2 = filepath.Join(dir, "t2")
	switch class {
	case "file-symlink":
		l.target = filepath.Join(dir, "t", "f.txt")
		if err := os.WriteFile(l.target, []byte("target"), 0o600); err != nil {
			return nil, err
		}
		if err := os.Symlink(l.target, l.path); err != nil {
			return nil, err
		}
	case "folder-symlink":
		l.isDir, l.target = true, filepath.Join(dir, "t")
		if err := os.Symlink(l.target, l.path); err != nil {
			return nil, err
		}
	case "junction":
		l.isDir, l.target = true, filepath.Join(dir, "t")
		if err := os.Mkdir(l.path, 0o700); err != nil {
			return nil, err
		}
		if err := setReparse(l.path, mountPointData(l.target)); err != nil {
			return nil, fmt.Errorf("the junction: %w", err)
		}
	case "mount-point":
		l.isDir = true
		if err := os.Mkdir(l.path, 0o700); err != nil {
			return nil, err
		}
		p, _ := windows.UTF16PtrFromString(l.path + `\`)
		v, _ := windows.UTF16PtrFromString(vol)
		if err := windows.SetVolumeMountPoint(p, v); err != nil {
			return nil, fmt.Errorf("SetVolumeMountPoint: %w", err)
		}
	}
	var err error
	if l.orig, err = getReparse(l.path); err != nil {
		return nil, fmt.Errorf("reading the link back: %w", err)
	}
	return l, nil
}

// afterHold is the check after the hold ended: the link unchanged (its
// reparse data as made), then deleted by the administrator.
func (l *lmLink) afterHold() string {
	state := "unchanged"
	if d, err := getReparse(l.path); err != nil {
		state = "gone-or-not-a-link"
	} else if string(d) != string(l.orig) {
		state = "changed"
	}
	if err := deleteLink(l.path, l.isDir, l.class); err != nil {
		return state + ",delete-refused:" + errName(err)
	}
	return state + ",deleted"
}

// deleteLink removes the link itself.
func deleteLink(path string, isDir bool, class string) error {
	p, _ := windows.UTF16PtrFromString(path)
	if class == "mount-point" {
		m, _ := windows.UTF16PtrFromString(path + `\`)
		if err := windows.DeleteVolumeMountPoint(m); err != nil {
			return err
		}
	}
	if isDir {
		return windows.RemoveDirectory(p)
	}
	return windows.DeleteFile(p)
}

// exists says whether a name is still there: only "not found" says it
// isn't (a name with a delete pending answers access denied).
func exists(path string) bool {
	p, _ := windows.UTF16PtrFromString(path)
	_, err := windows.GetFileAttributes(p)
	return !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

func removeTarget(l *lmLink) error { return os.Remove(l.target) }

// lockTarget opens the target with no sharing at all.
func lockTarget(l *lmLink) (windows.Handle, error) {
	p, _ := windows.UTF16PtrFromString(l.target)
	rights := uint32(windows.GENERIC_READ)
	if l.isDir {
		rights = windows.FILE_LIST_DIRECTORY
	}
	return windows.CreateFile(p, rights, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

func lastAccess(path string) time.Time {
	var d windows.Win32FileAttributeData
	p, _ := windows.UTF16PtrFromString(path)
	if err := windows.GetFileAttributesEx(p, windows.GetFileExInfoStandard, (*byte)(unsafe.Pointer(&d))); err != nil {
		return time.Time{}
	}
	return time.Unix(0, d.LastAccessTime.Nanoseconds())
}

// mountPointData is a junction's reparse data to target.
func mountPointData(target string) []byte {
	subst := utf16Bytes(`\??\` + target)
	pr := utf16Bytes(target)
	var buf []byte
	buf = binary.LittleEndian.AppendUint32(buf, lmTagMountPoint)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(8+len(subst)+2+len(pr)+2))
	buf = binary.LittleEndian.AppendUint16(buf, 0)
	buf = binary.LittleEndian.AppendUint16(buf, 0)                    // substitute offset
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(subst)))   // substitute length
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(subst)+2)) // print offset
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(pr)))      // print length
	buf = append(buf, subst...)
	buf = append(buf, 0, 0)
	buf = append(buf, pr...)
	return append(buf, 0, 0)
}

// symlinkData is a symbolic link's reparse data to an absolute target.
func symlinkData(target string) []byte {
	subst := utf16Bytes(`\??\` + target)
	pr := utf16Bytes(target)
	var buf []byte
	buf = binary.LittleEndian.AppendUint32(buf, lmTagSymlink)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(12+len(subst)+len(pr)))
	buf = binary.LittleEndian.AppendUint16(buf, 0)
	buf = binary.LittleEndian.AppendUint16(buf, 0)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(subst)))
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(subst)))
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(pr)))
	buf = binary.LittleEndian.AppendUint32(buf, 0) // flags: absolute
	buf = append(buf, subst...)
	return append(buf, pr...)
}

func utf16Bytes(s string) []byte {
	u := windows.StringToUTF16(s)
	u = u[:len(u)-1]
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

func openForReparse(path string, rights uint32) (windows.Handle, error) {
	p, _ := windows.UTF16PtrFromString(path)
	return windows.CreateFile(p, rights, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

func setReparse(path string, data []byte) error {
	h, err := openForReparse(path, windows.FILE_WRITE_DATA|windows.FILE_WRITE_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var n uint32
	return windows.DeviceIoControl(h, lmFsctlSetReparse, &data[0], uint32(len(data)), nil, 0, &n, nil)
}

func deleteReparse(path string, tag uint32) error {
	h, err := openForReparse(path, windows.FILE_WRITE_DATA|windows.FILE_WRITE_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var buf []byte
	buf = binary.LittleEndian.AppendUint32(buf, tag)
	buf = binary.LittleEndian.AppendUint32(buf, 0)
	var n uint32
	return windows.DeviceIoControl(h, lmFsctlDeleteReparse, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
}

func getReparse(path string) ([]byte, error) {
	h, err := openForReparse(path, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	buf := make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
	var n uint32
	if err := windows.DeviceIoControl(h, lmFsctlGetReparse, nil, 0, &buf[0], uint32(len(buf)), &n, nil); err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func systemVolume() (string, error) {
	root, _ := windows.UTF16PtrFromString(os.Getenv("SystemDrive") + `\`)
	buf := make([]uint16, 64)
	if err := windows.GetVolumeNameForVolumeMountPoint(root, &buf[0], uint32(len(buf))); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}

// safeRemove removes path and what is under it, never going into a
// reparse point: a link is removed as itself (a mount point unmounted
// first), a folder emptied first.
func safeRemove(path string) error {
	p, _ := windows.UTF16PtrFromString(path)
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	isDir := attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		if isDir {
			m, _ := windows.UTF16PtrFromString(path + `\`)
			_ = windows.DeleteVolumeMountPoint(m) // only a mount point has one
			return windows.RemoveDirectory(p)
		}
		return windows.DeleteFile(p)
	}
	if !isDir {
		return windows.DeleteFile(p)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := safeRemove(filepath.Join(path, e.Name())); err != nil {
			return err
		}
	}
	return windows.RemoveDirectory(p)
}

func errName(err error) string {
	var e windows.Errno
	if errors.As(err, &e) {
		switch e {
		case windows.ERROR_SHARING_VIOLATION:
			return "sharing-violation"
		case windows.ERROR_ACCESS_DENIED:
			return "access-denied"
		case windows.ERROR_DIR_NOT_EMPTY:
			return "not-empty"
		case 303: // ERROR_DELETE_PENDING
			return "delete-pending"
		case windows.ERROR_PRIVILEGE_NOT_HELD:
			return "privilege-not-held"
		}
		return fmt.Sprintf("error-%d", uint32(e))
	}
	return "error:" + err.Error()
}

// ---------------------------------------------------------------------
// The helper: this test binary run again, acting as an actor, doing the
// operations the measurement sends it, one per line.

type lmHelper struct {
	cmd *exec.Cmd
	in  *bufio.Writer
	out *bufio.Scanner
}

func startHelper(t *testing.T, actor string, acct [2]string) *lmHelper {
	cmd := exec.Command(os.Args[0], "-test.run=^TestLinkMeasureHelper$", "-test.v=false")
	cmd.Env = append(os.Environ(), lmHelperEnv+"="+actor, "VETTID_LINKMEASURE_USER="+acct[0], "VETTID_LINKMEASURE_PW="+acct[1])
	cmd.Stderr = os.Stderr
	w, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	r, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &lmHelper{cmd: cmd, in: bufio.NewWriter(w), out: bufio.NewScanner(r)}
	t.Cleanup(func() {
		w.Close()
		_ = cmd.Wait()
	})
	if got := h.do(t, "ready", nil); got != "ready" {
		t.Fatalf("the %s helper: %s", actor, got)
	}
	return h
}

// do sends one operation and returns its outcome.
func (h *lmHelper) do(t *testing.T, op string, l *lmLink) string {
	t.Helper()
	fields := []string{op}
	if l != nil {
		fields = append(fields, l.class, l.path, l.work, l.out, l.target2, l.jtarget, strconv.FormatBool(l.isDir))
	}
	fmt.Fprintln(h.in, strings.Join(fields, "\t"))
	if err := h.in.Flush(); err != nil {
		t.Fatalf("the helper: %v", err)
	}
	for h.out.Scan() {
		if r, ok := strings.CutPrefix(h.out.Text(), "R\t"); ok {
			return r
		}
	}
	t.Fatalf("the helper ended: %v", h.out.Err())
	return ""
}

func TestLinkMeasureHelper(t *testing.T) {
	actor := os.Getenv(lmHelperEnv)
	if actor == "" {
		t.Skip("run by TestLinkMeasure only")
	}
	runtime.LockOSThread() // the impersonation is this thread's
	if actor != "admin" {
		tok := logon(t, os.Getenv("VETTID_LINKMEASURE_USER"), []byte(os.Getenv("VETTID_LINKMEASURE_PW")))
		if r, _, e := procImpersonateLoggedOnUser.Call(uintptr(tok)); r == 0 {
			t.Fatalf("ImpersonateLoggedOnUser: %v", e)
		}
	}
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.Split(in.Text(), "\t")
		r := "ready"
		if f[0] != "ready" {
			r = lmDo(f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7] == "true")
		}
		fmt.Printf("R\t%s\n", r)
	}
}

// lmDo is one operation on the link at path, as this process acts.
func lmDo(op, class, path, work, out, target2, jtarget string, isDir bool) string {
	res := func(err error) string {
		if err == nil {
			return "done"
		}
		return errName(err)
	}
	p, _ := windows.UTF16PtrFromString(path)
	switch op {
	case "delete":
		if isDir {
			return res(windows.RemoveDirectory(p))
		}
		return res(windows.DeleteFile(p))
	case "delete-posix":
		h, err := openForReparse(path, windows.DELETE)
		if err != nil {
			return "open:" + errName(err)
		}
		defer windows.CloseHandle(h)
		flags := uint32(0x1 | 0x2) // FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS
		return res(windows.SetFileInformationByHandle(h, lmFileDispositionEx, (*byte)(unsafe.Pointer(&flags)), 4))
	case "rename":
		q, _ := windows.UTF16PtrFromString(filepath.Join(work, "L2"))
		return res(windows.MoveFileEx(p, q, 0))
	case "rename-posix":
		h, err := openForReparse(path, windows.DELETE)
		if err != nil {
			return "open:" + errName(err)
		}
		defer windows.CloseHandle(h)
		name := utf16Bytes(filepath.Join(work, "L2"))
		// FILE_RENAME_INFO: Flags (4, then 4 of padding), RootDirectory
		// (8), FileNameLength (4), FileName.
		buf := make([]byte, 20+len(name)+2)
		binary.LittleEndian.PutUint32(buf[0:], 0x2) // FILE_RENAME_FLAG_POSIX_SEMANTICS
		binary.LittleEndian.PutUint32(buf[16:], uint32(len(name)))
		copy(buf[20:], name)
		return res(windows.SetFileInformationByHandle(h, lmFileRenameEx, &buf[0], uint32(len(buf))))
	case "move-out":
		q, _ := windows.UTF16PtrFromString(filepath.Join(out, "L"))
		return res(windows.MoveFileEx(p, q, 0))
	case "folder-junction":
		// Remove the link, then make the working folder a junction.
		var derr error
		if isDir {
			derr = windows.RemoveDirectory(p)
		} else {
			derr = windows.DeleteFile(p)
		}
		if err := setReparse(work, mountPointData(jtarget)); err != nil {
			return "delete:" + res(derr) + ",junction:" + errName(err)
		}
		return "done"
	case "set-target":
		data := mountPointData(target2)
		if class == "file-symlink" || class == "folder-symlink" {
			data = symlinkData(target2)
		}
		return res(setReparse(path, data))
	case "delete-reparse":
		tag := uint32(lmTagMountPoint)
		if class == "file-symlink" || class == "folder-symlink" {
			tag = lmTagSymlink
		}
		return res(deleteReparse(path, tag))
	}
	return "unknown-op"
}
