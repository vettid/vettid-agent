//go:build windows

// Package taskdeny keeps a run account from scheduling tasks or changing
// existing ones (AGENT-PLAN A3.10c, A5.5; AGENT-SEPARATE-ACCOUNT §3,
// "Scheduled tasks").
//
// The top entry is (D;CI;Mask;;;<runner SID>) on %SystemRoot%\System32\Tasks
// and %SystemRoot%\Tasks, as measured by vettid-agent#77 (the taskblock
// probe, at eb2e9ca): under it, schtasks /create, /xml, /ru <runner>, the
// Task Scheduler's COM interface, a new task folder and a task in the
// runner's own earlier folder were refused, and each worked for a runner
// without it.
// It does not reach protected subfolders (Tasks\Microsoft) or the task
// files themselves, so Add also walks both trees and puts a deny entry
// for the runner (ItemMask) on every existing task file and folder whose
// list would still let the runner change it, judged by the runner's
// effective access (Authz). Whether that closes every such file is the
// design, not measured (#21903).
//
// The service checks only the two top entries before each run (Check:
// it can read them); the elevated status checks the whole set
// (CheckTree). Remove takes off only the entries Add makes, one by one,
// never putting back a saved list.
package taskdeny

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Mask is the rights the top entry denies: adding a file (0x2) or a
// folder (0x4), writing extended attributes (0x10) or attributes
// (0x100), and changing the list (WRITE_DAC, 0x40000).
const Mask = 0x40116

// ItemMask is what the entry on a task file or folder of the walk
// denies, and what counts as being able to change one: Mask, and also
// deleting a child (0x40), deleting it (DELETE) and taking it over
// (WRITE_OWNER) (chosen; not in the spec, which says "the same runner
// deny": an owner may rewrite the list it holds).
const ItemMask = Mask | 0x40 | windows.DELETE | windows.WRITE_OWNER

const (
	ciFlag        = 0x2 // CONTAINER_INHERIT_ACE
	noPropagate   = 0x4 // NO_PROPAGATE_INHERIT_ACE
	inheritOnly   = 0x8 // INHERIT_ONLY_ACE
	inheritedFlag = 0x10
)

// The ACE types that can allow: the plain one, compound, object and
// callback ones. One of them before the deny entry means it is not
// first.
func allowType(t uint8) bool {
	switch t {
	case 0x0, 0x4, 0x5, 0x9, 0xB:
		return true
	}
	return false
}

// Folders are Windows' task folders: System32\Tasks, where the Task
// Scheduler keeps its tasks, and Tasks, the older one.
func Folders() ([]string, error) {
	root, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return nil, fmt.Errorf("the Windows folder: %w", err)
	}
	return []string{filepath.Join(root, "System32", "Tasks"), filepath.Join(root, "Tasks")}, nil
}

// ErrMissing: a task folder has no deny entry for the account, or one
// that doesn't deny all of Mask to it and its subfolders, or one that an
// allow entry comes before; or (CheckTree) a task file or folder the
// account could still change.
var ErrMissing = errors.New("the run account is not denied scheduled tasks")

// Detail is err's text without ErrMissing's own words.
func Detail(err error) string {
	return strings.TrimPrefix(err.Error(), ErrMissing.Error()+": ")
}

// target is one file or folder Add changed: its entry is the one Add
// makes there (top: the top entry; otherwise the item entry).
type target struct {
	path     string
	dir, top bool
}

// Add denies sid scheduled tasks: the top entry on each task folder that
// lacks one Check accepts, then the item entry on every task file and
// folder under them that the account could still change. It reads both
// trees first and changes nothing if a list is missing (NULL), can't be
// read, or a file can't be opened. If a change fails, the entries it
// made are taken off again. Callers serialize Add and Remove (the install
// lock).
func Add(sid *windows.SID) error {
	folders, err := Folders()
	if err != nil {
		return err
	}
	return addTo(sid, folders)
}

// addTo is Add for the task folders given.
func addTo(sid *windows.SID, folders []string) error {
	// Read everything first: nothing is written until every list is
	// known to be there and readable.
	for _, f := range folders {
		if _, err := readSD(f, false); err != nil {
			return fmt.Errorf("the task folder %s: %w", f, err)
		}
		under, err := walk(f)
		if err != nil {
			return err
		}
		for _, it := range under {
			if _, err := readSD(it.path, false); err != nil {
				return fmt.Errorf("the task file or folder %s: %w", it.path, err)
			}
		}
	}
	ac, err := newRunnerAccess(sid)
	if err != nil {
		return err
	}
	defer ac.close()
	var done []target
	fail := func(err error) error {
		var errs []error
		for i := len(done) - 1; i >= 0; i-- {
			if _, rerr := dropOwn(done[i], sid); rerr != nil {
				errs = append(errs, fmt.Errorf("%s: %w", done[i].path, rerr))
			}
		}
		if len(errs) > 0 {
			return fmt.Errorf("%w; the entries already made could not all be taken off again: %w", err, errors.Join(errs...))
		}
		return err
	}
	for _, f := range folders {
		if err := checkFolder(f, sid); err == nil {
			continue
		} else if !errors.Is(err, ErrMissing) {
			return fail(err)
		}
		t := target{path: f, dir: true, top: true}
		if err := addOwn(t, sid); err != nil {
			return fail(fmt.Errorf("denying the run account %s scheduled tasks in %s: %w", sid, f, err))
		}
		done = append(done, t)
		if err := checkFolder(f, sid); err != nil {
			return fail(fmt.Errorf("denying the run account %s scheduled tasks in %s: read back: %w", sid, f, err))
		}
	}
	// The top entry denies Mask only. A root whose own list gives the
	// account more (deleting a child, deleting the folder, taking it
	// over: a list changed from Windows' default) is refused, not
	// changed further (chosen; not in the spec).
	for _, f := range folders {
		sd, err := readSD(f, false)
		if err != nil {
			return fail(fmt.Errorf("the task folder %s: %w", f, err))
		}
		g, err := ac.granted(sd)
		if err != nil {
			return fail(fmt.Errorf("the task folder %s: %w", f, err))
		}
		if g&ItemMask != 0 {
			return fail(fmt.Errorf("the run account %s could still change the task folder %s (rights %#x) with its deny entry in place: its list gives more than Windows' own, so the install is refused", sid, f, g&ItemMask))
		}
	}
	// The walk again, after the top entries: a subfolder that inherits
	// one needs none of its own.
	for _, f := range folders {
		under, err := walk(f)
		if err != nil {
			return fail(err)
		}
		for _, it := range under {
			can, err := ac.canChange(it.path)
			if err != nil {
				return fail(fmt.Errorf("the task file or folder %s: %w", it.path, err))
			}
			if !can {
				continue
			}
			if err := addOwn(it, sid); err != nil {
				return fail(fmt.Errorf("denying the run account %s changes to %s: %w", sid, it.path, err))
			}
			done = append(done, it)
			if can, err := ac.canChange(it.path); err != nil || can {
				return fail(fmt.Errorf("denying the run account %s changes to %s: it could still change it (%v)", sid, it.path, err))
			}
		}
	}
	return nil
}

// Remove takes the entries Add makes for sid off both task folders and
// every task file and folder under them, one by one, and confirms no
// explicit entry for sid is left. It goes on past a failure and returns
// them all.
func Remove(sid *windows.SID) error {
	folders, err := Folders()
	if err != nil {
		return err
	}
	return removeFrom(sid, folders)
}

// removeFrom is Remove for the task folders given.
func removeFrom(sid *windows.SID, folders []string) error {
	var errs []error
	for _, f := range folders {
		all := []target{{path: f, dir: true, top: true}}
		under, err := walk(f)
		if err != nil {
			errs = append(errs, err)
		}
		all = append(all, under...)
		for _, t := range all {
			left, err := dropOwn(t, sid)
			switch {
			case err != nil:
				errs = append(errs, fmt.Errorf("removing the run account %s's deny entry from %s: %w", sid, t.path, err))
			case left > 0:
				errs = append(errs, fmt.Errorf("removing the run account %s's deny entry from %s: %d deny entries for it are left", sid, t.path, left))
			}
		}
	}
	return errors.Join(errs...)
}

// Check reports whether both task folders have the top entry for sid:
// nil, or an error that is ErrMissing for a folder read whose entry is
// not there or not enough, and another error for a folder that could not
// be read (not known either way). It is the service's check before each
// run.
func Check(sid *windows.SID) error {
	folders, err := Folders()
	if err != nil {
		return err
	}
	for _, f := range folders {
		if err := checkFolder(f, sid); err != nil {
			return err
		}
	}
	return nil
}

// CheckTree is Check, and also that sid can change no task file or folder
// under them: the elevated status's check of the whole set. The files it
// could change are named (ErrMissing).
func CheckTree(sid *windows.SID) error {
	folders, err := Folders()
	if err != nil {
		return err
	}
	return checkTreeIn(sid, folders)
}

// checkTreeIn is CheckTree for the task folders given, the roots
// included.
func checkTreeIn(sid *windows.SID, folders []string) error {
	for _, f := range folders {
		if err := checkFolder(f, sid); err != nil {
			return err
		}
	}
	ac, err := newRunnerAccess(sid)
	if err != nil {
		return err
	}
	defer ac.close()
	var open []string
	for _, f := range folders {
		under, err := walk(f)
		if err != nil {
			return err
		}
		for _, it := range append([]target{{path: f, dir: true, top: true}}, under...) {
			can, err := ac.canChange(it.path)
			if err != nil {
				return fmt.Errorf("the task file or folder %s could not be checked: %w", it.path, err)
			}
			if can {
				open = append(open, it.path)
			}
		}
	}
	if len(open) > 0 {
		shown := open
		if len(shown) > 5 {
			shown = shown[:5]
		}
		more := ""
		if len(open) > len(shown) {
			more = fmt.Sprintf(" and %d more", len(open)-len(shown))
		}
		return fmt.Errorf("%w: it could change %d task files or folders: %s%s", ErrMissing, len(open), strings.Join(shown, ", "), more)
	}
	return nil
}

// walk lists every file and folder under root, root excluded. A link
// (reparse point) is listed as itself and never followed.
func walk(root string) ([]target, error) {
	var out []target
	var visit func(dir string) error
	visit = func(dir string) error {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return fmt.Errorf("listing the task folder %s: %w", dir, err)
		}
		for _, e := range ents {
			p := filepath.Join(dir, e.Name())
			fi, err := os.Lstat(p)
			if err != nil {
				return fmt.Errorf("reading %s: %w", p, err)
			}
			attrs := fi.Sys().(*syscall.Win32FileAttributeData).FileAttributes
			isDir := attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0
			out = append(out, target{path: p, dir: isDir})
			if isDir && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
				if err := visit(p); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := visit(root); err != nil {
		return nil, err
	}
	return out, nil
}

// open opens path itself (never a link's target), to read its list, and
// to write it when write is set.
func open(path string, write bool) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	access := uint32(windows.READ_CONTROL)
	if write {
		access |= windows.WRITE_DAC
	}
	return windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// readSD reads path's owner, group and list, refusing a list that is
// missing or NULL (everyone may do anything: a deny entry would replace
// that, so it is not touched).
func readSD(path string, write bool) (*windows.SECURITY_DESCRIPTOR, error) {
	h, err := open(path, write)
	if err != nil {
		return nil, fmt.Errorf("opening it: %w", err)
	}
	defer windows.CloseHandle(h)
	return readHandle(h)
}

func readHandle(h windows.Handle) (*windows.SECURITY_DESCRIPTOR, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("reading its access list: %w", err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return nil, fmt.Errorf("it has no access list: %w", err)
	}
	if acl == nil {
		return nil, errors.New("its access list is NULL (anyone may do anything), so it is not changed")
	}
	return sd, nil
}

// own is the entry Add makes on t: the top entry, or the item entry
// (container-inherit on a folder).
func own(t target) (mask uint32, flags uint8) {
	switch {
	case t.top:
		return Mask, ciFlag
	case t.dir:
		return ItemMask, ciFlag
	}
	return ItemMask, 0
}

// addOwn puts Add's entry for sid on t, through one open handle,
// keeping the list's protection and other entries.
func addOwn(t target, sid *windows.SID) error {
	h, err := open(t.path, true)
	if err != nil {
		return fmt.Errorf("opening it: %w", err)
	}
	defer windows.CloseHandle(h)
	sd, err := readHandle(h)
	if err != nil {
		return err
	}
	dacl, _, _ := sd.DACL()
	mask, flags := own(t)
	inh := windows.NO_INHERITANCE
	if flags&ciFlag != 0 {
		inh = windows.SUB_CONTAINERS_ONLY_INHERIT
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{AccessPermissions: windows.ACCESS_MASK(mask), AccessMode: windows.DENY_ACCESS,
		Inheritance: uint32(inh), Trustee: trustee(sid)}}, dacl)
	if err != nil {
		return err
	}
	return setList(h, sd, acl)
}

func setList(h windows.Handle, sd *windows.SECURITY_DESCRIPTOR, acl *windows.ACL) error {
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	prot := windows.SECURITY_INFORMATION(windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if ctl&windows.SE_DACL_PROTECTED != 0 {
		prot = windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|prot, nil, nil, acl, nil)
}

var procDeleteAce = windows.NewLazySystemDLL("advapi32.dll").NewProc("DeleteAce")

// basicSID is the SID of an allow or deny entry of the plain layout, the
// only ones read for their SID (an object or callback entry has another
// layout, and is never Add's).
func basicSID(ace *windows.ACCESS_ALLOWED_ACE) (*windows.SID, bool) {
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE && ace.Header.AceType != windows.ACCESS_DENIED_ACE_TYPE {
		return nil, false
	}
	return (*windows.SID)(unsafe.Pointer(&ace.SidStart)), true
}

// dropOwn deletes from t's list the entries for sid of exactly the
// layout Add makes there, keeping every other entry and the protection,
// and returns how many explicit deny entries for sid are left (an allow
// entry for it that was there before is not Add's).
func dropOwn(t target, sid *windows.SID) (int, error) {
	h, err := open(t.path, true)
	if err != nil {
		return 0, fmt.Errorf("opening it: %w", err)
	}
	defer windows.CloseHandle(h)
	sd, err := readHandle(h)
	if err != nil {
		return 0, err
	}
	acl, _, _ := sd.DACL()
	mask, flags := own(t)
	dropped := false
	for i := int(acl.AceCount) - 1; i >= 0; i-- {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, uint32(i), &ace); err != nil {
			return 0, err
		}
		s, ok := basicSID(ace)
		if !ok || ace.Header.AceType != windows.ACCESS_DENIED_ACE_TYPE || ace.Header.AceFlags != flags || uint32(ace.Mask) != mask || !s.Equals(sid) {
			continue
		}
		if r, _, e := procDeleteAce.Call(uintptr(unsafe.Pointer(acl)), uintptr(i)); r == 0 {
			return 0, fmt.Errorf("deleting entry %d: %w", i, e)
		}
		dropped = true
	}
	if dropped {
		if err := setList(h, sd, acl); err != nil {
			return 0, err
		}
	}
	return denyEntries(t.path, sid)
}

// denyEntries counts the explicit plain deny entries for sid in path's
// list.
func denyEntries(path string, sid *windows.SID) (int, error) {
	sd, err := readSD(path, false)
	if err != nil {
		return 0, err
	}
	acl, _, _ := sd.DACL()
	n := 0
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return n, err
		}
		if s, ok := basicSID(ace); ok && ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE && ace.Header.AceFlags&inheritedFlag == 0 && s.Equals(sid) {
			n++
		}
	}
	return n, nil
}

// entries counts the explicit plain allow and deny entries for sid in
// path's list.
func entries(path string, sid *windows.SID) (int, error) {
	sd, err := readSD(path, false)
	if err != nil {
		return 0, err
	}
	acl, _, _ := sd.DACL()
	n := 0
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return n, err
		}
		if s, ok := basicSID(ace); ok && ace.Header.AceFlags&inheritedFlag == 0 && s.Equals(sid) {
			n++
		}
	}
	return n, nil
}

func trustee(sid *windows.SID) windows.TRUSTEE {
	return windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(sid)}
}

// checkFolder is Check for one folder.
func checkFolder(folder string, sid *windows.SID) error {
	sd, err := windows.GetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("the task folder %s could not be read: %w", folder, err)
	}
	if err := denies(sd, sid); err != nil {
		return fmt.Errorf("%w: %s %v", ErrMissing, folder, err)
	}
	return nil
}

// denies checks a task folder's descriptor: an explicit deny entry for
// sid, denying all of Mask, applying to the folder and all its
// subfolders (CI; not inherit-only, not limited to one level), before
// every entry that can allow.
func denies(sd *windows.SECURITY_DESCRIPTOR, sid *windows.SID) error {
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return errors.New("has no access list that can be read")
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return fmt.Errorf("has an access list that can't be read: %v", err)
		}
		if allowType(ace.Header.AceType) {
			return errors.New("has no deny entry for it before its first allow entry")
		}
		s, ok := basicSID(ace)
		if !ok || !s.Equals(sid) {
			continue
		}
		f := ace.Header.AceFlags
		if uint32(ace.Mask)&Mask == Mask && f&ciFlag != 0 && f&(inheritOnly|inheritedFlag|noPropagate) == 0 {
			return nil
		}
	}
	return errors.New("has no deny entry for it")
}
