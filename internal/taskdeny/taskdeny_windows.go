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
	"path/filepath"
	"strings"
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

// target is a file or folder named by its path, for the path-based
// helpers (tests, and the read-back of a single folder).
type target struct {
	path     string
	dir, top bool
}

// Add denies sid scheduled tasks, judging its access by its SID (AddFor
// with no token).
func Add(sid *windows.SID) error { return AddFor(sid, 0) }

// AddFor denies sid scheduled tasks: the top entry on each task folder
// that lacks one Check accepts, then the item entry on every task file and
// folder under them that the account could still change. What it could
// change is judged by Authz, from tok when given (the run account's own
// batch logon token, as install has it), else from sid. It reads both
// trees first and changes nothing if a list is missing (NULL), can't be
// read, or a file can't be opened. A root whose own list still lets the
// account change it with the top entry in place is refused. If a change
// fails, the entries it made are taken off again. The walks hold each
// folder open and open what is in it relative to it, with the backup and
// restore privileges on their own thread. Callers serialize AddFor and
// Remove (the install lock).
func AddFor(sid *windows.SID, tok windows.Token) error {
	folders, err := Folders()
	if err != nil {
		return err
	}
	return addTo(sid, tok, folders, false)
}

// AddForKeeping is AddFor that leaves the entries it made when a change
// fails, for an account that may stay: install's, whose undo takes them
// off by the SID once the account is known to be gone (AGENT-PLAN A5.5).
func AddForKeeping(sid *windows.SID, tok windows.Token) error {
	folders, err := Folders()
	if err != nil {
		return err
	}
	return addTo(sid, tok, folders, true)
}

// addTo is AddFor for the task folders given; with keep, the entries
// made before a failure stay.
func addTo(sid *windows.SID, tok windows.Token, folders []string, keep bool) error {
	return withBackup(func() error {
		// Read everything first: nothing is written until every list is
		// known to be there and readable.
		for _, f := range folders {
			if err := walkHeld(f, false, func(it item) error {
				if _, err := readHandle(it.h); err != nil {
					return fmt.Errorf("%s: %w", it.path, err)
				}
				return nil
			}); err != nil {
				return err
			}
		}
		ac, err := newAccess(sid, tok)
		if err != nil {
			return err
		}
		defer ac.close()
		done := map[string]bool{}
		fail := func(err error) error {
			if keep {
				// Said only when one was made: before the first, there is
				// nothing for the undo.
				if len(done) == 0 {
					return err
				}
				return fmt.Errorf("%w (the entries already made stay, for the undo)", err)
			}
			var errs []error
			for _, f := range folders {
				if werr := walkHeld(f, true, func(it item) error {
					if !done[it.path] {
						return nil
					}
					if _, rerr := dropOwnH(it, sid); rerr != nil {
						errs = append(errs, fmt.Errorf("%s: %w", it.path, rerr))
					}
					return nil
				}); werr != nil {
					errs = append(errs, werr)
				}
			}
			if len(errs) > 0 {
				return fmt.Errorf("%w; the entries already made could not all be taken off again: %w", err, errors.Join(errs...))
			}
			return err
		}
		for _, f := range folders {
			err := walkHeld(f, true, func(it item) error {
				if it.top {
					return addTop(ac, it, sid, done)
				}
				can, err := ac.canChangeH(it.h)
				if err != nil {
					return fmt.Errorf("the task file or folder %s: %w", it.path, err)
				}
				if !can {
					return nil
				}
				if err := addOwnH(it, sid); err != nil {
					return fmt.Errorf("denying the run account %s changes to %s: %w", sid, it.path, err)
				}
				done[it.path] = true
				if can, err := ac.canChangeH(it.h); err != nil || can {
					return fmt.Errorf("denying the run account %s changes to %s: it could still change it (%v)", sid, it.path, err)
				}
				return nil
			})
			if err != nil {
				return fail(err)
			}
		}
		return nil
	})
}

// addTop puts the top entry on a task folder that lacks one Check
// accepts, and refuses one whose own list still lets the account change
// it with the entry in place (a list changed from Windows' default:
// deleting a child, deleting the folder, taking it over; chosen, not in
// the spec). Its subfolders get the entry by inheritance before the walk
// reaches them.
func addTop(ac *runnerAccess, it item, sid *windows.SID, done map[string]bool) error {
	sd, err := readHandle(it.h)
	if err != nil {
		return fmt.Errorf("the task folder %s: %w", it.path, err)
	}
	if denies(sd, sid) != nil {
		if err := addOwnH(it, sid); err != nil {
			return fmt.Errorf("denying the run account %s scheduled tasks in %s: %w", sid, it.path, err)
		}
		done[it.path] = true
		if sd, err = readHandle(it.h); err != nil {
			return fmt.Errorf("the task folder %s: read back: %w", it.path, err)
		}
		if err := denies(sd, sid); err != nil {
			return fmt.Errorf("denying the run account %s scheduled tasks in %s: read back: %w", sid, it.path, err)
		}
	}
	g, err := ac.granted(sd)
	if err != nil {
		return fmt.Errorf("the task folder %s: %w", it.path, err)
	}
	if g&ItemMask != 0 {
		return fmt.Errorf("the run account %s could still change the task folder %s (rights %#x) with its deny entry in place: its list gives more than Windows' own, so the install is refused", sid, it.path, g&ItemMask)
	}
	return nil
}

// Remove takes the entries Add makes for sid off both task folders and
// every task file and folder under them, one by one, and confirms no
// deny entry for sid is left. It goes on past a file it can't change, and
// returns every failure. An entry of Add's form for sid is taken as
// Add's own: sid is a run account install made (its SID recorded, and
// checked by uninstall), and a SID is never reused, so no entry for it
// can be older than its account. An item whose list is NULL holds none.
func Remove(sid *windows.SID) error {
	folders, err := Folders()
	if err != nil {
		return err
	}
	return removeFrom(sid, folders)
}

// removeFrom is Remove for the task folders given.
func removeFrom(sid *windows.SID, folders []string) error {
	return withBackup(func() error {
		var errs []error
		for _, f := range folders {
			if err := walkHeld(f, true, func(it item) error {
				left, err := dropOwnH(it, sid)
				switch {
				case err != nil:
					errs = append(errs, fmt.Errorf("removing the run account %s's deny entry from %s: %w", sid, it.path, err))
				case left > 0:
					errs = append(errs, fmt.Errorf("removing the run account %s's deny entry from %s: %d deny entries for it are left", sid, it.path, left))
				}
				return nil
			}); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	})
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

// CheckTree is Check, and also that sid can change neither task folder
// nor any task file or folder under them, judged from its SID: the
// elevated status's check of the whole set. What it could change is
// named (ErrMissing).
func CheckTree(sid *windows.SID) error {
	folders, err := Folders()
	if err != nil {
		return err
	}
	return checkTreeIn(sid, folders)
}

// checkTreeIn is CheckTree for the task folders given.
func checkTreeIn(sid *windows.SID, folders []string) error {
	return withBackup(func() error {
		ac, err := newAccess(sid, 0)
		if err != nil {
			return err
		}
		defer ac.close()
		var open []string
		for _, f := range folders {
			err := walkHeld(f, false, func(it item) error {
				if it.top {
					sd, err := readHandle(it.h)
					if err != nil {
						return fmt.Errorf("the task folder %s could not be read: %w", it.path, err)
					}
					if err := denies(sd, sid); err != nil {
						return fmt.Errorf("%w: %s %v", ErrMissing, it.path, err)
					}
				}
				can, err := ac.canChangeH(it.h)
				if err != nil {
					return fmt.Errorf("the task file or folder %s could not be checked: %w", it.path, err)
				}
				if can {
					open = append(open, it.path)
				}
				return nil
			})
			if err != nil {
				return err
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
	})
}

// Count is the number of explicit (not inherited) deny entries for sid
// on both task folders and every task file and folder under them: 0 once
// Remove took them all off. An item with no list, or a NULL one, holds
// none.
func Count(sid *windows.SID) (int, error) {
	folders, err := Folders()
	if err != nil {
		return 0, err
	}
	return countIn(sid, folders)
}

// countIn is Count for the task folders given.
func countIn(sid *windows.SID, folders []string) (int, error) {
	n := 0
	err := withBackup(func() error {
		for _, f := range folders {
			if err := walkHeld(f, false, func(it item) error {
				sd, err := readHandle(it.h)
				if err != nil {
					return fmt.Errorf("%s: %w", it.path, err)
				}
				acl, _, err := sd.DACL()
				switch {
				case errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND):
					return nil // no list
				case err != nil:
					return fmt.Errorf("%s: its list: %w", it.path, err)
				case acl == nil:
					return nil // a NULL list
				}
				c, err := countEntries(sd, sid, true)
				if err != nil {
					return fmt.Errorf("%s: %w", it.path, err)
				}
				n += c
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

// walk lists every file and folder under root, root excluded, as the
// held walk sees them (a link listed as itself, never entered).
func walk(root string) ([]target, error) {
	var out []target
	err := walkHeld(root, false, func(it item) error {
		if !it.top {
			out = append(out, target{path: it.path, dir: it.dir})
		}
		return nil
	})
	return out, err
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

// readSD reads path's owner, group and list (readHandle), by its path.
func readSD(path string, write bool) (*windows.SECURITY_DESCRIPTOR, error) {
	h, err := open(path, write)
	if err != nil {
		return nil, fmt.Errorf("opening it: %w", err)
	}
	defer windows.CloseHandle(h)
	return readHandle(h)
}

// readHandle reads h's owner, group and list, refusing a list that is
// missing or NULL (everyone may do anything: a deny entry would replace
// that, so it is not touched).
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
		return nil, errNullList
	}
	return sd, nil
}

// errNullList is readHandle's refusal of a NULL list.
var errNullList = errors.New("its access list is NULL (anyone may do anything), so it is not changed")

// own is the entry Add makes: the top entry on a task folder, or the item
// entry (container-inherit on a folder).
func own(top, dir bool) (mask uint32, flags uint8) {
	switch {
	case top:
		return Mask, ciFlag
	case dir:
		return ItemMask, ciFlag
	}
	return ItemMask, 0
}

// addOwn is addOwnH for t, opened by its path.
func addOwn(t target, sid *windows.SID) error {
	h, err := open(t.path, true)
	if err != nil {
		return fmt.Errorf("opening it: %w", err)
	}
	defer windows.CloseHandle(h)
	return addOwnH(item{path: t.path, dir: t.dir, top: t.top, h: h}, sid)
}

// addOwnH puts Add's entry for sid on it, through its open handle,
// keeping the list's protection and other entries.
func addOwnH(it item, sid *windows.SID) error {
	sd, err := readHandle(it.h)
	if err != nil {
		return err
	}
	dacl, _, _ := sd.DACL()
	mask, flags := own(it.top, it.dir)
	inh := windows.NO_INHERITANCE
	if flags&ciFlag != 0 {
		inh = windows.SUB_CONTAINERS_ONLY_INHERIT
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{AccessPermissions: windows.ACCESS_MASK(mask), AccessMode: windows.DENY_ACCESS,
		Inheritance: uint32(inh), Trustee: trustee(sid)}}, dacl)
	if err != nil {
		return err
	}
	return setList(it.h, sd, acl)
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

// dropOwn is dropOwnH for t, opened by its path.
func dropOwn(t target, sid *windows.SID) (int, error) {
	h, err := open(t.path, true)
	if err != nil {
		return 0, fmt.Errorf("opening it: %w", err)
	}
	defer windows.CloseHandle(h)
	return dropOwnH(item{path: t.path, dir: t.dir, top: t.top, h: h}, sid)
}

// dropOwnH deletes from it's list the entries for sid of exactly the
// layout Add makes there, keeping every other entry and the protection,
// and returns how many explicit deny entries for sid are left (an allow
// entry for it that was there before is not Add's).
func dropOwnH(it item, sid *windows.SID) (int, error) {
	sd, err := readHandle(it.h)
	if errors.Is(err, errNullList) {
		// No entry can be there (Add refuses a NULL list, and one set
		// NULL later took any entry with it): nothing to remove, and it
		// doesn't keep the account.
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	acl, _, _ := sd.DACL()
	mask, flags := own(it.top, it.dir)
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
		if err := setList(it.h, sd, acl); err != nil {
			return 0, err
		}
	}
	sd, err = readHandle(it.h)
	if err != nil {
		return 0, err
	}
	return countEntries(sd, sid, true)
}

// denyEntries counts the explicit plain deny entries for sid in path's
// list.
func denyEntries(path string, sid *windows.SID) (int, error) {
	sd, err := readSD(path, false)
	if err != nil {
		return 0, err
	}
	return countEntries(sd, sid, true)
}

// entries counts the explicit plain allow and deny entries for sid in
// path's list.
func entries(path string, sid *windows.SID) (int, error) {
	sd, err := readSD(path, false)
	if err != nil {
		return 0, err
	}
	return countEntries(sd, sid, false)
}

func countEntries(sd *windows.SECURITY_DESCRIPTOR, sid *windows.SID, denyOnly bool) (int, error) {
	acl, _, _ := sd.DACL()
	if acl == nil {
		return 0, errors.New("no access list that can be read")
	}
	n := 0
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return n, err
		}
		if denyOnly && ace.Header.AceType != windows.ACCESS_DENIED_ACE_TYPE {
			continue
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
