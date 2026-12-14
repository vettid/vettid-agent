//go:build windows

// Package taskdeny keeps a run account from scheduling tasks: a deny
// entry for the account's SID on Windows' two task folders, set at
// install, checked by the service before each run and by the elevated
// status, and removed at uninstall (AGENT-PLAN A3.10c, A5.5: "scheduled-
// task creation and changes to existing task files are denied to runners
// at install, checked by the service before each run and by the elevated
// status").
//
// The entry is (D;CI;Mask;;;<runner SID>) on %SystemRoot%\System32\Tasks
// and %SystemRoot%\Tasks, as measured by vettid-agent#77 (the taskblock
// probe): with it, every route a runner had to register a task (schtasks,
// the Task Scheduler's COM API, a new or existing task folder, /xml, /ru
// with and without /np) was refused, and an undenied runner's were not.
// CI makes it reach the folders themselves and the subfolders that
// inherit; task files keep their own lists (existing task files closed
// by design, not measured; #21903).
package taskdeny

import (
	"errors"
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Mask is the rights denied: adding a file (0x2) or a folder (0x4),
// writing extended attributes (0x10) or attributes (0x100), and changing
// the list (WRITE_DAC, 0x40000).
const Mask = 0x40116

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
// allow entry comes before.
var ErrMissing = errors.New("the run account is not denied scheduled tasks")

// Add gives each task folder the deny entry for sid, unless it has one
// Check accepts. The folder's other entries and its protection are kept.
// Callers serialize Add and Remove (the install lock): each reads the
// list, then writes it whole.
func Add(sid *windows.SID) error {
	folders, err := Folders()
	if err != nil {
		return err
	}
	for _, f := range folders {
		if err := checkFolder(f, sid); err == nil {
			continue
		} else if !errors.Is(err, ErrMissing) {
			return err
		}
		if err := change(f, windows.EXPLICIT_ACCESS{AccessPermissions: Mask, AccessMode: windows.DENY_ACCESS,
			Inheritance: windows.SUB_CONTAINERS_ONLY_INHERIT, Trustee: trustee(sid)}); err != nil {
			return fmt.Errorf("denying the run account %s scheduled tasks in %s: %w", sid, f, err)
		}
		if err := checkFolder(f, sid); err != nil {
			return fmt.Errorf("denying the run account %s scheduled tasks in %s: read back: %w", sid, f, err)
		}
	}
	return nil
}

// Remove takes every explicit entry for sid off each task folder (what
// Add made; a run account has no other), and confirms none is left.
func Remove(sid *windows.SID) error {
	folders, err := Folders()
	if err != nil {
		return err
	}
	var errs []error
	for _, f := range folders {
		if err := drop(f, sid); err != nil {
			errs = append(errs, fmt.Errorf("removing the run account %s's deny entry from %s: %w", sid, f, err))
			continue
		}
		if left, err := entries(f, sid); err != nil || left > 0 {
			errs = append(errs, fmt.Errorf("removing the run account %s's deny entry from %s: %d left (%v)", sid, f, left, err))
		}
	}
	return errors.Join(errs...)
}

// Check reports whether both task folders deny sid scheduled tasks:
// nil, or an error that is ErrMissing for a folder read whose entry is
// not there or not enough, and another error for a folder that could not
// be read (not known either way).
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

func trustee(sid *windows.SID) windows.TRUSTEE {
	return windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(sid)}
}

// change applies e to folder's list, keeping its protection.
func change(folder string, e windows.EXPLICIT_ACCESS) error {
	sd, err := windows.GetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{e}, dacl)
	if err != nil {
		return err
	}
	prot := windows.SECURITY_INFORMATION(windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if ctl&windows.SE_DACL_PROTECTED != 0 {
		prot = windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|prot, nil, nil, acl, nil)
}

var procDeleteAce = windows.NewLazySystemDLL("advapi32.dll").NewProc("DeleteAce")

// drop deletes sid's explicit entries from folder's list, keeping its
// protection and every other entry. (REVOKE_ACCESS would take away only
// allow entries, never a deny entry.)
func drop(folder string, sid *windows.SID) error {
	sd, err := windows.GetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return errors.New("no access list that can be read")
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	dropped := false
	for i := int(acl.AceCount) - 1; i >= 0; i-- {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, uint32(i), &ace); err != nil {
			return err
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 || !(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(sid) {
			continue
		}
		if r, _, e := procDeleteAce.Call(uintptr(unsafe.Pointer(acl)), uintptr(i)); r == 0 {
			return fmt.Errorf("deleting entry %d: %w", i, e)
		}
		dropped = true
	}
	if !dropped {
		return nil
	}
	prot := windows.SECURITY_INFORMATION(windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if ctl&windows.SE_DACL_PROTECTED != 0 {
		prot = windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|prot, nil, nil, acl, nil)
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
// sid, denying all of Mask, applying to the folder and its subfolders
// (CI, not inherit-only), before every allow entry.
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
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			return errors.New("has no deny entry for it before its first allow entry")
		case windows.ACCESS_DENIED_ACE_TYPE:
		default:
			continue
		}
		if !(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(sid) {
			continue
		}
		f := ace.Header.AceFlags
		if ace.Mask&Mask == Mask && f&windows.CONTAINER_INHERIT_ACE != 0 && f&windows.INHERIT_ONLY_ACE == 0 && f&windows.INHERITED_ACE == 0 {
			return nil
		}
	}
	return errors.New("has no deny entry for it")
}

// entries counts the explicit entries for sid in folder's list.
func entries(folder string, sid *windows.SID) (int, error) {
	sd, err := windows.GetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return 0, err
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return 0, errors.New("no access list that can be read")
	}
	n := 0
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return n, err
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE == 0 && (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(sid) {
			n++
		}
	}
	return n, nil
}
