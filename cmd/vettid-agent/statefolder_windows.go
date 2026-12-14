//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
)

// fileTraverse is FILE_TRAVERSE: a hold that asks for it is checked
// against sharing, so it blocks a rename (a handle with only attribute and
// security rights is not).
const fileTraverse = 0x20

var procAdjustTokenPrivileges = windows.NewLazySystemDLL("advapi32.dll").NewProc("AdjustTokenPrivileges")

// openStateFolder opens a state folder for holdStateFolderAt; a test
// replaces it with an open that needs no privilege.
var openStateFolder = openWithBackup

// holdStateFolder checks pairing n's state folder, agent\<n>, before an
// elevated command opens anything in it (AGENT-PLAN A5.5, 0.1.32: every
// elevated command that opens agent\<n> first checks it is that pairing's
// service's own folder and not a link), and returns a handle that holds
// it, without delete sharing, so it can't be renamed or replaced while
// the command works in it. The caller closes it. No folder:
// os.ErrNotExist.
func holdStateFolder(n string) (windows.Handle, error) {
	dir, err := stateDir(n)
	if err != nil {
		return 0, err
	}
	return holdStateFolderAt(dir, channel.ServiceSID(channel.ServiceName(n)))
}

// holdStateFolderAt is holdStateFolder for the folder dir of the service
// account service: a folder, not a link, owned by that account, its list
// protected and giving entries to that account and SYSTEM only (as the
// service makes it). The checks are made on the held handle.
func holdStateFolderAt(dir, service string) (windows.Handle, error) {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return 0, os.ErrNotExist
	}
	svcSID, err := windows.StringToSid(service)
	if err != nil {
		return 0, err
	}
	h, err := openStateFolder(dir)
	if err != nil {
		return 0, fmt.Errorf("%s can't be opened to check it: %w", dir, err)
	}
	if err := checkStateFolder(h, svcSID); err != nil {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s %v; it must be the service's own folder", dir, err)
	}
	return h, nil
}

// checkStateFolder is holdStateFolderAt's check of the opened folder.
func checkStateFolder(h windows.Handle, service *windows.SID) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("can't be read: %v", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("is a link or not a folder")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("its access can't be read: %v", err)
	}
	return stateFolderAccess(sd, service)
}

// stateFolderAccess checks a state folder's security descriptor: owned by
// the service's account, its list protected, every entry an allow entry
// for that account or SYSTEM.
func stateFolderAccess(sd *windows.SECURITY_DESCRIPTOR, service *windows.SID) error {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return errors.New("has no owner that can be read")
	}
	if !owner.Equals(service) {
		return fmt.Errorf("is owned by %s, not by the service's account %s", owner, service)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("inherits entries from its folder")
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return errors.New("has no access list that can be read")
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return fmt.Errorf("has an access list that can't be read: %v", err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("has an entry of type %d", ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(service) && !sid.IsWellKnown(windows.WinLocalSystemSid) {
			return fmt.Errorf("gives %s an entry", sid)
		}
	}
	return nil
}

// openWithBackup opens dir to read its owner and list and hold it. An
// administrator has no entry in a state folder, so the open is made with
// the backup privilege, enabled only on this thread's own impersonation
// token for this open (the process token is not changed), and reverted
// before it returns; the handle keeps the access it was opened with:
// reading its security, its attributes, and traversing it.
func openWithBackup(dir string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		return 0, fmt.Errorf("impersonating itself: %w", err)
	}
	defer windows.RevertToSelf()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, true, &tok); err != nil {
		return 0, fmt.Errorf("its thread's token: %w", err)
	}
	defer tok.Close()
	var luid windows.LUID
	name, _ := windows.UTF16PtrFromString("SeBackupPrivilege")
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		return 0, err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	// AdjustTokenPrivileges succeeds without the privilege, and says so
	// only in the last error.
	r, _, e := procAdjustTokenPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
	if r == 0 || errors.Is(e, windows.ERROR_NOT_ALL_ASSIGNED) {
		return 0, fmt.Errorf("the backup privilege, which reading a state folder needs: %v", e)
	}
	return windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|fileTraverse, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}
