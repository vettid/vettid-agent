//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A state folder passes when the service's account owns it and its
// protected list gives entries to that account and SYSTEM only.
func TestStateFolderAccess(t *testing.T) {
	const svc = "S-1-5-80-1-2-3-4-5"
	sid, _ := windows.StringToSid(svc)
	for _, c := range []struct {
		name, sddl string
		ok         bool
	}{
		{"the service's own", "O:" + svc + "D:P(A;OICI;FA;;;" + svc + ")", true},
		{"with SYSTEM", "O:" + svc + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;" + svc + ")", true},
		{"owned by Administrators", "O:BAD:P(A;OICI;FA;;;" + svc + ")", false},
		{"owned by another service", "O:S-1-5-80-9-9-9-9-9D:P(A;OICI;FA;;;" + svc + ")", false},
		{"not protected", "O:" + svc + "D:(A;OICI;FA;;;" + svc + ")", false},
		{"an entry for Users", "O:" + svc + "D:P(A;OICI;FA;;;" + svc + ")(A;OICI;0x1200a9;;;BU)", false},
		{"an entry for Administrators", "O:" + svc + "D:P(A;OICI;FA;;;" + svc + ")(A;OICI;FA;;;BA)", false},
		{"a deny entry", "O:" + svc + "D:P(D;;FA;;;BU)(A;OICI;FA;;;" + svc + ")", false},
	} {
		sd, err := windows.SecurityDescriptorFromString(c.sddl)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err := stateFolderAccess(sd, sid); (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok %v", c.name, err, c.ok)
		}
	}
}

// holdStateFolderAt: no folder is os.ErrNotExist; a link and a folder the
// service doesn't own are refused, checked on the held handle; one the
// test's own account owns passes when that account is the one named, and
// the hold blocks a rename.
func TestHoldStateFolder(t *testing.T) {
	old := openStateFolder
	t.Cleanup(func() { openStateFolder = old })
	// No privilege needed: the test's own folders.
	openStateFolder = func(dir string) (windows.Handle, error) {
		p, _ := windows.UTF16PtrFromString(dir)
		return windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|fileTraverse, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := u.User.Sid.String()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holdStateFolderAt(filepath.Join(root, "missing"), me); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	// The test's account owns it; its list is protected and names only it.
	own := filepath.Join(root, "own")
	sd, _ := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + me + ")")
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, _ := windows.UTF16PtrFromString(own)
	if err := windows.CreateDirectory(p, sa); err != nil {
		t.Fatal(err)
	}
	// Its owner is the test's account, or Administrators when the test
	// runs elevated: whichever it is plays the service's account.
	osd, err := windows.GetNamedSecurityInfo(own, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	ownerSID, _, err := osd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	owner := ownerSID.String()
	if owner != me {
		// The list names that owner alone (the test's token holds it).
		sd, _ := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + owner + ")")
		dacl, _, _ := sd.DACL()
		if err := windows.SetNamedSecurityInfo(own, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	h, err := holdStateFolderAt(own, owner)
	if err != nil {
		t.Fatalf("its own: %v", err)
	}
	if err := os.Rename(own, own+"2"); err == nil {
		t.Error("renamed while held")
	}
	windows.CloseHandle(h)
	if _, err := holdStateFolderAt(own, "S-1-5-80-1-2-3-4-5"); err == nil || !strings.Contains(err.Error(), "is owned by "+owner) {
		t.Errorf("another service's: %v", err)
	}
	link := filepath.Join(root, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, own).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if _, err := holdStateFolderAt(link, owner); err == nil || !strings.Contains(err.Error(), "is a link or not a folder") {
		t.Errorf("a link: %v", err)
	}
}

// Without the backup privilege (a process that is not elevated), the
// open refuses, and says why; elevated, CI's status tests use it.
func TestOpenWithBackupNeedsPrivilege(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("elevated: the privilege is there")
	}
	if _, err := openWithBackup(t.TempDir()); err == nil || !strings.Contains(err.Error(), "the backup privilege") {
		t.Errorf("%v", err)
	}
}
