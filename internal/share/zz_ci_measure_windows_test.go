//go:build windows

package share

// Throwaway measurements for the CI runner (real run accounts, elevated).
// They log what Windows did and assert nothing.

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

func createAs(t *testing.T, tok windows.Token, path string, rights uint32, dir bool) (windows.Handle, error) {
	t.Helper()
	var h windows.Handle
	err := as(t, tok, func() error {
		p, _ := windows.UTF16PtrFromString(path)
		if dir {
			if err := windows.CreateDirectory(p, nil); err != nil {
				return err
			}
			var err error
			h, err = windows.CreateFile(p, rights, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
			return err
		}
		var err error
		h, err = windows.CreateFile(p, rights, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.CREATE_NEW, 0, 0)
		return err
	})
	return h, err
}

func protectFor(h windows.Handle, sddlText string) error {
	sd, err := windows.SecurityDescriptorFromString(sddlText)
	if err != nil {
		return err
	}
	dacl, _, _ := sd.DACL()
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func rawOf(t *testing.T, path string) string {
	t.Helper()
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "open: " + err.Error()
	}
	defer windows.CloseHandle(h)
	sd, err := readSD(h)
	if err != nil {
		return "read: " + err.Error()
	}
	return sd.String()
}

func writeAs(t *testing.T, tok windows.Token, path string) error {
	return openAs(t, tok, path, windows.FILE_WRITE_DATA, windows.OPEN_EXISTING)
}

func ciShare(t *testing.T) (Accounts, [2]windows.Token, string, *Folder) {
	requireRunners(t)
	a, toks := runners(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	t.Cleanup(func() { f.Close() })
	if _, err := f.Apply(a, true); err != nil {
		t.Fatalf("Apply(write): %v", err)
	}
	t.Logf("accounts: runner1 %s runner2 %s member %s", a.Runners[0], a.Runners[1], a.Member)
	return a, toks, dir, f
}

// E2: a handle kept across the switch to read-only.
func TestCIE2(t *testing.T) {
	a, toks, dir, f := ciShare(t)
	p := filepath.Join(dir, "kept.txt")
	h, err := createAs(t, toks[0], p, windows.GENERIC_WRITE|windows.WRITE_DAC|windows.READ_CONTROL, false)
	if err != nil {
		t.Fatalf("runner 1 making kept.txt: %v", err)
	}
	defer windows.CloseHandle(h)
	t.Logf("E2 kept.txt after making: %s", rawOf(t, p))
	res, err := f.Apply(a, false)
	t.Logf("E2 switch to read-only: %+v %v", res, err)
	t.Logf("E2 kept.txt after switch: %s", rawOf(t, p))
	err = protectFor(h, "D:P(A;;FA;;;WD)")
	t.Logf("E2 D:P(A;;FA;;;WD) through the old handle: %v", err)
	t.Logf("E2 kept.txt now: %s", rawOf(t, p))
	t.Logf("E2 runner 2 opening kept.txt for writing: %v", writeAs(t, toks[1], p))
	t.Logf("E2 runner 1 opening kept.txt for writing: %v", writeAs(t, toks[0], p))
}

// E3: a rename during the walk.
func TestCIE3(t *testing.T) {
	a, toks, dir, f := ciShare(t)
	for _, n := range []string{"a.txt", "z.txt"} {
		h, err := createAs(t, toks[0], filepath.Join(dir, n), windows.GENERIC_WRITE|windows.WRITE_DAC|windows.READ_CONTROL, false)
		if err != nil {
			t.Fatalf("runner 1 making %s: %v", n, err)
		}
		if n == "z.txt" {
			t.Logf("E3 z.txt D:P(A;;FA;;;runner1): %v", protectFor(h, "D:P(A;;FA;;;"+a.Runners[0].String()+")"))
		}
		windows.CloseHandle(h)
	}
	renamed := "not tried"
	t.Cleanup(func() { walkHook = nil })
	walkHook = func(rel string) {
		if rel == "z.txt" {
			err := as(t, toks[0], func() error { return os.Rename(filepath.Join(dir, "z.txt"), filepath.Join(dir, "y.txt")) })
			renamed = "err=" + errString(err)
		}
	}
	res, err := f.Apply(a, false)
	walkHook = nil
	t.Logf("E3 rename z.txt to y.txt as runner 1 in walkHook: %s", renamed)
	t.Logf("E3 switch to read-only: %+v %v", res, err)
	for _, n := range []string{"a.txt", "y.txt", "z.txt"} {
		p := filepath.Join(dir, n)
		t.Logf("E3 %s: %s; runner 1 write: %v; runner 2 write: %v", n, rawOf(t, p), writeAs(t, toks[0], p), writeAs(t, toks[1], p))
	}
}

func errString(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// E4: an item's own allow entry for Authenticated Users.
func TestCIE4(t *testing.T) {
	requireRunners(t)
	a, toks := runners(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	p := filepath.Join(dir, "own.txt")
	writeFile(t, p)
	au, _ := windows.StringToSid("S-1-5-11")
	addEntries(t, p, windows.EXPLICIT_ACCESS{AccessPermissions: 0x1301bf, AccessMode: windows.GRANT_ACCESS, Inheritance: windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(au)}})
	t.Logf("E4 top: %s", rawOf(t, dir))
	t.Logf("E4 own.txt before: %s", rawOf(t, p))
	f := hold(t, dir)
	defer f.Close()
	res, err := f.Apply(a, false)
	t.Logf("E4 Apply(read-only): %+v %v", res, err)
	t.Logf("E4 own.txt after: %s", rawOf(t, p))
	o, err := f.OtherWrite(a)
	t.Logf("E4 OtherWrite: %v %v", o, err)
	t.Logf("E4 runner 1 write: %v; runner 2 write: %v", writeAs(t, toks[0], p), writeAs(t, toks[1], p))
}

// E6: one SetKernelObjectSecurity call with OWNER and DACL together.
func TestCIE6(t *testing.T) {
	a, toks, dir, _ := ciShare(t)
	p := filepath.Join(dir, "r.txt")
	h, err := createAs(t, toks[0], p, windows.GENERIC_WRITE|windows.WRITE_DAC|windows.READ_CONTROL, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("E6 protect: %v", protectFor(h, "D:P(A;;FA;;;"+a.Runners[0].String()+")"))
	windows.CloseHandle(h)
	t.Logf("E6 before: %s", rawOf(t, p))
	err = withPrivileges(func(windows.Token) error {
		pp, _ := windows.UTF16PtrFromString(p)
		h, err := windows.CreateFile(pp, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(h)
		sd, err := windows.SecurityDescriptorFromString("O:" + a.Member.String() + "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;" + a.Runners[0].String() + ")")
		if err != nil {
			return err
		}
		if err := sd.SetControl(windows.SE_DACL_AUTO_INHERITED|windows.SE_DACL_AUTO_INHERIT_REQ|windows.SE_DACL_PROTECTED, windows.SE_DACL_AUTO_INHERITED|windows.SE_DACL_AUTO_INHERIT_REQ); err != nil {
			return err
		}
		c, _, _ := sd.Control()
		t.Logf("E6 control asked: %#04x", c)
		return windows.SetKernelObjectSecurity(h, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, sd)
	})
	t.Logf("E6 SetKernelObjectSecurity(OWNER|DACL): %v", err)
	pp, _ := windows.UTF16PtrFromString(p)
	h2, err := windows.CreateFile(pp, windows.READ_CONTROL, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err == nil {
		sd, _ := readSD(h2)
		c, _, _ := sd.Control()
		t.Logf("E6 after: %s control %#04x (AI %v, AIR %v, P %v)", sd.String(), c, c&windows.SE_DACL_AUTO_INHERITED != 0, c&windows.SE_DACL_AUTO_INHERIT_REQ != 0, c&windows.SE_DACL_PROTECTED != 0)
		windows.CloseHandle(h2)
	}
}

func ciSetTag(h windows.Handle, tag uint32) error {
	buf := make([]byte, 24+4)
	binary.LittleEndian.PutUint32(buf, tag)
	buf[4] = 4
	copy(buf[8:24], []byte("vettid-test-tag!"))
	var n uint32
	return windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
}

// E7: a folder with a made-up name-surrogate tag, as runner 1.
func TestCIE7(t *testing.T) {
	a, toks, dir, f := ciShare(t)
	X := filepath.Join(dir, "X")
	for _, tag := range []uint32{0x30000777, 0x20000777} {
		os.Remove(X)
		h, err := createAs(t, toks[0], X, windows.FILE_WRITE_ATTRIBUTES|windows.FILE_TRAVERSE|0x2|windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE, true)
		if err != nil {
			t.Fatalf("runner 1 making X: %v", err)
		}
		// keep.txt first: tag the non-empty X.
		var kerr error
		as(t, toks[0], func() error {
			kp, _ := windows.UTF16PtrFromString(filepath.Join(X, "keep.txt"))
			kh, err := windows.CreateFile(kp, windows.GENERIC_WRITE, 0, nil, windows.CREATE_NEW, 0, 0)
			kerr = err
			if err == nil {
				windows.CloseHandle(kh)
			}
			return nil
		})
		var terr error
		as(t, toks[0], func() error { terr = ciSetTag(h, tag); return nil })
		t.Logf("E7 tag %#x: keep.txt made %v; tag on non-empty X as runner 1: %v", tag, errString(kerr), errString(terr))
		if terr != nil {
			os.Remove(filepath.Join(X, "keep.txt"))
			as(t, toks[0], func() error { terr = ciSetTag(h, tag); return nil })
			t.Logf("E7 tag %#x on the empty X as runner 1: %v", tag, errString(terr))
			if terr == nil {
				var cerr error
				as(t, toks[0], func() error {
					n, _ := windows.NewNTUnicodeString("keep.txt")
					oa := windows.OBJECT_ATTRIBUTES{RootDirectory: h, ObjectName: n}
					oa.Length = uint32(unsafe.Sizeof(oa))
					var kh windows.Handle
					var iosb windows.IO_STATUS_BLOCK
					cerr = windows.NtCreateFile(&kh, windows.FILE_WRITE_DATA|windows.SYNCHRONIZE, &oa, &iosb, nil, 0, windows.FILE_SHARE_READ, windows.FILE_CREATE,
						windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
					if cerr == nil {
						windows.CloseHandle(kh)
					}
					return nil
				})
				t.Logf("E7 create keep.txt relative to tagged X as runner 1: %v", errString(cerr))
				// Move a file in by handle (NtSetInformationFile, FileRenameInformation, RootDirectory = X).
				src := filepath.Join(dir, "src.txt")
				sh, err := createAs(t, toks[0], src, windows.DELETE|windows.SYNCHRONIZE|windows.FILE_WRITE_DATA, false)
				if err == nil {
					name := utf16.Encode([]rune("moved.txt"))
					buf := make([]byte, 20+2*len(name))
					binary.LittleEndian.PutUint64(buf[8:], uint64(h))
					binary.LittleEndian.PutUint32(buf[16:], uint32(2*len(name)))
					for i, c := range name {
						binary.LittleEndian.PutUint16(buf[20+2*i:], c)
					}
					var iosb windows.IO_STATUS_BLOCK
					var rerr error
					as(t, toks[0], func() error {
						rerr = windows.NtSetInformationFile(sh, &iosb, &buf[0], uint32(len(buf)), windows.FileRenameInformation)
						return nil
					})
					t.Logf("E7 move a file into tagged X by handle as runner 1: %v", errString(rerr))
					windows.CloseHandle(sh)
				}
			}
		}
		windows.CloseHandle(h)
		res, err := f.Apply(a, false)
		t.Logf("E7 tag %#x: switch to read-only: %+v %v", tag, res, err)
		var oerr error
		as(t, toks[0], func() error {
			xp, _ := windows.UTF16PtrFromString(X)
			xh, err := windows.CreateFile(xp, windows.FILE_TRAVERSE|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
				windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
			if err != nil {
				oerr = err
				return nil
			}
			defer windows.CloseHandle(xh)
			for _, name := range []string{"keep.txt", "moved.txt"} {
				n, _ := windows.NewNTUnicodeString(name)
				oa := windows.OBJECT_ATTRIBUTES{RootDirectory: xh, ObjectName: n}
				oa.Length = uint32(unsafe.Sizeof(oa))
				var kh windows.Handle
				var iosb windows.IO_STATUS_BLOCK
				err := windows.NtCreateFile(&kh, windows.FILE_WRITE_DATA|windows.SYNCHRONIZE, &oa, &iosb, nil, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN,
					windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
				t.Logf("E7 tag %#x: runner 1 opening X then %s for FILE_WRITE_DATA: %v", tag, name, errString(err))
				if err == nil {
					windows.CloseHandle(kh)
				}
			}
			return nil
		})
		if oerr != nil {
			t.Logf("E7 tag %#x: runner 1 opening X: %v", tag, oerr)
		}
		if _, err := f.Apply(a, true); err != nil {
			t.Logf("E7 back to write: %v", err)
		}
	}
}

// E1 with a directory symlink, if the elevated account can set one.
func TestCIE1Symlink(t *testing.T) {
	requireRunners(t)
	fileRights := uint32(windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
	for _, attrs := range []uint32{0, objDontReparse} {
		base := realTemp(t)
		S, T := filepath.Join(base, "S"), filepath.Join(base, "T")
		mkdirs(t, filepath.Join(S, "d"))
		mkdirs(t, T)
		writeFile(t, filepath.Join(S, "d", "x.txt"))
		writeFile(t, filepath.Join(T, "x.txt"))
		f := hold(t, S)
		dh, err := ntOpen(f.h, "d", fileRights|fileTraverse, windows.FILE_DIRECTORY_FILE)
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(filepath.Join(S, "d", "x.txt"))
		err = withSymlinkPrivilege(func() error { return setReparse(filepath.Join(S, "d"), T, true) })
		t.Logf("E1 symlink attrs %#x: set dir symlink on held d: %v", attrs, errString(err))
		if err == nil {
			h, err := ntOpenAttr(dh, "x.txt", fileRights, windows.FILE_NON_DIRECTORY_FILE, attrs)
			if err != nil {
				t.Logf("E1 symlink attrs %#x: open x.txt relative to held d: %v (%#x)", attrs, err, uint32(err.(windows.NTStatus)))
			} else {
				t.Logf("E1 symlink attrs %#x: OPENED, final path %s", attrs, finalOf(h))
				windows.CloseHandle(h)
			}
		}
		windows.CloseHandle(dh)
		f.Close()
	}
}

func withSymlinkPrivilege(fn func() error) error {
	return withPrivileges(func(tok windows.Token) error {
		var luid windows.LUID
		p, _ := windows.UTF16PtrFromString("SeCreateSymbolicLinkPrivilege")
		if err := windows.LookupPrivilegeValue(nil, p, &luid); err != nil {
			return err
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		procAdjustPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
		return fn()
	})
}
