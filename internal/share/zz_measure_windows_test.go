package share

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const objDontReparse = 0x1000

func ntOpenAttr(root windows.Handle, name string, rights, opts, attrs uint32) (windows.Handle, error) {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: root, ObjectName: n, Attributes: attrs}
	oa.Length = uint32(unsafe.Sizeof(oa))
	opts |= windows.FILE_OPEN_REPARSE_POINT | windows.FILE_OPEN_FOR_BACKUP_INTENT | windows.FILE_SYNCHRONOUS_IO_NONALERT
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, rights, &oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, opts, 0, 0)
	return h, err
}

func finalOf(h windows.Handle) string {
	buf := make([]uint16, 1024)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "final path: " + err.Error()
	}
	return windows.UTF16ToString(buf[:n])
}

// setReparse puts a mount point (symlink=false) or a directory symlink on
// the empty folder p, in place, pointing at target.
func setReparse(p, target string, symlink bool) error {
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	sub := utf16.Encode([]rune(`\??\` + target))
	pr := utf16.Encode([]rune(target))
	var hdr []byte
	tag := uint32(0xA0000003)
	extra := 0
	if symlink {
		tag, extra = 0xA000000C, 4
	}
	pathBytes := (len(sub)+1+len(pr)+1)*2
	dataLen := 8 + extra + pathBytes
	hdr = make([]byte, 8+dataLen)
	binary.LittleEndian.PutUint32(hdr[0:], tag)
	binary.LittleEndian.PutUint16(hdr[4:], uint16(dataLen))
	binary.LittleEndian.PutUint16(hdr[8:], 0)
	binary.LittleEndian.PutUint16(hdr[10:], uint16(len(sub)*2))
	binary.LittleEndian.PutUint16(hdr[12:], uint16((len(sub)+1)*2))
	binary.LittleEndian.PutUint16(hdr[14:], uint16(len(pr)*2))
	off := 16 + extra
	for i, c := range sub {
		binary.LittleEndian.PutUint16(hdr[off+2*i:], c)
	}
	off += (len(sub) + 1) * 2
	for i, c := range pr {
		binary.LittleEndian.PutUint16(hdr[off+2*i:], c)
	}
	var n uint32
	return windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &hdr[0], uint32(len(hdr)), nil, 0, &n, nil)
}

func TestMeasureE1(t *testing.T) {
	fileRights := uint32(windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
	dirRights := fileRights | fileTraverse
	for _, c := range []struct {
		name    string
		symlink bool
		attrs   uint32
	}{{"mount point", false, 0}, {"mount point + OBJ_DONT_REPARSE", false, objDontReparse},
		{"dir symlink", true, 0}, {"dir symlink + OBJ_DONT_REPARSE", true, objDontReparse}} {
		base := realTemp(t)
		S, T := filepath.Join(base, "S"), filepath.Join(base, "T")
		mkdirs(t, filepath.Join(S, "d"))
		mkdirs(t, T)
		writeFile(t, filepath.Join(S, "d", "x.txt"))
		writeFile(t, filepath.Join(T, "x.txt"))
		f := hold(t, S)
		dh, err := ntOpen(f.h, "d", dirRights, windows.FILE_DIRECTORY_FILE)
		if err != nil {
			t.Fatalf("%s: holding d: %v", c.name, err)
		}
		if err := os.Remove(filepath.Join(S, "d", "x.txt")); err != nil {
			t.Logf("%s: delete x.txt: %v", c.name, err)
		}
		if err := setReparse(filepath.Join(S, "d"), T, c.symlink); err != nil {
			t.Logf("%s: set reparse on held d: %v", c.name, err)
			windows.CloseHandle(dh)
			f.Close()
			continue
		}
		t.Logf("%s: d is now a reparse point (held handle still open)", c.name)
		h, err := ntOpenAttr(dh, "x.txt", fileRights, windows.FILE_NON_DIRECTORY_FILE, c.attrs)
		if err != nil {
			t.Logf("%s: open x.txt relative to held d: %v (%#x)", c.name, err, uint32(err.(windows.NTStatus)))
		} else {
			t.Logf("%s: open x.txt relative to held d: OPENED, final path %s", c.name, finalOf(h))
			windows.CloseHandle(h)
		}
		windows.CloseHandle(dh)
		f.Close()
	}

	// A child junction opened with OBJ_DONT_REPARSE + FILE_OPEN_REPARSE_POINT.
	base := realTemp(t)
	S2, T2 := filepath.Join(base, "S2"), filepath.Join(base, "T2")
	mkdirs(t, S2)
	mkdirs(t, T2)
	junction(t, filepath.Join(S2, "j"), T2)
	f := hold(t, S2)
	defer f.Close()
	for _, attrs := range []uint32{0, objDontReparse} {
		h, err := ntOpenAttr(f.h, "j", dirRights, windows.FILE_DIRECTORY_FILE, attrs)
		if err != nil {
			t.Logf("child junction, attrs %#x: %v", attrs, err)
			continue
		}
		var fi windows.ByHandleFileInformation
		windows.GetFileInformationByHandle(h, &fi)
		t.Logf("child junction, attrs %#x: opened, reparse attr %v, final path %s", attrs, fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, finalOf(h))
		windows.CloseHandle(h)
	}
}

// End to end: in walkHook for d\x.txt (the walk inside d), d becomes a
// mount point to T; T\x.txt's stored descriptor before and after.
func TestMeasureE1Walk(t *testing.T) {
	for _, mode := range []string{"read-only", "write"} {
		a := testAccounts(t)
		base := realTemp(t)
		S, T := filepath.Join(base, "S"), filepath.Join(base, "T")
		mkdirs(t, filepath.Join(S, "d"))
		mkdirs(t, T)
		writeFile(t, filepath.Join(S, "d", "x.txt"))
		tx := filepath.Join(T, "x.txt")
		writeFile(t, tx)
		before := sddl(t, tx)
		beforeT := sddl(t, T)
		swapped := ""
		walkHook = func(rel string) {
			if rel == `d\x.txt` {
				if err := os.Remove(filepath.Join(S, "d", "x.txt")); err != nil {
					swapped = "delete: " + err.Error()
					return
				}
				if err := setReparse(filepath.Join(S, "d"), T, false); err != nil {
					swapped = "reparse: " + err.Error()
					return
				}
				swapped = "yes"
			}
		}
		f := hold(t, S)
		res, err := f.Apply(a, mode == "write")
		walkHook = nil
		f.Close()
		t.Logf("%s: swapped=%s Apply=%+v err=%v", mode, swapped, res, err)
		t.Logf("%s: T\\x.txt unchanged=%v; T unchanged=%v", mode, before == sddl(t, tx), beforeT == sddl(t, T))
		if before != sddl(t, tx) {
			t.Logf("before %s\nafter  %s", before, sddl(t, tx))
		}
	}
}

func TestMeasureE5(t *testing.T) {
	A := testAccounts(t)
	B, err := ParseAccounts([]string{"S-1-5-21-1000000001-1000000002-1000000003-3001", "S-1-5-21-1000000001-1000000002-1000000003-3002"}, A.Member.String())
	if err != nil {
		t.Fatal(err)
	}
	base := realTemp(t)
	dir := filepath.Join(base, "shared")
	mkdirs(t, filepath.Join(dir, "sub"))
	file := filepath.Join(dir, "sub", "f.txt")
	writeFile(t, file)
	f := hold(t, dir)
	defer f.Close()
	show := func(step string, res WalkResult, err error) {
		fa, _ := f.Entries(A)
		fb, _ := f.Entries(B)
		t.Logf("%s: result %+v err %v\n  A: %s\n  B: %s\n  folder: %s\n  sub\\f.txt: %s", step, res, err, fa, fb, sddl(t, dir), sddl(t, file))
	}
	r, err := f.Apply(A, false)
	show("1 Apply(A, read-only)", r, err)
	r, err = f.Apply(B, false)
	show("2 Apply(B, read-only)", r, err)
	r, err = f.Remove(A)
	show("3 Remove(A)", r, err)
	r, err = f.Apply(A, true)
	show("4 Apply(A, write)", r, err)
	if o, err := f.OtherWrite(B); true {
		t.Logf("OtherWrite(B) after 4: %v %v", o, err)
	}
}

func setGUIDTag(p string, tag uint32) error {
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	buf := make([]byte, 24+4)
	binary.LittleEndian.PutUint32(buf, tag)
	buf[4] = 4
	copy(buf[8:24], []byte("vettid-test-tag!"))
	var n uint32
	return windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &buf[0], uint32(len(buf)), nil, 0, &n, nil)
}

func TestMeasureE7(t *testing.T) {
	a := testAccounts(t)
	base := realTemp(t)
	dir := filepath.Join(base, "shared")
	X := filepath.Join(dir, "X")
	mkdirs(t, dir)
	f := hold(t, dir)
	defer f.Close()
	if _, err := f.Apply(a, true); err != nil {
		t.Fatal(err)
	}
	mkdirs(t, X)
	writeFile(t, filepath.Join(X, "keep.txt"))
	err := setGUIDTag(X, 0x20000777)
	t.Logf("tag 0x30000777 on a non-empty X: %v", err)
	if err != nil {
		os.Remove(filepath.Join(X, "keep.txt"))
		err = setGUIDTag(X, 0x20000777)
		t.Logf("tag 0x30000777 on the empty X: %v", err)
		if err != nil {
			return
		}
		u, _ := windows.UTF16PtrFromString(X)
		xh, err := windows.CreateFile(u, windows.FILE_LIST_DIRECTORY|0x2|windows.FILE_TRAVERSE|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			t.Logf("open tagged X: %v", err)
			return
		}
		n, _ := windows.NewNTUnicodeString("keep.txt")
		oa := windows.OBJECT_ATTRIBUTES{RootDirectory: xh, ObjectName: n}
		oa.Length = uint32(unsafe.Sizeof(oa))
		var h windows.Handle
		var iosb windows.IO_STATUS_BLOCK
		err = windows.NtCreateFile(&h, windows.FILE_WRITE_DATA|windows.SYNCHRONIZE, &oa, &iosb, nil, 0, windows.FILE_SHARE_READ, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
		t.Logf("create keep.txt relative to tagged X: %v", err)
		if err == nil {
			windows.CloseHandle(h)
		}
		windows.CloseHandle(xh)
	}
	// Protected list of its own, as runner 1 would set it.
	kp, _ := windows.UTF16PtrFromString(filepath.Join(X, "keep.txt"))
	_ = kp
	before := ""
	{
		u, _ := windows.UTF16PtrFromString(X)
		xh, err := windows.CreateFile(u, windows.FILE_TRAVERSE|windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			t.Fatalf("open X: %v", err)
		}
		sd, _ := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + testRunner1 + ")(A;;FA;;;" + a.Member.String() + ")")
		h, err := ntOpenAttr(xh, "keep.txt", windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_NON_DIRECTORY_FILE, 0)
		if err != nil {
			t.Fatalf("open keep.txt via X: %v", err)
		}
		dacl, _, _ := sd.DACL()
		if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
		rs, _ := readSD(h)
		before = rs.String()
		windows.CloseHandle(h)
		windows.CloseHandle(xh)
	}
	res, err := f.Apply(a, false)
	t.Logf("switch to read-only: result %+v err %v", res, err)
	u, _ := windows.UTF16PtrFromString(X)
	xh, err := windows.CreateFile(u, windows.FILE_TRAVERSE|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatalf("open X after: %v", err)
	}
	defer windows.CloseHandle(xh)
	h, err := ntOpenAttr(xh, "keep.txt", windows.READ_CONTROL, windows.FILE_NON_DIRECTORY_FILE, 0)
	if err == nil {
		rs, _ := readSD(h)
		t.Logf("keep.txt list unchanged by the walk: %v (%s)", rs.String() == before, rs.String())
		windows.CloseHandle(h)
	}
	n, _ := windows.NewNTUnicodeString("keep.txt")
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: xh, ObjectName: n}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var wh windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&wh, windows.FILE_WRITE_DATA|windows.SYNCHRONIZE, &oa, &iosb, nil, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	t.Logf("open keep.txt for FILE_WRITE_DATA relative to X (as this user, who is also in the list): %v", err)
	if err == nil {
		windows.CloseHandle(wh)
	}
}

func TestMeasureE7Tags(t *testing.T) {
	for _, tag := range []uint32{0x30000777, 0x20000777, 0x10000777, 0x00000777, 0xA0000777, 0xB0000777, 0x80000777, 0x90000777} {
		X := filepath.Join(realTemp(t), "X")
		mkdirs(t, X)
		t.Logf("tag %#08x on an empty folder (GUID buffer): %v", tag, setGUIDTag(X, tag))
	}
}

func TestMeasureE7Rename(t *testing.T) {
	base := realTemp(t)
	X := filepath.Join(base, "X")
	mkdirs(t, X)
	src := filepath.Join(base, "keep.txt")
	writeFile(t, src)
	if err := setGUIDTag(X, 0x20000777); err != nil {
		t.Fatal(err)
	}
	u, _ := windows.UTF16PtrFromString(X)
	xh, err := windows.CreateFile(u, windows.FILE_TRAVERSE|0x2|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatalf("open X: %v", err)
	}
	defer windows.CloseHandle(xh)
	s, _ := windows.UTF16PtrFromString(src)
	fh, err := windows.CreateFile(s, windows.DELETE|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(fh)
	name := utf16.Encode([]rune("keep.txt"))
	// FILE_RENAME_INFO: ReplaceIfExists (1, padded to 8), RootDirectory (8), FileNameLength (4), FileName.
	buf := make([]byte, 20+2*len(name)+2)
	binary.LittleEndian.PutUint64(buf[8:], uint64(xh))
	binary.LittleEndian.PutUint32(buf[16:], uint32(2*len(name)))
	for i, c := range name {
		binary.LittleEndian.PutUint16(buf[20+2*i:], c)
	}
	err = windows.SetFileInformationByHandle(fh, windows.FileRenameInfo, &buf[0], uint32(len(buf)))
	t.Logf("rename keep.txt into the tagged X by handle: %v", err)
	err = os.Rename(src, filepath.Join(X, "keep2.txt"))
	t.Logf("rename by path into X: %v", err)
	// Clean up the tag so TempDir can be removed.
	h2, _ := windows.CreateFile(u, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	del := make([]byte, 24)
	binary.LittleEndian.PutUint32(del, 0x20000777)
	copy(del[8:24], []byte("vettid-test-tag!"))
	var n uint32
	windows.DeviceIoControl(h2, windows.FSCTL_DELETE_REPARSE_POINT, &del[0], 24, nil, 0, &n, nil)
	windows.CloseHandle(h2)
}
