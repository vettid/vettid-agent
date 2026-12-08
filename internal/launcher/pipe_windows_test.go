//go:build windows

package launcher

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestPipeOpenExact: the run pipes grant the logon SID exactly
// FILE_WRITE_DATA|SYNCHRONIZE (report) and
// FILE_READ_DATA|FILE_READ_ATTRIBUTES|SYNCHRONIZE (secret). Here they
// grant this user just that. CreateFile is refused on the report pipe,
// because it adds FILE_READ_ATTRIBUTES; openPipe asks for exactly the
// rights and moves data on both. Runs as any user.
func TestPipeOpenExact(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := u.User.Sid.String()
	w := &world{t: t, service: "S-1-5-18", logon: me}

	rp := w.pipe(true, fmt.Sprintf("D:P(A;;FA;;;SY)(A;;0x100002;;;%s)", me))
	n, _ := windows.UTF16PtrFromString(rp.name)
	h, err := windows.CreateFile(n, reportPipeRights, 0, nil, windows.OPEN_EXISTING, windows.SECURITY_SQOS_PRESENT|0x00010000, 0)
	if err == nil {
		windows.CloseHandle(h)
		t.Fatal("CreateFile opened the write-only report pipe; the exact open is not needed")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("CreateFile on the report pipe: %v", err)
	}
	c, err := openPipe(rp.name, reportPipeRights)
	if err != nil {
		t.Fatalf("openPipe on the report pipe: %v", err)
	}
	if err := WriteFrame(&handleWriter{h: c}, &Report{Kind: KindEarly, LogonSID: "S-1-5-5-0-1"}); err != nil {
		t.Fatalf("writing a frame: %v", err)
	}
	windows.CloseHandle(c)
	if r, err := ReadFrame(rp); err != nil || r.LogonSID != "S-1-5-5-0-1" {
		t.Fatalf("reading the frame: %+v, %v", r, err)
	}

	sp := w.pipe(false, fmt.Sprintf("D:P(A;;0x100081;;;SY)(A;;0x100081;;;%s)", me))
	c, err = openPipe(sp.name, secretPipeRights)
	if err != nil {
		t.Fatalf("openPipe on the secret pipe: %v", err)
	}
	defer windows.CloseHandle(c)
	// As the service does: one write, flushed (it returns once the
	// reader has read it all), then the pipe closed.
	wrote := make(chan error, 1)
	go func() {
		_, err := (&handleWriter{h: sp.h}).Write([]byte("value"))
		_ = windows.FlushFileBuffers(sp.h)
		windows.CloseHandle(sp.h)
		sp.h = 0
		wrote <- err
	}()
	got, err := readAll(c, MaxFrame)
	if werr := <-wrote; werr != nil {
		t.Fatal(werr)
	}
	if err != nil || !bytes.Equal(got, []byte("value")) {
		t.Fatalf("reading the secret pipe: %q, %v", got, err)
	}

	for _, bad := range []string{`\\host\pipe\vettid-run-0123456789abcdef`, `\\.\pipe\`, `\\.\pipe\a\b`, `C:\x`} {
		if _, err := openPipe(bad, reportPipeRights); err == nil {
			t.Errorf("openPipe(%q) opened", bad)
		}
	}
}

// TestSameList: a failed read (an empty list string) is never the same as
// anything, an empty string included.
func TestSameList(t *testing.T) {
	for _, c := range []struct {
		got, want string
		same      bool
	}{{"", "", false}, {"", "D:P(A;;FA;;;SY)", false}, {"D:P(A;;FA;;;SY)", "", false}, {"D:P(A;;FA;;;SY)", "D:P(A;;FA;;;SY)", true}} {
		if sameList(c.got, c.want) != c.same {
			t.Errorf("sameList(%q, %q) = %v", c.got, c.want, !c.same)
		}
	}
}

// TestEnvBlock: entries sorted by name without case, the value's entry at
// its place, a variable of its name dropped whatever its case, per-drive
// entries dropped, an empty block two NULs.
func TestEnvBlock(t *testing.T) {
	read := func(b []uint16) []string {
		var out []string
		for len(b) > 1 {
			i := 0
			for b[i] != 0 {
				i++
			}
			out = append(out, windows.UTF16ToString(b[:i]))
			b = b[i+1:]
		}
		return out
	}
	b, err := envBlockFrom(nil, "", nil)
	if err != nil || len(b) != 2 || b[0] != 0 || b[1] != 0 {
		t.Errorf("empty: %v, %v", b, err)
	}
	env := []string{"=C:=C:\\x", "zeta=1", "Path=p", "api_token=old", "Alpha=2"}
	b, err = envBlockFrom(env, "API_TOKEN", []byte("v\u00e9"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(read(b), "|"), "Alpha=2|API_TOKEN=v\u00e9|Path=p|zeta=1"; got != want {
		t.Errorf("block %q, want %q", got, want)
	}
	if b[len(b)-1] != 0 || b[len(b)-2] != 0 {
		t.Error("the block does not end in two NULs")
	}
	b, err = envBlockFrom(env, "", nil)
	if got, want := strings.Join(read(b), "|"), "Alpha=2|api_token=old|Path=p|zeta=1"; err != nil || got != want {
		t.Errorf("no value: %q, %v; want %q", got, err, want)
	}
	// The name is matched in Windows' ordinal order, not by Unicode
	// folding: the Kelvin sign is not "K" there, though strings.EqualFold
	// says it is.
	b, err = envBlockFrom([]string{"\u212a=kelvin", "K=old", "L=l"}, "k", []byte("new"))
	if got, want := strings.Join(read(b), "|"), "k=new|L=l|\u212a=kelvin"; err != nil || got != want {
		t.Errorf("ordinal: %q, %v; want %q", got, err, want)
	}
	// UTF-16 code units, not UTF-8 bytes: U+1F600 (D83D DE00) sorts
	// before U+FF21 (FF21) in Windows' order, after it in a byte sort.
	b, err = envBlockFrom([]string{"Ａ=fullwidth", "\U0001F600=emoji"}, "", nil)
	if got, want := strings.Join(read(b), "|"), "\U0001F600=emoji|Ａ=fullwidth"; err != nil || got != want {
		t.Errorf("UTF-16 order: %q, %v; want %q", got, err, want)
	}
	for _, v := range [][]byte{{0xff}, []byte("a\x00b")} {
		if _, err := envBlockFrom(env, "X", v); err == nil {
			t.Errorf("value %q accepted", v)
		}
	}
}

// TestHoldImage: while the image is held, it can be neither renamed,
// deleted nor opened to write (each a sharing violation), and it can still
// be opened to execute and read, as the program's create does; after the
// close, each succeeds.
func TestHoldImage(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "image.exe")
	if err := os.WriteFile(p, []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _, _, err := holdImage(p)
	if err != nil {
		t.Fatal(err)
	}
	openFor := func(access uint32) error {
		n, _ := windows.UTF16PtrFromString(p)
		x, err := windows.CreateFile(n, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
		if err == nil {
			windows.CloseHandle(x)
		}
		return err
	}
	if err := openFor(windows.FILE_EXECUTE | windows.FILE_READ_DATA); err != nil {
		t.Errorf("an open to execute and read while held: %v", err)
	}
	for name, try := range map[string]func() error{
		"rename": func() error { return os.Rename(p, p+".moved") },
		"delete": func() error { return os.Remove(p) },
		"write":  func() error { return openFor(windows.FILE_WRITE_DATA) },
	} {
		if err := try(); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			t.Errorf("%s while held: %v, want a sharing violation", name, err)
		}
	}
	windows.CloseHandle(h)
	if err := openFor(windows.FILE_WRITE_DATA); err != nil {
		t.Errorf("write after the close: %v", err)
	}
	if err := os.Rename(p, p+".moved"); err != nil {
		t.Errorf("rename after the close: %v", err)
	}
	if err := os.Remove(p + ".moved"); err != nil {
		t.Errorf("delete after the close: %v", err)
	}
}

// TestHoldFolder (any user, this user's token as the program's): a folder
// the token may list is held listable (reopened through the handle); one
// it may only traverse is held without the list right. Either way the
// identity is the folder's, and while it is held a rename and a delete of
// the folder and a rename of its parent are refused; all succeed after
// the close.
func TestHoldFolder(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, listable := range []bool{true, false} {
		t.Run(fmt.Sprintf("listable %v", listable), func(t *testing.T) {
			parent := filepath.Join(t.TempDir(), "p")
			dir := filepath.Join(parent, "cwd")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if !listable {
				// Traverse, attributes, READ_CONTROL and SYNCHRONIZE only; the
				// parent's FILE_DELETE_CHILD still allows a rename or delete.
				if err := setObjectListByPath(dir, fmt.Sprintf("D:P(A;;0x1200a0;;;%s)", u.User.Sid)); err != nil {
					t.Fatal(err)
				}
			}
			h, final, granted, err := holdFolder(dir, tok)
			if err != nil {
				t.Fatal(err)
			}
			if !sameOrdinalIgnoreCase(final, dir) || (granted&windows.FILE_LIST_DIRECTORY != 0) != listable {
				t.Errorf("final %q, granted %#x", final, granted)
			}
			buf := make([]uint64, 512) // 8-byte aligned
			lerr := windows.GetFileInformationByHandleEx(h, windows.FileIdBothDirectoryInfo, (*byte)(unsafe.Pointer(&buf[0])), 8*uint32(len(buf)))
			if (lerr == nil) != listable {
				t.Errorf("listing through the held handle: %v", lerr)
			}
			vol, idx, err := fileID(h)
			if err != nil {
				t.Fatal(err)
			}
			moves := []func() error{
				func() error { return os.Rename(dir, dir+"-moved") },
				func() error { return os.Remove(dir) },
				func() error { return os.Rename(parent, parent+"-moved") },
			}
			for i, m := range moves {
				if err := m(); err == nil {
					t.Errorf("move %d while held: allowed", i)
				}
			}
			windows.CloseHandle(h)
			if err := os.Rename(dir, dir+"-moved"); err != nil {
				t.Errorf("the folder's rename after the close: %v", err)
			}
			h2, err := windows.CreateFile(windows.StringToUTF16Ptr(dir+"-moved"), windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
				windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(h2)
			if v2, i2, err := fileID(h2); err != nil || v2 != vol || i2 != idx {
				t.Errorf("the held identity %d/%d is not the folder's %d/%d (%v)", vol, idx, v2, i2, err)
			}
		})
	}
}

// setObjectListByPath sets a protected list on a file or folder by path.
func setObjectListByPath(path, sddl string) error {
	d, err := dacl(sddl)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, d, nil)
}
