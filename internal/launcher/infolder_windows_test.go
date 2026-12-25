//go:build windows

package launcher

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// InFolderExact keeps case, the drive letter aside: proj and PROJ are
// two folders.
func TestInFolderExact(t *testing.T) {
	for _, c := range []struct {
		path, folder string
		in           bool
	}{
		{`C:\m\proj`, `C:\m\proj`, true},
		{`C:\m\proj\src`, `C:\m\proj`, true},
		{`C:\m\proj\src`, `C:\m\proj\`, true},
		{`C:\m\PROJ\src`, `C:\m\proj`, false},
		{`c:\m\proj\src`, `C:\m\proj`, true},
		{`C:\m\proj`, `c:\m\proj`, true},
		{`D:\m\proj`, `C:\m\proj`, false},
		{`C:\m\PROJ`, `C:\m\proj`, false},
		{`C:\m\projects`, `C:\m\proj`, false},
		{`C:\x`, `C:\`, true},
		{`C:\m\..\proj`, `C:\m`, false},
		{`C:\m\proj`, `C:`, false},
	} {
		if got := InFolderExact(c.path, c.folder); got != c.in {
			t.Errorf("InFolderExact(%q, %q) = %v, want %v", c.path, c.folder, got, c.in)
		}
	}
}

func TestInFolder(t *testing.T) {
	for _, c := range []struct {
		path, folder string
		in           bool
	}{
		{`C:\Users\m\proj`, `C:\Users\m\proj`, true},
		{`C:\Users\m\proj\`, `c:/users/M/PROJ`, true},
		{`C:\Users\m\proj\src\x`, `C:\Users\m\proj`, true},
		{`C:\Users\m\proj`, `C:\Users\m\proj\src`, false},
		{`C:\Users\m\projects`, `C:\Users\m\proj`, false},
		{`C:\Users\m\proj2\a`, `C:\Users\m\proj`, false},
		{`D:\Users\m\proj`, `C:\Users\m\proj`, false},
		{`C:\x`, `C:\`, true},
		{`C:\`, `C:\x`, false},
		{`C:\Users\Ä\a`, `C:\Users\ä`, true},
		{``, `C:\x`, false},
		{`C:\x`, ``, false},
		{`\\server\share\x`, `\\server\share`, false},
		{`x\y`, `x`, false},
		{"C:\\x\x00\\y", `C:\x`, false},
		// Only clean drive paths, on either side.
		{`C:\x`, `C:`, false},
		{`C:x`, `C:\`, false},
		{`C:\x`, `C:x`, false},
		{`C:\a\.\b`, `C:\a`, false},
		{`C:\a\..\b`, `C:\a`, false},
		{`C:\b`, `C:\a\..`, false},
		{`C:\a\b`, `C:\a\.`, false},
		{`C:\a\\b`, `C:\a`, false},
		{`C:\a\\`, `C:\a`, false},
		{`C:\a:s\b`, `C:\a:s`, false},
		{`C:\`, `C:\`, true},
		{`C:\\`, `C:\`, false},
		{`C:\x`, `C:\\`, false},
		// The prefix is cut in UTF-16 units, not bytes: U+023A (two bytes)
		// folds to U+2C65 (three).
		{`C:\Ⱥ\a`, `C:\ⱥ`, true},
		{`C:\ⱥ\a`, `C:\Ⱥ`, true},
		{`C:\Ⱥb\a`, `C:\ⱥ`, false},
	} {
		if got := InFolder(c.path, c.folder); got != c.in {
			t.Errorf("InFolder(%q, %q) = %v, want %v", c.path, c.folder, got, c.in)
		}
	}
}

// Under a folder with case sensitivity on, proj and PROJ are two folders,
// and their final paths keep each one's case: InFolder takes PROJ for
// proj, InFolderExact does not.
func TestInFolderCaseSensitiveDir(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cs := filepath.Join(dir, "cs")
	if err := os.Mkdir(cs, 0o755); err != nil {
		t.Fatal(err)
	}
	u, _ := windows.UTF16PtrFromString(cs)
	h, err := windows.CreateFile(u, windows.FILE_WRITE_ATTRIBUTES|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	// FileCaseSensitiveInfo (23), FILE_CS_FLAG_CASE_SENSITIVE_DIR.
	flags := uint32(1)
	err = windows.SetFileInformationByHandle(h, 23, (*byte)(unsafe.Pointer(&flags)), 4)
	windows.CloseHandle(h)
	if err != nil {
		t.Skipf("case sensitivity can't be set here: %v", err)
	}
	final := func(name string) string {
		t.Helper()
		p := filepath.Join(cs, name)
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
		u, _ := windows.UTF16PtrFromString(p)
		h, err := windows.CreateFile(u, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(h)
		f, err := finalPath(h)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	lower, upper := final("proj"), final("PROJ")
	if lower == upper || !strings.HasSuffix(lower, `\proj`) || !strings.HasSuffix(upper, `\PROJ`) {
		t.Fatalf("final paths %q and %q", lower, upper)
	}
	if !InFolder(upper, lower) {
		t.Errorf("InFolder(%q, %q) = false; it compares without case", upper, lower)
	}
	if InFolderExact(upper, lower) || !InFolderExact(lower, lower) {
		t.Errorf("InFolderExact takes %q for %q", upper, lower)
	}
}
