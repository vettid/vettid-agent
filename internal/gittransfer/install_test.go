package gittransfer

import (
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRoot(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Git for Windows layouts")
	}
	for _, c := range []struct{ program, root string }{
		{`C:\Program Files\Git\cmd\git.exe`, `C:\Program Files\Git`},
		{`C:\Program Files\Git\bin\git.exe`, `C:\Program Files\Git`},
		{`C:\Program Files\Git\ucrt64\bin\git.exe`, `C:\Program Files\Git`},
		{`C:\Program Files\Git\mingw64\bin\git.exe`, `C:\Program Files\Git`},
		{`C:\Program Files\Git\clangarm64\bin\git.exe`, `C:\Program Files\Git`},
		{`C:\Program Files\Git\CMD\GIT.EXE`, `C:\Program Files\Git`},
	} {
		got, err := Root(c.program)
		if err != nil || got != c.root {
			t.Errorf("Root(%q) = %q, %v; want %q", c.program, got, err, c.root)
		}
	}
	for _, p := range []string{
		`C:\tools\git.exe`,
		`C:\Program Files\Git\cmd\gitk.exe`,
		`C:\Program Files\Git\libexec\git-core\git.exe`,
		`git.exe`,
		`C:\Program Files\Git\cmd\..\cmd\git.exe`,
	} {
		if _, err := Root(p); !errors.Is(err, ErrNotProtected) {
			t.Errorf("Root(%q): %v; want ErrNotProtected", p, err)
		}
	}
}

// TestCheckInstallationWalksRoot: the check is applied to the root, never
// to the pinned program's own folder alone, and its refusal is
// git_not_protected.
func TestCheckInstallationWalksRoot(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Git for Windows layouts")
	}
	old := adminOnlyTree
	t.Cleanup(func() { adminOnlyTree = old })
	var got string
	adminOnlyTree = func(root string) error { got = root; return nil }
	prog := filepath.Join(`C:\Program Files\Git`, "ucrt64", "bin", "git.exe")
	if err := CheckInstallation(prog); err != nil || got != `C:\Program Files\Git` {
		t.Fatalf("CheckInstallation: %v, walked %q", err, got)
	}
	adminOnlyTree = func(string) error { return errors.New("a DLL is writable") }
	if err := CheckInstallation(prog); !errors.Is(err, ErrNotProtected) {
		t.Fatalf("CheckInstallation with a writable file: %v; want ErrNotProtected", err)
	}
}

// TestCheckInstallationReal: the real walk of this machine's Git for
// Windows, if it is installed in Program Files. A stock installation
// may hold files owned by the account that installed it, which are
// refused; the test then checks only that the refusal is
// git_not_protected and names the fix, and logs what it found.
func TestCheckInstallationReal(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	prog := `C:\Program Files\Git\cmd\git.exe`
	if m, _ := filepath.Glob(prog); len(m) == 0 {
		t.Skip("Git for Windows is not installed in Program Files")
	}
	err := CheckInstallation(prog)
	t.Logf("CheckInstallation(%s): %v", prog, err)
	if err != nil && (!errors.Is(err, ErrNotProtected) || !strings.Contains(err.Error(), "/setowner *S-1-5-32-544")) {
		t.Fatalf("CheckInstallation: %v; want nil, or git_not_protected naming the fix", err)
	}
}
