package gittransfer

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/run"
)

func TestRoot(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Git for Windows layouts")
	}
	for _, c := range []struct{ program, root string }{
		{`C:\Program Files\Git\cmd\git.exe`, `C:\Program Files\Git`},
		{`C:\Program Files\Git\CMD\GIT.EXE`, `C:\Program Files\Git`},
	} {
		got, err := Root(c.program)
		if err != nil || got != c.root {
			t.Errorf("Root(%q) = %q, %v; want %q", c.program, got, err, c.root)
		}
	}
	for _, p := range []string{
		`C:\tools\git.exe`,
		`C:\Program Files\Git\bin\git.exe`,
		`C:\Program Files\Git\ucrt64\bin\git.exe`,
		`C:\Program Files\Git\mingw32\bin\git.exe`,
		`C:\Program Files\Git\usr\bin\git.exe`,
		"C:\\Program Files\\Git\\cmd\\git.ex\u212a",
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
	adminOnlyTree = func(_ context.Context, root string, _ func(string) bool) error { got = root; return nil }
	prog := filepath.Join(`C:\Program Files\Git`, "cmd", "git.exe")
	if err := CheckInstallation(context.Background(), prog); err != nil || got != `C:\Program Files\Git` {
		t.Fatalf("CheckInstallation: %v, walked %q", err, got)
	}
	adminOnlyTree = func(context.Context, string, func(string) bool) error { return errors.New("can't be listed") }
	if err := CheckInstallation(context.Background(), prog); !errors.Is(err, ErrNotProtected) {
		t.Fatalf("CheckInstallation with a folder that can't be listed: %v; want ErrNotProtected", err)
	}
	// A stop during the check is the stop's error: not a pass, and not
	// git_not_protected, whose text would blame the installation.
	ctx, cancel := context.WithCancel(context.Background())
	adminOnlyTree = func(ctx context.Context, _ string, _ func(string) bool) error { cancel(); return ctx.Err() }
	if err := CheckInstallation(ctx, prog); !errors.Is(err, context.Canceled) || errors.Is(err, ErrNotProtected) {
		t.Fatalf("CheckInstallation stopped: %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	adminOnlyTree = func(context.Context, string, func(string) bool) error { cancel(); return errors.New("can't be listed") }
	if err := CheckInstallation(ctx, prog); err == nil || errors.Is(err, ErrNotProtected) {
		t.Fatalf("CheckInstallation stopped during a failed listing: %v", err)
	}
	te := &run.TreeError{Root: `C:\Program Files\Git`, Count: 5, Refused: []run.TreeEntry{
		{Path: `C:\Program Files\Git\etc\hosts`, Err: errors.New("is owned by S-1-5-21-1")}}}
	adminOnlyTree = func(context.Context, string, func(string) bool) error { return te }
	err := CheckInstallation(context.Background(), prog)
	var gotTE *run.TreeError
	if !errors.Is(err, ErrNotProtected) || !errors.As(err, &gotTE) || gotTE != te {
		t.Fatalf("CheckInstallation with five files refused: %v; want ErrNotProtected wrapping the tree's error", err)
	}
	for _, want := range []string{"5 entries", `the first is C:\Program Files\Git\etc\hosts, which is owned by S-1-5-21-1`,
		`icacls "C:\Program Files\Git\etc\hosts" /setowner *S-1-5-32-544 /L`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %q lacks %q", err, want)
		}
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
	err := CheckInstallation(context.Background(), prog)
	t.Logf("CheckInstallation(%s): %v", prog, err)
	if err != nil && (!errors.Is(err, ErrNotProtected) || !strings.Contains(err.Error(), "/setowner *S-1-5-32-544 /L")) {
		t.Fatalf("CheckInstallation: %v; want nil, or git_not_protected naming the fix", err)
	}
}

// TestInstallerFiles: the five files are left out by exact path under
// the root, compared without case; etc itself, etc\gitconfig, another
// file in etc, a path below one of the five and usr\etc\hosts are not.
func TestInstallerFiles(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Git for Windows layouts")
	}
	for _, rel := range []string{`etc\hosts`, `etc\mtab`, `etc\networks`, `etc\protocols`, `etc\services`, `ETC\Hosts`} {
		if !installerFile(rel) {
			t.Errorf("%s is checked", rel)
		}
	}
	for _, rel := range []string{`etc`, `etc\gitconfig`, `etc\hosts.bak`, `etc\hosts\x`, `usr\etc\hosts`, `hosts`, `etc\protocol`,
		"etc\\ho\u017fts", "etc\\networ\u212as", `etc\hosts `} {
		if installerFile(rel) {
			t.Errorf("%s is left out", rel)
		}
	}
}
