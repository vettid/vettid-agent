//go:build linux

package runhelper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestValidCwdForLauncher(t *testing.T) {
	for p, want := range map[string]bool{
		"/": true, "/a": true, "/a/b-c/d": true,
		"": false, "a": false, "a/b": false, "/a/": false, "/a//b": false, "//a": false,
		"/a/./b": false, "/a/../b": false, "/..": false, "/.": false, "/a/..": false, "/a\x00b": false,
	} {
		if got := ValidCwdForLauncher(p) == nil; got != want {
			t.Errorf("%q: %v, want %v", p, got, want)
		}
	}
}

// The launcher opens the folder one element at a time from /, never
// through a link, and never with a "..".
func TestOpenFolderRefusesLinksAndDotDot(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub", filepath.Join(real, "sublink")); err != nil {
		t.Fatal(err)
	}
	fd, final, writable, code := openFolder(filepath.Join(real, "sub"))
	if code != "" || final != filepath.Join(real, "sub") || !writable {
		t.Fatalf("a plain folder: %d %q %v %q", fd, final, writable, code)
	}
	unix.Close(fd)
	for name, p := range map[string]string{
		"a link in the middle":  filepath.Join(base, "link", "sub"),
		"a link at the end":     filepath.Join(real, "sublink"),
		"a dot dot":             real + "/sub/../sub",
		"a dot dot at the end":  real + "/sub/..",
		"an empty element":      real + "//sub",
		"a file":                "",
		"a relative path":       "real/sub",
		"a folder that is gone": filepath.Join(real, "nope"),
	} {
		if name == "a file" {
			f := filepath.Join(real, "file")
			_ = os.WriteFile(f, nil, 0o644)
			p = f
		}
		fd, _, _, code := openFolder(p)
		if code == "" {
			unix.Close(fd)
			t.Errorf("%s: %q was opened", name, p)
		} else if code != lErrOpen {
			t.Errorf("%s: code %q", name, code)
		}
	}
}

// A folder the user can't search is not "writable" nor opened for a run:
// it is refused as not searchable (an O_PATH open alone would not notice).
func TestOpenFolderNeedsSearch(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root searches every folder")
	}
	base, _ := filepath.EvalSymlinks(t.TempDir())
	d := filepath.Join(base, "closed")
	if err := os.Mkdir(d, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(d, 0o700) })
	fd, _, _, code := openFolder(d)
	if code != lErrSearch {
		if code == "" {
			unix.Close(fd)
		}
		t.Errorf("code %q", code)
	}
	// Searchable but not writable.
	if err := os.Chmod(d, 0o500); err != nil {
		t.Fatal(err)
	}
	fd, _, w, code := openFolder(d)
	if code != "" || w {
		t.Errorf("a read-only folder: writable %v, code %q", w, code)
	}
	if code == "" {
		unix.Close(fd)
	}
}

func TestHomeClosed(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root opens every folder")
	}
	base, _ := filepath.EvalSymlinks(t.TempDir())
	open := filepath.Join(base, "open")
	_ = os.Mkdir(open, 0o755)
	if homeClosed(open) {
		t.Error("an open home counted as closed")
	}
	for name, mode := range map[string]os.FileMode{"search only": 0o711, "list only": 0o744} {
		d := filepath.Join(base, strings.ReplaceAll(name, " ", "_"))
		_ = os.Mkdir(d, mode)
		_ = os.Chmod(d, mode)
		if homeClosed(d) {
			t.Errorf("a home that allows %s counted as closed", name)
		}
	}
	d := filepath.Join(base, "shut")
	_ = os.Mkdir(d, 0o700)
	_ = os.Chmod(d, 0)
	t.Cleanup(func() { _ = os.Chmod(d, 0o700) })
	if !homeClosed(d) { // mode 0 closes it to its owner as well
		t.Error("a home of mode 0 counted as open")
	}
	if !homeClosed(filepath.Join(base, "absent")) {
		t.Error("an absent home counted as open")
	}
}
