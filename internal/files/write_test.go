package files

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Each file is new: a name taken gets a numbered suffix and nothing is
// overwritten; a bad name or a relative folder is refused.
func TestWriteNew(t *testing.T) {
	dir := realDir(t)
	if err := os.WriteFile(filepath.Join(dir, "report.txt"), []byte("the member's own"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"report (1).txt", "report (2).txt"} {
		n, err := WriteNew(dir, "report.txt", []byte{byte('a' + i)})
		if err != nil || n != want {
			t.Fatalf("WriteNew: %q, %v; want %q", n, err, want)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "report.txt")); string(b) != "the member's own" {
		t.Errorf("the member's file was overwritten: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "report (2).txt")); string(b) != "b" {
		t.Errorf("report (2).txt: %q", b)
	}
	for in, want := range map[string]string{"noext": "noext (1)", ".hidden": ".hidden (1)", "a.tar.gz": "a.tar (1).gz"} {
		if got := suffixed(in, 1); got != want {
			t.Errorf("suffixed(%q): %q, want %q", in, got, want)
		}
	}
	if _, err := WriteNew(dir, "CON.txt", nil); !errors.Is(err, ErrName) {
		t.Errorf("a reserved name: %v", err)
	}
	if _, err := WriteNew("relative", "a.txt", nil); err == nil {
		t.Error("a relative folder: no error")
	}
}

// A name taken by a symbolic link (to a file elsewhere) is not written
// through: the link's target is unchanged and the file gets a suffix.
// A folder that is, or lies under, a link is refused.
func TestWriteNewLinks(t *testing.T) {
	dir := realDir(t)
	target := filepath.Join(realDir(t), "target")
	if err := os.WriteFile(target, []byte("elsewhere"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "out.txt")); err != nil {
		t.Skipf("symbolic links cannot be made here: %v", err)
	}
	n, err := WriteNew(dir, "out.txt", []byte("result"))
	if err != nil || n != "out (1).txt" {
		t.Errorf("a name taken by a link: %q, %v", n, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "elsewhere" {
		t.Errorf("written through the link: %q", b)
	}
	link := filepath.Join(dir, "linkdir")
	if err := os.Symlink(realDir(t), link); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteNew(link, "a.txt", nil); !errors.Is(err, ErrLinkInPath) {
		t.Errorf("a folder that is a link: %v", err)
	}
	sub := filepath.Join(link, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteNew(sub, "a.txt", nil); !errors.Is(err, ErrLinkInPath) {
		t.Errorf("a folder under a link: %v", err)
	}
}

// realDir is a new temporary folder with any link in its path resolved
// (macOS's /var, a Windows short name).
func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}
