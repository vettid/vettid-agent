//go:build unix

package files

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A failed write empties the file it created through its own descriptor,
// and removes the name only while it is still that file: a file put at
// the name meanwhile survives.
func TestWriteNewCleanupSwapped(t *testing.T) {
	dir := realDir(t)
	p := filepath.Join(dir, "c.txt")
	failWrite = func() error {
		if err := os.Rename(p, p+".moved"); err != nil {
			t.Errorf("moving the file aside: %v", err)
		}
		if err := os.WriteFile(p, []byte("the member's own"), 0o600); err != nil {
			t.Errorf("putting a file at the name: %v", err)
		}
		return errors.New("a test failure")
	}
	t.Cleanup(func() { failWrite = nil })
	if _, err := WriteNew(dir, "c.txt", []byte("part written")); err == nil {
		t.Error("a failed write: no error")
	}
	failWrite = nil
	if b, err := os.ReadFile(p); err != nil || string(b) != "the member's own" {
		t.Errorf("the file put at the name: %q, %v", b, err)
	}
	if fi, err := os.Stat(p + ".moved"); err != nil || fi.Size() != 0 {
		t.Errorf("the file created, moved aside: %v, %v", fi, err)
	}
}

// A folder above it swapped for a symbolic link after the check by path
// is refused by the walk's O_NOFOLLOW, and nothing is written.
func TestWriteNewParentSwappedForSymlink(t *testing.T) {
	base := realDir(t)
	parent := filepath.Join(base, "p")
	elsewhere := filepath.Join(base, "elsewhere")
	if err := os.MkdirAll(filepath.Join(parent, "dst"), 0o700); err != nil {
		t.Fatal(err)
	}
	beforeOpen = func() {
		if err := os.Rename(parent, elsewhere); err != nil {
			t.Errorf("moving the parent aside: %v", err)
		}
		if err := os.Symlink(elsewhere, parent); err != nil {
			t.Errorf("the symbolic link: %v", err)
		}
	}
	t.Cleanup(func() { beforeOpen = nil })
	n, err := WriteNew(filepath.Join(parent, "dst"), "out.txt", []byte("x"))
	beforeOpen = nil
	if !errors.Is(err, ErrLinkInPath) {
		t.Errorf("a parent swapped for a symbolic link: %q, %v", n, err)
	}
	if es, _ := os.ReadDir(filepath.Join(elsewhere, "dst")); len(es) != 0 {
		t.Errorf("written through the link: %d files", len(es))
	}
}
