//go:build windows

package files

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A folder that is a junction, or lies under one, is refused (a junction
// needs no privilege to make, unlike a symbolic link).
func TestWriteNewJunction(t *testing.T) {
	dir := realDir(t)
	link := filepath.Join(dir, "j")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, realDir(t)).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
	t.Cleanup(func() { os.Remove(link) })
	if _, err := WriteNew(link, "a.txt", nil); !errors.Is(err, ErrLinkInPath) {
		t.Errorf("a folder that is a junction: %v", err)
	}
	sub := filepath.Join(link, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteNew(sub, "a.txt", nil); !errors.Is(err, ErrLinkInPath) {
		t.Errorf("a folder under a junction: %v", err)
	}
}

// The folder is used through its handle: swapped for a junction after it
// was opened and checked, the file still lands in the folder that was
// opened (moved aside), never in the junction's target.
func TestWriteNewSwappedAfterOpen(t *testing.T) {
	base := realDir(t)
	dst := filepath.Join(base, "dst")
	moved := filepath.Join(base, "moved")
	other := realDir(t)
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	afterOpen = func() {
		if err := os.Rename(dst, moved); err != nil {
			t.Errorf("moving the folder aside: %v", err)
			return
		}
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", dst, other).CombinedOutput(); err != nil {
			t.Errorf("mklink /J: %v: %s", err, out)
		}
	}
	t.Cleanup(func() { afterOpen = nil; os.Remove(dst) })
	n, err := WriteNew(dst, "out.txt", []byte("result"))
	afterOpen = nil
	if err != nil || n != "out.txt" {
		t.Fatalf("WriteNew: %q, %v", n, err)
	}
	if b, err := os.ReadFile(filepath.Join(moved, "out.txt")); err != nil || string(b) != "result" {
		t.Errorf("the opened folder: %q, %v", b, err)
	}
	if es, _ := os.ReadDir(other); len(es) != 0 {
		t.Errorf("the junction's target got %d files", len(es))
	}
}

// A folder above it swapped for a junction after the check by path and
// before the open is refused on the handle's final path, and nothing is
// written.
func TestWriteNewParentSwappedBeforeOpen(t *testing.T) {
	base := realDir(t)
	parent := filepath.Join(base, "p")
	elsewhere := filepath.Join(base, "elsewhere")
	if err := os.MkdirAll(filepath.Join(parent, "dst"), 0o700); err != nil {
		t.Fatal(err)
	}
	beforeOpen = func() {
		if err := os.Rename(parent, elsewhere); err != nil {
			t.Errorf("moving the parent aside: %v", err)
			return
		}
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", parent, elsewhere).CombinedOutput(); err != nil {
			t.Errorf("mklink /J: %v: %s", err, out)
		}
	}
	t.Cleanup(func() { beforeOpen = nil; os.Remove(parent) })
	n, err := WriteNew(filepath.Join(parent, "dst"), "out.txt", []byte("result"))
	beforeOpen = nil
	if !errors.Is(err, ErrLinkInPath) {
		t.Errorf("a parent swapped for a junction: %q, %v", n, err)
	}
	if es, _ := os.ReadDir(filepath.Join(elsewhere, "dst")); len(es) != 0 {
		t.Errorf("written through the swapped parent: %d files", len(es))
	}
}

// The final path is compared exactly: the folder named in another case
// is refused, and nothing is written.
func TestWriteNewOtherCase(t *testing.T) {
	base := realDir(t)
	dst := filepath.Join(base, "dst")
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if n, err := WriteNew(filepath.Join(base, "DST"), "out.txt", []byte("x")); !errors.Is(err, ErrLinkInPath) {
		t.Errorf("the folder in another case: %q, %v", n, err)
	}
	if es, _ := os.ReadDir(dst); len(es) != 0 {
		t.Errorf("written: %d files", len(es))
	}
}
