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
