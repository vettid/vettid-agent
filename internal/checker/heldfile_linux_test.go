//go:build linux

package checker

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A held file is read whole through one descriptor, and StillAt says whether
// the name still leads to that file: a rename over the name, a removal and a
// link put in its place are each "not still".
func TestHeldFileStillAt(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, name), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	owner := uint32(os.Geteuid())
	hold := func() *HeldFile {
		t.Helper()
		h, err := ReadOwnedFileHeld(fd, "f", 100, owner, -1, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	write("f", "one")
	h := hold()
	if string(h.Data) != "one" || !h.StillAt(fd, "f") {
		t.Fatalf("%q", h.Data)
	}
	write("g", "two")
	if err := os.Rename(filepath.Join(dir, "g"), filepath.Join(dir, "f")); err != nil {
		t.Fatal(err)
	}
	if h.StillAt(fd, "f") {
		t.Error("a file renamed over the name is still the one read")
	}
	h.Close()
	h = hold()
	if err := os.Remove(filepath.Join(dir, "f")); err != nil {
		t.Fatal(err)
	}
	if h.StillAt(fd, "f") {
		t.Error("a removed file is still the one read")
	}
	if err := os.Symlink("x", filepath.Join(dir, "f")); err != nil {
		t.Fatal(err)
	}
	if h.StillAt(fd, "f") {
		t.Error("a link put in its place is the one read")
	}
	h.Close()
	// The checks of ReadOwnedFileAt stand: the wrong mode, too long, a link.
	write("m", "x")
	if err := os.Chmod(filepath.Join(dir, "m"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadOwnedFileHeld(fd, "m", 100, owner, -1, 0o640); err == nil {
		t.Error("a file of the wrong mode was read")
	}
	write("big", "0123456789")
	if _, err := ReadOwnedFileHeld(fd, "big", 5, owner, -1, 0o640); err == nil {
		t.Error("a file over the limit was read")
	}
	if _, err := ReadOwnedFileHeld(fd, "f", 100, owner, -1, 0o640); err == nil {
		t.Error("a link was read")
	}
}

// HasMarker: only "doesn't exist" is no marker. A folder that is missing, or
// not the state folder's (open to others), and a marker that is a folder
// all count as a marker.
func TestHasMarker(t *testing.T) {
	p := newPassT(t)
	s := p.env.State
	if s.HasMarker("alpha") {
		t.Error("a marker where there is none")
	}
	if err := s.SetMarker("alpha"); err != nil {
		t.Fatal(err)
	}
	if !s.HasMarker("alpha") || s.HasMarker("bravo") {
		t.Error("alpha has a marker and bravo has none")
	}
	if !s.HasMarker("../x") {
		t.Error("a bad name is in doubt")
	}
	if err := os.Mkdir(filepath.Join(p.root, "state", PendingPrefix+"dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !s.HasMarker("dir") {
		t.Error("a folder named as a marker is one")
	}
	if err := os.Chmod(filepath.Join(p.root, "state"), 0o777); err != nil {
		t.Fatal(err)
	}
	if !s.HasMarker("bravo") {
		t.Error("a folder open to others is not read: doubt")
	}
	if err := os.Chmod(filepath.Join(p.root, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A look that fails with another error than "doesn't exist" (no search
	// right in the folder: root has no such failure) is a marker.
	if os.Geteuid() != 0 {
		if err := os.Chmod(filepath.Join(p.root, "state"), 0o400); err != nil {
			t.Fatal(err)
		}
		if !s.HasMarker("bravo") {
			t.Error("a look that failed with EACCES is no marker")
		}
		if err := os.Chmod(filepath.Join(p.root, "state"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(filepath.Join(p.root, "state"), filepath.Join(p.root, "gone")); err != nil {
		t.Fatal(err)
	}
	if !s.HasMarker("bravo") {
		t.Error("a missing state folder is a marker")
	}
}
