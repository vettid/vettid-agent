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

// StillAt compares the device as well as the inode: the same inode number on
// another device is another file.
func TestHeldFileStillAtComparesDeviceAndInode(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "f"), 0o640); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	h, err := ReadOwnedFileHeld(fd, "f", 10, uint32(os.Geteuid()), -1, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if !h.StillAt(fd, "f") {
		t.Fatal("the file is not still there")
	}
	dev, ino := h.dev, h.ino
	h.dev = dev + 1
	if h.StillAt(fd, "f") {
		t.Error("the same inode on another device is the file that was read")
	}
	h.dev, h.ino = dev, ino+1
	if h.StillAt(fd, "f") {
		t.Error("another inode on the same device is the file that was read")
	}
}

// The file's group is checked when one is asked for, and not when it is -1.
func TestReadOwnedFileHeldChecksTheGroup(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	owner := uint32(os.Geteuid())
	for _, c := range []struct {
		gid  int64
		want bool
	}{{int64(st.Gid), true}, {-1, true}, {int64(st.Gid) + 1, false}} {
		h, err := ReadOwnedFileHeld(fd, "f", 10, owner, c.gid, 0o640)
		if (err == nil) != c.want {
			t.Errorf("gid %d: %v", c.gid, err)
		}
		if err == nil {
			h.Close()
		}
	}
}

// The limit holds for what was read, not only for the size the file says: a
// file of /proc says 0 and has more. Both readers refuse it.
func TestReadLimitAfterTheRead(t *testing.T) {
	fd, err := unix.Open("/proc", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Skip("no /proc:", err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstatat(fd, "self/status", &st, 0); err != nil || st.Size != 0 {
		t.Skipf("/proc/self/status says a size (%v, %d)", err, st.Size)
	}
	if h, err := ReadOwnedFileHeld(fd, "self/status", 1<<16, st.Uid, -1, st.Mode&0o7777); err != nil || len(h.Data) < 20 {
		t.Skipf("the file can't be read as a held file here: %v", err)
	} else {
		h.Close()
	}
	if h, err := ReadOwnedFileHeld(fd, "self/status", 10, st.Uid, -1, st.Mode&0o7777); err == nil {
		h.Close()
		t.Error("ReadOwnedFileHeld: a read past the limit was kept")
	}
	if _, err := ReadRegularBounded("/proc/self/status", 10); err == nil {
		t.Error("ReadRegularBounded: a read past the limit was kept")
	}
	if b, err := ReadRegularBounded("/proc/self/status", 1<<16); err != nil || len(b) < 20 {
		t.Errorf("a read within the limit: %d %v", len(b), err)
	}
}
