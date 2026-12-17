//go:build linux

package runhelper

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func walkTree(t *testing.T) (root string, fd int) {
	t.Helper()
	root = t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a", "b", "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(root), "outside-"+filepath.Base(root)), []byte("out"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(filepath.Join(filepath.Dir(root), "outside-"+filepath.Base(root))) })
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return root, fd
}

// What openat2 with RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS accepts, the walk
// accepts, and what it refuses, the walk refuses.
func TestWalkBeneath(t *testing.T) {
	root, fd := walkTree(t)
	out := "outside-" + filepath.Base(root)
	for _, ok := range []string{"a", "a/b", "a/b/f"} {
		f, err := walkBeneath(fd, ok, unix.O_RDONLY, 0)
		if err != nil {
			t.Errorf("%s refused: %v", ok, err)
			continue
		}
		unix.Close(f)
	}
	// A link at each depth: last, middle, first; to a file, a folder, and
	// out of the tree.
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Symlink("f", filepath.Join(root, "a", "b", "lastlink")))
	must(os.Symlink("b", filepath.Join(root, "a", "midlink")))
	must(os.Symlink("a", filepath.Join(root, "firstlink")))
	must(os.Symlink("../"+out, filepath.Join(root, "a", "outlink")))
	must(os.Symlink(filepath.Join(root, "a"), filepath.Join(root, "abslink")))
	for _, bad := range []string{
		"a/b/lastlink", "a/midlink/f", "firstlink/b/f", "firstlink", "a/outlink", "abslink/b", "abslink",
		// ".", "..", empty components and absolute paths.
		"", "/a", "a//b", "a/./b", "./a", "a/..", "../" + out, "a/../a/b", "a/b/", "/", "..", ".",
		"a/b/f/x", // through a file
	} {
		f, err := walkBeneath(fd, bad, unix.O_RDONLY, 0)
		if err == nil {
			unix.Close(f)
			t.Errorf("%q accepted", bad)
		}
	}
	// A folder walked is opened as a folder: "a/b/f" as a folder fails.
	if f, err := walkBeneath(fd, "a/b/f", unix.O_RDONLY|unix.O_DIRECTORY, 0); err == nil {
		unix.Close(f)
		t.Error("a file opened as a folder")
	}
}

// A component swapped for a link after the step before it was opened is
// refused: the walk holds descriptors, not names.
func TestWalkBeneathRaceSwap(t *testing.T) {
	for depth, tc := range []struct{ swap, to string }{
		{"a/b", "../b"},     // after "a" is open, b becomes a link
		{"a/b/f", "../../"}, // after "b" is open, f becomes a link out
	} {
		root, fd := walkTree(t)
		old := afterStep
		t.Cleanup(func() { afterStep = old })
		done := false
		afterStep = func(n int) {
			if done || n != depth+1 {
				return
			}
			done = true
			p := filepath.Join(root, tc.swap)
			if err := os.RemoveAll(p); err != nil {
				t.Error(err)
			}
			if err := os.Symlink(tc.to, p); err != nil {
				t.Error(err)
			}
		}
		f, err := walkBeneath(fd, "a/b/f", unix.O_RDONLY, 0)
		if err == nil {
			unix.Close(f)
			t.Errorf("swap of %s accepted", tc.swap)
		}
		if !done {
			t.Errorf("the seam did not run for %s", tc.swap)
		}
		afterStep = old
	}
}

// A mount on the way is refused (another device), not followed.
func TestWalkBeneathDevice(t *testing.T) {
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	var a, b unix.Stat_t
	if unix.Stat("/", &a) != nil || unix.Stat("/proc", &b) != nil || a.Dev == b.Dev {
		t.Skip("/proc is not on another device here")
	}
	if f, err := walkBeneath(fd, "proc", unix.O_RDONLY|unix.O_DIRECTORY, 0); err == nil {
		unix.Close(f)
		t.Error("a mount point crossed")
	}
}
