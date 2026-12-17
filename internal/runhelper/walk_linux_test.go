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

// A removal that fails on one entry leaves the folder's list to be read
// again from its start by the next attempt, which then removes everything.
func TestRemoveTreeRetryReadsTheListAgain(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a", "b", "c"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.MkdirAll(filepath.Join(dir, "sub", "deep"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "sub", "deep", "f"), nil, 0o600)
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	old := unlinkat
	t.Cleanup(func() { unlinkat = old })
	failed := false
	unlinkat = func(d int, name string, flags int) error {
		if name == "b" && !failed {
			failed = true
			return unix.EIO
		}
		return old(d, name, flags)
	}
	if err := removeTree(fd, 0); err == nil {
		t.Fatal("a failed entry was not reported")
	}
	if _, err := os.Lstat(filepath.Join(dir, "b")); err != nil {
		t.Fatalf("b should be left: %v", err)
	}
	if err := removeTree(fd, 0); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("%d entries left after the retry", len(ents))
	}
	if err := removeTree(fd, 0); err != nil {
		t.Errorf("an empty folder: %v", err)
	}
}

// A Remove whose emptying failed keeps the folder's descriptor, so the
// retry empties the same folder, and one whose final removal failed keeps
// it too, so the retry does not go by the name again.
func TestRemoveRetryKeepsTheFolderThroughTheFinalUnlink(t *testing.T) {
	parent, pfd := walkTree(t)
	name := "run-x"
	if err := os.MkdirAll(filepath.Join(parent, name, "work"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, name, "work", "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(filepath.Join(parent, name), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	d := &RunDir{root: &RunRoot{fd: pfd, path: parent}, name: name, fd: fd}
	old := unlinkat
	t.Cleanup(func() { unlinkat = old })
	step := 0
	unlinkat = func(dir int, n string, flags int) error {
		if n == "f" && step == 0 {
			step++
			return unix.EIO
		}
		if n == name && step == 1 {
			step++
			return unix.EIO
		}
		return old(dir, n, flags)
	}
	if err := d.Remove(); err == nil || d.fd < 0 {
		t.Fatalf("a failed emptying: err %v fd %d", err, d.fd)
	}
	if err := d.Remove(); err == nil || d.fd < 0 {
		t.Fatalf("a failed final removal: err %v fd %d", err, d.fd)
	}
	if _, err := os.Lstat(filepath.Join(parent, name)); err != nil {
		t.Fatalf("the folder is gone before the last retry: %v", err)
	}
	if err := d.Remove(); err != nil {
		t.Fatalf("the last retry: %v", err)
	}
	if d.fd != -1 {
		t.Errorf("the descriptor is still held: %d", d.fd)
	}
	if _, err := os.Lstat(filepath.Join(parent, name)); !os.IsNotExist(err) {
		t.Errorf("the folder is left: %v", err)
	}
}
