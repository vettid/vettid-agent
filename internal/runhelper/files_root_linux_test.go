//go:build linux

package runhelper

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func rootTest(t *testing.T) {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
}

// A run root as install makes it, in a folder of root's.
func testRunRoot(t *testing.T) *RunRoot {
	t.Helper()
	base, err := os.MkdirTemp("/usr/local/libexec", "vettid-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	_ = os.Chmod(base, 0o755)
	p := filepath.Join(base, "run")
	if err := os.Mkdir(p, 0o711); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(p, 0o711)
	r, err := openRunRoot(p, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

// The run root must be a tmpfs mount of its own: a plain folder is refused,
// a tmpfs mounted there is accepted.
func TestRunRootNeedsATmpfs(t *testing.T) {
	rootTest(t)
	base, err := os.MkdirTemp("/usr/local/libexec", "vettid-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	_ = os.Chmod(base, 0o755)
	p := filepath.Join(base, "run")
	if err := os.Mkdir(p, 0o711); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(p, 0o711)
	if _, err := OpenRunRoot(p); err == nil {
		t.Error("a plain folder accepted as the run root")
	}
	if out, err := exec.Command("mount", "-t", "tmpfs", "-o", "mode=0711,size=1m", "tmpfs", p).CombinedOutput(); err != nil {
		t.Skipf("a tmpfs can't be mounted here: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("umount", p).Run() })
	r, err := OpenRunRoot(p)
	if err != nil {
		t.Fatalf("a tmpfs run root refused: %v", err)
	}
	r.Close()
}

// Each half of the tmpfs rule alone: a folder inside a tmpfs is of the
// tmpfs magic but on the device of its parent (not a mount of its own),
// and a ramfs is a mount of its own but not a tmpfs.
func TestRunRootTmpfsRuleHalves(t *testing.T) {
	rootTest(t)
	base, err := os.MkdirTemp("/usr/local/libexec", "vettid-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	_ = os.Chmod(base, 0o755)
	mnt := filepath.Join(base, "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("mount", "-t", "tmpfs", "-o", "mode=0755,size=1m", "tmpfs", mnt).CombinedOutput(); err != nil {
		t.Skipf("a tmpfs can't be mounted here: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("umount", mnt).Run() })
	inner := filepath.Join(mnt, "run")
	if err := os.Mkdir(inner, 0o711); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(inner, 0o711)
	if _, err := OpenRunRoot(inner); err == nil {
		t.Error("a folder inside a tmpfs accepted: it is not a mount of its own")
	}
	ram := filepath.Join(base, "ram")
	if err := os.Mkdir(ram, 0o711); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("mount", "-t", "ramfs", "-o", "mode=0711", "ramfs", ram).CombinedOutput(); err != nil {
		t.Skipf("a ramfs can't be mounted here: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("umount", ram).Run() })
	_ = os.Chmod(ram, 0o711)
	if _, err := OpenRunRoot(ram); err == nil {
		t.Error("a ramfs accepted as the run root")
	}
}

func TestRunRootRefusals(t *testing.T) {
	rootTest(t)
	base, err := os.MkdirTemp("/usr/local/libexec", "vettid-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	_ = os.Chmod(base, 0o755)
	mk := func(name string, mode os.FileMode, uid int) string {
		p := filepath.Join(base, name)
		_ = os.Mkdir(p, 0o700)
		_ = os.Chmod(p, mode)
		_ = os.Chown(p, uid, 0)
		return p
	}
	if _, err := openRunRoot(mk("mode", 0o755, 0), false); err == nil {
		t.Error("a run root of mode 0755 accepted")
	}
	if _, err := openRunRoot(mk("own", 0o711, 12345), false); err == nil {
		t.Error("a run root of another owner accepted")
	}
	link := filepath.Join(base, "link")
	_ = os.Symlink(mk("real", 0o711, 0), link)
	if _, err := openRunRoot(link, false); err == nil {
		t.Error("a link accepted as the run root")
	}
	// A folder above that others can change.
	open := mk("open", 0o777, 0)
	_ = os.Mkdir(filepath.Join(open, "run"), 0o711)
	_ = os.Chmod(filepath.Join(open, "run"), 0o711)
	if _, err := openRunRoot(filepath.Join(open, "run"), false); err == nil {
		t.Error("a run root under a writable folder accepted")
	}
	if _, err := openRunRoot("relative/run", false); err == nil {
		t.Error("a relative path accepted")
	}
}

// The run's folders, owned by the runner, 0700; the secret written from
// the descriptor, 0600; removal overwrites the secret through the held
// descriptor even if the run linked it elsewhere, and leaves nothing.
func TestRunDirMakeAndRemove(t *testing.T) {
	rootTest(t)
	root := testRunRoot(t)
	const uid, gid = 23456, 23457
	d, err := MakeRunDir(root, 1, goodRun, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"", "home", "tmp", "work", "secret"} {
		var st unix.Stat_t
		if err := unix.Lstat(d.Path(sub), &st); err != nil || st.Uid != uid || st.Gid != gid || st.Mode&0o7777 != 0o700 || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			t.Errorf("%q: %v uid %d mode %o", sub, err, st.Uid, st.Mode)
		}
	}
	if _, err := MakeRunDir(root, 1, goodRun, uid, gid); err == nil {
		t.Error("a run folder that exists was made again")
	}
	if _, err := MakeRunDir(root, 3, goodRun, uid, gid); err == nil {
		t.Error("slot 3 accepted")
	}
	if _, err := MakeRunDir(root, 1, "../x", uid, gid); err == nil {
		t.Error("a bad run id accepted")
	}
	if _, err := MakeRunDir(root, 1, "ffffffffffffffffffffffffffffffff", 0, 0); err == nil {
		t.Error("a run as uid 0 accepted")
	}
	sec := memfd(t, []byte("the-secret-value"), unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK)
	if err := d.WriteSecret(sec); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(d.Path("secret", "value"), &st); err != nil || st.Uid != uid || st.Mode&0o7777 != 0o600 {
		t.Errorf("secret: %v %d %o", err, st.Uid, st.Mode)
	}
	if b, _ := os.ReadFile(d.Path("secret", "value")); string(b) != "the-secret-value" {
		t.Errorf("secret content %q", b)
	}
	if err := d.WriteSecret(sec); err == nil {
		t.Error("the secret was written twice")
	}
	// The run links the secret out of its folder, moves a file into a
	// folder, plants a link to a folder outside, and a FIFO.
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "keep"), []byte("keep"), 0o644)
	if err := os.Link(d.Path("secret", "value"), filepath.Join(d.Path("work"), "alias")); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(d.Path("work", "a", "b"), 0o700)
	_ = os.WriteFile(d.Path("work", "a", "b", "f"), nil, 0o600)
	_ = os.Symlink(outside, d.Path("work", "outlink"))
	_ = unix.Mkfifo(d.Path("work", "fifo"), 0o600)
	// The alias shares the inode; overwrite zeroes the content for it too.
	if err := d.Remove(); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := os.Lstat(d.Path()); !os.IsNotExist(err) {
		t.Errorf("the run's folder is left: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Error("a file behind a link was removed")
	}
	// Remove again is harmless.
	if err := d.Remove(); err != nil {
		t.Errorf("a second remove: %v", err)
	}
	_ = strings.TrimSpace
}

// The secret is zeroed through the held descriptor even when the run has
// moved the file out of the folder (a hard link kept by the test stands
// for it).
func TestSecretIsOverwrittenWhereverItWent(t *testing.T) {
	rootTest(t)
	root := testRunRoot(t)
	d, err := MakeRunDir(root, 2, goodRun, 23456, 23457)
	if err != nil {
		t.Fatal(err)
	}
	sec := memfd(t, []byte("zero-me-please"), unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK)
	if err := d.WriteSecret(sec); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(filepath.Dir(root.Path()), "kept-link")
	if err := os.Link(d.Path("secret", "value"), keep); err != nil {
		t.Fatal(err)
	}
	if err := d.Remove(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(keep)
	if err != nil || string(b) != strings.Repeat("\x00", len("zero-me-please")) {
		t.Errorf("the kept link holds %q (%v)", b, err)
	}
}

func TestSecretTooBigOrShort(t *testing.T) {
	rootTest(t)
	root := testRunRoot(t)
	d, err := MakeRunDir(root, 1, goodRun, 23456, 23457)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Remove() })
	big := memfd(t, make([]byte, MaxSecretFile+1), 0)
	if err := d.WriteSecret(big); err == nil {
		t.Error("a secret past the cap written")
	}
}

// A failed overwrite of the secret keeps its handle: the run's folder and
// the secret are not given up, and a retry overwrites it and then reports
// nothing left.
func TestRemoveRetriesAFailedOverwrite(t *testing.T) {
	rootTest(t)
	root := testRunRoot(t)
	d, err := MakeRunDir(root, 1, goodRun, 23456, 23457)
	if err != nil {
		t.Fatal(err)
	}
	sec := memfd(t, []byte("keep-until-wiped"), unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK)
	if err := d.WriteSecret(sec); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(filepath.Dir(root.Path()), "kept-link2")
	if err := os.Link(d.Path("secret", "value"), keep); err != nil {
		t.Fatal(err)
	}
	old := overwriteSecret
	t.Cleanup(func() { overwriteSecret = old })
	calls := 0
	overwriteSecret = func(f *os.File) error {
		calls++
		if calls == 1 {
			return unix.EIO
		}
		return old(f)
	}
	if err := d.Remove(); err == nil {
		t.Fatal("a failed overwrite reported nothing left")
	}
	if d.secret == nil {
		t.Fatal("the secret's handle was given up")
	}
	if b, _ := os.ReadFile(keep); string(b) != "keep-until-wiped" {
		t.Fatalf("the secret changed on a failed wipe: %q", b)
	}
	if err := d.Remove(); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if b, _ := os.ReadFile(keep); strings.Trim(string(b), "\x00") != "" {
		t.Errorf("the secret is still readable after the retry: %q", b)
	}
	if _, err := os.Lstat(d.Path()); !os.IsNotExist(err) {
		t.Errorf("the run's folder is left: %v", err)
	}
	if err := d.Remove(); err != nil {
		t.Errorf("a third remove: %v", err)
	}
}

// A run folder that fails to be made and can't be removed is handed back
// with the error, so its removal is tried again, and then succeeds.
func TestMakeRunDirKeepsAFolderItCouldNotRemove(t *testing.T) {
	rootTest(t)
	root := testRunRoot(t)
	oldOwn, oldUnlink := ownDir, unlinkat
	t.Cleanup(func() { ownDir, unlinkat = oldOwn, oldUnlink })
	ownDir = func(int, uint32, uint32, uint32) error { return unix.EIO }
	unlinkat = func(int, string, int) error { return unix.EIO }
	d, err := MakeRunDir(root, 1, goodRun, 23456, 23457)
	if err == nil || d == nil {
		t.Fatalf("%v %v: a folder that could not be removed was dropped", d, err)
	}
	if _, serr := os.Lstat(d.Path()); serr != nil {
		t.Fatalf("the folder is gone: %v", serr)
	}
	ownDir, unlinkat = oldOwn, oldUnlink
	if err := d.Remove(); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if _, serr := os.Lstat(d.Path()); !os.IsNotExist(serr) {
		t.Errorf("the folder is left: %v", serr)
	}
	// One that is removed on the spot is not handed back.
	ownDir = func(int, uint32, uint32, uint32) error { return unix.EIO }
	if d, err := MakeRunDir(root, 1, goodRun, 23456, 23457); err == nil || d != nil {
		t.Fatalf("%v %v", d, err)
	}
	if _, serr := os.Lstat(filepath.Join(root.Path(), RunDirName(1, goodRun))); !os.IsNotExist(serr) {
		t.Errorf("the folder is left: %v", serr)
	}
}
