//go:build linux

package run

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func rootTest(t *testing.T) {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
}

// A folder for the root tests where every level above is root's: not
// under /tmp, whose sticky mode is a write bit for others.
func adminFolder(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/usr/local/libexec", "vettid-test-")
	if err != nil {
		if os.IsNotExist(err) {
			if err := os.MkdirAll("/usr/local/libexec", 0o755); err != nil {
				t.Fatal(err)
			}
			return adminFolder(t)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Each level's refusals: a mode a group or others can write, a link, an
// owner other than root.
func TestAdminOnlyLevelRefusals(t *testing.T) {
	dir := t.TempDir()
	for _, mode := range []os.FileMode{0o777, 0o775, 0o757, 0o722, 0o702} {
		d := filepath.Join(dir, "d"+mode.String())
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		if err := adminOnlyLevel(d, false); err == nil {
			t.Errorf("mode %v accepted", mode)
		}
	}
	real := filepath.Join(dir, "real")
	_ = os.Mkdir(real, 0o755)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := adminOnlyLevel(link, false); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("a link: %v", err)
	}
	if err := adminOnlyLevel(filepath.Join(dir, "absent"), false); err == nil {
		t.Error("an absent path accepted")
	}
	// Not root's: a user's own folder is refused whatever its mode; as
	// root, one given to another uid.
	own := filepath.Join(dir, "own")
	_ = os.Mkdir(own, 0o755)
	if os.Geteuid() == 0 {
		if err := os.Chown(own, 12345, 12345); err != nil {
			t.Fatal(err)
		}
	}
	if err := adminOnlyLevel(own, false); err == nil || !strings.Contains(err.Error(), "owned by root") {
		t.Errorf("another owner: %v", err)
	}
}

// A stock system folder passes (root's, no group or other write).
func TestAdminOnlyLevelAcceptsASystemFolder(t *testing.T) {
	if fi, err := os.Stat("/usr"); err != nil || fi.Mode().Perm()&0o022 != 0 {
		t.Skip("/usr is not a stock folder here")
	}
	if err := adminOnlyLevel("/usr", false); err != nil {
		t.Errorf("/usr: %v", err)
	}
}

func TestAdminOnlyLevelRoot(t *testing.T) {
	rootTest(t)
	d := adminFolder(t)
	if err := adminOnlyLevel(d, false); err != nil {
		t.Fatalf("a root-owned 0755 folder: %v", err)
	}
	// An access list the mode does not show.
	if _, err := exec.LookPath("setfacl"); err != nil {
		t.Skip("setfacl is not installed: the access list case is not tested")
	}
	if out, err := exec.Command("setfacl", "-m", "u:65534:rwx", d).CombinedOutput(); err != nil {
		t.Skipf("setfacl failed (%v: %s): the access list case is not tested", err, out)
	}
	if err := adminOnlyLevel(d, false); err == nil {
		t.Error("a folder with an access list accepted")
	}
}

func TestFolderEntriesRoot(t *testing.T) {
	rootTest(t)
	d := adminFolder(t)
	write := func(name string, mode os.FileMode) string {
		p := filepath.Join(d, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("tool", 0o755)
	if err := folderEntries(d); err != nil {
		t.Fatalf("a clean folder: %v", err)
	}
	// A subfolder is not checked.
	if err := os.Mkdir(filepath.Join(d, "sub"), 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Join(d, "sub"), 0o777)
	if err := folderEntries(d); err != nil {
		t.Fatalf("a subfolder: %v", err)
	}
	// A file a group or others can write, or another owner's.
	w := write("lib.so", 0o666)
	if err := folderEntries(d); err == nil {
		t.Error("a world-writable file accepted")
	}
	_ = os.Chmod(w, 0o644)
	_ = os.Chown(w, 12345, 0)
	if err := folderEntries(d); err == nil {
		t.Error("a file of another owner accepted")
	}
	_ = os.Remove(w)
	// A link: root's, to a clean file passes; to a writable one it does not;
	// one owned by another uid does not.
	good := write("good", 0o755)
	if err := os.Symlink(good, filepath.Join(d, "l1")); err != nil {
		t.Fatal(err)
	}
	if err := folderEntries(d); err != nil {
		t.Fatalf("a link to a clean file: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "bad")
	_ = os.WriteFile(bad, []byte("x"), 0o666)
	_ = os.Chmod(bad, 0o666)
	_ = os.Symlink(bad, filepath.Join(d, "l2"))
	if err := folderEntries(d); err == nil {
		t.Error("a link to a writable file accepted")
	}
	_ = os.Remove(filepath.Join(d, "l2"))
	_ = os.Symlink(good, filepath.Join(d, "l3"))
	_ = os.Lchown(filepath.Join(d, "l3"), 12345, 0)
	if err := folderEntries(d); err == nil {
		t.Error("a link of another owner accepted")
	}
	_ = os.Remove(filepath.Join(d, "l3"))
	// A safe leaf (root's, 0755) reached through a folder others can change
	// is refused: what decides the target is every folder and link on the
	// way, not only the last file.
	wf := adminFolder(t)
	_ = os.Chmod(wf, 0o777)
	leaf := filepath.Join(wf, "leaf")
	_ = os.WriteFile(leaf, []byte("x"), 0o755)
	_ = os.Chmod(leaf, 0o755)
	_ = os.Symlink(leaf, filepath.Join(d, "l4"))
	if err := folderEntries(d); err == nil {
		t.Error("a safe leaf in a writable folder accepted")
	}
	_ = os.Remove(filepath.Join(d, "l4"))
	// The same through a link kept in a writable folder to a safe leaf in a
	// safe folder.
	_ = os.Symlink(good, filepath.Join(wf, "hop"))
	_ = os.Symlink(filepath.Join(wf, "hop"), filepath.Join(d, "l5"))
	if err := folderEntries(d); err == nil {
		t.Error("a link through a writable folder's link accepted")
	}
	_ = os.Remove(filepath.Join(d, "l5"))
	// A link in the chain that another uid owns, in a folder that passes.
	_ = os.Chmod(wf, 0o755)
	_ = os.Symlink(good, filepath.Join(wf, "hop2"))
	_ = os.Lchown(filepath.Join(wf, "hop2"), 12345, 0)
	_ = os.Symlink(filepath.Join(wf, "hop2"), filepath.Join(d, "l6"))
	if err := folderEntries(d); err == nil {
		t.Error("a link in the chain owned by another uid accepted")
	}
	_ = os.Remove(filepath.Join(d, "l6"))
	_ = os.Remove(filepath.Join(wf, "hop2"))
	// A link through a symlinked folder, then "..": the kernel follows the
	// folder first, so the ".." leaves the folder the link led to, not the
	// one the text names. The text "<base>/sym/../target" is a safe file in
	// a safe folder; the walk's is in evil, which others can write.
	base := adminFolder(t)
	evil := filepath.Join(base, "evil")
	_ = os.MkdirAll(filepath.Join(evil, "deep"), 0o755)
	_ = os.Chmod(evil, 0o777)
	for _, f := range []string{filepath.Join(base, "target"), filepath.Join(evil, "target")} {
		_ = os.WriteFile(f, []byte("x"), 0o755)
		_ = os.Chmod(f, 0o755)
	}
	_ = os.Symlink(filepath.Join(evil, "deep"), filepath.Join(base, "sym"))
	_ = os.Symlink(base+"/sym/../target", filepath.Join(d, "l7"))
	if err := folderEntries(d); err == nil {
		t.Error("a link through a symlinked folder and .. into a writable folder accepted")
	}
	// The same shape that does lead somewhere safe passes: ".." from a link
	// to a safe folder.
	_ = os.Remove(filepath.Join(base, "sym"))
	_ = os.Mkdir(filepath.Join(base, "safe"), 0o755)
	_ = os.Chmod(filepath.Join(base, "safe"), 0o755)
	_ = os.Symlink(filepath.Join(base, "safe"), filepath.Join(base, "sym"))
	if err := folderEntries(d); err != nil {
		t.Errorf("a link through a safe symlinked folder and ..: %v", err)
	}
	_ = os.Remove(filepath.Join(d, "l7"))
	// A relative target is walked from the link's own folder.
	_ = os.Symlink("../"+filepath.Base(base)+"/target", filepath.Join(d, "l8"))
	if err := folderEntries(d); err != nil {
		t.Errorf("a relative link to a safe file: %v", err)
	}
	_ = os.Remove(filepath.Join(d, "l8"))
	if err := folderEntries(d); err != nil {
		t.Errorf("after the folder was made safe: %v", err)
	}
}

// A pinned program is judged like any other under the service rules: in a
// folder the member can write it is refused, and the same file in a
// root-owned folder resolves.
func TestPinnedProgramNeedsAnAdminFolder(t *testing.T) {
	rootTest(t)
	old := serviceRules.Load()
	UseServiceRules()
	t.Cleanup(func() { serviceRules.Store(old) })
	src, err := exec.LookPath("true")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	put := func(dir string) string {
		p := filepath.Join(dir, "tool")
		if err := os.WriteFile(p, b, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	memberDir := adminFolder(t)
	if err := os.Chown(memberDir, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	p := put(memberDir)
	if _, err := ResolvePinned(p, nil, p); err == nil || !strings.Contains(err.Error(), "only an administrator can change") {
		t.Errorf("a pinned program in a folder the member can write: %v", err)
	}
	// Its parent writable by the member: refused too.
	parent := adminFolder(t)
	if err := os.Chown(parent, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(parent, "in")
	if err := os.Mkdir(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	p2 := put(inner)
	if _, err := ResolvePinned(p2, nil, p2); err == nil {
		t.Error("a pinned program whose parent the member can write")
	}
	// The same file in a root-owned folder resolves, pinned or not.
	okDir := adminFolder(t)
	p3 := put(okDir)
	for _, pin := range []string{p3, ""} {
		if got, err := ResolvePinned(p3, nil, pin); err != nil || got != p3 {
			t.Errorf("pinned %q in a root-owned folder: %q %v", pin, got, err)
		}
	}
	// Another file beside it that the member can change refuses it.
	side := filepath.Join(okDir, "libx.so")
	_ = os.WriteFile(side, []byte("x"), 0o666)
	_ = os.Chmod(side, 0o666)
	if _, err := ResolvePinned(p3, nil, p3); err == nil {
		t.Error("a program beside a writable file")
	}
}

// Components that remain after a file ("file/.", "file/..", a trailing
// slash) are ENOTDIR for the kernel, so the walk refuses them, as it
// accepts the same forms after a folder.
func TestChainRequiresAFolderWhereComponentsRemain(t *testing.T) {
	rootTest(t)
	d := adminFolder(t)
	file := filepath.Join(d, "tool")
	if err := os.WriteFile(file, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(file, 0o755)
	link := filepath.Join(d, "lnk")
	if err := os.Symlink("tool", link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{file, d, d + "/", d + "/.", d + "/./tool", d + "/../" + filepath.Base(d) + "/tool", link} {
		if err := chainAdminOnly(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{file + "/", file + "/.", file + "/..", file + "/../tool", file + "//", link + "/", link + "/.", link + "/.."} {
		if err := chainAdminOnly(p); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
}
