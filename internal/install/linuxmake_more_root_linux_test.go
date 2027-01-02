//go:build linux

package install

// More root tests of the real Maker (AGENT-LINUX-RUNTIME §2): the program
// that runs is the one that is copied, files are put in place without
// replacing anything, what a failed step made is taken away and what could
// not be is named, the configuration's folders follow the service's own
// rule, access lists, the lock of installs and the pairing's lock, and an
// account tool that failed after it had made its account. Root only, as
// linuxmake_root_linux_test.go; every test works on folders it made itself
// (below /var/lib/vettid-roottest-*) or on pairings named vtmk*.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// rootBase is a folder of root's, 0755, made for one test and taken away
// after it.
func rootBase(t *testing.T) string {
	t.Helper()
	base, err := os.MkdirTemp("/var/lib", "vettid-roottest-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	return base
}

// subdir makes a folder of root's with mode 0755 in dir.
func subdir(t *testing.T, dir, name string) string {
	t.Helper()
	d := filepath.Join(dir, name)
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

func entryNames(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

// The program that runs is the one copied, whatever is renamed over the path
// it was started from while install waits for the answer: both for a
// program that is not there yet (the copy) and one that is (the comparison).
func TestRootMakerCopiesTheRunningFileNotThePath(t *testing.T) {
	rootMakeTest(t)
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	for _, existing := range []bool{false, true} {
		base := rootBase(t)
		work := subdir(t, base, "work")
		out := subdir(t, base, "out")
		prog := filepath.Join(work, "prog")
		if err := os.WriteFile(prog, self, 0o755); err != nil {
			t.Fatal(err)
		}
		other := filepath.Join(work, "other")
		if err := os.WriteFile(other, []byte("another program"), 0o755); err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(out, "vettid-agent")
		if existing {
			if err := os.WriteFile(dst, self, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		ready, gofile := filepath.Join(work, "ready"), filepath.Join(work, "go")
		cmd := exec.Command(prog, "copy-self", dst, ready, gofile)
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 200 && !lookupExists(ready); i++ {
			time.Sleep(50 * time.Millisecond)
		}
		if !lookupExists(ready) {
			cmd.Process.Kill()
			t.Fatal("the program did not start")
		}
		// Another file is put over the path the program was started from.
		if err := os.Rename(other, prog); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(gofile, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("existing %v: %v %s", existing, err, stdout.String())
		}
		want := fmt.Sprintf("made=%v err=<nil>\n", !existing)
		if stdout.String() != want {
			t.Errorf("existing %v: %q, want %q", existing, stdout.String(), want)
		}
		if got, _ := os.ReadFile(dst); !bytes.Equal(got, self) {
			t.Errorf("existing %v: what is installed is not the program that ran", existing)
		}
		if names := entryNames(t, out); !slices.Equal(names, []string{"vettid-agent"}) {
			t.Errorf("existing %v: entries %v", existing, names)
		}
		if st := statOf(t, dst); st.Nlink != 1 {
			t.Errorf("existing %v: %d links", existing, st.Nlink)
		}
	}
}

// A link at the program's place is refused even when it leads to a file that
// would pass (root's, 0755, one link, the same content): the open does not
// follow it.
func TestRootMakerRefusesALinkToTheSameProgram(t *testing.T) {
	rootMakeTest(t)
	base := rootBase(t)
	src := filepath.Join(base, "src")
	if err := os.WriteFile(src, []byte("the program"), 0o755); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(base, "real")
	if err := os.WriteFile(real, []byte("the program"), 0o755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(base, "vettid-agent")
	if err := os.Symlink(real, dst); err != nil {
		t.Fatal(err)
	}
	if made, err := (RealLinux{program: src}).CopyProgram(dst); err == nil || made {
		t.Errorf("a link to the same program was accepted: %v %v", made, err)
	}
	if fi, err := os.Lstat(dst); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v", err)
	}
}

// A file is put in place without replacing: a file that appears at the name
// between the write and the move is left as it is, the file made is taken
// away, and nothing else is left.
func TestRootMakerNeverReplacesAFileThatAppears(t *testing.T) {
	rootMakeTest(t)
	base := rootBase(t)
	src := filepath.Join(base, "src")
	if err := os.WriteFile(src, []byte("the program"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { beforePlace = nil })
	for name, run := range map[string]func(p string) error{
		"MakeFile":    func(p string) error { return RealLinux{}.MakeFile(p, []byte("mine"), 0, 0, 0o600) },
		"CopyProgram": func(p string) error { _, err := (RealLinux{program: src}).CopyProgram(p); return err },
	} {
		dir := subdir(t, base, name)
		target := filepath.Join(dir, "target")
		beforePlace = func() {
			if err := os.WriteFile(target, []byte("theirs"), 0o600); err != nil {
				t.Error(err)
			}
		}
		err := run(target)
		beforePlace = nil
		if err == nil {
			t.Errorf("%s: a file that appeared was replaced without an error", name)
		}
		var le *LeftError
		if errors.As(err, &le) {
			t.Errorf("%s: left %v", name, le.Left)
		}
		if b, _ := os.ReadFile(target); string(b) != "theirs" {
			t.Errorf("%s: the file there was changed to %q", name, b)
		}
		if names := entryNames(t, dir); !slices.Equal(names, []string{"target"}) {
			t.Errorf("%s: entries %v", name, names)
		}
		// Without one appearing, it is placed, and there is no other name.
		target2 := filepath.Join(dir, "target2")
		if err := run(target2); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if st := statOf(t, target2); st.Nlink != 1 {
			t.Errorf("%s: %d links", name, st.Nlink)
		}
		if names := entryNames(t, dir); !slices.Equal(names, []string{"target", "target2"}) {
			t.Errorf("%s: entries %v", name, names)
		}
	}
}

// The failing of one call a step makes, for the tests below; restored after.
func failCall(t *testing.T, what string) {
	t.Helper()
	boom := errors.New("injected")
	oldChown, oldChmod, oldSync, oldWrite, oldCopy, oldSyncDir, oldUnlink, oldRmdir := fchownFn, fchmodFn, syncFn, writeFn, copyFn, syncDirFn, unlinkFn, rmdirFn
	t.Cleanup(func() {
		fchownFn, fchmodFn, syncFn, writeFn, copyFn, syncDirFn, unlinkFn, rmdirFn = oldChown, oldChmod, oldSync, oldWrite, oldCopy, oldSyncDir, oldUnlink, oldRmdir
	})
	switch what {
	case "fchown":
		fchownFn = func(int, int, int) error { return boom }
	case "fchmod":
		fchmodFn = func(int, uint32) error { return boom }
	case "sync":
		syncFn = func(*os.File) error { return boom }
	case "write":
		writeFn = func(*os.File, []byte) error { return boom }
	case "copy":
		copyFn = func(*os.File, io.Reader) error { return boom }
	case "syncdir":
		syncDirFn = func(string) error { return boom }
	case "unlink":
		unlinkFn = func(string) error { return boom }
	case "rmdir":
		rmdirFn = func(string) error { return boom }
	default:
		t.Fatal(what)
	}
}

// A step that fails takes away what it made, whichever call failed; when the
// taking away fails too, what is left is named (and only what is left).
func TestRootMakerTakesAwayAfterAFailedStepAndNamesWhatIsLeft(t *testing.T) {
	rootMakeTest(t)
	base := rootBase(t)
	src := filepath.Join(base, "src")
	if err := os.WriteFile(src, []byte("the program"), 0o755); err != nil {
		t.Fatal(err)
	}
	type step struct {
		name  string
		fails []string // the calls that, failing, end the step
		run   func(dir string) error
	}
	steps := []step{
		{"MakeFolder", []string{"fchown", "fchmod"}, func(dir string) error {
			_, err := RealLinux{}.MakeFolder(FolderSpec{Path: filepath.Join(dir, "f"), Mode: 0o755})
			return err
		}},
		{"MakeFile", []string{"fchown", "fchmod", "write", "sync", "syncdir"}, func(dir string) error {
			return RealLinux{}.MakeFile(filepath.Join(dir, "f"), []byte("v"), 0, 0, 0o600)
		}},
		{"MakeLock", []string{"fchown", "fchmod"}, func(dir string) error {
			_, err := RealLinux{}.MakeLock(dir)
			return err
		}},
		{"CopyProgram", []string{"fchown", "copy", "fchmod", "sync", "syncdir"}, func(dir string) error {
			_, err := (RealLinux{program: src}).CopyProgram(filepath.Join(dir, "f"))
			return err
		}},
	}
	for _, st := range steps {
		for _, fail := range st.fails {
			t.Run(st.name+" "+fail, func(t *testing.T) {
				dir := subdir(t, base, strings.ReplaceAll(st.name+fail, " ", ""))
				failCall(t, fail)
				err := st.run(dir)
				if err == nil {
					t.Fatal("no error")
				}
				var le *LeftError
				if errors.As(err, &le) {
					t.Errorf("a LeftError with nothing left: %v", le.Left)
				}
				if names := entryNames(t, dir); len(names) != 0 {
					t.Errorf("left behind: %v", names)
				}
			})
			t.Run(st.name+" "+fail+" and the taking away fails", func(t *testing.T) {
				dir := subdir(t, base, strings.ReplaceAll(st.name+fail+"2", " ", ""))
				failCall(t, fail)
				failCall(t, "unlink")
				failCall(t, "rmdir")
				err := st.run(dir)
				var le *LeftError
				if !errors.As(err, &le) {
					t.Fatalf("what is left is not named: %v", err)
				}
				// Every name is a path that is there, and every path that is
				// there is named (but the file that was put in place, which a
				// failed sync of the folder leaves, is named by its own name).
				names := entryNames(t, dir)
				if len(names) == 0 || len(names) != len(le.Left) {
					t.Fatalf("left %v, entries %v", le.Left, names)
				}
				for _, l := range le.Left {
					if !lookupExists(l) || filepath.Dir(l) != dir {
						t.Errorf("%q is named and is not left in %s", l, dir)
					}
				}
			})
		}
	}
}

// The configuration's folders are judged by the rule the service reads them
// with: no link anywhere, also none of root's; the link that another path
// may have stays allowed.
func TestRootMakerConfigFoldersFollowTheReadersRule(t *testing.T) {
	rootMakeTest(t)
	base := rootBase(t)
	real := subdir(t, base, "real")
	subdir(t, real, "cfg")
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	old := configRoot
	t.Cleanup(func() { configRoot = old })
	// A path that is not the configuration's: a link of root's is followed.
	configRoot = filepath.Join(base, "elsewhere")
	if made, err := (RealLinux{}).MakeFolder(FolderSpec{Path: filepath.Join(link, "cfg", "n"), Mode: 0o755}); err != nil || !made {
		t.Fatalf("a link of root's on another path: %v %v", made, err)
	}
	os.Remove(filepath.Join(real, "cfg", "n"))
	// The configuration's: a link above it, or its own, is refused by every
	// method, and nothing is made or removed through it.
	victim := subdir(t, real, "victim")
	if err := os.WriteFile(filepath.Join(victim, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ownLink := filepath.Join(real, "cfglink")
	if err := os.Symlink(victim, ownLink); err != nil {
		t.Fatal(err)
	}
	for what, root := range map[string]string{
		"a link above the root": filepath.Join(link, "cfg"),
		"the root is a link":    ownLink,
	} {
		configRoot = root
		n := filepath.Join(root, "n")
		mk := RealLinux{}
		if made, err := mk.MakeFolder(FolderSpec{Path: n, Mode: 0o755}); err == nil || made {
			t.Errorf("%s: MakeFolder %v %v", what, made, err)
		}
		if made, err := mk.MakeLock(root); err == nil || made {
			t.Errorf("%s: MakeLock %v %v", what, made, err)
		}
		if err := mk.MakeFile(filepath.Join(root, "f"), []byte("v"), 0, 0, 0o600); err == nil {
			t.Errorf("%s: MakeFile", what)
		}
		if err := mk.RemoveLock(root); err == nil {
			t.Errorf("%s: RemoveLock", what)
		}
		if err := mk.RemoveFile(filepath.Join(root, "keep")); err == nil {
			t.Errorf("%s: RemoveFile", what)
		}
		if err := mk.RemoveFolder(n); err == nil {
			t.Errorf("%s: RemoveFolder", what)
		}
	}
	if names := entryNames(t, victim); !slices.Equal(names, []string{"keep"}) {
		t.Errorf("something was made or removed through a link: %v", names)
	}
	if names := entryNames(t, filepath.Join(real, "cfg")); len(names) != 0 {
		t.Errorf("something was made through a link: %v", names)
	}
	// A configuration that is as the reader wants it works.
	configRoot = filepath.Join(real, "cfg")
	if made, err := (RealLinux{}).MakeFolder(FolderSpec{Path: filepath.Join(configRoot, "n"), Mode: 0o755}); err != nil || !made {
		t.Errorf("a plain configuration folder: %v %v", made, err)
	}
}

// A folder that is there already is refused when it has an access list or a
// default one, and a folder whose parent has either is no place to make
// things. Where setfacl is missing the cases are skipped, visibly.
func TestRootMakerRefusesAccessListsOnFolders(t *testing.T) {
	rootMakeTest(t)
	if _, err := exec.LookPath("setfacl"); err != nil {
		t.Skip("setfacl is not on this computer: the access list cases are not tried")
	}
	base := rootBase(t)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"access", []string{"-m", "u:65534:r-x"}},
		{"default", []string{"-d", "-m", "u:65534:r-x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The folder itself, there already.
			d := subdir(t, base, tc.name)
			if out, err := exec.Command("setfacl", append(tc.args, d)...).CombinedOutput(); err != nil {
				t.Skipf("setfacl does not work here: %v %s", err, out)
			}
			for _, f := range []FolderSpec{
				{Path: d, Mode: 0o755, Shared: true},
				{Path: d, Mode: 0o755},
			} {
				if made, err := (RealLinux{}).MakeFolder(f); err == nil || made || !strings.Contains(err.Error(), "access list") {
					t.Errorf("shared %v: %v %v", f.Shared, made, err)
				}
			}
			// A folder made in it: the parent is no place.
			if made, err := (RealLinux{}).MakeFolder(FolderSpec{Path: filepath.Join(d, "x"), Mode: 0o755}); err == nil || made {
				t.Errorf("a folder in it: %v %v", made, err)
			}
			if names := entryNames(t, d); len(names) != 0 {
				t.Errorf("made in it: %v", names)
			}
			// Without it, the same folder is taken.
			if out, err := exec.Command("setfacl", "-b", d).CombinedOutput(); err != nil {
				t.Fatalf("setfacl -b: %v %s", err, out)
			}
			if made, err := (RealLinux{}).MakeFolder(FolderSpec{Path: d, Mode: 0o755, Shared: true}); err != nil || made {
				t.Errorf("after removing it: %v %v", made, err)
			}
		})
	}
}

// The lock of installs: one holder at a time, no waiting, and one that is
// not a file of root's with one link is refused.
func TestRootMakerInstallLock(t *testing.T) {
	rootMakeTest(t)
	base := rootBase(t)
	p := filepath.Join(base, "install.lock")
	sys := RealLinux{installLock: p}
	release, err := sys.LockInstall()
	if err != nil {
		t.Fatal(err)
	}
	wantFile(t, p, unix.S_IFREG, 0, 0, 0o600)
	done := make(chan error, 1)
	go func() {
		_, err := sys.LockInstall()
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errInstallBusy) {
			t.Errorf("a second holder: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lock of installs waited")
	}
	if err := release(); err != nil {
		t.Error(err)
	}
	release2, err := sys.LockInstall()
	if err != nil {
		t.Fatalf("after it was let go of: %v", err)
	}
	release2()
	// A file that is not root's, with a second link, or not a file.
	for what, setup := range map[string]func(){
		"another owner": func() { os.Chown(p, 65534, 0) },
		"a second link": func() { os.Link(p, p+".2") },
		"a link":        func() { os.Remove(p); os.Symlink(filepath.Join(base, "elsewhere"), p) },
	} {
		setup()
		if rel, err := sys.LockInstall(); err == nil {
			rel()
			t.Errorf("%s: taken", what)
		}
		os.Remove(p + ".2")
		os.Remove(p)
		os.WriteFile(p, nil, 0o600)
	}
	// Made with a wrong mode, it is set right.
	os.Chmod(p, 0o644)
	if rel, err := sys.LockInstall(); err != nil {
		t.Error(err)
	} else {
		rel()
	}
	wantFile(t, p, unix.S_IFREG, 0, 0, 0o600)
}

// The pairing's lock is taken away only when it can be taken, as the
// commands that hold it take it: a lock that is held is left and named.
func TestRootMakerRemoveLock(t *testing.T) {
	rootMakeTest(t)
	base := rootBase(t)
	dir := subdir(t, base, "pairing")
	sys := RealLinux{}
	lock := filepath.Join(dir, "lock")
	if made, err := sys.MakeLock(dir); err != nil || !made {
		t.Fatal(made, err)
	}
	held, err := os.Open(lock)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := unix.Flock(int(held.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- sys.RemoveLock(dir) }()
	select {
	case err := <-done:
		var le *LeftError
		if !errors.As(err, &le) || !errors.Is(err, errLockHeld) || !slices.Equal(le.Left, []string{lock + " (held by another process)"}) {
			t.Errorf("a held lock: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RemoveLock waited for the lock")
	}
	if !lookupExists(lock) {
		t.Fatal("a held lock was taken away")
	}
	held.Close()
	if err := sys.RemoveLock(dir); err != nil || lookupExists(lock) {
		t.Errorf("a lock that is not held: %v", err)
	}
	if err := sys.RemoveLock(dir); err != nil {
		t.Errorf("no lock: %v", err)
	}
	if err := sys.RemoveLock(filepath.Join(base, "nothing")); err != nil {
		t.Errorf("no folder: %v", err)
	}
	// A lock that is replaced after it was taken is not the one to remove:
	// what is at the name now stays.
	if _, err := sys.MakeLock(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { afterLocked = nil })
	afterLocked = func() {
		if err := os.WriteFile(lock+".other", []byte("theirs"), 0o600); err != nil {
			t.Error(err)
		}
		if err := os.Rename(lock+".other", lock); err != nil {
			t.Error(err)
		}
	}
	if err := sys.RemoveLock(dir); err == nil {
		t.Error("a lock that was replaced was taken away")
	}
	afterLocked = nil
	if b, _ := os.ReadFile(lock); string(b) != "theirs" {
		t.Errorf("the file that replaced the lock: %q", b)
	}
	os.Remove(lock)
	// A file that is not root's with one link stays.
	if _, err := sys.MakeLock(dir); err != nil {
		t.Fatal(err)
	}
	os.Chown(lock, 65534, 0)
	if err := sys.RemoveLock(dir); err == nil || !lookupExists(lock) {
		t.Errorf("another owner's file: %v", err)
	}
	os.Chown(lock, 0, 0)
	if err := os.Link(lock, lock+".2"); err != nil {
		t.Fatal(err)
	}
	if err := sys.RemoveLock(dir); err == nil || !lookupExists(lock) {
		t.Errorf("a file with a second link: %v", err)
	}
}

// toolsThat runs the real tools, and after a tool of the name given it runs
// more (`then`, with the account's name) and may turn its answer into
// another.
func toolsThat(tool string, then func(name string), answer func() (string, int, error)) RealLinux {
	return RealLinux{exec: func(prog, stdin string, args ...string) (string, int, error) {
		out, code, err := run(prog, stdin, args...)
		if filepath.Base(prog) == tool {
			if then != nil {
				then(args[len(args)-1])
			}
			if answer != nil {
				return answer()
			}
		}
		return out, code, err
	}}
}

func sh(t *testing.T, prog string, args ...string) {
	t.Helper()
	if out, err := exec.Command(prog, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v %s", prog, args, err, out)
	}
}

// inFiles says whether a name begins a line of /etc/passwd or /etc/group.
func inFiles(t *testing.T, name string) bool {
	t.Helper()
	for _, f := range []string{passwdFile, groupFile} {
		for _, l := range fileLines(t, f) {
			if strings.HasPrefix(l, name+":") {
				return true
			}
		}
	}
	return false
}

// An account tool that fails, or runs too long, after it made the account
// leaves nothing behind: the files are read again and what is there is taken
// away. What is read back of a made account is what §2 promises. What could
// not be taken away is named.
func TestRootMakerAccountToolsAreReadBack(t *testing.T) {
	const n = "vtmk6"
	r := rootMakeTest(t, n)
	name := channel.ConnectorUser(n)
	late := func() (string, int, error) { return "", -1, errors.New("useradd ran too long") }
	scriptFailed := func() (string, int, error) { return "", 1, nil }
	for _, tc := range []struct {
		what string
		sys  RealLinux
		want string // in the error
	}{
		{"a tool that ran too long", toolsThat("useradd", nil, late), "ran too long"},
		{"a tool whose script failed", toolsThat("useradd", nil, scriptFailed), "exited with status 1"},
		{"a password that is not locked", toolsThat("useradd", func(n string) { sh(t, "/usr/sbin/usermod", "-p", "", n) }, nil), "not left locked"},
		{"a range of subordinate ids", toolsThat("useradd", func(n string) { sh(t, "/usr/sbin/usermod", "--add-subuids", "300000-300009", n) }, nil), "subordinate ids"},
		{"a group besides its own", toolsThat("useradd", func(n string) { sh(t, "/usr/sbin/usermod", "-aG", "daemon", n) }, nil), "a group besides its own"},
		{"another shell", toolsThat("useradd", func(n string) { sh(t, "/usr/sbin/usermod", "-s", "/bin/sh", n) }, nil), "another home or shell"},
		{"another primary group", toolsThat("useradd", func(n string) { sh(t, "/usr/sbin/usermod", "-g", "daemon", n) }, nil), "own group was not made"},
		{"no group of its own", toolsThat("useradd", func(n string) {
			sh(t, "/usr/sbin/usermod", "-g", "daemon", n)
			sh(t, "/usr/sbin/groupdel", n)
		}, nil), "own group was not made"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			defer r.remove(n)
			_, _, err := tc.sys.AddUser(name)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want one with %q", err, tc.want)
			}
			var le *LeftError
			if errors.As(err, &le) {
				t.Errorf("left %v", le.Left)
			}
			if inFiles(t, name) {
				t.Error("the account or its group is left")
			}
		})
	}
	t.Run("a tool that failed and an account that can't be taken away", func(t *testing.T) {
		defer r.remove(n)
		sys := RealLinux{exec: func(prog, stdin string, args ...string) (string, int, error) {
			switch filepath.Base(prog) {
			case "useradd":
				run(prog, stdin, args...)
				return "", -1, errors.New("useradd ran too long")
			case "userdel":
				return "", 1, nil
			}
			return run(prog, stdin, args...)
		}}
		_, _, err := sys.AddUser(name)
		var le *LeftError
		if !errors.As(err, &le) || !slices.Equal(le.Left, []string{name}) {
			t.Errorf("not named: %v", err)
		}
		if !inFiles(t, name) {
			t.Error("the account is gone, though userdel failed")
		}
	})
	t.Run("an account that was there is not touched", func(t *testing.T) {
		defer r.remove(n)
		sh(t, "/usr/sbin/useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", name)
		if _, _, err := r.sys.AddUser(name); err == nil || !strings.Contains(err.Error(), "status 9") {
			t.Errorf("error %v", err)
		}
		// The same with a tool that says it ran too long.
		if _, _, err := toolsThat("useradd", nil, late).AddUser(name); err == nil {
			t.Error("no error")
		}
		if !inFiles(t, name) {
			t.Error("an account that was there before was taken away")
		}
	})
	t.Run("an account that is not as asked and can't be taken away", func(t *testing.T) {
		defer r.remove(n)
		sys := RealLinux{exec: func(prog, stdin string, args ...string) (string, int, error) {
			switch filepath.Base(prog) {
			case "useradd":
				out, code, err := run(prog, stdin, args...)
				sh(t, "/usr/sbin/usermod", "-s", "/bin/sh", name)
				return out, code, err
			case "userdel":
				return "", 1, nil
			}
			return run(prog, stdin, args...)
		}}
		_, _, err := sys.AddUser(name)
		var le *LeftError
		if !errors.As(err, &le) || !slices.Equal(le.Left, []string{name}) || !strings.Contains(err.Error(), "another home or shell") {
			t.Errorf("not named: %v", err)
		}
	})
	grp := channel.MemberGroup(n)
	t.Run("a group that was there is not touched", func(t *testing.T) {
		defer r.remove(n)
		sh(t, "/usr/sbin/groupadd", "--system", grp)
		if _, err := toolsThat("groupadd", nil, func() (string, int, error) { return "", -1, errors.New("groupadd ran too long") }).AddGroup(grp); err == nil {
			t.Error("no error")
		}
		if !inFiles(t, grp) {
			t.Error("a group that was there before was taken away")
		}
	})
	t.Run("a group that is made and can't be read back", func(t *testing.T) {
		defer r.remove(n)
		made := false
		sys := RealLinux{
			exec: func(prog, stdin string, args ...string) (string, int, error) {
				out, code, err := run(prog, stdin, args...)
				made = made || filepath.Base(prog) == "groupadd"
				return out, code, err
			},
			readFile: func(p string) ([]byte, error) {
				if made && p == groupFile {
					return nil, errors.New("injected")
				}
				return RealLinux{}.ReadFile(p)
			},
		}
		// The read fails again for the removal's own look; the tool still runs.
		if _, err := sys.AddGroup(grp); err == nil {
			t.Error("no error")
		}
		if inFiles(t, grp) {
			t.Error("the group is left")
		}
		// And when the group can't be taken away, it is named.
		made = false
		sys.exec = func(prog, stdin string, args ...string) (string, int, error) {
			switch filepath.Base(prog) {
			case "groupdel":
				return "", 1, nil
			case "groupadd":
				made = true
			}
			return run(prog, stdin, args...)
		}
		_, err := sys.AddGroup(grp)
		var le *LeftError
		if !errors.As(err, &le) || !slices.Equal(le.Left, []string{grp}) {
			t.Errorf("not named: %v", err)
		}
	})
	t.Run("a group made late", func(t *testing.T) {
		defer r.remove(n)
		if _, err := toolsThat("groupadd", nil, func() (string, int, error) { return "", -1, errors.New("groupadd ran too long") }).AddGroup(grp); err == nil {
			t.Error("no error")
		}
		if inFiles(t, grp) {
			t.Error("the group is left")
		}
		// It can't be taken away: named, and it stays.
		sys := RealLinux{exec: func(prog, stdin string, args ...string) (string, int, error) {
			switch filepath.Base(prog) {
			case "groupadd":
				run(prog, stdin, args...)
				return "", -1, errors.New("groupadd ran too long")
			case "groupdel":
				return "", 1, nil
			}
			return run(prog, stdin, args...)
		}}
		_, err := sys.AddGroup(grp)
		var le *LeftError
		if !errors.As(err, &le) || !slices.Equal(le.Left, []string{grp}) {
			t.Errorf("not named: %v", err)
		}
		// And when the files can't be read again, it is named too.
		r.remove(n)
		done := false
		sys = RealLinux{
			exec: func(prog, stdin string, args ...string) (string, int, error) {
				run(prog, stdin, args...)
				done = true
				return "", -1, errors.New("groupadd ran too long")
			},
			readFile: func(p string) ([]byte, error) {
				if done {
					return nil, errors.New("injected")
				}
				return RealLinux{}.ReadFile(p)
			},
		}
		_, err = sys.AddGroup(grp)
		if !errors.As(err, &le) || !slices.Equal(le.Left, []string{grp}) {
			t.Errorf("not named when it can't be looked at: %v", err)
		}
	})
	t.Run("a member added late, and one added besides", func(t *testing.T) {
		defer r.remove(n)
		if _, err := r.sys.AddGroup(grp); err != nil {
			t.Fatal(err)
		}
		if err := toolsThat("gpasswd", nil, func() (string, int, error) { return "", -1, errors.New("gpasswd ran too long") }).AddToGroup(rootMemberName, grp); err == nil {
			t.Error("no error")
		}
		if members := groupMembers(t, grp); members != "" {
			t.Errorf("the member is left in: %q", members)
		}
		err := toolsThat("gpasswd", func(string) { sh(t, "/usr/bin/gpasswd", "-a", "daemon", grp) }, nil).AddToGroup(rootMemberName, grp)
		if err == nil || !strings.Contains(err.Error(), "member alone") {
			t.Errorf("another member: %v", err)
		}
		if members := groupMembers(t, grp); members != "daemon" {
			t.Errorf("after it: %q", members)
		}
		if err := r.sys.AddToGroup(rootMemberName, grp); err == nil {
			t.Error("a group that holds another was accepted")
		}
	})
}

func groupMembers(t *testing.T, group string) string {
	t.Helper()
	for _, l := range fileLines(t, groupFile) {
		if f := strings.Split(l, ":"); len(f) == 4 && f[0] == group {
			return f[3]
		}
	}
	t.Fatal(group + " is not in " + groupFile)
	return ""
}

// beforeCopy is the real Maker whose copy of the program runs a function
// first and then fails, so that the undo of everything before it is tried on
// real things that a test changed in between.
type beforeCopy struct {
	RealLinux
	f func()
}

func (b beforeCopy) CopyProgram(string) (bool, error) {
	b.f()
	return false, errors.New("no room")
}

// When what belongs to the connector's account can't be taken away, the
// account and its group stay and are named with it; when the pairing's lock
// is held, it and its folder stay and are named, and the accounts go.
func TestRootMakeLinuxKeepsWhatFilesAreLeftAndNamesAHeldLock(t *testing.T) {
	const n = "vtmk7"
	r := rootMakeTest(t, n)
	c := channel.ConnectorUser(n)
	state := filepath.Join(stateRoot, n)
	_, err := MakeLinux(r.plan(n), beforeCopy{f: func() {
		if err := os.WriteFile(filepath.Join(state, "left"), []byte("x"), 0o600); err != nil {
			t.Error(err)
		}
	}})
	var me *MakeError
	if !errors.As(err, &me) {
		t.Fatal(err)
	}
	for _, want := range []string{state, "the account " + c, "its group " + c} {
		if !slices.Contains(me.Left, want) {
			t.Errorf("%q is not named in %v", want, me.Left)
		}
	}
	if !inFiles(t, c) {
		t.Error("the connector's account was taken away with its files left")
	}
	for _, x := range []string{channel.RunnerUser(n, 1), channel.RunnerUser(n, 2), channel.MemberGroup(n)} {
		if inFiles(t, x) {
			t.Errorf("%s is left", x)
		}
	}
	if text := MakeRefusal(err); strings.Contains(text, "nothing was installed") || !strings.Contains(text, "Take these away by hand") {
		t.Errorf("text %q", text)
	}
	r.remove(n)

	// A pairing lock that another process holds.
	cfgDir := channel.ConfigDir(n)
	var held *os.File
	defer func() {
		if held != nil {
			held.Close()
		}
	}()
	_, err = MakeLinux(r.plan(n), beforeCopy{f: func() {
		f, err := os.Open(filepath.Join(cfgDir, "lock"))
		if err != nil {
			t.Error(err)
			return
		}
		held = f
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Error(err)
		}
	}})
	if !errors.As(err, &me) {
		t.Fatal(err)
	}
	for _, want := range []string{filepath.Join(cfgDir, "lock") + " (held by another process)", cfgDir} {
		if !slices.Contains(me.Left, want) {
			t.Errorf("%q is not named in %v", want, me.Left)
		}
	}
	if !lookupExists(filepath.Join(cfgDir, "lock")) || lookupExists(filepath.Join(cfgDir, "service.json")) {
		t.Error("the held lock is gone, or service.json is left")
	}
	for _, x := range []string{c, channel.RunnerUser(n, 1), channel.RunnerUser(n, 2), channel.MemberGroup(n)} {
		if inFiles(t, x) {
			t.Errorf("%s is left, though nothing of the connector's is", x)
		}
	}
}

// A second install, while another holds the lock of installs, makes nothing.
func TestRootMakeLinuxWaitsForNoOne(t *testing.T) {
	const n = "vtmk8"
	r := rootMakeTest(t, n)
	base := rootBase(t)
	sys := RealLinux{installLock: filepath.Join(base, "install.lock")}
	release, err := sys.LockInstall()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	_, err = MakeLinux(r.plan(n), sys)
	var me *MakeError
	if !errors.As(err, &me) || me.Step != stepLock || !errors.Is(err, errInstallBusy) {
		t.Fatalf("error %v", err)
	}
	for _, x := range []string{channel.ConnectorUser(n), channel.MemberGroup(n)} {
		if inFiles(t, x) {
			t.Errorf("%s was made", x)
		}
	}
	for _, p := range []string{channel.ConfigDir(n), filepath.Join(stateRoot, n), runhelper.RunRootPath(n)} {
		if lookupExists(p) {
			t.Errorf("%s was made", p)
		}
	}
}

// A signal to the whole process group of install, such as a Ctrl-C, does not
// reach the tool that takes an account away: it finishes, and the account is
// gone.
func TestRootMakerAccountToolsAreNotReachedByASignalToTheGroup(t *testing.T) {
	const n = "vtmk8"
	r := rootMakeTest(t, n)
	defer r.remove(n)
	name := channel.ConnectorUser(n)
	if _, _, err := r.sys.AddUser(name); err != nil {
		t.Fatal(err)
	}
	userdel, err := r.sys.tool(userdelPaths)
	if err != nil {
		t.Fatal(err)
	}
	signalGroupDuringTool(t, func(dir string) (string, func() bool) {
		script := filepath.Join(dir, "userdel")
		body := "#!/bin/sh\n: > " + filepath.Join(dir, "started") + "\nsleep 1\nexec " + userdel + " " + name + "\n"
		if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return script, func() bool { return !inFiles(t, name) }
	})
}

// The --run-path check is the service's: a folder that is root's with no
// group or other write passes, though the caller (root) could write in it,
// and one the member owns does not (AGENT-PLAN §4.9).
func TestRootMakerRunPathsAreJudgedByTheServiceRules(t *testing.T) {
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	base := rootBase(t)
	d := subdir(t, base, "bin")
	want, err := filepath.EvalSymlinks(d)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RealLinux{}.CheckRunPaths([]string{d})
	if err != nil || !slices.Equal(got, []string{want}) {
		t.Fatalf("a folder of root's: %v %v", got, err)
	}
	if err := os.Chown(d, 12345, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := (RealLinux{}).CheckRunPaths([]string{d}); err == nil || !strings.Contains(err.Error(), "only an administrator can change") {
		t.Errorf("a folder of another owner: %v", err)
	}
}
