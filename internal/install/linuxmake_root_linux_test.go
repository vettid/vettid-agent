//go:build linux

package install

// The real Maker on a real computer (AGENT-LINUX-RUNTIME §2): the accounts,
// the folders, the files and the pairing's lock made and taken away again,
// and a policy-check pass that ends over a pairing install made. Root only,
// with VETTID_TEST_LINUX_ROOT=1, and only where none of the names below is
// there. The tests make throwaway pairings (vtmk*), a throwaway member and
// throwaway folders under /var/lib, and take everything away again, the
// folders that were there before staying.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// rootMakeSetup skips unless this is a root test, and returns the real
// Maker with the folders that exist already noted, so that the cleanup
// takes away only what the test made.
type rootMake struct {
	t      *testing.T
	sys    RealLinux
	member string
	memUID uint32
	pre    map[string]bool
}

const rootMemberName = "vtmkmember"

// the shared folders and files install touches.
func rootMakeShared() []string {
	return []string{
		channel.ConfigRoot, stateRoot, runhelper.RunRootBase, programParent, filepath.Dir(ProgramPath), ProgramPath,
		PolicyCheckStateDir,
	}
}

func lookupExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func rootMakeTest(t *testing.T, names ...string) *rootMake {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	r := &rootMake{t: t, member: rootMemberName, pre: map[string]bool{}}
	if lookupExists(ProgramPath) {
		t.Skip(ProgramPath + " is there: not a computer to change")
	}
	for _, p := range rootMakeShared() {
		r.pre[p] = lookupExists(p)
	}
	accts, err := readAccounts(r.sys)
	if err != nil {
		t.Fatal(err)
	}
	taken := func(n string) {
		for _, x := range []string{channel.ConnectorUser(n), channel.RunnerUser(n, 1), channel.RunnerUser(n, 2), channel.MemberGroup(n)} {
			for _, u := range accts.Users {
				if u.Name == x {
					t.Skip(x + " is there: not a computer to change")
				}
			}
			for _, g := range accts.Groups {
				if g.Name == x {
					t.Skip(x + " is there: not a computer to change")
				}
			}
		}
		for _, p := range []string{channel.ConfigDir(n), filepath.Join(stateRoot, n), runhelper.RunRootPath(n)} {
			if lookupExists(p) {
				t.Skip(p + " is there: not a computer to change")
			}
		}
	}
	for _, n := range names {
		taken(n)
	}
	for _, u := range accts.Users {
		if u.Name == rootMemberName {
			t.Skip(rootMemberName + " is there: not a computer to change")
		}
	}
	// The member: an ordinary account.
	if out, err := exec.Command("/usr/sbin/useradd", "-K", "SUB_UID_COUNT=0", "-K", "SUB_GID_COUNT=0", "--no-create-home", "--shell", "/usr/sbin/nologin", rootMemberName).CombinedOutput(); err != nil {
		t.Fatalf("useradd: %v %s", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("/usr/sbin/userdel", rootMemberName).CombinedOutput(); err != nil {
			t.Errorf("userdel %s: %v %s", rootMemberName, err, out)
		}
	})
	a2, err := readAccounts(r.sys)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range a2.Users {
		if u.Name == rootMemberName {
			r.memUID = u.UID
		}
	}
	t.Cleanup(func() {
		for _, n := range names {
			r.remove(n)
		}
		// The shared folders and the program, if this test made them, and
		// they are empty.
		for _, p := range []string{ProgramPath, PolicyCheckStateDir, filepath.Dir(ProgramPath), programParent, runhelper.RunRootBase, stateRoot, channel.ConfigRoot} {
			if !r.pre[p] && lookupExists(p) {
				if err := os.Remove(p); err != nil {
					t.Errorf("%s was made by the test and can't be removed: %v", p, err)
				}
			}
		}
		for _, p := range rootMakeShared() {
			if r.pre[p] != lookupExists(p) {
				t.Errorf("%s: there before %v, now %v", p, r.pre[p], lookupExists(p))
			}
		}
	})
	return r
}

// remove takes away pairing n's accounts, folders and files, whatever a test
// left, without complaint.
func (r *rootMake) remove(n string) {
	for _, p := range []string{channel.ConfigDir(n), filepath.Join(stateRoot, n), runhelper.RunRootPath(n)} {
		os.RemoveAll(p)
	}
	_ = r.sys.RemoveFromGroup(rootMemberName, channel.MemberGroup(n))
	for _, u := range []string{channel.ConnectorUser(n), channel.RunnerUser(n, 1), channel.RunnerUser(n, 2)} {
		_ = r.sys.RemoveUser(u)
	}
	_ = r.sys.RemoveGroup(channel.MemberGroup(n))
}

func (r *rootMake) plan(n string) *LinuxPlan {
	return &LinuxPlan{
		Options:    LinuxOptions{Name: n, Member: r.member},
		MemberUID:  r.memUID,
		MemberName: r.member,
	}
}

func statOf(t *testing.T, p string) unix.Stat_t {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return st
}

func wantFile(t *testing.T, p string, kind uint32, uid, gid uint32, mode uint32) {
	t.Helper()
	st := statOf(t, p)
	if st.Mode&unix.S_IFMT != kind || st.Uid != uid || st.Gid != gid || st.Mode&0o7777 != mode {
		t.Errorf("%s: type %o owner %d:%d mode %04o; want type %o owner %d:%d mode %04o", p, st.Mode&unix.S_IFMT, st.Uid, st.Gid, st.Mode&0o7777, kind, uid, gid, mode)
	}
}

func fileLines(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(string(b), "\n")
}

func TestRootMakeLinuxMakesAndTakesAway(t *testing.T) {
	const n = "vtmk1"
	r := rootMakeTest(t, n)
	plan := r.plan(n)
	plan.Options.NoTPM = true
	plan.RunPath = []string{"/usr/bin"}
	plan.RunEnv = map[string]string{"VT_SETTING": "one"}
	made, err := MakeLinux(plan, r.sys)
	if err != nil {
		t.Fatal(err)
	}
	// The accounts: system accounts, nologin, no home, a locked password, a
	// group of each one's own, and the member group holding only the member.
	pw, gr := fileLines(t, passwdFile), fileLines(t, groupFile)
	sh := fileLines(t, "/etc/shadow")
	field := func(lines []string, name string, n int) string {
		for _, l := range lines {
			if f := strings.Split(l, ":"); len(f) > n && f[0] == name {
				return f[n]
			}
		}
		return ""
	}
	for _, u := range []string{channel.ConnectorUser(n), channel.RunnerUser(n, 1), channel.RunnerUser(n, 2)} {
		uid, gid := field(pw, u, 2), field(pw, u, 3)
		if field(pw, u, 5) != "/nonexistent" || field(pw, u, 6) != "/usr/sbin/nologin" {
			t.Errorf("%s: home %q shell %q", u, field(pw, u, 5), field(pw, u, 6))
		}
		if field(gr, u, 2) != gid || field(gr, u, 3) != "" {
			t.Errorf("%s: its group %q (gid %s), members %q", u, field(gr, u, 2), gid, field(gr, u, 3))
		}
		if pass := field(sh, u, 1); !strings.HasPrefix(pass, "!") && !strings.HasPrefix(pass, "*") {
			t.Errorf("%s: the password is not locked (%q)", u, pass)
		}
		// System accounts, in the range below the first ordinary uid.
		if v, err := atou(uid); err != nil || v >= 1000 {
			t.Errorf("%s: uid %s is not a system uid", u, uid)
		}
		if v, err := atou(gid); err != nil || v >= 1000 {
			t.Errorf("%s: gid %s is not a system gid", u, gid)
		}
		if lookupExists("/etc/subuid") {
			for _, l := range fileLines(t, "/etc/subuid") {
				if strings.HasPrefix(l, u+":") {
					t.Errorf("%s has a subuid range", u)
				}
			}
		}
		if lookupExists("/etc/subgid") {
			for _, l := range fileLines(t, "/etc/subgid") {
				if strings.HasPrefix(l, u+":") {
					t.Errorf("%s has a subgid range", u)
				}
			}
		}
	}
	if m := field(gr, channel.MemberGroup(n), 3); m != rootMemberName {
		t.Errorf("the member group holds %q", m)
	}
	if v, err := atou(field(gr, channel.MemberGroup(n), 2)); err != nil || v >= 1000 {
		t.Errorf("the member group's gid %q is not a system gid", field(gr, channel.MemberGroup(n), 2))
	}
	cuid, _ := atou(field(pw, channel.ConnectorUser(n), 2))
	cgid, _ := atou(field(pw, channel.ConnectorUser(n), 3))
	if made.ConnectorGID != cgid {
		t.Errorf("result gid %d, file %d", made.ConnectorGID, cgid)
	}
	// The files and folders.
	dir := channel.ConfigDir(n)
	wantFile(t, channel.ConfigRoot, unix.S_IFDIR, 0, 0, 0o755)
	wantFile(t, dir, unix.S_IFDIR, 0, 0, 0o755)
	wantFile(t, dir+"/service.json", unix.S_IFREG, 0, cgid, 0o640)
	wantFile(t, dir+"/lock", unix.S_IFREG, 0, 0, 0o600)
	if st := statOf(t, dir+"/lock"); st.Nlink != 1 {
		t.Errorf("lock has %d links", st.Nlink)
	}
	wantFile(t, filepath.Join(stateRoot, n), unix.S_IFDIR, cuid, cgid, 0o700)
	wantFile(t, stateRoot, unix.S_IFDIR, 0, 0, 0o755)
	wantFile(t, runhelper.RunRootPath(n), unix.S_IFDIR, 0, 0, 0o711)
	wantFile(t, runhelper.RunRootBase, unix.S_IFDIR, 0, 0, 0o711)
	wantFile(t, filepath.Dir(ProgramPath), unix.S_IFDIR, 0, 0, 0o755)
	wantFile(t, ProgramPath, unix.S_IFREG, 0, 0, 0o755)
	self, _ := os.Executable()
	a, _ := os.ReadFile(self)
	b, _ := os.ReadFile(ProgramPath)
	if sha256.Sum256(a) != sha256.Sum256(b) {
		t.Error("the program is not a copy of this one")
	}
	// The service reads what install wrote, with every check it makes.
	cfg, err := channel.ReadServiceConfig(n)
	if err != nil {
		t.Fatalf("the service can't read it: %v", err)
	}
	if cfg.MemberUID != r.memUID || cfg.ConnectorUID != cuid || len(cfg.RunnerUIDs) != 2 || !slices.Equal(cfg.RunPath, []string{"/usr/bin"}) ||
		cfg.RunEnv["VT_SETTING"] != "one" || !cfg.NoTPM {
		t.Errorf("configuration %+v", cfg)
	}
	// The accounts check, against the real databases.
	if err := channel.CheckAccountsFiles(n, cfg, cuid); err != nil {
		t.Errorf("the accounts check: %v", err)
	}
	// The lock is one the elevated commands take.
	rel, err := channel.TakeLock(dir)
	if err != nil {
		t.Fatalf("TakeLock: %v", err)
	}
	if _, err := channel.TakeLock(dir); !errors.Is(err, channel.ErrLockBusy) {
		t.Errorf("a second TakeLock: %v", err)
	}
	rel()

	// Taking it away, with the Remove methods, in reverse order, leaves no
	// trace (the cleanup checks the shared folders).
	mk := r.sys
	for _, f := range []string{ProgramPath, dir + "/service.json", dir + "/lock"} {
		if err := mk.RemoveFile(f); err != nil {
			t.Errorf("RemoveFile %s: %v", f, err)
		}
	}
	for _, d := range []string{runhelper.RunRootPath(n), filepath.Join(stateRoot, n), dir} {
		if err := mk.RemoveFolder(d); err != nil {
			t.Errorf("RemoveFolder %s: %v", d, err)
		}
	}
	// Removing what is not there is done.
	if err := mk.RemoveFile(dir + "/lock"); err != nil {
		t.Errorf("RemoveFile of nothing: %v", err)
	}
	if err := mk.RemoveFolder(dir); err != nil {
		t.Errorf("RemoveFolder of nothing: %v", err)
	}
	if err := mk.RemoveFromGroup(rootMemberName, channel.MemberGroup(n)); err != nil {
		t.Error(err)
	}
	if err := mk.RemoveFromGroup(rootMemberName, channel.MemberGroup(n)); err != nil {
		t.Errorf("a member that is out: %v", err)
	}
	for _, u := range []string{channel.RunnerUser(n, 2), channel.RunnerUser(n, 1), channel.ConnectorUser(n)} {
		if err := mk.RemoveUser(u); err != nil {
			t.Error(err)
		}
		if err := mk.RemoveUser(u); err != nil {
			t.Errorf("a user that is gone: %v", err)
		}
	}
	if err := mk.RemoveGroup(channel.MemberGroup(n)); err != nil {
		t.Error(err)
	}
	pw, gr = fileLines(t, passwdFile), fileLines(t, groupFile)
	for _, l := range append(pw, gr...) {
		if strings.Contains(l, channel.AccountHash(n)) {
			t.Errorf("left in the account files: %q", l)
		}
	}
	for _, p := range []string{dir, filepath.Join(stateRoot, n), runhelper.RunRootPath(n), ProgramPath} {
		if lookupExists(p) {
			t.Errorf("%s is left", p)
		}
	}
}

// A failure late in the run takes everything away again, with a program of
// another build in the program's place and a folder that was there.
func TestRootMakeLinuxRollsBackAndLeavesWhatWasThere(t *testing.T) {
	const n = "vtmk2"
	r := rootMakeTest(t, n)
	// Things that are there before: the shared folders, and a program of
	// another build.
	for _, d := range []string{channel.ConfigRoot, programParent, filepath.Dir(ProgramPath)} {
		if !r.pre[d] {
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	other := []byte("another build")
	if err := os.WriteFile(ProgramPath, other, 0o755); err != nil {
		t.Fatal(err)
	}
	pw0, gr0 := fileLines(t, passwdFile), fileLines(t, groupFile)
	_, err := MakeLinux(r.plan(n), r.sys)
	var me *MakeError
	if !errors.As(err, &me) || !errors.Is(err, errProgramDiffers) {
		t.Fatalf("error %v", err)
	}
	if len(me.Left) != 0 {
		t.Errorf("left %v", me.Left)
	}
	if text := MakeRefusal(err); !strings.Contains(text, "a program of another build") || !strings.HasSuffix(text, "nothing was installed.") {
		t.Errorf("text %q", text)
	}
	// Everything this run made is gone: accounts, folders, files; what was
	// there is as it was.
	if got, _ := os.ReadFile(ProgramPath); !bytes.Equal(got, other) {
		t.Error("the other program was changed")
	}
	pw1, gr1 := fileLines(t, passwdFile), fileLines(t, groupFile)
	if !slices.Equal(pw0, pw1) || !slices.Equal(gr0, gr1) {
		t.Errorf("the account files changed:\n%v\n%v", pw0, pw1)
	}
	for _, p := range []string{channel.ConfigDir(n), filepath.Join(stateRoot, n), runhelper.RunRootPath(n)} {
		if lookupExists(p) {
			t.Errorf("%s is left", p)
		}
	}
	ents, _ := os.ReadDir(filepath.Dir(ProgramPath))
	if len(ents) != 1 {
		t.Errorf("the program's folder holds %v", ents)
	}
	for _, p := range []string{stateRoot, runhelper.RunRootBase} {
		if !r.pre[p] && lookupExists(p) {
			t.Errorf("%s was made by the run and is left", p)
		}
	}
}

// A pairing folder that holds a service.json already keeps it, its lock and
// the folder when the run fails, and what the run made in accounts goes; and
// an account of the pairing's that is there already is not taken away.
func TestRootMakeLinuxExistingPairingFolderAndAccounts(t *testing.T) {
	const n = "vtmk3"
	r := rootMakeTest(t, n)
	dir := channel.ConfigDir(n)
	if !r.pre[channel.ConfigRoot] {
		if err := os.Mkdir(channel.ConfigRoot, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	mine := []byte(`{"mine":true}`)
	if err := os.WriteFile(dir+"/service.json", mine, 0o640); err != nil {
		t.Fatal(err)
	}
	_, err := MakeLinux(r.plan(n), r.sys)
	if err == nil {
		t.Fatal("a pairing folder with a service.json was installed over")
	}
	if got, _ := os.ReadFile(dir + "/service.json"); !bytes.Equal(got, mine) {
		t.Error("service.json was changed")
	}
	if lookupExists(dir + "/lock") {
		t.Error("the lock this run made is left in the existing folder")
	}
	for _, p := range []string{filepath.Join(stateRoot, n), runhelper.RunRootPath(n)} {
		if lookupExists(p) {
			t.Errorf("%s is there", p)
		}
	}
	for _, l := range append(fileLines(t, passwdFile), fileLines(t, groupFile)...) {
		if strings.Contains(l, channel.AccountHash(n)) {
			t.Errorf("an account is left: %q", l)
		}
	}
	os.RemoveAll(dir)

	// An account of the pairing that is there already is not taken away:
	// the run fails at the second runner and takes away the first ones.
	if out, err := exec.Command("/usr/sbin/useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", channel.RunnerUser(n, 2)).CombinedOutput(); err != nil {
		t.Fatalf("useradd: %v %s", err, out)
	}
	_, err = MakeLinux(r.plan(n), r.sys)
	if err == nil {
		t.Fatal("installed over an existing account")
	}
	left := fileLines(t, passwdFile)
	has := func(name string) bool {
		for _, l := range left {
			if strings.HasPrefix(l, name+":") {
				return true
			}
		}
		return false
	}
	if !has(channel.RunnerUser(n, 2)) || has(channel.ConnectorUser(n)) || has(channel.RunnerUser(n, 1)) {
		t.Errorf("after the failure: %v", left)
	}
	if lookupExists(dir) {
		t.Error("the configuration folder was made before the accounts were")
	}
}

// The lock in a pairing folder that is there already, and in a new one, and
// what it refuses.
func TestRootLockInAnExistingFolder(t *testing.T) {
	const n = "vtmk4"
	r := rootMakeTest(t, n)
	if !r.pre[channel.ConfigRoot] {
		if err := os.Mkdir(channel.ConfigRoot, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	dir := channel.ConfigDir(n)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	lock := dir + "/lock"
	// Made under a strict umask, in a folder whose group the new file would
	// inherit: owner, group and mode are set on the descriptor.
	if err := os.Chown(dir, 0, 65534); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(dir, 0o2755); err != nil {
		t.Fatal(err)
	}
	old := unix.Umask(0o277)
	made, err := EnsureLock(r.sys, n)
	unix.Umask(old)
	if err != nil || !made {
		t.Fatalf("made %v, %v", made, err)
	}
	wantFile(t, lock, unix.S_IFREG, 0, 0, 0o600)
	if err := os.Chown(dir, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Again: the same file, not made.
	ino := statOf(t, lock).Ino
	made, err = EnsureLock(r.sys, n)
	if err != nil || made || statOf(t, lock).Ino != ino {
		t.Errorf("second: made %v, %v", made, err)
	}
	// A lock that is held is still one (the file is not touched).
	rel, err := channel.TakeLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if made, err := EnsureLock(r.sys, n); err != nil || made {
		t.Errorf("held: %v %v", made, err)
	}
	rel()
	// A wrong mode is set on the descriptor.
	if err := os.Chmod(lock, 0o666); err != nil {
		t.Fatal(err)
	}
	if made, err := EnsureLock(r.sys, n); err != nil || made {
		t.Errorf("mode: %v %v", made, err)
	}
	wantFile(t, lock, unix.S_IFREG, 0, 0, 0o600)
	// What it refuses, and leaves as it was.
	refuse := func(what string, setup func()) {
		t.Helper()
		os.Remove(lock)
		setup()
		defer func() { os.RemoveAll(lock); os.Remove(dir + "/other") }()
		before := statOf(t, lock)
		if made, err := EnsureLock(r.sys, n); err == nil || made {
			t.Errorf("%s: made %v, %v", what, made, err)
		}
		after := statOf(t, lock)
		if before.Ino != after.Ino || before.Uid != after.Uid || before.Mode != after.Mode {
			t.Errorf("%s: the file was changed", what)
		}
	}
	// The link leads to a file of the test's own, which must stay as it is
	// (a lock that followed the link would set its mode).
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	refuse("a link", func() {
		if err := os.Symlink(target, lock); err != nil {
			t.Fatal(err)
		}
	})
	if st := statOf(t, target); st.Mode&0o7777 != 0o644 || st.Uid != 0 {
		t.Errorf("the file behind the link was changed: %04o", st.Mode&0o7777)
	}
	os.Remove(target)
	refuse("another owner", func() {
		if err := os.WriteFile(lock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(lock, 65534, 0); err != nil {
			t.Fatal(err)
		}
	})
	refuse("two links", func() {
		if err := os.WriteFile(lock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(lock, dir+"/other"); err != nil {
			t.Fatal(err)
		}
	})
	refuse("a folder", func() {
		if err := os.Mkdir(lock, 0o700); err != nil {
			t.Fatal(err)
		}
	})
	refuse("a fifo", func() {
		if err := unix.Mkfifo(lock, 0o600); err != nil {
			t.Fatal(err)
		}
	})
	// A folder others can write in is refused, and no lock is made in it.
	os.Remove(lock)
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	if made, err := EnsureLock(r.sys, n); err == nil || made || lookupExists(lock) {
		t.Errorf("a group-writable folder: made %v, %v", made, err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// And a folder that is not there.
	os.Remove(dir)
	if made, err := EnsureLock(r.sys, n); err == nil || made {
		t.Errorf("no folder: made %v, %v", made, err)
	}
}

// A pairing's lock made by install lets the policy-check pass end; without
// it the pass never does (AGENT-LINUX-RUNTIME §11.4, "If that write fails
// too"). The pass is the production one, over the pairing install made.
func TestRootPassEndsOverTheLockInstallMade(t *testing.T) {
	const n = "vtmk5"
	r := rootMakeTest(t, n)
	if lookupExists(checker.StatePath) {
		t.Skip(checker.StatePath + " is there: not a computer to change")
	}
	if err := os.Mkdir(checker.StatePath, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(checker.StatePath) })
	if _, err := MakeLinux(r.plan(n), r.sys); err != nil {
		t.Fatal(err)
	}
	dir := channel.ConfigDir(n)
	pass := func() checker.PassSummary {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		return checker.ProdPassEnv("roottest", t.Logf).Run(ctx)
	}
	// With the lock install made: the pass writes the pairing's part, and
	// its record gets an end.
	sum := pass()
	if !sum.Ended || !slices.Contains(sum.Written, n) || slices.Contains(sum.Failed, n) {
		t.Fatalf("a pass over the lock install made: %+v", sum)
	}
	if _, err := os.Stat(dir + "/admin.json"); err != nil {
		t.Errorf("admin.json: %v", err)
	}
	// And again, a later pass (the lock is not spent).
	if sum := pass(); !sum.Ended || !slices.Contains(sum.Written, n) {
		t.Errorf("a second pass: %+v", sum)
	}
	// Without the lock, the pass fails for this pairing and its record keeps
	// no end, as the spec says...
	if err := os.Remove(dir + "/lock"); err != nil {
		t.Fatal(err)
	}
	if sum := pass(); sum.Ended || !slices.Contains(sum.Failed, n) {
		t.Errorf("a pass with no lock: %+v", sum)
	}
	// ...and install's lock in the folder that is there already mends it.
	if made, err := EnsureLock(r.sys, n); err != nil || !made {
		t.Fatalf("EnsureLock: %v %v", made, err)
	}
	if sum := pass(); !sum.Ended || !slices.Contains(sum.Written, n) || slices.Contains(sum.Failed, n) {
		t.Errorf("a pass over the lock made in the existing folder: %+v", sum)
	}
}

// What the real Maker refuses to stand on: a folder others can change, a
// folder of another owner, a link of another owner. Nothing is made there.
func TestRootMakerRefusesUnsafeFolders(t *testing.T) {
	r := rootMakeTest(t)
	base, err := os.MkdirTemp("/var/lib", "vettid-roottest-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	mk := func(name string, mode os.FileMode, uid int) string {
		d := filepath.Join(base, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(d, uid, 0); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	gw, ow, nobody := mk("gw", 0o775, 0), mk("ow", 0o757, 0), mk("nobody", 0o755, 65534)
	good := mk("good", 0o755, 0)
	// A link owned by another account in the chain.
	ln := filepath.Join(base, "ln")
	if err := os.Symlink(good, ln); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(ln, 65534, 0); err != nil {
		t.Fatal(err)
	}
	try := func(what, d string) {
		t.Helper()
		p := filepath.Join(d, "x")
		if made, err := r.sys.MakeFolder(FolderSpec{Path: p, Mode: 0o755}); err == nil || made {
			t.Errorf("%s: MakeFolder %v %v", what, made, err)
		}
		if err := r.sys.MakeFile(p, []byte("v"), 0, 0, 0o600); err == nil {
			t.Errorf("%s: MakeFile", what)
		}
		if made, err := r.sys.MakeLock(d); err == nil || made {
			t.Errorf("%s: MakeLock %v %v", what, made, err)
		}
		if _, err := r.sys.CopyProgram(p); err == nil {
			t.Errorf("%s: CopyProgram", what)
		}
		if ents, _ := os.ReadDir(d); len(ents) != 0 {
			t.Errorf("%s: %d entries were made", what, len(ents))
		}
	}
	try("group-writable", gw)
	try("other-writable", ow)
	try("another owner", nobody)
	if made, err := r.sys.MakeFolder(FolderSpec{Path: filepath.Join(ln, "x"), Mode: 0o755}); err == nil || made {
		t.Errorf("a link of another owner: %v %v", made, err)
	}
	if ents, _ := os.ReadDir(good); len(ents) != 0 {
		t.Errorf("a folder was made through the link: %v", ents)
	}
	// A link of root's in a folder others can change, or of another owner's,
	// that leads to a good folder: the folder holding the link is not safe,
	// though the folders the link leads through are.
	for what, d := range map[string]string{"a group-writable folder": gw, "another owner's folder": nobody} {
		l := filepath.Join(d, "lnk")
		if err := os.Symlink(good, l); err != nil {
			t.Fatal(err)
		}
		if made, err := r.sys.MakeFolder(FolderSpec{Path: filepath.Join(l, "x"), Mode: 0o755}); err == nil || made {
			t.Errorf("a link in %s: %v %v", what, made, err)
		}
		if ents, _ := os.ReadDir(good); len(ents) != 0 {
			t.Errorf("a link in %s: a folder was made through it: %v", what, ents)
		}
	}
	// A folder with an access list is refused, though its mode looks safe.
	if _, err := exec.LookPath("setfacl"); err == nil {
		acl := mk("acl", 0o755, 0)
		if out, err := exec.Command("setfacl", "-m", "u:65534:r-x", acl).CombinedOutput(); err != nil {
			t.Fatalf("setfacl: %v %s", err, out)
		}
		if made, err := r.sys.MakeFolder(FolderSpec{Path: filepath.Join(acl, "x"), Mode: 0o755}); err == nil || made {
			t.Errorf("a folder with an access list: %v %v", made, err)
		}
		if ents, _ := os.ReadDir(acl); len(ents) != 0 {
			t.Errorf("a folder was made in it: %v", ents)
		}
	} else {
		t.Log("no setfacl: the access list case is not tried")
	}
	// A path that is not clean.
	if _, err := r.sys.MakeFolder(FolderSpec{Path: good + "/../good/x", Mode: 0o755}); err == nil {
		t.Error("an unclean path")
	}
	// A good folder: a file is made with its owner, group and mode, and a
	// second make of it fails and leaves it as it was.
	p := filepath.Join(good, "f")
	if err := r.sys.MakeFile(p, []byte("first"), 0, 65534, 0o640); err != nil {
		t.Fatal(err)
	}
	wantFile(t, p, unix.S_IFREG, 0, 65534, 0o640)
	if err := r.sys.MakeFile(p, []byte("second"), 0, 0, 0o600); err == nil {
		t.Error("a file that was there was made again")
	}
	if b, _ := os.ReadFile(p); string(b) != "first" {
		t.Errorf("content %q", b)
	}
	wantFile(t, p, unix.S_IFREG, 0, 65534, 0o640)
	// RemoveFile removes it, and a file that is not there is done.
	if err := r.sys.RemoveFile(filepath.Join(good, "nothing")); err != nil {
		t.Errorf("RemoveFile of a file that is not there: %v", err)
	}
	if err := r.sys.RemoveFile(p); err != nil || lookupExists(p) {
		t.Errorf("RemoveFile: %v", err)
	}
	if err := r.sys.MakeFile(p, []byte("first"), 0, 65534, 0o640); err != nil {
		t.Fatal(err)
	}
	// A link at the name is not followed.
	l2 := filepath.Join(good, "l")
	if err := os.Symlink(filepath.Join(good, "victim"), l2); err != nil {
		t.Fatal(err)
	}
	if err := r.sys.MakeFile(l2, []byte("x"), 0, 0, 0o600); err == nil || lookupExists(filepath.Join(good, "victim")) {
		t.Errorf("a link at the name was followed: %v", err)
	}
	// MakeFolder: an existing folder is checked, not changed.
	d := filepath.Join(good, "d")
	if made, err := r.sys.MakeFolder(FolderSpec{Path: d, Owner: 0, Group: 65534, Mode: 0o750}); err != nil || !made {
		t.Fatalf("make: %v %v", made, err)
	}
	wantFile(t, d, unix.S_IFDIR, 0, 65534, 0o750)
	if made, err := r.sys.MakeFolder(FolderSpec{Path: d, Owner: 0, Group: 65534, Mode: 0o750}); err != nil || made {
		t.Errorf("the same again: %v %v", made, err)
	}
	for what, f := range map[string]FolderSpec{
		"another mode":       {Path: d, Owner: 0, Group: 65534, Mode: 0o700},
		"another group":      {Path: d, Owner: 0, Group: 0, Mode: 0o750},
		"another owner":      {Path: d, Owner: 1, Group: 65534, Mode: 0o750},
		"shared, too narrow": {Path: d, Owner: 0, Mode: 0o755, Shared: true},
	} {
		if made, err := r.sys.MakeFolder(f); err == nil || made {
			t.Errorf("%s: %v %v", what, made, err)
		}
	}
	// Shared: more than asked is fine, group or other write is not.
	if made, err := r.sys.MakeFolder(FolderSpec{Path: d, Owner: 0, Mode: 0o700, Shared: true}); err != nil || made {
		t.Errorf("shared, wider: %v %v", made, err)
	}
	if err := os.Chmod(d, 0o770); err != nil {
		t.Fatal(err)
	}
	if made, err := r.sys.MakeFolder(FolderSpec{Path: d, Owner: 0, Mode: 0o700, Shared: true}); err == nil || made {
		t.Errorf("shared, group-writable: %v %v", made, err)
	}
	// A folder that is a link is not taken for one.
	if err := os.Symlink(good, filepath.Join(good, "dl")); err != nil {
		t.Fatal(err)
	}
	if made, err := r.sys.MakeFolder(FolderSpec{Path: filepath.Join(good, "dl"), Mode: 0o755, Shared: true}); err == nil || made {
		t.Errorf("a link for a folder: %v %v", made, err)
	}
	// RemoveFolder leaves a folder that is not empty.
	if err := os.WriteFile(filepath.Join(d, "keep"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.sys.RemoveFolder(d); err == nil || !lookupExists(d) {
		t.Errorf("RemoveFolder of a full folder: %v", err)
	}
}

// The program: copied, left when it is the same, refused when it is not, and
// no temporary file left.
func TestRootMakerCopiesTheProgram(t *testing.T) {
	r := rootMakeTest(t)
	base, err := os.MkdirTemp("/var/lib", "vettid-roottest-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(base, "src")
	if err := os.WriteFile(src, []byte("the program"), 0o755); err != nil {
		t.Fatal(err)
	}
	sys := RealLinux{program: src}
	dst := filepath.Join(base, "vettid-agent")
	if made, err := sys.CopyProgram(dst); err != nil || !made {
		t.Fatalf("copy: %v %v", made, err)
	}
	wantFile(t, dst, unix.S_IFREG, 0, 0, 0o755)
	ino := statOf(t, dst).Ino
	if made, err := sys.CopyProgram(dst); err != nil || made || statOf(t, dst).Ino != ino {
		t.Errorf("the same program: %v %v", made, err)
	}
	ents, _ := os.ReadDir(base)
	if len(ents) != 2 {
		t.Errorf("entries %v", ents)
	}
	// Another build in the place, a wrong mode, a second link, a link: refused.
	if err := os.WriteFile(src, []byte("another build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if made, err := sys.CopyProgram(dst); !errors.Is(err, errProgramDiffers) || made {
		t.Errorf("another build: %v %v", made, err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "the program" {
		t.Error("the program there was replaced")
	}
	if err := os.WriteFile(src, []byte("the program"), 0o755); err != nil {
		t.Fatal(err)
	}
	for what, setup := range map[string]func(){
		"a wrong mode":  func() { os.Chmod(dst, 0o775) },
		"a second link": func() { os.Link(dst, dst+".2") },
		"another owner": func() { os.Chown(dst, 65534, 0) },
	} {
		setup()
		if made, err := sys.CopyProgram(dst); err == nil || made {
			t.Errorf("%s: %v %v", what, made, err)
		}
		os.Remove(dst + ".2")
		os.Chown(dst, 0, 0)
		os.Chmod(dst, 0o755)
	}
	os.Remove(dst)
	if err := os.Symlink(src, dst); err != nil {
		t.Fatal(err)
	}
	if made, err := sys.CopyProgram(dst); err == nil || made {
		t.Errorf("a link: %v %v", made, err)
	}
	if b, _ := os.ReadFile(src); string(b) != "the program" {
		t.Error("the file behind the link was changed")
	}
	// A FIFO in the place is refused, not opened (an open would wait for a writer).
	os.Remove(dst)
	if err := unix.Mkfifo(dst, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := sys.CopyProgram(dst); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO in the program's place was accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CopyProgram waited on a FIFO")
	}
	// A source that is not a regular file.
	if _, err := (RealLinux{program: base}).CopyProgram(filepath.Join(base, "other")); err == nil {
		t.Error("a folder was copied as a program")
	}
	// The account tools are found, and a name they refuse is an error that
	// removes nothing.
	if err := r.sys.CheckTools(); err != nil {
		t.Errorf("CheckTools: %v", err)
	}
	if _, _, err := r.sys.AddUser("root"); err == nil {
		t.Error("an account that is there was made again")
	}
	if !strings.Contains(strings.Join(fileLines(t, passwdFile), "\n"), "root:x:0:0:") {
		t.Error("root is gone")
	}
	if _, err := r.sys.AddGroup("root"); err == nil {
		t.Error("a group that is there was made again")
	}
	if !strings.Contains(strings.Join(fileLines(t, groupFile), "\n"), "root:x:0:") {
		t.Error("the group root is gone")
	}
}
