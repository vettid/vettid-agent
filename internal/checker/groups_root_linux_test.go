//go:build linux

package checker

// The scan of the groups the member holds, as root on a real Linux: a
// throwaway account with a supplementary group, real processes started as it
// with other groups, and the real /proc, mountinfo and group database
// (AGENT-LINUX-RUNTIME §11.4 "Groups", §11.5). Run as root with
// VETTID_TEST_LINUX_ROOT=1; the accounts and groups are made and removed by
// the tests.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/polkitscan"
)

// A setuid-root helper: the test binary itself, installed setuid root for the
// test account's group alone. This init is the first of the package's (it is
// the first of the first file with one), so nothing else of the binary runs
// in it: when the binary runs with an effective uid of root's and a real uid
// that is not, it acts on VETTID_STOP_AS_ROOT and otherwise exits at once.
// "stop" stops it with SIGSTOP; "rootgroups" first sets its groups to root's
// database set, the shape of the process that stays when su ("su -" to root)
// has authenticated (its groups are the target's, its credentials the
// caller's), then stops. A stop that is raised by the program itself is
// deterministic, where newgrp (it asks for a password or ends at once, and
// its timing is the machine's) is not.
func init() {
	if v := os.Getenv("VETTID_PROBE_THREAD_UID"); v != "" {
		probeThreadMain(v) // does not return
	}
	if os.Geteuid() == 0 && os.Getuid() != 0 {
		switch os.Getenv("VETTID_STOP_AS_ROOT") {
		case "rootgroups":
			_, list, err := DatabaseGroups(0)
			if err != nil {
				os.Exit(3)
			}
			ids := make([]int, len(list))
			for i, v := range list {
				ids[i] = int(v)
			}
			if err := syscall.Setgroups(ids); err != nil {
				os.Exit(4)
			}
			fallthrough
		case "stop":
			_ = syscall.Kill(os.Getpid(), syscall.SIGSTOP)
			select {}
		}
		os.Exit(2)
	}
}

// groupsMember is a throwaway account in one supplementary group, which a
// polkit rule can treat as an administrators' group.
type groupsMember struct {
	uid, gid uint32
	admin    uint32 // the supplementary group
	other    uint32 // a group the account is not in
}

func runCmd(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
}

func gidOf(t *testing.T, name string) uint32 {
	t.Helper()
	g, err := user.LookupGroup(name)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.ParseUint(g.Gid, 10, 32)
	return uint32(n)
}

func newGroupsMember(t *testing.T) groupsMember {
	t.Helper()
	runCmd(t, "groupadd", "vtgadm")
	t.Cleanup(func() { _ = exec.Command("groupdel", "vtgadm").Run() })
	runCmd(t, "groupadd", "vtgother")
	t.Cleanup(func() { _ = exec.Command("groupdel", "vtgother").Run() })
	runCmd(t, "useradd", "--no-create-home", "--shell", "/usr/sbin/nologin", "-G", "vtgadm", "vtgmem")
	t.Cleanup(func() {
		// Whatever still runs as the account (a sudo's root child, a pkexec
		// that is asking) goes first, or the account can't be removed.
		killAccount("vtgmem")
		for i := 0; i < 20; i++ {
			killAccount("vtgmem")
			if exec.Command("userdel", "vtgmem").Run() == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	u, err := user.Lookup("vtgmem")
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	return groupsMember{uid: uint32(uid), gid: uint32(gid), admin: gidOf(t, "vtgadm"), other: gidOf(t, "vtgother")}
}

// start runs a process as the account with exactly these supplementary
// groups; it is killed and reaped at the end of the test.
func (m groupsMember) start(t *testing.T, groups ...uint32) *os.Process {
	t.Helper()
	cmd := exec.Command("sleep", "120")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: m.uid, Gid: m.gid, Groups: groups}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	// Until it has exec'd, /proc shows the program of the test.
	time.Sleep(100 * time.Millisecond)
	return cmd.Process
}

func (m groupsMember) scan() string {
	code, _ := m.scanDetail()
	return code
}

func (m groupsMember) scanDetail() (string, string) {
	return (&ProcGroups{}).Scan(context.Background(), m.uid)
}

// A member with a supplementary group a polkit rule can treat as an
// administrators' group: a process that holds exactly the database's groups
// is found as it is, the real /proc, mountinfo and group database read.
func TestRootGroupsHeldAsTheDatabaseGives(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	if got := m.scan(); got != "" {
		t.Errorf("no process of the member's: %q", got)
	}
	gid, groups, err := DatabaseGroups(m.uid)
	if err != nil || gid != m.gid || !slices.Contains(groups, m.admin) || len(groups) != 2 {
		t.Fatalf("the database: %d %v %v", gid, groups, err)
	}
	m.start(t, m.gid, m.admin)
	m.start(t, m.admin, m.gid)
	if got := m.scan(); got != "" {
		t.Errorf("exactly the database's groups: %q", got)
	}
}

// A process holding fewer groups than the database gives is not checked
// (a rule can grant on a group's absence), and so is one holding more, one of
// them a group the database does not name.
func TestRootGroupsFewerOrMore(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	for name, groups := range map[string][]uint32{
		"fewer: none":                                    nil,
		"more: a group it is not in":                     {m.gid, m.admin, m.other},
		"more: a group the database does not name":       {m.gid, m.admin, 54321},
		"fewer: the primary gid is not among the groups": {m.admin},
		"fewer: only the primary gid":                    {m.gid},
		"other: the wrong group":                         {m.other},
	} {
		p := m.start(t, groups...)
		if got := m.scan(); got != CodeGroupsDiffer {
			t.Errorf("%s: %q", name, got)
		}
		_ = p.Kill()
		_, _ = p.Wait()
		if got := m.scan(); got != "" {
			t.Errorf("%s: after it ended: %q", name, got)
		}
	}
	// One differing process among several that hold what they should.
	m.start(t, m.gid, m.admin)
	m.start(t, m.gid, m.admin)
	m.start(t)
	if got := m.scan(); got != CodeGroupsDiffer {
		t.Errorf("among others: %q", got)
	}
}

// A process of another account that holds other groups is not the member's,
// and is not looked at.
func TestRootGroupsOtherAccountsAreNotScanned(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	cmd := exec.Command("sleep", "120")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{m.admin, m.other}}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	time.Sleep(100 * time.Millisecond)
	if got := m.scan(); got != "" {
		t.Errorf("%q", got)
	}
}

// A member the group database cannot give, or whose groups it cannot list,
// is not checked with its own code; the processes are not looked at then.
func TestRootGroupsDatabaseCannotResolve(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	m.start(t, m.gid, m.admin)
	if got, _ := (&ProcGroups{}).Scan(context.Background(), 54329); got != CodeGroupsDB {
		t.Errorf("an uid the database does not know: %q", got)
	}
	// A database that has the account but no group file entry for the held
	// group: the process holds a group the database does not give.
	p := m.start(t, m.gid, m.admin, 54321)
	if got := m.scan(); got != CodeGroupsDiffer {
		t.Errorf("a held group the database cannot name: %q", got)
	}
	_ = p.Kill()
	_, _ = p.Wait()
}

// A process that has ended but is not reaped yet (a zombie) keeps its status
// for a while; a process that is gone is skipped. The zombie is proved to be
// one (state Z in its stat file, waited for within a bound) before the scan,
// and the scan after it is reaped is clean, whatever the first said.
func TestRootGroupsEndedProcesses(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	cmd := exec.Command("sleep", "120")
	// Fewer groups than the database gives (the primary gid is not among
	// them), so what it leaves in /proc is of a process that differs.
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: m.uid, Gid: m.gid, Groups: []uint32{m.admin}}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reaped := false
	t.Cleanup(func() {
		if !reaped {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})
	stat := "/proc/" + strconv.Itoa(cmd.Process.Pid) + "/stat"
	state := func() string {
		b, err := os.ReadFile(stat)
		if err != nil {
			return "gone"
		}
		i := strings.LastIndexByte(string(b), ')')
		if f := strings.Fields(string(b[i+1:])); i >= 0 && len(f) > 0 {
			return f[0]
		}
		return "?"
	}
	// It has exec'd sleep and sleeps: the live process differs.
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && m.scan() != CodeGroupsDiffer; time.Sleep(10 * time.Millisecond) {
	}
	if got := m.scan(); got != CodeGroupsDiffer {
		t.Fatalf("the live process: %q", got)
	}
	_ = cmd.Process.Kill()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && state() != "Z"; time.Sleep(5 * time.Millisecond) {
	}
	if st := state(); st != "Z" {
		t.Fatalf("the process is not a zombie: state %q", st)
	}
	first := m.scan() // a zombie of the member's, not yet reaped
	t.Logf("with the zombie: %q", first)
	if first != "" && first != CodeGroupsDiffer {
		t.Errorf("with the zombie: %q", first)
	}
	_, _ = cmd.Process.Wait()
	reaped = true
	if got := m.scan(); got != "" {
		t.Errorf("after it was reaped: %q", got)
	}
}

// The whole pass in its real folders: a clear answer with the real scan is
// clear while every process of the member's holds what it should, and not
// checked with the scan's code when one does not.
func TestRootPassWithTheGroupsScan(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	e := rootEnv(t)
	// a rule that grants on no absence would let the member process holding
	// fewer groups be clear (the subset rule); this one makes the scan exact,
	// and passes the question of rules that reach the process
	e.rule("50-a.rules", earlyRule)
	e.settle()
	e.cfg.Member = func() (uint32, error) { return m.uid, nil }
	e.cfg.Groups = &ProcGroups{}
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear, Polkit: "124"} })

	m.start(t, m.gid, m.admin)
	id := e.request()
	within(t, 10*time.Second, func() { Run(e.cfg) })
	if r, ok := e.result(id); !ok || r.Result != ResultClear || r.Polkit != "124" || len(r.NotChecked) != 0 {
		t.Errorf("clear: %+v %v", r, ok)
	}

	m.start(t)
	id = e.request()
	within(t, 10*time.Second, func() { Run(e.cfg) })
	if r, ok := e.result(id); !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeGroupsDiffer}) || r.Polkit != "124" {
		t.Errorf("a process with fewer groups: %+v %v", r, ok)
	}

	// An admin answer stays admin whatever the processes hold.
	e.cfg.Asker = askerFunc2(func(context.Context) Answer {
		return Answer{Result: ResultAdmin, Reasons: []string{"polkit_grant:x"}, Polkit: "124"}
	})
	id = e.request()
	within(t, 10*time.Second, func() { Run(e.cfg) })
	if r, ok := e.result(id); !ok || r.Result != ResultAdmin {
		t.Errorf("admin: %+v %v", r, ok)
	}
}

// The checker's own view of /proc, as on this machine: its maps are the
// identity and /proc is not hidden from it.
func TestRootGroupsRealProcIsNotHidden(t *testing.T) {
	rootTest(t)
	for _, f := range []string{"/proc/self/uid_map", "/proc/self/gid_map"} {
		b, err := os.ReadFile(f)
		if err != nil || !IdentityMap(b) {
			t.Errorf("%s: %q %v", f, b, err)
		}
	}
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	if why := HidesProcesses(b, "/proc"); why != "" {
		t.Errorf("/proc hides processes from root: %s", why)
	}
}

// memberStatuses is every process or thread of the machine whose real or
// effective uid is the member's, with its Uid, Gid and Groups lines: what a
// failing scan is explained by.
func memberStatuses(uid uint32) string {
	var out strings.Builder
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		if _, ok := pidName(e.Name()); !ok {
			continue
		}
		tasks, _ := os.ReadDir("/proc/" + e.Name() + "/task")
		for _, tk := range tasks {
			b, err := os.ReadFile("/proc/" + e.Name() + "/task/" + tk.Name() + "/status")
			if err != nil {
				continue
			}
			st, err := ParseStatus(b)
			if err != nil || (st.Uids[0] != uid && st.Uids[1] != uid) {
				continue
			}
			fmt.Fprintf(&out, "pid %s task %s %s: Uid %v Gid %v Groups %v\n", e.Name(), tk.Name(), st.Name, st.Uids, st.Gids, st.Groups)
		}
	}
	return out.String()
}

// startAsMember runs a command as the account with exactly the groups the
// database gives (as a login does), its standard input an open pipe that is
// never written, so a program that waits for a password keeps waiting.
func (m groupsMember) startAsMember(t *testing.T, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: m.uid, Gid: m.gid, Groups: []uint32{m.gid, m.admin}}}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TERM=dumb", "HOME=/"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
}

// sudo, su and pkexec running for the member, in a terminal (script makes
// one), are the member's by their real uid with an effective uid of root,
// and hold the member's own groups: none of them is a false "groups_differ".
// If one is, the failure prints the processes with their uid, gid and group
// lines.
func TestRootGroupsSudoSuPkexecAreNotDifferent(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	if real, err := filepath.EvalSymlinks(sleep); err == nil {
		sleep = real
	}
	rule := "/etc/sudoers.d/vtgmem"
	if err := os.WriteFile(rule, []byte("vtgmem ALL=(root) NOPASSWD: "+sleep+"\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(rule) })
	// An ordinary process of the member's, as a shell in the terminal.
	m.start(t, m.gid, m.admin)
	cmds := [][]string{
		{"script", "-qec", "sudo true", "/dev/null"},             // waits for the password
		{"script", "-qec", "sudo " + sleep + " 20", "/dev/null"}, // runs as root, the sudo process stays
		{"script", "-qec", "su root -c true", "/dev/null"},       // su waiting for the password; the authenticated shape is the stopped helper's
	}
	// pkexec is part of the test: a machine without it fails it (CI installs
	// it), so the case is never silently left out.
	pkexec, err := exec.LookPath("pkexec")
	if err != nil {
		t.Fatal("pkexec is not installed: install pkexec (or policykit-1) to run this test")
	}
	cmds = append(cmds, []string{"script", "-qec", pkexec + " true", "/dev/null"})
	for _, c := range cmds {
		m.startAsMember(t, c[0], c[1:]...)
	}
	// Wait for the programs to be there.
	present := func(prog string) bool {
		out, _ := exec.Command("pgrep", "-x", "-U", strconv.Itoa(int(m.uid)), prog).Output()
		return len(out) > 0
	}
	for _, prog := range []string{"sudo", "su"} {
		for end := time.Now().Add(10 * time.Second); !present(prog) && time.Now().Before(end); {
			time.Sleep(100 * time.Millisecond)
		}
	}
	time.Sleep(500 * time.Millisecond)
	seen := memberStatuses(m.uid)
	if !strings.Contains(seen, "sudo:") || !strings.Contains(seen, "su:") {
		t.Fatalf("the programs did not start:\n%s", seen)
	}
	for i := 0; i < 5; i++ {
		// A new pkexec each round: it is the member's by its real uid with
		// an effective uid of root while it asks polkit, and ends soon.
		m.startAsMember(t, "script", "-qec", pkexec+" true", "/dev/null")
		// The scan is only worth something with each of them there: wait
		// for the pkexec, and check sudo and su at the time of the scan.
		for end := time.Now().Add(5 * time.Second); !present("pkexec") && time.Now().Before(end); {
			time.Sleep(10 * time.Millisecond)
		}
		for _, prog := range []string{"sudo", "su", "pkexec"} {
			if !present(prog) {
				t.Fatalf("round %d: no %s of the member's is running at the scan:\n%s", i, prog, memberStatuses(m.uid))
			}
		}
		code, detail := m.scanDetail()
		if code != "" {
			t.Fatalf("a false %s (%s) with sudo, su and pkexec running:\n%s", code, detail, memberStatuses(m.uid))
		}
	}
	t.Logf("scanned clean with:\n%s", memberStatuses(m.uid))
}

// setuidHelper installs the test binary as a setuid-root helper under a
// root-only folder, owned by root with the account's group and closed to
// everyone else, and checks that it refuses to run without its variable.
func setuidHelper(t *testing.T, m groupsMember) string {
	t.Helper()
	// Under a folder that is root's and closed to others, owned by root with
	// the account's group, so only root and the account's group can run it.
	dir := rootTempBase(t)
	// Removed with the test's own cleanup. What a killed run leaves is
	// closed to all but the account's group, and the helper only stops itself
	// or exits before it reads a flag (see the init above).
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Flags&unix.ST_NOSUID != 0 {
		t.Skip(dir + " is on a file system mounted nosuid: a setuid helper can't run here")
	}
	if err := os.Chown(dir, 0, int(m.gid)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(dir, "stopper")
	runCmd(t, "cp", os.Args[0], helper)
	if err := os.Chown(helper, 0, int(m.gid)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(helper, os.ModeSetuid|0o750); err != nil {
		t.Fatal(err)
	}
	// Run without the variable, as the account, it refuses at once.
	refuse := exec.Command(helper)
	refuse.Env = []string{}
	refuse.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: m.uid, Gid: m.gid, Groups: []uint32{m.gid}}}
	if err := refuse.Run(); err == nil {
		t.Fatal("the setuid helper ran to the end without the variable")
	} else if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 {
		t.Fatalf("the setuid helper without the variable: %v, want exit 2", err)
	}
	return helper
}

// startStoppedHelper runs the helper as the member with these groups and
// the mode of VETTID_STOP_AS_ROOT, and waits until it is stopped with an
// effective uid of root's.
func startStoppedHelper(t *testing.T, m groupsMember, helper, mode string, groups ...uint32) Status {
	t.Helper()
	cmd := exec.Command(helper)
	cmd.Env = []string{"VETTID_STOP_AS_ROOT=" + mode}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: m.uid, Gid: m.gid, Groups: groups}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGCONT)
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	// Wait until it is stopped, running as root for the member.
	status := fmt.Sprintf("/proc/%d/status", cmd.Process.Pid)
	var st Status
	var state string
	deadline := time.Now().Add(10 * time.Second)
	for {
		b, err := os.ReadFile(status)
		if err == nil {
			if st, err = ParseStatus(b); err == nil {
				state = ""
				for _, l := range strings.Split(string(b), "\n") {
					if v, ok := strings.CutPrefix(l, "State:"); ok {
						state = strings.TrimSpace(v)
					}
				}
				if strings.HasPrefix(state, "T") && st.Uids[1] == 0 {
					break
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the helper did not stop as root: state %q, Uid %v", state, st.Uids)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return st
}

// A setuid-root program the member started (newgrp's kind: real uid the
// member's, effective uid root's, the caller's groups held) that is stopped
// holds a group that is then removed from the member: the scan finds it.
func TestRootGroupsStoppedSetuidRootProgramHoldingARemovedGroup(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	helper := setuidHelper(t, m)
	st := startStoppedHelper(t, m, helper, "stop", m.gid, m.admin)
	if st.Uids[0] != m.uid || !slices.Contains(st.Groups, m.admin) {
		t.Fatalf("not the member's by its real uid with the group: Uid %v Groups %v", st.Uids, st.Groups)
	}
	// While the database still gives the group, it is not different.
	if code, detail := m.scanDetail(); code != "" {
		t.Fatalf("%s (%s) before the group was removed:\n%s", code, detail, memberStatuses(m.uid))
	}
	runCmd(t, "gpasswd", "-d", "vtgmem", "vtgadm")
	if code, detail := m.scanDetail(); code != CodeGroupsDiffer {
		t.Fatalf("%q (%s), want %s with the stopped setuid-root program holding the removed group", code, detail, CodeGroupsDiffer)
	}
}

// A known refusal: "su - other" run by the member for another non-root
// account. After it has authenticated, the su process that stays has the
// member's real uid and root's other uids and holds the target's groups for
// the whole session, which are neither the member's set nor root's: the scan
// says "groups_differ" while it lasts.
func TestRootGroupsSuToAnotherAccountIsDiffer(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	runCmd(t, "groupadd", "vtgothg")
	t.Cleanup(func() { _ = exec.Command("groupdel", "vtgothg").Run() })
	runCmd(t, "useradd", "--no-create-home", "--shell", "/bin/sh", "-G", "vtgothg", "vtgoth")
	t.Cleanup(func() {
		// Locked first, so nothing can log in to it while it is removed.
		_ = exec.Command("usermod", "-L", "vtgoth").Run()
		for i := 0; i < 20; i++ {
			killAccount("vtgoth")
			if exec.Command("userdel", "vtgoth").Run() == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		if _, err := user.Lookup("vtgoth"); err == nil {
			t.Errorf("the account vtgoth is still there after the retries")
		}
	})
	rnd := make([]byte, 16)
	if _, err := rand.Read(rnd); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(rnd)
	cmd := exec.Command("chpasswd")
	cmd.Stdin = strings.NewReader("vtgoth:" + password + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("chpasswd: %v: %s", err, out)
	}
	// The member runs su in a terminal (script makes one), and the password
	// is typed after su has asked for it.
	su := exec.Command("script", "-qec", "su - vtgoth -c 'sleep 60'", "/dev/null")
	su.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: m.uid, Gid: m.gid, Groups: []uint32{m.gid, m.admin}}}
	su.Dir = "/"
	su.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TERM=dumb", "HOME=/"}
	in, err := su.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := su.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); _ = su.Process.Kill(); _, _ = su.Process.Wait() })
	// su runs as the member's real uid while it asks for the password. There
	// is no clean signal that it is reading the terminal, so the password is
	// written again every second until the target's sleep appears (one
	// written before su reads may be discarded; one after is read by the
	// session's shell, which is not running).
	other, err := user.Lookup("vtgoth")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	var last time.Time
	for ; ; time.Sleep(100 * time.Millisecond) {
		if out, _ := exec.Command("pgrep", "-x", "-u", other.Uid, "sleep").Output(); len(out) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("su did not start the session:\n%s", memberStatuses(m.uid))
		}
		if out, _ := exec.Command("pgrep", "-x", "-U", strconv.FormatUint(uint64(m.uid), 10), "su").Output(); len(out) > 0 && time.Since(last) >= time.Second {
			last = time.Now()
			_, _ = in.Write([]byte(password + "\n"))
		}
	}
	code, detail := m.scanDetail()
	if code != CodeGroupsDiffer || !strings.Contains(detail, "(su)") {
		t.Fatalf("%q (%s), want %s naming su with the su session running:\n%s", code, detail, CodeGroupsDiffer, memberStatuses(m.uid))
	}
	t.Logf("%s (%s) with:\n%s", code, detail, memberStatuses(m.uid))
}

func systemctlShow(t *testing.T, prop, unit string) string {
	t.Helper()
	out, err := exec.Command("systemctl", "show", "-p", prop, "--value", unit).Output()
	if err != nil {
		t.Fatalf("systemctl show %s %s: %v", prop, unit, err)
	}
	return strings.TrimSpace(string(out))
}

// The real "(sd-pam)" child of the member's user manager holds no groups at
// all: it is exempt only when its parent is the MainPID of
// user@<uid>.service as the systemd manager gives it, and with no way to read
// that pid, or another pid, it is not.
func TestRootGroupsRealSdPamIsExempt(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	unit := "user@" + strconv.Itoa(int(m.uid)) + ".service"
	runCmd(t, "loginctl", "enable-linger", "vtgmem")
	t.Cleanup(func() {
		_ = exec.Command("loginctl", "disable-linger", "vtgmem").Run()
		_ = exec.Command("systemctl", "stop", unit).Run()
	})
	runCmd(t, "systemctl", "start", unit)
	var main int
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		main, _ = strconv.Atoi(systemctlShow(t, "MainPID", unit))
		if main > 1 && strings.Contains(memberStatuses(m.uid), "(sd-pam)") {
			break
		}
	}
	if main <= 1 || !strings.Contains(memberStatuses(m.uid), "(sd-pam)") {
		t.Fatalf("no user manager with its (sd-pam) child (main pid %d):\n%s", main, memberStatuses(m.uid))
	}
	scan := func(mgr func(context.Context, uint32) (int, error)) (string, string) {
		return (&ProcGroups{ManagerPID: mgr}).Scan(context.Background(), m.uid)
	}
	if code, d := scan(func(context.Context, uint32) (int, error) { return main, nil }); code != "" {
		t.Errorf("the MainPID as systemd gives it: %s (%s)\n%s", code, d, memberStatuses(m.uid))
	}
	if code, _ := scan(func(context.Context, uint32) (int, error) { return main + 1, nil }); code != CodeGroupsDiffer {
		t.Errorf("another pid: %q", code)
	}
	if code, _ := scan(func(context.Context, uint32) (int, error) { return 0, errors.New("not read") }); code != CodeGroupsProc {
		t.Errorf("a pid that could not be read: %q", code)
	}
	if code, _ := scan(nil); code != CodeGroupsProc {
		t.Errorf("no way to read it: %q", code)
	}
}

// What a member can do to fake the exemption. A member can drop no group
// (that needs CAP_SETGID), so a process of its own named "(sd-pam)" holds the
// member's groups and is no difference at all, wherever it is. It can move a
// process into the user manager's init.scope: a service it starts with
// systemd-run --user is inside the manager's cgroup subtree, which the manager
// delegates, and the moved process's parent is the manager. The exemption
// does not rest on that place alone: the real "(sd-pam)" is the manager's
// oldest child, and only that one is exempt (the rule itself is tested on a
// fake /proc, where a process with no groups can be made; here none can).
func TestRootGroupsSdPamCannotBeFakedByTheMember(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	unit := "user@" + strconv.Itoa(int(m.uid)) + ".service"
	runCmd(t, "loginctl", "enable-linger", "vtgmem")
	t.Cleanup(func() {
		_ = exec.Command("loginctl", "disable-linger", "vtgmem").Run()
		_ = exec.Command("systemctl", "stop", unit).Run()
	})
	runCmd(t, "systemctl", "start", unit)
	var main int
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		main, _ = strconv.Atoi(systemctlShow(t, "MainPID", unit))
		if main > 1 && strings.Contains(memberStatuses(m.uid), "(sd-pam)") {
			break
		}
	}
	asMember := func(script string) ([]byte, error) {
		cmd := exec.Command("sh", "-c", script)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: m.uid, Gid: m.gid, Groups: []uint32{m.gid, m.admin}}}
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
		return cmd.CombinedOutput()
	}
	// 1. No groups: the member can't drop them.
	if out, err := asMember("setpriv --clear-groups sleep 1"); err == nil {
		t.Errorf("the member dropped its groups: %s", out)
	}
	// 2. Moving into the user manager's init.scope from outside its cgroup
	// subtree is refused.
	scope := "/sys/fs/cgroup/user.slice/user-" + strconv.Itoa(int(m.uid)) + ".slice/" + unit + "/init.scope/cgroup.procs"
	if out, err := asMember("echo $$ > " + scope); err == nil {
		t.Errorf("the member moved itself into init.scope from outside: %s", out)
	}
	// 3. A copy of sleep named "(sd-pam)", a double fork so its parent is not
	// the shell: it holds the member's groups, so it is no difference.
	// A folder the account can walk into (t.TempDir's parent is private).
	dir, err := os.MkdirTemp("/tmp", "vtsdpam")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// The copy is of the shell, which does not dispatch on its own name (a
	// copy of sleep named "(sd-pam)" is an unknown utility where coreutils is
	// the multicall uutils binary, and ends at once).
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	copyTo := filepath.Join(dir, "(sd-pam)")
	runCmd(t, "cp", sh, copyTo)
	const loop = "while :; do sleep 1; done"
	uid := strconv.Itoa(int(m.uid))
	if out, err := asMember("(setsid '" + copyTo + "' -c '" + loop + "' >/dev/null 2>&1 &) ; sleep 0.3"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if pid := runningCopy(copyTo, uid); pid == "" {
		t.Fatalf("the copy of the shell named (sd-pam) is not running:\n%s", memberStatuses(m.uid))
	}
	// 4. From a service of its own (systemd-run --user) the member moves a
	// copy named "(sd-pam)" into init.scope, and its parent is the manager's
	// then. It holds the member's groups, so it is no difference, and the
	// scan stays clean with it there.
	mv := filepath.Join(dir, "mv.sh")
	if err := os.WriteFile(mv, []byte("echo $$ > "+scope+"\nexec '"+copyTo+"' -c '"+loop+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := exec.Command("systemd-run", "--user", "--quiet", "sh", mv)
	run.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: m.uid, Gid: m.gid, Groups: []uint32{m.gid, m.admin}}}
	run.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "XDG_RUNTIME_DIR=/run/user/" + uid, "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/" + uid + "/bus"}
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("systemd-run --user: %v %s", err, out)
	}
	var moved string
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && moved == ""; time.Sleep(100 * time.Millisecond) {
		moved = movedSdPam(copyTo, uid, main)
	}
	if moved == "" {
		t.Fatalf("the copy did not reach the manager's init.scope as its child:\n%s", memberStatuses(m.uid))
	}
	st := memberStatuses(m.uid)
	if !strings.Contains(st, "(sd-pam)") {
		t.Fatalf("no faked process:\n%s", st)
	}
	if code, d := (&ProcGroups{ManagerPID: func(context.Context, uint32) (int, error) { return main, nil }}).Scan(context.Background(), m.uid); code != "" {
		t.Errorf("%s (%s)\n%s", code, d, st)
	}
	t.Logf("processes:\n%s", st)
}

// runningCopy gives the pid of a process of the account that runs the program
// at path, or "".
func runningCopy(path, uid string) string {
	out, _ := exec.Command("pgrep", "-U", uid).Output()
	for _, pid := range strings.Fields(string(out)) {
		cl, _ := os.ReadFile("/proc/" + pid + "/cmdline")
		if strings.HasPrefix(string(cl), path+"\x00") {
			return pid
		}
	}
	return ""
}

// movedSdPam gives the pid of a process running the program at path whose
// parent is the pid main and whose cgroup is the user manager's init.scope.
func movedSdPam(path, uid string, main int) string {
	out, _ := exec.Command("pgrep", "-U", uid).Output()
	for _, pid := range strings.Fields(string(out)) {
		cl, _ := os.ReadFile("/proc/" + pid + "/cmdline")
		if !strings.HasPrefix(string(cl), path+"\x00") {
			continue
		}
		cg, _ := os.ReadFile("/proc/" + pid + "/cgroup")
		st, _ := os.ReadFile("/proc/" + pid + "/status")
		if strings.Contains(string(cg), "user@"+uid+".service/init.scope") && strings.Contains(string(st), "PPid:\t"+strconv.Itoa(main)+"\n") {
			return pid
		}
	}
	return ""
}

// killAccount kills every process of the account, by its real uid and by its
// effective uid, and nothing else: no process is chosen by its number or its
// name. (A root child of an account's sudo ends by itself: the tests give it
// a command of a few seconds.)
func killAccount(name string) {
	_ = exec.Command("pkill", "-KILL", "-U", name).Run()
	_ = exec.Command("pkill", "-KILL", "-u", name).Run()
}

// A generation of the hopper is this test binary re-exec'd: it does its hop
// as soon as the runtime has started, before any test runs.
func init() {
	if stop := os.Getenv("VETTID_HOP_STOP"); stop != "" {
		hopGeneration(stop)
		os.Exit(0)
	}
}

// scanTimes runs the scan n times with a deadline each, over the account's
// processes, and gives each result with how long it took.
func (m groupsMember) scanTimes(n int, budget time.Duration) (codes []string, took []time.Duration) {
	for i := 0; i < n; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		start := time.Now()
		code, _ := (&ProcGroups{}).Scan(ctx, m.uid)
		took = append(took, time.Since(start))
		cancel()
		codes = append(codes, code)
	}
	return codes, took
}

func summarize(took []time.Duration) (mean, worst time.Duration) {
	var sum time.Duration
	for _, d := range took {
		sum += d
		worst = max(worst, d)
	}
	return sum / time.Duration(len(took)), worst
}

// The hopper: a generation of the test binary that starts the next
// generation, waits 0 to 2 ms more and ends. The next is running (exec'd)
// before this one ends, so there is no moment with no process, and no
// generation lives more than a few milliseconds. Every one holds the groups
// it was started with, for a scan to read.
func hopGeneration(stopFile string) {
	if _, err := os.Stat(stopFile); err == nil {
		return
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "VETTID_HOP_STOP="+stopFile)
	if cmd.Start() != nil {
		return
	}
	time.Sleep(time.Duration(time.Now().UnixNano()%3) * time.Millisecond) // 0, 1 or 2 ms
}

// A member process that holds a group the database does not give and
// replaces itself every few milliseconds (each generation compiled, forked
// and exec'd before the one before ends) is never taken for nothing: each
// scan reads it and judges it, or runs out of its budget. Once with a pause
// after the first listing of /proc, so long that every pid in it is gone when
// it is visited; once as it is.
func TestRootGroupsHopperIsNeverClear(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	dir, err := os.MkdirTemp("/tmp", "vthopc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(dir, "hopper")
	runCmd(t, "cp", os.Args[0], self)
	if err := os.Chmod(self, 0o755); err != nil {
		t.Fatal(err)
	}
	stopFile := filepath.Join(dir, "stop")
	first := exec.Command(self)
	first.Env = []string{"VETTID_HOP_STOP=" + stopFile}
	first.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: m.uid, Gid: m.gid, Groups: []uint32{m.gid, m.admin, m.other}}}
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	reaped := make(chan struct{})
	go func() { _, _ = first.Process.Wait(); close(reaped) }()
	t.Cleanup(func() {
		_ = os.WriteFile(stopFile, nil, 0o644)
		for i := 0; i < 100; i++ {
			killAccount("vtgmem")
			if out, _ := exec.Command("pgrep", "-U", "vtgmem").Output(); len(out) == 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		<-reaped
		if out, _ := exec.Command("pgrep", "-U", "vtgmem").Output(); len(out) != 0 {
			t.Errorf("hopper processes are left: %s", out)
		}
	})
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && memberStatuses(m.uid) == ""; time.Sleep(5 * time.Millisecond) {
	}
	// A pass over /proc takes tens of milliseconds, far more than a
	// generation lives: what a full pass lists is gone when it is visited.
	startBallast(t, 1500)
	for _, c := range []struct {
		name  string
		pause time.Duration
	}{{"a pause after the first listing", 100 * time.Millisecond}, {"no pause", 0}} {
		clear, budget, differ := 0, 0, 0
		var took []time.Duration
		for i := 0; i < 30; i++ {
			pause := c.pause
			g := &ProcGroups{listDir: func(fd int, name string) ([]string, error) {
				names, err := dirNames(fd, name)
				if name == "." && pause > 0 {
					time.Sleep(pause)
					pause = 0
				}
				return names, err
			}}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			start := time.Now()
			code, detail := g.Scan(ctx, m.uid)
			took = append(took, time.Since(start))
			cancel()
			switch code {
			case "":
				clear++
			case CodeBudget:
				budget++
			case CodeGroupsDiffer:
				differ++
				if !strings.Contains(detail, " gid ") {
					t.Errorf("no gid named: %q", detail)
				}
			default:
				t.Errorf("%s: %q %q", c.name, code, detail)
			}
		}
		mean, worst := summarize(took)
		t.Logf("%s: 30 scans: %d differ, %d clear, %d out of budget, mean %v, worst %v", c.name, differ, clear, budget, mean, worst)
		if clear != 0 {
			t.Errorf("%s: %d of 30 scans were clear", c.name, clear)
		}
		// Never clear is not enough (a scan that always ran out of its
		// budget would be that): the hopper is read and judged by nearly every
		// scan.
		if differ < 25 {
			t.Errorf("%s: only %d of 30 scans found the hopper", c.name, differ)
		}
	}
}

// A busy machine: another account runs /bin/true over and over (1, 4 or 16
// loops), and the member holds what it should. Every scan is clear and none
// runs out of its budget (busyScanBudget, the context each scan is given). The
// worst time is logged, not judged: a slow runner takes longer and the rule
// is still met.
const busyScanBudget = 20 * time.Second

func TestRootGroupsSettlesOnABusyMachine(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	m.start(t, m.gid, m.admin)
	startBallast(t, 1500)
	for _, loops := range []int{0, 4, 16} {
		var stops []func()
		for i := 0; i < loops; i++ {
			stops = append(stops, shellLoop(t))
		}
		time.Sleep(300 * time.Millisecond)
		codes, took := m.scanTimes(20, busyScanBudget)
		for _, stop := range stops {
			stop()
		}
		clear, budget := 0, 0
		for _, code := range codes {
			switch code {
			case "":
				clear++
			case CodeBudget:
				budget++
			}
		}
		mean, worst := summarize(took)
		t.Logf("%2d loops: 20 scans: %d clear, %d out of budget, mean %v, worst %v", loops, clear, budget, mean, worst)
		if clear != 20 || budget != 0 || worst >= busyScanBudget {
			t.Errorf("%d loops: %d of 20 clear, %d out of budget, worst %v", loops, clear, budget, worst)
		}
	}
}

// A thread churner is this test binary re-exec'd: a few loops that start a
// goroutine which locks its OS thread, waits a few milliseconds and ends,
// which ends the thread, so the process's threads come and go all the time
// (as a browser's or a JVM's do).
func init() {
	if stop := os.Getenv("VETTID_CHURN_STOP"); stop != "" {
		for i := 0; i < 8; i++ {
			go func() {
				for {
					if _, err := os.Stat(stop); err == nil {
						os.Exit(0)
					}
					// Each thread lives a few milliseconds, long enough to
					// be listed and read, and then ends.
					go func() {
						runtime.LockOSThread()
						time.Sleep(3 * time.Millisecond)
					}()
					time.Sleep(time.Millisecond)
				}
			}()
		}
		select {}
	}
}

// startChurner runs the thread churner as uid (root's when it is 0); it is
// ended and reaped at the end of the test.
func startChurner(t *testing.T, uid uint32) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "vtchurn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(dir, "churn")
	runCmd(t, "cp", os.Args[0], self)
	if err := os.Chmod(self, 0o755); err != nil {
		t.Fatal(err)
	}
	stop := filepath.Join(dir, "stop")
	cmd := exec.Command(self)
	cmd.Env = []string{"VETTID_CHURN_STOP=" + stop}
	if uid != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid, Groups: []uint32{uid}}}
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.WriteFile(stop, nil, 0o644)
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		os.RemoveAll(dir)
	})
	time.Sleep(500 * time.Millisecond)
}

// scanChurn scans 20 times with the member holding what it should, and
// reports the codes and times.
func (m groupsMember) scanChurn(t *testing.T, label string) (clear int) {
	t.Helper()
	m.start(t, m.gid, m.admin)
	codes, took := m.scanTimes(20, 20*time.Second)
	budget := 0
	for _, code := range codes {
		switch code {
		case "":
			clear++
		case CodeBudget:
			budget++
		}
	}
	mean, worst := summarize(took)
	t.Logf("%s: 20 scans: %d clear, %d out of budget, mean %v, worst %v", label, clear, budget, mean, worst)
	return clear
}

// Another account's process that starts and ends threads all the time does
// not keep the walk from settling: every scan is clear, and inside its
// budget.
func TestRootGroupsOtherAccountsThreadChurnSettles(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	startBallast(t, 1500)
	startChurner(t, 65534)
	if clear := m.scanChurn(t, "another account's thread churn"); clear != 20 {
		t.Errorf("%d of 20 scans clear", clear)
	}
}

// startBallast starts n sleeping processes of another account, so that a full
// pass over /proc takes tens of milliseconds as it does on a real machine:
// one process group of ours, ended as a group at the end of the test.
func startBallast(t *testing.T, n int) {
	t.Helper()
	ballast := exec.Command("sh", "-c", "i=0; while [ $i -lt "+strconv.Itoa(n)+" ]; do sleep 300 & i=$((i+1)); done; wait")
	ballast.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{65534}}}
	if err := ballast.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = ballast.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = syscall.Kill(-ballast.Process.Pid, syscall.SIGKILL)
		<-done
	})
	time.Sleep(3 * time.Second)
}

// shellLoop runs /bin/true over and over as another account, as fast as a
// shell forks it; the function it gives ends the loop (its process group).
func shellLoop(t *testing.T) (stop func()) {
	t.Helper()
	cmd := exec.Command("sh", "-c", "while :; do /bin/true; done")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{65534}}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-done
		})
	}
	t.Cleanup(stop)
	return stop
}

// The same with a process of root's that does it.
func TestRootGroupsRootsThreadChurnSettles(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	startBallast(t, 1500)
	startChurner(t, 0)
	if clear := m.scanChurn(t, "root's thread churn"); clear != 20 {
		t.Errorf("%d of 20 scans clear", clear)
	}
}

// The process that stays when "su -" to root has authenticated: the member's
// real uid and root's other uids, the member's primary gid in all four Gid
// fields, and root's groups (su calls initgroups before it forks, and only
// the child changes the gids). The scan is clean while it is stopped.
func TestRootGroupsStoppedSuToRootShapeIsNotDifferent(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	helper := setuidHelper(t, m)
	st := startStoppedHelper(t, m, helper, "rootgroups", m.gid, m.admin)
	if st.Uids[0] != m.uid || st.Gids != [4]uint32{m.gid, m.gid, m.gid, m.gid} || slices.Contains(st.Groups, m.admin) || !slices.Contains(st.Groups, 0) {
		t.Fatalf("not the su parent's shape: Uid %v Gid %v Groups %v", st.Uids, st.Gids, st.Groups)
	}
	if code, detail := m.scanDetail(); code != "" {
		t.Fatalf("%s (%s) with the su-to-root shape stopped:\n%s", code, detail, memberStatuses(m.uid))
	}
}

// probeThreadMain is the shape of a run helper's access probe: a locked thread
// with root's real, effective and saved uids, the member's file-system uid and
// no supplementary groups, alive until the process is killed.
func probeThreadMain(uid string) {
	n, _ := strconv.Atoi(uid)
	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		if err := unix.Setgroups(nil); err != nil {
			os.Exit(3)
		}
		_, _ = unix.SetfsuidRetUid(n)
		if got, _ := unix.SetfsuidRetUid(-1); got != n {
			os.Exit(4)
		}
		close(ready)
		time.Sleep(time.Hour)
	}()
	<-ready
	time.Sleep(time.Hour)
}

// startProbeThread starts the test binary with a probe-shaped thread, as a
// transient service of the given unit name (a helper's), or as a plain child
// of the test; it returns the pid and waits until the thread has the member's
// file-system uid.
func (m groupsMember) startProbeThread(t *testing.T, unit string) (int, func()) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := "VETTID_PROBE_THREAD_UID=" + strconv.Itoa(int(m.uid))
	var pid int
	var stop func()
	if unit == "" {
		cmd := exec.Command(self)
		cmd.Env = append(os.Environ(), env)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		stop = func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }
		pid = cmd.Process.Pid
	} else {
		runCmd(t, "systemd-run", "--unit="+unit, "--collect", "-E", env, self)
		stop = func() { _ = exec.Command("systemctl", "stop", unit+".service").Run() }
		for end := time.Now().Add(10 * time.Second); pid <= 1 && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			pid, _ = strconv.Atoi(systemctlShow(t, "MainPID", unit+".service"))
		}
	}
	want := fmt.Sprintf("Uid:\t0\t0\t0\t%d", m.uid)
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		tasks, _ := filepath.Glob("/proc/" + strconv.Itoa(pid) + "/task/*/status")
		for _, f := range tasks {
			if b, err := os.ReadFile(f); err == nil && strings.Contains(string(b), want) {
				t.Cleanup(stop)
				return pid, stop
			}
		}
	}
	stop()
	t.Fatalf("no probe-shaped thread in %d", pid)
	return 0, nil
}

// A real probe-shaped thread (root's real, effective and saved uids, the
// member's file-system uid, no groups) in a real run helper unit's cgroup is
// outside the scan; the same thread outside such a unit is judged.
func TestRootGroupsRunHelperProbeThreadIsSkipped(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	unit := RunHelperUnitPrefix + "test" + hex.EncodeToString(b)
	_, stop := m.startProbeThread(t, "")
	if code, d := m.scanDetail(); code != CodeGroupsDiffer {
		t.Errorf("a probe-shaped thread outside a helper's unit: %q %s", code, d)
	}
	stop()
	_, stop = m.startProbeThread(t, unit)
	if code, d := m.scanDetail(); code != "" {
		t.Errorf("a probe-shaped thread in a helper's unit: %q %s", code, d)
	}
}

// The subset rule over rules folders of a test root, whatever the machine's
// own rules say: real files, root's, mode 0644, under a root-only folder,
// scanned and hashed through InputsUnder. With a rule that grants on no
// group's absence the member process with fewer groups is clear; with one
// that does it is "groups_differ".
func TestRootPassSubsetRuleUnderATestRoot(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	base := rootTempBase(t)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	rulesDir := filepath.Join(base, "etc/polkit-1/rules.d")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, rule string) {
		t.Helper()
		p := filepath.Join(rulesDir, name)
		if err := os.WriteFile(p, []byte(rule+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("50-plain.rules", `polkit.addRule(function(a, s) { if (s.isInGroup("vtgadm")) { return polkit.Result.YES; } });`)
	e := rootEnv(t)
	e.cfg.Inputs = InputsUnder(base)
	e.cfg.Member = func() (uint32, error) { return m.uid, nil }
	e.settle()
	e.cfg.Groups = &ProcGroups{}
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear, Polkit: "124"} })

	m.start(t, m.gid) // no vtgadm
	id := e.request()
	within(t, 20*time.Second, func() { Run(e.cfg) })
	if r, ok := e.result(id); !ok || r.Result != ResultClear || len(r.NotChecked) != 0 {
		t.Errorf("no rule grants on absence: %+v %v", r, ok)
	}

	write("60-absence.rules", `polkit.addRule(function(a, s) { if (!s.isInGroup("vtgadm")) { return polkit.Result.YES; } });`)
	e.clock.ns += 10e9
	id = e.request()
	within(t, 20*time.Second, func() { Run(e.cfg) })
	if r, ok := e.result(id); !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeGroupsDiffer}) {
		t.Errorf("a rule that grants on absence: %+v %v", r, ok)
	}
}

// The subset rule on a real machine: a member process started with
// fewer groups than the database gives is clear when the real polkit rules
// folders hold no rule that grants on a group's absence, and
// "groups_differ" once a rules file that does is among them. The rules file
// is a real one, root's, mode 0644, of a name made for this run, in the real
// /etc/polkit-1/rules.d, and removed at the end.
func TestRootPassSubsetRuleFollowsThePolkitRules(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	// The machine's own rules decide the first answer: clear when they are
	// None, "groups_differ" otherwise (a desktop's stock rules may be
	// Undecided); the second answer is "groups_differ" either way.
	stock, why := polkitscan.ScanRules(polkitscan.OSSource{}, polkitscan.DefaultDirs(""))
	t.Logf("this machine's own polkit rules: %s", polkitscan.Describe(stock, why))
	e := rootEnv(t)
	e.cfg.Inputs = DefaultInputs()
	e.cfg.Member = func() (uint32, error) { return m.uid, nil }
	e.settle()
	e.cfg.Groups = &ProcGroups{}
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear, Polkit: "124"} })

	m.start(t, m.gid) // no vtgadm
	id := e.request()
	within(t, 20*time.Second, func() { Run(e.cfg) })
	r, ok := e.result(id)
	switch {
	case stock == polkitscan.None && (!ok || r.Result != ResultClear || len(r.NotChecked) != 0):
		t.Errorf("stock rules (None): %+v %v", r, ok)
	case stock != polkitscan.None && (!ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeGroupsDiffer})):
		t.Errorf("stock rules (%s): %+v %v", stock, r, ok)
	}

	dir := "/etc/polkit-1/rules.d"
	if _, err := os.Stat(dir); err != nil {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(dir) })
	}
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "vettid-test-"+hex.EncodeToString(rnd[:])+".rules")
	// The rule grants only an action that exists nowhere, named per run, so
	// while it is loaded (or if a killed run leaves it) it grants nothing
	// real; to the scan it is still a grant on a group's absence.
	rule := `polkit.addRule(function(action, subject) { if (action.id == "org.vettid.test.never-` + hex.EncodeToString(rnd[:]) + `" && !subject.isInGroup("vtgadm")) { return polkit.Result.YES; } });`
	fh, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	// Made here, so removed by this test, and a removal that fails is said.
	t.Cleanup(func() {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the test's rules file is left: %v", err)
		}
	})
	if _, err := fh.WriteString(rule + "\n"); err != nil {
		fh.Close()
		t.Fatal(err)
	}
	if err := fh.Close(); err != nil {
		t.Fatal(err)
	}
	// The rule is seen by the scan, whatever the stock rules said; where
	// they are not None the answers below can't tell it apart, and the
	// test-root test shows the split.
	if v, r := polkitscan.ScanRules(polkitscan.OSSource{}, polkitscan.DefaultDirs("")); v != polkitscan.Found {
		t.Errorf("with the test's rule the scan says %s, want found", polkitscan.Describe(v, r))
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(file, 0, 0); err != nil {
		t.Fatal(err)
	}
	e.clock.ns += 10e9
	id = e.request()
	within(t, 20*time.Second, func() { Run(e.cfg) })
	if r, ok := e.result(id); !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeGroupsDiffer}) {
		t.Errorf("a rule that grants on absence: %+v %v", r, ok)
	}
}
