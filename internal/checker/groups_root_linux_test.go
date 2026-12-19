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
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"
)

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
	t.Cleanup(func() { _ = exec.Command("userdel", "vtgmem").Run() })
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
	return NewProcGroups().Scan(context.Background(), m.uid)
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
	m.start(t, m.admin)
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
		"fewer: none":                              nil,
		"more: a group it is not in":               {m.admin, m.other},
		"more: a group the database does not name": {m.admin, 54321},
		"other: the wrong group":                   {m.other},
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
	m.start(t, m.admin)
	m.start(t, m.admin)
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
	m.start(t, m.admin)
	if got := NewProcGroups().Scan(context.Background(), 54329); got != CodeGroupsDB {
		t.Errorf("an uid the database does not know: %q", got)
	}
	// A database that has the account but no group file entry for the held
	// group: the process holds a group the database does not give.
	p := m.start(t, m.admin, 54321)
	if got := m.scan(); got != CodeGroupsDiffer {
		t.Errorf("a held group the database cannot name: %q", got)
	}
	_ = p.Kill()
	_, _ = p.Wait()
}

// A process that has ended but is not reaped yet (a zombie) still has its
// status; a process that is gone is skipped.
func TestRootGroupsEndedProcesses(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	cmd := exec.Command("sleep", "120")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: m.uid, Gid: m.gid, Groups: []uint32{m.admin}}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	_ = cmd.Process.Kill()
	time.Sleep(200 * time.Millisecond)
	got := m.scan() // a zombie of the member's, not yet reaped
	_, _ = cmd.Process.Wait()
	if got != "" {
		t.Errorf("a zombie: %q", got)
	}
	if got := m.scan(); got != "" {
		t.Errorf("reaped: %q", got)
	}
}

// The whole pass in its real folders: a clear answer with the real scan is
// clear while every process of the member's holds what it should, and not
// checked with the scan's code when one does not.
func TestRootPassWithTheGroupsScan(t *testing.T) {
	rootTest(t)
	m := newGroupsMember(t)
	e := rootEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	e.cfg.Member = func() (uint32, error) { return m.uid, nil }
	e.cfg.Groups = NewProcGroups()
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear, Polkit: "124"} })

	m.start(t, m.admin)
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
