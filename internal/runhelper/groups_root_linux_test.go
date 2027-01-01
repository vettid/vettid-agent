//go:build linux

package runhelper

// The helper's own scan of the groups the member holds, as root on a real
// Linux with real systemd (AGENT-LINUX-RUNTIME §11.3, §11.4, §11.5): a
// throwaway account with a supplementary group, a real user manager and its
// "(sd-pam)" child, and the checker's result played as the checker writes
// it. The run start and proxy opening in the helper's own unit are tested in
// cmd/vettid-agent (TestRootRunHelperHeldGroups*). Run as root with
// VETTID_TEST_LINUX_ROOT=1; the accounts are made and removed by the tests.

import (
	"context"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

const heldUnitPrefix = "user@"

type heldMember struct {
	e         *cenv
	uid, gid  uint32
	extra     uint32 // a group the account is not in
	unit      string
	account   string
	managerOf func() (pid int, start uint64)
}

func heldCmd(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
}

// newHeldMember makes the account and group, and a client that reads the
// checker's results for it from root's folders.
func newHeldMember(t *testing.T) *heldMember {
	t.Helper()
	rootTest(t)
	heldCmd(t, "groupadd", "vthother")
	t.Cleanup(func() { _ = exec.Command("groupdel", "vthother").Run() })
	heldCmd(t, "useradd", "--no-create-home", "--shell", "/usr/sbin/nologin", "vthmem")
	t.Cleanup(func() {
		for i := 0; i < 20; i++ {
			_ = exec.Command("pkill", "-KILL", "-U", "vthmem").Run()
			if exec.Command("userdel", "vthmem").Run() == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	u, err := user.Lookup("vthmem")
	if err != nil {
		t.Fatal(err)
	}
	g, err := user.LookupGroup("vthother")
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	xg, _ := strconv.ParseUint(g.Gid, 10, 32)
	realView(t)
	m := &heldMember{e: rootCenv(t), uid: uint32(uid), gid: uint32(gid), extra: uint32(xg), account: "vthmem",
		unit: heldUnitPrefix + u.Uid + ".service"}
	m.e.client.member = m.uid
	return m
}

// realView makes the helper's view of the userdb folder as the unit does,
// a root-owned 0700 folder holding a read-only bind of /run/systemd/userdb,
// and has the helper's scan read it.
func realView(t *testing.T) {
	t.Helper()
	dir := "/run/vettid-runhelper-vtest-view"
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir+"/userdb", 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("umount", dir+"/userdb").Run()
		_ = os.RemoveAll(dir)
		groupsUserdb = ""
	})
	heldCmd(t, "mount", "--bind", "-o", "ro", "/run/systemd/userdb", dir+"/userdb")
	groupsUserdb = dir + "/userdb"
}

// start runs a sleeping process of the account holding these groups.
func (m *heldMember) start(t *testing.T, groups ...uint32) *os.Process {
	t.Helper()
	cmd := exec.Command("sleep", "120")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: m.uid, Gid: m.gid, Groups: groups}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	time.Sleep(100 * time.Millisecond) // until it has exec'd
	return cmd.Process
}

func (m *heldMember) mainPID(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("systemctl", "show", "-p", "MainPID", "--value", m.unit).Output()
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return n
}

// hasSdPam says whether the account has its user manager's "(sd-pam)" child.
func (m *heldMember) hasSdPam() bool {
	out, _ := exec.Command("pgrep", "-U", strconv.Itoa(int(m.uid))).Output()
	for _, pid := range strings.Fields(string(out)) {
		if st, err := os.ReadFile("/proc/" + pid + "/status"); err == nil && strings.HasPrefix(string(st), "Name:\t(sd-pam)\n") {
			return true
		}
	}
	return false
}

// manager starts the account's user manager (lingering) and waits for it
// and its "(sd-pam)": its MainPID and start time as the checker would read.
func (m *heldMember) manager(t *testing.T) (int, uint64) {
	t.Helper()
	heldCmd(t, "loginctl", "enable-linger", m.account)
	t.Cleanup(func() {
		_ = exec.Command("loginctl", "disable-linger", m.account).Run()
		_ = exec.Command("systemctl", "stop", m.unit).Run()
	})
	heldCmd(t, "systemctl", "start", m.unit)
	return m.waitManager(t, 0)
}

// waitManager waits for a user manager whose pid is not old, with its
// "(sd-pam)".
func (m *heldMember) waitManager(t *testing.T, old int) (int, uint64) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if pid := m.mainPID(t); pid > 1 && pid != old && m.hasSdPam() {
			start, err := checker.ProcStartTime("/proc", pid)
			if err != nil {
				t.Fatal(err)
			}
			return pid, start
		}
	}
	t.Fatalf("no user manager with its (sd-pam) child")
	return 0, 0
}

// ext is the helper's check as it is wired at a run start and a proxy
// opening, the checker's answer written by the test: clear, naming the
// manager as given (none if pid is 0).
func (m *heldMember) ext(t *testing.T, pid int, start uint64, scan groupScan) (res struct {
	NotChecked []string
	Detail     string
}) {
	t.Helper()
	wg := m.e.answer(func(id string) []byte {
		return m.e.result(id, func(r *checker.Result) { r.UID, r.ManagerPID, r.ManagerStart = m.uid, pid, start })
	})
	r := withGroupScan(m.e.client.External, m.uid, scan)(withScanLeft(context.Background(), admincheck.Overall))
	wg.Wait()
	res.NotChecked, res.Detail = r.NotChecked, r.Detail
	return res
}

// The user manager the checker named, with the start time it read, gives the
// "(sd-pam)" its exemption: a member with a manager and nothing else is
// clear.
func TestRootHeldGroupsManagerNamedByTheCheckerIsExempt(t *testing.T) {
	m := newHeldMember(t)
	pid, start := m.manager(t)
	if r := m.ext(t, pid, start, scanGroups("work")); len(r.NotChecked) != 0 {
		t.Errorf("a real manager, named as the checker names it: %+v", r)
	}
	// Without the manager named, the same (sd-pam) holds no groups and is
	// not exempt: fail closed.
	if r := m.ext(t, 0, 0, scanGroups("work")); !slices.Equal(r.NotChecked, []string{checker.CodeGroupsDiffer}) || !strings.Contains(r.Detail, "sd-pam") {
		t.Errorf("no manager named: %+v", r)
	}
}

// (The old pid is gone after a restart, so the test below cannot tell the
// start-time comparison from the pid's absence. The second case of
// TestRootHeldGroupsReusedPidIsNotAPass, a live pid with another start time,
// and TestManagerPIDNeedsTheStartTime are the ones that guard it.)
//
// A user manager that was restarted after the checker read its pid has
// another MainPID: the old pid gives no exemption and the new (sd-pam) is a
// process holding no groups, so the member is not clear.
func TestRootHeldGroupsRestartedManagerIsNotAPass(t *testing.T) {
	m := newHeldMember(t)
	pid, start := m.manager(t)
	if r := m.ext(t, pid, start, scanGroups("work")); len(r.NotChecked) != 0 {
		t.Fatalf("before the restart: %+v", r)
	}
	heldCmd(t, "systemctl", "restart", m.unit)
	if now, _ := m.waitManager(t, pid); now == pid {
		t.Fatal("the manager has the same pid")
	}
	r := m.ext(t, pid, start, scanGroups("work"))
	if !slices.Equal(r.NotChecked, []string{checker.CodeGroupsDiffer}) || !strings.Contains(r.Detail, "sd-pam") {
		t.Errorf("after the restart: %+v", r)
	}
}

// A pid the checker read that is not the manager now (the manager's pid
// reused) has another start time: not the manager, so no exemption, and the
// real manager's "(sd-pam)" differs. The first case names a pid that is not
// the (sd-pam)'s parent at all, so it differs with or without the start-time
// comparison (it shows only that a wrong pid gives no pass); the second names
// the manager's own pid with another start time, and only the comparison
// stops that.
func TestRootHeldGroupsReusedPidIsNotAPass(t *testing.T) {
	m := newHeldMember(t)
	pid, start := m.manager(t)
	other := m.start(t, m.gid)
	// A member's process that is not the (sd-pam)'s parent.
	if r := m.ext(t, other.Pid, start, scanGroups("work")); !slices.Equal(r.NotChecked, []string{checker.CodeGroupsDiffer}) {
		t.Errorf("a pid held by another process of the member's: %+v", r)
	}
	// The manager's own pid with a start time that is not its own.
	if r := m.ext(t, pid, start+1, scanGroups("work")); !slices.Equal(r.NotChecked, []string{checker.CodeGroupsDiffer}) {
		t.Errorf("the pid with another start time: %+v", r)
	}
	if r := m.ext(t, pid, start, scanGroups("work")); len(r.NotChecked) != 0 {
		t.Errorf("control, the true pair: %+v", r)
	}
	// scanGroups itself hands the start time on: given the manager's own
	// pid directly (not through managerFrom) with another start time, the
	// scan's own comparison refuses the exemption.
	own := func(context.Context, uint32) (int, error) { return pid, nil }
	if code, _ := scanGroups("work")(withScanLeft(context.Background(), admincheck.Overall), m.uid, own, start+1); code != checker.CodeGroupsDiffer {
		t.Errorf("scanGroups with another start time: %q", code)
	}
	if code, d := scanGroups("work")(withScanLeft(context.Background(), admincheck.Overall), m.uid, own, start); code != "" {
		t.Errorf("scanGroups with the true start time: %q %s", code, d)
	}
}

// The checker's scan with the subset rule on accepts the "(sd-pam)" child as
// a subset and still names the user manager, so the helper's exact scan
// exempts it: the member is clear at both.
func TestRootHeldGroupsSubsetScanNamesTheManager(t *testing.T) {
	m := newHeldMember(t)
	pid, _ := m.manager(t)
	// The pid as systemd gives it (the checker reads it over the bus).
	mp := func(context.Context, uint32) (int, error) { return pid, nil }
	code, d, mgr := (&checker.ProcGroups{ManagerPID: mp}).ScanSubsetManager(context.Background(), m.uid, true)
	if code != "" || mgr.PID <= 1 || mgr.Start == 0 {
		t.Fatalf("the checker's subset scan: %q %s %+v", code, d, mgr)
	}
	if r := m.ext(t, mgr.PID, mgr.Start, scanGroups("work")); len(r.NotChecked) != 0 {
		t.Errorf("the helper's scan with the manager the subset scan named: %+v", r)
	}
}

// A member process holding a group the database does not give turns a clear
// result into groups_differ naming the process; a clean member is clear at
// the scan, and the production build still holds it as external:policycheck.
func TestRootHeldGroupsProductionHoldStillSaysPolicyCheck(t *testing.T) {
	m := newHeldMember(t)
	hold := func(scan groupScan) ([]string, string) {
		wg := m.e.answer(func(id string) []byte {
			return m.e.result(id, func(r *checker.Result) { r.UID = m.uid })
		})
		r := productionExternal(m.e.client.External, m.uid, scan, passPart)(withScanLeft(context.Background(), admincheck.Overall))
		wg.Wait()
		return r.NotChecked, r.Detail
	}
	m.start(t, m.gid)
	if got, _ := hold(scanGroups("work")); !slices.Equal(got, []string{CodePolicyCheck}) {
		t.Errorf("a clean member in the production build: %v", got)
	}
	p := m.start(t, m.gid, m.extra)
	got, detail := hold(scanGroups("work"))
	if !slices.Equal(got, []string{checker.CodeGroupsDiffer}) || !strings.Contains(detail, "pid "+strconv.Itoa(p.Pid)) || !strings.Contains(detail, "sleep") {
		t.Errorf("a process holding another group: %v %q", got, detail)
	}
}
