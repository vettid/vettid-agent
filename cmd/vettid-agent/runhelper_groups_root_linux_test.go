//go:build linux && runtest

package main

// Root tests of the run helper's own scan of the groups the member holds
// (AGENT-LINUX-RUNTIME §11.3, §11.5), at a run start and at a proxy opening,
// in the helper's real unit: the runtest build's stand-in answers the polkit
// half clear, so the scan is what decides. The scan's own cases, the user
// manager's pid and the production hold are in internal/runhelper
// (TestRootHeldGroups*). Run as root with VETTID_TEST_LINUX_ROOT=1.

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// memberProc runs a sleeping process of the member's holding its login's
// groups (its primary group and the member group) and these others.
func memberProc(t *testing.T, h *hEnv, others ...uint32) *os.Process {
	t.Helper()
	uid, gid := idsOf(t, h.member)
	_, mg := idsOfGroup(t, h.group)
	cmd := exec.Command("sleep", "120")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: append([]uint32{gid, mg}, others...)}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	time.Sleep(100 * time.Millisecond) // until it has exec'd
	return cmd.Process
}

// extraGroup makes a group the member is not in.
func extraGroup(t *testing.T) uint32 {
	t.Helper()
	name := "vtheld" + randHex(t, 3)
	if out, err := exec.Command("groupadd", name).CombinedOutput(); err != nil {
		t.Fatalf("groupadd: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("groupdel", name).Run() })
	_, id := idsOfGroup(t, name)
	return id
}

// checkLine is the connector's `check` and what the helper answered.
func (h *hEnv) checkLine(t *testing.T) (result, reasons, detail string) {
	t.Helper()
	out, err := h.connectorOut("check")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, l := range strings.Split(out, "\n") {
		if r, ok := strings.CutPrefix(l, "CHECK "); ok {
			f := strings.SplitN(r, " ", 3)
			if len(f) != 3 {
				t.Fatalf("%q", l)
			}
			d, _ := strconv.Unquote(f[2])
			return f[0], f[1], d
		}
	}
	t.Fatalf("no CHECK line:\n%s", out)
	return
}

// A member process holding a group the database does not give refuses the
// run start, with the code and the process named; once it is gone, the run
// goes ahead.
func TestRootRunHelperHeldGroupsRefuseARunStart(t *testing.T) {
	h := setupHelper(t)
	if res := h.connector("steps", "VT_STEPS=whoami"); len(res) != 1 || res[0].Err != "" || !res[0].Exited {
		t.Fatalf("a clean member: %+v", res)
	}
	p := memberProc(t, h, extraGroup(t))
	res := h.connector("steps", "VT_STEPS=whoami")
	pid := "pid " + strconv.Itoa(p.Pid) + " (sleep)"
	if len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, "other groups than this computer's group database gives") || !strings.Contains(res[0].Err, pid) {
		t.Fatalf("a process holding another group: %+v (want %s)", res, pid)
	}
	_ = p.Kill()
	_, _ = p.Wait()
	if res := h.connector("steps", "VT_STEPS=whoami"); len(res) != 1 || res[0].Err != "" || !res[0].Exited {
		t.Errorf("after the process ended: %+v", res)
	}
}

// A proxy opening (a `check`) is judged the same way, and a member process
// holding exactly what the database gives is clear.
func TestRootRunHelperHeldGroupsRefuseAProxyOpening(t *testing.T) {
	h := setupHelper(t)
	memberProc(t, h) // its login's groups, no more
	if result, reasons, detail := h.checkLine(t); result != "clear" || reasons != "" || detail != "" {
		t.Fatalf("a member holding what the database gives: %s %q %q", result, reasons, detail)
	}
	p := memberProc(t, h, extraGroup(t))
	result, reasons, detail := h.checkLine(t)
	if result != "not_checked" || reasons != "checker:groups_differ" || !strings.Contains(detail, "pid "+strconv.Itoa(p.Pid)+" (sleep)") {
		t.Errorf("a process holding another group: %s %q %q", result, reasons, detail)
	}
	_ = p.Kill()
	_, _ = p.Wait()
	if result, _, _ := h.checkLine(t); result != "clear" {
		t.Errorf("after the process ended: %s", result)
	}
}
