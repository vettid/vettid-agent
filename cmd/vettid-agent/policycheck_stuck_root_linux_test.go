//go:build linux && runtest

package main

// A request that root can neither remove nor quarantine, in the real units
// (AGENT-LINUX-CHECKER §3.1, §3.5, §3.6): a valid request with the immutable
// attribute stays in req/, and the path unit that watches the folder would
// start the pass again the moment it ended. The shared policy check's service
// as install writes it, with the test binary as the program and a wait of 12
// seconds (the product's is a minute), started by a path unit of the same
// text under test names. The pass must wait, name the entry in the pairing's
// part, start a new pass by itself once the entry is gone (which writes the
// part again without the code), and leave the units working. The entry's
// attribute is always taken off again. Run as root with
// VETTID_TEST_LINUX_ROOT=1.

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/install"
)

func TestRootServicePolicyCheckStuckRequestDoesNotLoop(t *testing.T) {
	e := setupSvc(t)
	if err := os.WriteFile(filepath.Join(e.cfgDir, "lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{install.PolicyCheckDir, install.PolicyCheckStateDir} {
		if _, err := os.Lstat(d); err == nil {
			t.Skipf("%s is there already: the machine has the real policy check installed", d)
		}
	}
	for _, d := range []string{install.PolicyCheckDir, install.PolicyCheckDir + "/tmp", install.PolicyCheckDir + "/req", install.PolicyCheckDir + "/quarantine", install.PolicyCheckStateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	id := "0123456789abcdef0123456789abcdef"
	entry := filepath.Join(install.PolicyCheckDir, "req", id)
	// first registered, so it runs after the others: the attribute comes off
	// whatever happens, and the folders can then be removed
	t.Cleanup(func() {
		_ = exec.Command("chattr", "-i", "-a", entry).Run()
		os.RemoveAll(install.PolicyCheckDir)
		os.RemoveAll(install.PolicyCheckStateDir)
	})

	const svc, path = "vettid-policycheck-stuck-test.service", "vettid-policycheck-stuck-test.path"
	var lines []string
	for _, l := range strings.Split(install.PolicyCheckServiceText(), "\n") {
		if strings.HasPrefix(l, "ExecStart=") {
			lines = append(lines, "ExecStart="+e.bin+" policycheck", "Environment=VETTID_TEST_STUCK_WAIT=12s")
			continue
		}
		lines = append(lines, l)
	}
	pathText := strings.Replace(install.PolicyCheckReqPathText(), "Unit="+install.PolicyCheckServiceUnit, "Unit="+svc, 1)
	if !strings.Contains(pathText, "Unit="+svc) {
		t.Fatal("the path unit does not start the service")
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile("/etc/systemd/system/"+name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(svc, strings.Join(lines, "\n"))
	write(path, pathText)
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "stop", path, svc).Run()
		_ = exec.Command("systemctl", "reset-failed", path, svc).Run()
		os.Remove("/etc/systemd/system/" + svc)
		os.Remove("/etc/systemd/system/" + path)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	})
	e.cmd("systemctl", "daemon-reload")

	// the request, valid and immutable, before the watch starts
	if err := os.WriteFile(entry, checker.RequestBody(id), 0o600); err != nil {
		t.Fatal(err)
	}
	e.cmd("chattr", "+i", entry)
	// the journal's --since takes whole seconds: a second after the last test's
	// units were stopped, so that their start lines are not counted
	time.Sleep(time.Second)
	begin := time.Now()
	e.cmd("systemctl", "start", path)
	starts := func() int {
		out := e.cmdOut("journalctl", "-u", svc, "--since", "@"+strconv.FormatInt(begin.Unix(), 10), "--no-pager", "-o", "cat")
		return strings.Count(out, "Starting "+svc)
	}
	show := func(unit, prop string) string {
		return strings.TrimSpace(strings.TrimPrefix(e.cmdOut("systemctl", "show", unit, "-p", prop), prop+"="))
	}

	// 10 seconds with the entry stuck: a pass lasts a few seconds (two looks
	// at the packages, 3 seconds apart) and then waits 12, so there is one
	// start; without the wait there would be one every few seconds
	time.Sleep(10 * time.Second)
	if n := starts(); n != 1 {
		t.Errorf("%d starts in 10 seconds with the entry stuck, want 1", n)
	}
	// the next one comes after the wait, one of about 16 seconds in all
	waitFor(t, "a second start, after the wait", 30*time.Second, func() bool { return starts() >= 2 })
	if got := show(path, "ActiveState"); got != "active" {
		t.Errorf("the path unit is %s (%s)", got, show(path, "Result"))
	}
	if _, err := os.Lstat(entry); err != nil {
		t.Errorf("the entry is gone: %v", err)
	}
	// the pairing's part names it, and the elevated status says what to do
	b, err := os.ReadFile(filepath.Join(e.cfgDir, checker.AdminName))
	if err != nil {
		t.Fatalf("no admin.json: %v\n%s", err, e.cmdOut("journalctl", "-u", svc, "--no-pager", "-n", "20"))
	}
	f, err := checker.ParseAdmin(b)
	if err != nil {
		t.Fatal(err)
	}
	if f.Policy.Result != checker.ResultNotChecked || !slices.Contains(f.Policy.NotChecked, checker.CodeReqStuck+":"+id) {
		t.Errorf("the policy part: %q %v", f.Policy.Result, f.Policy.NotChecked)
	}
	var out strings.Builder
	if c := statusPolicyReq(e.name, &out); c != 1 || !strings.Contains(out.String(), "rm -rf '"+entry+"'") {
		t.Errorf("status: %d %q", c, out.String())
	}

	// root takes the entry away once the second pass has found it stuck: that
	// pass sees it gone, writes a request and ends, and the path unit starts
	// the next pass by itself, which writes the part again without the code
	// (with req/ empty and no request, nothing would start it, and the code
	// would stay). A pass that started after the removal would find nothing
	// stuck, would not wait, and would itself write the part again, with no
	// start after it: this step must not race with the second pass's start.
	waitFor(t, "the second pass to find the entry stuck", 20*time.Second, func() bool {
		out := e.cmdOut("journalctl", "-u", svc, "--since", "@"+strconv.FormatInt(begin.Unix(), 10), "--no-pager", "-o", "cat")
		return strings.Count(out, "can be neither removed") >= 2
	})
	before := starts()
	e.cmd("chattr", "-i", entry)
	if err := os.Remove(entry); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a new pass, started by itself", 20*time.Second, func() bool { return starts() > before })
	stuckCode := func() bool {
		b, err := os.ReadFile(filepath.Join(e.cfgDir, checker.AdminName))
		if err != nil {
			return true
		}
		f, err := checker.ParseAdmin(b)
		return err != nil || slices.Contains(f.Policy.NotChecked, checker.CodeReqStuck+":"+id)
	}
	waitFor(t, "admin.json without req_stuck", 30*time.Second, func() bool { return !stuckCode() })
	out.Reset()
	if c := statusPolicyReq(e.name, &out); c != 0 || out.Len() != 0 {
		t.Errorf("status after the new pass: %d %q", c, out.String())
	}
	// then the service ends, is not started again with req/ empty, and the
	// path unit still watches
	waitFor(t, "the pass to end", 30*time.Second, func() bool { return show(svc, "ActiveState") == "inactive" })
	after := starts()
	time.Sleep(5 * time.Second)
	if starts() != after {
		t.Errorf("the service started again with req/ empty: %d, then %d", after, starts())
	}
	if got := show(path, "ActiveState"); got != "active" {
		t.Errorf("the path unit is %s (%s)", got, show(path, "Result"))
	}
	// a request after that is served
	next := "fedcba9876543210fedcba9876543210"
	if err := os.WriteFile(filepath.Join(install.PolicyCheckDir, "req", next), checker.RequestBody(next), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the next request to be served", 15*time.Second, func() bool {
		_, err := os.Lstat(filepath.Join(install.PolicyCheckDir, "req", next))
		return err != nil
	})
}
