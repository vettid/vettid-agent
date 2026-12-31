//go:build linux && runtest

package main

// A real pass in the real unit (AGENT-LINUX-RUNTIME §2, §11.4): the unit's text
// as install writes it, with the test binary as the program, started by
// systemd as root with its sandbox and CapabilityBoundingSet. It checks what
// only a real run shows: admin.json's owner, group and mode (CAP_CHOWN), the
// record with its end, no marker left, and rpm's database file unchanged.
// Run as root with VETTID_TEST_LINUX_ROOT=1.

import (
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/install"
)

func TestRootServicePolicyCheckRealPass(t *testing.T) {
	e := setupSvc(t)
	// the pairing's lock, as install makes it (the pass opens it, never makes it)
	lock := filepath.Join(e.cfgDir, "lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// the pass's folders, as the tmpfiles.d file makes them
	made := []string{}
	for _, d := range []string{install.PolicyCheckDir, install.PolicyCheckStateDir} {
		if _, err := os.Lstat(d); err == nil {
			t.Skipf("%s is there already: the machine has the real policy check installed", d)
		}
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		made = append(made, d)
	}
	t.Cleanup(func() {
		for _, d := range made {
			os.RemoveAll(d)
		}
	})
	// rpm's database file, if this is an rpm machine: unchanged by the pass
	var rpmFile string
	var before [32]byte
	for _, f := range []string{"/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite"} {
		if b, err := os.ReadFile(f); err == nil {
			rpmFile, before = f, sha256.Sum256(b)
		}
	}
	// the real unit, with the test binary as the program
	var lines []string
	for _, l := range strings.Split(install.PolicyCheckServiceText(), "\n") {
		if strings.HasPrefix(l, "ExecStart=") {
			l = "ExecStart=" + e.bin + " policycheck"
		}
		lines = append(lines, l)
	}
	const unit = "vettid-policycheck-test.service"
	if err := os.WriteFile("/etc/systemd/system/"+unit, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "reset-failed", unit).Run()
		os.Remove("/etc/systemd/system/" + unit)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	})
	e.cmd("systemctl", "daemon-reload")
	if out, err := exec.Command("systemctl", "start", unit).CombinedOutput(); err != nil {
		t.Fatalf("start: %v\n%s\n%s", err, out, e.cmdOut("journalctl", "-u", unit, "--no-pager", "-n", "30"))
	}
	show := e.cmdOut("systemctl", "show", unit, "-p", "Result", "-p", "ExecMainStatus")
	if !strings.Contains(show, "Result=success") || !strings.Contains(show, "ExecMainStatus=0") {
		t.Fatalf("%s\n%s", show, e.cmdOut("journalctl", "-u", unit, "--no-pager", "-n", "30"))
	}
	// admin.json: root's, the connector's group, mode 0640
	path := filepath.Join(e.cfgDir, checker.AdminName)
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("no admin.json: %v\n%s", err, e.cmdOut("journalctl", "-u", unit, "--no-pager", "-n", "30"))
	}
	gid, err := channel.ConnectorGID(e.name)
	if err != nil {
		t.Fatal(err)
	}
	sys := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm() != checker.AdminMode || sys.Uid != 0 || sys.Gid != gid || sys.Nlink != 1 {
		t.Errorf("admin.json: mode %v uid %d gid %d (want %d) links %d", st.Mode(), sys.Uid, sys.Gid, gid, sys.Nlink)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := checker.ParseAdmin(b)
	if err != nil || f.Policy.Result == "" {
		t.Fatalf("admin.json does not parse: %v", err)
	}
	// A pass that ran whole finds no administrator and records the build. The
	// part is clear, or it is not checked for the one reason of the rules
	// (policycheck:rules, with a verdict that is not "none": a desktop's stock
	// rules.d files are rules the scan can find to matter or can't decide). A
	// sandbox fault (an unreadable folder, a deadline, a lock, a missing
	// package record) has a code of its own and must not pass for either.
	clear := f.Policy.Result == checker.ResultClear && len(f.Policy.NotChecked) == 0
	rules := f.Policy.Result == checker.ResultNotChecked && slices.Equal(f.Policy.NotChecked, []string{checker.CodePolicyRules}) && f.Policy.Rules.Verdict != checker.RulesNone
	if len(f.Policy.Admin) != 0 || f.Policy.Build == "" || !clear && !rules {
		t.Errorf("the policy part: result %q, admin %v, not checked %v, rules %+v, build %q", f.Policy.Result, f.Policy.Admin, f.Policy.NotChecked, f.Policy.Rules, f.Policy.Build)
	}
	t.Logf("the policy part: result %q, rules %+v", f.Policy.Result, f.Policy.Rules)
	// the record has its end, and no marker is left
	state := &checker.PassState{Chain: checker.StateChain()}
	if rec, err := state.ReadRecord(); err != nil || !rec.Ended() {
		t.Errorf("the record: %+v %v", rec, err)
	}
	if m, err := state.Markers(); err != nil || len(m) != 0 {
		t.Errorf("markers left: %v %v", m, err)
	}
	if rpmFile != "" {
		b, err := os.ReadFile(rpmFile)
		if err != nil || sha256.Sum256(b) != before {
			t.Errorf("rpm's database file %s changed: %v", rpmFile, err)
		}
	}
}
