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
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/install"
)

func TestRootServicePolicyCheckRealPass(t *testing.T) {
	e := setupSvc(t)
	// Another pairing's folder, such as one an earlier run left, is one more
	// pairing of the pass: one it can't write (its lock file is missing, say)
	// keeps its marker and leaves the record with no end, and would fail the
	// checks below for a reason that is not this pass's. Entries the pass
	// doesn't take for pairings (not a folder, or not a valid name) are
	// skipped here as there.
	others, err := os.ReadDir(channel.ConfigRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range others {
		if !o.IsDir() || !channel.ValidName(o.Name()) {
			continue
		}
		if o.Name() != e.name {
			t.Fatalf("another pairing is installed (%s in %s): run this test on a machine with none", o.Name(), channel.ConfigRoot)
		}
	}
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
	// A pass that ran whole finds no administrator and records the build, and
	// on the images measured the part is clear with the verdict of the stock
	// rules the scan gives there (expectedRules): "none", or "undecided" with
	// polkitscan:parse where 20-gnome-initial-setup.rules holds a text listed
	// for reach only (the scan's group verdict, recorded as it is; the run
	// start gives the exact group rule for it, §11.4). A sandbox fault (an
	// unreadable folder, a deadline, a lock, a missing package record) has a
	// code of its own and must not pass for either.
	if len(f.Policy.Admin) != 0 || f.Policy.Build == "" || f.Policy.Result != checker.ResultClear || len(f.Policy.NotChecked) != 0 || f.Policy.Detail != "" {
		t.Errorf("the policy part: result %q, admin %v, not checked %v, detail %q, rules %+v, build %q", f.Policy.Result, f.Policy.Admin, f.Policy.NotChecked, f.Policy.Detail, f.Policy.Rules, f.Policy.Build)
	}
	img := osImage(t)
	want := expectedRules(t)
	if f.Policy.Rules != want {
		t.Errorf("%s: the rules verdict is %+v, want %+v", img, f.Policy.Rules, want)
	}
	t.Logf("%s: the policy part: result %q, rules %+v, scan %+v, codes %v, detail %q, build %q", img, f.Policy.Result, f.Policy.Rules, f.Policy.Scan, f.Policy.NotChecked, f.Policy.Detail, f.Policy.Build)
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

// expectedRules is the verdict of the scan of the stock rules on this machine.
// It depends on one file: every other stock rules file of the measured images
// is "none" (internal/polkitscan's stock desktops test). Where
// /usr/share/polkit-1/rules.d/20-gnome-initial-setup.rules is not there
// (Fedora 45, AlmaLinux 10 and Debian 13 as measured), the verdict is "none".
// Where it is there, its text decides, by its sha256, fixed here so that a
// fault in the scan can't move the expectation with it: the four texts the
// scan's list names (internal/polkitscan/listed.go). GNOME 46's (Ubuntu 24.04
// desktop) is listed for both properties and gives "none"; GNOME 50's (Ubuntu
// 26.04 desktop, Fedora 44) and 51's (Fedora 45's package) are listed for
// reach only and give "undecided", polkitscan:parse. A runner's image is not
// the lab's, so the file, not the image's name, decides; any other text stops
// the test.
func expectedRules(t *testing.T) checker.AdminRules {
	t.Helper()
	const path = "/usr/share/polkit-1/rules.d/20-gnome-initial-setup.rules"
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return checker.AdminRules{Verdict: checker.RulesNone}
	}
	if err != nil {
		t.Fatal(err)
	}
	none := checker.AdminRules{Verdict: checker.RulesNone}
	parse := checker.AdminRules{Verdict: checker.RulesUndecided, Reason: "polkitscan:parse"}
	known := map[string]checker.AdminRules{
		"e8d930c2f4ef56727ab4e64ebe21c98e3ab7aaf3a4079d15ddc6acf324a5a412": none,  // 46.3-1ubuntu3~24.04.2, Ubuntu 24.04
		"23c736505b58fa915009a4bb6fe2b80bd72116b16d90e1993326564edf14a78d": parse, // 50.0-0ubuntu7.1, Ubuntu 26.04
		"6241e147d107fbc2f786b7149c26abb75185cf9db5d921401e310f78f4e8bced": parse, // 50.1-1.fc44, Fedora 44
		"97fe618c0987ec5fa08367a9ad934e86cd173be4ef05c4f4f7edebe6df566465": parse, // 51.1-1.fc45, Fedora 45
	}
	sum := sha256.Sum256(b)
	want, ok := known[hex.EncodeToString(sum[:])]
	if !ok {
		t.Fatalf("%s: a text not measured (sha256 %x)", path, sum)
	}
	return want
}

// osImage is the ID and the major VERSION_ID of /etc/os-release, as the
// test's log names the images (for Ubuntu the version is "26.04").
func osImage(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		t.Fatal(err)
	}
	var id, ver string
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			ver = v
		}
	}
	if id != "ubuntu" {
		ver, _, _ = strings.Cut(ver, ".")
	}
	return id + "-" + ver
}
