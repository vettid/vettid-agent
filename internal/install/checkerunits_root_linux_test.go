//go:build linux

package install

// The checker's units and tmpfiles.d files written by AddChecker and taken
// away by RemoveChecker on a real systemd (AGENT-LINUX-CHECKER §2, §9
// "Uninstall"). They change /etc/systemd/system, /etc/tmpfiles.d and /run,
// so they run only as root with VETTID_TEST_LINUX_ROOT=1, and only where no
// checker file is there already.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func rootCheckerTest(t *testing.T) Host {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		t.Skip("no systemctl")
	}
	for _, p := range []string{"/run/vettid-checker", "/run/vettid-policycheck", UnitDir + "/" + PolicyCheckReqPathUnit, UnitDir + "/" + PolicyCheckServiceUnit,
		TmpfilesDir + "/" + CheckerSharedTmpfiles, TmpfilesDir + "/" + PolicyCheckTmpfiles} {
		if _, err := os.Lstat(p); err == nil {
			t.Skip(p + " is there: not a computer to change")
		}
	}
	return Host{}
}

func systemctl(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("systemctl %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// show is one property of a unit.
func show(t *testing.T, unit, prop string) string {
	t.Helper()
	out, err := exec.Command("systemctl", "show", "--value", "-p", prop, "--", unit).Output()
	if err != nil {
		t.Fatalf("systemctl show %s: %v", unit, err)
	}
	return strings.TrimSpace(string(out))
}

func wantRootDir(t *testing.T, p string) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Errorf("%s: %v", p, err)
		return
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Gid != 0 || st.Mode&0o7777 != 0o700 {
		t.Errorf("%s: mode %o, owner %d:%d; want a folder, 0700, root's", p, st.Mode, st.Uid, st.Gid)
	}
}

func gone(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); err == nil {
		t.Errorf("%s is left", p)
	}
}

func cleanupChecker(t *testing.T, h Host, names ...string) {
	t.Cleanup(func() {
		for _, n := range names {
			_ = RemoveChecker(h, n)
		}
		os.Remove(UnitDir + "/" + PolicyCheckServiceUnit)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	})
}

// Two pairings: the units load and verify, the path units are enabled and
// waiting, the folders exist with the right owner and mode, and the folders
// come back from the tmpfiles.d files as they do at a boot. Uninstalling
// the first leaves the shared files; uninstalling the last takes them.
func TestRootCheckerUnitsInstallAndUninstall(t *testing.T) {
	h := rootCheckerTest(t)
	cleanupChecker(t, h, "vtca", "vtcb")
	// The policy-check oneshot is not written here: a stand-in, so its
	// watch can start.
	if err := os.WriteFile(UnitDir+"/"+PolicyCheckServiceUnit, []byte("[Service]\nType=oneshot\nExecStart=/usr/bin/true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"vtca", "vtcb"} {
		if err := AddChecker(h, n); err != nil {
			t.Fatalf("AddChecker %s: %v", n, err)
		}
	}
	// The texts verify as systemd reads them (the program replaced by one
	// that is there).
	dir := t.TempDir()
	for name, text := range map[string]string{
		CheckerServiceUnit("vtca"): CheckerServiceText("vtca"), CheckerPathUnit("vtca"): CheckerPathText("vtca"),
		PolicyCheckReqPathUnit: PolicyCheckReqPathText(), PolicyCheckServiceUnit: "[Service]\nType=oneshot\nExecStart=/usr/bin/true\n",
	} {
		text = strings.ReplaceAll(text, ProgramPath, "/usr/bin/true")
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	vf := []string{"verify", filepath.Join(dir, CheckerServiceUnit("vtca")), filepath.Join(dir, CheckerPathUnit("vtca")), filepath.Join(dir, PolicyCheckReqPathUnit)}
	if out, err := exec.Command("systemd-analyze", vf...).CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Errorf("systemd-analyze verify: %v\n%s", err, out)
	}
	for _, n := range []string{"vtca", "vtcb"} {
		for _, u := range []string{CheckerServiceUnit(n), CheckerPathUnit(n)} {
			if got := show(t, u, "LoadState"); got != "loaded" {
				t.Errorf("%s: LoadState %s", u, got)
			}
		}
		if cat := systemctl(t, "cat", "--", CheckerPathUnit(n)); !strings.Contains(cat, CheckerPathText(n)) {
			t.Errorf("systemctl cat of %s:\n%s", CheckerPathUnit(n), cat)
		}
		if cat := systemctl(t, "cat", "--", CheckerServiceUnit(n)); !strings.Contains(cat, CheckerServiceText(n)) {
			t.Errorf("systemctl cat of %s:\n%s", CheckerServiceUnit(n), cat)
		}
		if a, e := show(t, CheckerPathUnit(n), "ActiveState"), show(t, CheckerPathUnit(n), "UnitFileState"); a != "active" || e != "enabled" {
			t.Errorf("%s: %s, %s", CheckerPathUnit(n), a, e)
		}
		if show(t, CheckerServiceUnit(n), "Type") != "oneshot" || show(t, CheckerServiceUnit(n), "RemainAfterExit") != "no" {
			t.Errorf("%s: type", CheckerServiceUnit(n))
		}
		b := "/run/vettid-checker/" + n
		for _, d := range []string{b, b + "/tmp", b + "/req", b + "/res", b + "/state", b + "/state/quarantine"} {
			wantRootDir(t, d)
		}
	}
	for _, d := range []string{"/run/vettid-checker", "/run/vettid-policycheck", "/run/vettid-policycheck/tmp", "/run/vettid-policycheck/req", "/run/vettid-policycheck/quarantine"} {
		wantRootDir(t, d)
	}
	if a, e := show(t, PolicyCheckReqPathUnit, "ActiveState"), show(t, PolicyCheckReqPathUnit, "UnitFileState"); a != "active" || e != "enabled" {
		t.Errorf("%s: %s, %s", PolicyCheckReqPathUnit, a, e)
	}
	// As at a boot: the folders gone, the tmpfiles.d files make them.
	if err := os.RemoveAll("/run/vettid-checker/vtca"); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("systemd-tmpfiles", "--create", TmpfilesDir+"/"+CheckerSharedTmpfiles, TmpfilesDir+"/"+CheckerTmpfiles("vtca")).CombinedOutput(); err != nil {
		t.Fatalf("systemd-tmpfiles: %v\n%s", err, out)
	}
	wantRootDir(t, "/run/vettid-checker/vtca/state/quarantine")

	// The first uninstall: its own files go, the other pairing's and the
	// shared ones stay.
	if err := RemoveChecker(h, "vtca"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{UnitDir + "/" + CheckerServiceUnit("vtca"), UnitDir + "/" + CheckerPathUnit("vtca"), TmpfilesDir + "/" + CheckerTmpfiles("vtca"),
		"/run/vettid-checker/vtca", UnitDir + "/paths.target.wants/" + CheckerPathUnit("vtca")} {
		gone(t, p)
	}
	for _, u := range []string{CheckerServiceUnit("vtca"), CheckerPathUnit("vtca")} {
		if got := show(t, u, "LoadState"); got != "not-found" {
			t.Errorf("%s after the uninstall: %s", u, got)
		}
	}
	if show(t, CheckerPathUnit("vtcb"), "ActiveState") != "active" || show(t, PolicyCheckReqPathUnit, "ActiveState") != "active" {
		t.Error("the first uninstall stopped a unit that stays")
	}
	for _, p := range []string{UnitDir + "/" + CheckerPathUnit("vtcb"), TmpfilesDir + "/" + CheckerTmpfiles("vtcb"), UnitDir + "/" + PolicyCheckReqPathUnit,
		TmpfilesDir + "/" + CheckerSharedTmpfiles, TmpfilesDir + "/" + PolicyCheckTmpfiles} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("the first uninstall removed %s", p)
		}
	}
	wantRootDir(t, "/run/vettid-checker/vtcb/req")
	wantRootDir(t, "/run/vettid-policycheck/req")

	// The last: the shared ones go too.
	if err := RemoveChecker(h, "vtcb"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{UnitDir + "/" + CheckerServiceUnit("vtcb"), UnitDir + "/" + CheckerPathUnit("vtcb"), TmpfilesDir + "/" + CheckerTmpfiles("vtcb"),
		UnitDir + "/" + PolicyCheckReqPathUnit, TmpfilesDir + "/" + CheckerSharedTmpfiles, TmpfilesDir + "/" + PolicyCheckTmpfiles,
		"/run/vettid-checker", "/run/vettid-policycheck", UnitDir + "/paths.target.wants/" + PolicyCheckReqPathUnit, UnitDir + "/paths.target.wants/" + CheckerPathUnit("vtcb")} {
		gone(t, p)
	}
	if got := show(t, PolicyCheckReqPathUnit, "LoadState"); got != "not-found" {
		t.Errorf("%s after the last uninstall: %s", PolicyCheckReqPathUnit, got)
	}
}

// Without the policy-check oneshot the policy-check watch is enabled and
// not started; the checker's watch is started.
func TestRootCheckerPolicyWatchWaitsForItsOneshot(t *testing.T) {
	h := rootCheckerTest(t)
	cleanupChecker(t, h, "vtcc")
	if err := AddChecker(h, "vtcc"); err != nil {
		t.Fatal(err)
	}
	if a, e := show(t, PolicyCheckReqPathUnit, "ActiveState"), show(t, PolicyCheckReqPathUnit, "UnitFileState"); a == "active" || e != "enabled" {
		t.Errorf("%s: %s, %s", PolicyCheckReqPathUnit, a, e)
	}
	if show(t, CheckerPathUnit("vtcc"), "ActiveState") != "active" {
		t.Error("the checker's watch is not active")
	}
	if err := RemoveChecker(h, "vtcc"); err != nil {
		t.Fatal(err)
	}
	gone(t, "/run/vettid-checker")
	gone(t, UnitDir+"/"+PolicyCheckReqPathUnit)
}
