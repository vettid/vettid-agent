//go:build linux

package install

// The checker's units and tmpfiles.d files written by AddChecker and taken
// away by RemoveChecker on a real systemd (AGENT-LINUX-CHECKER §2, §9
// "Uninstall"). They change /etc/systemd/system, /etc/tmpfiles.d and /run,
// so they run only as root with VETTID_TEST_LINUX_ROOT=1, and only where no
// checker file is there already.

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// pairingPaths are the places a pairing's checker leaves files: its two
// units, their enabling link, a drop-in folder of each unit, its tmpfiles.d
// file and its /run folder.
func pairingPaths(n string) []string {
	return []string{
		UnitDir + "/" + CheckerServiceUnit(n), UnitDir + "/" + CheckerPathUnit(n), UnitDir + "/paths.target.wants/" + CheckerPathUnit(n),
		UnitDir + "/" + CheckerServiceUnit(n) + ".d", UnitDir + "/" + CheckerPathUnit(n) + ".d", TmpfilesDir + "/" + CheckerTmpfiles(n), "/run/vettid-checker/" + n,
	}
}

// policyCheckUnits are the shared policy-check units, which the first
// pairing adds and the last takes away.
var policyCheckUnits = []string{PolicyCheckServiceUnit, PolicyCheckPathUnit, PolicyCheckReqPathUnit}

// sharedUnitPaths are the places the shared units leave files: each unit's
// file, its enabling link and a drop-in folder.
func sharedUnitPaths() []string {
	var out []string
	for _, u := range policyCheckUnits {
		wants := "paths.target.wants/"
		if u == PolicyCheckServiceUnit {
			wants = "multi-user.target.wants/"
		}
		out = append(out, UnitDir+"/"+u, UnitDir+"/"+wants+u, UnitDir+"/"+u+".d")
	}
	return out
}

// rootCheckerTest skips unless this is a computer to change: nothing of
// the shared files or of the named pairings is there, and systemd itself
// knows no unit of theirs (a unit can be loaded from /run/systemd/system or
// /usr/lib/systemd/system, where no file of ours is). A file that can't be
// looked at fails the test. It is called before any cleanup is registered.
func rootCheckerTest(t *testing.T, names ...string) Host {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		t.Skip("no systemctl")
	}
	paths := []string{"/run/vettid-checker", "/run/vettid-policycheck", TmpfilesDir + "/" + CheckerSharedTmpfiles, TmpfilesDir + "/" + PolicyCheckTmpfiles}
	paths = append(paths, sharedUnitPaths()...)
	for _, n := range names {
		paths = append(paths, pairingPaths(n)...)
	}
	for _, p := range paths {
		if _, err := os.Lstat(p); err == nil {
			t.Skip(p + " is there: not a computer to change")
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: %v", p, err)
		}
	}
	for _, u := range policyCheckUnits {
		if l, a := show(t, u, "LoadState"), show(t, u, "ActiveState"); l != "not-found" || a != "inactive" {
			t.Skip(u + " is known to systemd (" + l + ", " + a + "): not a computer to change")
		}
	}
	for _, n := range names {
		for _, u := range []string{CheckerServiceUnit(n), CheckerPathUnit(n)} {
			if l, a := show(t, u, "LoadState"), show(t, u, "ActiveState"); l != "not-found" || a != "inactive" {
				t.Skip(u + " is known to systemd (" + l + ", " + a + "): not a computer to change")
			}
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
	} else if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s: %v", p, err)
	}
}

func cleanupChecker(t *testing.T, h Host, names ...string) {
	t.Cleanup(func() {
		for _, n := range names {
			_ = RemoveChecker(h, n)
		}
		_ = exec.Command("systemctl", "daemon-reload").Run()
	})
}

// Two pairings: the units load and verify, the path units are enabled and
// waiting, the folders exist with the right owner and mode, and the folders
// come back from the tmpfiles.d files as they do at a boot. Uninstalling
// the first leaves the shared files; uninstalling the last takes them.
func TestRootCheckerUnitsInstallAndUninstall(t *testing.T) {
	h := rootCheckerTest(t, "vtca", "vtcb")
	cleanupChecker(t, h, "vtca", "vtcb")
	for _, n := range []string{"vtca", "vtcb"} {
		if replaced, err := AddChecker(h, n); err != nil || len(replaced) != 0 {
			t.Fatalf("AddChecker %s: %v, replaced %v", n, err, replaced)
		}
	}
	// The texts verify as systemd reads them (the program replaced by one
	// that is there).
	dir := t.TempDir()
	for name, text := range map[string]string{
		CheckerServiceUnit("vtca"): CheckerServiceText("vtca"), CheckerPathUnit("vtca"): CheckerPathText("vtca"),
		PolicyCheckServiceUnit: PolicyCheckServiceText(), PolicyCheckPathUnit: PolicyCheckWatchText(), PolicyCheckReqPathUnit: PolicyCheckReqPathText(),
	} {
		text = strings.ReplaceAll(text, ProgramPath, "/usr/bin/true")
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	vf := []string{"verify", filepath.Join(dir, CheckerServiceUnit("vtca")), filepath.Join(dir, CheckerPathUnit("vtca"))}
	for _, u := range policyCheckUnits {
		vf = append(vf, filepath.Join(dir, u))
	}
	// verify also loads the machine's other units and may warn about them
	// (CI's image has removed options in its own); only a line about these
	// units counts.
	out, err := exec.Command("systemd-analyze", vf...).CombinedOutput()
	if err != nil {
		t.Errorf("systemd-analyze verify: %v\n%s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, dir) || strings.Contains(l, "vettid-checker-") || strings.Contains(l, "polkitcheck") || strings.Contains(l, "policycheck") {
			t.Errorf("systemd-analyze verify warns about these units: %s", l)
		}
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
	// The shared units: loaded as written, the two path units enabled and
	// waiting, the service enabled for the boot and not running.
	for u, text := range map[string]string{PolicyCheckServiceUnit: PolicyCheckServiceText(), PolicyCheckPathUnit: PolicyCheckWatchText(), PolicyCheckReqPathUnit: PolicyCheckReqPathText()} {
		if got := show(t, u, "LoadState"); got != "loaded" {
			t.Errorf("%s: LoadState %s", u, got)
		}
		if cat := systemctl(t, "cat", "--", u); !strings.Contains(cat, text) {
			t.Errorf("systemctl cat of %s:\n%s", u, cat)
		}
		wantActive := "active"
		if u == PolicyCheckServiceUnit {
			wantActive = "inactive"
		}
		if a, e := show(t, u, "ActiveState"), show(t, u, "UnitFileState"); a != wantActive || e != "enabled" {
			t.Errorf("%s: %s, %s", u, a, e)
		}
	}
	if show(t, PolicyCheckServiceUnit, "Type") != "oneshot" || show(t, PolicyCheckServiceUnit, "RemainAfterExit") != "no" || show(t, PolicyCheckServiceUnit, "StartLimitIntervalUSec") != "0" {
		t.Error("the policy-check service: type or start limit")
	}
	for _, d := range []string{"/run/vettid-checker", "/run/vettid-policycheck", "/run/vettid-policycheck/tmp", "/run/vettid-policycheck/req", "/run/vettid-policycheck/quarantine"} {
		wantRootDir(t, d)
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
	if show(t, CheckerPathUnit("vtcb"), "ActiveState") != "active" {
		t.Error("the first uninstall stopped a unit that stays")
	}
	for _, u := range []string{PolicyCheckPathUnit, PolicyCheckReqPathUnit} {
		if show(t, u, "ActiveState") != "active" || show(t, u, "UnitFileState") != "enabled" {
			t.Errorf("the first uninstall stopped or disabled %s, which stays", u)
		}
		if _, err := os.Lstat(UnitDir + "/" + u); err != nil {
			t.Errorf("the first uninstall removed %s", u)
		}
	}
	for _, p := range []string{UnitDir + "/" + CheckerPathUnit("vtcb"), TmpfilesDir + "/" + CheckerTmpfiles("vtcb"),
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
		TmpfilesDir + "/" + CheckerSharedTmpfiles, TmpfilesDir + "/" + PolicyCheckTmpfiles,
		"/run/vettid-checker", "/run/vettid-policycheck", UnitDir + "/paths.target.wants/" + CheckerPathUnit("vtcb")} {
		gone(t, p)
	}
	for _, p := range sharedUnitPaths() {
		gone(t, p)
	}
	for _, u := range policyCheckUnits {
		if l, a := show(t, u, "LoadState"), show(t, u, "ActiveState"); l != "not-found" || a != "inactive" {
			t.Errorf("%s after the last uninstall: %s, %s", u, l, a)
		}
	}
}

// An add that fails partway (the folders, the enabling or the start) leaves
// files and perhaps a link; the remove after it takes every one of them,
// and the shared files with it.
func TestRootCheckerRemoveAfterAPartialAdd(t *testing.T) {
	h := rootCheckerTest(t, "vtcp")
	cleanupChecker(t, h, "vtcp")
	for _, failAt := range []string{"systemd-tmpfiles", "systemctl enable", "systemctl start", "systemctl enable -- vettid-agent-polkitcheck", "systemctl start -- vettid-agent-polkitcheck"} {
		inj := h
		inj.Run = func(name string, args ...string) error {
			if strings.HasPrefix(name+" "+strings.Join(args, " "), failAt) {
				return errors.New("injected")
			}
			return h.run(name, args...)
		}
		if _, err := AddChecker(inj, "vtcp"); err == nil || !strings.Contains(err.Error(), "injected") {
			t.Fatalf("%s: AddChecker: %v", failAt, err)
		}
		if _, err := os.Lstat(UnitDir + "/" + CheckerPathUnit("vtcp")); err != nil {
			t.Fatalf("%s: the partial add wrote no unit", failAt)
		}
		if err := RemoveChecker(h, "vtcp"); err != nil {
			t.Fatalf("%s: RemoveChecker: %v", failAt, err)
		}
		for _, p := range append(append(pairingPaths("vtcp"), sharedUnitPaths()...), "/run/vettid-checker", "/run/vettid-policycheck", TmpfilesDir+"/"+CheckerSharedTmpfiles, TmpfilesDir+"/"+PolicyCheckTmpfiles) {
			gone(t, p)
		}
		for _, u := range append([]string{CheckerServiceUnit("vtcp"), CheckerPathUnit("vtcp")}, policyCheckUnits...) {
			if got := show(t, u, "LoadState"); got != "not-found" {
				t.Errorf("%s: after the remove, %s: %s", failAt, u, got)
			}
			if got := show(t, u, "ActiveState"); got != "inactive" {
				t.Errorf("%s: %s is %s", failAt, u, got)
			}
		}
	}
}

// A remove of a pairing that was never added succeeds and does nothing: the
// other pairing and the shared files stay, and its units keep running.
func TestRootCheckerRemoveOfAPairingNeverAdded(t *testing.T) {
	h := rootCheckerTest(t, "vtcs", "vtct")
	cleanupChecker(t, h, "vtcs", "vtct")
	if _, err := AddChecker(h, "vtcs"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveChecker(h, "vtct"); err != nil {
		t.Fatalf("RemoveChecker of a pairing never added: %v", err)
	}
	for _, p := range pairingPaths("vtct") {
		gone(t, p)
	}
	for _, p := range append(pairingPaths("vtcs")[:3:3], "/run/vettid-checker/vtcs/req", "/run/vettid-policycheck/req", TmpfilesDir+"/"+CheckerSharedTmpfiles, TmpfilesDir+"/"+PolicyCheckTmpfiles, TmpfilesDir+"/"+CheckerTmpfiles("vtcs")) {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if show(t, CheckerPathUnit("vtcs"), "ActiveState") != "active" {
		t.Error("the other pairing's watch was stopped")
	}
	for _, u := range []string{CheckerServiceUnit("vtct"), CheckerPathUnit("vtct")} {
		if l := show(t, u, "LoadState"); l != "not-found" {
			t.Errorf("%s after the remove: %s", u, l)
		}
	}
}

// A remove after the path unit's file is gone while the unit still runs
// (the file deleted by hand and systemd told to reload: it keeps the
// running unit in memory): RemoveChecker stops it, the service that was
// never loaded counts as stopped, the enabling link and the other files are
// removed, and the shared files go with the last.
func TestRootCheckerRemoveAfterThePathUnitFileIsGone(t *testing.T) {
	h := rootCheckerTest(t, "vtcu")
	cleanupChecker(t, h, "vtcu")
	if _, err := AddChecker(h, "vtcu"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(UnitDir + "/" + CheckerPathUnit("vtcu")); err != nil {
		t.Fatal(err)
	}
	systemctl(t, "daemon-reload")
	l, a := show(t, CheckerPathUnit("vtcu"), "LoadState"), show(t, CheckerPathUnit("vtcu"), "ActiveState")
	t.Logf("the path unit with its file gone: LoadState=%s ActiveState=%s", l, a)
	if l != "not-found" || a != "active" {
		t.Fatalf("the path unit with its file gone: %s, %s; want not-found, active", l, a)
	}
	if _, err := os.Lstat(UnitDir + "/paths.target.wants/" + CheckerPathUnit("vtcu")); err != nil {
		t.Fatalf("the enabling link is not there to be removed: %v", err)
	}
	if err := RemoveChecker(h, "vtcu"); err != nil {
		t.Fatalf("RemoveChecker: %v", err)
	}
	for _, p := range append(append(pairingPaths("vtcu"), sharedUnitPaths()...), "/run/vettid-checker", "/run/vettid-policycheck", TmpfilesDir+"/"+CheckerSharedTmpfiles, TmpfilesDir+"/"+PolicyCheckTmpfiles) {
		gone(t, p)
	}
	for _, u := range append([]string{CheckerServiceUnit("vtcu"), CheckerPathUnit("vtcu")}, policyCheckUnits...) {
		if l, a := show(t, u, "LoadState"), show(t, u, "ActiveState"); l != "not-found" || a != "inactive" {
			t.Errorf("%s: %s, %s", u, l, a)
		}
	}
}
