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
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runhelper"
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
// With them go the instances of the watch template, one for each watched
// path.
var policyCheckUnits = func() []string {
	w, err := PolicyCheckWatchUnits()
	if err != nil {
		panic(err)
	}
	return append([]string{PolicyCheckServiceUnit, PolicyCheckReqPathUnit, PolicyCheckTimerUnit}, w...)
}()

// sharedUnitPaths are the places the shared units leave files: each unit's
// file, its enabling link and a drop-in folder.
func sharedUnitPaths() []string {
	var out []string
	for _, u := range policyCheckUnits {
		wants := "paths.target.wants/"
		switch u {
		case PolicyCheckServiceUnit:
			wants = "multi-user.target.wants/" // it has no [Install]: no link is made, and none may be left
		case PolicyCheckTimerUnit:
			wants = "timers.target.wants/"
		}
		out = append(out, UnitDir+"/"+u, UnitDir+"/"+wants+u, UnitDir+"/"+u+".d")
	}
	// the template's file, and the single unit of earlier builds
	out = append(out, UnitDir+"/"+PolicyCheckWatchTemplate, UnitDir+"/"+PolicyCheckWatchTemplate+".d", UnitDir+"/"+PolicyCheckPathUnit, UnitDir+"/paths.target.wants/"+PolicyCheckPathUnit)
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
	paths := []string{"/run/vettid-checker", "/run/vettid-policycheck", PolicyCheckStateDir, TmpfilesDir + "/" + CheckerSharedTmpfiles, TmpfilesDir + "/" + PolicyCheckTmpfiles}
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
		PolicyCheckServiceUnit: PolicyCheckServiceText(), PolicyCheckReqPathUnit: PolicyCheckReqPathText(), PolicyCheckTimerUnit: PolicyCheckTimerText(),
		// the template's text, in a file of one instance's name
		policyCheckUnits[3]: PolicyCheckWatchText(),
	} {
		text = strings.ReplaceAll(text, ProgramPath, "/usr/bin/true")
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	vf := []string{"verify", filepath.Join(dir, CheckerServiceUnit("vtca")), filepath.Join(dir, CheckerPathUnit("vtca"))}
	for _, u := range policyCheckUnits[:4] {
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
		if strings.Contains(l, dir) || strings.Contains(l, "vettid-checker-") || strings.Contains(l, "policycheck") {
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
	// waiting, the timer enabled for the boot and not started, the service
	// with no [Install] ("static") and not running (install's own pass has
	// run, and ended, or failed with the program not there).
	shared := map[string]string{PolicyCheckServiceUnit: PolicyCheckServiceText(), PolicyCheckReqPathUnit: PolicyCheckReqPathText(), PolicyCheckTimerUnit: PolicyCheckTimerText()}
	for _, u := range policyCheckUnits[3:] {
		shared[u] = PolicyCheckWatchText() // each instance is the template
	}
	for u, text := range shared {
		if got := show(t, u, "LoadState"); got != "loaded" {
			t.Errorf("%s: LoadState %s", u, got)
		}
		if cat := systemctl(t, "cat", "--", u); !strings.Contains(cat, text) {
			t.Errorf("systemctl cat of %s:\n%s", u, cat)
		}
		wantActive, wantFile := "active", "enabled"
		switch u {
		case PolicyCheckServiceUnit:
			wantActive, wantFile = "inactive", "static"
		case PolicyCheckTimerUnit:
			wantActive = "active" // started by install, for the daily repeat
		}
		a, e := show(t, u, "ActiveState"), show(t, u, "UnitFileState")
		if u == PolicyCheckServiceUnit && a == "failed" {
			a = "inactive" // the pass install started, with a program that is not there
		}
		if a != wantActive || e != wantFile {
			t.Errorf("%s: %s, %s", u, a, e)
		}
	}
	if show(t, PolicyCheckServiceUnit, "Type") != "oneshot" || show(t, PolicyCheckServiceUnit, "RemainAfterExit") != "no" || show(t, PolicyCheckServiceUnit, "StartLimitIntervalUSec") != "0" {
		t.Error("the policy-check service: type or start limit")
	}
	for _, d := range []string{"/run/vettid-checker", "/run/vettid-policycheck", "/run/vettid-policycheck/tmp", "/run/vettid-policycheck/req", "/run/vettid-policycheck/quarantine", PolicyCheckStateDir} {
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
	for _, u := range policyCheckUnits[1:] {
		if show(t, u, "ActiveState") != "active" || show(t, u, "UnitFileState") != "enabled" {
			t.Errorf("the first uninstall stopped or disabled %s, which stays", u)
		}
	}
	for _, f := range []string{PolicyCheckReqPathUnit, PolicyCheckTimerUnit, PolicyCheckWatchTemplate} {
		if _, err := os.Lstat(UnitDir + "/" + f); err != nil {
			t.Errorf("the first uninstall removed %s", f)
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
		"/run/vettid-checker", "/run/vettid-policycheck", PolicyCheckStateDir, UnitDir + "/paths.target.wants/" + CheckerPathUnit("vtcb")} {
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
	for _, failAt := range []string{"systemd-tmpfiles", "systemctl enable", "systemctl start", "systemctl enable -- vettid-policycheck", "systemctl start -- vettid-policycheck", "systemctl start --no-block", "systemctl start -- vettid-policycheck.timer"} {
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

// The helper's lists on a real systemd (AGENT-LINUX-CHECKER §8, "install
// writes the lists" and "The file as built"): the real sockets under
// /run/systemd judged, varlink.json written and read by the helper's own
// reader (runhelper.ReadVarlinkFile), and the unit's
// BindReadOnlyPaths= as systemd loads it holding every kept socket and no
// hidden one (the tmpfs over /run/systemd has what is bound back, nothing
// else).
func TestRootCheckerHelperListsOnRealSystemd(t *testing.T) {
	h := rootCheckerTest(t)
	const n = "vtlsa"
	cfg := channel.ConfigDir(n)
	unit := filepath.Join(UnitDir, RunHelperServiceUnit(n))
	for _, p := range []string{cfg, unit} {
		if _, err := os.Lstat(p); err == nil {
			t.Skip(p + " is there: not a computer to change")
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: %v", p, err)
		}
	}
	// systemd itself must not know the unit (loaded from /run or /usr/lib,
	// or running), so the cleanup can't take away one that was there.
	if ls, as := show(t, RunHelperServiceUnit(n), "LoadState"), show(t, RunHelperServiceUnit(n), "ActiveState"); ls != "not-found" || as != "inactive" {
		t.Skipf("%s is known to systemd (%s, %s): not a computer to change", RunHelperServiceUnit(n), ls, as)
	}
	_, baseErr := os.Lstat(filepath.Dir(cfg))
	if baseErr != nil && !errors.Is(baseErr, fs.ErrNotExist) {
		t.Fatalf("%s: %v", filepath.Dir(cfg), baseErr)
	}
	if err := os.MkdirAll(cfg, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(cfg)
		if baseErr != nil {
			_ = os.Remove(filepath.Dir(cfg))
		}
		_ = os.Remove(unit)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	})
	// Two sockets of ours are added to the machine's judged ones, so that both
	// lists have an entry that is known: one hidden and one kept.
	const fake = "/run/systemd/resolve/vt-lists-test.sock"
	const keep = "/run/systemd/resolve/vt-lists-keep.sock"
	real := func() (runhelper.VarlinkFile, error) {
		f, err := runhelper.JudgeVarlink(runhelper.VarlinkSystemd, nil, time.Second)
		if err != nil {
			return f, err
		}
		f.Hidden = append(f.Hidden, runhelper.VarlinkHidden{Path: fake, Reason: runhelper.VarlinkReasonNoAnswer})
		slices.SortFunc(f.Hidden, func(a, b runhelper.VarlinkHidden) int { return strings.Compare(a.Path, b.Path) })
		f.Kept = append(f.Kept, runhelper.VarlinkKept{Path: keep, Interfaces: []string{"io.systemd.Resolve", "org.varlink.service"}})
		slices.SortFunc(f.Kept, func(a, b runhelper.VarlinkKept) int { return strings.Compare(a.Path, b.Path) })
		return f, nil
	}
	if _, err := WriteHelperLists(h, n, HelperOptions{}, real); err != nil {
		t.Fatalf("WriteHelperLists: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(cfg, runhelper.VarlinkFileName))
	if err != nil {
		t.Fatal(err)
	}
	f, err := runhelper.ParseVarlinkFile(b)
	if err != nil {
		t.Fatalf("the helper refuses the file: %v", err)
	}
	// And the helper's real reader, with its folder checks, takes it.
	if rf, rst := runhelper.ReadVarlinkFile(n); rst != runhelper.VarlinkValid || !slices.Equal(rf.Hidden, f.Hidden) || len(rf.Kept) != len(f.Kept) {
		t.Fatalf("the helper's reader: state %v, %d hidden of %d, %d kept of %d", rst, len(rf.Hidden), len(f.Hidden), len(rf.Kept), len(f.Kept))
	}
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(cfg, runhelper.VarlinkFileName), &st); err != nil || st.Uid != 0 || st.Mode&0o7777 != 0o644 {
		t.Errorf("varlink.json: %v mode %o owner %d", err, st.Mode, st.Uid)
	}
	// systemd loaded the unit with the bus's folder made inaccessible and
	// nothing else (no home was given; systemd's private socket and the hidden
	// sockets are not in the list: the tmpfs over /run/systemd has none).
	got := strings.Fields(show(t, RunHelperServiceUnit(n), "InaccessiblePaths"))
	if !slices.Contains(f.Hidden, runhelper.VarlinkHidden{Path: fake, Reason: runhelper.VarlinkReasonNoAnswer}) {
		t.Errorf("the fake socket is not on the file's hidden list")
	}
	binds := show(t, RunHelperServiceUnit(n), "BindReadOnlyPaths")
	if !strings.Contains(binds, keep) || strings.Contains(binds, fake) {
		t.Errorf("systemd's BindReadOnlyPaths=%q: the kept socket must be in it, the hidden one not", binds)
	}
	if tf := show(t, RunHelperServiceUnit(n), "TemporaryFileSystem"); !strings.Contains(tf, "/run/systemd:ro") {
		t.Errorf("systemd's TemporaryFileSystem=%q has no /run/systemd:ro", tf)
	}
	if rd := show(t, RunHelperServiceUnit(n), "RuntimeDirectory"); rd != "vettid-runhelper-"+n+"-copy vettid-runhelper-"+n+"-view" {
		t.Errorf("systemd's RuntimeDirectory=%q: the view and the copy folder", rd)
	}
	if rm := show(t, RunHelperServiceUnit(n), "RuntimeDirectoryMode"); rm != "0700" {
		t.Errorf("systemd's RuntimeDirectoryMode=%q", rm)
	}
	var gotSet []string
	for _, p := range got {
		gotSet = append(gotSet, strings.TrimPrefix(p, "-"))
	}
	if !slices.Equal(gotSet, []string{"/run/dbus"}) {
		t.Errorf("systemd's InaccessiblePaths=\n%v\nwant /run/dbus", gotSet)
	}
	// The text verifies as systemd reads it (the program replaced by one that
	// is there, and the socket unit beside it); only lines about our units
	// count (CI's image warns about its own).
	dir := t.TempDir()
	text, _ := os.ReadFile(unit)
	files := map[string]string{
		RunHelperServiceUnit(n): strings.ReplaceAll(string(text), ProgramPath, "/usr/bin/true"),
		RunHelperSocketUnit(n):  RunHelperSocketText(n),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// As in C4's test, verify must itself succeed: a failure to run, or a
	// nonzero exit, counts even with no line about our units.
	out, err := exec.Command("systemd-analyze", "verify", filepath.Join(dir, RunHelperServiceUnit(n)), filepath.Join(dir, RunHelperSocketUnit(n))).CombinedOutput()
	if err != nil {
		t.Errorf("systemd-analyze verify: %v\n%s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, dir) || strings.Contains(l, "vettid-runhelper-"+n) {
			t.Errorf("systemd-analyze verify warns about these units: %s", l)
		}
	}
	// An upgrade rewrites both from a new judging.
	if _, err := WriteHelperLists(h, n, HelperOptions{}, func() (runhelper.VarlinkFile, error) { return runhelper.VarlinkFile{V: 1}, nil }); err != nil {
		t.Fatalf("the upgrade: %v", err)
	}
	if got := show(t, RunHelperServiceUnit(n), "BindReadOnlyPaths"); strings.Contains(got, keep) {
		t.Errorf("the upgrade left %s: %v", keep, got)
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
