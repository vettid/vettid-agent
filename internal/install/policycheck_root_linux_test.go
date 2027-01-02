//go:build linux

package install

// The shared policy-check oneshot under its real unit on a real systemd
// (AGENT-LINUX-CHECKER §3.6, §9 "The policy-check oneshot empties req/
// under its real unit, and its path unit stays active"). The program of the
// unit is this test binary, through a drop-in, since the installed program
// is not there; the units are the ones AddChecker wrote. Root only, with
// VETTID_TEST_LINUX_ROOT=1, and only where nothing of the checker is there.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/checker"
)

// The test's own files: a copy of the test binary where the unit's sandbox
// (ProtectHome=yes) can reach it, and the unit's drop-in folder.
const (
	rootProgramDir = "/usr/local/libexec/vettid-roottest-policycheck"
	agentEtcDir    = "/etc/vettid-agent"
)

// FS_IOC_GETFLAGS, FS_IOC_SETFLAGS and the immutable flag (linux/fs.h).
const (
	fsIocGetFlags = 0x80086601
	fsIocSetFlags = 0x40086602
	fsImmutableFl = 0x10
)

func setImmutable(t *testing.T, p string, on bool) error {
	t.Helper()
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	flags, err := unix.IoctlGetUint32(fd, fsIocGetFlags)
	if err != nil {
		return err
	}
	if on {
		flags |= fsImmutableFl
	} else {
		flags &^= fsImmutableFl
	}
	return unix.IoctlSetPointerInt(fd, fsIocSetFlags, int(flags))
}

// waitFor polls until f is true or the time is up.
func waitFor(t *testing.T, what string, within time.Duration, f func() bool) {
	t.Helper()
	for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("not within %v: %s", within, what)
}

func listDir(t *testing.T, d string) []string {
	t.Helper()
	ents, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// setupPolicyCheckRoot installs one pairing (so the shared units), points
// the service's program at a copy of this test binary through a drop-in,
// and registers the cleanup of all of it. It returns the host, the program's
// path and the drop-in folder.
func setupPolicyCheckRoot(t *testing.T) (h Host, prog, dropin string) {
	t.Helper()
	h = rootCheckerTest(t, "vtcw")
	if _, err := os.Lstat(rootProgramDir); err == nil {
		t.Skip(rootProgramDir + " is there: not a computer to change")
	}
	// /etc/vettid-agent is in the service's ReadWritePaths=, without "-": it
	// is the installer's, made before the first pairing. Made here, and
	// taken away, only if it was not there.
	madeEtc := false
	if _, err := os.Lstat(agentEtcDir); err != nil {
		if err := os.Mkdir(agentEtcDir, 0o755); err != nil {
			t.Fatal(err)
		}
		madeEtc = true
	}
	dropin = UnitDir + "/" + PolicyCheckServiceUnit + ".d"
	t.Cleanup(func() {
		// First: any entry with the immutable flag, in whichever folder a
		// failed test left it.
		filepath.WalkDir("/run/vettid-policycheck", func(p string, d os.DirEntry, err error) error {
			_ = setImmutable(t, p, false)
			return nil
		})
		_ = RemoveChecker(h, "vtcw")
		_ = os.RemoveAll(dropin)
		_ = os.RemoveAll(rootProgramDir)
		if madeEtc {
			_ = os.Remove(agentEtcDir)
		}
		_ = os.RemoveAll("/run/vettid-policycheck")
		_ = os.Remove("/run/vettid-checker")
		systemctl(t, "daemon-reload")
	})
	if err := os.Mkdir(rootProgramDir, 0o755); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	prog = filepath.Join(rootProgramDir, "policycheck")
	if err := os.WriteFile(prog, bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := AddChecker(h, "vtcw"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dropin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropin+"/test.conf", []byte("[Service]\nExecStart=\nExecStart="+prog+" policycheck\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	systemctl(t, "daemon-reload")
	if got := show(t, PolicyCheckServiceUnit, "ExecStart"); !strings.Contains(got, prog+" policycheck") {
		t.Fatalf("the drop-in is not read: %s", got)
	}
	return h, prog, dropin
}

func TestRootCheckerPolicyCheckEmptiesRequestsUnderItsUnit(t *testing.T) {
	h, _, dropin := setupPolicyCheckRoot(t)
	quarantined := "/run/vettid-policycheck/quarantine"

	// What the sandbox is given, as systemd reads it; what it does is
	// TestRootCheckerPolicyCheckSandboxUnderRun's.
	if got := show(t, PolicyCheckServiceUnit, "ReadWritePaths"); got != "/etc/vettid-agent /run/vettid-policycheck /var/lib/vettid-policycheck -/var/lib/rpm -/usr/lib/sysimage/rpm" {
		t.Errorf("ReadWritePaths=%q", got)
	}
	req := "/run/vettid-policycheck/req"
	hex := func(c string) string { return strings.Repeat(c, 32) }
	invocation := func() string { return show(t, PolicyCheckServiceUnit, "InvocationID") }
	pathsActive := func() bool {
		for _, u := range policyCheckUnits[1:] {
			if u != PolicyCheckTimerUnit && show(t, u, "ActiveState") != "active" {
				return false
			}
		}
		return true
	}
	idle := func() bool {
		return len(listDir(t, req)) == 0 && show(t, PolicyCheckServiceUnit, "ActiveState") == "inactive"
	}
	// install starts one pass itself (§3.6) when it adds the units; its
	// program here is the real path, which is not there, so it ends failed:
	// what is waited for is a start after it.
	waitFor(t, "the pass install started is over", 20*time.Second, func() bool {
		st := show(t, PolicyCheckServiceUnit, "ActiveState")
		return st == "inactive" || st == "failed"
	})
	started := invocation()

	// A request, as the helper writes it (§3.1): to tmp/, renamed into
	// req/. The path unit starts the oneshot, which empties req/.
	write := func(id string) {
		t.Helper()
		tmp := "/run/vettid-policycheck/tmp/req-" + id
		if err := os.WriteFile(tmp, checker.RequestBody(id), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(req, id)); err != nil {
			t.Fatal(err)
		}
	}
	write(hex("a"))
	waitFor(t, "the request is emptied by the service", 20*time.Second, func() bool { return invocation() != started && idle() })
	first := invocation()
	if show(t, PolicyCheckServiceUnit, "Result") != "success" || show(t, PolicyCheckServiceUnit, "ExecMainStatus") != "0" {
		t.Errorf("the service: result %s, status %s", show(t, PolicyCheckServiceUnit, "Result"), show(t, PolicyCheckServiceUnit, "ExecMainStatus"))
	}
	if !pathsActive() {
		t.Error("a path unit is not active after the pass")
	}

	// Bad entries of every kind, and one that can't be removed (a folder
	// with an immutable file: unlinking it fails, the folder's own rename
	// does not). All leave req/ empty, and the next request is served too.
	if err := os.WriteFile(filepath.Join(req, hex("1")), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(req, "not-an-id"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(req, hex("2")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(req, hex("3"))); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(req, hex("4"), "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Staged under tmp/, so no pass sees it before the file is immutable;
	// moved into req/ last.
	staged := "/run/vettid-policycheck/tmp/" + hex("5")
	if err := os.Mkdir(staged, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged+"/f", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setImmutable(t, staged+"/f", true); err != nil {
		t.Fatalf("the immutable flag on a file in /run: %v", err)
	}
	if err := os.Rename(staged, filepath.Join(req, hex("5"))); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the bad entries are removed or quarantined", 20*time.Second, func() bool { return idle() })
	if q := listDir(t, quarantined); len(q) != 1 {
		t.Errorf("quarantine: %v", q)
	}
	if invocation() == first {
		t.Error("the bad entries started no pass")
	}
	if !pathsActive() {
		t.Error("a path unit is not active after the bad entries")
	}
	if b, err := os.ReadFile("/etc/passwd"); err != nil || len(b) == 0 {
		t.Error("/etc/passwd")
	}
	second := invocation()
	write(hex("b"))
	waitFor(t, "a request after the bad entries is served", 20*time.Second, func() bool { return invocation() != second && idle() })
	if show(t, PolicyCheckServiceUnit, "Result") != "success" || !pathsActive() {
		t.Error("the units after the last request")
	}

	// Uninstall with the last pairing: the units, their links and the
	// folders go (the quarantined entry's flag is cleared first).
	filepath.WalkDir(quarantined, func(p string, d os.DirEntry, err error) error {
		_ = setImmutable(t, p, false)
		return nil
	})
	if err := os.RemoveAll(dropin); err != nil {
		t.Fatal(err)
	}
	if err := RemoveChecker(h, "vtcw"); err != nil {
		t.Fatal(err)
	}
	for _, p := range append(append(pairingPaths("vtcw"), sharedUnitPaths()...), "/run/vettid-policycheck", "/run/vettid-checker") {
		gone(t, p)
	}
	for _, u := range policyCheckUnits {
		if l, a := show(t, u, "LoadState"), show(t, u, "ActiveState"); l != "not-found" || a != "inactive" {
			t.Errorf("%s after the uninstall: %s, %s", u, l, a)
		}
	}
}

// The service's sandbox, from inside the real unit: all of /run is read
// only to it, but its own folder and /etc/vettid-agent are writable. The
// program is this test binary in probe mode (TestMain), started by systemd
// through the drop-in, so what it finds is what the service finds. Both
// systemd 255 (Ubuntu 24.04) and 259 (CI) are meant to pass it: on 255
// ProtectKernelTunables=yes leaves /run writable under ProtectSystem=strict
// unless ReadOnlyPaths=/run says otherwise.
func TestRootCheckerPolicyCheckSandboxUnderRun(t *testing.T) {
	// rootCheckerTest skips too, but the folders below are made before it runs.
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	// polkit's own folder is made, if it is not there, so that a write
	// under it is a real test, and taken away if the test made it. Made
	// before the units are installed and taken away after they are gone
	// (cleanups run last in, first out): the policy-check path unit watches
	// these folders and would start the service for each change.
	for _, d := range []string{"/run/polkit-1", "/run/polkit-1/rules.d"} {
		if _, err := os.Lstat(d); err != nil {
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
			d := d
			t.Cleanup(func() { _ = os.Remove(d) })
		}
	}
	_, prog, dropin := setupPolicyCheckRoot(t)
	if err := os.WriteFile(dropin+"/test.conf", []byte("[Service]\nExecStart=\nExecStart="+prog+" policycheck-probe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	systemctl(t, "daemon-reload")
	out, err := exec.Command("systemctl", "start", "--", PolicyCheckServiceUnit).CombinedOutput()
	// The oneshot's last lines may still be on their way to the journal.
	_ = exec.Command("journalctl", "--sync").Run()
	// Only this start's lines: the journal keeps those of earlier runs.
	logs, _ := exec.Command("journalctl", "_SYSTEMD_INVOCATION_ID="+show(t, PolicyCheckServiceUnit, "InvocationID"), "--no-pager", "-o", "cat").CombinedOutput()
	t.Logf("the probe's output:\n%s", logs)
	if err != nil {
		t.Fatalf("the probe failed under the unit: %v\n%s", err, out)
	}
	if show(t, PolicyCheckServiceUnit, "Result") != "success" {
		t.Errorf("Result=%s", show(t, PolicyCheckServiceUnit, "Result"))
	}
	// Each of the probe's checks must have been made (its line is in the
	// journal), so a probe that silently did less fails here.
	for _, want := range []string{"ro /run/systemd", "ro /run/polkit-1/rules.d", "ro /run/lock", "ro /run", "rw /run/vettid-policycheck", "rw /etc/vettid-agent", "rw /var/lib/vettid-policycheck"} {
		if !strings.Contains(string(logs), "probe: "+want+" ok") {
			t.Errorf("no %q in the probe's output", want)
		}
	}
	// What the unit sees of /run/systemd: the empty tmpfs with the userdb
	// folder it reads, and nothing of systemd's private or Manager sockets
	// (systemd 257 adds an empty "incoming" mount point).
	var sysNames, dbNames string
	for _, l := range strings.Split(string(logs), "\n") {
		if v, ok := strings.CutPrefix(l, "probe: systemd names="); ok {
			sysNames = v
		}
		if v, ok := strings.CutPrefix(l, "probe: userdb names="); ok {
			dbNames = v
		}
	}
	for _, n := range strings.Split(sysNames, ",") {
		if n != "" && n != "userdb" && n != "incoming" {
			t.Errorf("/run/systemd in the policy check's view holds %q (all: %s)", n, sysNames)
		}
	}
	if _, err := os.Lstat("/run/systemd/userdb"); err == nil && (!strings.Contains(sysNames, "userdb") || !strings.Contains(dbNames, "io.systemd.DynamicUser")) {
		t.Errorf("the policy check does not see the userdb folder: %q, %q", sysNames, dbNames)
	}
}

// The per-pairing checker's unit, from inside it: all of /run outside its
// own folder is read only to it too. Same probe, started through a drop-in.
func TestRootCheckerCheckerUnitSandboxUnderRun(t *testing.T) {
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	for _, d := range []string{"/run/polkit-1", "/run/polkit-1/rules.d"} {
		if _, err := os.Lstat(d); err != nil {
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
			d := d
			t.Cleanup(func() { _ = os.Remove(d) })
		}
	}
	_, prog, _ := setupPolicyCheckRoot(t)
	dropin := UnitDir + "/" + CheckerServiceUnit("vtcw") + ".d"
	t.Cleanup(func() { _ = os.RemoveAll(dropin) })
	if err := os.Mkdir(dropin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropin+"/test.conf", []byte("[Service]\nExecStart=\nExecStart="+prog+" checker-probe vtcw\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	systemctl(t, "daemon-reload")
	out, err := exec.Command("systemctl", "start", "--", CheckerServiceUnit("vtcw")).CombinedOutput()
	_ = exec.Command("journalctl", "--sync").Run()
	logs, _ := exec.Command("journalctl", "_SYSTEMD_INVOCATION_ID="+show(t, CheckerServiceUnit("vtcw"), "InvocationID"), "--no-pager", "-o", "cat").CombinedOutput()
	t.Logf("the probe's output:\n%s", logs)
	if err != nil {
		t.Fatalf("the probe failed under the unit: %v\n%s", err, out)
	}
	for _, want := range []string{"ro /run/systemd", "ro /run/polkit-1/rules.d", "ro /run/lock", "ro /run", "rw /run/vettid-checker/vtcw"} {
		if !strings.Contains(string(logs), "probe: "+want+" ok") {
			t.Errorf("no %q in the probe's output", want)
		}
	}
}
