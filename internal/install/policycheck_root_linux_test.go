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

func TestRootCheckerPolicyCheckEmptiesRequestsUnderItsUnit(t *testing.T) {
	h := rootCheckerTest(t, "vtcw")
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
	dropin := UnitDir + "/" + PolicyCheckServiceUnit + ".d"
	quarantined := "/run/vettid-policycheck/quarantine"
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
	prog := filepath.Join(rootProgramDir, "policycheck")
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

	// What the sandbox is given, as systemd reads it. (On systemd 255 this
	// unit leaves /run writable whatever ReadWritePaths= says, as the
	// helper's unit does with /run/lock, so the property is what can be
	// checked here, and the emptying below shows the pass works.)
	if got := show(t, PolicyCheckServiceUnit, "ReadWritePaths"); got != "/etc/vettid-agent /run/vettid-policycheck" {
		t.Errorf("ReadWritePaths=%q", got)
	}
	req := "/run/vettid-policycheck/req"
	hex := func(c string) string { return strings.Repeat(c, 32) }
	invocation := func() string { return show(t, PolicyCheckServiceUnit, "InvocationID") }
	pathsActive := func() bool {
		return show(t, PolicyCheckReqPathUnit, "ActiveState") == "active" && show(t, PolicyCheckPathUnit, "ActiveState") == "active"
	}
	idle := func() bool {
		return len(listDir(t, req)) == 0 && show(t, PolicyCheckServiceUnit, "ActiveState") == "inactive"
	}
	if invocation() != "" {
		t.Fatal("the service has run before any request")
	}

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
	waitFor(t, "the request is emptied by the service", 20*time.Second, func() bool { return invocation() != "" && idle() })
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
