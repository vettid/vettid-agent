//go:build linux

package install

// The real probes of `vettid-agent install` on Linux, each run on this
// computer and its result logged; nothing is refused and nothing is made
// (the noswap probe's mounts are in a namespace of their own and gone when
// it returns). Root only, with VETTID_TEST_LINUX_ROOT=1. With
// VETTID_TEST_LINUX_CI=1 as well (set by CI, on GitHub's Ubuntu runner) the
// verdicts that runner must meet are enforced, not only logged: a kernel of
// 5.14 or later, cgroup v2, systemd 252 or later, a private /dev/mqueue, a
// package manager, vm.memfd_noexec below 2, a noswap probe that can be made.
// What the runner may lack (polkit, a TPM 2.0) and what it may have (apport
// as the core handler) is logged only.

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/runhelper"
	"github.com/vettid/vettid-agent/internal/syscred"
)

func TestRootRealProbes(t *testing.T) {
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	strict := os.Getenv("VETTID_TEST_LINUX_CI") == "1"
	must := func(ok bool, format string, args ...any) {
		t.Helper()
		if !ok {
			if strict {
				t.Errorf(format, args...)
			} else {
				t.Logf("(not met) "+format, args...)
			}
		}
	}
	sys := RealLinux{}
	lk := &looker{sys: sys}
	rel, err := sys.KernelRelease()
	t.Logf("kernel: %q (err %v)", rel, err)
	must(err == nil && runhelper.KernelAtLeast(rel, 5, 14), "kernel %q is not 5.14 or later", rel)
	v2, err := sys.CgroupV2()
	t.Logf("cgroup v2: %v (err %v)", v2, err)
	must(err == nil && v2, "cgroup v2 not found")
	sd := systemdVersion(lk)
	n, _ := strconv.Atoi(sd)
	t.Logf("systemd: %s", sd)
	must(n >= 252, "systemd %s is not 252 or later", sd)
	pk, present := polkitVersion(lk)
	t.Logf("polkit: present %v, version %q", present, pk)
	pm := hasPackageManager(lk)
	t.Logf("package manager: %v", pm)
	must(pm, "no package manager found")
	v, ok := memfdNoexec(lk)
	t.Logf("vm.memfd_noexec: %d (read %v)", v, ok)
	must(ok && v >= 0 && v < 2, "vm.memfd_noexec is %d (read %v)", v, ok)
	cp, err := sys.ReadFile(corePatternFile)
	t.Logf("core_pattern: %q (err %v), refusal %q", strings.TrimRight(string(cp), "\n"), err, coreRefusal(sys))
	t.Logf("platform refusal: %q (look error %v)", platformRefusal(lk), lk.err)
	must(lk.err == nil, "a look failed: %v", lk.err)
	private, err := sys.PrivateMqueue()
	t.Logf("private /dev/mqueue: %v (err %v)", private, err)
	must(err == nil && private, "/dev/mqueue is not private (err %v)", err)
	before := mountsWith(t, "vettid-noswap")
	noswap, err := sys.NoSwap()
	t.Logf("noswap: %v (err %v)", noswap, err)
	must(err == nil, "the noswap probe failed: %v", err)
	if left, _ := filepath.Glob("/run/vettid-noswap*"); len(left) != 0 {
		t.Errorf("the noswap probe left %v", left)
	}
	if after := mountsWith(t, "vettid-noswap"); after != before {
		t.Errorf("the noswap probe left a mount: %d before, %d after", before, after)
	}
	if after := mountsWith(t, "vettid-probe"); after != 0 {
		t.Errorf("the noswap probe left %d mounts", after)
	}
	// The TPM: what systemd-creds says, and the verdict with and without
	// --no-tpm. A trial seal is tried only where the verdict needs one.
	raw, code, rerr := sys.Output("/usr/bin/systemd-creds", "has-tpm2")
	t.Logf("systemd-creds has-tpm2, raw: %q exit %d (err %v)", raw, code, rerr)
	kind, err := sys.HasTPM2()
	t.Logf("systemd-creds has-tpm2: kind %v (err %v)", kind, err)
	for _, noTPM := range []bool{false, true} {
		vd := syscred.DecideInstall(kind, noTPM, func() error { return sys.TrialSeal("probe-check") })
		t.Logf("tpm verdict, --no-tpm %v: mode %v, stop %q", noTPM, vd.Mode, vd.Stop)
	}
	// The whole check, with --yes, for the first ordinary account found,
	// with and without --no-tpm: whatever it answers is logged.
	db, err := readAccounts(sys)
	if err != nil {
		t.Fatal(err)
	}
	member := ""
	for _, u := range db.Users {
		if u.UID >= 1000 && u.UID < 65534 {
			member = u.Name
			break
		}
	}
	for _, extra := range [][]string{nil, {"--no-tpm"}} {
		var o, e bytes.Buffer
		args := append([]string{"--name", "probe-check", "--member", member, "--yes"}, extra...)
		plan, code := CheckLinux(args, sys, strings.NewReader(""), &o, &e)
		t.Logf("CheckLinux %v: plan %+v code %d\nstdout %q\nstderr %q", extra, plan, code, o.String(), e.String())
	}
}

// mountsWith counts the lines of /proc/self/mounts that name s.
func mountsWith(t *testing.T, s string) int {
	t.Helper()
	b, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), s)
}

// The noswap probe's namespace is its own: a mount made after Isolate is
// seen by the thread that made it and by no other thread of the process.
func TestRootNoSwapProbeIsolates(t *testing.T) {
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	dir := t.TempDir()
	type seen struct{ inside, outside int }
	ch := make(chan seen, 1)
	go func() {
		runtime.LockOSThread() // not unlocked: the thread ends with this goroutine
		ops := realSwapOps{}
		if err := ops.Isolate(); err != nil {
			t.Error(err)
			ch <- seen{}
			return
		}
		if err := ops.Mount("tmpfs", dir, "size=1M", 0); err != nil {
			t.Error(err)
			ch <- seen{}
			return
		}
		in, _ := os.ReadFile("/proc/thread-self/mounts")
		// the host's namespace is init's; /proc/self would be this thread's
		// own if the goroutine were on the main thread
		out, _ := os.ReadFile("/proc/1/mounts")
		ch <- seen{strings.Count(string(in), dir), strings.Count(string(out), dir)}
	}()
	x := <-ch
	if x.inside != 1 || x.outside != 0 {
		t.Errorf("the mount is seen %d times inside the probe's namespace and %d times outside", x.inside, x.outside)
	}
	if b, _ := os.ReadFile("/proc/1/mounts"); strings.Contains(string(b), dir) {
		t.Errorf("the mount is in the host's namespace")
	}
	// the real probe leaves the process's main thread in the host's
	// namespace
	if _, err := (RealLinux{}).NoSwap(); err != nil {
		t.Fatal(err)
	}
	self, _ := os.Readlink("/proc/self/ns/mnt")
	host, _ := os.Readlink("/proc/1/ns/mnt")
	if self == "" || self != host {
		t.Errorf("after the probe the main thread's mount namespace is %q, the host's %q", self, host)
	}
}
