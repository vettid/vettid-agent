//go:build linux

package install

// The real probes of `vettid-agent install` on Linux, each run on this
// computer and its result logged; nothing is refused and nothing is made
// (the noswap probe's folder and mount are gone when it returns). Root
// only, with VETTID_TEST_LINUX_ROOT=1.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/runhelper"
	"github.com/vettid/vettid-agent/internal/syscred"
)

func TestRootRealProbes(t *testing.T) {
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	sys := RealLinux{}
	rel, err := sys.KernelRelease()
	t.Logf("kernel: %q (err %v)", rel, err)
	t.Logf("kernel at least 5.14: %v", runhelper.KernelAtLeast(rel, 5, 14))
	v2, err := sys.CgroupV2()
	t.Logf("cgroup v2: %v (err %v)", v2, err)
	t.Logf("systemd: %s", systemdVersion(sys))
	pk, present := polkitVersion(sys)
	t.Logf("polkit: present %v, version %q", present, pk)
	t.Logf("package manager: %v", hasPackageManager(sys))
	v, ok := memfdNoexec(sys)
	t.Logf("vm.memfd_noexec: %d (read %v)", v, ok)
	cp, err := sys.ReadFile(corePatternFile)
	t.Logf("core_pattern: %q (err %v), refusal %q", strings.TrimRight(string(cp), "\n"), err, coreRefusal(sys))
	t.Logf("platform refusal: %q", platformRefusal(sys))
	private, err := sys.PrivateMqueue()
	t.Logf("private /dev/mqueue: %v (err %v)", private, err)
	before := mountsWith(t, "vettid-noswap")
	noswap, err := sys.NoSwap()
	t.Logf("noswap: %v (err %v)", noswap, err)
	if left, _ := filepath.Glob("/run/vettid-noswap-*"); len(left) != 0 {
		t.Errorf("the noswap probe left %v", left)
	}
	if after := mountsWith(t, "vettid-noswap"); after != before {
		t.Errorf("the noswap probe left a mount: %d before, %d after", before, after)
	}
	for _, p := range creds() {
		out, code, err := sys.Output(p, "has-tpm2")
		t.Logf("systemd-creds has-tpm2: %q code %d err %v, kind %v", out, code, err, syscred.ClassifyHasTPM2(out, code))
	}
	hostKey, text := tpmRefusal(sys, "probe-check", false)
	t.Logf("tpm check without --no-tpm: host key %v, refusal %q", hostKey, text)
	hostKey, text = tpmRefusal(sys, "probe-check", true)
	t.Logf("tpm check with --no-tpm: host key %v, refusal %q", hostKey, text)
	// The whole check, with --yes, for root as the member: whatever it
	// answers is logged.
	var o, e bytes.Buffer
	plan, code := CheckLinux([]string{"--name", "probe-check", "--member", "root", "--yes"}, sys, strings.NewReader(""), &o, &e)
	t.Logf("CheckLinux: plan %v code %d\nstdout %q\nstderr %q", plan, code, o.String(), e.String())
}

func creds() []string {
	var ps []string
	for _, p := range credsPaths {
		if (RealLinux{}).Exists(p) {
			ps = append(ps, p)
			break
		}
	}
	return ps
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
