//go:build linux

package install

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
)

// fakeSys is a computer the checks look at: a good Ubuntu-like one until a
// test changes it.
type fakeSys struct {
	euid      int
	files     map[string]string // readable files
	exist     map[string]bool   // other paths that are there
	readErr   map[string]error
	kernel    string
	kernelErr error
	cgroup    bool
	cgroupErr error
	out       map[string]string // "prog arg arg" -> stdout
	outErr    map[string]error
	outCode   map[string]int
	seal      error
	sealed    int
	mq        bool
	mqErr     error
	noswap    bool
	noswapErr error
	ran       []string
}

const goodPasswd = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
const goodGroup = "root:x:0:\nalice:x:1000:\n"

func goodSys() *fakeSys {
	return &fakeSys{
		files: map[string]string{
			"/etc/passwd":                   goodPasswd,
			"/etc/group":                    goodGroup,
			"/proc/sys/kernel/core_pattern": "core\n",
			"/proc/sys/vm/memfd_noexec":     "0\n",
		},
		exist: map[string]bool{
			"/usr/bin/systemctl": true, "/usr/bin/pkaction": true, "/usr/bin/systemd-creds": true,
			"/usr/bin/dpkg": true, "/var/lib/dpkg/status": true,
		},
		kernel: "6.8.0-41-generic", cgroup: true, mq: true, noswap: true,
		out: map[string]string{
			"/usr/bin/systemctl --version":    "systemd 255 (255.4-1ubuntu8)\n+PAM +AUDIT\n",
			"/usr/bin/pkaction --version":     "pkaction version 124\n",
			"/usr/bin/systemd-creds has-tpm2": "yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n+tcti\n",
		},
	}
}

func (f *fakeSys) Euid() int { return f.euid }
func (f *fakeSys) ReadFile(p string) ([]byte, error) {
	if e := f.readErr[p]; e != nil {
		return nil, e
	}
	if s, ok := f.files[p]; ok {
		return []byte(s), nil
	}
	return nil, errors.New("no such file")
}
func (f *fakeSys) Exists(p string) bool {
	_, ok := f.files[p]
	return ok || f.exist[p]
}
func (f *fakeSys) KernelRelease() (string, error) { return f.kernel, f.kernelErr }
func (f *fakeSys) CgroupV2() (bool, error)        { return f.cgroup, f.cgroupErr }
func (f *fakeSys) Output(prog string, args ...string) (string, int, error) {
	k := strings.Join(append([]string{prog}, args...), " ")
	f.ran = append(f.ran, k)
	if e := f.outErr[k]; e != nil {
		return "", -1, e
	}
	return f.out[k], f.outCode[k], nil
}
func (f *fakeSys) TrialSeal() error             { f.sealed++; return f.seal }
func (f *fakeSys) PrivateMqueue() (bool, error) { return f.mq, f.mqErr }
func (f *fakeSys) NoSwap() (bool, error)        { return f.noswap, f.noswapErr }

func (f *fakeSys) set(p, s string) *fakeSys { f.files[p] = s; return f }

// run calls CheckLinux and returns what it wrote.
func check(f *fakeSys, stdin string, args ...string) (plan *LinuxPlan, code int, stdout, stderr string) {
	var o, e bytes.Buffer
	plan, code = CheckLinux(args, f, strings.NewReader(stdin), &o, &e)
	return plan, code, o.String(), e.String()
}

var base = []string{"--name", "work", "--member", "alice", "--yes"}

func platformText(what string) string {
	return "vettid-agent install: This computer can't run the connector in its own account: it needs " + what + ". Nothing was installed.\n"
}

const apportText = "vettid-agent install: Ubuntu's crash reporter (apport) is on. It saves a crashed program's memory as an administrator, outside the connector's protection, so a program run with a secret could leave the secret there. Turn it off by running, in a terminal: sudo systemctl disable --now apport (Ubuntu then no longer reports crashes to you or sends crash reports), and run this again. Nothing was installed.\n"

func handlerText(name string) string {
	return "vettid-agent install: This computer hands the memory of crashed programs to " + name + ", which the connector doesn't know, so a program run with a secret could leave the secret where the connector can't protect it. Nothing was installed.\n"
}

const mqueueWhat = "a systemd that gives each service its own message queues (/dev/mqueue); this one (%s) doesn't, so a program run with a secret could leave a message other programs read"

func TestGoodComputerPasses(t *testing.T) {
	plan, code, out, errs := check(goodSys(), "", base...)
	if plan == nil || code != 0 || errs != "" {
		t.Fatalf("plan %v code %d stderr %q", plan, code, errs)
	}
	if plan.MemberUID != 1000 || !plan.NoSwap || plan.HostKey || plan.Options.Name != "work" || plan.Options.Member != "alice" {
		t.Errorf("plan %+v", plan)
	}
	if want := "The connector for pairing work will be installed for the account alice (uid 1000).\n"; out != want {
		t.Errorf("stdout %q", out)
	}
}

func TestRefusals(t *testing.T) {
	type tc struct {
		name string
		edit func(f *fakeSys)
		args []string
		code int
		want string
	}
	dirty := func(f *fakeSys, p, s string) { f.files[p] = s }
	cases := []tc{
		{"not root", func(f *fakeSys) { f.euid = 1000 }, base, 1, "vettid-agent install: Run this as an administrator (with sudo).\n"},
		{"bad name", nil, []string{"--name", "Work", "--member", "alice", "--yes"}, 2,
			`vettid-agent install: "Work" is not a pairing's name: use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit, and not a Windows device name.` + "\n"},
		{"device name", nil, []string{"--name", "con", "--member", "alice", "--yes"}, 2,
			`vettid-agent install: "con" is not a pairing's name: use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit, and not a Windows device name.` + "\n"},
		{"installed", func(f *fakeSys) { f.exist["/etc/vettid-agent/work"] = true }, base, 1,
			"vettid-agent install: A connector of this name is already installed on this computer (/etc/vettid-agent/work). Choose another name, or remove that one first. Nothing was installed.\n"},
		{"connector user taken", func(f *fakeSys) {
			dirty(f, "/etc/passwd", goodPasswd+channel.ConnectorUser("work")+":x:990:990::/nonexistent:/usr/sbin/nologin\n")
		}, base, 1, "vettid-agent install: The user or group " + channel.ConnectorUser("work") + " already exists on this computer, and the connector would make an account of that name for the pairing work. Choose another name. Nothing was installed.\n"},
		{"runner 1 taken", func(f *fakeSys) {
			dirty(f, "/etc/passwd", goodPasswd+channel.RunnerUser("work", 1)+":x:991:991::/nonexistent:/usr/sbin/nologin\n")
		}, base, 1, "vettid-agent install: The user or group " + channel.RunnerUser("work", 1) + " already exists on this computer, and the connector would make an account of that name for the pairing work. Choose another name. Nothing was installed.\n"},
		{"runner 2 group taken", func(f *fakeSys) {
			dirty(f, "/etc/group", goodGroup+channel.RunnerUser("work", 2)+":x:992:\n")
		}, base, 1, "vettid-agent install: The user or group " + channel.RunnerUser("work", 2) + " already exists on this computer, and the connector would make an account of that name for the pairing work. Choose another name. Nothing was installed.\n"},
		{"member group taken", func(f *fakeSys) {
			dirty(f, "/etc/group", goodGroup+channel.MemberGroup("work")+":x:993:\n")
		}, base, 1, "vettid-agent install: The user or group " + channel.MemberGroup("work") + " already exists on this computer, and the connector would make an account of that name for the pairing work. Choose another name. Nothing was installed.\n"},
		{"member not local", nil, []string{"--name", "work", "--member", "bob", "--yes"}, 1,
			"vettid-agent install: bob isn't a local account (it isn't in /etc/passwd), and the connector works only with local accounts. Nothing was installed.\n"},
		{"passwd unreadable", func(f *fakeSys) { delete(f.files, "/etc/passwd") }, base, 1,
			"vettid-agent install: The connector could not read the accounts of this computer (no such file), so it can't check the member. Nothing was installed.\n"},
		{"passwd line bad", func(f *fakeSys) { dirty(f, "/etc/passwd", goodPasswd+"+::::::\n") }, base, 1,
			"vettid-agent install: The connector could not read the accounts of this computer (a line of the account files does not parse), so it can't check the member. Nothing was installed.\n"},
		// The platform.
		{"kernel 5.13", func(f *fakeSys) { f.kernel = "5.13.19-generic" }, base, 1, platformText("Linux 5.14 or later (this is 5.13.19-generic)")},
		{"kernel 4.19", func(f *fakeSys) { f.kernel = "4.19.0" }, base, 1, platformText("Linux 5.14 or later (this is 4.19.0)")},
		{"kernel unreadable", func(f *fakeSys) { f.kernelErr = errors.New("x") }, base, 1, platformText("Linux 5.14 or later (this is unknown)")},
		{"kernel garbage", func(f *fakeSys) { f.kernel = "abc" }, base, 1, platformText("Linux 5.14 or later (this is abc)")},
		{"cgroup v1", func(f *fakeSys) { f.cgroup = false }, base, 1, platformText("the unified cgroup hierarchy (cgroup v2)")},
		{"cgroup error", func(f *fakeSys) { f.cgroupErr = errors.New("x") }, base, 1, platformText("the unified cgroup hierarchy (cgroup v2)")},
		{"systemd 251", func(f *fakeSys) { f.out["/usr/bin/systemctl --version"] = "systemd 251 (251.4)\n" }, base, 1, platformText("systemd 252 or later (this is 251)")},
		{"systemd unreadable", func(f *fakeSys) { f.out["/usr/bin/systemctl --version"] = "hello\n" }, base, 1, platformText("systemd 252 or later (this is unknown)")},
		{"systemd absent", func(f *fakeSys) { delete(f.exist, "/usr/bin/systemctl") }, base, 1, platformText("systemd 252 or later (this is unknown)")},
		{"systemd fails", func(f *fakeSys) { f.outCode["/usr/bin/systemctl --version"] = 1 }, base, 1, platformText("systemd 252 or later (this is unknown)")},
		{"polkit 121", func(f *fakeSys) { f.out["/usr/bin/pkaction --version"] = "pkaction version 121\n" }, base, 1, platformText("polkit 122 or later (this is 121)")},
		{"polkit 0.120", func(f *fakeSys) { f.out["/usr/bin/pkaction --version"] = "pkaction version 0.120\n" }, base, 1, platformText("polkit 122 or later (this is 0.120)")},
		{"polkit unreadable", func(f *fakeSys) { f.out["/usr/bin/pkaction --version"] = "what\n" }, base, 1, platformText("polkit 122 or later (this is unknown)")},
		{"polkitd without pkaction", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/pkaction")
			f.exist["/usr/lib/polkit-1/polkitd"] = true
		}, base, 1, platformText("polkit 122 or later (this is unknown)")},
		{"no package manager", func(f *fakeSys) { delete(f.exist, "/usr/bin/dpkg") }, base, 1, platformText("dpkg, rpm or pacman as its package manager")},
		{"dpkg without database", func(f *fakeSys) { delete(f.exist, "/var/lib/dpkg/status") }, base, 1, platformText("dpkg, rpm or pacman as its package manager")},
		{"memfd 2", func(f *fakeSys) { f.files["/proc/sys/vm/memfd_noexec"] = "2\n" }, base, 1, platformText("vm.memfd_noexec below 2 (it is 2, so no program could run)")},
		{"memfd unreadable", func(f *fakeSys) { f.files["/proc/sys/vm/memfd_noexec"] = "x\n" }, base, 1, platformText("vm.memfd_noexec below 2 (it could not be read)")},
		// The core handler.
		{"apport", func(f *fakeSys) {
			f.files["/proc/sys/kernel/core_pattern"] = "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E\n"
		}, base, 1, apportText},
		{"unknown pipe", func(f *fakeSys) { f.files["/proc/sys/kernel/core_pattern"] = "|/opt/crashy/handler %p\n" }, base, 1, handlerText("/opt/crashy/handler")},
		{"bare pipe", func(f *fakeSys) { f.files["/proc/sys/kernel/core_pattern"] = "|/bin/true\n" }, base, 1, handlerText("/bin/true")},
		{"at socket", func(f *fakeSys) { f.files["/proc/sys/kernel/core_pattern"] = "@/run/x.sock\n" }, base, 1, handlerText("@/run/x.sock")},
		{"double at socket", func(f *fakeSys) { f.files["/proc/sys/kernel/core_pattern"] = "@@/run/x.sock\n" }, base, 1, handlerText("@@/run/x.sock")},
		{"core pattern unreadable", func(f *fakeSys) { delete(f.files, "/proc/sys/kernel/core_pattern") }, base, 1,
			"vettid-agent install: The connector could not read where this computer hands the memory of crashed programs (no such file), so it can't tell whether a secret would be protected. Nothing was installed.\n"},
		// The message queues.
		{"mqueue not private", func(f *fakeSys) { f.mq = false }, base, 1, platformText(fmt.Sprintf(mqueueWhat, "255"))},
		{"mqueue probe fails", func(f *fakeSys) { f.mq, f.mqErr = true, errors.New("boom") }, base, 1, platformText(fmt.Sprintf(mqueueWhat, "255"))},
		// The TPM.
		{"no tpm", func(f *fakeSys) {
			f.out["/usr/bin/systemd-creds has-tpm2"] = "no\n-firmware\n-driver\n+system\n+subsystem\n+libraries\n-tcti\n"
		}, base, 1,
			"vettid-agent install: This computer has no TPM 2.0, so the connector's keys cannot be tied to its hardware. To install anyway, run `vettid-agent install --no-tpm`: the keys are then protected by this computer's host key, which an administrator can read.\n"},
		{"tpm with --no-tpm", nil, append([]string{"--no-tpm"}, base...), 1,
			"vettid-agent install: This computer has a TPM 2.0, so --no-tpm is not allowed. Run `vettid-agent install` without it.\n"},
		{"tpm libraries missing", func(f *fakeSys) {
			f.out["/usr/bin/systemd-creds has-tpm2"] = "partial\n+firmware\n+driver\n+system\n+subsystem\n-libraries\n-tcti\n"
		}, base, 1, "vettid-agent install: This computer has a TPM 2.0, but systemd can't use it yet because the TPM 2.0 libraries are not installed. Install them and run this again. Nothing was installed.\n"},
		{"tpm libraries missing and --no-tpm", func(f *fakeSys) {
			f.out["/usr/bin/systemd-creds has-tpm2"] = "partial\n+firmware\n+driver\n+system\n+subsystem\n-libraries\n-tcti\n"
		}, append([]string{"--no-tpm"}, base...), 1, "vettid-agent install: This computer has a TPM 2.0, but systemd can't use it yet because the TPM 2.0 libraries are not installed. Install them and run this again. Nothing was installed.\n"},
		{"tpm not built in", func(f *fakeSys) {
			f.out["/usr/bin/systemd-creds has-tpm2"] = "partial\n+firmware\n+driver\n-system\n+subsystem\n+libraries\n-tcti\n"
		}, base, 1, "vettid-agent install: This computer has a TPM 2.0, but its systemd was built without support for it, so the connector can't use it. Nothing was installed.\n"},
		{"tpm driver only, seal works, --no-tpm", func(f *fakeSys) {
			f.out["/usr/bin/systemd-creds has-tpm2"] = "partial\n-firmware\n+driver\n+system\n+subsystem\n+libraries\n+tcti\n"
		}, append([]string{"--no-tpm"}, base...), 1, "vettid-agent install: This computer has a TPM 2.0, so --no-tpm is not allowed. Run `vettid-agent install` without it.\n"},
		{"tpm driver only, seal fails", func(f *fakeSys) {
			f.out["/usr/bin/systemd-creds has-tpm2"] = "partial\n-firmware\n+driver\n+system\n+subsystem\n+libraries\n+tcti\n"
			f.seal = errors.New("no")
		}, base, 1, "vettid-agent install: This computer has no TPM 2.0, so the connector's keys cannot be tied to its hardware. To install anyway, run `vettid-agent install --no-tpm`: the keys are then protected by this computer's host key, which an administrator can read.\n"},
		{"tpm output old", func(f *fakeSys) { f.out["/usr/bin/systemd-creds has-tpm2"] = "no\n" }, base, 1,
			"vettid-agent install: The connector could not tell whether this computer has a TPM 2.0 (systemd-creds has-tpm2 answered something it does not know). Nothing was installed.\n"},
		{"tpm output empty", func(f *fakeSys) { f.out["/usr/bin/systemd-creds has-tpm2"] = "" }, base, 1,
			"vettid-agent install: The connector could not tell whether this computer has a TPM 2.0 (systemd-creds has-tpm2 answered something it does not know). Nothing was installed.\n"},
		{"systemd-creds absent", func(f *fakeSys) { delete(f.exist, "/usr/bin/systemd-creds") }, base, 1,
			"vettid-agent install: The connector could not tell whether this computer has a TPM 2.0 (systemd-creds is not there). Nothing was installed.\n"},
		{"systemd-creds fails to run", func(f *fakeSys) { f.outErr = map[string]error{"/usr/bin/systemd-creds has-tpm2": errors.New("x")} }, base, 1,
			"vettid-agent install: The connector could not tell whether this computer has a TPM 2.0 (systemd-creds has-tpm2 could not be run). Nothing was installed.\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := goodSys()
			f.outCode, f.outErr = map[string]int{}, map[string]error{}
			if c.edit != nil {
				c.edit(f)
			}
			plan, code, out, errs := check(f, "", c.args...)
			if plan != nil || code != c.code || errs != c.want {
				t.Fatalf("plan %v code %d\nstderr %q\nwant   %q", plan, code, errs, c.want)
			}
			if strings.Contains(out, "will be installed") {
				t.Errorf("the confirmation came before the refusal: %q", out)
			}
		})
	}
}

// The boundaries that pass.
func TestBoundariesPass(t *testing.T) {
	cases := []struct {
		name string
		edit func(f *fakeSys)
	}{
		{"kernel 5.14", func(f *fakeSys) { f.kernel = "5.14.0" }},
		{"kernel 5.14 short", func(f *fakeSys) { f.kernel = "5.14" }},
		{"kernel 6.0", func(f *fakeSys) { f.kernel = "6.0.1" }},
		{"systemd 252", func(f *fakeSys) { f.out["/usr/bin/systemctl --version"] = "systemd 252 (252.22-1)\n" }},
		{"systemd arch form", func(f *fakeSys) { f.out["/usr/bin/systemctl --version"] = "systemd 257.3-1-arch\n" }},
		{"systemd in /bin", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/systemctl")
			f.exist["/bin/systemctl"] = true
			f.out["/bin/systemctl --version"] = "systemd 256 (256.7)\n"
		}},
		{"polkit 122", func(f *fakeSys) { f.out["/usr/bin/pkaction --version"] = "pkaction version 122\n" }},
		{"no polkit", func(f *fakeSys) { delete(f.exist, "/usr/bin/pkaction") }},
		{"memfd 1", func(f *fakeSys) { f.files["/proc/sys/vm/memfd_noexec"] = "1\n" }},
		{"memfd absent", func(f *fakeSys) { delete(f.files, "/proc/sys/vm/memfd_noexec") }},
		{"rpm", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/dpkg")
			f.exist["/usr/bin/rpm"], f.exist["/usr/lib/sysimage/rpm"] = true, true
		}},
		{"pacman", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/dpkg")
			f.exist["/usr/bin/pacman"], f.exist["/var/lib/pacman/local"] = true, true
		}},
		{"systemd-coredump Ubuntu-less", func(f *fakeSys) {
			f.files["/proc/sys/kernel/core_pattern"] = "|/lib/systemd/systemd-coredump %P %u %g %s %t 9223372036854775808 %h\n"
		}},
		{"systemd-coredump Fedora", func(f *fakeSys) {
			f.files["/proc/sys/kernel/core_pattern"] = "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h\n"
		}},
		{"plain core", func(f *fakeSys) { f.files["/proc/sys/kernel/core_pattern"] = "core\n" }},
		{"file pattern", func(f *fakeSys) { f.files["/proc/sys/kernel/core_pattern"] = "/var/crash/core.%e.%p.%t\n" }},
		{"relative file pattern", func(f *fakeSys) { f.files["/proc/sys/kernel/core_pattern"] = "core.%e\n" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := goodSys()
			c.edit(f)
			plan, code, _, errs := check(f, "", base...)
			if plan == nil || code != 0 || errs != "" {
				t.Fatalf("plan %v code %d stderr %q", plan, code, errs)
			}
		})
	}
}

func TestNoSwapNoticeGoesOn(t *testing.T) {
	for _, e := range []error{nil, errors.New("invalid argument")} {
		f := goodSys()
		f.noswap, f.noswapErr = false, e
		plan, code, out, errs := check(f, "", base...)
		if plan == nil || code != 0 || errs != "" || plan.NoSwap {
			t.Fatalf("plan %+v code %d stderr %q", plan, code, errs)
		}
		want := "This Linux can't keep the connector's run folder out of swap, so a secret given to a program can reach the swap device, as any program's memory can.\n" +
			"The connector for pairing work will be installed for the account alice (uid 1000).\n"
		if out != want {
			t.Errorf("stdout %q", out)
		}
	}
	// And no notice where noswap works.
	_, _, out, _ := check(goodSys(), "", base...)
	if strings.Contains(out, "swap") {
		t.Errorf("notice without need: %q", out)
	}
}

func TestNoTPMHostKey(t *testing.T) {
	f := goodSys()
	f.out["/usr/bin/systemd-creds has-tpm2"] = "no\n-firmware\n-driver\n+system\n+subsystem\n+libraries\n-tcti\n"
	plan, code, _, errs := check(f, "", append([]string{"--no-tpm"}, base...)...)
	if plan == nil || code != 0 || errs != "" || !plan.HostKey || !plan.Options.NoTPM {
		t.Fatalf("plan %+v code %d stderr %q", plan, code, errs)
	}
	// A TPM found only by a seal: the host key is used only if it fails.
	f = goodSys()
	f.out["/usr/bin/systemd-creds has-tpm2"] = "partial\n-firmware\n+driver\n+system\n+subsystem\n+libraries\n+tcti\n"
	plan, _, _, _ = check(f, "", base...)
	if plan == nil || plan.HostKey || f.sealed != 1 {
		t.Errorf("seal: plan %+v, %d trials", plan, f.sealed)
	}
	// The trial seal is not tried when has-tpm2 says yes or no.
	f = goodSys()
	check(f, "", base...)
	if f.sealed != 0 {
		t.Errorf("trial seal without need")
	}
}

func TestConfirmation(t *testing.T) {
	prompt := "The connector for pairing work will be installed for the account alice (uid 1000).\nIs this the account the agent runs in? Install it? [y/N] "
	args := []string{"--name", "work", "--member", "alice"}
	for _, in := range []string{"y\n", "Y\n", "yes\n", "YES\n", " y \n", "y"} {
		plan, code, out, _ := check(goodSys(), in, args...)
		if plan == nil || code != 0 || out != prompt {
			t.Errorf("%q: plan %v code %d out %q", in, plan, code, out)
		}
	}
	for _, in := range []string{"n\n", "\n", "", "no\n", "yep\n", "ye\n", "maybe\n"} {
		plan, code, out, errs := check(goodSys(), in, args...)
		if plan != nil || code != 1 || out != prompt+"Nothing was installed.\n" || errs != "" {
			t.Errorf("%q: plan %v code %d out %q stderr %q", in, plan, code, out, errs)
		}
	}
	// --yes asks nothing and still prints the account.
	plan, code, out, _ := check(goodSys(), "n\n", append(args, "--yes")...)
	if plan == nil || code != 0 || out != "The connector for pairing work will be installed for the account alice (uid 1000).\n" {
		t.Errorf("--yes: plan %v code %d out %q", plan, code, out)
	}
	// The answer is not read before every check passed.
	f := goodSys()
	f.kernel = "5.10.0"
	_, _, out, _ = check(f, "y\n", args...)
	if out != "" {
		t.Errorf("stdout before the refusal: %q", out)
	}
}

// The first failing check speaks, in the order of the list.
func TestOrder(t *testing.T) {
	f := goodSys()
	f.euid = 1000
	f.kernel = "4.0.0"
	if _, _, _, errs := check(f, "", "--name", "Bad", "--member", "nobody"); !strings.Contains(errs, "Run this as an administrator") {
		t.Errorf("root: %q", errs)
	}
	f = goodSys()
	f.kernel = "4.0.0"
	if _, code, _, errs := check(f, "", "--name", "Bad", "--member", "nobody"); code != 2 || !strings.Contains(errs, "not a pairing's name") {
		t.Errorf("name: %q", errs)
	}
	f.exist["/etc/vettid-agent/ok"] = true
	if _, _, _, errs := check(f, "", "--name", "ok", "--member", "nobody"); !strings.Contains(errs, "already installed") {
		t.Errorf("installed: %q", errs)
	}
	if _, _, _, errs := check(f, "", "--name", "fresh", "--member", "nobody"); !strings.Contains(errs, "isn't a local account") {
		t.Errorf("member: %q", errs)
	}
	if _, _, _, errs := check(f, "", "--name", "fresh", "--member", "alice"); !strings.Contains(errs, "Linux 5.14 or later") {
		t.Errorf("platform: %q", errs)
	}
	f.kernel = "6.8.0"
	f.files["/proc/sys/kernel/core_pattern"] = "|/usr/share/apport/apport %p\n"
	f.mq = false
	if _, _, _, errs := check(f, "", "--name", "fresh", "--member", "alice"); !strings.Contains(errs, "apport") {
		t.Errorf("core: %q", errs)
	}
	f.files["/proc/sys/kernel/core_pattern"] = "core\n"
	f.out["/usr/bin/systemd-creds has-tpm2"] = "no\n-firmware\n-driver\n"
	if _, _, _, errs := check(f, "", "--name", "fresh", "--member", "alice"); !strings.Contains(errs, "/dev/mqueue") {
		t.Errorf("mqueue: %q", errs)
	}
	f.mq = true
	if _, _, _, errs := check(f, "", "--name", "fresh", "--member", "alice"); !strings.Contains(errs, "no TPM 2.0") {
		t.Errorf("tpm: %q", errs)
	}
}

func TestUpgrade(t *testing.T) {
	// --upgrade runs no platform check here: a later part does.
	f := goodSys()
	f.kernel = "4.0.0"
	plan, code, out, errs := check(f, "", "--upgrade", "--name", "work")
	if plan == nil || !plan.Options.Upgrade || code != 0 || out != "" || errs != "" || len(f.ran) != 0 {
		t.Errorf("plan %+v code %d out %q stderr %q ran %v", plan, code, out, errs, f.ran)
	}
	f.euid = 1000
	if plan, _, _, errs := check(f, "", "--upgrade", "--name", "work"); plan != nil || !strings.Contains(errs, "Run this as an administrator") {
		t.Errorf("upgrade as a user: %q", errs)
	}
	f.euid = 0
	for _, a := range [][]string{
		{"--upgrade"},
		{"--upgrade", "--name", "work", "--member", "alice"},
		{"--upgrade", "--name", "work", "--yes"},
		{"--upgrade", "--name", "work", "--no-tpm"},
		{"--upgrade", "--name", "work", "--run-path", "/opt/bin"},
		{"--upgrade", "--name", "work", "--run-env", "A=b"},
	} {
		if plan, code, _, errs := check(goodSys(), "", a...); plan != nil || code != 2 || !strings.Contains(errs, "Usage: vettid-agent install") {
			t.Errorf("%v: plan %v code %d stderr %q", a, plan, code, errs)
		}
	}
	if plan, code, _, _ := check(goodSys(), "", "--upgrade", "--name", "Bad"); plan != nil || code != 2 {
		t.Errorf("bad name on upgrade: %v %d", plan, code)
	}
}

func TestFlags(t *testing.T) {
	for _, a := range [][]string{
		{},
		{"--name", "work"},
		{"--member", "alice"},
		{"--name", "work", "--member", "alice", "extra"},
		{"--bogus"},
	} {
		if plan, code, _, errs := check(goodSys(), "", a...); plan != nil || code != 2 || !strings.Contains(errs, "Usage: vettid-agent install") {
			t.Errorf("%v: plan %v code %d stderr %q", a, plan, code, errs)
		}
	}
	plan, code, _, _ := check(goodSys(), "", "--name", "work", "--member", "alice", "--yes",
		"--run-path", "/opt/a", "--run-path", "/opt/b", "--run-env", "A=1", "--run-env", "B=2")
	if plan == nil || code != 0 || strings.Join(plan.Options.RunPath, ",") != "/opt/a,/opt/b" || strings.Join(plan.Options.RunEnv, ",") != "A=1,B=2" {
		t.Errorf("kept flags: %+v", plan)
	}
	// The programs are run by their paths, never through PATH.
	f := goodSys()
	check(f, "", base...)
	for _, r := range f.ran {
		if !strings.HasPrefix(r, "/") {
			t.Errorf("program not by path: %q", r)
		}
	}
}

func TestMqueuePrivate(t *testing.T) {
	cases := []struct {
		host, unit string
		want       bool
	}{
		{"23:4", "23:4\n", false},
		{"23:4", "25:1\n", true},
		{"23:4", "23:5\n", true},
		{"23:4", "", false},
		{"", "25:1", false},
	}
	for _, c := range cases {
		if got := mqueuePrivate(c.host, c.unit); got != c.want {
			t.Errorf("%q %q: %v", c.host, c.unit, got)
		}
	}
}

func TestParseTPM(t *testing.T) {
	cases := []struct {
		out  string
		want tpmState
	}{
		{"yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n+tcti\n", tpmYes},
		{"yes\n", tpmYes},
		{"no\n-firmware\n-driver\n+system\n", tpmNone},
		{"no\n", tpmUnread},
		{"partial\n-firmware\n-driver\n+system\n+subsystem\n+libraries\n", tpmNone},
		{"no\n+firmware\n+driver\n+system\n+libraries\n", tpmUnread},
		{"partial\n+firmware\n+driver\n+system\n-libraries\n", tpmLibraries},
		{"partial\n+firmware\n+driver\n-system\n+libraries\n", tpmSystem},
		{"partial\n-firmware\n+driver\n+system\n+libraries\n", tpmDriver},
		{"partial\n+firmware\n-driver\n+system\n+libraries\n", tpmUnread},
		{"partial\n", tpmUnread},
		{"maybe\n", tpmUnread},
		{"", tpmUnread},
	}
	for _, c := range cases {
		if got := parseTPM(c.out); got != c.want {
			t.Errorf("%q: %v, want %v", c.out, got, c.want)
		}
	}
}

func TestCoreHandlerText(t *testing.T) {
	for _, p := range []string{"core", "core.%e.%p", "/var/crash/core.%e", "", "|", "| /usr/lib/systemd/systemd-coredump %P"} {
		if p == "|" {
			continue
		}
		if got := coreHandlerText(p); got != "" {
			t.Errorf("%q refused: %q", p, got)
		}
	}
	// A pipe to nothing names nothing the connector knows.
	if got := coreHandlerText("|"); !strings.Contains(got, "to , which") {
		t.Errorf("empty pipe: %q", got)
	}
	// Only the known program at a known path is systemd-coredump.
	if got := coreHandlerText("|/tmp/systemd-coredump %P"); !strings.Contains(got, "/tmp/systemd-coredump") {
		t.Errorf("look-alike accepted: %q", got)
	}
}
