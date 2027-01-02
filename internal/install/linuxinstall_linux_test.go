//go:build linux

package install

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/syscred"
)

// fakeSys is a computer the checks look at: a good Ubuntu-like one until a
// test changes it.
type fakeSys struct {
	euid      int
	files     map[string]string // readable files
	exist     map[string]bool   // other paths that are there
	readErr   map[string]error
	statErr   map[string]error
	dirs      map[string][]string
	dirErr    map[string]error
	kind      syscred.Kind
	kindErr   error
	kernel    string
	kernelErr error
	cgroup    bool
	cgroupErr error
	out       map[string]string // "prog arg arg" -> stdout
	outErr    map[string]error
	outCode   map[string]int
	seal      error
	sealed    int
	sealName  string
	mq        bool
	mqErr     error
	noswap    bool
	noswapErr error
	ran       []string
	// CheckRunPaths: the error, the links resolved (path to real path), and
	// the calls.
	runPathErr  error
	runPathReal map[string]string
	runPathCall [][]string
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
			"/usr/bin/systemctl": true, "/usr/bin/pkaction": true,
			"/usr/bin/dpkg": true, "/var/lib/dpkg/status": true,
		},
		statErr: map[string]error{}, dirs: map[string][]string{}, dirErr: map[string]error{},
		kernel: "6.8.0-41-generic", cgroup: true, mq: true, noswap: true,
		outCode: map[string]int{}, outErr: map[string]error{},
		out: map[string]string{
			"/usr/bin/systemctl --version": "systemd 255 (255.4-1ubuntu8)\n+PAM +AUDIT\n",
			"/usr/bin/pkaction --version":  "pkaction version 124\n",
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

// Stat: a file in files is regular and not executable, one in exist is
// regular, executable and not empty, one in dirs is a folder.
func (f *fakeSys) Stat(p string, follow bool) (FileStat, bool, error) {
	if e := f.statErr[p]; e != nil {
		return FileStat{}, false, e
	}
	if c, ok := f.files[p]; ok {
		return FileStat{Regular: true, Size: int64(len(c))}, true, nil
	}
	if f.exist[p] {
		return FileStat{Regular: true, Exec: true, Size: 1}, true, nil
	}
	if _, ok := f.dirs[p]; ok {
		return FileStat{Dir: true}, true, nil
	}
	return FileStat{}, false, nil
}
func (f *fakeSys) ReadDir(p string) ([]string, error) {
	if e := f.dirErr[p]; e != nil {
		return nil, e
	}
	return f.dirs[p], nil
}
func (f *fakeSys) HasTPM2() (syscred.Kind, error) { return f.kind, f.kindErr }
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
func (f *fakeSys) TrialSeal(n string) error     { f.sealed++; f.sealName = n; return f.seal }
func (f *fakeSys) PrivateMqueue() (bool, error) { return f.mq, f.mqErr }
func (f *fakeSys) NoSwap() (bool, error)        { return f.noswap, f.noswapErr }
func (f *fakeSys) CheckRunPaths(paths []string) ([]string, error) {
	f.runPathCall = append(f.runPathCall, paths)
	if f.runPathErr != nil {
		return nil, f.runPathErr
	}
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = p
		if r, ok := f.runPathReal[p]; ok {
			out[i] = r
		}
	}
	return out, nil
}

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
			`vettid-agent install: "Work" is not a pairing's name: use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit, and not one of the names con, prn, aux, nul, com0 to com9 and lpt0 to lpt9.` + "\n"},
		{"device name", nil, []string{"--name", "con", "--member", "alice", "--yes"}, 2,
			`vettid-agent install: "con" is not a pairing's name: use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit, and not one of the names con, prn, aux, nul, com0 to com9 and lpt0 to lpt9.` + "\n"},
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
		{"mqueue probe fails", func(f *fakeSys) { f.mq, f.mqErr = true, errors.New("boom") }, base, 1,
			"vettid-agent install: The connector could not check whether this systemd (255) gives each service its own message queues (/dev/mqueue): boom. Nothing was installed.\n"},
		// The TPM: AGENT-PLAN §11's texts, and syscred's for the rest.
		{"no tpm, AGENT-PLAN's text word for word", func(f *fakeSys) { f.kind = syscred.TPMNone }, base, 1,
			"vettid-agent install: This computer has no TPM 2.0, so the connector's keys cannot be tied to its hardware. To install anyway, run `vettid-agent install --no-tpm`: the keys are then protected by this computer's host key, which an administrator can read.\n"},
		{"tpm with --no-tpm", nil, append([]string{"--no-tpm"}, base...), 1,
			"vettid-agent install: This computer has a TPM 2.0, so --no-tpm is not allowed. Run `vettid-agent install` without it.\n"},
		{"tpm libraries missing", func(f *fakeSys) { f.kind = syscred.TPMNoLibraries }, base, 1, "vettid-agent install: " + syscred.TextNoLibraries + "\n"},
		{"tpm libraries missing and --no-tpm", func(f *fakeSys) { f.kind = syscred.TPMNoLibraries }, append([]string{"--no-tpm"}, base...), 1, "vettid-agent install: " + syscred.TextNoLibraries + "\n"},
		{"tpm not built in", func(f *fakeSys) { f.kind = syscred.TPMNoSystem }, base, 1, "vettid-agent install: " + syscred.TextNoSystem + "\n"},
		{"tpm unusable", func(f *fakeSys) { f.kind = syscred.TPMUnusable }, base, 1, "vettid-agent install: " + syscred.TextUnusable + "\n"},
		{"tpm incomplete", func(f *fakeSys) { f.kind = syscred.TPMIncomplete }, base, 1, "vettid-agent install: " + syscred.TextIncomplete + "\n"},
		{"tpm driver only, seal works, --no-tpm", func(f *fakeSys) { f.kind = syscred.TPMTrial }, append([]string{"--no-tpm"}, base...), 1, "vettid-agent install: " + syscred.TextNoTPMWithTPM + "\n"},
		{"tpm driver only, seal fails", func(f *fakeSys) {
			f.kind = syscred.TPMTrial
			f.seal = fmt.Errorf("%w: boom", syscred.ErrTrialSealFailed)
		}, base, 1, "vettid-agent install: " + syscred.TextNoTPM + "\n"},
		{"tpm driver only, seal tool broken", func(f *fakeSys) {
			f.kind = syscred.TPMTrial
			f.seal = errors.New("systemd-creds was not found")
		}, base, 1, "vettid-agent install: " + syscred.TextUnreadable + "\n"},
		{"libraries unknown, seal fails: stops", func(f *fakeSys) {
			f.kind = syscred.TPMLibrariesUnknown
			f.seal = fmt.Errorf("%w: boom", syscred.ErrTrialSealFailed)
		}, base, 1, "vettid-agent install: " + syscred.TextLibrariesUnknown + "\n"},
		{"libraries unknown, seal fails, --no-tpm: still stops", func(f *fakeSys) {
			f.kind = syscred.TPMLibrariesUnknown
			f.seal = fmt.Errorf("%w: boom", syscred.ErrTrialSealFailed)
		}, append([]string{"--no-tpm"}, base...), 1, "vettid-agent install: " + syscred.TextLibrariesUnknown + "\n"},
		{"libraries unknown, seal works, --no-tpm refused", func(f *fakeSys) { f.kind = syscred.TPMLibrariesUnknown }, append([]string{"--no-tpm"}, base...), 1, "vettid-agent install: " + syscred.TextNoTPMWithTPM + "\n"},
		{"tpm unreadable", func(f *fakeSys) { f.kind = syscred.TPMUnreadable }, base, 1, "vettid-agent install: " + syscred.TextUnreadable + "\n"},
		{"tpm check fails to run", func(f *fakeSys) { f.kindErr = errors.New("x") }, base, 1, "vettid-agent install: " + syscred.TextUnreadable + "\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := goodSys()
			if c.edit != nil {
				c.edit(f)
			}
			plan, code, out, errs := check(f, "", c.args...)
			if plan != nil || code != c.code || errs != c.want {
				t.Fatalf("plan %v code %d\nstderr %q\nwant   %q", plan, code, errs, c.want)
			}
			// A trial seal waits for the answer, so its stop comes after the account line.
			trial := strings.Contains(c.name, "seal") || strings.Contains(c.name, "libraries unknown")
			if !trial && strings.Contains(out, "will be installed") {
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
			f.exist["/usr/bin/rpm"] = true
			f.dirs["/usr/lib/sysimage/rpm"] = []string{"rpmdb.sqlite"}
		}},
		{"pacman", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/dpkg")
			f.exist["/usr/bin/pacman"] = true
			f.dirs["/var/lib/pacman/local"] = []string{"bash-5.2"}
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
	for _, e := range []error{nil} {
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
	f.kind = syscred.TPMNone
	plan, code, _, errs := check(f, "", append([]string{"--no-tpm"}, base...)...)
	if plan == nil || code != 0 || errs != "" || !plan.HostKey || !plan.Options.NoTPM {
		t.Fatalf("plan %+v code %d stderr %q", plan, code, errs)
	}
	// A TPM found only by a seal, for this pairing: the host key is used
	// only if the seal fails.
	f = goodSys()
	f.kind = syscred.TPMTrial
	plan, _, _, _ = check(f, "", base...)
	if plan == nil || plan.HostKey || f.sealed != 1 || f.sealName != "work" {
		t.Errorf("seal: plan %+v, %d trials for %q", plan, f.sealed, f.sealName)
	}
	f.seal = fmt.Errorf("%w: no", syscred.ErrTrialSealFailed)
	plan, _, _, _ = check(f, "", append([]string{"--no-tpm"}, base...)...)
	if plan == nil || !plan.HostKey {
		t.Errorf("seal failed with --no-tpm: plan %+v", plan)
	}
	// On a systemd without the libraries line the host key is never used
	// after a failed seal.
	f = goodSys()
	f.kind = syscred.TPMLibrariesUnknown
	f.seal = fmt.Errorf("%w: no", syscred.ErrTrialSealFailed)
	if plan, _, _, _ = check(f, "", append([]string{"--no-tpm"}, base...)...); plan != nil {
		t.Errorf("libraries unknown, seal failed, --no-tpm: plan %+v", plan)
	}
	// The trial seal is not tried when has-tpm2 says yes or none.
	f = goodSys()
	check(f, "", base...)
	if f.sealed != 0 {
		t.Errorf("trial seal without need")
	}
}

// The trial seal is made only after the person agreed, and not at all when
// a check refuses or the answer is no.
func TestTrialSealWaitsForTheAnswer(t *testing.T) {
	for _, k := range []syscred.Kind{syscred.TPMTrial, syscred.TPMLibrariesUnknown} {
		args := []string{"--name", "work", "--member", "alice"}
		f := goodSys()
		f.kind = k
		if plan, code, out, _ := check(f, "n\n", args...); plan != nil || code != 1 || f.sealed != 0 || !strings.HasSuffix(out, "Nothing was installed.\n") {
			t.Errorf("%v no: plan %v code %d sealed %d", k, plan, code, f.sealed)
		}
		f = goodSys()
		f.kind = k
		if plan, _, _, _ := check(f, "", args...); plan != nil || f.sealed != 0 {
			t.Errorf("%v no answer: sealed %d", k, f.sealed)
		}
		f = goodSys()
		f.kind = k
		plan, code, out, _ := check(f, "y\n", args...)
		if plan == nil || code != 0 || f.sealed != 1 || !strings.Contains(out, "(uid 1000)") {
			t.Errorf("%v yes: plan %v code %d sealed %d", k, plan, code, f.sealed)
		}
		// A seal that fails after the answer stops, the account already printed.
		f = goodSys()
		f.kind = k
		f.seal = fmt.Errorf("%w: no", syscred.ErrTrialSealFailed)
		plan, code, out, errs := check(f, "y\n", args...)
		if plan != nil || code != 1 || f.sealed != 1 || errs == "" || !strings.Contains(out, "[y/N]") {
			t.Errorf("%v yes, seal fails: plan %v code %d sealed %d", k, plan, code, f.sealed)
		}
		// With --yes the flag is the agreement.
		f = goodSys()
		f.kind = k
		if plan, _, _, _ := check(f, "", append(args, "--yes")...); plan == nil || f.sealed != 1 {
			t.Errorf("%v --yes: sealed %d", k, f.sealed)
		}
		// A refusal before the TPM check tries nothing.
		f = goodSys()
		f.kind = k
		f.kernel = "4.0.0"
		check(f, "y\n", args...)
		if f.sealed != 0 {
			t.Errorf("%v: sealed after a refusal", k)
		}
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
	f.kind = syscred.TPMNone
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

// The core pattern is judged by the run helper's own check: the forms the
// brief lists, and the name the text gives.
func TestCoreHandlerText(t *testing.T) {
	for _, p := range []string{"core", "core.%p", "/var/crash/core.%e.%p.%t", "|/lib/systemd/systemd-coredump %P", "| /usr/lib/systemd/systemd-coredump %P\n"} {
		if got := coreHandlerText(p); got != "" {
			t.Errorf("%q refused: %q", p, got)
		}
	}
	for p, want := range map[string]string{
		"|/usr/share/apport/apport -p%p -- %E": textApport,
		"|/opt/x/handler %p":                   handlerText("/opt/x/handler")[len("vettid-agent install: "):],
		"@/run/x.sock":                         handlerText("@/run/x.sock")[len("vettid-agent install: "):],
		"@@/run/x.sock":                        handlerText("@@/run/x.sock")[len("vettid-agent install: "):],
		"|/tmp/systemd-coredump %P":            handlerText("/tmp/systemd-coredump")[len("vettid-agent install: "):],
		"":                                     textCoreEmpty,
	} {
		if got := coreHandlerText(p); got != strings.TrimSuffix(want, "\n") {
			t.Errorf("%q: %q", p, got)
		}
	}
}
