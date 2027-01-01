//go:build linux

package install

// The checks of `vettid-agent install` on Linux (AGENT-PLAN A5.6;
// AGENT-LINUX-RUNTIME §1, §2, §5, §8): whether this computer can run the
// connector in its own account, and whether the person confirms the
// account. Part 1 of the installer: it makes no account, file or unit. The
// texts of the platform checks are the owner's to review; those marked
// "(chosen; not in the spec)" are not in a specification.

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/runhelper"
	"github.com/vettid/vettid-agent/internal/syscred"
)

// LinuxSystem is everything the checks read or try on the computer; tests
// give a fake. No method uses PATH: every program is named by its path.
type LinuxSystem interface {
	// Euid is the effective user id.
	Euid() int
	// ReadFile reads a file (at most a small size).
	ReadFile(p string) ([]byte, error)
	// Exists says whether p is there (lstat; a link counts).
	Exists(p string) bool
	// KernelRelease is uname's release.
	KernelRelease() (string, error)
	// CgroupV2 says whether /sys/fs/cgroup is the unified hierarchy.
	CgroupV2() (bool, error)
	// Output runs the program at the absolute path prog with args and
	// returns its standard output and its exit code; the error is for a
	// program that could not be run or read.
	Output(prog string, args ...string) (out string, code int, err error)
	// TrialSeal tries to seal a throwaway key with the TPM 2.0 for pairing
	// n, writing no file. An error wrapping syscred.ErrTrialSealFailed says
	// systemd-creds ran and the seal failed; any other says nothing about
	// the TPM.
	TrialSeal(n string) error
	// PrivateMqueue says whether a unit with PrivateIPC=yes has its own
	// /dev/mqueue (AGENT-LINUX-RUNTIME §8). An error means it could not
	// be told, and counts as not private.
	PrivateMqueue() (bool, error)
	// NoSwap says whether a tmpfs can be mounted with the noswap option
	// here, by mounting and removing a small one (AGENT-LINUX-RUNTIME §8).
	NoSwap() (bool, error)
}

// LinuxOptions are install's flags.
type LinuxOptions struct {
	Name    string
	Member  string
	Yes     bool
	Upgrade bool
	NoTPM   bool
	// RunPath and RunEnv are parsed and kept; their checks come with the
	// configuration (part 2).
	RunPath []string
	RunEnv  []string
}

// LinuxPlan is what the checks found, for the parts that come after them.
type LinuxPlan struct {
	Options LinuxOptions
	// MemberUID is the member's uid (zero for --upgrade, which checks nothing here).
	MemberUID uint32
	// NoSwap says whether the run root's tmpfs takes noswap.
	NoSwap bool
	// HostKey says the data key is to be sealed to the host key only
	// (--no-tpm on a computer with no TPM 2.0).
	HostKey bool
}

// repeatFlag is a flag that may be given more than once.
type repeatFlag []string

func (r *repeatFlag) String() string     { return strings.Join(*r, ",") }
func (r *repeatFlag) Set(v string) error { *r = append(*r, v); return nil }

// The text of a name that is not a pairing's: AGENT-PLAN §11's, as the
// Windows install gives it, without its "Windows device name" (chosen; not
// in the spec). The rule is channel.ValidName's, which refuses the names
// con, prn, aux, nul, com0-9 and lpt0-9 on every platform.
const textBadName = "%q is not a pairing's name: use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit, and not one of the names con, prn, aux, nul, com0 to com9 and lpt0 to lpt9."

// The texts of the checks.
const (
	textNotRoot = "Run this as an administrator (with sudo)."
	// textPlatform is for every platform check; the argument is what the
	// computer lacks.
	textPlatform = "This computer can't run the connector in its own account: it needs %s. Nothing was installed."
	textNotLocal = "%s isn't a local account (it isn't in /etc/passwd), and the connector works only with local accounts. Nothing was installed."
	textApport   = "Ubuntu's crash reporter (apport) is on. It saves a crashed program's memory as an administrator, outside the connector's protection, so a program run with a secret could leave the secret there. Turn it off by running, in a terminal: sudo systemctl disable --now apport (Ubuntu then no longer reports crashes to you or sends crash reports), and run this again. Nothing was installed."
	textHandler  = "This computer hands the memory of crashed programs to %s, which the connector doesn't know, so a program run with a secret could leave the secret where the connector can't protect it. Nothing was installed."
	textNoSwap   = "This Linux can't keep the connector's run folder out of swap, so a secret given to a program can reach the swap device, as any program's memory can."
	// The texts of the TPM check are internal/syscred's.
	textInstalled    = "A connector of this name is already installed on this computer (%s). Choose another name, or remove that one first. Nothing was installed."
	textNameTaken    = "The user or group %s already exists on this computer, and the connector would make an account of that name for the pairing %s. Choose another name. Nothing was installed."
	textAccountsRead = "The connector could not read the accounts of this computer (%v), so it can't check the member. Nothing was installed."
	textCoreRead     = "The connector could not read where this computer hands the memory of crashed programs (%v), so it can't tell whether a secret would be protected. Nothing was installed."
)

const installUsage = `Usage: vettid-agent install --name NAME --member USER [--yes] [--no-tpm] [--run-path FOLDER]... [--run-env NAME=VALUE]...
       vettid-agent install --upgrade --name NAME

Checks that this computer can run the connector in an account of its own,
for the member named, asks you to confirm the account, and installs. Run
it as an administrator (with sudo).

`

// Where the programs are, by absolute path (never PATH).
var (
	systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}
	pkactionPaths  = []string{"/usr/bin/pkaction", "/bin/pkaction"}
	credsPaths     = []string{"/usr/bin/systemd-creds", "/bin/systemd-creds"}
)

// Where the account databases and the installed pairings are (tests replace
// nothing: they give a fake System).
const (
	passwdFile      = "/etc/passwd"
	groupFile       = "/etc/group"
	corePatternFile = "/proc/sys/kernel/core_pattern"
	memfdFile       = "/proc/sys/vm/memfd_noexec"
	agentConfigDir  = "/etc/vettid-agent"
)

// ParseLinuxFlags reads install's flags. A non-zero code is the exit code
// with the usage or the message already written.
func ParseLinuxFlags(args []string, stderr io.Writer) (LinuxOptions, int) {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o LinuxOptions
	fs.StringVar(&o.Name, "name", "", "the `NAME` of the pairing: 1 to 32 lowercase letters, digits or hyphens")
	fs.StringVar(&o.Member, "member", "", "the local `USER` the agent runs as")
	fs.BoolVar(&o.Yes, "yes", false, "install without asking to confirm the account (it is still printed)")
	fs.BoolVar(&o.Upgrade, "upgrade", false, "replace an installed pairing's program with this one, its state staying")
	fs.BoolVar(&o.NoTPM, "no-tpm", false, "seal the connector's keys to this computer's host key, on a computer with no TPM 2.0")
	var runPath, runEnv repeatFlag
	fs.Var(&runPath, "run-path", "a `FOLDER` a program named without its path is also looked up in (repeat it)")
	fs.Var(&runEnv, "run-env", "a `NAME=VALUE` variable every run is given: a setting, not a secret (repeat it)")
	fs.Usage = func() {
		fmt.Fprint(stderr, installUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return o, 2
	}
	o.RunPath, o.RunEnv = runPath, runEnv
	bad := o.Name == "" || fs.NArg() > 0
	if o.Upgrade {
		bad = bad || o.Member != "" || o.Yes || o.NoTPM || len(o.RunPath) > 0 || len(o.RunEnv) > 0
	} else {
		bad = bad || o.Member == ""
	}
	if bad {
		fs.Usage()
		return o, 2
	}
	return o, 0
}

// CheckLinux is `vettid-agent install` up to the point where it would start
// to make things: flags, the checks in order, the notices, and the person's
// confirmation. A nil plan comes with the exit code to return, the message
// already written; a plan says everything passed and was confirmed. The
// refusals go to stderr with the command's prefix and exit 1, as the Windows
// installer's do. `--upgrade` checks nothing here (it comes in a later part).
func CheckLinux(args []string, sys LinuxSystem, stdin io.Reader, stdout, stderr io.Writer) (*LinuxPlan, int) {
	o, code := ParseLinuxFlags(args, stderr)
	if code != 0 {
		return nil, code
	}
	fail := func(text string) (*LinuxPlan, int) {
		fmt.Fprintf(stderr, "vettid-agent install: %s\n", text)
		return nil, 1
	}
	if sys.Euid() != 0 {
		return fail(textNotRoot)
	}
	if !channel.ValidName(o.Name) {
		fmt.Fprintf(stderr, "vettid-agent install: "+textBadName+"\n", o.Name)
		return nil, 2
	}
	if o.Upgrade {
		return &LinuxPlan{Options: o}, 0
	}
	db, err := readAccounts(sys)
	if err != nil {
		return fail(fmt.Sprintf(textAccountsRead, err))
	}
	if text := nameTaken(sys, db, o.Name); text != "" {
		return fail(text)
	}
	member, ok := memberOf(db, o.Member)
	if !ok {
		return fail(fmt.Sprintf(textNotLocal, o.Member))
	}
	if text := platformRefusal(sys); text != "" {
		return fail(text)
	}
	if text := coreRefusal(sys); text != "" {
		return fail(text)
	}
	if text := mqueueRefusal(sys); text != "" {
		return fail(text)
	}
	plan := &LinuxPlan{Options: o, MemberUID: member.UID}
	noswap, _ := sys.NoSwap()
	plan.NoSwap = noswap
	if !noswap {
		fmt.Fprintln(stdout, textNoSwap)
	}
	hostKey, text := tpmRefusal(sys, o.Name, o.NoTPM)
	if text != "" {
		return fail(text)
	}
	plan.HostKey = hostKey
	fmt.Fprintf(stdout, "The connector for pairing %s will be installed for the account %s (uid %d).\n", o.Name, member.Name, member.UID)
	if !o.Yes {
		fmt.Fprint(stdout, "Is this the account the agent runs in? Install it? [y/N] ")
		line, _ := bufio.NewReader(stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fmt.Fprintln(stdout, "Nothing was installed.")
			return nil, 1
		}
	}
	return plan, 0
}

// readAccounts reads /etc/passwd and /etc/group directly: the builds are
// static and read no other source (AGENT-LINUX-RUNTIME §1).
func readAccounts(sys LinuxSystem) (*admincheck.Accounts, error) {
	pw, err := sys.ReadFile(passwdFile)
	if err != nil {
		return nil, err
	}
	gr, err := sys.ReadFile(groupFile)
	if err != nil {
		return nil, err
	}
	return admincheck.ParseAccounts(string(pw), string(gr))
}

func memberOf(db *admincheck.Accounts, name string) (admincheck.User, bool) {
	for _, u := range db.Users {
		if u.Name == name {
			return u, true
		}
	}
	return admincheck.User{}, false
}

// nameTaken is the refusal text for a pairing name that is installed
// already, or whose <h> collides with an existing user or group
// (AGENT-LINUX-RUNTIME §2): any of the names the install would make.
// "" means free.
func nameTaken(sys LinuxSystem, db *admincheck.Accounts, n string) string {
	dir := path.Join(agentConfigDir, n)
	if sys.Exists(dir) {
		return fmt.Sprintf(textInstalled, dir)
	}
	names := []string{channel.ConnectorUser(n), channel.RunnerUser(n, 1), channel.RunnerUser(n, 2), channel.MemberGroup(n)}
	for _, want := range names {
		for _, u := range db.Users {
			if u.Name == want {
				return fmt.Sprintf(textNameTaken, want, n)
			}
		}
		for _, g := range db.Groups {
			if g.Name == want {
				return fmt.Sprintf(textNameTaken, want, n)
			}
		}
	}
	return ""
}

// The floors of AGENT-LINUX-RUNTIME §1.
const (
	minKernelMajor, minKernelMinor = 5, 14
	minSystemd                     = 252
	// MinPolkit is the polkit floor, busask.MinPolkit, which this package can't import (its
	// tests import this one).
	MinPolkit = 122
)

func platformRefusal(sys LinuxSystem) string {
	need := func(what string) string { return fmt.Sprintf(textPlatform, what) }
	// Linux 5.14 or later.
	rel, err := sys.KernelRelease()
	if err != nil || !runhelper.KernelAtLeast(rel, minKernelMajor, minKernelMinor) {
		if err != nil {
			rel = "unknown"
		}
		return need(fmt.Sprintf("Linux 5.14 or later (this is %s)", rel))
	}
	// cgroup v2 only.
	if v2, err := sys.CgroupV2(); err != nil || !v2 {
		return need("the unified cgroup hierarchy (cgroup v2)")
	}
	// systemd 252 or later.
	sd := systemdVersion(sys)
	if n, err := strconv.Atoi(sd); err != nil || n < minSystemd {
		return need(fmt.Sprintf("systemd 252 or later (this is %s)", sd))
	}
	// polkit 122 or later, or no polkit.
	if pk, present := polkitVersion(sys); present {
		if n, ok := polkitNumber(pk); !ok || n < MinPolkit {
			return need(fmt.Sprintf("polkit 122 or later (this is %s)", pk))
		}
	}
	// dpkg, rpm or pacman.
	if !hasPackageManager(sys) {
		return need("dpkg, rpm or pacman as its package manager")
	}
	// vm.memfd_noexec below 2; an absent file is 0.
	if v, ok := memfdNoexec(sys); ok && v >= 2 {
		return need("vm.memfd_noexec below 2 (it is 2, so no program could run)")
	} else if !ok {
		// Unreadable is not absent: fail closed (chosen; not in the spec).
		return need("vm.memfd_noexec below 2 (it could not be read)")
	}
	return ""
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

func firstExisting(sys LinuxSystem, paths []string) string {
	for _, p := range paths {
		if sys.Exists(p) {
			return p
		}
	}
	return ""
}

// systemdVersion is the number on the first line of `systemctl --version`
// ("systemd 255 (255.4-1ubuntu8)"), or "unknown".
func systemdVersion(sys LinuxSystem) string {
	prog := firstExisting(sys, systemctlPaths)
	if prog == "" {
		return "unknown"
	}
	out, code, err := sys.Output(prog, "--version")
	if err != nil || code != 0 {
		return "unknown"
	}
	line, _, _ := strings.Cut(out, "\n")
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "systemd" {
		return "unknown"
	}
	if d := leadingDigits(f[1]); d != "" {
		return d
	}
	return "unknown"
}

// polkitVersion is polkit's version as `pkaction --version` says it
// ("pkaction version 124"), with present false where there is no polkit at
// all (no pkaction and no polkitd program). A polkit whose version can't be
// read is present with the version "unknown".
func polkitVersion(sys LinuxSystem) (version string, present bool) {
	prog := firstExisting(sys, pkactionPaths)
	if prog == "" {
		for _, p := range checker.PolkitdPrograms {
			if sys.Exists(p) {
				return "unknown", true
			}
		}
		return "", false
	}
	out, code, err := sys.Output(prog, "--version")
	if err != nil || code != 0 {
		return "unknown", true
	}
	f := strings.Fields(strings.TrimSpace(out))
	if len(f) == 0 {
		return "unknown", true
	}
	v := f[len(f)-1]
	if leadingDigits(v) == "" {
		return "unknown", true
	}
	return v, true
}

// polkitNumber is the whole number of a version that has no dot ("122"); a
// dotted one ("0.120", polkit before 121) is older than any floor.
func polkitNumber(v string) (int, bool) {
	if strings.Contains(v, ".") {
		return 0, true
	}
	n, err := strconv.Atoi(v)
	return n, err == nil
}

// hasPackageManager says whether dpkg, rpm or pacman is there with its
// database (chosen; not in the spec: the checker picks its manager by who
// owns polkitd's program, which a computer without polkit can't answer).
func hasPackageManager(sys LinuxSystem) bool {
	switch {
	case sys.Exists("/usr/bin/dpkg") && sys.Exists("/var/lib/dpkg/status"):
		return true
	case sys.Exists("/usr/bin/rpm") && (sys.Exists("/var/lib/rpm") || sys.Exists("/usr/lib/sysimage/rpm")):
		return true
	case sys.Exists("/usr/bin/pacman") && sys.Exists("/var/lib/pacman/local"):
		return true
	}
	return false
}

// memfdNoexec reads vm.memfd_noexec: an absent file (a kernel before 6.3)
// is 0. ok is false for a file that is there and can't be read as a number.
func memfdNoexec(sys LinuxSystem) (v int, ok bool) {
	if !sys.Exists(memfdFile) {
		return 0, true
	}
	b, err := sys.ReadFile(memfdFile)
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	return n, err == nil
}

// coreRefusal judges the core pattern by the run helper's own check
// (runhelper.CheckCorePattern; AGENT-LINUX-RUNTIME §8, "The handler"), which
// the helper makes again at each start.
func coreRefusal(sys LinuxSystem) string {
	b, err := sys.ReadFile(corePatternFile)
	if err != nil {
		return fmt.Sprintf(textCoreRead, err)
	}
	return coreHandlerText(string(b))
}

// coreHandlerText judges a core_pattern: "" is accepted.
func coreHandlerText(pat string) string {
	err := runhelper.CheckCorePattern(pat)
	var he *runhelper.CoreHandlerError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &he) && he.Apport:
		return textApport
	case errors.As(err, &he):
		return fmt.Sprintf(textHandler, he.Handler)
	}
	return fmt.Sprintf(textHandler, "a handler it could not read")
}

func mqueueRefusal(sys LinuxSystem) string {
	if private, err := sys.PrivateMqueue(); err == nil && private {
		return ""
	}
	return fmt.Sprintf(textPlatform, fmt.Sprintf("a systemd that gives each service its own message queues (/dev/mqueue); this one (%s) doesn't, so a program run with a secret could leave a message other programs read", systemdVersion(sys)))
}

// tpmRefusal is the TPM 2.0 check (AGENT-LINUX-RUNTIME §5, "The TPM
// check"), decided by syscred.DecideInstall on what `systemd-creds has-tpm2`
// said: "" passes, and hostKey says the key is to be sealed to the host key
// only (--no-tpm, with no TPM 2.0). The texts are syscred's.
func tpmRefusal(sys LinuxSystem, name string, noTPM bool) (hostKey bool, text string) {
	prog := firstExisting(sys, credsPaths)
	if prog == "" {
		return false, syscred.TextUnreadable
	}
	out, code, err := sys.Output(prog, "has-tpm2")
	if err != nil {
		return false, syscred.TextUnreadable
	}
	v := syscred.DecideInstall(syscred.ClassifyHasTPM2(out, code), noTPM, func() error { return sys.TrialSeal(name) })
	return v.Stop == "" && v.Mode == syscred.ModeHost, v.Stop
}
