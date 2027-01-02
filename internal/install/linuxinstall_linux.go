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
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	runpkg "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runhelper"
	"github.com/vettid/vettid-agent/internal/syscred"
)

// FileStat is what the checks need of a file.
type FileStat struct {
	Regular bool  // a regular file
	Dir     bool  // a folder
	Exec    bool  // some execute bit is set
	Size    int64 // bytes
}

// LinuxSystem is everything the checks read or try on the computer; tests
// give a fake. No method uses PATH: every program is named by its path.
type LinuxSystem interface {
	// Euid is the effective user id.
	Euid() int
	// ReadFile reads a file (at most a small size).
	ReadFile(p string) ([]byte, error)
	// Stat looks at p, following links or not. exists is false only when
	// the file is not there (ENOENT, ENOTDIR); any other error is err, and
	// says nothing about whether it is there.
	Stat(p string, follow bool) (st FileStat, exists bool, err error)
	// ReadDir lists a folder's entries.
	ReadDir(p string) ([]string, error)
	// KernelRelease is uname's release.
	KernelRelease() (string, error)
	// CgroupV2 says whether /sys/fs/cgroup is the unified hierarchy.
	CgroupV2() (bool, error)
	// Output runs the program at the absolute path prog with args and
	// returns its standard output and its exit code; the error is for a
	// program that could not be run, ran too long, was ended by a signal or
	// wrote more than it is read.
	Output(prog string, args ...string) (out string, code int, err error)
	// HasTPM2 is what `systemd-creds has-tpm2` says, read for this
	// systemd's version.
	HasTPM2() (syscred.Kind, error)
	// TrialSeal tries to seal a throwaway key with the TPM 2.0 alone for
	// pairing n, making nothing. An error wrapping syscred.ErrTrialSealFailed
	// says systemd-creds ran and the seal failed; any other says nothing
	// about the TPM.
	TrialSeal(n string) error
	// PrivateMqueue says whether a unit with PrivateIPC=yes has its own
	// /dev/mqueue (AGENT-LINUX-RUNTIME §8). An error means it could not be
	// told.
	PrivateMqueue() (bool, error)
	// NoSwap says whether a tmpfs takes the noswap option here, tried in a
	// private mount namespace (AGENT-LINUX-RUNTIME §8). false with no error
	// is "the option is not known"; any other failure is the error.
	NoSwap() (bool, error)
	// CheckRunPaths checks the --run-path folders as the service does at
	// each start (AGENT-LINUX-RUNTIME §8, AGENT-PLAN §4.9): at most 16, each
	// an existing folder that only an administrator can change, with every
	// folder above it, so neither the member nor any other account that
	// isn't an administrator can. It returns the folders with their links
	// resolved, which are what is written down.
	CheckRunPaths(paths []string) ([]string, error)
}

// LinuxOptions are install's flags.
type LinuxOptions struct {
	Name    string
	Member  string
	Yes     bool
	Upgrade bool
	NoTPM   bool
	// RunPath and RunEnv are the flags as given; CheckLinux checks them and
	// puts the result in the plan.
	RunPath []string
	RunEnv  []string
}

// LinuxPlan is what the checks found, for the parts that come after them.
type LinuxPlan struct {
	Options LinuxOptions
	// MemberUID is the member's uid (zero for --upgrade, which checks nothing here).
	MemberUID uint32
	// MemberName is the member's account name, as /etc/passwd has it.
	MemberName string
	// RunPath is the --run-path folders, checked, with their links resolved.
	RunPath []string
	// RunEnv is the --run-env variables, checked.
	RunEnv map[string]string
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
	// The texts below are not in a specification (chosen; not in the spec).
	textInstalled    = "A connector of this name is already installed on this computer (%s). Choose another name, or remove that one first. Nothing was installed."
	textNameTaken    = "The user or group %s already exists on this computer, and the connector would make an account of that name for the pairing %s. Choose another name. Nothing was installed."
	textAccountsRead = "The connector could not read the accounts of this computer (%s), so it can't check the member. Nothing was installed."
	textCoreRead     = "The connector could not read where this computer hands the memory of crashed programs (%s), so it can't tell whether a secret would be protected. Nothing was installed."
	textCoreEmpty    = "This computer's core pattern is empty, so the connector can't tell where the memory of a crashed program goes, and a program run with a secret could leave the secret where the connector can't protect it. Nothing was installed."
	textLook         = "The connector could not look at %s (%s), so it can't tell whether this computer can run it. Nothing was installed."
	textMemberRoot   = "%s is the administrator account (uid 0), and the connector in its own account can't protect anything from the administrator. Choose the account the agent runs in, which is not an administrator's. Nothing was installed."
	textMemberNobody = "%s is the account for nobody (uid 65534), which many programs share, so the connector can't use it as the member. Choose the account the agent runs in. Nothing was installed."
	textMemberNoUID  = "%s has the uid 4294967295, which the system takes to mean no uid at all, so the connector can't use it as the member. Choose the account the agent runs in. Nothing was installed."
	textMemberTwice  = "%s is on more than one line of /etc/passwd, so the connector can't tell which account it is. Nothing was installed."
	textMemberUIDTwo = "%s has a uid (%d) that another name in /etc/passwd has too, so the connector can't tell which of them is the member. Nothing was installed."
	textSwapProbe    = "The connector could not try whether this computer can keep the connector's run folder out of swap (%s). Nothing was installed."
	textMqueueProbe  = "The connector could not check whether this systemd (%s) gives each service its own message queues (/dev/mqueue): %s. Nothing was installed."
	textMemfdRead    = "vm.memfd_noexec below 2 (it could not be read)"
	// textRunEnvForm is the Windows install's text for a --run-env that is
	// not NAME=VALUE.
	textRunEnvForm = "--run-env: give each as NAME=VALUE, with a name"
	// The texts for bytes that are not UTF-8 (chosen; not in the spec). The
	// value is never printed.
	textRunPathUTF8 = "--run-path: give each folder as text in UTF-8"
	textRunEnvUTF8  = "--run-env: give each as text in UTF-8"
)

const mqueueWhat = "a systemd that gives each service its own message queues (/dev/mqueue); this one (%s) doesn't, so a program run with a secret could leave a message other programs read"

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
)

// Where polkit's D-Bus service file may be (chosen; not in the spec): the
// folders D-Bus reads system services from.
var polkitServiceFiles = []string{
	"/usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service",
	"/usr/local/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service",
	"/etc/dbus-1/system-services/org.freedesktop.PolicyKit1.service",
	"/lib/dbus-1/system-services/org.freedesktop.PolicyKit1.service",
	"/run/dbus-1/system-services/org.freedesktop.PolicyKit1.service",
}

// The package managers' tools and databases (chosen; not in the spec).
const (
	dpkgTool      = "/usr/bin/dpkg"
	dpkgStatus    = "/var/lib/dpkg/status"
	rpmTool       = "/usr/bin/rpm"
	pacmanTool    = "/usr/bin/pacman"
	pacmanLocalDB = "/var/lib/pacman/local"
)

var rpmDatabases = []string{"/var/lib/rpm", "/usr/lib/sysimage/rpm"}

// The files the checks read.
const (
	passwdFile      = "/etc/passwd"
	groupFile       = "/etc/group"
	corePatternFile = "/proc/sys/kernel/core_pattern"
	memfdFile       = "/proc/sys/vm/memfd_noexec"
	agentConfigDir  = "/etc/vettid-agent"
)

// maxAnswer bounds the line read as the person's answer.
const maxAnswer = 256

// esc makes text from the system safe to print: a control character, a
// character that is not valid UTF-8 and the line and paragraph separators
// are written as \x.. or \u....; ordinary text is unchanged.
func esc(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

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

// looker is the checks' way to look at files: a look that fails for any
// reason but "not there" is kept, and refuses the install (textLook).
type looker struct {
	sys  LinuxSystem
	path string
	err  error
}

func (l *looker) stat(p string, follow bool) (FileStat, bool) {
	st, ok, err := l.sys.Stat(p, follow)
	if err != nil {
		if l.err == nil {
			l.path, l.err = p, err
		}
		return FileStat{}, false
	}
	return st, ok
}

func (l *looker) keep(p string, err error) {
	if l.err == nil {
		l.path, l.err = p, err
	}
}

// refusal is the text for the first look that failed, or "".
func (l *looker) refusal() string {
	if l.err == nil {
		return ""
	}
	return fmt.Sprintf(textLook, esc(l.path), esc(l.err.Error()))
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
	// What is written down is text: a name or value that is not valid UTF-8
	// would be stored changed, so it is refused (the value is not printed).
	for _, p := range o.RunPath {
		if !utf8.ValidString(p) {
			fmt.Fprintf(stderr, "vettid-agent install: %s\n", textRunPathUTF8)
			return nil, 2
		}
	}
	for _, v := range o.RunEnv {
		if !utf8.ValidString(v) {
			fmt.Fprintf(stderr, "vettid-agent install: %s\n", textRunEnvUTF8)
			return nil, 2
		}
	}
	// The run variables and the run path, checked as the service checks
	// them at each start (the texts are internal/run's, as on Windows; a
	// value is never printed).
	env, err := parseRunEnv(o.RunEnv)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent install: %s\n", esc(err.Error()))
		return nil, 2
	}
	var runPath []string
	if len(o.RunPath) > 0 {
		if runPath, err = sys.CheckRunPaths(o.RunPath); err != nil {
			fmt.Fprintf(stderr, "vettid-agent install: %s\n", esc(err.Error()))
			return nil, 2
		}
		// The paths with their links resolved are what is stored; a link
		// may lead to a name that is not UTF-8.
		for _, p := range runPath {
			if !utf8.ValidString(p) {
				fmt.Fprintf(stderr, "vettid-agent install: %s\n", textRunPathUTF8)
				return nil, 2
			}
		}
	}
	lk := &looker{sys: sys}
	// checked runs one check and gives the look that failed, if any, before
	// the check's own text.
	checked := func(f func() string) string {
		t := f()
		if r := lk.refusal(); r != "" {
			return r
		}
		return t
	}
	db, err := readAccounts(sys)
	if err != nil {
		return fail(fmt.Sprintf(textAccountsRead, esc(err.Error())))
	}
	if text := checked(func() string { return nameTaken(lk, db, o.Name) }); text != "" {
		return fail(text)
	}
	member, text := memberOf(db, o.Member)
	if text != "" {
		return fail(text)
	}
	if text := checked(func() string { return platformRefusal(lk) }); text != "" {
		return fail(text)
	}
	if text := coreRefusal(sys); text != "" {
		return fail(text)
	}
	if text := mqueueRefusal(sys); text != "" {
		return fail(text)
	}
	plan := &LinuxPlan{Options: o, MemberUID: member.UID, MemberName: member.Name, RunPath: runPath, RunEnv: env}
	noswap, err := sys.NoSwap()
	if err != nil {
		return fail(fmt.Sprintf(textSwapProbe, esc(err.Error())))
	}
	plan.NoSwap = noswap
	if !noswap {
		fmt.Fprintln(stdout, textNoSwap)
	}
	// The TPM: what systemd-creds says decides here, and a trial seal, for
	// a computer that needs one, waits until the person has agreed.
	kind, err := sys.HasTPM2()
	if err != nil {
		return fail(syscred.TextUnreadable)
	}
	decide := func() (syscred.Verdict, bool) {
		v := syscred.DecideInstall(kind, o.NoTPM, func() error { return sys.TrialSeal(o.Name) })
		return v, v.Stop == "" && v.Mode == syscred.ModeHost
	}
	if !syscred.NeedsTrial(kind) {
		v, host := decide()
		if v.Stop != "" {
			return fail(v.Stop)
		}
		plan.HostKey = host
	}
	fmt.Fprintf(stdout, "The connector for pairing %s will be installed for the account %s (uid %d).\n", o.Name, esc(member.Name), member.UID)
	if !o.Yes {
		fmt.Fprint(stdout, "Is this the account the agent runs in? Install it? [y/N] ")
		line, rerr := bufio.NewReader(io.LimitReader(stdin, maxAnswer)).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); (rerr != nil && rerr != io.EOF) || (a != "y" && a != "yes") {
			fmt.Fprintln(stdout, "Nothing was installed.")
			return nil, 1
		}
	}
	if syscred.NeedsTrial(kind) {
		v, host := decide()
		if v.Stop != "" {
			return fail(v.Stop)
		}
		plan.HostKey = host
	}
	return plan, 0
}

// parseRunEnv reads the --run-env flags, each NAME=VALUE, and checks them as
// the service does (internal/runpkg.CheckRunVars: at most 32, each name once
// and allowed, each value at most 4,096 bytes with no NUL). An error names a
// variable, never a value.
func parseRunEnv(flags []string) (map[string]string, error) {
	if len(flags) == 0 {
		return nil, nil
	}
	vars := make([]runpkg.Var, 0, len(flags))
	for _, f := range flags {
		n, v, ok := strings.Cut(f, "=")
		if !ok || n == "" {
			return nil, errors.New(textRunEnvForm)
		}
		vars = append(vars, runpkg.Var{Name: n, Value: v})
	}
	if err := runpkg.CheckRunVars(vars); err != nil {
		return nil, err
	}
	env := make(map[string]string, len(vars))
	for _, v := range vars {
		env[v.Name] = v.Value
	}
	return env, nil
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

// memberOf finds the member in /etc/passwd: text is the refusal, "" if it
// is a local account the connector can use. The member is refused when it
// is uid 0, 65534 or 4294967295, when its name is on more than one line, and when its
// uid has more than one name (chosen; not in the spec). System accounts
// such as bin are allowed.
func memberOf(db *admincheck.Accounts, name string) (u admincheck.User, text string) {
	var found []admincheck.User
	for _, x := range db.Users {
		if x.Name == name {
			found = append(found, x)
		}
	}
	switch {
	case len(found) == 0:
		return u, fmt.Sprintf(textNotLocal, esc(name))
	case len(found) > 1:
		return u, fmt.Sprintf(textMemberTwice, esc(name))
	}
	u = found[0]
	switch {
	case u.UID == 0:
		return u, fmt.Sprintf(textMemberRoot, esc(name))
	case u.UID == 65534:
		return u, fmt.Sprintf(textMemberNobody, esc(name))
	case u.UID == 4294967295: // (uid_t)-1: "no change" to the kernel
		return u, fmt.Sprintf(textMemberNoUID, esc(name))
	}
	for _, x := range db.Users {
		if x.UID == u.UID && x.Name != name {
			return u, fmt.Sprintf(textMemberUIDTwo, esc(name), u.UID)
		}
	}
	return u, ""
}

// nameTaken is the refusal text for a pairing name that is installed
// already, or whose <h> collides with an existing user or group
// (AGENT-LINUX-RUNTIME §2): any of the names the install would make.
// "" means free.
func nameTaken(lk *looker, db *admincheck.Accounts, n string) string {
	dir := path.Join(agentConfigDir, n)
	if _, ok := lk.stat(dir, false); ok {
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
	// MinPolkit is the polkit floor, busask.MinPolkit, which this package
	// can't import (its tests import this one).
	MinPolkit = 122
)

func platformRefusal(lk *looker) string {
	sys := lk.sys
	need := func(what string) string { return fmt.Sprintf(textPlatform, what) }
	// Linux 5.14 or later.
	rel, err := sys.KernelRelease()
	if err != nil || !runhelper.KernelAtLeast(rel, minKernelMajor, minKernelMinor) {
		if err != nil {
			rel = "unknown"
		}
		return need(fmt.Sprintf("Linux 5.14 or later (this is %s)", esc(rel)))
	}
	// cgroup v2 only.
	if v2, err := sys.CgroupV2(); err != nil || !v2 {
		return need("the unified cgroup hierarchy (cgroup v2)")
	}
	// systemd 252 or later.
	sd := systemdVersion(lk)
	if n, err := strconv.Atoi(sd); err != nil || n < minSystemd {
		return need(fmt.Sprintf("systemd 252 or later (this is %s)", sd))
	}
	// polkit 122 or later, or no polkit.
	if pk, present := polkitVersion(lk); present {
		if n, ok := polkitNumber(pk); !ok || n < MinPolkit {
			return need(fmt.Sprintf("polkit 122 or later (this is %s)", esc(pk)))
		}
	}
	// dpkg, rpm or pacman.
	if !hasPackageManager(lk) {
		return need("dpkg, rpm or pacman as its package manager")
	}
	// vm.memfd_noexec below 2; an absent file is 0.
	if v, ok := memfdNoexec(lk); !ok || v < 0 {
		return need(textMemfdRead)
	} else if v >= 2 {
		return need("vm.memfd_noexec below 2 (it is 2, so no program could run)")
	}
	return ""
}

func firstExisting(lk *looker, paths []string) string {
	for _, p := range paths {
		if st, ok := lk.stat(p, true); ok && st.Regular && st.Exec {
			return p
		}
	}
	return ""
}

// The version lines read: the number may carry dotted parts and a
// distribution's suffix that starts with a digit; "252~rc1" and the like
// are not releases. After a space the rest of the line is free.
var pkactionVersionRE = regexp.MustCompile(`^pkaction version ([0-9]{1,6}(\.[0-9]+)*)(-[0-9][0-9A-Za-z.+_-]*)?( .*)?$`)

// systemdVersion is the number on the first line of `systemctl --version`
// ("systemd 255 (255.4-1ubuntu8)"), read strictly by syscred, or "unknown".
func systemdVersion(lk *looker) string {
	prog := firstExisting(lk, systemctlPaths)
	if prog == "" {
		return "unknown"
	}
	out, code, err := lk.sys.Output(prog, "--version")
	if err != nil || code != 0 {
		return "unknown"
	}
	if n, ok := syscred.ParseSystemdVersion(out); ok {
		return strconv.Itoa(n)
	}
	return "unknown"
}

// polkitVersion is polkit's version as `pkaction --version` says it
// ("pkaction version 124"), with present false where there is no polkit at
// all: no pkaction, no polkitd program and no D-Bus service file for it.
// A polkit whose version can't be read is present with the version
// "unknown". polkitd is not asked over D-Bus.
func polkitVersion(lk *looker) (version string, present bool) {
	prog := firstExisting(lk, pkactionPaths)
	if prog == "" {
		for _, p := range append(append([]string{}, checker.PolkitdPrograms...), polkitServiceFiles...) {
			if _, ok := lk.stat(p, false); ok {
				return "unknown", true
			}
		}
		return "", false
	}
	out, code, err := lk.sys.Output(prog, "--version")
	if err != nil || code != 0 {
		return "unknown", true
	}
	line, _, _ := strings.Cut(out, "\n")
	m := pkactionVersionRE.FindStringSubmatch(strings.TrimSuffix(line, "\r"))
	if m == nil {
		return "unknown", true
	}
	return m[1], true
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

// hasPackageManager says whether dpkg, rpm or pacman is there: its tool an
// executable regular file, and its database holding something (chosen; not
// in the spec: the checker picks its manager by who owns polkitd's program,
// which a computer without polkit can't answer).
func hasPackageManager(lk *looker) bool {
	tool := func(p string) bool {
		st, ok := lk.stat(p, true)
		return ok && st.Regular && st.Exec
	}
	if tool(dpkgTool) {
		if st, ok := lk.stat(dpkgStatus, true); ok && st.Regular && st.Size > 0 {
			return true
		}
	}
	if tool(rpmTool) {
		for _, db := range rpmDatabases {
			if st, ok := lk.stat(db, true); ok && st.Dir {
				if names, err := lk.sys.ReadDir(db); err != nil {
					lk.keep(db, err)
				} else if len(names) > 0 {
					return true
				}
			}
		}
	}
	if tool(pacmanTool) {
		if st, ok := lk.stat(pacmanLocalDB, true); ok && st.Dir {
			if names, err := lk.sys.ReadDir(pacmanLocalDB); err != nil {
				lk.keep(pacmanLocalDB, err)
			} else if len(names) > 0 {
				return true
			}
		}
	}
	return false
}

// memfdNoexec reads vm.memfd_noexec: an absent file (a kernel before 6.3)
// is 0. ok is false for a file that is there and can't be read as a number.
func memfdNoexec(lk *looker) (v int, ok bool) {
	if _, there := lk.stat(memfdFile, true); !there {
		return 0, lk.err == nil
	}
	b, err := lk.sys.ReadFile(memfdFile)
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
		return fmt.Sprintf(textCoreRead, esc(err.Error()))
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
	case errors.As(err, &he) && he.Empty:
		return textCoreEmpty
	case errors.As(err, &he):
		return fmt.Sprintf(textHandler, esc(he.Handler))
	}
	return fmt.Sprintf(textHandler, "a handler it could not read")
}

// mqueueRefusal is the check of a private /dev/mqueue under PrivateIPC=yes
// (AGENT-LINUX-RUNTIME §8). A probe that can't be made has a text of its
// own: "this one doesn't" might be untrue.
func mqueueRefusal(sys LinuxSystem) string {
	lk := &looker{sys: sys}
	private, err := sys.PrivateMqueue()
	if err == nil && private {
		return ""
	}
	sd := systemdVersion(lk)
	if err != nil {
		return fmt.Sprintf(textMqueueProbe, sd, esc(err.Error()))
	}
	return fmt.Sprintf(textPlatform, fmt.Sprintf(mqueueWhat, sd))
}
