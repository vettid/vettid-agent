package admincheck

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// The administrator check of the run helper (AGENT-LINUX-RUNTIME §11.1,
// §11.2, §11.3 and §11.5), without the system bus: no polkit and no logind
// (those come from the policy checker's result file, a later part; the
// seam is Config.External). Everything it reads or runs goes through Sys,
// so the logic is tested with fixtures and the real reads in the root
// tests.

// Sys is what the checks touch. Every method that reads a file judges its
// path as §11.1 asks: links resolved, and the file and every folder above
// it root-owned and not writable by the member or by every user.
type Sys interface {
	// Input reads a file the checks rely on, up to max bytes, with the
	// owner and mode of the file and of every folder on its resolved path
	// (the chain, judged by ChainChangeable). A file that is not there is
	// fs.ErrNotExist.
	Input(path string, max int) (data []byte, chain []FileInfo, err error)
	// InputDir lists a folder the checks rely on, with its chain.
	InputDir(path string) (names []string, chain []FileInfo, err error)
	// Chain is the chain of path, or of its nearest folder that exists.
	Chain(path string) ([]FileInfo, error)
	// Stat is the owner and mode of path, links followed; absent is
	// fs.ErrNotExist.
	Stat(path string) (FileInfo, error)
	// FindSetuid gives the resolved paths of the setuid programs with
	// these names in the folders of §11.2, each once.
	FindSetuid(names []string) ([]string, error)
	// CheckRoot is §6's folder checks on path (a root-owned file in
	// root-owned folders no other account can change).
	CheckRoot(path string) error
	// Exec runs a program by its absolute path with only LC_ALL=C and
	// PATH=/usr/bin:/bin, standard input from /dev/null, at most 4 s and
	// 1 MiB of output (inside ctx).
	Exec(ctx context.Context, program string, args []string) (ExecResult, error)
	// Probe makes the access probes of §11.5 as the member.
	Probe(ctx context.Context, who Subject, targets []ProbeTarget) []ProbeResult
}

// FileInfo is a file's owner and mode.
type FileInfo struct {
	UID, GID uint32
	Mode     uint32 // the permission bits, setuid, setgid and sticky
	// ACL is the access list (the system.posix_acl_access attribute's
	// bytes), if the entry has one; ACLBad says it has an attribute that
	// could not be read, so no judgment can be made of it.
	ACL    string
	ACLBad bool
}

// ExecResult is a finished program.
type ExecResult struct {
	Stdout, Stderr string
	Code           int
	TimedOut       bool
	TooLong        bool
}

// ProbeTarget is a root service's socket or a root-only file the member
// must not reach.
type ProbeTarget struct {
	Name   string // the service's name for a reason
	Path   string
	Socket bool // a socket to connect to; else a file to open for reading
}

// ProbeStatus is what a probe found.
type ProbeStatus int

// The statuses: reached, not reachable, or could not be judged (a timeout,
// a denial the file's owner, mode and access list would not make, an error).
const (
	ProbeNo ProbeStatus = iota
	ProbeReached
	ProbeCouldNot
)

// ProbeResult is one probe's answer.
type ProbeResult struct {
	Target   ProbeTarget
	Status   ProbeStatus
	Resolved string // the path with its links resolved
}

// External is a part of the check that is not made here, from a file the
// policy checker writes (§11.4): reasons and not-checked words already in
// their code form. A helper that has none passes nil; a missing, stale or
// unreadable result is then that part's to report as not checked.
type External func(ctx context.Context) ExternalResult

// ExternalResult is what External gives.
type ExternalResult struct {
	Admin, NotChecked, Reported []string
	// Detail is what a not-checked code is about, already made safe: the
	// process of the held-groups code (its pid and program) or the rules file
	// and line of rule_reaches_process; no other code has one.
	Detail string
	// ManagerPID and ManagerStart are the user manager the checker read
	// while it scanned the groups the member holds, from a result the helper
	// accepted for this request; the helper's own scan uses them for the
	// "(sd-pam)" exemption and drops them. Zero for none. Merge ignores them.
	ManagerPID   int
	ManagerStart uint64
}

// Config is one check's inputs.
type Config struct {
	Sys Sys
	// MemberUID is the member's; Service are the connector's and the
	// runners' uids (§11.3, "held to more").
	MemberUID uint32
	Service   []uint32
	// Refusing is the list of refusing groups (the channel's).
	Refusing []string
	// Report collects the reported settings too (install and the elevated
	// status); a run start asks only what refuses.
	Report   bool
	External External
	// ExternalByCaller says the caller makes the External part itself,
	// after Run, and merges it with Merge: Run then neither calls External
	// nor adds "external:polkit" for its absence. The wait for that part
	// is then the caller's own, apart from Overall (AGENT-LINUX-CHECKER
	// §4: the checker's wait is separate from the sudo bound).
	ExternalByCaller bool
}

// UnitHidden are the paths the helper's unit hides from it (its own
// ProtectHome=yes, PrivateTmp=yes, InaccessiblePaths= and
// TemporaryFileSystem=): a program that reads them there sees an empty or
// missing place, so what the check reads, or sudo reads for it, under one
// would be judged on nothing. The list is kept in step with
// install.RunHelperServiceText by a test there.
//
// "/dev" is there for PrivateDevices=yes, which gives the unit a minimal
// /dev of its own (no input lives there; listing it keeps the test that
// derives the list from the unit honest about every option that hides).
//
// "/run/systemd" is all of it: the unit puts an empty tmpfs over the folder
// (systemd's private socket and Manager socket, the userdb sockets and every
// other entry are not there), and binds back only the journal's three
// sockets, the resolver's copy folder with the kept sockets, and the empty
// nodes, none of which the check reads; the whole folder counts as unread,
// which only errs towards "could not check". A path under it that is not there is hidden, so the absence of
// /run/systemd/private is no sign of anything.
var UnitHidden = []string{"/home", "/root", "/run/user", "/tmp", "/var/tmp", "/dev", "/dev/shm", "/run/dbus", "/run/systemd"}

// ResolvedHidden gives the link-resolved form of each UnitHidden entry that
// differs from it (/home -> /var/home on some systems): a path reached by
// the resolved name is as hidden as the one the unit names. eval is
// filepath.EvalSymlinks; an entry that can't be resolved (it is not there)
// adds nothing.
func ResolvedHidden(eval func(string) (string, error)) []string {
	var out []string
	for _, d := range UnitHidden {
		if r, err := eval(d); err == nil && r != d && r != "" && r != "/" && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

// maxSudoersReads bounds the files and folders one check's sudoers include
// walk reads in all (chosen; not in the spec).
const maxSudoersReads = 512

// Bounds of §11.3 and §11.2.
const (
	// Overall is the checks' whole time; each sudo call's 4 s is inside it.
	Overall = 10 * time.Second
	// RetryAfter is the least time between two checks after one could not
	// be completed (chosen in §11.3).
	RetryAfter = time.Minute
)

const (
	nobodyUID  = 65534
	maxInput   = 8 << 20
	pamMaxName = 64
)

var sudoDirsNames = []string{"sudo", "sudo.ws", "sudo-rs"}

var pamServices = []string{"sudo", "sudo-i", "su", "su-l", "doas", "polkit-1"}

var consoleAppRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// workerBusy is set while a check's work is running, a timed-out one
// included: a check that finds it set is refused at once, so work that does
// not return (a read that blocks) can't pile up behind the bound.
//
// The slot has one holder for the check's work and one more for each probe
// thread that was left behind at the deadline: it is free only when every
// one of them has returned (AGENT-LINUX-RUNTIME §11.5: a probe that does
// not return, a connect or open that blocks, must not pile up either).
var slot struct {
	mu    sync.Mutex
	users int
}

// takeSlot takes the slot for a check's work; false: it is in use.
func takeSlot() bool {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.users > 0 {
		return false
	}
	slot.users = 1
	return true
}

// holdSlot adds a holder (a probe thread); giveSlot ends one.
func holdSlot() { slot.mu.Lock(); slot.users++; slot.mu.Unlock() }
func giveSlot() { slot.mu.Lock(); slot.users--; slot.mu.Unlock() }

// slotBusy says whether any holder is left.
func slotBusy() bool { slot.mu.Lock(); defer slot.mu.Unlock(); return slot.users > 0 }

// Run makes the checks of §11.1 that need no bus, under Overall.
func (cf Config) Run(ctx context.Context) Outcome {
	ctx, cancel := context.WithTimeout(ctx, Overall)
	defer cancel()
	late := func() Outcome {
		c := &Collector{}
		c.NotChecked(NTimeout, "")
		return c.Outcome()
	}
	if !takeSlot() {
		return late() // an earlier check's work has not returned yet
	}
	k := &checkRun{cf: cf, c: &Collector{}, ctx: ctx}
	// The checks run apart from the bound: at the deadline the caller gets
	// not checked without waiting for a read that does not return (the
	// work left behind is not looked at again, and keeps the slot until it
	// returns).
	done := make(chan Outcome, 1)
	go func() {
		// The slot is given back exactly once, before the answer is sent: a
		// second release after it could free the slot of a check that took
		// it in between.
		finished := false
		defer func() {
			if !finished {
				// The work ended without an answer (a runtime exit of the
				// goroutine): not checked, not a wait for the bound.
				giveSlot()
				done <- late()
			}
		}()
		k.all(ctx)
		if ctx.Err() != nil {
			k.c.NotChecked(NTimeout, "")
		}
		out := k.c.Outcome()
		finished = true
		giveSlot()
		done <- out
	}()
	var out Outcome
	select {
	case out = <-done:
	case <-ctx.Done():
		out = late()
	}
	if !cf.Report {
		out.Reported = nil
	}
	return out
}

// MemberAdmin says whether an outcome is admin for the member: a reason
// other than the service accounts' own.
func (o Outcome) MemberAdmin() bool {
	if o.Result != OutAdmin {
		return false
	}
	for _, r := range o.Reasons {
		if !ServiceReason(r) {
			return true
		}
	}
	return false
}

type checkRun struct {
	cf  Config
	c   *Collector
	ctx context.Context // the check's bound, for the walks that read many files
	// sudoersReads counts the files and folders the sudoers include walk has
	// read; it is bounded in all (maxSudoersReads).
	sudoersReads int
	// atInclude: the libpam knows @include (atIncludeSupported).
	atInclude, atIncludeKnown bool
	acc                       *Accounts
	// facts gathered for the empty-password judgment
	member     Subject
	rules      []*Rules
	doas       []DoasRule
	sudoJudge  sudoJudge
	sawNullok  bool
	bins       []sudoBin // the original sudos whose rules were read
	pending    []pendingChain
	shadow     map[string][]string
	haveShadow bool
}

// ChainChangeable says whether the subject can change what a chain
// describes: a file or folder that is not root's, or that the subject or
// every user can write (§11.1, "an input the checks read that the member
// can change"; polkit's own account for its rules folders comes with the
// polkit part).
func ChainChangeable(s Subject, chain []FileInfo) bool {
	yes, unknown := ChainState(s, chain)
	return yes || unknown
}

// ChainState is ChainChangeable with what can't be judged told apart: an
// access list that can't be read or parsed on some entry is unknown, unless
// another entry already makes the chain changeable.
func ChainState(s Subject, chain []FileInfo) (changeable, unknown bool) {
	for _, fi := range chain {
		if fi.UID != 0 {
			return true, false
		}
		yes, unk := canWriteACL(s, fi)
		if yes {
			return true, false
		}
		unknown = unknown || unk
	}
	return false, unknown
}

type pendingChain struct {
	class string
	chain []FileInfo
}

// judge records that class's chain was read: judged now, or when the
// member is known (the first files read are the account files).
func (k *checkRun) judge(class string, chain []FileInfo) {
	if k.acc == nil {
		k.pending = append(k.pending, pendingChain{class, chain})
		return
	}
	yes, unknown := ChainState(k.member, chain)
	switch {
	case yes:
		k.c.Admin(RInputChangeable, class)
	case unknown:
		k.c.NotChecked(NInput, class)
	}
}

// judgeMissing judges the folder a missing input would be made in.
func (k *checkRun) judgeMissing(class, p string) {
	ch, err := k.cf.Sys.Chain(p)
	if err != nil {
		k.c.NotChecked(NUnreadable, class)
		return
	}
	k.judge(class, ch)
}

func (k *checkRun) input(class, p string, max int) ([]byte, bool) {
	data, chain, err := k.cf.Sys.Input(p, max)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// A file that is not there can be made by whoever can change its
		// folder: the nearest folder that exists is judged like a file's
		// chain (§11.1, an input the member can change).
		k.judgeMissing(class, p)
		return nil, false
	case err != nil:
		k.c.NotChecked(NUnreadable, class)
		return nil, false
	}
	k.judge(class, chain)
	return data, true
}

func (k *checkRun) all(ctx context.Context) {
	cf := k.cf
	if cf.MemberUID == 0 {
		k.c.Admin(RUIDZero, "")
		return
	}
	if cf.MemberUID == nobodyUID {
		k.c.Admin(RUIDOverflow, "")
		return
	}
	pw, ok1 := k.input("passwd", "/etc/passwd", maxInput)
	gr, ok2 := k.input("group", "/etc/group", maxInput)
	if !ok1 || !ok2 {
		// Either file is always there; one that is not is not judged.
		k.c.NotChecked(NUnreadable, "accounts")
		return
	}
	acc, err := ParseAccounts(string(pw), string(gr))
	if err != nil {
		k.c.NotChecked(NUnparsed, "accounts")
		return
	}
	member, ok := acc.SubjectByUID(cf.MemberUID)
	if !ok {
		k.c.NotChecked(NGroups, "")
		return
	}
	k.acc, k.member = acc, member
	for _, p := range k.pending {
		k.judge(p.class, p.chain)
	}
	k.pending = nil
	k.groups()
	k.usrLocal()
	k.shadowFile()
	if ctx.Err() != nil {
		return
	}
	k.sudo(ctx)
	k.doasRules()
	k.pam()
	if ctx.Err() != nil {
		return
	}
	k.emptyPasswords()
	k.serviceAccounts(ctx)
	k.probes(ctx)
	if cf.ExternalByCaller {
		return
	}
	if cf.External == nil {
		// Polkit and logind are asked by the policy checker, whose result
		// a later part reads; until a helper has one, that half of the
		// check is not made, so nothing it reads can be clear (§11.1:
		// every check fails closed).
		k.c.NotChecked(NExternal, "polkit")
		return
	}
	ex := cf.External(ctx)
	// Whatever the source gives goes through Name: a code is a word and a
	// short name from a fixed alphabet, never a file's text.
	for _, r := range ex.Admin {
		k.c.addTo(&k.c.admin, normalCode(r))
	}
	for _, r := range ex.NotChecked {
		k.c.addTo(&k.c.notChecked, normalCode(r))
	}
	for _, r := range ex.Reported {
		k.c.addTo(&k.c.reported, normalCode(r))
	}
}

// Merge adds an External part's result to the outcome of a check made with
// ExternalByCaller, exactly as one Run with that part in it would have
// collected them: the member's admin reasons decide first, then not
// checked, and what the part reports goes through Name. It is for a check
// that came out clear without it: a check that stopped early (accounts it
// could not read) never reaches the part in a whole run, and its caller
// asks nothing of it.
func Merge(o Outcome, ex ExternalResult) Outcome {
	c := &Collector{}
	switch o.Result {
	case OutAdmin:
		c.admin = append(c.admin, o.Reasons...)
	case OutNotChecked:
		for _, r := range o.Reasons {
			if ServiceReason(r) {
				c.admin = append(c.admin, r)
			} else {
				c.notChecked = append(c.notChecked, r)
			}
		}
	}
	c.reported = append(c.reported, o.Reported...)
	for _, r := range ex.Admin {
		c.addTo(&c.admin, normalCode(r))
	}
	for _, r := range ex.NotChecked {
		c.addTo(&c.notChecked, normalCode(r))
	}
	for _, r := range ex.Reported {
		c.addTo(&c.reported, normalCode(r))
	}
	m := c.Outcome()
	m.Gen = o.Gen
	if m.Result == OutNotChecked {
		m.Detail = ex.Detail
	}
	return m
}

// normalCode makes a code of an outside source safe: word and name each
// through Name.
func normalCode(s string) string {
	w, n, has := strings.Cut(s, ":")
	if !has {
		return Name(w)
	}
	return Name(w) + ":" + Name(n)
}

// groups: the refusing groups, and the reported ones.
func (k *checkRun) groups() {
	if g := k.acc.RefusingGroup(k.member, k.cf.Refusing); g != "" {
		k.c.Admin(RGroup, g)
	}
	for _, g := range k.member.Groups {
		switch g {
		case "adm":
			k.c.Report("group", "adm")
		case "systemd-journal":
			k.c.Report("group", "systemd-journal")
		case "video":
			k.c.Report("group", "video")
		case "tty":
			k.c.Report("group", "tty")
		}
	}
}

// canWriteACL is canWrite for an entry that may have an access list: the
// list can give the member write access the mode bits do not show. unknown
// says the list could not be judged.
func canWriteACL(s Subject, fi FileInfo) (yes, unknown bool) {
	if canWrite(s, fi) {
		return true, false
	}
	if fi.ACLBad {
		return false, true
	}
	if fi.ACL == "" {
		return false, false
	}
	ok, err := aclMayWrite(s, fi.UID, fi.GID, fi.ACL)
	if err != nil {
		return false, true
	}
	return ok, false
}

// canWrite: the member can write a file with this owner and mode: it is
// the owner, or holds the file's group with group write, or every user can
// (sticky or not: fail closed).
func canWrite(s Subject, fi FileInfo) bool {
	switch {
	case fi.Mode&0o002 != 0:
		return true
	case fi.UID == s.User.UID && fi.Mode&0o200 != 0:
		return true
	case fi.Mode&0o020 != 0 && s.InGID(fi.GID):
		return true
	}
	return false
}

// usrLocal: /usr/local, /usr/local/bin and /usr/local/sbin the member can
// write (the staff case of §11.1, decided from the folders' group and
// mode).
func (k *checkRun) usrLocal() {
	for _, p := range []string{"/usr/local", "/usr/local/bin", "/usr/local/sbin"} {
		fi, err := k.cf.Sys.Stat(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			k.c.NotChecked(NInput, "usr_local")
		default:
			yes, unknown := canWriteACL(k.member, fi)
			switch {
			case yes:
				k.c.Admin(RUsrLocalWritable, "")
			case unknown:
				k.c.NotChecked(NInput, "usr_local")
			}
		}
	}
}

func (k *checkRun) shadowFile() {
	b, ok := k.input("shadow", "/etc/shadow", maxInput)
	if !ok {
		return
	}
	m, err := ParseShadow(string(b))
	if err != nil {
		k.c.NotChecked(NUnparsed, "shadow")
		return
	}
	k.shadow, k.haveShadow = m, true
}

// resolveSudo finds the setuid sudos and, for each, runs `sudo -V`.
type sudoBin struct {
	path string
	ver  Version
}

func (k *checkRun) sudo(ctx context.Context) {
	sys := k.cf.Sys
	if b, ok := k.input("sudo_conf", "/etc/sudo.conf", maxInput); ok {
		JudgeSudoConf(string(b), k.c)
	}
	paths, err := sys.FindSetuid(sudoDirsNames)
	if err != nil {
		k.c.NotChecked(NInput, "sudo_path")
		return
	}
	var bins []sudoBin
	for _, p := range paths {
		if err := sys.CheckRoot(p); err != nil {
			k.c.NotChecked(NInput, "sudo_path")
			continue
		}
		er, err := sys.Exec(ctx, p, []string{"-V"})
		if bad := k.execFailed(er, err); bad {
			continue
		}
		if er.Stderr != "" || er.Code != 0 {
			k.c.NotChecked(NSudo, sudoFailWhy(er, "v"))
			continue
		}
		v := ParseSudoV(er.Stdout)
		if !v.Original {
			k.c.NotChecked(NSudoImpl, v.Other)
			continue
		}
		bins = append(bins, sudoBin{p, v})
	}
	if len(bins) == 0 {
		return
	}
	// Every setuid sudo is judged (§11.2): a second one can read other
	// rules or have other built-in settings. The rules of one sudoers file
	// are read once, whoever asks for them.
	k.bins = bins
	seen := map[string]bool{}
	for _, b := range bins {
		b := b
		j := sudoJudge{f: Facts{Subject: k.member, DefaultTimeout: b.ver.TimeoutMinutes, DirChangeable: func(d string) (bool, error) {
			ch, err := sys.Chain(d)
			if err != nil {
				return false, err
			}
			yes, unknown := ChainState(k.member, ch)
			if unknown && !yes {
				return false, errUnclassified // an access list that can't be judged
			}
			return yes, nil
		}}, c: k.c}
		// This host's view, for the member.
		if ll, ok := k.listFor(ctx, b, k.member); ok {
			j.ll(ll)
		}
		// Every host's rules.
		if key := siblingConvert(b.path) + " " + b.ver.SudoersPath; !seen[key] {
			seen[key] = true
			k.allHosts(ctx, b, &j)
		}
		k.sudoJudge.merge(j)
	}
}

// execFailed reports an exec that did not finish, as "could not check".
func (k *checkRun) execFailed(er ExecResult, err error) bool {
	switch {
	case err != nil && errors.Is(err, context.DeadlineExceeded), er.TimedOut:
		k.c.NotChecked(NSudo, "timeout")
	case er.TooLong:
		k.c.NotChecked(NSudo, "output")
	case err != nil:
		k.c.NotChecked(NSudo, "run")
	default:
		return false
	}
	return true
}

// safeUserArg: a user name that can't be taken for an option.
func safeUserArg(n string) bool { return n != "" && !strings.HasPrefix(n, "-") }

func (k *checkRun) listFor(ctx context.Context, b sudoBin, s Subject) (*LL, bool) {
	if !safeUserArg(s.User.Name) {
		k.c.NotChecked(NUnparsed, "user_name")
		return nil, false
	}
	er, err := k.cf.Sys.Exec(ctx, b.path, []string{"-ll", "-U", s.User.Name})
	if k.execFailed(er, err) {
		return nil, false
	}
	if er.Stderr != "" {
		k.c.NotChecked(NSudo, sudoFailWhy(er, "stderr"))
		return nil, false
	}
	ll, perr := ParseLL(er.Stdout)
	switch {
	case perr == nil && ll != nil && er.Code == 0 && !ll.NotAllowed && !(ll.MayRun && len(ll.Rules) > 0):
		// An answer that says neither "not allowed" nor what is allowed
		// (nothing, only defaults, or a header with no rules) is not
		// judged (§11.1, fail closed).
		k.c.NotChecked(NUnparsed, "sudo_ll")
		return nil, false
	case perr != nil:
		k.c.NotChecked(NUnparsed, "sudo_ll")
		return nil, false
	case er.Code == 0, er.Code == 1 && ll.NotAllowed:
		return ll, true
	}
	k.c.NotChecked(NSudo, "exit")
	return nil, false
}

// siblingConvert is the cvtsudoers beside a sudo.
func siblingConvert(sudo string) string {
	dir, base := path.Dir(sudo), path.Base(sudo)
	if base == "sudo.ws" {
		return path.Join(dir, "cvtsudoers.ws")
	}
	return path.Join(dir, "cvtsudoers")
}

func (k *checkRun) allHosts(ctx context.Context, b sudoBin, j *sudoJudge) {
	sys := k.cf.Sys
	cv := siblingConvert(b.path)
	if err := sys.CheckRoot(cv); err != nil {
		k.c.NotChecked(NSudoersHosts, "")
		return
	}
	file := b.ver.SudoersPath
	if file == "" {
		file = "/etc/sudoers"
	}
	// The file is named: cvtsudoers reads standard input otherwise, which
	// is /dev/null here and would read as no rules (chosen; not in the
	// spec).
	er, err := sys.Exec(ctx, cv, []string{"-f", "json", "-e", file})
	if k.execFailed(er, err) {
		return
	}
	if er.Stderr != "" || er.Code != 0 {
		// Not the own-name code: cvtsudoers never prints that warning (the
		// message is in sudo's own plugin; cvtsudoers 1.9.17 does not link it
		// and ran with an unresolvable name printed nothing).
		k.c.NotChecked(NSudoersHosts, "")
		return
	}
	r, perr := ParseRulesJSON([]byte(er.Stdout))
	if perr != nil {
		k.c.NotChecked(NUnparsed, "sudoers_json")
		return
	}
	k.rules = append(k.rules, r)
	if err := r.judgeInto(j); err != nil {
		k.c.NotChecked(NUnparsed, "sudoers_json")
	}
	k.sudoersInputs(file, 0)
}

const maxIncludeDepth = 32

var includeRE = regexp.MustCompile(`^[#@]include(dir)?[ \t]+(.+)$`)

// includeLikeRE is a line that is, or can be, an include directive.
var includeLikeRE = regexp.MustCompile(`^[#@]include(dir)?([ \t\\"]|$)`)

type logicalLine struct {
	text   string
	joined bool // made of more than one line (a trailing backslash)
}

// logicalLines joins lines that end in a backslash, as sudo reads them.
func logicalLines(text string) []logicalLine {
	var out []logicalLine
	var cur strings.Builder
	joined := false
	for _, l := range strings.Split(text, "\n") {
		if strings.HasSuffix(l, "\\") {
			cur.WriteString(strings.TrimSuffix(l, "\\"))
			joined = true
			continue
		}
		cur.WriteString(l)
		out = append(out, logicalLine{cur.String(), joined})
		cur.Reset()
		joined = false
	}
	if cur.Len() > 0 {
		out = append(out, logicalLine{cur.String(), true})
	}
	return out
}

// sudoersInputs reads the sudoers file and its includes as inputs.
func (k *checkRun) sudoersInputs(file string, depth int) {
	if depth > maxIncludeDepth || k.sudoersReads >= maxSudoersReads || (k.ctx != nil && k.ctx.Err() != nil) {
		k.c.NotChecked(NUnparsed, "sudoers_include")
		return
	}
	k.sudoersReads++
	b, ok := k.input("sudoers", file, maxInput)
	if !ok {
		return
	}
	for _, raw := range logicalLines(string(b)) {
		l := strings.TrimSpace(raw.text)
		m := includeRE.FindStringSubmatch(l)
		if m == nil {
			if includeLikeRE.MatchString(l) {
				// An include the reading can't take apart is not skipped.
				k.c.NotChecked(NUnparsed, "sudoers_include")
			}
			continue
		}
		arg := strings.TrimSpace(m[2])
		if len(arg) >= 2 && arg[0] == '"' && arg[len(arg)-1] == '"' {
			arg = arg[1 : len(arg)-1]
		}
		if raw.joined || strings.ContainsAny(arg, "%\\\"' \t") || arg == "" {
			// A "%h" or "%H", an escape, a quote, a space or a line
			// continuation: what sudo reads may not be what the text says.
			k.c.NotChecked(NUnparsed, "sudoers_include")
			continue
		}
		if !strings.HasPrefix(arg, "/") {
			arg = path.Join(path.Dir(file), arg)
		}
		if m[1] == "" {
			k.sudoersInputs(arg, depth+1)
			continue
		}
		if k.sudoersReads >= maxSudoersReads || (k.ctx != nil && k.ctx.Err() != nil) {
			k.c.NotChecked(NUnparsed, "sudoers_include")
			return
		}
		k.sudoersReads++
		names, ch, err := k.cf.Sys.InputDir(arg)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			k.c.NotChecked(NUnreadable, "sudoers")
			continue
		}
		k.judge("sudoers", ch)
		sort.Strings(names)
		for _, n := range names {
			if strings.Contains(n, ".") || strings.HasSuffix(n, "~") {
				continue
			}
			k.sudoersInputs(path.Join(arg, n), depth+1)
		}
	}
}

func (k *checkRun) doasRules() {
	sys := k.cf.Sys
	found, err := sys.FindSetuid([]string{"doas"})
	if err != nil {
		k.c.NotChecked(NInput, "doas_path")
		return
	}
	if len(found) == 0 {
		return
	}
	for _, f := range []string{"/etc/doas.conf", "/usr/local/etc/doas.conf"} {
		b, ok := k.input("doas", f, maxInput)
		if !ok {
			continue
		}
		rules, err := ParseDoas(string(b))
		if err != nil {
			k.c.NotChecked(NUnparsed, "doas")
			continue
		}
		k.doas = append(k.doas, rules...)
	}
	for _, r := range k.doas {
		if !r.Permit || !r.AppliesTo(k.member) {
			continue
		}
		if r.Nopass {
			k.c.Admin(RDoasNopass, "")
		}
		if r.Persist {
			k.c.Report("doas_persist", "")
		}
	}
}

func (k *checkRun) pamFiles() PamFiles {
	return func(name string, etcOnly bool) (string, bool, error) {
		dirs := []string{"/etc/pam.d", "/usr/lib/pam.d", "/usr/share/pam.d"}
		if etcOnly {
			dirs = dirs[:1]
		}
		for _, dir := range dirs {
			b, ch, err := k.cf.Sys.Input(dir+"/"+name, maxInput)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				k.judgeMissing("pam", dir+"/"+name)
				continue
			case err != nil:
				return "", false, err
			}
			k.judge("pam", ch)
			return string(b), true, nil
		}
		return "", false, nil
	}
}

// atIncludeSupported says whether the libpam of this system knows
// `@include`: by /etc/os-release (or /usr/lib/os-release) naming Debian or
// Ubuntu in ID. A file that can't be read says no, and a stack
// that uses @include is then not judged.
func (k *checkRun) atIncludeSupported() bool {
	if k.atIncludeKnown {
		return k.atInclude
	}
	k.atIncludeKnown = true
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if b, ok := k.input("os_release", p, 1<<16); ok {
			k.atInclude = DebianLibpam(string(b))
			return k.atInclude
		}
	}
	return false
}

func (k *checkRun) pam() {
	files := k.pamFiles()
	services := slices.Clone(pamServices)
	names, ch, err := k.cf.Sys.InputDir("/etc/security/console.apps")
	switch {
	case errors.Is(err, fs.ErrNotExist):
		k.judgeMissing("console_apps", "/etc/security/console.apps")
	case err != nil:
		k.c.NotChecked(NUnreadable, "console_apps")
	default:
		k.judge("console_apps", ch)
		for _, n := range names {
			if !consoleAppRE.MatchString(n) || len(n) > pamMaxName {
				k.c.NotChecked(NUnparsed, "console_apps")
				continue
			}
			k.input("console_apps", "/etc/security/console.apps/"+n, 1<<16)
			if !slices.Contains(services, n) {
				services = append(services, n)
			}
		}
	}
	for _, svc := range services {
		top := svc
		if _, found, err := files(svc, false); err != nil {
			k.c.NotChecked(NUnreadable, "pam")
			continue
		} else if !found {
			// A service with no file is judged by `other`; with none of
			// that either there is no stack to count (chosen).
			top = "other"
			if _, found, err := files("other", false); err != nil {
				k.c.NotChecked(NUnreadable, "pam")
				continue
			} else if !found {
				continue
			}
		}
		res, err := WalkStack(files, top, svc == "polkit-1", k.atIncludeSupported())
		switch {
		case res.Unknown != "":
			k.c.NotChecked(NUnknownPam, res.Unknown)
		case err != nil:
			k.c.NotChecked(NUnparsed, "pam")
		case res.NoPassword:
			k.c.Admin(RPamNoPassword, svc)
		}
		if res.U2f && err == nil {
			// pam_u2f reads /etc/security/pam_u2f.conf for what the
			// arguments leave out: if the file is there, or can't be told,
			// the stack is not judged (chosen; not in the spec).
			if _, ok := k.input("pam", "/etc/security/pam_u2f.conf", maxInput); ok {
				k.c.NotChecked(NUnparsed, "pam")
			}
		}
		if res.Timestamp {
			k.c.Report("pam_timestamp", svc)
		}
		if res.Nullok && (svc == "su" || svc == "su-l" || svc == "sudo" || svc == "sudo-i") {
			k.sawNullok = true
		}
	}
}

// emptyPasswords applies §11.1's empty-password rules.
func (k *checkRun) emptyPasswords() {
	empty := EmptyPasswords(k.acc, k.shadow)
	for _, u := range k.acc.Users {
		// Another account with uid 0 (beside root) that is not empty is
		// reported: it has a password, or is locked (§11.1, reported, not
		// counted; chosen: "another" means beside root).
		if u.UID == 0 && u.Name != "root" && !empty[u.Name] {
			k.c.Report("uid_zero_other", "")
		}
	}
	if len(empty) == 0 {
		return
	}
	if empty[k.member.User.Name] {
		k.c.Admin(REmptyPassword, "member")
	}
	holders := func(s Subject) bool {
		for _, r := range k.rules {
			ok, err := r.Holds(s)
			if err != nil {
				// A rule that can't be read can't be judged: not checked.
				k.c.NotChecked(NUnparsed, "sudoers_json")
				continue
			}
			if ok {
				return true
			}
		}
		for _, r := range k.doas {
			if r.Permit && r.AppliesTo(s) {
				return true
			}
		}
		return false
	}
	adminGroups := append(slices.Clone(k.cf.Refusing), "sudo", "wheel", "admin")
	for _, u := range k.acc.Users {
		if !empty[u.Name] || u.UID == k.member.User.UID {
			continue
		}
		switch {
		case u.Name == "root":
			k.c.Admin(REmptyPassword, "root")
			continue
		case k.sudoJudge.targetpw:
			k.c.Admin(REmptyPassword, "target")
			continue
		case k.sudoJudge.runaspw && (u.Name == k.sudoJudge.runasDefault || (k.sudoJudge.runasDefault == "" && u.UID == 0)):
			k.c.Admin(REmptyPassword, "runas")
			continue
		}
		s, ok := k.acc.SubjectByUID(u.UID)
		if !ok {
			// A uid with two names: both are judged by their own lines.
			s = Subject{User: u, GIDs: k.acc.GIDs(u), Groups: k.acc.GroupNames(k.acc.GIDs(u))}
		}
		counts := u.UID == 0 || k.acc.RefusingGroup(s, k.cf.Refusing) != "" || holds(s, adminGroups) || holders(s)
		if counts && k.sawNullok {
			k.c.Admin(REmptyPassword, "other")
		} else {
			k.c.Report("empty_password_other", "")
		}
	}
}

func holds(s Subject, groups []string) bool {
	for _, g := range s.Groups {
		if slices.Contains(groups, g) {
			return true
		}
	}
	return false
}

// serviceAccounts: the connector's and the runners' accounts, held to more
// (§11.3): any sudo or doas rule, or sudo, wheel, admin or a refusing
// group.
func (k *checkRun) serviceAccounts(ctx context.Context) {
	if len(k.cf.Service) == 0 {
		return
	}
	for _, uid := range k.cf.Service {
		s, ok := k.acc.SubjectByUID(uid)
		if !ok {
			k.c.NotChecked(NGroups, "service")
			continue
		}
		if holds(s, append(slices.Clone(k.cf.Refusing), "sudo", "wheel", "admin")) || s.InGID(0) {
			k.c.Admin(RSvcGroup, "")
		}
		for _, r := range k.doas {
			if r.Permit && r.AppliesTo(s) {
				k.c.Admin(RSvcDoas, "")
			}
		}
		for _, r := range k.rules {
			if ok, err := r.Holds(s); err != nil {
				k.c.NotChecked(NUnparsed, "sudoers_json")
			} else if ok {
				k.c.Admin(RSvcSudo, "")
			}
		}
		for _, bin := range k.bins {
			if ll, ok := k.listFor(ctx, bin, s); ok && !ll.NotAllowed && len(ll.Rules) > 0 {
				k.c.Admin(RSvcSudo, "")
			}
		}
	}
}

// socketTargets and fileTargets are the root services of §11.1.
var probeTargets = []ProbeTarget{
	{Name: "docker", Path: "/run/docker.sock", Socket: true},
	{Name: "podman", Path: "/run/podman/podman.sock", Socket: true},
	{Name: "containerd", Path: "/run/containerd/containerd.sock", Socket: true},
	{Name: "lxd", Path: "/var/lib/lxd/unix.socket", Socket: true},
	{Name: "lxd", Path: "/var/snap/lxd/common/lxd/unix.socket", Socket: true},
	{Name: "incus", Path: "/var/lib/incus/unix.socket", Socket: true},
	{Name: "kubernetes", Path: "/etc/kubernetes/admin.conf"},
	{Name: "kubernetes", Path: "/etc/rancher/k3s/k3s.yaml"},
}

// knownSockets name a service by where its socket resolves to (so
// /run/docker.sock pointing at Podman's is Podman's).
var knownSockets = map[string]string{
	"/run/docker.sock":                     "docker",
	"/run/podman/podman.sock":              "podman",
	"/run/containerd/containerd.sock":      "containerd",
	"/var/lib/lxd/unix.socket":             "lxd",
	"/var/snap/lxd/common/lxd/unix.socket": "lxd",
	"/var/lib/incus/unix.socket":           "incus",
}

func (k *checkRun) probes(ctx context.Context) {
	for _, r := range k.cf.Sys.Probe(ctx, k.member, probeTargets) {
		name := r.Target.Name
		if n, ok := knownSockets[r.Resolved]; ok && r.Target.Socket {
			name = n
		}
		switch r.Status {
		case ProbeReached:
			k.c.Admin(RRootService, name)
		case ProbeCouldNot:
			k.c.NotChecked(NProbe, name)
		}
	}
}

// WhyOwnName is the "why" of the sudo not-checked reason for a computer whose
// own name does not resolve (sudo:own_name; chosen; not in the spec).
const WhyOwnName = "own_name"

// ownNameRE is sudo's one warning for a name that does not resolve, and
// nothing else: exactly one line, ending in a line feed or not.
var ownNameRE = regexp.MustCompile(`^sudo: unable to resolve host [^\s:]+: .+\n?$`)

// OwnNameWarning says whether the program's whole standard error is that one
// warning and it exited 0: the check is still "could not check", with a code
// of its own, so the member is told what to ask for (§11.2, "Failures").
// Another line besides it, a near miss, or a failing exit is the other codes.
func OwnNameWarning(er ExecResult) bool {
	return er.Code == 0 && !er.TimedOut && !er.TooLong && ownNameRE.MatchString(er.Stderr)
}

// sudoFailWhy is the why of a sudo call that gave standard error or a failing
// exit: the own-name code where it is that warning alone, else other.
func sudoFailWhy(er ExecResult, other string) string {
	if OwnNameWarning(er) {
		return WhyOwnName
	}
	return other
}
