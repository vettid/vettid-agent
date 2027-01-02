//go:build linux

package main

// The connector's side of a run on Linux (AGENT-LINUX-RUNTIME §4, §7, §8;
// AGENT-PLAN A5.6): the Linux counterpart of runs_windows.go. It resolves
// and seals the program, builds the environment, hands the helper the
// descriptors and the request, approves the folder the helper names, waits
// for the end, and reads the output. It starts nothing itself: the helper
// does, as the slot's runner.
//
// A service whose accounts are not kept apart refuses every run and proxy
// here, before anything is resolved, sealed or sent (§4, "The accounts
// check"). Inputs and outputs, `cwd` and the tool that asks for runs
// (A3.8b) come with later parts: a run here uses work/ only.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// answerKept is how long the service is held after a run's end
// (AGENT-SEPARATE-ACCOUNT §5), as on Windows.
const answerKept = 10 * time.Minute

// maxRunOutput bounds the output a run's outcome keeps, and readerWait the
// wait for the output's reader after the run's end (chosen; as Windows).
const (
	maxRunOutput = 1 << 20
	readerWait   = 5 * time.Second
)

// holder is what holds the service up (the host's Hold and Release).
type holder interface {
	Hold()
	Release()
}

// secretWay is how a run gets its secret (AGENT-PLAN §4.9).
type secretWay int

const (
	wayNone secretWay = iota
	wayEnv
	wayFile
	wayStdin
)

// runRequest is one run asked of the connector.
type runRequest struct {
	Argv0  string   // the program: a path or a bare name
	Args   []string // argv[1:]
	Pinned string   // the catalog entry's pinned path, "" for none
	Listed []string // the bound program's env allowlist
	Env    []runs.Var
	// The secret: its way, its variable (env, file) and its value, which
	// the caller clears once the run has returned.
	Way     secretWay
	SecName string
	Secret  []byte
	Timeout time.Duration
}

// runOutcome is what a run came to, each part kept apart.
type runOutcome struct {
	// epoch is the helper connection the run's messages came on: an
	// `admin` among them is ordered by it, not by the connection in use
	// when it is applied.
	epoch    uint64
	Slot     int
	Started  bool
	Exited   bool
	Exit     int
	Signal   string
	TimedOut bool
	Stopped  bool
	// Output is the program's standard output and error, at most
	// maxRunOutput; Truncated says more was dropped.
	Output    []byte
	Truncated bool
	// Err is why the run did not start or why it did not end well; a
	// helper's `error` is a fixed text here, never its detail.
	Err error
	// Unclean is why the slot is out of use after the run (the helper's
	// `ended`), "" when it is clean.
	Unclean string
}

// linuxRuns is the connector's run starter.
type linuxRuns struct {
	n   string
	cfg channel.ServiceConfig
	acc *accountsState
	log interface{ Warn(string, ...any) }

	// Seams for tests.
	connect func(ctx context.Context, n string) (*runhelper.Client, error)
	// startCheck sends `check` on a connection (tests replace it).
	startCheck func(*runhelper.Client) (checkConv, error)
	resolve    func(argv0, pinned string) (string, error)
	prepare    func(path string) (*runs.Program, error)
	limit      func(n string) bool                                  // the helper's units hit systemd's start limit
	ask        func(ctx context.Context) (runhelper.Message, error) // askHelper; the start check's seam

	// memberAdmin is the helper's newest administrator result for the
	// member, read at each connection of the channel (§11.3): set by an
	// `admin` result, cleared by a later `clear`.
	memberAdmin *atomic.Bool

	// checked is closed when the first administrator answer since the
	// service started has come; onAdmin ends the member's open sessions
	// when an answer says admin (set by the service).
	checked     chan struct{}
	checkedOnce sync.Once
	onAdmin     func()

	// applyMu serializes the results applied. verdict says a result that
	// was complete (admin or clear) has been applied since the start.
	// adminInForce says the newest admin has not been lifted by a clear,
	// and adminOrd is the order of the newest admin answer; epoch counts the
	// connections made to the helper (the helper's generation numbers start
	// again with each one).
	applyMu      sync.Mutex
	verdict      bool
	adminInForce bool
	adminOrd     adminOrder
	// softOrd is the order of the answer the not-checked and service state
	// (notCheckedAt, noChecker, svcAdmin) comes from, and latestOrd the
	// newest answer of any kind applied: an older answer never overwrites
	// what a newer one set, a clear no more than a not-checked one.
	softOrd, latestOrd adminOrder
	epoch              uint64
	clientEpoch        uint64 // the epoch of client

	mu       sync.Mutex
	svcAdmin []string // the service's own accounts' reasons, from the newest result
	// notCheckedAt is when the newest check could not be completed (zero:
	// it could, or none was made): runs and proxies are refused without a
	// check for admincheck.RetryAfter after it (§11.3).
	notCheckedAt time.Time
	// noChecker: the newest not-checked result is the one of a build that
	// has no policy checker yet (external:polkit), which a minute's wait
	// does not change.
	noChecker bool
	// ownName: the newest not-checked result has sudo:own_name among its
	// reasons (this computer can't find its own name), for the refusal's text.
	ownName bool
	// partWhat is what the newest not-checked result's code of the run
	// helper's comparison of the policy part is about ("" when it has none),
	// and partStill says the helper reported five minutes since its first
	// request for a new pass (partnotchecked_linux.go).
	partWhat  string
	partStill bool
	// checkerCode is the checker's own failure the newest not-checked
	// result names ("checker:timeout"...), for the refusal's text; those
	// results start no minute's wait (the checker is asked again at the next
	// run, AGENT-LINUX-CHECKER §3.3, chosen).
	checkerCode string
	// checkerDetail is what the held-groups code (a process: its pid and
	// program) or rule_reaches_process (a rules file and line) is about, as
	// the helper sent it.
	checkerDetail string
	now           func() time.Time // the clock; tests replace it
	client        *runhelper.Client
	busy          [3]bool
	out           [3]string // the helper's last word on a slot out of use
	limited       bool      // the last connection failed with the start limit hit
}

func newLinuxRuns(n string, cfg channel.ServiceConfig, acc *accountsState, log interface{ Warn(string, ...any) }) *linuxRuns {
	return &linuxRuns{
		n: n, cfg: cfg, acc: acc, log: log, memberAdmin: &atomic.Bool{}, checked: make(chan struct{}), now: time.Now,
		connect: runhelper.Connect,
		resolve: func(argv0, pinned string) (string, error) { return runs.ResolvePinned(argv0, cfg.RunPath, pinned) },
		limit:   startLimitHit,
		prepare: func(p string) (*runs.Program, error) { return runs.Prepare(p, "") },
	}
}

// gate is the refusal of runs and proxies before any check is asked: the
// accounts check's (with status's text), and the newest administrator
// result's.
func (lr *linuxRuns) gate() error {
	if err := lr.acc.RunsRefused(); err != nil {
		return &adminErr{kind: accountsKind(err), text: textRunsRefused(err)}
	}
	// The newest administrator result, until a later check is clear
	// (AGENT-LINUX-RUNTIME §11.3): the member's refuses every tool, the
	// service accounts' refuse runs and proxies.
	if lr.memberAdmin.Load() {
		return &adminErr{kind: adminMember, text: mcp.TextMemberIsAdmin}
	}
	lr.mu.Lock()
	svc := len(lr.svcAdmin) > 0
	wait := !lr.notCheckedAt.IsZero() && lr.now().Sub(lr.notCheckedAt) < admincheck.RetryAfter
	text := lr.notCheckedText()
	lr.mu.Unlock()
	switch {
	case svc:
		return &adminErr{kind: adminService, text: textServiceAdmin}
	case wait:
		// A check that could not be completed is not made again for a
		// minute: the run or proxy is refused without one (chosen in §11.3).
		return errors.New(text)
	}
	return nil
}

// adminKind is what a refusal of runs and proxies is about, for its code
// (AGENT-LINUX-RUNTIME §11.3, §7).
type adminKind int

const (
	adminOther   adminKind = iota // not an administrator result
	adminMember                   // the member is an administrator: member_is_admin
	adminService                  // only the service's own accounts: service_account_admin
)

// adminErr is a refusal of runs and proxies with its kind; its text is
// what the member is told.
type adminErr struct {
	kind adminKind
	text string
}

func (e *adminErr) Error() string { return e.text }

// accountsKind is the kind of the accounts check's refusal: a service
// account in an administrator's group is the service's own accounts'
// administrator rights (§7); any other reason is not an administrator
// result.
func accountsKind(err error) adminKind {
	var ae *channel.AccountsError
	if errors.As(err, &ae) && (ae.Reason == channel.ReasonConnectorAdmin || ae.Reason == channel.ReasonRunnerAdmin) {
		return adminService
	}
	return adminOther
}

// errNoAnswer is the helper's `check` not answered; timedOut when the
// wait's time ran out (the call's budget included), rather than being
// cancelled.
type errNoAnswer struct{ timedOut bool }

func (e *errNoAnswer) Error() string { return "the run helper did not answer the administrator check" }

// notCheckedText is what a refusal for a check that could not be completed
// says: to try again in a minute, or, when the cause is that this build has
// no policy checker yet, that the check is not available (a minute does not
// change that). lr.mu is held.
func (lr *linuxRuns) notCheckedText() string {
	if lr.noChecker {
		return textAdminNotAvailable
	}
	if lr.partWhat != "" {
		return textPartNotChecked(lr.partWhat, lr.partStill, lr.n)
	}
	if lr.ownName {
		return textAdminOwnName
	}
	if lr.checkerCode == checker.CodeGroupsDiffer {
		return textGroupsDiffer(lr.checkerDetail)
	}
	if lr.checkerCode == checker.CodeGroupsSource {
		return textGroupsSource(lr.checkerDetail)
	}
	if lr.checkerCode == checker.CodeRuleReachesProcess {
		return textRuleReaches(lr.checkerDetail)
	}
	if lr.checkerCode != "" {
		if t, ok := checkerTexts[lr.checkerCode]; ok {
			return t
		}
		if strings.HasPrefix(lr.checkerCode, checker.CodeNoDigest) || lr.checkerCode == checker.CodeNoRecord {
			return textCheckerNoDigest
		}
		// Any other checker code (settling, changed, slow_*, no_clock...):
		// the checker is asked again at the next run, so there is no minute.
		return textCheckerTryAgain
	}
	return textAdminNotChecked
}

// checkerFailure says whether the reasons of a not-checked result are only
// the checker's own failures (a busy, slow or unusable checker) or the
// hidden-path check's ("hidden:...", AGENT-LINUX-CHECKER §8: a retry in a
// minute would change nothing, the next helper is fresh), and which one
// counts for the text. The build's own holds are not (no_bus, and
// groups_unchecked, a pass built without the scan of the groups): they wait like any
// other check that could not be completed, and say it is not available.
func checkerFailure(reasons []string) (string, bool) {
	if len(reasons) == 0 {
		return "", false
	}
	first, hidden := "", ""
	build := false
	for _, r := range reasons {
		switch {
		case strings.HasPrefix(r, "hidden:"):
			if hidden == "" {
				hidden = r
			}
			continue
		case buildHold(r):
			build = true
			continue
		case !strings.HasPrefix(r, "checker:"):
			return "", false
		}
		if first == "" || r == checker.CodeTimeouts {
			first = r
		}
	}
	// A hidden path's reason takes the text over the checker's: it is the
	// one the member can act on (the elevated upgrade, say), where the
	// checker's say "not available" or "try again" (chosen; not in the spec).
	if hidden != "" {
		return hidden, true
	}
	if build {
		return "", false
	}
	return first, true
}

// buildHold says the reason is one this build holds a check for until a part
// of it lands: the policy checker's (external:polkit, external:policycheck)
// and the checker's own (no_bus, groups_unchecked). Waiting a minute changes
// nothing about those, so the text says the check is not available.
//
// The codes of the run helper's comparison of the policy part
// (external:part_*) count too, for as long as external:policycheck stands:
// no run is cleared in this build whatever the comparison says, so a
// difference is not one a retry in a minute would change. When the hold is
// lifted they are real "not checked" answers and leave this list.
func buildHold(r string) bool {
	if strings.HasPrefix(r, runhelper.CodePartPrefix) {
		return true
	}
	switch r {
	case admincheck.NExternal + ":polkit", admincheck.NExternal + ":" + admincheck.NPolicyCheck,
		checker.CodeNoBus, checker.CodeGroupsUnchecked:
		return true
	}
	return false
}

// Texts for the checker's other codes (NEW; chosen; not in the spec).
const (
	textCheckerTryAgain = "The administrator check could not be completed, so this run or proxy is refused. Try again."
	textCheckerNoDigest = "The administrator check could not read polkit's files, so this run or proxy is refused. Tell your administrator."
	textCheckerNoMember = "The administrator check could not find out which account this pairing is for, so this run or proxy is refused. Tell your administrator."
)

// checkerTexts are the refusals for what the helper saw of the checker
// (NEW; chosen; not in the spec, AGENT-LINUX-CHECKER §3.3, §3.5).
var checkerTexts = map[string]string{
	checker.CodeBusy:      "Too many checks of this computer's administrator settings are waiting, so this run or proxy is refused. Try again in a moment.",
	checker.CodeNoFolders: "The folders of this pairing's administrator checker are wrong (not root's, or open to other accounts), so runs and proxies are refused. Tell your administrator.",
	checker.CodeTimeout:   "The administrator check did not answer in time, so this run or proxy is refused. Try again.",
	checker.CodeTimeouts:  "The administrator check has not answered several times in a row, so runs and proxies are refused. Have an administrator run `vettid-agent status` with elevated rights: it names the unit to recover.",
	checker.CodeBadResult: "The administrator check gave an answer this computer does not accept, so this run or proxy is refused. Try again.",
	checker.CodeNoRequest: "The administrator check could not be asked, so this run or proxy is refused. Tell your administrator.",
	checker.CodeNoMember:  textCheckerNoMember,
	checker.CodeNoBoot:    "The administrator check could not be asked, so this run or proxy is refused. Tell your administrator.",

	// The scan of the groups the member holds (AGENT-LINUX-RUNTIME §11.4;
	// groups_differ has its own text, with the process named).
	checker.CodeGroupsProc: "The administrator check could not read this computer's processes as it needs to, so this run or proxy is refused. Tell your administrator.",
	checker.CodeGroupsDB:   "The administrator check could not read this account's groups from the group database, so this run or proxy is refused. Tell your administrator.",

	// The hidden-path check's refusals (NEW; chosen; not in the spec,
	// AGENT-LINUX-CHECKER §8). A path that showed through says to try again:
	// the helper has ended its runs and exits, and the next one hides it
	// afresh. A new socket that would be hidden names the elevated upgrade,
	// which rewrites the list.
	runhelper.HiddenShown:   "A path this computer hides from runs showed through, so this run or proxy is refused. Try again; if it keeps happening after an interrupted install, have an administrator run `vettid-agent install --upgrade` with elevated rights.",
	runhelper.HiddenNewSock: "A new socket under /run/systemd would be hidden from runs, but the list of hidden paths was made before it existed, so this run or proxy is refused. Have an administrator run `vettid-agent install --upgrade` with elevated rights.",
	runhelper.HiddenWatch:   "The run helper could not watch the paths it hides, so this run or proxy is refused for now. Try again.",
	runhelper.HiddenNodes:   "The run helper could not check the paths it hides, so this run or proxy is refused. Tell your administrator.",
	runhelper.HiddenFile:    "The list of sockets the run helper hides (varlink.json) can't be used, so runs and proxies are refused. Have an administrator run `vettid-agent install --upgrade` with elevated rights.",
	runhelper.HiddenNoFile:  "The list of sockets the run helper hides (varlink.json) is not there, so runs and proxies are refused. Have an administrator run `vettid-agent install --upgrade` with elevated rights.",
	runhelper.HiddenBudget:  "The run helper could not finish checking the sockets under /run/systemd in time, so this run or proxy is refused. Try again.",
}

// textGroupsDiffer is the refusal for a process of the member's that holds
// other groups than the group database gives (AGENT-LINUX-RUNTIME §11.4: the
// text names the process, and says to sign out and in again, for a group the
// database no longer gives). The detail is the process's pid, program and the
// first gid that differs ("pid N (program) gid G", the group that pam_group
// gave or took, §11.4), made safe again here.
func textGroupsDiffer(detail string) string {
	t := "A process of this account holds other groups than this computer's group database gives"
	if d := checker.SafeDetail(detail); d != "" {
		t += " (" + d + ")"
	}
	return t + ", so this run or proxy is refused. Sign out and in again, or end that process, and try again."
}

// textGroupsSource is the refusal for a group source other than the local group
// file (AGENT-LINUX-RUNTIME §11.4, "Group sources"): the first names the
// source from the detail, the second is for a refusal with none to name (no
// group: line, an unreadable file, an unknown action, a change during the
// read). Both texts are a proposal,
// for approval; the code name's spec text follows in a later AGENT-LINUX-RUNTIME round.
func textGroupsSource(detail string) string {
	// The run helper's view of systemd's userdb folder is not there, or has no
	// io.systemd.DynamicUser (the unit was just started or changed): the same
	// text as for no source to name, which says to try again. A view or a
	// folder that is not root's or has the wrong mode needs the administrator.
	switch detail {
	case checker.DetailUserdbViewUnsafe:
		return textGroupsSourceViewUnsafe
	case checker.DetailUserdbViewMissing, checker.DetailUserdbNoDynamicUser:
		detail = ""
	}
	if d := checker.SafeDetail(detail); d != "" {
		return "The administrator check can't be done because this computer may also take group memberships from \"" + d + "\". Only the local group file is supported, so this run or proxy is refused. This is not your doing. Tell your administrator."
	}
	return "The administrator check can't be done because it couldn't be shown that this computer takes group memberships only from the local group file, so this run or proxy is refused. This is not your doing. Try again in a minute. If it stays, tell your administrator."
}

// textGroupsSourceViewUnsafe is the refusal for a view of the userdb folder
// that isn't set up safely (NEW text; chosen; not in the spec).
const textGroupsSourceViewUnsafe = "The administrator check can't be done because a folder it reads isn't set up safely on this computer, so this run or proxy is refused. This is not your doing. Tell your administrator."

// textRuleReaches is the refusal for polkit rules that can't be shown to
// treat all of this account's programs alike (AGENT-LINUX-RUNTIME §11.4,
// "Rules that reach the process": the text names the rules file and line, says
// it is not the member's doing, and that a file of the distribution can be
// reported so that it can be listed). The detail is the file's path and the
// line ("<path>:<line>", or the path alone), made safe again here, and
// shown in quotation marks so a file name's own words can't pass for ours.
// It is never the file's text.
func textRuleReaches(detail string) string {
	t := "The administrator check can't be done because of the polkit rules on this computer."
	if d := checker.SafeDetail(detail); d != "" {
		t = "The administrator check can't be done because of the polkit rules in \"" + d + "\"."
	}
	return t + " It couldn't show that they treat all of this account's programs alike, so this run or proxy is refused. This is not your doing. Tell your administrator. If a file there came with this computer's Linux distribution, your administrator can report it to VettID so that it can be listed."
}

// Texts of the administrator check (NEW; chosen; not in the spec).
const (
	// textServiceAdmin is said when the connector's or a runner's account
	// holds a sudo or doas rule or an administrator's group (§11.3).
	textServiceAdmin = "Runs and proxies are off: the connector's account or a run account of this pairing holds a sudo or doas rule, or is in a group that gives an administrator's rights. Tell your administrator."
	// textAdminNotChecked is said when the check could not be completed;
	// the next run or proxy checks again, at most once a minute.
	// textAdminOwnName is said when sudo can't find this computer's name
	// (sudo:own_name); the text was approved with the merge.
	textAdminOwnName      = "The administrator check can't be done because this computer can't find its own name on the network, so this run or proxy is refused. This is not your doing. Ask your administrator to add this computer's name to /etc/hosts."
	textAdminNotAvailable = "This computer's administrator check is not available in this build, so runs and proxies are refused."
	textAdminNotChecked   = "A check of this computer's administrator settings could not be completed, so this run or proxy is refused. Try again in a minute."
)

// applyAdmin keeps the helper's `admin` result (§11.3). The member's own
// part decides the member's flag: admin sets it, a clear result lifts it,
// and a result that could not be completed changes it neither way and
// starts the minute's wait. A result that is admin only through the
// service's accounts (the outcome says so only when the member's part was
// complete and clear) lifts the member's flag. The service's accounts'
// reasons are kept from any result that carries them.
func (lr *linuxRuns) applyAdmin(m runhelper.Message) {
	lr.mu.Lock()
	epoch := lr.clientEpoch
	lr.mu.Unlock()
	lr.applyAdminFrom(m, epoch)
}

// applyAdminFrom applies an `admin` answer that came on the helper
// connection of the given epoch.
func (lr *linuxRuns) applyAdminFrom(m runhelper.Message, epoch uint64) {
	lr.applyMu.Lock()
	defer lr.applyMu.Unlock()
	defer lr.signalChecked()
	ord := adminOrder{epoch: epoch, gen: m.Gen}
	// soft: this answer is the newest to speak for the not-checked and
	// service state.
	soft := ord.after(lr.softOrd)
	if ord.after(lr.latestOrd) {
		lr.latestOrd = ord
	}
	svc, member := adminParts(m)
	switch m.Result {
	case runhelper.AdminNotChecked:
		if !soft {
			// Older than an answer that has been applied: it changes
			// nothing (a stale one must not wipe a newer one's state, nor
			// start a wait the newer one has ended).
			return
		}
		lr.softOrd = ord
		lr.mu.Lock()
		if code, only := checkerFailure(m.Reasons); only {
			// The checker's own failure: no minute's wait, so one timeout
			// does not refuse every run for a minute.
			lr.notCheckedAt, lr.noChecker, lr.checkerCode, lr.checkerDetail = time.Time{}, false, code, m.Detail
			lr.ownName = false
			lr.partWhat, lr.partStill = "", false
		} else {
			lr.ownName = slices.Contains(m.Reasons, admincheck.NSudo+":"+admincheck.WhyOwnName)
			lr.notCheckedAt = lr.now()
			lr.noChecker = slices.ContainsFunc(m.Reasons, buildHold)
			lr.checkerCode, lr.checkerDetail = "", ""
			what, still, _ := partNotChecked(m.Reasons)
			lr.partWhat, lr.partStill = what, still
		}
		if len(svc) > 0 {
			lr.svcAdmin = svc
		}
		lr.mu.Unlock()
	case runhelper.AdminClear:
		// A clear lifts an admin only when it was computed after it, by the
		// helper's own count of its checks, not by a clock; when the order
		// is not clear the admin stays.
		if lr.adminInForce && !ord.after(lr.adminOrd) {
			return
		}
		if !soft {
			// Older than an answer already applied: it changes nothing. It
			// lifts no admin, and it is no verdict (the latch stays shut
			// until an answer that is the newest is complete).
			return
		}
		lr.verdict, lr.adminInForce = true, false
		lr.memberAdmin.Store(false)
		lr.softOrd = ord
		lr.mu.Lock()
		lr.svcAdmin, lr.notCheckedAt, lr.noChecker, lr.checkerCode, lr.checkerDetail = nil, time.Time{}, false, "", ""
		lr.ownName = false
		lr.partWhat, lr.partStill = "", false
		lr.mu.Unlock()
	case runhelper.AdminAdmin:
		if !member && !soft {
			// Only the service's reasons: its member part is clear, and
			// older than an answer already applied it changes nothing of
			// the member's (no flag, no verdict, no latch). Its reasons
			// are still added, as an older admin's are.
			lr.mu.Lock()
			for _, r := range svc {
				if !slices.Contains(lr.svcAdmin, r) {
					lr.svcAdmin = append(lr.svcAdmin, r)
				}
			}
			lr.mu.Unlock()
			return
		}
		// An admin answer is never dropped. One older than the newest
		// only adds to what is in force; a newer one replaces it.
		stale := lr.adminInForce && !ord.after(lr.adminOrd)
		lr.verdict, lr.adminInForce = true, true
		if !stale {
			lr.adminOrd = ord
			lr.memberAdmin.Store(member)
		} else if member {
			lr.memberAdmin.Store(true)
		}
		lr.mu.Lock()
		if stale || !soft {
			for _, r := range svc {
				if !slices.Contains(lr.svcAdmin, r) {
					lr.svcAdmin = append(lr.svcAdmin, r)
				}
			}
		} else {
			lr.svcAdmin = svc
		}
		if soft {
			lr.softOrd = ord
			lr.notCheckedAt, lr.noChecker, lr.checkerCode, lr.checkerDetail = time.Time{}, false, "", ""
			lr.ownName = false
			lr.partWhat, lr.partStill = "", false
		}
		lr.mu.Unlock()
		if member && lr.onAdmin != nil {
			// An open session loses its tools at once, not at its next
			// connection.
			lr.onAdmin()
		}
	}
}

// adminParts splits an `admin` answer's reasons: the service's accounts'
// own, and whether any is the member's. An admin result with no reason
// is the member's (fail closed).
func adminParts(m runhelper.Message) (svc []string, member bool) {
	for _, r := range m.Reasons {
		if admincheck.ServiceReason(r) {
			svc = append(svc, r)
		} else {
			member = true
		}
	}
	member = member || (m.Result == runhelper.AdminAdmin && len(m.Reasons) == 0)
	return svc, member
}

// adminOrder is the order of an `admin` answer: the connection it came on
// and the helper's count (a clear's or not-checked's number is taken when its check begins, an admin's when it completes; 0: not known).
type adminOrder struct{ epoch, gen uint64 }

// after says whether o is known to be later than p.
func (o adminOrder) after(p adminOrder) bool {
	if o.gen == 0 {
		return false
	}
	return o.epoch > p.epoch || (o.epoch == p.epoch && o.gen > p.gen)
}

// before says whether o is known to be earlier than p.
func (o adminOrder) before(p adminOrder) bool { return p.after(o) }

// signalChecked opens the member's connections: only once a result that
// was complete has come (or the flag is otherwise known). A first answer
// that could not be completed leaves them held, and then refused, as for no
// answer (chosen; not in the spec: a flag that is false only for want of a
// result must not read as clear, §11.3).
func (lr *linuxRuns) signalChecked() {
	if lr.verdict {
		lr.checkedOnce.Do(func() { close(lr.checked) })
	}
}

// adminWait bounds the wait for the helper's answer to a `check`: the
// no-bus checks' own bound, the helper's wait for the checker's result
// (AGENT-LINUX-CHECKER §4; 22 s, raised from 5 s with the checker's budget
// of 20 s), and a margin of 5 s for the folder walks, the polling and the
// connection (chosen; not in the spec). It is 10 + 22 + 5 = 37 s, the only
// connector wait on an admin answer. The helper's hidden-path check runs
// beside the no-bus checks, in the same bound.
const adminWait = admincheck.Overall + runhelper.ResultWait + 5*time.Second

// checkConv is the conversation of one `check`.
type checkConv interface {
	Next(ctx context.Context) (runhelper.Message, error)
	Done()
}

// askHelper sends `check` and applies the answer.
func (lr *linuxRuns) askHelper(ctx context.Context) (runhelper.Message, error) {
	m, _, err := lr.askHelperFrom(ctx)
	return m, err
}

// askHelperFrom is askHelper with the epoch of the connection the answer
// came on.
func (lr *linuxRuns) askHelperFrom(ctx context.Context) (runhelper.Message, uint64, error) {
	cl, epoch, err := lr.helperEpoch(ctx)
	if err != nil {
		return runhelper.Message{}, 0, err
	}
	start := lr.startCheck
	if start == nil {
		start = func(c *runhelper.Client) (checkConv, error) { return c.Check() }
	}
	run, err := start(cl)
	if err != nil {
		return runhelper.Message{}, 0, fmt.Errorf("the request could not be sent to the run helper: %w", err)
	}
	defer run.Done()
	ctx, cancel := context.WithTimeout(ctx, adminWait)
	defer cancel()
	for {
		m, err := run.Next(ctx)
		if err != nil {
			return runhelper.Message{}, 0, &errNoAnswer{timedOut: errors.Is(ctx.Err(), context.DeadlineExceeded)}
		}
		if m.Type != runhelper.TypeAdmin {
			continue
		}
		lr.applyAdminFrom(m, epoch)
		return m, epoch, nil
	}
}

// startupCheck asks the helper for the first result at the service's start,
// and again every few seconds until one has come: until then the member's
// connections are held back and then refused (§11.3: a flag that is false
// only for want of a result must not read as clear). A service whose
// accounts are refused has no helper to ask: the signal stays open, so the
// member's tools are refused (not_allowed) until the accounts are fixed
// and the service has started again and a check has answered (chosen; not
// in the spec: fail closed). Status and the elevated commands still work.
func (lr *linuxRuns) startupCheck(ctx context.Context) {
	if lr.acc.RunsRefused() != nil {
		return
	}
	for {
		ask := lr.askHelper
		if lr.ask != nil {
			ask = lr.ask
		}
		if _, err := ask(ctx); err == nil {
			// An answer that could not be completed is asked for again.
			select {
			case <-lr.checked:
				return
			default:
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(startupRetry):
		}
	}
}

// startupRetry is the time between the first check's attempts.
var startupRetry = 5 * time.Second

// checkAdmin is the connector's side of a proxy's opening (§11.3, §7): it
// sends `check`, applies the answer, and returns nil only on a clear
// result, so a proxy opens only on one (proxyCheck gives it to the
// proxies).
func (lr *linuxRuns) checkAdmin(ctx context.Context) error {
	if err := lr.gate(); err != nil {
		return err
	}
	m, epoch, err := lr.askHelperFrom(ctx)
	if err != nil {
		return err
	}
	return lr.refuseAfter(m, epoch)
}

// proxyCheck is checkAdmin for the proxies (proxyEnv.CheckAdmin), with
// §11.3's codes: a member found an administrator answers
// member_is_admin, as every tool does until a later check is clear; the
// service's own accounts answer service_account_admin (they block runs
// and proxies, §7); a check not completed answers proxy_not_opened with
// the run path's text (try again, or the minute's wait), refusing only
// that opening.
//
// It decides on the refusal's kind, never its text. The member's result
// wins over an accounts refusal (§11.3: service_account_admin only when
// the service's accounts alone are the cause). A check whose time ran out
// says to try again, refusing that opening only (no minute's wait).
func (lr *linuxRuns) proxyCheck(ctx context.Context) *request.Error {
	err := lr.checkAdmin(ctx)
	if err == nil {
		return nil
	}
	var ae *adminErr
	var na *errNoAnswer
	isAdmin := errors.As(err, &ae)
	switch {
	case isAdmin && ae.kind == adminMember, lr.memberAdmin.Load():
		return mcp.MemberIsAdmin()
	case isAdmin && ae.kind == adminService:
		return &request.Error{Code: runhelper.CodeServiceAdmin, Text: ae.text}
	case errors.As(err, &na) && na.timedOut, !isAdmin && errors.Is(err, context.DeadlineExceeded):
		// Its time ran out waiting for the answer, or before the helper
		// could be reached or asked: try again (no minute's wait starts).
		return &request.Error{Code: request.ErrProxyNotOpened.Code, Text: textCheckerTryAgain}
	}
	return &request.Error{Code: request.ErrProxyNotOpened.Code, Text: err.Error()}
}

// refuseAfter is checkAdmin's decision on the answer it asked for (which
// applyAdmin has already applied): nil only for a clear answer with nothing
// newer in force.
func (lr *linuxRuns) refuseAfter(m runhelper.Message, epoch uint64) error {
	switch m.Result {
	case runhelper.AdminClear:
		// Its own answer is clear and must be the newest: a newer answer
		// of any kind (an admin, or a check that could not be completed)
		// that came while this one was on its way has the last word.
		lr.applyMu.Lock()
		newer := adminOrder{epoch: epoch, gen: m.Gen}.before(lr.latestOrd)
		lr.applyMu.Unlock()
		if newer {
			return errors.New(textAdminNotChecked)
		}
		return lr.gate()
	case runhelper.AdminNotChecked:
		lr.mu.Lock()
		text := lr.notCheckedText()
		lr.mu.Unlock()
		return errors.New(text)
	}
	// Its own answer is admin, or a result not known: refused, whatever
	// else is in force, as its own answer says first. One naming the
	// member, giving no reason, or with a result not known (the member's,
	// fail closed) is member_is_admin (§11.3), whatever newer result came
	// since.
	_, member := adminParts(m)
	if member || len(m.Reasons) == 0 || m.Result != runhelper.AdminAdmin {
		return &adminErr{kind: adminMember, text: mcp.TextMemberIsAdmin}
	}
	// Only the service's accounts: service_account_admin, unless the member
	// is found an administrator by now.
	var ae *adminErr
	if err := lr.gate(); errors.As(err, &ae) && ae.kind == adminMember {
		return err
	}
	return &adminErr{kind: adminService, text: textServiceAdmin}
}

// Texts of the helper's slot and error codes (NEW; chosen; not in the
// spec): they name what to fix and nothing of the request.
const textSlotsBusy = "Both run slots are in use or out of use, so this run can't start now."

var textHelperCodes = map[string]string{
	runhelper.CodeBadRequest:     "the run helper did not accept the request",
	runhelper.CodeBadDescriptors: "the run helper did not accept the program or the streams",
	runhelper.CodeBadSlot:        "the run slot is busy",
	runhelper.CodeBadRun:         "the run's id was not accepted",
	runhelper.CodeCwdNotAllowed:  "the folder the run asked for can't be used",
	runhelper.CodeMemberIsAdmin:  "the member is an administrator of this computer, so no run is made",
	runhelper.CodeServiceAdmin:   "the connector's account or a run account holds a sudo or doas rule or an administrator's group, so no run is made",
	runhelper.CodeRunFailed:      "the run could not be made or started",
	runhelper.CodeNotSupported:   "the request uses something the run helper does not carry out yet",
	runhelper.CodeSlotOutOfUse:   "the run slot is out of use",
	runhelper.CodeCoreHandler:    "this computer's crash handler (core_pattern) is one the run helper refuses",
	runhelper.CodeKeptSocket:     textKeptSocket,
	runhelper.CodeHiddenPath:     "a path this computer hides from runs showed through, so the run was ended; try again",
	runhelper.CodeHelperNotReady: "the run helper could not start: something it checks (the accounts, its folders, its program or the cgroups) is not as install makes it",
}

// textKeptSocket is said when a socket the unit keeps for runs, to look up
// internet addresses, is there and is not a socket.
const textKeptSocket = "something this computer's runs use to find internet addresses isn't set up safely, so no run is made; tell your administrator"

// textHelperLimit is said when systemd has stopped the helper's units for
// being started too often (NEW text; chosen; not in the spec).
const textHelperLimit = "The run helper was started too often in a short time, so systemd has stopped it. Tell your administrator: runs work again once it is cleared with `systemctl reset-failed` for the run helper's units."

// startLimitHit says whether systemd has stopped the helper's service or
// socket for being started too often: their Result reads start-limit-hit,
// service-start-limit-hit or trigger-limit-hit. `systemctl show` answers
// any user.
func startLimitHit(n string) bool {
	sc, ok := systemctlPath()
	if !ok {
		return false
	}
	for _, unit := range []string{install.RunHelperServiceUnit(n), install.RunHelperSocketUnit(n)} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, sc, "show", "--property=Result", "--value", "--", unit)
		cmd.Env = []string{}
		cmd.WaitDelay = 2 * time.Second
		out, err := cmd.Output()
		cancel()
		if err == nil && strings.HasSuffix(strings.TrimSpace(string(out)), "limit-hit") {
			return true
		}
	}
	return false
}

// textSlotReason says why a slot is out of use, for status (NEW texts).
func textSlotReason(reason string) string {
	var parts []string
	for _, r := range strings.Split(reason, ",") {
		switch r {
		case runhelper.ReasonProcess:
			parts = append(parts, "a process of its run account could not be ended")
		case runhelper.ReasonProcUID:
			parts = append(parts, "a process of another program holds its run account's user id")
		case runhelper.ReasonIPC:
			parts = append(parts, "shared memory, a semaphore or a message queue of its run account is left")
		case runhelper.ReasonFiles:
			parts = append(parts, "a file of its run account is left in a temporary folder")
		case runhelper.ReasonCrash:
			parts = append(parts, "a crash report of its run account is left")
		case runhelper.ReasonJobs:
			parts = append(parts, "a scheduled job of its run account (cron, at or a user timer) is left")
		case runhelper.ReasonKeys:
			parts = append(parts, "a key in the kernel's keyrings of its run account could not be cleared (a keyring a run has locked is cleared only by restarting this computer)")
		case runhelper.ReasonRunDir:
			parts = append(parts, "the run's folder could not be removed")
		case runhelper.ReasonCgroup:
			parts = append(parts, "the run's cgroup could not be emptied and removed")
		default:
			parts = append(parts, "its cleanup could not be confirmed")
		}
	}
	return strings.Join(parts, "; ")
}

// slotLines are what status adds about slots out of use, as the helper
// last said (only a connection to the helper learns it, so a service that
// has not asked for a run since it started has nothing to say).
func (lr *linuxRuns) slotLines() []string {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	var out []string
	if lr.limited {
		out = append(out, textHelperLimit)
	}
	for s := 1; s <= 2; s++ {
		if lr.out[s] != "" {
			out = append(out, fmt.Sprintf("Run slot %d is out of use: %s. Tell your administrator; the slot is used again once that is cleared.", s, textSlotReason(lr.out[s])))
		}
	}
	return out
}

// helper returns the connection to the helper, a new one if there is none
// or it has ended.
func (lr *linuxRuns) helper(ctx context.Context) (*runhelper.Client, error) {
	c, _, err := lr.helperEpoch(ctx)
	return c, err
}

// helperEpoch is helper, with the epoch of the connection it gives.
func (lr *linuxRuns) helperEpoch(ctx context.Context) (*runhelper.Client, uint64, error) {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	if lr.client != nil {
		// A connection that has ended is replaced.
		if lr.client.Alive() {
			return lr.client, lr.clientEpoch, nil
		}
		lr.client = nil
	}
	c, err := lr.connect(ctx, lr.n)
	if err == nil {
		lr.epoch++
	}
	if err != nil {
		var se *runhelper.StartError
		switch {
		case errors.As(err, &se):
			if text, ok := textHelperCodes[se.Code]; ok {
				return nil, 0, errors.New(strings.ToUpper(text[:1]) + text[1:] + ".")
			}
		case lr.limit(lr.n):
			lr.limited = true
			return nil, 0, errors.New(textHelperLimit)
		}
		lr.limited = false
		return nil, 0, fmt.Errorf("the run helper can't be reached: %w", err)
	}
	lr.limited = false
	lr.client, lr.clientEpoch = c, lr.epoch
	for s := 1; s <= 2; s++ {
		lr.out[s] = c.SlotState(s)
	}
	return c, lr.clientEpoch, nil
}

// takeSlot picks a free slot: not busy here and not out of use.
func (lr *linuxRuns) takeSlot() int {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	for s := 1; s <= 2; s++ {
		if !lr.busy[s] && lr.out[s] == "" {
			lr.busy[s] = true
			return s
		}
	}
	return 0
}

func (lr *linuxRuns) giveSlot(s int) {
	lr.mu.Lock()
	lr.busy[s] = false
	lr.mu.Unlock()
}

// startRun runs the request in a free slot: it holds the service from the
// slot's taking until answerKept after the end.
func (lr *linuxRuns) startRun(ctx context.Context, h holder, rq runRequest) (o runOutcome) {
	// First of all: a service whose accounts are not kept apart refuses.
	if err := lr.gate(); err != nil {
		return runOutcome{Err: err}
	}
	path, err := lr.resolve(rq.Argv0, rq.Pinned)
	if err != nil {
		return runOutcome{Err: fmt.Errorf("the program: %w", err)}
	}
	prog, err := lr.prepare(path)
	if err != nil {
		return runOutcome{Err: fmt.Errorf("the program: %w", err)}
	}
	defer prog.Close()
	cl, epoch, err := lr.helperEpoch(ctx)
	if err != nil {
		return runOutcome{Err: err}
	}
	o.epoch = epoch
	slot := lr.takeSlot()
	if slot == 0 {
		return runOutcome{Err: errors.New(textSlotsBusy)}
	}
	defer lr.giveSlot(slot)
	o.Slot = slot
	h.Hold()
	defer time.AfterFunc(answerKept, h.Release)

	id, err := runhelper.NewRunID()
	if err != nil {
		o.Err = err
		return o
	}
	dir := filepath.Join(runhelper.RunRootPath(lr.n), runhelper.RunDirName(slot, id))
	argv, env, err := lr.build(rq, path, dir, slot)
	if err != nil {
		o.Err = err
		return o
	}
	// The descriptors: stdin (the null device, or a pipe for the secret),
	// one pipe for the output (stdout and stderr), and a sealed memory
	// file for a `file` secret.
	var (
		toClose []*os.File
		req     = runhelper.Request{Run: id, Slot: slot, Argv: argv, Env: env, Program: prog.File()}
	)
	defer func() { closeFiles(toClose) }()
	stdinW, err := lr.streams(&req, rq, &toClose)
	if err != nil {
		o.Err = err
		return o
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		o.Err = errors.New("a pipe for the run's output can't be made")
		return o
	}
	defer outR.Close()
	toClose = append(toClose, outW)
	req.Streams[1], req.Streams[2] = outW, outW
	if rq.Way == wayFile {
		sec, err := sealedSecret(rq.Secret)
		if err != nil {
			o.Err = err
			return o
		}
		toClose = append(toClose, sec)
		req.SecretFile, req.Secret = true, sec
	}
	run, err := cl.Start(req)
	if err != nil {
		// A helper that has ended its runs for a hidden path closes its
		// connection a moment after `ended`, while the connection still reads
		// as open here: once it is known to be closed, the request goes to a
		// fresh helper, once (AGENT-LINUX-CHECKER §8; chosen; not in the
		// spec).
		for i := 0; i < 100 && cl.Alive(); i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if !cl.Alive() {
			if cl2, epoch2, err2 := lr.helperEpoch(ctx); err2 == nil {
				cl, o.epoch = cl2, epoch2
				run, err = cl.Start(req)
			}
		}
	}
	if err != nil {
		o.Err = fmt.Errorf("the request could not be sent to the run helper: %w", err)
		return o
	}
	defer run.Done()
	// The helper has the descriptors now; the connector's copies of the
	// write ends go, so the output's reader sees the end.
	closeFiles(toClose)
	toClose = nil
	if stdinW != nil {
		go func() {
			_, _ = stdinW.Write(rq.Secret)
			stdinW.Close()
		}()
	}
	read := make(chan outputRead, 1)
	go func() { read <- readOutput(outR) }()
	lr.converse(ctx, run, dir, rq.Timeout, &o)
	rd := awaitOutput(read, func() { outR.Close() }, readerWait)
	o.Output, o.Truncated = rd.b, rd.truncated
	lr.mu.Lock()
	lr.out[slot] = o.Unclean
	lr.mu.Unlock()
	return o
}

// streams sets stdin: the null device, or the read end of a pipe the
// secret is written to for the stdin way (the write end is returned).
func (lr *linuxRuns) streams(req *runhelper.Request, rq runRequest, toClose *[]*os.File) (*os.File, error) {
	if rq.Way != wayStdin {
		nul, err := os.Open(os.DevNull)
		if err != nil {
			return nil, errors.New("the null device can't be opened")
		}
		*toClose = append(*toClose, nul)
		req.Streams[0] = nul
		return nil, nil
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, errors.New("a pipe for the secret can't be made")
	}
	*toClose = append(*toClose, r)
	req.Streams[0] = r
	return w, nil
}

// build makes the argv and the environment the helper passes on
// unchanged: the minimal environment of AGENT-PLAN §4.9 with the run's
// own HOME, TMPDIR, USER and LOGNAME (AGENT-LINUX-RUNTIME §7), the
// operator's --run-env values from the configuration, the request's, and
// the secret's variable.
func (lr *linuxRuns) build(rq runRequest, program, dir string, slot int) (argv, env []string, err error) {
	runner := channel.RunnerUser(lr.n, slot)
	home, tmp := filepath.Join(dir, "home"), filepath.Join(dir, "tmp")
	var names []string
	for k := range lr.cfg.RunEnv {
		names = append(names, k)
	}
	lookup := func(name string) (string, bool) {
		switch name {
		case "HOME":
			return home, true
		case "USER", "LOGNAME":
			return runner, true
		}
		if v, ok := lr.cfg.RunEnv[name]; ok {
			return v, true
		}
		return os.LookupEnv(name)
	}
	spec := runs.Spec{Tmp: tmp, RunPath: lr.cfg.RunPath, RunEnv: names, Listed: rq.Listed, Request: rq.Env}
	if rq.Way == wayEnv || rq.Way == wayFile {
		spec.SecretName = rq.SecName
	}
	env, err = runs.Env(spec, lookup)
	if err != nil {
		return nil, nil, err
	}
	// HOME, USER and LOGNAME are the run's, whatever the lookup was asked.
	env = setEnv(env, "HOME", home)
	env = setEnv(env, "USER", runner)
	env = setEnv(env, "LOGNAME", runner)
	switch rq.Way {
	case wayEnv:
		env = append(env, rq.SecName+"="+string(rq.Secret))
	case wayFile:
		env = append(env, rq.SecName+"="+filepath.Join(dir, "secret", "value"))
	}
	argv = append([]string{program}, rq.Args...)
	if rq.Way == wayFile {
		argv = runs.SubstituteSecretFile(argv, filepath.Join(dir, "secret", "value"))
	}
	return argv, env, nil
}

func setEnv(env []string, name, value string) []string {
	for i, e := range env {
		if strings.HasPrefix(e, name+"=") {
			env[i] = name + "=" + value
			return env
		}
	}
	return append(env, name+"="+value)
}

// decider is the part of a run the connector answers the helper's folder
// with.
type decider interface {
	Go(final string) error
	Refuse() error
}

// approveCwd approves the folder the helper holds only when it is exactly
// the run's own work/ folder; any other is refused and the run's error says
// so.
func approveCwd(run decider, final, expected string, o *runOutcome) {
	if final == expected {
		_ = run.Go(final)
		return
	}
	_ = run.Refuse()
	o.Err = errors.New(textHelperCodes[runhelper.CodeCwdNotAllowed])
}

// helperRun is a run's end of the conversation with the helper
// (*runhelper.Run); a seam for tests.
type helperRun interface {
	decider
	Next(ctx context.Context) (runhelper.Message, error)
	Terminate() error
	Collected() error
}

// startGuard bounds the time before the run starts: the helper's
// administrator check (adminWait) and its waits for the launcher and for the
// connector's go (30 s and 60 s, the helper's defaults), so a helper that
// never answers still ends the conversation (chosen; not in the spec).
//
// It includes the helper's last check, just before the program starts: the
// hidden-path check's bound and then, on a refusal, the administrator check.
const startGuard = adminWait + (admincheck.Overall + adminWait) + 30*time.Second + 60*time.Second

// converse reads the helper's messages for the run until `ended`. The run's
// own time limit is armed when the helper says `started`: neither the
// administrator check nor the checker's wait counts against it
// (AGENT-LINUX-CHECKER §4, AGENT-LINUX-RUNTIME §11.3). Until then a guard
// timer of startGuard runs.
func (lr *linuxRuns) converse(ctx context.Context, run helperRun, dir string, timeout time.Duration, o *runOutcome) {
	var limit <-chan time.Time
	var timer *time.Timer
	if timeout > 0 {
		timer = time.NewTimer(startGuard)
		defer func() { timer.Stop() }()
		limit = timer.C
	}
	type next struct {
		m   runhelper.Message
		err error
	}
	msgs := make(chan next)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			m, err := run.Next(context.Background())
			select {
			case msgs <- next{m, err}:
			case <-stop:
				return
			}
			if err != nil || m.Type == runhelper.TypeEnded {
				return
			}
		}
	}()
	terminated := false
	adminResult := ""
	expected := filepath.Join(dir, "work")
	for {
		select {
		case <-limit:
			limit = nil
			o.TimedOut = true
			_ = run.Terminate()
			terminated = true
		case <-ctx.Done():
			if !terminated {
				o.Stopped = true
				_ = run.Terminate()
				terminated = true
			}
			ctx = context.Background()
		case n := <-msgs:
			if n.err != nil {
				if o.Err == nil {
					o.Err = errors.New("the run helper's connection ended")
				}
				return
			}
			m := n.m
			switch m.Type {
			case runhelper.TypeAdmin:
				// The result is kept for every tool; a result other than
				// clear is followed by an error (member_is_admin).
				lr.applyAdminFrom(m, o.epoch)
				adminResult = m.Result
			case runhelper.TypeCwd:
				// The folder the helper holds must be the one this run's
				// work/ is, as the descriptor says (§8).
				approveCwd(run, m.Final, expected, o)
			case runhelper.TypeStarted:
				if !o.Started && timer != nil && limit != nil {
					// The run's own time begins here.
					timer.Stop()
					timer = time.NewTimer(timeout)
					limit = timer.C
				}
				o.Started = true
			case runhelper.TypeExited:
				if c, ok := m.ExitCode(); ok {
					o.Exited, o.Exit = true, c
				}
				o.Signal = m.Signal
				if m.Signal != "" {
					o.Exited = true
				}
			case runhelper.TypeOutputs:
				_ = run.Collected()
			case runhelper.TypeError:
				if o.Err == nil {
					text, ok := textHelperCodes[m.ErrorCode()]
					if !ok {
						text = "the run helper refused the run"
					}
					if m.ErrorCode() == runhelper.CodeMemberIsAdmin && adminResult == runhelper.AdminNotChecked {
						lr.mu.Lock()
						text = lr.notCheckedText()
						lr.mu.Unlock()
					}
					o.Err = errors.New(text)
				}
			case runhelper.TypeEnded:
				if m.Clean != nil && !*m.Clean {
					o.Unclean = m.Reason
					if o.Unclean == "" {
						o.Unclean = "unconfirmed"
					}
				}
				return
			}
		}
	}
}

func closeFiles(fs []*os.File) {
	for _, f := range fs {
		if f != nil {
			f.Close()
		}
	}
}

// sealedSecret puts value in a sealed memory file, read only, for the
// helper to write the `file` secret from.
func sealedSecret(value []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("vettid-secret", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, errors.New("a memory file for the secret can't be made")
	}
	w := os.NewFile(uintptr(fd), "secret")
	defer w.Close()
	if _, err := w.Write(value); err != nil {
		return nil, errors.New("the secret can't be written")
	}
	if _, err := unix.FcntlInt(w.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		return nil, errors.New("the secret's memory file can't be sealed")
	}
	ro, err := os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", fd), os.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("the secret's memory file can't be reopened")
	}
	return ro, nil
}

// outputRead is what a run's output came to.
type outputRead struct {
	b         []byte
	truncated bool
}

// readOutput reads r to its end, keeping at most maxRunOutput: what comes
// after it is read and dropped, and says truncated.
func readOutput(r io.Reader) outputRead {
	var buf strings.Builder
	_, _ = io.Copy(&buf, io.LimitReader(r, maxRunOutput))
	n, _ := io.Copy(io.Discard, r)
	return outputRead{[]byte(buf.String()), n > 0}
}

// awaitOutput waits up to wait for the reader's result (done); past it,
// cut closes the output under the reader, and what it had read so far is
// kept, truncated.
func awaitOutput(done <-chan outputRead, cut func(), wait time.Duration) outputRead {
	select {
	case rd := <-done:
		return rd
	case <-time.After(wait):
		cut()
		rd := <-done
		rd.truncated = true
		return rd
	}
}
