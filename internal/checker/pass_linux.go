//go:build linux

package checker

// One pass of the checker (AGENT-LINUX-CHECKER §3.2): the load check, the
// requests listed, the questions, the load check again, the answers, the
// cleanup. It always ends; the service always exits 0.

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/polkitscan"
)

// Budgets (§3.2, §5.2). The pass's is 20 seconds from its start (the
// owner's choice, AGENT-LINUX-CHECKER §3.2, §4; budget raised to 20 s from
// 4 s: a stock Fedora desktop's polkitd takes up to 14 s with the member in
// two sessions, and rule (b)'s 2 seconds of settling and the questions
// asked again after a change need room too); the digest's 1 second.
const (
	DefaultBudget      int64 = 20e9
	DefaultDigestBound int64 = 1e9
	// StaleAfter is the age of a result or a tmp/ entry that is cleaned up.
	StaleAfter int64 = 60e9
	// maxListed bounds the entries one pass handles in req/; the rest wait
	// for the next pass, which the path unit starts (chosen; not in the
	// spec: the helper has at most six outstanding).
	maxListed = 512
	maxDepth  = 64
)

// Clock is CLOCK_BOOTTIME and a wait on it.
type Clock interface {
	// Now fails if the clock can't be read: the pass then answers not
	// checked, never guesses a time.
	Now() (int64, error)
	Sleep(ns int64)
}

type bootClock struct{}

func (bootClock) Now() (int64, error) { return Boottime() }
func (bootClock) Sleep(ns int64) {
	if ns > 0 {
		time.Sleep(time.Duration(ns))
	}
}

// BootClock is the production clock.
func BootClock() Clock { return bootClock{} }

// PolkitStart is polkitd's identity for the load rule (§5.2 steps 1, 4a and
// 5): its pid and the time it started on CLOCK_BOOTTIME. BusAsker reads it
// from the bus and /proc.
type PolkitStart interface {
	// Identity gives polkitd's pid and start time; known false says it
	// could not be found out, which never satisfies rule (a).
	Identity() (pid int, start int64, known bool)
}

// UnknownPolkit is C1's PolkitStart: unknown, so only (b), the 2 seconds,
// can show polkit's inputs loaded.
type UnknownPolkit struct{}

// Identity is unknown.
func (UnknownPolkit) Identity() (int, int64, bool) { return 0, 0, false }

// Config is a pass's inputs; every path and clock is injectable.
type Config struct {
	Chain  Chain
	Member func() (uint32, error)
	Boot   func() (string, error)
	Clock  Clock
	Wall   func() time.Time // only for tmp/'s cleanup by ctime (§1, "Clocks")
	Inputs Inputs
	Asker  Asker
	// Groups is the scan of the groups the member holds; nil is
	// NoGroupScan, which holds every clear answer.
	Groups GroupScan
	// RulesSource is where the scan of polkit's rules reads from; nil is
	// polkitscan.OSSource. Tests put their own here. The folders are
	// Inputs.RulesDirs(), the same the digest covers.
	RulesSource polkitscan.Source
	// Logf, if set, gets a line when the scan finds a process; it never
	// gets a key, a secret or a message.
	Logf   func(format string, args ...any)
	Polkit PolkitStart
	Budget int64
	// DigestBound is the whole digest's time (1 second by default).
	DigestBound int64
}

func (c *Config) defaults() {
	if c.Clock == nil {
		c.Clock = BootClock()
	}
	if c.Wall == nil {
		c.Wall = time.Now
	}
	if c.Budget == 0 {
		c.Budget = DefaultBudget
	}
	if c.DigestBound == 0 {
		c.DigestBound = DefaultDigestBound
	}
	if c.Asker == nil {
		c.Asker = NoBusAsker{}
	}
	if c.Groups == nil {
		c.Groups = NoGroupScan{}
	}
	if c.Polkit == nil {
		c.Polkit = UnknownPolkit{}
	}
	if c.Member == nil {
		c.Member = func() (uint32, error) { return 0, errors.New("no member") }
	}
	if c.Boot == nil {
		c.Boot = BootID
	}
}

type pass struct {
	// rulesSaid is the scan of polkit's rules last logged in this pass.
	rulesSaid string
	c         Config
	owner     uint32
	tmp, req  int
	res, st   int
	haveTmp   bool
	haveRes   bool
	haveSt    bool
	lastNow   int64
	clockErr  error  // the clock could not be read: nothing is guessed
	mem       Record // the record this pass last made, for a file that can't be kept
}

// now reads the clock; a failure is remembered (the pass answers not
// checked) and the last good reading is returned, which is for the pass's own
// comparisons: a bounded read takes its own clock (passReadClock), since a
// time that repeats would never end its bound.
func (p *pass) now() int64 {
	v, err := p.c.Clock.Now()
	if err != nil {
		p.clockErr = err
		return p.lastNow
	}
	p.lastNow = v
	return v
}

// snapshot is what the load check saw: the digests and polkitd's identity.
type snapshot struct {
	d, m       string
	pid        int
	start      int64
	known      bool
	unreadable bool // polkitd's identity could not be read, with a route or in doubt
}

// Run is one pass.
func Run(c Config) {
	c.defaults()
	if cl, ok := c.Asker.(io.Closer); ok {
		defer cl.Close() // the bus connection ends with the pass
	}
	p := &pass{c: c, owner: c.Chain.Owner, req: -1, tmp: -1, res: -1, st: -1}
	deadline := p.now() + c.Budget
	var err error
	if p.req, err = c.Chain.Open(ReqName); err != nil {
		return // nothing can be emptied or answered
	}
	defer unix.Close(p.req)
	for _, f := range []struct {
		fd   *int
		have *bool
		path []string
	}{{&p.tmp, &p.haveTmp, []string{TmpName}}, {&p.res, &p.haveRes, []string{ResName}}, {&p.st, &p.haveSt, []string{StateName}}} {
		if fd, err := c.Chain.Open(f.path...); err == nil {
			*f.fd, *f.have = fd, true
			defer unix.Close(fd)
		}
	}
	uid, uerr := c.Member()
	boot, berr := c.Boot()
	canAnswer := p.haveTmp && p.haveRes
	var ids []string
	var ans Answer
	for {
		if p.clockErr != nil || uerr != nil || berr != nil || !canAnswer {
			ids = p.listReq()
			code := CodeNoFolders
			switch {
			case p.clockErr != nil:
				code = CodeNoClock
			case uerr != nil:
				code = CodeNoMember
			case berr != nil:
				code = CodeNoBoot
			}
			ans = notChecked(code)
			break
		}
		snap, code := p.loadCheck(boot, deadline)
		ids = p.listReq()
		if p.clockErr != nil {
			ans = notChecked(CodeNoClock)
			break
		}
		if code != "" {
			ans = notChecked(code)
			break
		}
		// The scan of polkit's rules is made first, after the first reading
		// and before the questions (AGENT-LINUX-RUNTIME §11.4 "One polkit
		// question for each kind of subject", point 3): one question for each
		// kind of subject is allowed only where no rule can reach the process.
		// It gives both answers from one walk: the group verdict (the subset
		// rule needs it) and whether a rule can reach the process. No time
		// left counts as Undecided for the first, and as not allowed for the
		// second; the pass says late below.
		scanV, scanR, reach := p.scanRules(deadline)
		left := deadline - p.now()
		if p.clockErr != nil {
			ans = notChecked(CodeNoClock)
			break
		}
		if left <= 0 {
			// No budget left to ask in. If what the scan read changed while it
			// read, that is said, as when the budget ends during the
			// questions: a rules file that never settles is "changed".
			ans = notChecked(CodeLate)
			if again, serr := p.snapshot(); p.clockErr == nil && serr == nil && again != snap {
				ans = notChecked(CodeChanged)
			}
			break
		}
		actx, cancel := context.WithTimeout(context.Background(), time.Duration(left))
		if ka, ok := c.Asker.(KindAsker); ok {
			ans = ka.AskKinds(actx, uid, reach.OK)
		} else {
			ans = c.Asker.Ask(actx, uid)
		}
		cancel()
		// The scan of the groups the member holds (AGENT-LINUX-RUNTIME
		// §11.5; AGENT-LINUX-CHECKER §3.2 step 3) decides a clear answer
		// before the second reading, so a scan that took long is under the
		// same two-reading check as the questions: a process that differs, or
		// anything the scan can't be sure of, makes it not checked with the
		// scan's own code. An admin answer stays admin (it says more than was
		// asked: chosen; the note says every answer, §11.4) and another
		// not-checked answer keeps its own codes. The same walk of polkit's
		// rules also answers whether a rule can reach the process: if one
		// can, a clear answer is not checked with rule_reaches_process.
		if ans.Result == ResultClear {
			sleft := deadline - p.now()
		scanning:
			switch {
			case p.clockErr != nil:
				ans = notChecked(CodeNoClock)
			case sleft <= 0:
				// No time to scan in: never clear without the scan.
				ans = notChecked(CodeLate)
			default:
				// The scan of polkit's rules was made before the questions,
				// after the first reading and before the second, so a rules
				// change after it makes the answer not checked; its group
				// verdict (the subset rule needs it) and whether a rule can
				// reach the process (AGENT-LINUX-RUNTIME §11.4) are used here.
				// No time left counted as Undecided for the first: the exact
				// rule, and as late below.
				subset := false
				ss, canSubset := c.Groups.(SubsetGroupScan)
				v, r := scanV, scanR
				if canSubset {
					subset = v == polkitscan.None
					// Said once per pass, and again only when it changes.
					if said := polkitscan.Describe(v, r); !subset && c.Logf != nil && said != p.rulesSaid {
						c.Logf("the scan of polkit's rules: %s", said)
						p.rulesSaid = said
					}
				}
				sleft = deadline - p.now()
				if p.clockErr != nil {
					ans = notChecked(CodeNoClock)
					break scanning
				}
				if sleft <= 0 {
					ans = notChecked(CodeLate)
					break scanning
				}
				sctx, scancel := context.WithTimeout(context.Background(), time.Duration(sleft))
				var code, detail string
				var mgr Manager
				if canSubset {
					code, detail, mgr = ss.ScanSubsetManager(sctx, uid, subset)
				} else if ms, ok := c.Groups.(ManagerScan); ok {
					code, detail, mgr = ms.ScanManager(sctx, uid)
				} else {
					code, detail = c.Groups.Scan(sctx, uid)
				}
				scancel()
				switch {
				case code == "" && !reach.OK:
					// A rule that can reach the process: not checked, naming the
					// first file and line. A held-groups finding, which the
					// member can fix, keeps its own code and detail.
					ans = Answer{Result: ResultNotChecked, NotChecked: []string{CodeRuleReachesProcess}, Polkit: ans.Polkit,
						Detail: ReachDetail(reach.Path, reach.Line)}
					if c.Logf != nil {
						c.Logf("the scan of polkit's rules: %s %s", reach.Reason, ans.Detail)
					}
				case code == "":
					ans.ManagerPID, ans.ManagerStart = mgr.PID, mgr.Start
				default:
					ans = Answer{Result: ResultNotChecked, NotChecked: []string{code}, Polkit: ans.Polkit, Detail: SafeDetail(detail)}
					if c.Logf != nil {
						c.Logf("the scan of the groups the member holds: %s %s", code, ans.Detail)
					}
				}
			}
		}
		again, serr := p.snapshot()
		unreadable := snap.unreadable || again.unreadable
		if p.clockErr != nil {
			// A reading that failed in the second snapshot decides nothing,
			// a match included.
			ans = notChecked(CodeNoClock)
			break
		}
		if serr == nil && again == snap {
			// An identity that could not be read, before and after, is not
			// the same polkitd twice: a clear answer is not given (an admin
			// answer stands, as it says more than it was asked).
			if unreadable && ans.Result == ResultClear {
				ans = Answer{Result: ResultNotChecked, NotChecked: []string{CodePolkitIdentity}, Polkit: ans.Polkit}
			}
			break
		}
		if now := p.now(); p.clockErr != nil {
			ans = notChecked(CodeNoClock)
			break
		} else if now >= deadline {
			// The budget ended during the questions: that is what the
			// asker said, and what changed after it (or a digest that
			// could not be read in the time left) does not replace it.
			switch {
			case slices.Contains(ans.NotChecked, CodeBudget):
			case snap.unreadable || again.unreadable:
				// polkitd did not answer for its identity: that is what
				// failed, not an input that changed.
				ans = notChecked(CodePolkitIdentity)
			default:
				ans = notChecked(CodeChanged)
			}
			break
		}
	}
	// The last check before answering: a pass past its deadline publishes
	// nothing but not checked, whatever the answers were.
	if ans.Result != ResultNotChecked {
		if now := p.now(); p.clockErr != nil {
			ans = notChecked(CodeNoClock)
		} else if now > deadline {
			ans = notChecked(CodeLate)
		}
	}
	p.answer(ids, ans, uid, boot, canAnswer)
	if p.haveRes {
		p.cleanRes()
	}
	if p.haveTmp {
		p.cleanTmp()
	}
}

// scanRules is the scan of polkit's rules over the folders the digest
// covers: the group verdict and the answer to whether a rule can reach the
// process. With no time left, or folders other than the four, it is Undecided
// and refuses (the pass then says late where no time is left).
func (p *pass) scanRules(deadline int64) (polkitscan.Verdict, polkitscan.Reason, polkitscan.ReachResult) {
	// A refusal that blames no file: no path, so no detail.
	refused := func() (polkitscan.Verdict, polkitscan.Reason, polkitscan.ReachResult) {
		return polkitscan.Undecided, polkitscan.ReasonRead, polkitscan.ReachResult{Reason: polkitscan.ReasonRead}
	}
	if p.now() >= deadline {
		return refused()
	}
	var src polkitscan.Source = polkitscan.OSSource{}
	if p.c.RulesSource != nil {
		src = p.c.RulesSource
	}
	// Every rules folder polkit reads, or no subset: the list must be exactly
	// the four rules.d folders under one root, in their order; one short, or
	// one repeated in place of another, says nothing about the folders left
	// out (chosen; not in the spec).
	dirs := p.c.Inputs.RulesDirs()
	if !standardRulesDirs(dirs) {
		return refused()
	}
	v, r, reach := polkitscan.ScanRulesBoth(src, dirs)
	if p.now() >= deadline {
		return refused()
	}
	return v, r, reach
}

// standardRulesDirs says whether dirs are exactly the four rules.d folders
// under one root, in their order (the scan of polkit's rules, here and in the
// policy check, goes ahead only then).
func standardRulesDirs(dirs []string) bool {
	std := polkitscan.DefaultDirs("")
	return len(dirs) == len(std) && strings.HasSuffix(dirs[0], std[0]) &&
		slices.Equal(dirs, polkitscan.DefaultDirs(strings.TrimSuffix(dirs[0], std[0])))
}

func notChecked(code string) Answer {
	return Answer{Result: ResultNotChecked, NotChecked: []string{code}}
}

// snapshot reads D, M and polkitd's identity now.
func (p *pass) snapshot() (snapshot, error) {
	// The digest reads the clock on its own, so that a clock that fails
	// during the read ends the read's bound at once (p.now would repeat its
	// last time); the failure is the pass's too, so the answer is no_clock.
	now, err := passReadClock(func() (int64, error) {
		v, err := p.c.Clock.Now()
		if err != nil {
			p.clockErr = err
			return 0, err
		}
		p.lastNow = v
		return v, nil
	})
	if err != nil {
		return snapshot{}, err
	}
	d, m, err := Digest(p.c.Inputs, now, p.c.DigestBound)
	if err != nil {
		return snapshot{}, err
	}
	if sp, ok := p.c.Polkit.(StatePolkit); ok {
		pid, start, st := sp.IdentityState()
		return snapshot{d: d, m: m, pid: pid, start: start, known: st == IdentityKnown, unreadable: st == IdentityUnreadable}, nil
	}
	pid, start, known := p.c.Polkit.Identity()
	return snapshot{d: d, m: m, pid: pid, start: start, known: known}, nil
}

// loadCheck is §5.2 steps 2 to 4: the record is brought up to date, and the
// pass waits, within its budget, until polkit's inputs are loaded.
func (p *pass) loadCheck(boot string, deadline int64) (snapshot, string) {
	for {
		snap, err := p.snapshot()
		if p.clockErr != nil {
			return snapshot{}, CodeNoClock
		}
		if err != nil {
			var slow *SlowError
			var un *UnreadableError
			switch {
			case errors.As(err, &slow):
				return snapshot{}, CodeSlow + slow.Input
			case errors.As(err, &un):
				return snapshot{}, CodeNoDigest + un.Input
			}
			return snapshot{}, CodeNoRecord
		}
		now := p.now()
		if p.clockErr != nil {
			return snapshot{}, CodeNoClock
		}
		old := p.readRecord()
		if old == (Record{}) {
			old = p.mem // the file is gone or can't be read: this pass's own
		}
		rec := old.Next(boot, snap.d, snap.m, now)
		p.mem = rec
		if rec != old {
			p.writeRecord(rec)
		}
		loaded, wait := rec.Loaded(now, snap.known && snap.start > rec.FirstSeen)
		if loaded {
			return snap, ""
		}
		if now+wait > deadline {
			return snapshot{}, CodeSettling
		}
		p.c.Clock.Sleep(wait)
	}
}

func (p *pass) readRecord() Record {
	if !p.haveSt {
		return Record{}
	}
	b, err := ReadFileAt(p.st, LoadFile, MaxRecord, p.owner)
	if err != nil {
		return Record{}
	}
	r, err := ParseRecord(b)
	if err != nil {
		return Record{}
	}
	return r
}

// writeRecord keeps the record. A record that can't be kept costs the next
// pass its own wait of 2 seconds: safe (chosen; not in the spec).
func (p *pass) writeRecord(r Record) {
	if !p.haveSt || !p.haveTmp {
		return
	}
	b, _ := r.Marshal()
	id, err := NewID()
	if err != nil {
		return
	}
	_ = WriteFileAt(p.tmp, "load-"+id, p.st, LoadFile, b)
}

// listReq lists req/ (§3.1, §3.2 step 2): the valid requests, in name
// order; everything else is removed unanswered, or quarantined.
func (p *pass) listReq() []string {
	return listRequests(p.c.Chain, p.quarantine(), p.req, p.owner)
}

// listRequests is listReq for any request folder (the policy-check pass
// shares it with its own quarantine folder).
func listRequests(ch Chain, quarantine []string, reqfd int, owner uint32) []string {
	names := listNames(reqfd)
	var ids []string
	for i, name := range names {
		if i >= maxListed {
			break
		}
		if !ValidID(name) {
			discardIn(ch, quarantine, reqfd, name)
			continue
		}
		b, err := ReadFileAt(reqfd, name, MaxRequest, owner)
		switch {
		case errors.Is(err, unix.ENOENT):
		case err != nil || !RequestOK(name, b):
			discardIn(ch, quarantine, reqfd, name)
		default:
			ids = append(ids, name)
		}
	}
	return ids
}

// listNames lists a folder by its descriptor, sorted.
func listNames(dirfd int) []string {
	fd, err := unix.Openat(dirfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), "")
	defer f.Close()
	names, _ := f.Readdirnames(-1)
	sort.Strings(names)
	return names
}

// quarantine is where this pass's entries that can't be removed go.
func (p *pass) quarantine() []string { return []string{StateName, QuarantineName} }

// unlinkat and renameat are the calls that remove an entry and move it to the
// quarantine; tests replace them to make either fail.
var (
	unlinkat = unix.Unlinkat
	renameat = unix.Renameat
)

// discardIn removes name beneath dirfd (a folder recursively, never
// following a link), or, if it can't be removed, renames
// it into the folder quarantine names below ch (the policy-check pass shares
// it, with its own folder). It does not say whether the entry is gone: a
// caller that needs to know looks at dirfd, as EmptyPolicyRequests does.
func discardIn(ch Chain, quarantine []string, dirfd int, name string) {
	if removeEntry(dirfd, name, 0) {
		return
	}
	q, err := ch.Open(quarantine...)
	if err != nil {
		return
	}
	defer unix.Close(q)
	id, err := NewID()
	if err != nil {
		return
	}
	_ = renameat(dirfd, name, q, id)
}

func removeEntry(dirfd int, name string, depth int) bool {
	err := unlinkat(dirfd, name, 0)
	switch {
	case err == nil || errors.Is(err, unix.ENOENT):
		return true
	case errors.Is(err, unix.EISDIR) || errors.Is(err, unix.EPERM):
		return removeTree(dirfd, name, depth)
	}
	return false
}

func removeTree(dirfd int, name string, depth int) bool {
	if depth >= maxDepth {
		return false
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	ok := true
	for _, n := range listNames(fd) {
		if !removeEntry(fd, n, depth+1) {
			ok = false
		}
	}
	unix.Close(fd)
	return ok && unlinkat(dirfd, name, unix.AT_REMOVEDIR) == nil
}

// answer is §3.2 step 5: each listed request gets tmp/res-<id>, renamed to
// res/<id>, and its request removed. A request that can't be answered is
// removed too, so req/ is emptied of it.
func (p *pass) answer(ids []string, a Answer, uid uint32, boot string, canAnswer bool) {
	for _, id := range ids {
		if canAnswer {
			made := p.now()
			if p.clockErr != nil {
				// No reading of its own: the answer is not checked, and made
				// is the last good reading.
				a = notChecked(CodeNoClock)
			}
			r := Result{ID: id, UID: uid, Boot: boot, Made: made, Result: a.Result,
				Reasons: a.Reasons, NotChecked: a.NotChecked, Polkit: a.Polkit, Detail: a.Detail,
				ManagerPID: a.ManagerPID, ManagerStart: a.ManagerStart}
			if b, err := r.Marshal(); err == nil {
				_ = WriteFileAt(p.tmp, "res-"+id, p.res, id, b)
			}
		}
		_ = unix.Unlinkat(p.req, id, 0)
	}
}

// cleanRes removes the results made more than 60 seconds ago (a helper that
// gave up or died), and any entry that isn't a readable result (§3.2 step
// 6).
func (p *pass) cleanRes() {
	now := p.now()
	for _, name := range listNames(p.res) {
		b, err := ReadFileAt(p.res, name, MaxResult, p.owner)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err == nil && ValidID(name) {
			if r, perr := ParseResult(b); perr == nil && r.Made <= now && now-r.Made <= StaleAfter {
				continue
			}
		}
		discardIn(p.c.Chain, p.quarantine(), p.res, name)
	}
}

// cleanTmp removes the tmp/ entries whose ctime is more than 60 seconds
// old (left by a helper that died while writing). It reads the wall clock,
// the one place the note does (§1, "Clocks").
func (p *pass) cleanTmp() { cleanTmpIn(p.c.Chain, p.quarantine(), p.tmp, p.c.Wall()) }

// cleanTmpIn is cleanTmp for any folder: tmpfd's entries older than
// StaleAfter by ctime at wall are discarded.
func cleanTmpIn(ch Chain, quarantine []string, tmpfd int, wall time.Time) {
	for _, name := range listNames(tmpfd) {
		var st unix.Stat_t
		if err := unix.Fstatat(tmpfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if wall.Sub(time.Unix(st.Ctim.Unix())) > time.Duration(StaleAfter) {
			discardIn(ch, quarantine, tmpfd, name)
		}
	}
}
