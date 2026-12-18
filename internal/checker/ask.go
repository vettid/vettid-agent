package checker

// The checker's questions to logind and polkitd (AGENT-LINUX-CHECKER §3.2
// step 3, §5.2 steps 1 and 5, §6; AGENT-LINUX-RUNTIME §11.4). The logic is
// here and uses only two small seams, Bus and Host, so that it is tested
// with no bus and no /proc; bus_linux.go and host_linux.go are the real
// ones. Everything the bus returns is untrusted input to a root process: the
// real Bus checks each reply's signature and types exactly and bounds its
// sizes before giving anything to this file, and anything unexpected is
// "not checked", never a pass.
//
// The member's service-manager subject (a transient unit of its
// user@<uid>.service, §11.4) is NOT asked here: it belongs to the
// policy-check oneshot, which is not built yet.

import (
	"context"
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// Errors the seams give. Anything else is an error of the call itself.
var (
	ErrNoSuchSession = errors.New("no such session")
	ErrNoSuchUser    = errors.New("no such user")
	ErrNoLogind      = errors.New("no logind on the bus")
	ErrNoOwner       = errors.New("the name has no owner")
	ErrNoProcess     = errors.New("no process of the member's in the session")
	ErrBadReply      = errors.New("a reply the interface does not allow")
)

// Limits on what the bus may return (chosen; not in the spec): a stock
// desktop lists about 400 actions, a few sessions.
const (
	MaxActions        = 4096
	MaxSessions       = 1024
	MaxMemberSessions = 32
	MaxAnnotations    = 64
	MaxString         = 1024
	MaxNames          = 65536
)

// TickNS is the length of a clock tick of /proc/<pid>/stat's start time
// (field 22), in nanoseconds. That field is in USER_HZ, which is 100 on
// every Linux the kernel floor (§1) covers: sysconf(_SC_CLK_TCK) returns
// 100 there too, and the static build can't call it (chosen; not in the
// spec). A tick of 10 ms rounded down only makes "started after" stricter.
const TickNS int64 = 1e9 / 100

// Session is one entry of logind's ListSessions.
type Session struct {
	ID   string
	UID  uint32
	Seat string
	Path string // the session's object path, as logind gave it
}

// Subject is a process polkit is asked about: by a pidfd when Pidfd is
// set, else by pid, start time and uid.
type Subject struct {
	PID   int
	Start uint64
	UID   uint32
	Pidfd *os.File
}

// CheckReply is polkitd's answer to one CheckAuthorization.
type CheckReply struct {
	Authorized, Challenge, Temporary bool
}

// Bus is the few bus calls the checker makes, on a private connection to
// the system bus. Every call is bounded by ctx.
type Bus interface {
	// BackendVersion is the Authority's property; it may activate polkitd.
	BackendVersion(ctx context.Context) (string, error)
	// PolkitPID is the pid of the owner of org.freedesktop.PolicyKit1.
	PolkitPID(ctx context.Context) (uint32, error)
	// PolkitNames says whether the name has an owner and whether it is
	// activatable.
	PolkitNames(ctx context.Context) (hasOwner, activatable bool, err error)
	ListSessions(ctx context.Context) ([]Session, error)
	SessionClass(ctx context.Context, s Session) (string, error)
	// UserActive is whether logind's State for the uid is "active".
	UserActive(ctx context.Context, uid uint32) (bool, error)
	EnumerateActions(ctx context.Context) (map[string]admincheck.Action, error)
	CheckAuthorization(ctx context.Context, s Subject, action string) (CheckReply, error)
	Close()
}

// Proc is a process as it was found: its pid and start time.
type Proc struct {
	PID   int
	Start uint64
}

// Waiter is the checker's own program running as the member in no session.
type Waiter interface {
	Proc() Proc
	// Close kills it and reaps it.
	Close()
}

// Host is what the checker reads or does on the computer itself.
type Host interface {
	// ProcStartTicks is polkitd's start time, field 22 of its stat.
	ProcStartTicks(pid int) (uint64, error)
	// PolkitInstalled says whether a polkit service unit or a polkitd
	// program exists (§11.4, "no polkit route").
	PolkitInstalled() (bool, error)
	// SessionProcess finds a process of the member's, all four uids the
	// member's, that logind places in the session; ErrNoProcess if none.
	SessionProcess(uid uint32, session string) (Proc, error)
	// InSession says whether the process is still that process, still the
	// member's, and still in the session.
	InSession(p Proc, uid uint32, session string) bool
	// OpenPidfd opens a pidfd for the process and confirms it is still the
	// process meant.
	OpenPidfd(p Proc) (*os.File, error)
	// StartWaiter forks the checker's program as the member, in no session.
	StartWaiter(uid uint32) (Waiter, error)
	// Conditions reads the allowlist's conditions, fresh.
	Conditions() (admincheck.Conditions, error)
}

// BusAsker is the production Asker and PolkitStart: it asks logind and
// polkitd over the system bus. One is made for one pass.
type BusAsker struct {
	// Ctx carries the pass's deadline (its 4 seconds, §3.2); every call is
	// made under it.
	Ctx    context.Context
	Open   func(ctx context.Context) (Bus, error)
	Host   Host
	Member func() (uint32, error)
	// Parallel is how many CheckAuthorization calls are in flight (8).
	Parallel int
	// Attempts is how often the questions are asked again after the
	// sessions changed during them (3).
	Attempts int
	// Between is called after the questions and before the second read of
	// the sessions (tests open a session here).
	Between func()

	mu     sync.Mutex
	bus    Bus
	busErr error
	opened bool
}

func (a *BusAsker) ctx() context.Context {
	if a.Ctx == nil {
		return context.Background()
	}
	return a.Ctx
}

func (a *BusAsker) getBus() (Bus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.opened {
		a.opened = true
		a.bus, a.busErr = a.Open(a.ctx())
	}
	return a.bus, a.busErr
}

// Close ends the connection; the pass calls it at its end.
func (a *BusAsker) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.bus != nil {
		a.bus.Close()
		a.bus = nil
	}
	return nil
}

var _ io.Closer = (*BusAsker)(nil)

// Identity is polkitd's pid and start time (§5.2 step 1): it reads the
// Authority's BackendVersion first, which wakes a bus-activated polkitd,
// then the pid of the name's owner, then that process's start time, then the
// owner again, so a restart between the two reads is not taken for one
// process. Unknown never satisfies rule (a).
func (a *BusAsker) Identity() (int, int64, bool) {
	b, err := a.getBus()
	if err != nil {
		return 0, 0, false
	}
	if _, err := b.BackendVersion(a.ctx()); err != nil {
		return 0, 0, false
	}
	pid, err := b.PolkitPID(a.ctx())
	if err != nil || pid == 0 || pid > 1<<30 {
		return 0, 0, false
	}
	ticks, err := a.Host.ProcStartTicks(int(pid))
	if err != nil || ticks == 0 || ticks > 1<<40 {
		return 0, 0, false
	}
	if again, err := b.PolkitPID(a.ctx()); err != nil || again != pid {
		return 0, 0, false
	}
	return int(pid), int64(ticks) * TickNS, true
}

func notCheckedAnswer(polkit string, codes ...string) Answer {
	return Answer{Result: ResultNotChecked, NotChecked: codes, Polkit: polkit}
}

// ParseVersion reads BackendVersion: plain digits only. Anything else (the
// old authority's "0.105", an empty string) is unreadable.
func ParseVersion(s string) (int, bool) {
	if s == "" || len(s) > 4 {
		return 0, false
	}
	n := 0
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// The versions the checker's behavior turns on (§11.4).
const (
	// MinPolkit is the oldest measured polkit; older is "could not check".
	MinPolkit = 122
	// PidfdPolkit is the first polkit that takes a pidfd as the subject.
	PidfdPolkit = 124
)

// Ask is §3.2 step 3: the logind sessions, the questions to polkitd, the
// sessions again. A change of the sessions during the questions discards
// them, and they are asked again within the budget.
func (a *BusAsker) Ask() Answer {
	uid, err := a.Member()
	if err != nil {
		return notCheckedAnswer("", CodeNoMember)
	}
	b, err := a.getBus()
	if err != nil {
		return notCheckedAnswer("", a.busCode())
	}
	verStr, err := b.BackendVersion(a.ctx())
	if err != nil {
		return a.noVersion(b)
	}
	ver, ok := ParseVersion(verStr)
	if !ok || ver < MinPolkit {
		return notCheckedAnswer("", CodePolkitVersion)
	}
	conds, err := a.Host.Conditions()
	if err != nil {
		return notCheckedAnswer(verStr, CodeConditions)
	}
	attempts := a.Attempts
	if attempts <= 0 {
		attempts = 3
	}
	for i := 0; i < attempts; i++ {
		if a.ctx().Err() != nil {
			return notCheckedAnswer(verStr, CodeBudget)
		}
		if ans, again := a.attempt(b, uid, ver, conds); !again {
			ans.Polkit = verStr
			return ans
		}
	}
	return notCheckedAnswer(verStr, CodeLogindChanged)
}

func (a *BusAsker) busCode() string {
	if a.ctx().Err() != nil {
		return CodeBudget
	}
	return CodeBus
}

// noVersion is the case where polkitd's BackendVersion can't be read. With
// no polkit route (§11.4: no polkit service unit, no polkitd program, and
// org.freedesktop.PolicyKit1 neither on the bus nor activatable) nothing is
// asked and polkit grants the member nothing: the answer is clear. Any
// doubt about that (an unreadable folder, a failed bus call) is not
// checked, and so is a polkit that has a route but didn't answer.
// (Chosen; not in the spec, which says only that nothing is asked.) If a
// route appears during the pass, polkitd's identity read at the pass's end
// differs from the one before and the pass asks again.
func (a *BusAsker) noVersion(b Bus) Answer {
	if a.ctx().Err() != nil {
		return notCheckedAnswer("", CodeBudget)
	}
	installed, err1 := a.Host.PolkitInstalled()
	has, act, err2 := b.PolkitNames(a.ctx())
	if err1 != nil || err2 != nil {
		return notCheckedAnswer("", CodePolkitRoute)
	}
	if !installed && !has && !act {
		return Answer{Result: ResultClear}
	}
	return notCheckedAnswer("", CodePolkitDown)
}

// session is a session of the member's, as one read of logind gave it.
type session struct {
	ID   string
	Kind admincheck.Kind
}

// isManager is the class of the member's service manager (systemd 258 and
// later: manager, manager-early). Its processes aren't placed in it, so it
// is not asked as a session (§11.4).
func isManager(class string) bool { return strings.HasPrefix(class, "manager") }

// readSessions is §6: ListSessions, then each entry of the member's uid has
// its Class read. The member's sessions are those whose class isn't a
// manager's. "None" is no such session: a lingering member's user manager
// is listed as a manager-class session. That was measured: systemd 262 lists
// one for it, and so does 259 (class "manager", and "manager-early" for the
// early user manager of a login); 255 lists no entry at all for a lingering
// member with no session. A session that ends between the list and its
// Class read makes the read start over; any
// other error, or no logind, is not checked, never "none".
func (a *BusAsker) readSessions(b Bus, uid uint32) ([]session, string) {
	for try := 0; try < 3; try++ {
		list, err := b.ListSessions(a.ctx())
		if err != nil {
			return nil, a.logindCode(err)
		}
		if len(list) > MaxSessions {
			return nil, CodeLogind
		}
		type found struct {
			id    string
			local bool
		}
		var mine []found
		seen := map[string]bool{}
		restart := false
		for _, s := range list {
			if s.UID != uid {
				continue
			}
			if seen[s.ID] || len(seen) >= MaxMemberSessions {
				return nil, CodeLogind
			}
			seen[s.ID] = true
			class, err := b.SessionClass(a.ctx(), s)
			if errors.Is(err, ErrNoSuchSession) {
				restart = true
				break
			}
			if err != nil {
				return nil, a.logindCode(err)
			}
			if !isManager(class) {
				mine = append(mine, found{s.ID, s.Seat != ""})
			}
		}
		if restart {
			continue
		}
		active := false
		for _, m := range mine {
			if m.local {
				active, err = b.UserActive(a.ctx(), uid)
				break
			}
		}
		if errors.Is(err, ErrNoSuchUser) {
			continue
		}
		if err != nil {
			return nil, a.logindCode(err)
		}
		out := make([]session, 0, len(mine))
		for _, m := range mine {
			out = append(out, session{ID: m.id, Kind: admincheck.SessionKind(m.local, active)})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return out, ""
	}
	return nil, CodeLogind
}

func (a *BusAsker) logindCode(err error) string {
	if a.ctx().Err() != nil {
		return CodeBudget
	}
	_ = err // never names the error: a code only
	return CodeLogind
}

func sameSessions(x, y []session) bool {
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// subj is one subject asked about.
type subj struct {
	name string
	kind admincheck.Kind
	// want and all are for the kind's confirmation against the answers.
	all    []admincheck.Kind
	sub    Subject
	proc   Proc
	sessID string // "" for the no-session subject
}

// attempt is one round of §3.2 step 3 and §6's before and after. again
// says the sessions changed during it.
func (a *BusAsker) attempt(b Bus, uid uint32, ver int, conds admincheck.Conditions) (ans Answer, again bool) {
	before, code := a.readSessions(b, uid)
	if code != "" {
		return notCheckedAnswer("", code), false
	}
	actions, err := b.EnumerateActions(a.ctx())
	if err != nil || len(actions) == 0 {
		code := CodePolkitActions
		switch {
		case a.ctx().Err() != nil:
			code = CodeBudget
		case errors.Is(err, ErrBadReply):
			code = CodePolkitReply
		}
		return notCheckedAnswer("", code), false
	}

	var codes codeSet
	cands := []admincheck.Kind{admincheck.NoSession}
	for _, s := range before {
		if !hasKind(cands, s.Kind) {
			cands = append(cands, s.Kind)
		}
	}
	var subs []*subj
	defer func() {
		for _, s := range subs {
			if s.sub.Pidfd != nil {
				s.sub.Pidfd.Close()
			}
		}
	}()
	for _, s := range before {
		p, err := a.Host.SessionProcess(uid, s.ID)
		if err != nil {
			codes.add(CodeSessionProcess)
			continue
		}
		sb := &subj{name: "session " + s.ID, kind: s.Kind, proc: p, sessID: s.ID,
			sub: Subject{PID: p.PID, Start: p.Start, UID: uid},
			all: append([]admincheck.Kind{s.Kind}, without(admincheck.Active, admincheck.Inactive, admincheck.NoSession, s.Kind)...)}
		if !a.pidfd(sb, ver, &codes) {
			continue
		}
		subs = append(subs, sb)
	}
	// The no-session subject (§11.5): always asked, and with no session of
	// the member's the only one.
	w, err := a.Host.StartWaiter(uid)
	if err != nil {
		codes.add(CodeNoSessionSubj)
	} else {
		defer w.Close()
		p := w.Proc()
		sb := &subj{name: "no session", kind: admincheck.NoSession, proc: p,
			sub: Subject{PID: p.PID, Start: p.Start, UID: uid}, all: cands}
		if a.pidfd(sb, ver, &codes) {
			subs = append(subs, sb)
		}
	}

	answers, qcodes := a.question(b, actions, subs)
	for _, c := range qcodes {
		codes.add(c)
	}
	if a.Between != nil {
		a.Between()
	}
	after, code := a.readSessions(b, uid)
	if code != "" {
		return notCheckedAnswer("", code), false
	}
	if !sameSessions(before, after) {
		return Answer{}, true
	}
	for _, s := range subs {
		if s.sessID != "" && !a.Host.InSession(s.proc, uid, s.sessID) {
			return Answer{}, true // another process, or none, for that session now
		}
	}
	return a.judge(actions, subs, answers, conds, &codes), false
}

// pidfd gives the subject its pidfd from polkit 124 on: a pidfd that can't
// be made or sent is "could not check polkit", with no fallback. On 122 and
// 123 the subject is sent by pid, start time and uid.
func (a *BusAsker) pidfd(s *subj, ver int, codes *codeSet) bool {
	if ver < PidfdPolkit {
		return true
	}
	f, err := a.Host.OpenPidfd(s.proc)
	if err != nil {
		codes.add(CodePolkitPidfd)
		return false
	}
	s.sub.Pidfd = f
	return true
}

func hasKind(l []admincheck.Kind, k admincheck.Kind) bool {
	for _, x := range l {
		if x == k {
			return true
		}
	}
	return false
}

// without is the kinds of list other than k.
func without(a, b, c, k admincheck.Kind) []admincheck.Kind {
	var out []admincheck.Kind
	for _, x := range []admincheck.Kind{a, b, c} {
		if x != k {
			out = append(out, x)
		}
	}
	return out
}

// codeSet is the not-checked codes, without repeats, in the order added.
type codeSet struct{ l []string }

func (c *codeSet) add(s string) {
	for _, x := range c.l {
		if x == s {
			return
		}
	}
	c.l = append(c.l, s)
}

// question asks CheckAuthorization, flags 0 (no user interaction) and no
// cancellation id, for each subject and each action, a few at once. An
// error for an action polkit lists is "could not check polkit".
func (a *BusAsker) question(b Bus, actions map[string]admincheck.Action, subs []*subj) ([][]admincheck.Answer, []string) {
	ids := make([]string, 0, len(actions))
	for id := range actions {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([][]admincheck.Answer, len(subs))
	for i := range out {
		out[i] = make([]admincheck.Answer, len(ids))
	}
	par := a.Parallel
	if par <= 0 {
		par = 8
	}
	type job struct{ si, ai int }
	jobs := make(chan job)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var codes codeSet
	for w := 0; w < par; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				s, id := subs[j.si], ids[j.ai]
				ans := admincheck.Answer{Action: id, Kind: s.kind, Subject: s.name}
				r, err := b.CheckAuthorization(a.ctx(), s.sub, id)
				if err != nil {
					ans.Err = "no answer"
					mu.Lock()
					switch {
					case a.ctx().Err() != nil:
						codes.add(CodeBudget)
					case errors.Is(err, ErrBadReply):
						codes.add(CodePolkitReply)
					default:
						codes.add(CodePolkitCheck)
					}
					mu.Unlock()
				} else {
					ans.Authorized, ans.Challenge, ans.Temporary = r.Authorized, r.Challenge, r.Temporary
				}
				out[j.si][j.ai] = ans
			}
		}()
	}
	for si := range subs {
		for ai := range ids {
			jobs <- job{si, ai}
		}
	}
	close(jobs)
	wg.Wait()
	return out, codes.l
}

// confirmKind is the probe's check of a subject's kind, worked out from
// logind: no other kind may explain a refusal that its own doesn't (§11.4:
// "the checker works the kind out from logind only"; the answers only
// confirm it). With only one candidate there is nothing to tell it from.
func confirmKind(actions map[string]admincheck.Action, answers []admincheck.Answer, all []admincheck.Kind) bool {
	if len(all) < 2 {
		return true
	}
	k, kept, excl, ok := admincheck.KindFrom(actions, answers, all)
	good := !ok || k == all[0]
	for i := 1; i < len(kept); i++ {
		if excl[i][0] != 0 {
			good = false
		}
	}
	return good
}

// judge applies §11.4 to the answers and maps the verdicts to the result:
// a refusal makes the member an administrator (as the member's own part
// decides first, §11.1), else anything not checked makes it not checked,
// else it is clear.
func (a *BusAsker) judge(actions map[string]admincheck.Action, subs []*subj, answers [][]admincheck.Answer, conds admincheck.Conditions, codes *codeSet) Answer {
	var all []admincheck.Answer
	for i, s := range subs {
		these := answers[i]
		if !confirmKind(actions, these, s.all) {
			codes.add(CodePolkitKind)
			for j := range these {
				if these[j].Err == "" {
					these[j].Err = "the kind of subject is not confirmed"
				}
			}
		}
		all = append(all, these...)
	}
	reasons := map[string]bool{}
	unchecked := false
	for _, v := range admincheck.Judge(actions, all, conds) {
		switch v.Result {
		case admincheck.Refuse:
			reasons[ReasonGrant+":"+admincheck.Name(tail(v.Action, 40))] = true
		case admincheck.NotChecked:
			unchecked = true
		}
	}
	if len(reasons) > 0 {
		l := make([]string, 0, len(reasons))
		for r := range reasons {
			l = append(l, r)
		}
		sort.Strings(l)
		if len(l) > 32 {
			l = l[:32]
		}
		return Answer{Result: ResultAdmin, Reasons: l}
	}
	if unchecked && len(codes.l) == 0 {
		codes.add(CodePolkitCheck)
	}
	if len(codes.l) > 0 {
		return Answer{Result: ResultNotChecked, NotChecked: codes.l}
	}
	return Answer{Result: ResultClear}
}

// tail is the last n bytes of s.
func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
