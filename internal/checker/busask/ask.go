package busask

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
// user@<uid>.service, §11.4 "C7h") is asked only where the caller sets
// BusAsker.ManagerSubject: the checker oneshot sets it (main_linux.go); the
// policy-check oneshot, `install` and the elevated `status` do not.

import (
	"context"
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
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
	// MaxText bounds the free-text fields of an action (description,
	// message, vendor, URL, icon), which a long translation can lengthen;
	// ids, annotations and session fields keep MaxString.
	MaxText  = 16 << 10
	MaxNames = 65536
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

// Place is where a process's cgroup puts it (§11.4 "One polkit question for
// each kind of subject", point 1).
type Place struct {
	// Session is the id of the session-<id>.scope the process is in, "" if
	// none.
	Session string
	// UserSlice says the process is in user-<UID>.slice, in no session
	// scope (the member's service manager's processes).
	UserSlice bool
	UID       uint32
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
	// SessionLeader is the session's Leader property: its pid.
	SessionLeader(ctx context.Context, s Session) (uint32, error)
	// UserActive is whether logind's State for the uid is "active".
	UserActive(ctx context.Context, uid uint32) (bool, error)
	// SessionSeat is the session's Seat property: its seat's id, "" when it
	// has none (AGENT-LINUX-RUNTIME §11.4 "One polkit question for each kind
	// of subject", point 1). A session that is gone is ErrNoSuchSession.
	SessionSeat(ctx context.Context, s Session) (string, error)
	// UserDisplay is the id of the member's display session, the User's
	// Display property; "" when logind names none (or knows no such user).
	UserDisplay(ctx context.Context, uid uint32) (string, error)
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
	// Alive says whether it is still the process it was: the same start
	// time, and not a zombie.
	Alive() bool
	// Placed says whether it is still in the checker's own cgroup: the
	// member can have systemd move it into its user manager or a session
	// scope, where polkit would judge it differently.
	Placed() bool
	// Close kills it and reaps it.
	Close()
}

// ManagerHop is a hop to the member's service manager that succeeded
// (AGENT-LINUX-RUNTIME §11.4): a live process of the member's that sat in
// the waiting unit's own cgroup when the hop looked.
type ManagerHop struct {
	// Proc is the process with its start time, and Pidfd refers to it; the
	// hop owns the pidfd and closes it in Close.
	Proc  Proc
	Pidfd *os.File
	// Cgroup is the cgroup the process must be in, the waiting unit's own,
	// exactly.
	Cgroup string
	// Close ends the hop's units and closes the pidfd; it may be called twice.
	Close func()
}

// ManagerState is what one reading of user@<uid>.service found (§11.4 "C7h"):
// the pass reads it at its start and after its last question, whether or not
// the manager subject is asked, and a difference is "not checked".
type ManagerState struct {
	// Loaded is false when the system manager has no such unit.
	Loaded bool
	// Active is ActiveState; MainPID the unit's main pid (a restart looks
	// unchanged in the state alone).
	Active  string
	MainPID uint32
}

// HopFacts is what one reading of the hop's process through its pidfd found
// (Host.ReadHop).
type HopFacts struct {
	// Start is the start time, read before and after the other fields.
	Start uint64
	// Cgroup is the process's cgroup path ("" if none), and Session the
	// logind session that cgroup puts it in ("" if none).
	Cgroup, Session string
	// Uids: all four uids are the member's.
	Uids bool
	// NoNewPrivs is the process's flag, and Known says the line was found.
	NoNewPrivs, Known bool
	// Ended: the pidfd says the process has ended (a zombie too).
	Ended bool
}

// Host is what the checker reads or does on the computer itself.
type Host interface {
	// ProcStartTicks is polkitd's start time, field 22 of its stat.
	ProcStartTicks(pid int) (uint64, error)
	// PolkitInstalled says whether a polkit service unit or a polkitd
	// program exists (§11.4, "no polkit route").
	PolkitInstalled() (bool, error)
	// SessionProcess finds a process of the member's, all four uids the
	// member's, that logind places in the session, other than the session's
	// leader; ErrNoProcess if none. It stops when ctx ends.
	SessionProcess(ctx context.Context, uid uint32, session string, leader int) (Proc, error)
	// InSession says whether the process is still that process, still the
	// member's, and still in the session.
	InSession(p Proc, uid uint32, session string) bool
	// SubjectPlace reads where /proc/<pid>/cgroup puts the process (the
	// logind session scope, or the member's user slice), and fails when it
	// can't be read or the pid is no longer the process p names.
	SubjectPlace(p Proc) (Place, error)
	// OpenPidfd opens a pidfd for the process and confirms it is still the
	// process meant.
	OpenPidfd(p Proc) (*os.File, error)
	// StartWaiter forks the checker's program as the member, in no session,
	// and waits at most ready for it to say it is ready.
	StartWaiter(uid uint32, ready time.Duration) (Waiter, error)
	// StartManagerHop makes the hop to the member's service manager
	// (§11.4), within bound. ErrNoManager is "user@<uid>.service is not
	// active": not asked, nothing started. Any other error is the hop's
	// (HopCode gives its reason code, if it has one). An error may come with
	// a ManagerHop that holds only Close: what the failed start left, which
	// the caller ends after its result is written.
	StartManagerHop(uid uint32, bound time.Duration) (*ManagerHop, error)
	// ReadHop reads the hop's process through its pidfd: its start time
	// before and after, so that a reading of another process (a reused
	// pid) is an error, its uids, NoNewPrivs, cgroup and session, and
	// whether the pidfd says it has ended.
	ReadHop(h *ManagerHop, uid uint32) (HopFacts, error)
	// ManagerState reads user@<uid>.service over the system bus: whether
	// it is loaded, its ActiveState and its MainPID. It never starts it.
	ManagerState(ctx context.Context, uid uint32) (ManagerState, error)
	// Conditions reads the allowlist's conditions, fresh.
	Conditions() (admincheck.Conditions, error)
}

// BusAsker is the production Asker and PolkitStart: it asks logind and
// polkitd over the system bus. One is made for one pass.
type BusAsker struct {
	// Ctx bounds the bus's connection and polkitd's identity reads; Ask
	// makes its calls under the pass's own context instead, whose
	// deadline is the rest of the pass's budget (§3.2). The connection
	// is always opened under Ctx, so it outlives one Ask.
	Ctx  context.Context
	Open func(ctx context.Context) (Bus, error)
	Host Host
	// Parallel is how many CheckAuthorization calls are in flight (8).
	Parallel int
	// Attempts is how often the questions are asked again after the
	// sessions changed during them (3).
	Attempts int
	// Between is called after the questions and before the second read of
	// the sessions (tests open a session here).
	Between func()
	// ManagerSubject asks the member's service-manager subject too
	// (AGENT-LINUX-RUNTIME §11.4): a process of a transient unit of
	// user@<uid>.service, reached by a hop (Host.StartManagerHop). Off by
	// default; the checker oneshot's asker (newCheckerAsker) turns it on.
	ManagerSubject bool

	// mgrPlan is what this Ask does about the manager subject, from the
	// manager's state at its start.
	mgrPlan mgrPlan
	// held is the hop of the last round, kept until the next round starts or
	// Close: the pass writes its result first and the hop's cleanup, which
	// takes up to five seconds, comes after it (§3.2 step 5).
	held *ManagerHop
	// releasing: the cleanups of earlier hops that started and have not
	// finished; Close waits for them.
	releasing []chan struct{}

	// EverySubject asks every action of every subject even where by kind
	// is allowed: today's way, kept to compare the two (AGENT-LINUX-RUNTIME
	// §11.4 "One polkit question for each kind of subject", point 7).
	EverySubject bool

	// Answered, if set, is given every answer of the try that is judged
	// (copied ones included, each under its subject's name): the root test
	// that compares the two ways reads them here.
	Answered func(answers []admincheck.Answer)

	// byKind: this Ask shares the answers of a kind (AskKinds).
	byKind bool
	// sawAdmin: a dropped try of this Ask found an administrator (§11.4
	// "One polkit question for each kind of subject", point 4).
	sawAdmin bool

	call   context.Context // Ask's own, while it runs
	mu     sync.Mutex
	bus    Bus
	busErr error
	opened bool
	closed bool
}

// ctx is the context of the calls in hand: Ask's while it runs.
func (a *BusAsker) ctx() context.Context {
	if a.call != nil {
		return a.call
	}
	return a.baseCtx()
}

func (a *BusAsker) baseCtx() context.Context {
	if a.Ctx == nil {
		return context.Background()
	}
	return a.Ctx
}

// left is the time left in the pass's budget.
func (a *BusAsker) left() time.Duration {
	if d, ok := a.ctx().Deadline(); ok {
		return time.Until(d)
	}
	return 4 * time.Second // the pass's budget (§3.2)
}

var errClosed = errors.New("the connection is closed")

func (a *BusAsker) getBus() (Bus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil, errClosed
	}
	if !a.opened {
		a.opened = true
		a.bus, a.busErr = a.Open(a.baseCtx())
	}
	return a.bus, a.busErr
}

// Close ends the connection; the pass calls it at its end.
func (a *BusAsker) Close() error {
	a.releaseHop(time.Hour) // after the result: not bounded by the budget
	a.mu.Lock()
	for _, d := range a.releasing {
		a.mu.Unlock()
		<-d
		a.mu.Lock()
	}
	a.releasing = nil
	defer a.mu.Unlock()
	a.closed = true
	if a.bus != nil {
		a.bus.Close()
		a.bus = nil
	}
	return nil
}

var _ io.Closer = (*BusAsker)(nil)

// IdentityBound is the longest one read of polkitd's version takes in the
// identity read.
const IdentityBound = time.Second

// Identity is polkitd's pid and start time (§5.2 step 1); known is false
// when it could not be found, whatever the reason (IdentityState says why).
func (a *BusAsker) Identity() (int, int64, bool) {
	pid, start, st := a.IdentityState()
	return pid, start, st == checker.IdentityKnown
}

var _ checker.StatePolkit = (*BusAsker)(nil)

// IdentityState reads polkitd's identity (§5.2 step 1): it reads the
// Authority's BackendVersion first, which wakes a bus-activated polkitd,
// then the pid of the name's owner, then that process's start time, then the
// owner again, so a restart between the two reads is not taken for one
// process. Unknown never satisfies rule (a). When BackendVersion can't be
// read, a proven "no polkit route" (as noVersion defines it) is
// IdentityNoRoute: there is no polkitd, so no identity, by design. Every
// other failure, a doubt about the route included, is IdentityUnreadable.
func (a *BusAsker) IdentityState() (int, int64, checker.IdentityState) {
	b, err := a.getBus()
	if err != nil {
		return 0, 0, checker.IdentityUnreadable
	}
	// A polkitd that does not answer must not use the whole budget in the
	// identity reads before the questions are even asked (polkit 122 has
	// been measured to stop answering for seconds under load): each read of
	// the version is bounded (chosen; not in the spec), and the questions
	// then meet the same silence under their own code.
	vctx, cancel := context.WithTimeout(a.ctx(), IdentityBound)
	defer cancel()
	if _, err := b.BackendVersion(vctx); err != nil {
		if a.noRoute(b) {
			return 0, 0, checker.IdentityNoRoute
		}
		return 0, 0, checker.IdentityUnreadable
	}
	pid, err := b.PolkitPID(a.ctx())
	if err != nil || pid == 0 || pid > 1<<30 {
		return 0, 0, checker.IdentityUnreadable
	}
	ticks, err := a.Host.ProcStartTicks(int(pid))
	if err != nil || ticks == 0 || ticks > 1<<40 {
		return 0, 0, checker.IdentityUnreadable
	}
	if again, err := b.PolkitPID(a.ctx()); err != nil || again != pid {
		return 0, 0, checker.IdentityUnreadable
	}
	return int(pid), int64(ticks) * TickNS, checker.IdentityKnown
}

// noRoute says polkit has no route (§11.4): no polkit service unit, no
// polkitd program, and org.freedesktop.PolicyKit1 neither on the bus nor
// activatable. Any doubt is false.
func (a *BusAsker) noRoute(b Bus) bool {
	if a.ctx().Err() != nil {
		return false
	}
	installed, err1 := a.Host.PolkitInstalled()
	has, act, err2 := b.PolkitNames(a.ctx())
	return err1 == nil && err2 == nil && !installed && !has && !act
}

func notCheckedAnswer(polkit string, codes ...string) checker.Answer {
	return checker.Answer{Result: checker.ResultNotChecked, NotChecked: codes, Polkit: polkit}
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

// okString: valid UTF-8, no NUL, at most MaxString bytes.
func okString(s string) bool {
	return len(s) <= MaxString && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// Ask is §3.2 step 3: the logind sessions, the questions to polkitd, the
// sessions again. A change of the sessions during the questions discards
// them, and they are asked again within the budget.
func (a *BusAsker) Ask(ctx context.Context, uid uint32) checker.Answer {
	return a.AskKinds(ctx, uid, false)
}

var _ checker.KindAsker = (*BusAsker)(nil)

// AskKinds is Ask where the caller says whether one question for each kind
// of subject is allowed (AGENT-LINUX-RUNTIME §11.4 "One polkit question for
// each kind of subject", point 3): the pass allows it only when the scan of
// polkit's rules found no rule that can reach the process. Allowed, every
// kind of subject is asked once and its subjects share the answers, with
// the exceptions of points 5 and 6; EverySubject turns it off.
func (a *BusAsker) AskKinds(ctx context.Context, uid uint32, byKind bool) checker.Answer {
	a.byKind = byKind && !a.EverySubject
	defer func() { a.byKind = false }()
	if ctx != nil {
		a.call = ctx
		defer func() { a.call = nil }()
	}
	if !a.ManagerSubject {
		return a.ask(uid)
	}
	// The member's manager is read at the start and after the last question,
	// whether or not its subject is asked (§11.4 "C7h").
	before, err := a.Host.ManagerState(a.ctx(), uid)
	a.mgrPlan = planFor(before, err)
	ans := a.ask(uid)
	after, err2 := a.Host.ManagerState(a.ctx(), uid)
	if err != nil || err2 != nil || before != after {
		ans = withCode(ans, checker.CodeHopSubject)
	}
	return ans
}

// mgrPlan is what a pass does about the manager subject.
type mgrPlan int

const (
	// planSkip: the manager does not run (no such unit, inactive or failed):
	// the subject is not asked, nothing is started, and the member is not
	// refused for it.
	planSkip mgrPlan = iota
	// planAsk: the manager is active: the subject is asked.
	planAsk
	// planBad: any other state, or one that could not be read: "not checked"
	// with CodeHopSubject, nothing started.
	planBad
)

func planFor(st ManagerState, err error) mgrPlan {
	switch {
	case err != nil:
		return planBad
	case !st.Loaded || st.Active == "inactive" || st.Active == "failed":
		return planSkip
	case st.Active == "active":
		return planAsk
	}
	return planBad
}

// withCode makes a clear answer not checked with the code, and adds the code
// to a not-checked one; an admin answer stays admin (it says more than was
// asked).
func withCode(ans checker.Answer, code string) checker.Answer {
	switch ans.Result {
	case checker.ResultClear:
		return checker.Answer{Result: checker.ResultNotChecked, NotChecked: []string{code}, Polkit: ans.Polkit}
	case checker.ResultNotChecked:
		for _, c := range ans.NotChecked {
			if c == code {
				return ans
			}
		}
		ans.NotChecked = append(append([]string(nil), ans.NotChecked...), code)
	}
	return ans
}

// hold keeps the hop of this round, a failed one's leftovers included,
// until the next round starts or Close: the pass writes its result first and
// the cleanup, which takes up to five seconds, comes after it (§3.2 step 5).
func (a *BusAsker) hold(h *ManagerHop) {
	if h != nil && h.Close != nil {
		a.held = h
	}
}

// releaseHop ends the hop of the last round, if one is held, and waits for
// it at most wait. A repeated round needs the earlier hop gone before its own
// starts, but not at the cost of the pass's budget: it waits at most what is
// left of it, and what the cleanup has not finished by then goes on by itself
// (the hop's own limits end the units) while Close waits for it.
func (a *BusAsker) releaseHop(wait time.Duration) {
	h := a.held
	if h == nil {
		return
	}
	a.held = nil
	done := make(chan struct{})
	a.mu.Lock()
	a.releasing = append(a.releasing, done)
	a.mu.Unlock()
	go func() {
		defer close(done)
		h.Close()
	}()
	if wait <= 0 {
		return
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
}

func (a *BusAsker) ask(uid uint32) checker.Answer {
	b, err := a.getBus()
	if err != nil {
		return notCheckedAnswer("", a.busCode())
	}
	verStr, err := b.BackendVersion(a.ctx())
	if err != nil {
		return a.noVersion(b)
	}
	// The version is carried in polkit: ParseVersion takes ASCII digits
	// only, so nothing else from Bus reaches the result there.
	ver, ok := ParseVersion(verStr)
	if !ok || ver < MinPolkit {
		return notCheckedAnswer("", checker.CodePolkitVersion)
	}
	conds, err := a.Host.Conditions()
	if err != nil {
		return notCheckedAnswer(verStr, checker.CodeConditions)
	}
	a.sawAdmin = false
	attempts := a.Attempts
	if attempts <= 0 {
		attempts = 3
	}
	for i := 0; i < attempts; i++ {
		if a.ctx().Err() != nil {
			return notCheckedAnswer(verStr, checker.CodeBudget)
		}
		if ans, again := a.attempt(b, uid, ver, conds); !again {
			// A dropped try found an administrator: a clear answer is not
			// taken alone (§11.4 point 4). The finding can be false, so it
			// doesn't make the pass admin; a later admin is admin and a
			// later not-checked keeps its own codes.
			if a.sawAdmin && ans.Result == checker.ResultClear {
				ans = notCheckedAnswer("", checker.CodeLogindChanged)
			}
			ans.Polkit = verStr
			return ans
		}
	}
	return notCheckedAnswer(verStr, checker.CodeLogindChanged)
}

func (a *BusAsker) busCode() string {
	if a.ctx().Err() != nil {
		return checker.CodeBudget
	}
	return checker.CodeBus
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
func (a *BusAsker) noVersion(b Bus) checker.Answer {
	if a.ctx().Err() != nil {
		return notCheckedAnswer("", checker.CodeBudget)
	}
	installed, err1 := a.Host.PolkitInstalled()
	has, act, err2 := b.PolkitNames(a.ctx())
	if err1 != nil || err2 != nil {
		return notCheckedAnswer("", checker.CodePolkitRoute)
	}
	if !installed && !has && !act {
		return checker.Answer{Result: checker.ResultClear}
	}
	return notCheckedAnswer("", checker.CodePolkitDown)
}

// session is a session of the member's, as one read of logind gave it.
type session struct {
	ID   string
	Kind admincheck.Kind
	Path string // logind's object path, to read its Leader; not compared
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
			return nil, checker.CodeLogind
		}
		type found struct {
			id    string
			path  string
			local bool
		}
		var mine []found
		seen := map[string]bool{}
		restart := false
		for _, s := range list {
			if s.UID != uid {
				continue
			}
			if !okString(s.ID) || s.ID == "" || seen[s.ID] || len(seen) >= MaxMemberSessions {
				return nil, checker.CodeLogind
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
				mine = append(mine, found{s.ID, s.Path, s.Seat != ""})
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
			out = append(out, session{ID: m.id, Kind: admincheck.SessionKind(m.local, active), Path: m.path})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return out, ""
	}
	return nil, checker.CodeLogind
}

func (a *BusAsker) logindCode(err error) string {
	if a.ctx().Err() != nil {
		return checker.CodeBudget
	}
	_ = err // never names the error: a code only
	return checker.CodeLogind
}

func sameSessions(x, y []session) bool {
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i].ID != y[i].ID || x[i].Kind != y[i].Kind {
			return false
		}
	}
	return true
}

// subj is one subject asked about.
type subj struct {
	name   string
	kind   admincheck.Kind
	sub    Subject
	proc   Proc
	sessID string // "" for the no-session subject
	// borrowed: the pidfd belongs to the hop, which closes it.
	borrowed bool

	// By kind (AGENT-LINUX-RUNTIME §11.4 "One polkit question for each kind
	// of subject"): key is what logind and /proc said of the subject before
	// the questions, and rep the representative of its kind when it isn't
	// itself one (nil: asked for every action). A subject whose key isn't
	// certain is its own representative.
	key subjKey
	rep *subj
}

// attempt is one round of §3.2 step 3 and §6's before and after. again
// says the sessions changed during it.
func (a *BusAsker) attempt(b Bus, uid uint32, ver int, conds admincheck.Conditions) (ans checker.Answer, again bool) {
	// A repeated round starts a new hop and ends the earlier one (§11.4
	// "C7h", point 1), waiting for that at most the budget left.
	a.releaseHop(a.left())
	before, code := a.readSessions(b, uid)
	if code != "" {
		return notCheckedAnswer("", code), false
	}
	actions, err := b.EnumerateActions(a.ctx())
	if err != nil || len(actions) == 0 {
		code := checker.CodePolkitActions
		switch {
		case a.ctx().Err() != nil:
			code = checker.CodeBudget
		case errors.Is(err, ErrBadReply):
			code = checker.CodePolkitReply
		}
		return notCheckedAnswer("", code), false
	}
	// An action id is carried in a polkit_grant code: one that is not valid
	// text (UTF-8, no NUL, bounded) makes the whole pass not checked, never
	// clear, whatever the bus layer let through.
	for id := range actions {
		if !okString(id) {
			return notCheckedAnswer("", checker.CodePolkitReply), false
		}
	}

	var codes codeSet
	var subs []*subj
	defer func() {
		for _, s := range subs {
			if s.sub.Pidfd != nil && !s.borrowed {
				s.sub.Pidfd.Close()
			}
		}
	}()
	for _, s := range before {
		// Never the session's leader (§11.4): a tty session's is login,
		// running as root.
		leader, err := b.SessionLeader(a.ctx(), Session{ID: s.ID, Path: s.Path})
		if errors.Is(err, ErrNoSuchSession) {
			return checker.Answer{}, true // it ended since the list
		}
		if err != nil {
			return notCheckedAnswer("", a.logindCode(err)), false
		}
		p, err := a.Host.SessionProcess(a.ctx(), uid, s.ID, int(leader))
		if err != nil {
			code := checker.CodeSessionProcess
			if a.ctx().Err() != nil {
				code = checker.CodeBudget
			}
			codes.add(code)
			continue
		}
		sb := &subj{name: "session " + s.ID, kind: s.Kind, proc: p, sessID: s.ID,
			sub: Subject{PID: p.PID, Start: p.Start, UID: uid}}
		if !a.pidfd(sb, ver, &codes) {
			continue
		}
		subs = append(subs, sb)
	}
	// The no-session subject (§11.5): always asked, and with no session of
	// the member's the only one.
	ready := min(readyBound, a.left())
	var w Waiter
	if ready > 0 {
		w, err = a.Host.StartWaiter(uid, ready)
	} else {
		err = context.DeadlineExceeded
	}
	waiterAt := -1
	if err != nil {
		codes.add(checker.CodeNoSessionSubj)
	} else {
		defer w.Close()
		p := w.Proc()
		sb := &subj{name: "no session", kind: admincheck.NoSession, proc: p,
			sub: Subject{PID: p.PID, Start: p.Start, UID: uid}}
		if a.pidfd(sb, ver, &codes) {
			subs = append(subs, sb)
			waiterAt = len(subs) - 1
		}
	}

	// The service manager's subject (§11.4), where the caller asks for it:
	// always the last one asked.
	var mgr *mgrSubj
	switch {
	case a.ManagerSubject && a.mgrPlan == planAsk:
		if mgr = a.startManager(b, uid, ver, before, &codes); mgr != nil {
			subs = append(subs, mgr.sb)
		}
	case a.ManagerSubject && a.mgrPlan == planBad:
		codes.add(checker.CodeHopSubject)
	}

	// By kind (§11.4 "One polkit question for each kind of subject", points
	// 1, 2 and 5): each subject's key is read before the questions, and again
	// after the last one.
	if a.byKind {
		keys, code, gone := a.readKeys(b, uid, before, subs)
		if gone {
			return checker.Answer{}, true // nothing asked yet: as the sessions changing
		}
		if code != "" {
			return notCheckedAnswer("", code), false
		}
		planKinds(subs, keys)
	}

	answers, qcodes := a.question(b, actions, subs)
	for _, c := range qcodes {
		codes.add(c)
	}
	if a.Between != nil {
		a.Between()
	}
	// A try that is dropped after its questions is judged first, so that an
	// administrator it found is remembered (§11.4 point 4).
	drop := func() (checker.Answer, bool) {
		cc := codeSet{l: append([]string(nil), codes.l...)}
		if j := a.judge(actions, subs, answers, conds, &cc); j.Result == checker.ResultAdmin {
			a.sawAdmin = true
		}
		return checker.Answer{}, true
	}
	// The waiting child must still be the process asked about, in the
	// checker's own cgroup; if it died, was killed or was moved, its answers are discarded (the others stand), and so
	// are the answers copied from them.
	if w != nil && waiterAt >= 0 && (!w.Alive() || !w.Placed()) {
		codes.add(checker.CodeNoSessionSubj)
		wsb := subs[waiterAt]
		subs, answers = without(subs, answers, func(s *subj) bool { return s == wsb || s.rep == wsb })
	}
	after, code := a.readSessions(b, uid)
	if code != "" {
		return notCheckedAnswer("", code), false
	}
	if !sameSessions(before, after) {
		return drop()
	}
	for _, s := range subs {
		if s.sessID != "" && !a.Host.InSession(s.proc, uid, s.sessID) {
			return drop() // another process, or none, for that session now
		}
	}
	if mgr != nil {
		keep, retry := a.managerAfter(b, uid, mgr, &codes)
		if retry {
			return drop()
		}
		if !keep {
			// The manager is asked last, so no subject has its answers today
			// (s.rep == mgr.sb can't hold); kept so that a change of that
			// order can't leave copies of answers that were dropped.
			subs, answers = without(subs, answers, func(s *subj) bool { return s == mgr.sb || s.rep == mgr.sb })
		}
	}
	if a.byKind {
		keys, code, gone := a.readKeys(b, uid, before, subs)
		if gone {
			return drop() // a session ended during the try: as the sessions changing
		}
		if code != "" {
			return notCheckedAnswer("", code), false
		}
		for i, s := range subs {
			if keys[i] != s.key {
				return drop() // a key or a session id changed: as the sessions changing
			}
		}
	}
	if a.Answered != nil {
		var all []admincheck.Answer
		for i := range subs {
			all = append(all, answers[i]...)
		}
		a.Answered(all)
	}
	return a.judge(actions, subs, answers, conds, &codes), false
}

// without drops the subjects for which gone is true, closing the pidfds
// they own, with their answers.
func without(subs []*subj, answers [][]admincheck.Answer, gone func(*subj) bool) ([]*subj, [][]admincheck.Answer) {
	var s2 []*subj
	var a2 [][]admincheck.Answer
	for i, s := range subs {
		if gone(s) {
			if s.sub.Pidfd != nil && !s.borrowed {
				s.sub.Pidfd.Close()
				s.sub.Pidfd = nil
			}
			continue
		}
		s2, a2 = append(s2, s), append(a2, answers[i])
	}
	return s2, a2
}

// managerHopBound is the longest the hop to the member's manager may take
// (the hop's own bound, HopBound), within what is left of the budget.
const managerHopBound = 10 * time.Second

// mgrSubj is the service manager's subject as it was before the questions.
type mgrSubj struct {
	hop  *ManagerHop
	sb   *subj
	disp string // the member's display session then ("" for none)
}

// hopProcOK is the check of the hop's process, before and after the question: it
// is the process the hop named (the same start time), the member's in all
// four uids, in the waiting unit's own cgroup, in no logind session, and its
// pidfd has not ended.
func hopProcOK(h *ManagerHop, f HopFacts) bool {
	return !f.Ended && f.Start == h.Proc.Start && f.Cgroup != "" && f.Cgroup == h.Cgroup && f.Uids && f.Session == ""
}

// displayKind is the kind polkitd judges the manager's processes by
// (§11.4): the display session's, or allow_any when the member is signed in
// nowhere (no session, no display). A display session that is not among the
// member's sessions, or no display with sessions, is Either: polkitd's own
// lookup may differ from logind's property (chosen; not in the spec).
func displayKind(disp string, sessions []session) admincheck.Kind {
	if disp == "" && len(sessions) == 0 {
		return admincheck.NoSession
	}
	for _, s := range sessions {
		if s.ID == disp {
			return s.Kind
		}
	}
	return admincheck.Either
}

// startManager makes the hop, confirms its process through the pidfd (the
// cgroup, the uids, NoNewPrivs 0 between two readings of the start time, no
// session) and reads the display session, all before the question
// (§11.4). nil is no subject: only called where the manager's state at the
// start was active, so any failure, ErrNoManager (the manager has gone since)
// included, is CodeHopSubject (with the hop's own code, if it has one), except
// a display session that can't be read, which is CodeLogind; either way only
// this subject is lost and the other subjects stand.
func (a *BusAsker) startManager(b Bus, uid uint32, ver int, before []session, codes *codeSet) *mgrSubj {
	bound := min(managerHopBound, a.left())
	if bound <= 0 {
		codes.add(checker.CodeHopSubject)
		codes.add(checker.CodeHopTime)
		return nil
	}
	hop, err := a.Host.StartManagerHop(uid, bound)
	// Whatever the start left, failed or not, is ended by the next round or
	// Close, after the result is written.
	a.hold(hop)
	if errors.Is(err, ErrNoManager) {
		// The state read at the start said it is active (planAsk): a manager
		// that is gone now is not "not asked", it is "could not check".
		codes.add(checker.CodeHopSubject)
		return nil
	}
	if err != nil || hop == nil {
		codes.add(checker.CodeHopSubject)
		if c := HopCode(err); c != "" {
			codes.add(c)
		}
		return nil
	}
	fail := func() *mgrSubj {
		codes.add(checker.CodeHopSubject)
		return nil
	}
	if hop.Pidfd == nil || hop.Close == nil {
		return fail()
	}
	f, err := a.Host.ReadHop(hop, uid)
	if err != nil || !hopProcOK(hop, f) || !f.Known || f.NoNewPrivs {
		return fail()
	}
	disp, err := b.UserDisplay(a.ctx(), uid)
	if err != nil || !okString(disp) {
		// A logind property that can't be read: the pass's code (§11.4 "One
		// polkit question for each kind of subject", point 5).
		codes.add(a.logindCode(err))
		return nil
	}
	sb := &subj{name: "service manager", kind: displayKind(disp, before), proc: hop.Proc, borrowed: true,
		sub: Subject{PID: hop.Proc.PID, Start: hop.Proc.Start, UID: uid}}
	if ver >= PidfdPolkit {
		sb.sub.Pidfd = hop.Pidfd
	}
	return &mgrSubj{hop: hop, sb: sb, disp: disp}
}

// managerAfter is the check after the question (§11.4 "C7h"): all the checks
// before it again, through the same pidfd (the pidfd has not ended, the same
// start time, cgroup and uids, NoNewPrivs 0, still in no session), and the
// display session is the one read before. keep says the answers stand.
// retry says the display session changed and the whole attempt is asked
// again, as the sessions changing is: one of the attempts (§11.4 "One polkit
// question for each kind of subject", point 4).
func (a *BusAsker) managerAfter(b Bus, uid uint32, m *mgrSubj, codes *codeSet) (keep, retry bool) {
	f, err := a.Host.ReadHop(m.hop, uid)
	if err != nil || !hopProcOK(m.hop, f) || !f.Known || f.NoNewPrivs {
		codes.add(checker.CodeHopSubject)
		return false, false
	}
	disp, err := b.UserDisplay(a.ctx(), uid)
	if err != nil || !okString(disp) {
		codes.add(a.logindCode(err)) // as in startManager
		return false, false
	}
	if disp != m.disp {
		return false, true
	}
	return true, false
}

// readyBound is the longest the checker waits for its child to say it is
// ready, within what is left of the budget.
const readyBound = 2 * time.Second

// pidfd gives the subject its pidfd from polkit 124 on: a pidfd that can't
// be made or sent is "could not check polkit", with no fallback. On 122 and
// 123 the subject is sent by pid, start time and uid.
func (a *BusAsker) pidfd(s *subj, ver int, codes *codeSet) bool {
	if ver < PidfdPolkit {
		return true
	}
	f, err := a.Host.OpenPidfd(s.proc)
	if err != nil {
		codes.add(checker.CodePolkitPidfd)
		return false
	}
	s.sub.Pidfd = f
	return true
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
//
// By kind (AGENT-LINUX-RUNTIME §11.4 "One polkit question for each kind of
// subject", points 2 and 6) a subject that has a representative is asked
// only the gate actions, in the first round with every representative; then
// the actions on which its representative's answer carries a temporary
// authorization id; and every other action is the representative's answer,
// copied under its own subject name and kind.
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
	var mu sync.Mutex
	var codes codeSet
	run := func(list []job) {
		jobs := make(chan job)
		var wg sync.WaitGroup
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
							codes.add(checker.CodeBudget)
						case errors.Is(err, ErrBadReply):
							codes.add(checker.CodePolkitReply)
						default:
							codes.add(checker.CodePolkitCheck)
						}
						mu.Unlock()
					} else {
						ans.Authorized, ans.Challenge, ans.Temporary = r.Authorized, r.Challenge, r.Temporary
					}
					out[j.si][j.ai] = ans
				}
			}()
		}
		for _, j := range list {
			jobs <- j
		}
		close(jobs)
		wg.Wait()
	}
	if !a.byKind {
		list := make([]job, 0, len(subs)*len(ids))
		for si := range subs {
			for ai := range ids {
				list = append(list, job{si, ai})
			}
		}
		run(list)
		return out, codes.l
	}
	gate := map[string]bool{}
	for _, id := range admincheck.GateActions() {
		gate[id] = true
	}
	at := map[*subj]int{}
	for si, s := range subs {
		at[s] = si
	}
	// The representatives' round, with every gate action of every subject.
	asked := make([][]bool, len(subs))
	var first []job
	for si, s := range subs {
		asked[si] = make([]bool, len(ids))
		for ai, id := range ids {
			if s.rep == nil || gate[id] {
				asked[si][ai] = true
				first = append(first, job{si, ai})
			}
		}
	}
	run(first)
	// The actions on which a representative holds a temporary authorization
	// are asked of every subject of its kind.
	var second []job
	for si, s := range subs {
		if s.rep == nil {
			continue
		}
		ri := at[s.rep]
		for ai := range ids {
			if !asked[si][ai] && out[ri][ai].Temporary {
				asked[si][ai] = true
				second = append(second, job{si, ai})
			}
		}
	}
	run(second)
	for si, s := range subs {
		if s.rep == nil {
			continue
		}
		ri := at[s.rep]
		for ai := range ids {
			if !asked[si][ai] {
				c := out[ri][ai]
				c.Subject, c.Kind = s.name, s.kind
				out[si][ai] = c
			}
		}
	}
	return out, codes.l
}

// judge applies §11.4 to the answers and maps the verdicts to the result:
// a refusal makes the member an administrator (as the member's own part
// decides first, §11.1), else anything not checked makes it not checked,
// else it is clear.
func (a *BusAsker) judge(actions map[string]admincheck.Action, subs []*subj, answers [][]admincheck.Answer, conds admincheck.Conditions, codes *codeSet) checker.Answer {
	// The kind of each subject is the one logind gave; the answers never
	// say it (§11.4: "the checker works the kind out from logind only").
	var all []admincheck.Answer
	for i := range subs {
		all = append(all, answers[i]...)
	}
	reasons := map[string]bool{}
	unchecked := false
	for _, v := range admincheck.Judge(actions, all, conds) {
		switch v.Result {
		case admincheck.Refuse:
			reasons[checker.ReasonGrant+":"+admincheck.Name(tail(v.Action, 40))] = true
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
		return checker.Answer{Result: checker.ResultAdmin, Reasons: l}
	}
	if unchecked && len(codes.l) == 0 {
		codes.add(checker.CodePolkitCheck)
	}
	if len(codes.l) > 0 {
		return checker.Answer{Result: checker.ResultNotChecked, NotChecked: codes.l}
	}
	return checker.Answer{Result: checker.ResultClear}
}

// tail is the last n bytes of s.
func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
