package busask

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

// ---- fakes: the bus and the host, so the logic is tested with neither ----

type fakeBus struct {
	mu sync.Mutex

	version    string
	versionErr error
	pids       []uint32 // successive owners; the last repeats
	pidErr     error
	has, act   bool
	namesErr   error

	// sessions(call) is ListSessions's answer on its nth call (from 0).
	sessions    func(n int) ([]Session, error)
	class       func(s Session, n int) (string, error)
	userActive  bool
	userErr     error
	display     func(n int) (string, error) // the nth read (from 0) of the display session; nil: none
	displayCall int
	actions     map[string]admincheck.Action
	actionsErr  error
	check       func(s Subject, action string) (CheckReply, error)
	listCalls   int
	classCalls  int
	pidCalls    int
	checkSeen   []Subject
	versionSeen int
	closed      bool
	leader      uint32
	leaderErr   error

	// by kind: a session's Seat and the user's State, read when keys are
	// (SessionSeat: seats by id, else the seat the list gave; seatErr by
	// id); userState(n) is the nth reading (from 0) of UserActive when set.
	seats   map[string]string
	seatErr map[string]error
	// seatHook, when set, is called at each SessionSeat; an error it gives
	// is the reply.
	seatHook  func() error
	seatCalls int
	userState func(n int) (bool, error)
	userCalls int
}

func (b *fakeBus) BackendVersion(context.Context) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.versionSeen++
	return b.version, b.versionErr
}
func (b *fakeBus) PolkitPID(context.Context) (uint32, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pidErr != nil {
		return 0, b.pidErr
	}
	i := min(b.pidCalls, len(b.pids)-1)
	b.pidCalls++
	return b.pids[i], nil
}
func (b *fakeBus) PolkitNames(context.Context) (bool, bool, error) { return b.has, b.act, b.namesErr }
func (b *fakeBus) ListSessions(context.Context) ([]Session, error) {
	b.mu.Lock()
	n := b.listCalls
	b.listCalls++
	b.mu.Unlock()
	return b.sessions(n)
}
func (b *fakeBus) SessionClass(_ context.Context, s Session) (string, error) {
	b.mu.Lock()
	n := b.classCalls
	b.classCalls++
	b.mu.Unlock()
	return b.class(s, n)
}
func (b *fakeBus) SessionLeader(context.Context, Session) (uint32, error) {
	if b.leaderErr != nil {
		return 0, b.leaderErr
	}
	return b.leader, nil
}
func (b *fakeBus) UserActive(context.Context, uint32) (bool, error) {
	b.mu.Lock()
	n := b.userCalls
	b.userCalls++
	b.mu.Unlock()
	if b.userState != nil {
		return b.userState(n)
	}
	return b.userActive, b.userErr
}
func (b *fakeBus) SessionSeat(_ context.Context, s Session) (string, error) {
	b.mu.Lock()
	b.seatCalls++
	hook := b.seatHook
	b.mu.Unlock()
	if hook != nil {
		if err := hook(); err != nil {
			return "", err
		}
	}
	if err := b.seatErr[s.ID]; err != nil {
		return "", err
	}
	if seat, ok := b.seats[s.ID]; ok {
		return seat, nil
	}
	l, _ := b.sessions(0)
	for _, x := range l {
		if x.ID == s.ID {
			return x.Seat, nil
		}
	}
	return "", ErrNoSuchSession
}
func (b *fakeBus) UserDisplay(context.Context, uint32) (string, error) {
	b.mu.Lock()
	n := b.displayCall
	b.displayCall++
	b.mu.Unlock()
	if b.display == nil {
		return "", nil
	}
	return b.display(n)
}
func (b *fakeBus) EnumerateActions(context.Context) (map[string]admincheck.Action, error) {
	return b.actions, b.actionsErr
}
func (b *fakeBus) CheckAuthorization(_ context.Context, s Subject, action string) (CheckReply, error) {
	b.mu.Lock()
	b.checkSeen = append(b.checkSeen, s)
	b.mu.Unlock()
	return b.check(s, action)
}
func (b *fakeBus) Close() { b.closed = true }

type fakeWaiter struct {
	p     Proc
	alive *bool
	moved *bool
}

func (w fakeWaiter) Proc() Proc   { return w.p }
func (w fakeWaiter) Alive() bool  { return w.alive == nil || *w.alive }
func (w fakeWaiter) Placed() bool { return w.moved == nil || !*w.moved }
func (w fakeWaiter) Close()       {}

type fakeHost struct {
	mu         sync.Mutex
	ticks      uint64
	ticksErr   error
	installed  bool
	instErr    error
	procs      map[string]Proc // by session id
	inSession  func(p Proc, id string) bool
	pidfdErr   error
	pidfdFor   []int
	waiterErr  error
	waiterProc Proc
	conds      admincheck.Conditions
	condsErr   error
	started    int
	leaders    []int
	waiterUp   *bool // nil: alive; else the waiter's answer to Alive
	waiterMove *bool // nil: in the checker's cgroup; else true: moved out of it
	readyAsked time.Duration

	// the manager subject: the hop's process, its error, and the readings
	hopProc    Proc
	hopErr     error
	hopRead    func(n int) (HopFacts, error) // the nth reading (from 0); nil: as meant
	hopStarted int
	hopReads   int
	hopClosed  int
	// hopErrLeaves: a start that fails returns what it left, for Close.
	hopErrLeaves bool
	hopBound     time.Duration
	hopFds       []*os.File
	// onHopClose runs when the hop is closed
	onHopClose func()
	// the manager's state: the nth reading (from 0); nil: active, main pid 700
	mgrRead  func(n int) (ManagerState, error)
	mgrReads int

	// by kind: where a process's cgroup puts it. places and placeErr by pid
	// say otherwise; by default a session's process is in that session's
	// scope, the hop's process in the member's user slice, anything else
	// nowhere. placeReads counts the readings of each pid.
	places     map[int]Place
	placeErr   map[int]error
	placeReads map[int]int
}

const hopCgroup = "/user.slice/user-1000.slice/user@1000.service/app.slice/vettid-checker-wait-00.service"

// goodHopFacts is a reading of the process as the hop named it.
func goodHopFacts(p Proc) HopFacts {
	return HopFacts{Start: p.Start, Cgroup: hopCgroup, Uids: true, Known: true}
}

func (h *fakeHost) ProcStartTicks(int) (uint64, error) { return h.ticks, h.ticksErr }
func (h *fakeHost) PolkitInstalled() (bool, error)     { return h.installed, h.instErr }
func (h *fakeHost) SessionProcess(ctx context.Context, _ uint32, id string, leader int) (Proc, error) {
	h.leaders = append(h.leaders, leader)
	if err := ctx.Err(); err != nil {
		return Proc{}, err
	}
	if p, ok := h.procs[id]; ok && p.PID != leader {
		return p, nil
	}
	return Proc{}, ErrNoProcess
}
func (h *fakeHost) InSession(p Proc, _ uint32, id string) bool {
	if h.inSession != nil {
		return h.inSession(p, id)
	}
	return true
}
func (h *fakeHost) SubjectPlace(p Proc) (Place, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.placeReads == nil {
		h.placeReads = map[int]int{}
	}
	h.placeReads[p.PID]++
	if err := h.placeErr[p.PID]; err != nil {
		return Place{}, err
	}
	if pl, ok := h.places[p.PID]; ok {
		return pl, nil
	}
	for id, q := range h.procs {
		if q.PID == p.PID {
			return Place{Session: id}, nil
		}
	}
	if p.PID == h.hopProc.PID && p.PID != 0 {
		return Place{UserSlice: true, UID: member}, nil
	}
	return Place{}, nil
}
func (h *fakeHost) OpenPidfd(p Proc) (*os.File, error) {
	h.mu.Lock()
	h.pidfdFor = append(h.pidfdFor, p.PID)
	h.mu.Unlock()
	if h.pidfdErr != nil {
		return nil, h.pidfdErr
	}
	return os.Open(os.DevNull) // any real file stands for the pidfd
}
func (h *fakeHost) StartWaiter(_ uint32, ready time.Duration) (Waiter, error) {
	h.started++
	h.readyAsked = ready
	if h.waiterErr != nil {
		return nil, h.waiterErr
	}
	return fakeWaiter{h.waiterProc, h.waiterUp, h.waiterMove}, nil
}
func (h *fakeHost) StartManagerHop(uid uint32, bound time.Duration) (*ManagerHop, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hopStarted++
	h.hopBound = bound
	if h.hopErr != nil {
		if h.hopErrLeaves {
			// the failed start leaves its units: a cleanup, no process
			return &ManagerHop{Close: func() {
				h.mu.Lock()
				h.hopClosed++
				on := h.onHopClose
				h.mu.Unlock()
				if on != nil {
					on()
				}
			}}, h.hopErr
		}
		return nil, h.hopErr
	}
	f, err := os.Open(os.DevNull)
	if err != nil {
		return nil, err
	}
	h.hopFds = append(h.hopFds, f)
	return &ManagerHop{Proc: h.hopProc, Pidfd: f, Cgroup: hopCgroup, Close: func() {
		h.mu.Lock()
		h.hopClosed++
		on := h.onHopClose
		h.mu.Unlock()
		if on != nil {
			on()
		}
		f.Close()
	}}, nil
}
func (h *fakeHost) ManagerState(context.Context, uint32) (ManagerState, error) {
	h.mu.Lock()
	n := h.mgrReads
	h.mgrReads++
	h.mu.Unlock()
	if h.mgrRead != nil {
		return h.mgrRead(n)
	}
	return ManagerState{Loaded: true, Active: "active", MainPID: 700}, nil
}
func (h *fakeHost) ReadHop(*ManagerHop, uint32) (HopFacts, error) {
	h.mu.Lock()
	n := h.hopReads
	h.hopReads++
	h.mu.Unlock()
	if h.hopRead != nil {
		return h.hopRead(n)
	}
	return goodHopFacts(h.hopProc), nil
}
func (h *fakeHost) Conditions() (admincheck.Conditions, error) {
	return h.conds, h.condsErr
}

const member = 1000

var stockActions = map[string]admincheck.Action{
	"org.example.admin": {ID: "org.example.admin", Any: admincheck.AuthAdmin, Inactive: admincheck.AuthAdmin, Active: admincheck.AuthAdmin},
	"org.example.open":  {ID: "org.example.open", Any: admincheck.Yes, Inactive: admincheck.Yes, Active: admincheck.Yes},
}

// refuseAll says no, with a challenge, as the stock defaults do.
func refuseAll(_ Subject, action string) (CheckReply, error) {
	if action == "org.example.open" {
		return CheckReply{Authorized: true}, nil
	}
	return CheckReply{Challenge: true}, nil
}

func newBus() *fakeBus {
	return &fakeBus{
		version:  "124",
		pids:     []uint32{500},
		sessions: func(int) ([]Session, error) { return nil, nil },
		class:    func(Session, int) (string, error) { return "user", nil },
		actions:  stockActions,
		check:    refuseAll,
	}
}

func newHost() *fakeHost {
	return &fakeHost{ticks: 5000, procs: map[string]Proc{}, waiterProc: Proc{PID: 900, Start: 77}}
}

func sess(id, seat string) Session {
	return Session{ID: id, UID: member, Seat: seat, Path: "/org/freedesktop/login1/session/_3" + id}
}

func asker(b *fakeBus, h *fakeHost) *BusAsker {
	return &BusAsker{
		Ctx:  context.Background(),
		Open: func(context.Context) (Bus, error) { return b, nil },
		Host: h,
	}
}

func names(b *fakeBus) []string {
	var out []string
	for _, s := range b.checkSeen {
		out = append(out, fmt.Sprintf("%d", s.PID))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// ---- logind (§6) ----

func TestNoSessionAsksOnlyTheWaiter(t *testing.T) {
	b, h := newBus(), newHost()
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultClear || got.Polkit != "124" || len(got.Reasons) != 0 || len(got.NotChecked) != 0 {
		t.Fatalf("%+v", got)
	}
	if h.started != 1 || !slices.Equal(names(b), []string{"900"}) {
		t.Errorf("only the no-session subject is asked: started %d, asked %v", h.started, names(b))
	}
	if len(b.checkSeen) != len(stockActions) {
		t.Errorf("one question per action: %d", len(b.checkSeen))
	}
}

func TestManagerClassOnlyIsNone(t *testing.T) {
	for _, class := range []string{"manager", "manager-early"} {
		b, h := newBus(), newHost()
		b.sessions = func(int) ([]Session, error) { return []Session{sess("c9", "")}, nil }
		b.class = func(Session, int) (string, error) { return class, nil }
		// a manager-class session has no process of the member's in it:
		// were it asked, it would be "could not check".
		got := asker(b, h).Ask(context.Background(), member)
		if got.Result != checker.ResultClear {
			t.Errorf("%s: %+v", class, got)
		}
		if !slices.Equal(names(b), []string{"900"}) {
			t.Errorf("%s: asked %v", class, names(b))
		}
	}
}

func TestOtherUsersSessionsAreNotTheMembers(t *testing.T) {
	b, h := newBus(), newHost()
	b.sessions = func(int) ([]Session, error) {
		s := sess("7", "seat0")
		s.UID = member + 1
		return []Session{s}, nil
	}
	if got := asker(b, h).Ask(context.Background(), member); got.Result != checker.ResultClear {
		t.Errorf("%+v", got)
	}
}

func TestSessionsAreAskedThroughTheirProcesses(t *testing.T) {
	b, h := newBus(), newHost()
	b.sessions = func(int) ([]Session, error) {
		return []Session{sess("2", "seat0"), sess("c1", "")}, nil
	}
	b.userActive = true
	h.procs = map[string]Proc{"2": {PID: 611, Start: 1}, "c1": {PID: 622, Start: 2}}
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultClear {
		t.Fatalf("%+v", got)
	}
	if !slices.Equal(names(b), []string{"611", "622", "900"}) {
		t.Errorf("asked %v", names(b))
	}
	for _, s := range b.checkSeen {
		if s.Pidfd == nil {
			t.Errorf("polkit 124: pid %d was not sent as a pidfd", s.PID)
		}
	}
}

func TestSessionWithNoProcessIsNotChecked(t *testing.T) {
	b, h := newBus(), newHost()
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "seat0")}, nil }
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeSessionProcess}) {
		t.Errorf("%+v", got)
	}
}

func TestNoSuchSessionReadsAgain(t *testing.T) {
	b, h := newBus(), newHost()
	b.sessions = func(n int) ([]Session, error) {
		return []Session{sess("2", "")}, nil
	}
	b.class = func(s Session, n int) (string, error) {
		if n == 0 {
			return "", ErrNoSuchSession // it ended between the list and the read
		}
		return "manager", nil // and the list now reads as none
	}
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultClear {
		t.Errorf("%+v", got)
	}
	// two reads before the questions and one after
	if b.listCalls < 3 {
		t.Errorf("the list was read %d times", b.listCalls)
	}
}

func TestNoSuchSessionForeverIsNotChecked(t *testing.T) {
	b, h := newBus(), newHost()
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "")}, nil }
	b.class = func(Session, int) (string, error) { return "", ErrNoSuchSession }
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogind}) {
		t.Errorf("%+v", got)
	}
}

func TestLogindErrorsAreNeverNone(t *testing.T) {
	boom := errors.New("boom")
	for name, mod := range map[string]func(*fakeBus){
		"list":      func(b *fakeBus) { b.sessions = func(int) ([]Session, error) { return nil, boom } },
		"no logind": func(b *fakeBus) { b.sessions = func(int) ([]Session, error) { return nil, ErrNoLogind } },
		"bad reply": func(b *fakeBus) { b.sessions = func(int) ([]Session, error) { return nil, ErrBadReply } },
		"class": func(b *fakeBus) {
			b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "")}, nil }
			b.class = func(Session, int) (string, error) { return "", boom }
		},
		"user": func(b *fakeBus) {
			b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "seat0")}, nil }
			b.userErr = boom
		},
		"too many": func(b *fakeBus) {
			b.sessions = func(int) ([]Session, error) {
				var l []Session
				for i := 0; i <= MaxMemberSessions; i++ {
					l = append(l, sess(fmt.Sprint("s", i), ""))
				}
				return l, nil
			}
		},
		"duplicate": func(b *fakeBus) {
			b.sessions = func(int) ([]Session, error) { return []Session{sess("2", ""), sess("2", "")}, nil }
		},
	} {
		b, h := newBus(), newHost()
		mod(b)
		got := asker(b, h).Ask(context.Background(), member)
		if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogind}) {
			t.Errorf("%s: %+v", name, got)
		}
		if len(b.checkSeen) != 0 {
			t.Errorf("%s: polkit was asked without the sessions", name)
		}
	}
}

func TestSessionsChangedDuringTheQuestionsDiscardThem(t *testing.T) {
	cases := map[string]struct {
		before, after []Session
		wantAgain     bool
	}{
		"none before, a session after": {nil, []Session{sess("2", "")}, true},
		"a session ended":              {[]Session{sess("2", "")}, nil, true},
		"another id":                   {[]Session{sess("2", "")}, []Session{sess("3", "")}, true},
		"same":                         {[]Session{sess("2", "")}, []Session{sess("2", "")}, false},
	}
	for name, c := range cases {
		b, h := newBus(), newHost()
		h.procs = map[string]Proc{"2": {PID: 611, Start: 1}, "3": {PID: 612, Start: 1}}
		calls := 0
		b.sessions = func(n int) ([]Session, error) {
			// reads 0 is before, 1 is after in the first round; later
			// rounds read what "after" was
			if n == 0 {
				return c.before, nil
			}
			return c.after, nil
		}
		a := asker(b, h)
		a.Between = func() { calls++ }
		got := a.Ask(context.Background(), member)
		switch {
		case c.wantAgain && calls < 2:
			t.Errorf("%s: asked once (%d rounds): %+v", name, calls, got)
		case !c.wantAgain && calls != 1:
			t.Errorf("%s: %d rounds", name, calls)
		}
		// a changed set that then holds still is asked again and answered
		if got.Result != checker.ResultClear {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestSessionsKeepChangingIsNotChecked(t *testing.T) {
	b, h := newBus(), newHost()
	n := 0
	b.sessions = func(int) ([]Session, error) {
		n++
		return []Session{sess(fmt.Sprint("s", n), "")}, nil
	}
	h.procs = map[string]Proc{}
	for i := 1; i < 100; i++ {
		h.procs[fmt.Sprint("s", i)] = Proc{PID: 700 + i, Start: 1}
	}
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogindChanged}) {
		t.Errorf("%+v", got)
	}
}

func TestADifferentProcessForASessionDiscards(t *testing.T) {
	b, h := newBus(), newHost()
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "")}, nil }
	h.procs = map[string]Proc{"2": {PID: 611, Start: 1}}
	h.inSession = func(Proc, string) bool { return false } // gone, or another
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogindChanged}) {
		t.Errorf("%+v", got)
	}
}

// ---- polkit's version, the pidfd and the pid paths ----

func TestVersionGate(t *testing.T) {
	for _, c := range []struct {
		version string
		ok      bool
		pidfd   bool
	}{{"121", false, false}, {"122", true, false}, {"123", true, false}, {"124", true, true}, {"127", true, true},
		{"0.105", false, false}, {"", false, false}, {"12x", false, false}, {"99999", false, false}, {"-124", false, false}} {
		b, h := newBus(), newHost()
		b.version = c.version
		got := asker(b, h).Ask(context.Background(), member)
		if !c.ok {
			if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodePolkitVersion}) || len(b.checkSeen) != 0 {
				t.Errorf("%q: %+v", c.version, got)
			}
			continue
		}
		if got.Result != checker.ResultClear || got.Polkit != c.version {
			t.Errorf("%q: %+v", c.version, got)
			continue
		}
		for _, s := range b.checkSeen {
			if (s.Pidfd != nil) != c.pidfd {
				t.Errorf("%q: pidfd %v", c.version, s.Pidfd != nil)
			}
			if !c.pidfd && (s.PID != 900 || s.Start != 77 || s.UID != member) {
				t.Errorf("%q: the pid path sends pid, start time and uid: %+v", c.version, s)
			}
		}
		if c.pidfd != (len(h.pidfdFor) > 0) {
			t.Errorf("%q: pidfds opened for %v", c.version, h.pidfdFor)
		}
	}
}

func TestPidfdThatCannotBeMadeHasNoFallback(t *testing.T) {
	b, h := newBus(), newHost()
	h.pidfdErr = errors.New("ENOSYS")
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodePolkitPidfd}) {
		t.Errorf("%+v", got)
	}
	if len(b.checkSeen) != 0 {
		t.Error("a subject was asked by pid on polkit 124")
	}
	// on 123 no pidfd is made, so the same host is fine
	b.version = "123"
	if got := asker(b, h).Ask(context.Background(), member); got.Result != checker.ResultClear {
		t.Errorf("123: %+v", got)
	}
}

// ---- polkitd: identity, absence, the route ----

func TestIdentity(t *testing.T) {
	b, h := newBus(), newHost()
	b.pids = []uint32{500}
	h.ticks = 5000
	a := asker(b, h)
	pid, start, known := a.Identity()
	if !known || pid != 500 || start != 5000*TickNS {
		t.Errorf("%d %d %v", pid, start, known)
	}
	if b.versionSeen == 0 {
		t.Error("BackendVersion wakes polkitd before its pid is read")
	}
	// the owner changed between the two reads
	b.pids, b.pidCalls = []uint32{500, 501}, 0
	if _, _, known := a.Identity(); known {
		t.Error("two owners read as one process")
	}
	for name, mod := range map[string]func(){
		"version":  func() { b.versionErr = errors.New("x") },
		"pid":      func() { b.pidErr = ErrNoOwner },
		"ticks":    func() { h.ticksErr = errors.New("x") },
		"no ticks": func() { h.ticks = 0 },
		"pid 0":    func() { b.pids = []uint32{0} },
	} {
		b, h = newBus(), newHost()
		a = asker(b, h)
		mod()
		if _, _, known := a.Identity(); known {
			t.Errorf("%s: known", name)
		}
	}
	// a bus that can't be opened
	a = asker(newBus(), newHost())
	a.Open = func(context.Context) (Bus, error) { return nil, errors.New("x") }
	if _, _, known := a.Identity(); known {
		t.Error("no bus: known")
	}
	if got := a.Ask(context.Background(), member); got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeBus}) {
		t.Errorf("%+v", got)
	}
}

// A proven "no polkit route" is no identity by design (IdentityNoRoute); a
// read that fails with a route, or with a doubt about the route, is
// unreadable, and never the same as none.
func TestIdentityStates(t *testing.T) {
	state := func(b *fakeBus, h *fakeHost) checker.IdentityState {
		_, _, st := asker(b, h).IdentityState()
		return st
	}
	b, h := newBus(), newHost()
	if st := state(b, h); st != checker.IdentityKnown {
		t.Errorf("known: %v", st)
	}
	noRoute := func() (*fakeBus, *fakeHost) {
		b, h := newBus(), newHost()
		b.versionErr = errors.New("no such name")
		return b, h
	}
	b, h = noRoute()
	if st := state(b, h); st != checker.IdentityNoRoute {
		t.Errorf("no route: %v", st)
	}
	for name, mod := range map[string]func(*fakeBus, *fakeHost){
		"installed":            func(_ *fakeBus, h *fakeHost) { h.installed = true },
		"owned on the bus":     func(b *fakeBus, _ *fakeHost) { b.has = true },
		"activatable":          func(b *fakeBus, _ *fakeHost) { b.act = true },
		"folders unreadable":   func(_ *fakeBus, h *fakeHost) { h.instErr = errors.New("x") },
		"names unreadable":     func(b *fakeBus, _ *fakeHost) { b.namesErr = errors.New("x") },
		"pid unreadable":       func(b *fakeBus, _ *fakeHost) { b.versionErr = nil; b.pidErr = ErrNoOwner },
		"ticks unreadable":     func(b *fakeBus, h *fakeHost) { b.versionErr = nil; h.ticksErr = errors.New("x") },
		"owner changed":        func(b *fakeBus, _ *fakeHost) { b.versionErr = nil; b.pids = []uint32{500, 501} },
		"pid 0":                func(b *fakeBus, _ *fakeHost) { b.versionErr = nil; b.pids = []uint32{0} },
		"installed, no answer": func(b *fakeBus, h *fakeHost) { h.installed = true; b.has = true },
	} {
		b, h := noRoute()
		mod(b, h)
		if st := state(b, h); st != checker.IdentityUnreadable {
			t.Errorf("%s: %v", name, st)
		}
	}
	// a bus that can't be opened
	a := asker(newBus(), newHost())
	a.Open = func(context.Context) (Bus, error) { return nil, errors.New("x") }
	if _, _, st := a.IdentityState(); st != checker.IdentityUnreadable {
		t.Errorf("no bus: %v", st)
	}
	// a pass's budget that ended is no proof of a missing route
	b, h = noRoute()
	a = asker(b, h)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.Ctx = ctx
	if _, _, st := a.IdentityState(); st == checker.IdentityNoRoute {
		t.Errorf("an ended context: %v", st)
	}
}

// stuckBus is a bus whose polkitd does not answer the version: the call waits
// for its context.
type stuckBus struct{ *fakeBus }

func (stuckBus) BackendVersion(ctx context.Context) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

// A polkitd that does not answer must not hold the identity read for the
// whole budget: it is unreadable after IdentityBound.
func TestIdentityReadIsBounded(t *testing.T) {
	b, h := newBus(), newHost()
	h.installed = true
	a := asker(b, h)
	a.Open = func(context.Context) (Bus, error) { return stuckBus{b}, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a.Ctx = ctx
	start := time.Now()
	_, _, st := a.IdentityState()
	if d := time.Since(start); st != checker.IdentityUnreadable || d < IdentityBound || d > IdentityBound+time.Second {
		t.Errorf("%v after %v", st, d)
	}
}

func TestPolkitAbsent(t *testing.T) {
	noName := errors.New("ServiceUnknown")
	for _, c := range []struct {
		name      string
		installed bool
		instErr   error
		has, act  bool
		namesErr  error
		want      string
		code      string
	}{
		{"no route", false, nil, false, false, nil, checker.ResultClear, ""},
		{"a unit or program is there", true, nil, false, false, nil, checker.ResultNotChecked, checker.CodePolkitDown},
		{"activatable", false, nil, false, true, nil, checker.ResultNotChecked, checker.CodePolkitDown},
		{"on the bus but silent", false, nil, true, false, nil, checker.ResultNotChecked, checker.CodePolkitDown},
		{"a folder can't be read", false, errors.New("EACCES"), false, false, nil, checker.ResultNotChecked, checker.CodePolkitRoute},
		{"the bus can't say", false, nil, false, false, errors.New("x"), checker.ResultNotChecked, checker.CodePolkitRoute},
	} {
		b, h := newBus(), newHost()
		b.versionErr = noName
		h.installed, h.instErr, b.has, b.act, b.namesErr = c.installed, c.instErr, c.has, c.act, c.namesErr
		got := asker(b, h).Ask(context.Background(), member)
		if got.Result != c.want || (c.code != "" && !slices.Equal(got.NotChecked, []string{c.code})) || len(b.checkSeen) != 0 {
			t.Errorf("%s: %+v", c.name, got)
		}
		if got.Result == checker.ResultClear && (got.Polkit != "" || h.started != 0 || b.listCalls != 0) {
			t.Errorf("%s: nothing is asked with no polkit route: %+v", c.name, got)
		}
	}
}

// ---- the questions and the mapping ----

func TestMapping(t *testing.T) {
	// a grant without a password of an administrator's action is admin
	b, h := newBus(), newHost()
	b.check = func(Subject, string) (CheckReply, error) { return CheckReply{Authorized: true}, nil }
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultAdmin || !slices.Equal(got.Reasons, []string{"polkit_grant:org.example.admin"}) {
		t.Errorf("%+v", got)
	}
	// a kept authorization is reported, not refused
	b.check = func(_ Subject, a string) (CheckReply, error) {
		return CheckReply{Authorized: a == "org.example.admin", Temporary: true, Challenge: a != "org.example.admin"}, nil
	}
	if got := asker(b, h).Ask(context.Background(), member); got.Result != checker.ResultClear {
		t.Errorf("temporary: %+v", got)
	}
	// an error for an action polkit lists is not checked
	b.check = func(_ Subject, a string) (CheckReply, error) {
		if a == "org.example.admin" {
			return CheckReply{}, errors.New("x")
		}
		return CheckReply{Authorized: true}, nil
	}
	got = asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodePolkitCheck}) {
		t.Errorf("error: %+v", got)
	}
	// a bad reply is its own code
	b.check = func(Subject, string) (CheckReply, error) { return CheckReply{}, ErrBadReply }
	if got := asker(b, h).Ask(context.Background(), member); !slices.Equal(got.NotChecked, []string{checker.CodePolkitReply}) {
		t.Errorf("bad reply: %+v", got)
	}
	// admin wins over a part that could not be checked (§11.1: the
	// member's own part decides first)
	b.check = func(_ Subject, a string) (CheckReply, error) {
		if a == "org.example.admin" {
			return CheckReply{Authorized: true}, nil
		}
		return CheckReply{}, errors.New("x")
	}
	if got := asker(b, h).Ask(context.Background(), member); got.Result != checker.ResultAdmin {
		t.Errorf("admin and not checked: %+v", got)
	}
}

func TestLongActionIdsKeepTheirEnd(t *testing.T) {
	id := "org.freedesktop.NetworkManager.settings.modify.system.something.long"
	b, h := newBus(), newHost()
	b.actions = map[string]admincheck.Action{id: {ID: id, Any: admincheck.AuthAdmin, Inactive: admincheck.AuthAdmin, Active: admincheck.AuthAdmin}}
	b.check = func(Subject, string) (CheckReply, error) { return CheckReply{Authorized: true}, nil }
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultAdmin || len(got.Reasons) != 1 || got.Reasons[0] != "polkit_grant:"+admincheck.Name(id[len(id)-40:]) {
		t.Errorf("%+v", got)
	}
}

func TestActionsMissingOrFailing(t *testing.T) {
	for name, mod := range map[string]func(*fakeBus){
		"error":    func(b *fakeBus) { b.actionsErr = errors.New("x") },
		"empty":    func(b *fakeBus) { b.actions = map[string]admincheck.Action{} },
		"badreply": func(b *fakeBus) { b.actionsErr = ErrBadReply },
	} {
		b, h := newBus(), newHost()
		mod(b)
		got := asker(b, h).Ask(context.Background(), member)
		want := checker.CodePolkitActions
		if name == "badreply" {
			want = checker.CodePolkitReply
		}
		if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{want}) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestConditionsUnreadable(t *testing.T) {
	b, h := newBus(), newHost()
	h.condsErr = errors.New("x")
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeConditions}) {
		t.Errorf("%+v", got)
	}
}

func TestWaiterThatCannotBeMade(t *testing.T) {
	b, h := newBus(), newHost()
	h.waiterErr = errors.New("x")
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeNoSessionSubj}) {
		t.Errorf("%+v", got)
	}
}

// The kind of a subject is what logind says, never what the answers show
// (AGENT-LINUX-RUNTIME §11.4). A hardening rule that asks for an
// administrator where an active session's stock default is yes changes the
// answers, not the kind: the verdict is the active kind's.
func TestKindIsLogindsNotTheAnswers(t *testing.T) {
	acts := map[string]admincheck.Action{}
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("org.example.a%d", i)
		acts[id] = admincheck.Action{ID: id, Any: admincheck.Yes, Inactive: admincheck.Yes, Active: admincheck.AuthAdmin}
	}
	setup := func(check func(Subject, string) (CheckReply, error)) (*fakeBus, *fakeHost) {
		b, h := newBus(), newHost()
		b.actions = acts
		b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "seat0")}, nil }
		b.userActive = true // the session is local and active
		h.procs = map[string]Proc{"2": {PID: 611, Start: 1}}
		b.check = check
		return b, h
	}
	// The rule makes every action ask, whatever the stock defaults said:
	// not granted without a password, so clear.
	b, h := setup(func(Subject, string) (CheckReply, error) { return CheckReply{Challenge: true}, nil })
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultClear || len(got.NotChecked) != 0 {
		t.Errorf("a rule that asks: %+v", got)
	}
	// The no-session subject (kind any, where the default is yes) is
	// granted, and so it is not a refusal; the active session's grant of an
	// action whose default for it is auth_admin is one, even with the rule
	// in place for the others.
	b, h = setup(func(s Subject, a string) (CheckReply, error) {
		if s.PID == 611 && a == "org.example.a3" {
			return CheckReply{Authorized: true}, nil
		}
		if s.PID == 611 {
			return CheckReply{Challenge: true}, nil
		}
		return CheckReply{Authorized: true}, nil
	})
	got = asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultAdmin || !slices.Equal(got.Reasons, []string{"polkit_grant:org.example.a3"}) {
		t.Errorf("a real grant among the rule's answers: %+v", got)
	}
}

// The session's leader is never the process asked.
func TestTheSessionLeaderIsSkipped(t *testing.T) {
	b, h := newBus(), newHost()
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "")}, nil }
	b.leader = 611
	h.procs = map[string]Proc{"2": {PID: 611, Start: 1}}
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeSessionProcess}) {
		t.Errorf("only the leader: %+v", got)
	}
	if !slices.Contains(h.leaders, 611) {
		t.Errorf("the leader was not passed to the search: %v", h.leaders)
	}
}

func TestLeaderErrors(t *testing.T) {
	b, h := newBus(), newHost()
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "")}, nil }
	h.procs = map[string]Proc{"2": {PID: 611, Start: 1}}
	b.leaderErr = ErrNoSuchSession // the session ended since the list
	got := asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogindChanged}) {
		t.Errorf("%+v", got)
	}
	b, h = newBus(), newHost()
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "")}, nil }
	b.leaderErr = errors.New("x")
	got = asker(b, h).Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogind}) {
		t.Errorf("%+v", got)
	}
}

// The waiting child killed during the questions: its answers are
// discarded, whatever they said.
func TestWaiterThatDiesIsDiscarded(t *testing.T) {
	b, h := newBus(), newHost()
	up := true
	h.waiterUp = &up
	b.check = func(Subject, string) (CheckReply, error) { return CheckReply{Authorized: true}, nil } // a grant
	a := asker(b, h)
	a.Between = func() { up = false }
	got := a.Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeNoSessionSubj}) {
		t.Errorf("%+v", got)
	}
	// with a session, the session's own answers stand and the result is
	// not checked, and a grant there is still an admin
	b, h = newBus(), newHost()
	up = true
	h.waiterUp = &up
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "")}, nil }
	h.procs = map[string]Proc{"2": {PID: 611, Start: 1}}
	b.check = func(s Subject, _ string) (CheckReply, error) { return CheckReply{Authorized: s.PID == 611}, nil }
	a = asker(b, h)
	a.Between = func() { up = false }
	if got := a.Ask(context.Background(), member); got.Result != checker.ResultAdmin {
		t.Errorf("%+v", got)
	}
}

// The waiting child moved out of the checker's cgroup during the questions
// (the member can ask systemd to put it into its user manager or a session
// scope): its answers are discarded, whatever they said, and the result is
// never clear.
func TestWaiterThatIsMovedIsDiscarded(t *testing.T) {
	b, h := newBus(), newHost()
	moved := false
	h.waiterMove = &moved
	a := asker(b, h)
	a.Between = func() { moved = true }
	got := a.Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeNoSessionSubj}) {
		t.Errorf("a clear while the child was moved: %+v", got)
	}
	// the control: not moved, clear
	b, h = newBus(), newHost()
	moved = false
	h.waiterMove = &moved
	if got := asker(b, h).Ask(context.Background(), member); got.Result != checker.ResultClear {
		t.Errorf("the control: %+v", got)
	}
	// a grant to a session subject is still an admin
	b, h = newBus(), newHost()
	moved = false
	h.waiterMove = &moved
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "")}, nil }
	h.procs = map[string]Proc{"2": {PID: 611, Start: 1}}
	b.check = func(s Subject, _ string) (CheckReply, error) { return CheckReply{Authorized: s.PID == 611}, nil }
	a = asker(b, h)
	a.Between = func() { moved = true }
	if got := a.Ask(context.Background(), member); got.Result != checker.ResultAdmin {
		t.Errorf("%+v", got)
	}
}

// A session whose kind changes during the questions (the user's state goes
// from active to not) is a change of the sessions: the questions are asked
// again, and not answered when it keeps changing.
func TestSessionKindChangeIsAChange(t *testing.T) {
	b, h := newBus(), newHost()
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "seat0")}, nil }
	h.procs = map[string]Proc{"2": {PID: 611, Start: 1}}
	b.userActive = true
	a := asker(b, h)
	a.Between = func() { b.userActive = !b.userActive }
	got := a.Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogindChanged}) {
		t.Errorf("%+v", got)
	}
	// it settles after one change: asked again, then clear
	b, h = newBus(), newHost()
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "seat0")}, nil }
	h.procs = map[string]Proc{"2": {PID: 611, Start: 1}}
	b.userActive = true
	a = asker(b, h)
	n := 0
	a.Between = func() {
		if n++; n == 1 {
			b.userActive = false
		}
	}
	if got := a.Ask(context.Background(), member); got.Result != checker.ResultClear || n != 2 {
		t.Errorf("%d: %+v", n, got)
	}
}

// The wait for the child is bounded by what is left of the budget.
func TestReadyBoundFollowsTheBudget(t *testing.T) {
	b, h := newBus(), newHost()
	a := asker(b, h)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	a.Ask(ctx, member)
	cancel()
	if h.readyAsked > 300*time.Millisecond || h.readyAsked < 200*time.Millisecond {
		t.Errorf("ready bound %v", h.readyAsked)
	}
	b, h = newBus(), newHost()
	a = asker(b, h)
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	a.Ask(ctx, member)
	cancel()
	if h.readyAsked != 2*time.Second {
		t.Errorf("ready bound %v", h.readyAsked)
	}
	// no time left: the child is not started
	b, h = newBus(), newHost()
	a = asker(b, h)
	ctx, cancel = context.WithTimeout(context.Background(), 0)
	defer cancel()
	got := a.Ask(ctx, member)
	if h.started != 0 || got.Result != checker.ResultNotChecked {
		t.Errorf("started %d: %+v", h.started, got)
	}
}

// A bus used after Close is not opened again, and never nil.
func TestUseAfterClose(t *testing.T) {
	a := asker(newBus(), newHost())
	a.Close()
	if _, _, known := a.Identity(); known {
		t.Error("identity after close")
	}
	got := a.Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeBus}) {
		t.Errorf("%+v", got)
	}
}

// The search for a session's process stops when the budget ends.
func TestBudgetStopsTheProcessSearch(t *testing.T) {
	b, h := newBus(), newHost()
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "")}, nil }
	h.procs = map[string]Proc{"2": {PID: 611, Start: 1}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a := asker(b, h)
	got := a.Ask(ctx, member)
	if got.Result != checker.ResultNotChecked {
		t.Errorf("%+v", got)
	}
}

func TestParallelQuestionsAreBounded(t *testing.T) {
	acts := map[string]admincheck.Action{}
	for i := 0; i < 200; i++ {
		id := fmt.Sprintf("org.example.a%03d", i)
		acts[id] = admincheck.Action{ID: id, Any: admincheck.Yes, Inactive: admincheck.Yes, Active: admincheck.Yes}
	}
	b, h := newBus(), newHost()
	b.actions = acts
	var mu sync.Mutex
	cur, peak := 0, 0
	// Once 8 questions are in flight together the gate stays shut a little
	// longer, so a ninth would be seen; it opens after a second regardless,
	// so a lower bound fails on a peak under 8.
	gate := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(gate) }) }
	fallback := time.AfterFunc(time.Second, open)
	t.Cleanup(func() { fallback.Stop() })
	b.check = func(Subject, string) (CheckReply, error) {
		mu.Lock()
		cur++
		peak = max(peak, cur)
		if cur == 8 {
			time.AfterFunc(50*time.Millisecond, open)
		}
		mu.Unlock()
		<-gate
		mu.Lock()
		cur--
		mu.Unlock()
		return CheckReply{Authorized: true}, nil
	}
	if got := asker(b, h).Ask(context.Background(), member); got.Result != checker.ResultClear {
		t.Fatalf("%+v", got)
	}
	if peak != 8 || len(b.checkSeen) != 200 {
		t.Errorf("peak %d, %d calls", peak, len(b.checkSeen))
	}
}

func TestBudgetEndsTheQuestions(t *testing.T) {
	b, h := newBus(), newHost()
	ctx, cancel := context.WithCancel(context.Background())
	b.check = func(Subject, string) (CheckReply, error) { cancel(); return CheckReply{}, ctx.Err() }
	a := asker(b, h)
	got := a.Ask(ctx, member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeBudget}) {
		t.Errorf("%+v", got)
	}
}

func TestCloseClosesTheBus(t *testing.T) {
	b := newBus()
	a := asker(b, newHost())
	a.Ask(context.Background(), member)
	a.Close()
	if !b.closed {
		t.Error("the connection stayed open")
	}
}

func TestParseVersion(t *testing.T) {
	for s, want := range map[string]int{"122": 122, "0": 0, "9999": 9999} {
		if n, ok := ParseVersion(s); !ok || n != want {
			t.Errorf("%q", s)
		}
	}
	for _, s := range []string{"", "0.105", "1e3", " 124", "12345", "+12"} {
		if _, ok := ParseVersion(s); ok {
			t.Errorf("%q read", s)
		}
	}
}

// Whatever reaches the result from the bus is valid text, or the pass is
// not checked, never clear (the seam is checked, not only the decoders).
func TestInvalidTextFromTheBusIsNotChecked(t *testing.T) {
	bad := []string{"a\xffb", "a\x00b", strings.Repeat("a", MaxString+1)}
	for _, s := range bad {
		// the version
		b, h := newBus(), newHost()
		b.version = s
		if got := asker(b, h).Ask(context.Background(), member); got.Result != checker.ResultNotChecked || got.Polkit != "" {
			t.Errorf("version %q: %+v", s, got)
		}
		// an action id, with every answer a grant
		b, h = newBus(), newHost()
		b.actions = map[string]admincheck.Action{s: {ID: s, Any: admincheck.AuthAdmin, Inactive: admincheck.AuthAdmin, Active: admincheck.AuthAdmin}}
		b.check = func(Subject, string) (CheckReply, error) { return CheckReply{Authorized: true}, nil }
		got := asker(b, h).Ask(context.Background(), member)
		if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodePolkitReply}) || len(got.Reasons) != 0 {
			t.Errorf("action %q: %+v", s, got)
		}
		// a session's id
		b, h = newBus(), newHost()
		b.sessions = func(int) ([]Session, error) { return []Session{sess(s, "")}, nil }
		got = asker(b, h).Ask(context.Background(), member)
		if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogind}) {
			t.Errorf("session %q: %+v", s, got)
		}
	}
	// the text of what is carried is only ever from a bounded alphabet
	b, h := newBus(), newHost()
	b.actions = map[string]admincheck.Action{"org.example.é": {ID: "org.example.é", Any: admincheck.AuthAdmin, Inactive: admincheck.AuthAdmin, Active: admincheck.AuthAdmin}}
	b.check = func(Subject, string) (CheckReply, error) { return CheckReply{Authorized: true}, nil }
	got := asker(b, h).Ask(context.Background(), member)
	for _, r := range got.Reasons {
		if !utf8.ValidString(r) || strings.ContainsRune(r, 0) {
			t.Errorf("reason %q", r)
		}
	}
}

// The connection is opened under the asker's own context, not the one an Ask
// is given (which ends with that Ask), and the identity read after an Ask
// goes on working: the pass reads it again once the questions are done.
func TestConnectionOutlivesOneAsk(t *testing.T) {
	b, h := newBus(), newHost()
	var openCtx context.Context
	a := asker(b, h)
	a.Open = func(ctx context.Context) (Bus, error) { openCtx = ctx; return b, nil }
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	if got := a.Ask(ctx, member); got.Result != checker.ResultClear {
		t.Fatalf("%+v", got)
	}
	cancel()
	if openCtx == nil || openCtx.Err() != nil {
		t.Errorf("the connection was opened under the Ask's context: %v", openCtx)
	}
	if a.call != nil {
		t.Error("the Ask's context was kept")
	}
	if _, _, known := a.Identity(); !known {
		t.Error("polkitd's identity unknown after an Ask")
	}
}
