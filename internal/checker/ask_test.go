package checker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck"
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
	actions     map[string]admincheck.Action
	actionsErr  error
	check       func(s Subject, action string) (CheckReply, error)
	listCalls   int
	classCalls  int
	pidCalls    int
	checkSeen   []Subject
	versionSeen int
	closed      bool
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
func (b *fakeBus) UserActive(context.Context, uint32) (bool, error) { return b.userActive, b.userErr }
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

type fakeWaiter struct{ p Proc }

func (w fakeWaiter) Proc() Proc { return w.p }
func (w fakeWaiter) Close()     {}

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
}

func (h *fakeHost) ProcStartTicks(int) (uint64, error) { return h.ticks, h.ticksErr }
func (h *fakeHost) PolkitInstalled() (bool, error)     { return h.installed, h.instErr }
func (h *fakeHost) SessionProcess(_ uint32, id string) (Proc, error) {
	if p, ok := h.procs[id]; ok {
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
func (h *fakeHost) OpenPidfd(p Proc) (*os.File, error) {
	h.mu.Lock()
	h.pidfdFor = append(h.pidfdFor, p.PID)
	h.mu.Unlock()
	if h.pidfdErr != nil {
		return nil, h.pidfdErr
	}
	return os.Open(os.DevNull) // any real file stands for the pidfd
}
func (h *fakeHost) StartWaiter(uint32) (Waiter, error) {
	h.started++
	if h.waiterErr != nil {
		return nil, h.waiterErr
	}
	return fakeWaiter{h.waiterProc}, nil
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
		Ctx:    context.Background(),
		Open:   func(context.Context) (Bus, error) { return b, nil },
		Host:   h,
		Member: func() (uint32, error) { return member, nil },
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
	got := asker(b, h).Ask()
	if got.Result != ResultClear || got.Polkit != "124" || len(got.Reasons) != 0 || len(got.NotChecked) != 0 {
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
		got := asker(b, h).Ask()
		if got.Result != ResultClear {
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
	if got := asker(b, h).Ask(); got.Result != ResultClear {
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
	got := asker(b, h).Ask()
	if got.Result != ResultClear {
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
	got := asker(b, h).Ask()
	if got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodeSessionProcess}) {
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
	got := asker(b, h).Ask()
	if got.Result != ResultClear {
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
	got := asker(b, h).Ask()
	if got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodeLogind}) {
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
		got := asker(b, h).Ask()
		if got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodeLogind}) {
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
		got := a.Ask()
		switch {
		case c.wantAgain && calls < 2:
			t.Errorf("%s: asked once (%d rounds): %+v", name, calls, got)
		case !c.wantAgain && calls != 1:
			t.Errorf("%s: %d rounds", name, calls)
		}
		// a changed set that then holds still is asked again and answered
		if got.Result != ResultClear {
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
	got := asker(b, h).Ask()
	if got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodeLogindChanged}) {
		t.Errorf("%+v", got)
	}
}

func TestADifferentProcessForASessionDiscards(t *testing.T) {
	b, h := newBus(), newHost()
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "")}, nil }
	h.procs = map[string]Proc{"2": {PID: 611, Start: 1}}
	h.inSession = func(Proc, string) bool { return false } // gone, or another
	got := asker(b, h).Ask()
	if got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodeLogindChanged}) {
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
		got := asker(b, h).Ask()
		if !c.ok {
			if got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodePolkitVersion}) || len(b.checkSeen) != 0 {
				t.Errorf("%q: %+v", c.version, got)
			}
			continue
		}
		if got.Result != ResultClear || got.Polkit != c.version {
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
	got := asker(b, h).Ask()
	if got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodePolkitPidfd}) {
		t.Errorf("%+v", got)
	}
	if len(b.checkSeen) != 0 {
		t.Error("a subject was asked by pid on polkit 124")
	}
	// on 123 no pidfd is made, so the same host is fine
	b.version = "123"
	if got := asker(b, h).Ask(); got.Result != ResultClear {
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
	if got := a.Ask(); got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodeBus}) {
		t.Errorf("%+v", got)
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
		{"no route", false, nil, false, false, nil, ResultClear, ""},
		{"a unit or program is there", true, nil, false, false, nil, ResultNotChecked, CodePolkitDown},
		{"activatable", false, nil, false, true, nil, ResultNotChecked, CodePolkitDown},
		{"on the bus but silent", false, nil, true, false, nil, ResultNotChecked, CodePolkitDown},
		{"a folder can't be read", false, errors.New("EACCES"), false, false, nil, ResultNotChecked, CodePolkitRoute},
		{"the bus can't say", false, nil, false, false, errors.New("x"), ResultNotChecked, CodePolkitRoute},
	} {
		b, h := newBus(), newHost()
		b.versionErr = noName
		h.installed, h.instErr, b.has, b.act, b.namesErr = c.installed, c.instErr, c.has, c.act, c.namesErr
		got := asker(b, h).Ask()
		if got.Result != c.want || (c.code != "" && !slices.Equal(got.NotChecked, []string{c.code})) || len(b.checkSeen) != 0 {
			t.Errorf("%s: %+v", c.name, got)
		}
		if got.Result == ResultClear && (got.Polkit != "" || h.started != 0 || b.listCalls != 0) {
			t.Errorf("%s: nothing is asked with no polkit route: %+v", c.name, got)
		}
	}
}

// ---- the questions and the mapping ----

func TestMapping(t *testing.T) {
	// a grant without a password of an administrator's action is admin
	b, h := newBus(), newHost()
	b.check = func(Subject, string) (CheckReply, error) { return CheckReply{Authorized: true}, nil }
	got := asker(b, h).Ask()
	if got.Result != ResultAdmin || !slices.Equal(got.Reasons, []string{"polkit_grant:org.example.admin"}) {
		t.Errorf("%+v", got)
	}
	// a kept authorization is reported, not refused
	b.check = func(_ Subject, a string) (CheckReply, error) {
		return CheckReply{Authorized: a == "org.example.admin", Temporary: true, Challenge: a != "org.example.admin"}, nil
	}
	if got := asker(b, h).Ask(); got.Result != ResultClear {
		t.Errorf("temporary: %+v", got)
	}
	// an error for an action polkit lists is not checked
	b.check = func(_ Subject, a string) (CheckReply, error) {
		if a == "org.example.admin" {
			return CheckReply{}, errors.New("x")
		}
		return CheckReply{Authorized: true}, nil
	}
	got = asker(b, h).Ask()
	if got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodePolkitCheck}) {
		t.Errorf("error: %+v", got)
	}
	// a bad reply is its own code
	b.check = func(Subject, string) (CheckReply, error) { return CheckReply{}, ErrBadReply }
	if got := asker(b, h).Ask(); !slices.Equal(got.NotChecked, []string{CodePolkitReply}) {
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
	if got := asker(b, h).Ask(); got.Result != ResultAdmin {
		t.Errorf("admin and not checked: %+v", got)
	}
}

func TestLongActionIdsKeepTheirEnd(t *testing.T) {
	id := "org.freedesktop.NetworkManager.settings.modify.system.something.long"
	b, h := newBus(), newHost()
	b.actions = map[string]admincheck.Action{id: {ID: id, Any: admincheck.AuthAdmin, Inactive: admincheck.AuthAdmin, Active: admincheck.AuthAdmin}}
	b.check = func(Subject, string) (CheckReply, error) { return CheckReply{Authorized: true}, nil }
	got := asker(b, h).Ask()
	if got.Result != ResultAdmin || len(got.Reasons) != 1 || got.Reasons[0] != "polkit_grant:"+admincheck.Name(id[len(id)-40:]) {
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
		got := asker(b, h).Ask()
		want := CodePolkitActions
		if name == "badreply" {
			want = CodePolkitReply
		}
		if got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{want}) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestConditionsUnreadable(t *testing.T) {
	b, h := newBus(), newHost()
	h.condsErr = errors.New("x")
	got := asker(b, h).Ask()
	if got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodeConditions}) {
		t.Errorf("%+v", got)
	}
}

func TestWaiterThatCannotBeMade(t *testing.T) {
	b, h := newBus(), newHost()
	h.waiterErr = errors.New("x")
	got := asker(b, h).Ask()
	if got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodeNoSessionSubj}) {
		t.Errorf("%+v", got)
	}
}

func TestKindThatTheAnswersContradict(t *testing.T) {
	// Six actions that ask for an administrator only for an active
	// session: a no-session subject that is challenged on all of them was
	// judged as active, not as the kind logind says.
	acts := map[string]admincheck.Action{}
	for i := 0; i < 6; i++ {
		id := fmt.Sprintf("org.example.a%d", i)
		acts[id] = admincheck.Action{ID: id, Any: admincheck.Yes, Inactive: admincheck.Yes, Active: admincheck.AuthAdmin}
	}
	b, h := newBus(), newHost()
	b.actions = acts
	b.sessions = func(int) ([]Session, error) { return []Session{sess("2", "seat0")}, nil }
	b.userActive = true
	h.procs = map[string]Proc{"2": {PID: 611, Start: 1}}
	b.check = func(s Subject, _ string) (CheckReply, error) {
		if s.PID == 900 {
			return CheckReply{Challenge: true}, nil // judged as active
		}
		return CheckReply{Challenge: true}, nil
	}
	got := asker(b, h).Ask()
	if got.Result != ResultNotChecked || !slices.Contains(got.NotChecked, CodePolkitKind) {
		t.Errorf("%+v", got)
	}
	// the same answers for an active session are what logind said
	b, h = newBus(), newHost()
	b.actions = acts
	b.check = func(Subject, string) (CheckReply, error) { return CheckReply{Authorized: true}, nil }
	if got := asker(b, h).Ask(); got.Result != ResultClear {
		t.Errorf("grants of actions whose default is yes: %+v", got)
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
	gate := make(chan struct{})
	close(gate)
	b.check = func(Subject, string) (CheckReply, error) {
		mu.Lock()
		cur++
		peak = max(peak, cur)
		mu.Unlock()
		<-gate
		mu.Lock()
		cur--
		mu.Unlock()
		return CheckReply{Authorized: true}, nil
	}
	if got := asker(b, h).Ask(); got.Result != ResultClear {
		t.Fatalf("%+v", got)
	}
	if peak > 8 || len(b.checkSeen) != 200 {
		t.Errorf("peak %d, %d calls", peak, len(b.checkSeen))
	}
}

func TestBudgetEndsTheQuestions(t *testing.T) {
	b, h := newBus(), newHost()
	ctx, cancel := context.WithCancel(context.Background())
	b.check = func(Subject, string) (CheckReply, error) { cancel(); return CheckReply{}, ctx.Err() }
	a := asker(b, h)
	a.Ctx = ctx
	got := a.Ask()
	if got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodeBudget}) {
		t.Errorf("%+v", got)
	}
}

func TestMemberUnknown(t *testing.T) {
	a := asker(newBus(), newHost())
	a.Member = func() (uint32, error) { return 0, errors.New("x") }
	if got := a.Ask(); !slices.Equal(got.NotChecked, []string{CodeNoMember}) {
		t.Errorf("%+v", got)
	}
}

func TestCloseClosesTheBus(t *testing.T) {
	b := newBus()
	a := asker(b, newHost())
	a.Ask()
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
