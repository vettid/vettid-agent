package busask

// The member's service-manager subject (AGENT-LINUX-RUNTIME §11.4): the
// hop's process, confirmed before and after the question, judged by the
// display session's kind.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

const hopPID = 950

// grantsHop grants every action to the hop's process alone: if its answers
// stand, the member is an administrator (the stock actions ask for a
// password for every kind).
func grantsHop(s Subject, _ string) (CheckReply, error) {
	return CheckReply{Authorized: s.PID == hopPID, Challenge: s.PID != hopPID}, nil
}

func managerEnv() (*fakeBus, *fakeHost, *BusAsker) {
	b, h := newBus(), newHost()
	h.hopProc = Proc{PID: hopPID, Start: 88}
	b.check = grantsHop
	a := asker(b, h)
	a.ManagerSubject = true
	return b, h, a
}

// Off unless the caller turns it on: nothing is started or asked.
func TestManagerSubjectIsOffByDefault(t *testing.T) {
	b, h := newBus(), newHost()
	h.hopProc = Proc{PID: hopPID, Start: 88}
	if got := asker(b, h).Ask(context.Background(), member); got.Result != checker.ResultClear {
		t.Fatalf("%+v", got)
	}
	if h.hopStarted != 0 || slices.Contains(names(b), "950") {
		t.Errorf("started %d, asked %v", h.hopStarted, names(b))
	}
}

// On: it is asked as a pidfd on polkit 124, by pid, start time and uid on
// 123, as the last subject, and the hop is closed.
func TestManagerSubjectIsAsked(t *testing.T) {
	for _, ver := range []string{"124", "123"} {
		b, h, a := managerEnv()
		b.version = ver
		b.check = refuseAll
		if got := a.Ask(context.Background(), member); got.Result != checker.ResultClear {
			t.Fatalf("%s: %+v", ver, got)
		}
		// the hop stays until the pass has written its result (Close)
		if !slices.Equal(names(b), []string{"900", "950"}) || h.hopStarted != 1 || h.hopClosed != 0 {
			t.Errorf("%s: asked %v, started %d, closed %d", ver, names(b), h.hopStarted, h.hopClosed)
		}
		a.Close()
		if h.hopClosed != 1 {
			t.Errorf("%s: closed %d after Close", ver, h.hopClosed)
		}
		for _, s := range b.checkSeen {
			if s.PID != hopPID {
				continue
			}
			if (ver == "124") != (s.Pidfd != nil) || s.Start != 88 || s.UID != member {
				t.Errorf("%s: subject %+v", ver, s)
			}
		}
		if h.hopBound <= 0 || h.hopBound > managerHopBound {
			t.Errorf("bound %v", h.hopBound)
		}
	}
}

// Each check of the hop's process, before and after the question: a failed
// one discards the subject (its grant does not make the member an
// administrator), gives CodeHopSubject alone, and the other subjects stand.
func TestManagerSubjectChecks(t *testing.T) {
	good := goodHopFacts(Proc{PID: hopPID, Start: 88})
	type c struct {
		name   string
		mut    func(*HopFacts)
		before bool // the check is made before the question too
		asked  bool // before the question: the subject is asked at all
	}
	for _, tc := range []c{
		{"a pid reused (another start time)", func(f *HopFacts) { f.Start++ }, true, false},
		{"another live process of the member (its cgroup)", func(f *HopFacts) {
			f.Cgroup = "/user.slice/user-1000.slice/user@1000.service/app.slice/other.service"
		}, true, false},
		{"no cgroup", func(f *HopFacts) { f.Cgroup = "" }, true, false},
		{"another user's process (its uids)", func(f *HopFacts) { f.Uids = false }, true, false},
		{"in a session", func(f *HopFacts) { f.Session = "2" }, true, false},
		{"the pidfd ended", func(f *HopFacts) { f.Ended = true }, true, false},
	} {
		for _, when := range []int{0, 1} { // the reading before, and after
			b, h, a := managerEnv()
			h.hopRead = func(n int) (HopFacts, error) {
				f := good
				if n == when {
					tc.mut(&f)
				}
				return f, nil
			}
			got := a.Ask(context.Background(), member)
			if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeHopSubject}) {
				t.Errorf("%s, reading %d: %+v", tc.name, when, got)
			}
			if asked := slices.Contains(names(b), "950"); asked != (when == 1) {
				t.Errorf("%s, reading %d: asked %v", tc.name, when, names(b))
			}
			a.Close()
			if h.hopClosed != 1 {
				t.Errorf("%s, reading %d: closed %d", tc.name, when, h.hopClosed)
			}
		}
	}
	// NoNewPrivs 1, or no such line, before the question and after it (the
	// flag can change when the program is executed: §11.4 "C7h")
	for name, mut := range map[string]func(*HopFacts){
		"NoNewPrivs 1":       func(f *HopFacts) { f.NoNewPrivs = true },
		"no NoNewPrivs line": func(f *HopFacts) { f.Known = false },
	} {
		for _, when := range []int{0, 1} {
			b, h, a := managerEnv()
			h.hopRead = func(n int) (HopFacts, error) {
				f := good
				if n == when {
					mut(&f)
				}
				return f, nil
			}
			got := a.Ask(context.Background(), member)
			if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeHopSubject}) || slices.Contains(names(b), "950") != (when == 1) {
				t.Errorf("%s, reading %d: %+v, asked %v", name, when, got, names(b))
			}
		}
	}
	// a reading that fails, before and after
	for _, when := range []int{0, 1} {
		_, h, a := managerEnv()
		h.hopRead = func(n int) (HopFacts, error) {
			if n == when {
				return HopFacts{}, errors.New("not the process meant")
			}
			return good, nil
		}
		got := a.Ask(context.Background(), member)
		if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeHopSubject}) {
			t.Errorf("an unreadable process, reading %d: %+v", when, got)
		}
	}
}

// With every check passed, the grant stands: the subject is really judged.
func TestManagerSubjectIsJudged(t *testing.T) {
	_, _, a := managerEnv()
	got := a.Ask(context.Background(), member)
	if got.Result != checker.ResultAdmin || len(got.Reasons) == 0 {
		t.Errorf("%+v", got)
	}
}

// A failure of the subject, the hop's own or not, gives its code alone (with
// the hop's when it has one), and the other subjects' answers stand.
func TestManagerSubjectFailureLeavesTheOthers(t *testing.T) {
	b, h, a := managerEnv()
	h.hopErr = &HopError{Code: checker.CodeHopPid}
	// the no-session waiter's grant stands even with the manager subject lost
	b.check = func(s Subject, _ string) (CheckReply, error) { return CheckReply{Authorized: s.PID == 900}, nil }
	got := a.Ask(context.Background(), member)
	if got.Result != checker.ResultAdmin {
		t.Errorf("%+v", got)
	}
	// and with nothing granted, the result is not checked, with the codes
	// of the subject alone: its own and the hop's
	for name, c := range map[string]struct {
		err  error
		want []string
	}{
		"a hop code":    {&HopError{Code: checker.CodeHopTime}, []string{checker.CodeHopSubject, checker.CodeHopTime}},
		"no hop code":   {errors.New("x"), []string{checker.CodeHopSubject}},
		"a wrapped hop": {errors.Join(errors.New("x"), &HopError{Code: checker.CodeHop}), []string{checker.CodeHopSubject, checker.CodeHop}},
	} {
		b, h, a := managerEnv()
		b.check = refuseAll
		h.hopErr = c.err
		got := a.Ask(context.Background(), member)
		if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, c.want) || len(b.checkSeen) != len(stockActions) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// No manager (the first state read says it is inactive, or not loaded): the
// subject is absent, which is no failure, and the others are judged as
// before.
func TestManagerSubjectAbsent(t *testing.T) {
	for name, st := range map[string]ManagerState{"inactive": {Loaded: true, Active: "inactive"}, "not loaded": {}} {
		b, h, a := managerEnv()
		h.mgrRead = func(int) (ManagerState, error) { return st, nil }
		b.check = refuseAll
		got := a.Ask(context.Background(), member)
		if got.Result != checker.ResultClear || len(got.NotChecked) != 0 || !slices.Equal(names(b), []string{"900"}) || h.hopStarted != 0 {
			t.Errorf("%s: %+v, asked %v", name, got, names(b))
		}
		b, h, a = managerEnv()
		h.mgrRead = func(int) (ManagerState, error) { return st, nil }
		b.check = func(s Subject, _ string) (CheckReply, error) { return CheckReply{Authorized: s.PID == 900}, nil }
		if got := a.Ask(context.Background(), member); got.Result != checker.ResultAdmin {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A manager that the first read says is active is asked; a hop that then
// finds none is "could not check", never "not asked": a clear answer becomes
// not checked with the subject's code, and an admin answer stays admin.
func TestManagerAskedThenAbsentIsNotChecked(t *testing.T) {
	b, h, a := managerEnv()
	h.hopErr = ErrNoManager
	b.check = refuseAll
	got := a.Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeHopSubject}) || h.hopStarted != 1 {
		t.Errorf("%+v, started %d", got, h.hopStarted)
	}
	b, h, a = managerEnv()
	h.hopErr = ErrNoManager
	b.check = func(s Subject, _ string) (CheckReply, error) { return CheckReply{Authorized: s.PID == 900}, nil }
	if got := a.Ask(context.Background(), member); got.Result != checker.ResultAdmin {
		t.Errorf("admin: %+v", got)
	}
	// what the start left before it found the manager gone is ended at Close
	b, h, a = managerEnv()
	h.hopErr = ErrNoManager
	h.hopErrLeaves = true
	b.check = refuseAll
	if got := a.Ask(context.Background(), member); !slices.Equal(got.NotChecked, []string{checker.CodeHopSubject}) || h.hopClosed != 0 {
		t.Errorf("left: %+v, closed %d before Close", got, h.hopClosed)
	}
	a.Close()
	if h.hopClosed != 1 {
		t.Errorf("left: closed %d after Close", h.hopClosed)
	}
}

// The display session changing during the question asks the whole attempt
// again, as a change of the sessions does: an ordinary repeat among the
// three attempts, and after the third the pass is not checked with
// checker:logind_changed (AGENT-LINUX-RUNTIME §11.4 "One polkit question for
// each kind of subject", point 4), not with hop_subject.
func TestManagerDisplayChangedDuringTheQuestion(t *testing.T) {
	// changes once: the second attempt is stable and its grant stands
	b, h, a := managerEnv()
	b.display = func(n int) (string, error) { return [...]string{"", "c9", "c9", "c9"}[min(n, 3)], nil }
	got := a.Ask(context.Background(), member)
	// the first round's hop is ended when the second starts; the second's at Close
	if got.Result != checker.ResultAdmin || h.hopStarted != 2 || h.hopClosed != 1 {
		t.Errorf("once: %+v, started %d, closed %d", got, h.hopStarted, h.hopClosed)
	}
	a.Close()
	if h.hopClosed != 2 {
		t.Errorf("once: closed %d after Close", h.hopClosed)
	}
	// changes twice, stable in the third attempt: asked again, counted among
	// the three, and the third stands
	b, h, a = managerEnv()
	b.check = refuseAll
	b.display = func(n int) (string, error) { return [...]string{"", "c8", "c8", "c9", "c9", "c9"}[min(n, 5)], nil }
	got = a.Ask(context.Background(), member)
	if got.Result != checker.ResultClear || h.hopStarted != 3 {
		t.Errorf("twice: %+v, started %d", got, h.hopStarted)
	}
	// changes in each of the three attempts: not checked, logind_changed
	b, h, a = managerEnv()
	b.check = refuseAll
	b.display = func(n int) (string, error) { return fmt.Sprintf("d%d", n), nil }
	got = a.Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogindChanged}) || h.hopStarted != 3 {
		t.Errorf("three: %+v, started %d", got, h.hopStarted)
	}
	// and the others' grants stand
	b, h, a = managerEnv()
	b.display = func(n int) (string, error) { return [...]string{"", "c8", "c8", "c9"}[min(n, 3)], nil }
	b.check = func(s Subject, _ string) (CheckReply, error) { return CheckReply{Authorized: s.PID == 900}, nil }
	if got := a.Ask(context.Background(), member); got.Result != checker.ResultAdmin {
		t.Errorf("others: %+v", got)
	}
	// a display session that can't be read, before or after: a logind
	// property, so the pass's code (§11.4 "One polkit question for each kind
	// of subject", point 5)
	for _, when := range []int{0, 1} {
		b, _, a := managerEnv()
		b.display = func(n int) (string, error) {
			if n == when {
				return "", ErrBadReply
			}
			return "", nil
		}
		got := a.Ask(context.Background(), member)
		if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogind}) {
			t.Errorf("unreadable display, read %d: %+v", when, got)
		}
	}
	// the retry is for this Ask alone
	b, h, a = managerEnv()
	b.display = func(n int) (string, error) { return [...]string{"", "c8", "c8", "c8"}[min(n, 3)], nil }
	a.Ask(context.Background(), member)
	b.displayCall = 0
	got = a.Ask(context.Background(), member)
	if got.Result != checker.ResultAdmin {
		t.Errorf("the second Ask: %+v", got)
	}
}

// Judged by the display session's kind, or allow_any when signed in
// nowhere.
func TestManagerSubjectKind(t *testing.T) {
	acts := map[string]admincheck.Action{
		// yes for the active session's kind, an administrator's for the others
		"org.example.x": {ID: "org.example.x", Any: admincheck.AuthAdmin, Inactive: admincheck.AuthAdmin, Active: admincheck.Yes},
	}
	run := func(sessions []Session, display string) checker.Answer {
		b, h, a := managerEnv()
		b.actions = acts
		b.sessions = func(int) ([]Session, error) { return sessions, nil }
		b.userActive = true
		b.display = func(int) (string, error) { return display, nil }
		h.procs = map[string]Proc{"2": {PID: 611, Start: 1}}
		b.check = func(s Subject, _ string) (CheckReply, error) { return CheckReply{Authorized: s.PID == hopPID}, nil }
		return a.Ask(context.Background(), member)
	}
	// signed in nowhere: allow_any, and the grant is a refusal
	if got := run(nil, ""); got.Result != checker.ResultAdmin {
		t.Errorf("nowhere: %+v", got)
	}
	// the display session is local and active: allow_active is yes, so the
	// grant is expected
	if got := run([]Session{sess("2", "seat0")}, "2"); got.Result != checker.ResultClear {
		t.Errorf("the display session is active: %+v", got)
	}
	// the display session is not local: allow_any
	if got := run([]Session{sess("2", "")}, "2"); got.Result != checker.ResultAdmin {
		t.Errorf("the display session is remote: %+v", got)
	}
	// no display with sessions, and a display not among the sessions, are
	// either: refused if any of the kinds would refuse
	if got := run([]Session{sess("2", "seat0")}, ""); got.Result != checker.ResultAdmin {
		t.Errorf("no display with a session: %+v", got)
	}
	if got := run([]Session{sess("2", "seat0")}, "9"); got.Result != checker.ResultAdmin {
		t.Errorf("a display that is not a session: %+v", got)
	}
}

func TestDisplayKind(t *testing.T) {
	two := []session{{ID: "2", Kind: admincheck.Active}, {ID: "c1", Kind: admincheck.NoSession}}
	for _, c := range []struct {
		disp string
		in   []session
		want admincheck.Kind
	}{
		{"", nil, admincheck.NoSession},
		{"2", two, admincheck.Active},
		{"c1", two, admincheck.NoSession},
		{"", two, admincheck.Either},
		{"7", two, admincheck.Either},
		{"7", nil, admincheck.Either},
	} {
		if got := displayKind(c.disp, c.in); got != c.want {
			t.Errorf("%q in %v: %v, want %v", c.disp, c.in, got, c.want)
		}
	}
}

// The hop is closed on every path, and the subject's pidfd is the hop's
// own, not one the asker opens.
func TestManagerHopIsClosedOnEveryPath(t *testing.T) {
	b, h, a := managerEnv()
	b.actionsErr = errors.New("x") // fails before the hop is made
	a.Ask(context.Background(), member)
	if h.hopStarted != 0 {
		t.Errorf("started %d", h.hopStarted)
	}
	b, h, a = managerEnv()
	b.sessions = func(n int) ([]Session, error) {
		if n >= 1 {
			return nil, errors.New("logind went away")
		}
		return nil, nil
	}
	got := a.Ask(context.Background(), member)
	a.Close()
	if got.Result != checker.ResultNotChecked || h.hopStarted != 1 || h.hopClosed != 1 {
		t.Errorf("%+v, started %d, closed %d", got, h.hopStarted, h.hopClosed)
	}
	if slices.Contains(h.pidfdFor, hopPID) {
		t.Error("the asker opened a second pidfd for the hop's process")
	}
}

// The confirmations are made in each round: a repeated round (the display
// session changed) starts a new hop and reads its process twice again, and
// the confirmations of the second round stand alone.
func TestManagerConfirmationsInEachRound(t *testing.T) {
	good := goodHopFacts(Proc{PID: hopPID, Start: 88})
	b, h, a := managerEnv()
	b.display = func(n int) (string, error) { return [...]string{"", "c9", "c9", "c9"}[min(n, 3)], nil }
	if got := a.Ask(context.Background(), member); got.Result != checker.ResultAdmin {
		t.Fatalf("%+v", got)
	}
	if h.hopStarted != 2 || h.hopReads != 4 {
		t.Errorf("hops %d, readings %d: two rounds read before and after each", h.hopStarted, h.hopReads)
	}
	a.Close()
	// a difference only in the second round's last reading
	b, h, a = managerEnv()
	b.display = func(n int) (string, error) { return [...]string{"", "c9", "c9", "c9"}[min(n, 3)], nil }
	h.hopRead = func(n int) (HopFacts, error) {
		f := good
		if n == 3 {
			f.Start++
		}
		return f, nil
	}
	got := a.Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeHopSubject}) {
		t.Errorf("%+v", got)
	}
	a.Close()
}

// The member's manager is read at the pass's start and after its last
// question, once each however many rounds there are, whether or not the
// subject is asked; nothing is read with the subject off.
func TestManagerStateReadTwice(t *testing.T) {
	b, h, a := managerEnv()
	b.display = func(n int) (string, error) { return [...]string{"", "c9", "c9", "c9"}[min(n, 3)], nil }
	a.Ask(context.Background(), member)
	if h.mgrReads != 2 {
		t.Errorf("%d readings in two rounds", h.mgrReads)
	}
	a.Close()
	h.mgrReads = 0
	h.mgrRead = func(int) (ManagerState, error) { return ManagerState{Loaded: true, Active: "inactive"}, nil }
	_, h2, a2 := managerEnv()
	h2.mgrRead = h.mgrRead
	a2.Ask(context.Background(), member)
	if h2.mgrReads != 2 {
		t.Errorf("%d readings with no manager", h2.mgrReads)
	}
	off := asker(newBus(), h)
	off.Ask(context.Background(), member)
	if h.mgrReads != 0 {
		t.Errorf("read with the subject off: %d", h.mgrReads)
	}
}

// The manager that does not run is not asked and is no failure; one in any
// other state than active is not checked, with nothing started; a state that
// can't be read is not checked.
func TestManagerStateDecidesWhetherItIsAsked(t *testing.T) {
	type c struct {
		name    string
		st      ManagerState
		err     error
		started int
		code    bool // hop_subject
	}
	for _, tc := range []c{
		{"no such unit", ManagerState{}, nil, 0, false},
		{"inactive", ManagerState{Loaded: true, Active: "inactive"}, nil, 0, false},
		{"failed", ManagerState{Loaded: true, Active: "failed"}, nil, 0, false},
		{"active", ManagerState{Loaded: true, Active: "active", MainPID: 700}, nil, 1, false},
		{"reloading", ManagerState{Loaded: true, Active: "reloading", MainPID: 700}, nil, 0, true},
		{"activating", ManagerState{Loaded: true, Active: "activating", MainPID: 700}, nil, 0, true},
		{"deactivating", ManagerState{Loaded: true, Active: "deactivating", MainPID: 700}, nil, 0, true},
		{"an unknown state", ManagerState{Loaded: true, Active: "wat"}, nil, 0, true},
		{"an empty state", ManagerState{Loaded: true}, nil, 0, true},
		{"unreadable", ManagerState{}, errors.New("bus"), 0, true},
	} {
		b, h, a := managerEnv()
		b.check = refuseAll
		h.mgrRead = func(int) (ManagerState, error) { return tc.st, tc.err }
		got := a.Ask(context.Background(), member)
		if h.hopStarted != tc.started {
			t.Errorf("%s: %d hops started", tc.name, h.hopStarted)
		}
		if tc.code {
			if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeHopSubject}) {
				t.Errorf("%s: %+v", tc.name, got)
			}
			if len(b.checkSeen) == 0 {
				t.Errorf("%s: the other subjects were not asked", tc.name)
			}
		} else if got.Result != checker.ResultClear {
			t.Errorf("%s: %+v", tc.name, got)
		}
		a.Close()
		// an administrator's answer stays one
		b, h, a = managerEnv()
		b.check = func(s Subject, _ string) (CheckReply, error) { return CheckReply{Authorized: s.PID == 900}, nil }
		h.mgrRead = func(int) (ManagerState, error) { return tc.st, tc.err }
		if got := a.Ask(context.Background(), member); got.Result != checker.ResultAdmin {
			t.Errorf("%s: with a grant: %+v", tc.name, got)
		}
		a.Close()
	}
}

// A difference between the two readings of the manager is not checked, whether
// or not the subject was asked; no difference leaves the answer alone.
func TestManagerStateChangedDuringThePass(t *testing.T) {
	act := ManagerState{Loaded: true, Active: "active", MainPID: 700}
	for name, c := range map[string]struct{ first, second ManagerState }{
		"a restart (the main pid)": {act, ManagerState{Loaded: true, Active: "active", MainPID: 701}},
		"stopped":                  {act, ManagerState{Loaded: true, Active: "inactive"}},
		"stopped and gone":         {act, ManagerState{}},
		"deactivating":             {act, ManagerState{Loaded: true, Active: "deactivating", MainPID: 700}},
		"started, not asked":       {ManagerState{Loaded: true, Active: "inactive"}, act},
		"loaded, not asked":        {ManagerState{}, act},
		"failed then inactive":     {ManagerState{Loaded: true, Active: "failed"}, ManagerState{Loaded: true, Active: "inactive"}},
	} {
		b, h, a := managerEnv()
		b.check = refuseAll
		h.mgrRead = func(n int) (ManagerState, error) { return [...]ManagerState{c.first, c.second}[min(n, 1)], nil }
		got := a.Ask(context.Background(), member)
		if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeHopSubject}) {
			t.Errorf("%s: %+v", name, got)
		}
		a.Close()
	}
	// the second reading fails
	b, h, a := managerEnv()
	b.check = refuseAll
	h.mgrRead = func(n int) (ManagerState, error) {
		if n == 1 {
			return ManagerState{}, errors.New("bus")
		}
		return act, nil
	}
	if got := a.Ask(context.Background(), member); got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeHopSubject}) {
		t.Errorf("an unreadable second reading: %+v", got)
	}
	a.Close()
	// no difference: clear; a difference with a grant: still admin; and the
	// code is added once to another not-checked answer
	b, h, a = managerEnv()
	b.check = func(s Subject, _ string) (CheckReply, error) { return CheckReply{Authorized: s.PID == 900}, nil }
	h.mgrRead = func(n int) (ManagerState, error) {
		return [...]ManagerState{act, {Loaded: true, Active: "active", MainPID: 9}}[min(n, 1)], nil
	}
	if got := a.Ask(context.Background(), member); got.Result != checker.ResultAdmin {
		t.Errorf("a grant and a change: %+v", got)
	}
	a.Close()
	b, h, a = managerEnv()
	b.check = func(Subject, string) (CheckReply, error) { return CheckReply{}, errors.New("polkit") }
	h.hopErr = &HopError{Code: checker.CodeHopTime}
	h.mgrRead = func(n int) (ManagerState, error) {
		return [...]ManagerState{act, {Loaded: true, Active: "active", MainPID: 9}}[min(n, 1)], nil
	}
	got := a.Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked {
		t.Errorf("%+v", got)
	}
	count := 0
	for _, code := range got.NotChecked {
		if code == checker.CodeHopSubject {
			count++
		}
	}
	if count != 1 {
		t.Errorf("hop_subject %d times: %v", count, got.NotChecked)
	}
	a.Close()
}

// MainPID is part of the comparison of the two readings: a manager that was
// restarted looks unchanged in its state alone.
func TestManagerMainPIDIsCompared(t *testing.T) {
	b, h, a := managerEnv()
	b.check = refuseAll
	h.mgrRead = func(n int) (ManagerState, error) {
		return ManagerState{Loaded: true, Active: "active", MainPID: uint32(700 + n)}, nil
	}
	got := a.Ask(context.Background(), member)
	if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeHopSubject}) {
		t.Errorf("%+v", got)
	}
	a.Close()
}

// The second reading that fails is "could not check", above all after a first
// reading of "no such unit" (not asked): a manager that cannot be read at the
// end has not been shown to be absent.
func TestManagerSecondStateReadFails(t *testing.T) {
	for name, first := range map[string]ManagerState{
		"no unit first":  {},
		"inactive first": {Loaded: true, Active: "inactive"},
		"active first":   {Loaded: true, Active: "active", MainPID: 700},
	} {
		b, h, a := managerEnv()
		b.check = refuseAll
		h.mgrRead = func(n int) (ManagerState, error) {
			if n == 0 {
				return first, nil
			}
			return ManagerState{}, errors.New("bus")
		}
		got := a.Ask(context.Background(), member)
		if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeHopSubject}) {
			t.Errorf("%s: %+v", name, got)
		}
		a.Close()
	}
}

// pastCtx is a context whose deadline has passed and whose timer has not yet
// ended it: the budget is used up, but no call has noticed.
type pastCtx struct{ context.Context }

func (pastCtx) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }

// No budget left for the hop: the subject is "could not check" with its code
// and the time code, and nothing is started.
func TestManagerNoBudgetLeft(t *testing.T) {
	b, h, a := managerEnv()
	b.check = refuseAll
	got := a.Ask(pastCtx{context.Background()}, member)
	if got.Result != checker.ResultNotChecked || h.hopStarted != 0 ||
		!slices.Contains(got.NotChecked, checker.CodeHopSubject) || !slices.Contains(got.NotChecked, checker.CodeHopTime) {
		t.Errorf("%+v, started %d", got, h.hopStarted)
	}
	a.Close()
}
