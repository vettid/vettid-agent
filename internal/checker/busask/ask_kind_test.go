package busask

// One polkit question for each kind of subject (AGENT-LINUX-RUNTIME §11.4,
// points 1 to 6 and 10), with the fakes: the key read from logind and /proc,
// the representative, the answers shared and the ones still asked of every
// subject, the repeat taken for a key, and what a dropped try leaves.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

const (
	gateID   = "org.gtk.vfs.file-operations"
	helperID = "org.gtk.vfs.file-operations-helper"
)

// kenv is a member with sessions, the questions counted for each process
// and action.
type kenv struct {
	b *fakeBus
	h *fakeHost
	a *BusAsker

	mu    sync.Mutex
	asked map[int]map[string]int
	// reply decides each answer; refuseAll by default.
	reply func(pid int, action string) (CheckReply, error)
}

func pidOfSession(id string) int { n := 0; fmt.Sscanf(id, "%d", &n); return 600 + n }

// newKenv makes the member's sessions (each with a process of its own, pid
// 600 plus its id) and the user active.
func newKenv(sessions ...Session) *kenv {
	b, h := newBus(), newHost()
	k := &kenv{b: b, h: h, asked: map[int]map[string]int{}}
	b.sessions = func(int) ([]Session, error) { return sessions, nil }
	b.userActive = true
	h.procs = map[string]Proc{}
	for _, s := range sessions {
		h.procs[s.ID] = Proc{PID: pidOfSession(s.ID), Start: 1}
	}
	h.hopProc = Proc{PID: hopPID, Start: 88}
	b.check = func(s Subject, action string) (CheckReply, error) {
		k.mu.Lock()
		if k.asked[s.PID] == nil {
			k.asked[s.PID] = map[string]int{}
		}
		k.asked[s.PID][action]++
		reply := k.reply
		k.mu.Unlock()
		if reply != nil {
			return reply(s.PID, action)
		}
		return refuseAll(s, action)
	}
	k.a = asker(b, h)
	return k
}

func (k *kenv) ask(byKind bool) checker.Answer {
	return k.a.AskKinds(context.Background(), member, byKind)
}

// questions is how many CheckAuthorization calls were made.
func (k *kenv) questions() (n int) {
	for _, m := range k.asked {
		for _, c := range m {
			n += c
		}
	}
	return n
}

func (k *kenv) reset() { k.asked = map[int]map[string]int{} }

// count is how often the process was asked about the action.
func (k *kenv) count(pid int, action string) int { return k.asked[pid][action] }

// total is how many questions were asked about the process.
func (k *kenv) total(pid int) (n int) {
	for _, c := range k.asked[pid] {
		n += c
	}
	return n
}

func gateActions() map[string]admincheck.Action {
	return map[string]admincheck.Action{
		"org.example.admin": stockActions["org.example.admin"],
		"org.example.open":  stockActions["org.example.open"],
		gateID:              {ID: gateID, Any: admincheck.AuthAdmin, Inactive: admincheck.AuthAdmin, Active: admincheck.AuthAdmin},
		helperID: {ID: helperID, Any: admincheck.AuthAdmin, Inactive: admincheck.AuthAdmin, Active: admincheck.AuthAdmin,
			ExecPath: "/usr/libexec/gvfsd-admin"},
	}
}

var (
	seat0 = "seat0"
	two   = sess("2", seat0)
	three = sess("3", seat0)
	four  = sess("4", "")
)

// The count of questions: by kind asks each action once for each kind, and
// every gate action of every subject; today's way asks each subject every
// action. The answer is the same.
func TestKindQuestionCount(t *testing.T) {
	// 2 and 3 are local and active (one kind), 4 has no seat, the user is
	// active (its own), and the no-session subject is (false, false): 4
	// subjects, 3 kinds, 4 actions of which 1 is a gate.
	k := newKenv(two, three, four)
	k.b.actions = gateActions()
	if got := k.ask(true); got.Result != checker.ResultClear {
		t.Fatalf("by kind: %+v", got)
	}
	if n, want := k.questions(), 3*4+1; n != want {
		t.Errorf("by kind: %d questions, want %d", n, want)
	}
	for _, pid := range []int{602, 604, 900} {
		if n := k.total(pid); n != 4 {
			t.Errorf("by kind: representative %d asked %d", pid, n)
		}
	}
	if n := k.total(603); n != 1 || k.count(603, gateID) != 1 {
		t.Errorf("by kind: session 3 (shares session 2's kind) asked %d: %v", n, k.asked[603])
	}
	k.reset()
	if got := k.ask(false); got.Result != checker.ResultClear {
		t.Fatalf("every subject: %+v", got)
	}
	if n, want := k.questions(), 4*4; n != want {
		t.Errorf("every subject: %d questions, want %d", n, want)
	}
	// EverySubject is today's way even where by kind is allowed
	k.reset()
	k.a.EverySubject = true
	if got := k.ask(true); got.Result != checker.ResultClear {
		t.Fatalf("EverySubject: %+v", got)
	}
	if n, want := k.questions(), 4*4; n != want {
		t.Errorf("EverySubject: %d questions, want %d", n, want)
	}
}

// Ask, with no word on the rules, is today's way.
func TestAskIsEverySubject(t *testing.T) {
	k := newKenv(two, three)
	if got := k.a.Ask(context.Background(), member); got.Result != checker.ResultClear {
		t.Fatalf("%+v", got)
	}
	if n, want := k.questions(), 3*2; n != want {
		t.Errorf("%d questions, want %d", n, want)
	}
}

// The ssh-only case (point 7): the member is signed in over ssh only (no
// seat, the user active), and a rule answers YES for an active subject. The
// ssh session and the manager subject are one kind (false, true); the
// no-session subject is its own (false, false), which the built Kind would
// have joined to the ssh session.
func TestKindSSHOnly(t *testing.T) {
	ssh := sess("2", "")
	k := newKenv(ssh)
	k.b.display = func(int) (string, error) { return "2", nil }
	active := func(pid int) bool { return pid == 602 || pid == hopPID }
	k.reply = func(pid int, action string) (CheckReply, error) {
		if action == "org.example.open" {
			return CheckReply{Authorized: true}, nil
		}
		return CheckReply{Authorized: active(pid), Challenge: !active(pid)}, nil
	}
	k.a.ManagerSubject = true
	got := k.ask(true)
	if got.Result != checker.ResultAdmin {
		t.Fatalf("by kind: %+v", got)
	}
	if k.total(602) != 2 || k.total(900) != 2 || k.total(hopPID) != 0 {
		t.Errorf("by kind: asked ssh %d, no session %d, manager %d", k.total(602), k.total(900), k.total(hopPID))
	}
	// both ways give the same answer
	k2 := newKenv(ssh)
	k2.b.display = k.b.display
	k2.reply = k.reply
	k2.a.ManagerSubject = true
	if every := k2.ask(false); every.Result != got.Result || !slices.Equal(every.Reasons, got.Reasons) {
		t.Errorf("every subject: %+v", every)
	}
	if k2.total(hopPID) != 2 {
		t.Errorf("every subject: manager asked %d", k2.total(hopPID))
	}
}

// The key is the user's State, read whatever the seats: a session with a
// seat of an only-inactive user is (true, false), its own kind, beside the
// seatless one (false, false) of the no-session subject.
func TestKindOnlyInactiveUser(t *testing.T) {
	k := newKenv(two, four)
	k.b.userActive = false
	if got := k.ask(true); got.Result != checker.ResultClear {
		t.Fatalf("%+v", got)
	}
	// 2: (true, false); 4 and the no-session subject: (false, false)
	if k.total(602) != 2 || k.total(604) != 2 || k.total(900) != 0 {
		t.Errorf("asked 2: %d, 4: %d, no session: %d", k.total(602), k.total(604), k.total(900))
	}
}

// Keys that differ once and then agree: the questions are asked again and
// the pass is clear; three times: not checked with checker:logind_changed.
func TestKindKeyChangesAreTheRepeat(t *testing.T) {
	for _, tc := range []struct {
		flips   int
		want    string
		started int
	}{{1, checker.ResultClear, 2}, {2, checker.ResultClear, 3}, {3, checker.ResultNotChecked, 3}} {
		// no seat in the list: the sessions are the same whatever the
		// user's State, so only the keys change
		k := newKenv(four)
		flips := tc.flips
		k.a.Between = func() {
			if flips > 0 {
				flips--
				k.b.userActive = !k.b.userActive
			}
		}
		got := k.ask(true)
		if got.Result != tc.want || k.h.started != tc.started {
			t.Errorf("%d flips: %+v, %d attempts", tc.flips, got, k.h.started)
		}
		if tc.want == checker.ResultNotChecked && !slices.Equal(got.NotChecked, []string{checker.CodeLogindChanged}) {
			t.Errorf("%d flips: %+v", tc.flips, got)
		}
	}
	// today's way doesn't read the keys: the same flips are not seen
	k := newKenv(four)
	flips := 3
	k.a.Between = func() {
		if flips > 0 {
			flips--
			k.b.userActive = !k.b.userActive
		}
	}
	if got := k.ask(false); got.Result != checker.ResultClear || k.h.started != 1 {
		t.Errorf("every subject: %+v, %d attempts", got, k.h.started)
	}
}

// A session id that changes (the subject's cgroup now names another
// session) is the same repeat.
func TestKindSessionIDChangeIsTheRepeat(t *testing.T) {
	k := newKenv(two, three)
	changed := 1
	k.a.Between = func() {
		if changed > 0 {
			changed--
			k.h.places = map[int]Place{602: {Session: "3"}}
		}
	}
	if got := k.ask(true); got.Result != checker.ResultClear || k.h.started != 2 {
		t.Errorf("%+v, %d attempts", got, k.h.started)
	}
}

// The display session changing is an ordinary repeat among the three, by
// kind too, and ends not checked with checker:logind_changed.
func TestKindDisplayChangeIsTheRepeat(t *testing.T) {
	for _, flips := range []int{1, 3} {
		k := newKenv(two, three)
		k.a.ManagerSubject = true
		disp, left := "2", flips
		k.b.display = func(int) (string, error) { return disp, nil }
		k.a.Between = func() {
			if left > 0 {
				left--
				disp = map[string]string{"2": "3", "3": "2"}[disp]
			}
		}
		got := k.ask(true)
		if flips == 1 && (got.Result != checker.ResultClear || k.h.hopStarted != 2) {
			t.Errorf("once: %+v, %d hops", got, k.h.hopStarted)
		}
		if flips == 3 && (got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogindChanged}) || k.h.hopStarted != 3) {
			t.Errorf("three times: %+v, %d hops", got, k.h.hopStarted)
		}
	}
}

// What a dropped try leaves (point 4), each order, by kind or not: a try is
// dropped here because the session's process is not the one found (a change
// of "a process").
func TestDroppedTryAdministrator(t *testing.T) {
	type try int
	const (
		clear try = iota
		admin
		unchecked
	)
	for _, byKind := range []bool{true, false} {
		for _, tc := range []struct {
			name     string
			tries    []try
			result   string
			codes    []string
			dropLast bool // the last try is dropped too
		}{
			{"admin then clear", []try{admin, clear}, checker.ResultNotChecked, []string{checker.CodeLogindChanged}, false},
			{"not checked then clear", []try{unchecked, clear}, checker.ResultClear, nil, false},
			{"clear then admin", []try{clear, admin}, checker.ResultAdmin, nil, false},
			{"admin then not checked", []try{admin, unchecked}, checker.ResultNotChecked, []string{checker.CodePolkitCheck}, false},
			{"admin then admin", []try{admin, admin}, checker.ResultAdmin, nil, false},
			{"admin, clear, clear", []try{admin, clear, clear}, checker.ResultNotChecked, []string{checker.CodeLogindChanged}, false},
			{"admin three times, each dropped", []try{admin, admin, admin}, checker.ResultNotChecked, []string{checker.CodeLogindChanged}, true},
		} {
			k := newKenv(two)
			n := 0
			k.reply = func(pid int, action string) (CheckReply, error) {
				switch tc.tries[min(n, len(tc.tries)-1)] {
				case admin:
					return CheckReply{Authorized: pid == 602}, nil
				case unchecked:
					return CheckReply{}, errors.New("no answer")
				}
				return refuseAll(Subject{}, action)
			}
			// every try but the last is dropped after its questions (n counts
			// the tries that reached Between)
			k.h.inSession = func(Proc, string) bool { return n >= len(tc.tries) && !tc.dropLast }
			k.a.Between = func() { n++ }
			got := k.ask(byKind)
			if got.Result != tc.result || !slices.Equal(got.NotChecked, tc.codes) {
				t.Errorf("by kind %v, %s: %+v", byKind, tc.name, got)
			}
		}
	}
}

// A policy change starts a new Ask, which keeps nothing of the last one.
func TestDroppedTryAdministratorIsForThisAskAlone(t *testing.T) {
	k := newKenv(two)
	n := 0
	k.reply = func(pid int, action string) (CheckReply, error) {
		if n == 0 {
			return CheckReply{Authorized: pid == 602}, nil
		}
		return refuseAll(Subject{}, action)
	}
	k.h.inSession = func(Proc, string) bool { return n >= 2 }
	k.a.Between = func() { n++ }
	if got := k.ask(true); got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogindChanged}) {
		t.Fatalf("first Ask: %+v", got)
	}
	n = 2
	if got := k.ask(true); got.Result != checker.ResultClear {
		t.Errorf("second Ask: %+v", got)
	}
}

// A kind whose first subject is uncertain: the representative is the first
// certain one, and the uncertain one is asked every action itself.
func TestKindFirstSubjectUncertain(t *testing.T) {
	k := newKenv(two, three, sess("5", seat0))
	k.h.placeErr = map[int]error{602: errors.New("no cgroup")}
	if got := k.ask(true); got.Result != checker.ResultClear {
		t.Fatalf("%+v", got)
	}
	// 2 is asked everything itself; 3 is the representative of (true,
	// true); 5 has 3's answers
	if k.total(602) != 2 || k.total(603) != 2 || k.total(605) != 0 || k.total(900) != 2 {
		t.Errorf("asked: %v", k.asked)
	}
}

// Each case of point 5: a subject whose key is not certain is asked itself
// and judged as Either, gives no answers to the others and takes none.
func TestKindUncertainSubjects(t *testing.T) {
	// org.example.x asks for an administrator for every kind but the
	// active: a grant to a subject judged as Active alone is nothing, and as
	// Either it is a refusal
	acts := map[string]admincheck.Action{
		"org.example.x": {ID: "org.example.x", Any: admincheck.AuthAdmin, Inactive: admincheck.AuthAdmin, Active: admincheck.Yes},
	}
	for _, tc := range []struct {
		name  string
		sub   int // the uncertain subject's pid
		setup func(k *kenv)
	}{
		{"a cgroup that can't be read", 602, func(k *kenv) { k.h.placeErr = map[int]error{602: errors.New("gone")} }},
		{"a session scope that isn't listed", 602, func(k *kenv) { k.h.places = map[int]Place{602: {Session: "9"}} }},
		{"a manager subject with no Display", hopPID, func(k *kenv) { k.b.display = func(int) (string, error) { return "", nil } }},
		{"a Display that isn't listed", hopPID, func(k *kenv) { k.b.display = func(int) (string, error) { return "9", nil } }},
		{"a user slice of another uid", hopPID, func(k *kenv) { k.h.places = map[int]Place{hopPID: {UserSlice: true, UID: member + 1}} }},
	} {
		k := newKenv(two, three)
		k.b.actions = acts
		k.b.display = func(int) (string, error) { return "2", nil }
		k.a.ManagerSubject = true
		tc.setup(k)
		k.reply = func(pid int, _ string) (CheckReply, error) { return CheckReply{Authorized: pid == tc.sub}, nil }
		got := k.ask(true)
		if got.Result != checker.ResultAdmin {
			t.Errorf("%s: %+v (its grant is not judged as Either)", tc.name, got)
		}
		if k.total(tc.sub) != 1 {
			t.Errorf("%s: the subject is asked %d, not itself", tc.name, k.total(tc.sub))
		}
		// its own grant is not given to another subject of its kind, and
		// it takes none: the others stand
		k.reply = func(pid int, _ string) (CheckReply, error) {
			return CheckReply{Authorized: pid == 602 && tc.sub != 602}, nil
		}
		k.reset()
		if got := k.ask(true); tc.sub != 602 && got.Result != checker.ResultClear {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
	// the same grant to a certain subject of the active kind is nothing
	k := newKenv(two, three)
	k.b.actions = acts
	k.reply = func(pid int, _ string) (CheckReply, error) { return CheckReply{Authorized: pid == 602}, nil }
	if got := k.ask(true); got.Result != checker.ResultClear {
		t.Errorf("a certain subject: %+v", got)
	}
}

// A logind property that can't be read is not asked around: the pass is not
// checked with checker:logind.
func TestKindLogindPropertyUnreadable(t *testing.T) {
	bad := errors.New("no reply")
	for name, setup := range map[string]func(k *kenv){
		"Seat": func(k *kenv) { k.b.seatErr = map[string]error{"2": bad} },
		"State": func(k *kenv) {
			k.b.userState = func(n int) (bool, error) {
				if n >= 2 { // readSessions reads it twice, with a seat
					return false, bad
				}
				return true, nil
			}
		},
		"Display": func(k *kenv) {
			k.a.ManagerSubject = true
			k.b.display = func(n int) (string, error) {
				if n >= 1 { // after startManager's read
					return "", bad
				}
				return "2", nil
			}
		},
	} {
		k := newKenv(two)
		setup(k)
		got := k.ask(true)
		if got.Result != checker.ResultNotChecked || !slices.Contains(got.NotChecked, checker.CodeLogind) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A session that is gone when its Seat is read, before the questions or
// after them, is the sessions changing: the attempt is repeated (three in
// all, then checker:logind_changed), and the pass doesn't end with
// checker:logind.
func TestKindSessionGoneIsTheRepeat(t *testing.T) {
	for _, tc := range []struct {
		name   string
		goneAt []int // the Seat readings (from 0) that find the session gone
		want   string
		codes  []string
	}{
		{"before the questions, once", []int{0}, checker.ResultClear, nil},
		{"after the questions, once", []int{1}, checker.ResultClear, nil},
		{"every time", []int{0, 1, 2, 3, 4, 5}, checker.ResultNotChecked, []string{checker.CodeLogindChanged}},
	} {
		k := newKenv(two)
		n := 0
		k.b.seatHook = func() error {
			defer func() { n++ }()
			if slices.Contains(tc.goneAt, n) {
				return ErrNoSuchSession
			}
			return nil
		}
		got := k.ask(true)
		if got.Result != tc.want || !slices.Equal(got.NotChecked, tc.codes) {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}

// With the answers of a rules file that the scan refuses, the pass says
// byKind false, and every subject is asked every action.
func TestKindNotAllowedAsksEverySubject(t *testing.T) {
	k := newKenv(two, three, four)
	if got := k.ask(false); got.Result != checker.ResultClear {
		t.Fatalf("%+v", got)
	}
	for _, pid := range []int{602, 603, 604, 900} {
		if k.total(pid) != 2 {
			t.Errorf("subject %d asked %d", pid, k.total(pid))
		}
	}
}

// The guard (a) of point 6: a temporary grant on a gate action held by a
// subject that isn't the representative is seen. The helper is granted to
// every subject; it is only reported while the gate action asks for an
// administrator of every subject, so a kept grant of the gate held by
// session 3 keeps the helper refused.
func TestKindGuardGateActionHeldByAnotherSubject(t *testing.T) {
	for _, byKind := range []bool{false, true} {
		k := newKenv(two, three)
		k.b.actions = gateActions()
		k.reply = func(pid int, action string) (CheckReply, error) {
			switch {
			case action == helperID:
				return CheckReply{Authorized: true}, nil
			case action == gateID && pid == 603:
				return CheckReply{Authorized: true, Temporary: true}, nil
			}
			return refuseAll(Subject{}, action)
		}
		got := k.ask(byKind)
		if got.Result != checker.ResultAdmin {
			t.Errorf("by kind %v: %+v", byKind, got)
		}
		if byKind && k.count(603, gateID) != 1 {
			t.Errorf("the gate action was not asked of session 3: %v", k.asked[603])
		}
	}
	// and with no kept grant the helper is reported, and the pass is clear
	k := newKenv(two, three)
	k.b.actions = gateActions()
	k.reply = func(_ int, action string) (CheckReply, error) {
		if action == helperID {
			return CheckReply{Authorized: true}, nil
		}
		return refuseAll(Subject{}, action)
	}
	if got := k.ask(true); got.Result != checker.ResultClear {
		t.Errorf("no kept grant: %+v", got)
	}
}

// The guard (b) of point 6: the representative holds a temporary grant on an
// action: that action is asked of every subject of the kind, and each has
// its own answer.
func TestKindGuardTemporaryOfTheRepresentative(t *testing.T) {
	k := newKenv(two, three)
	k.reply = func(pid int, action string) (CheckReply, error) {
		switch {
		case action == "org.example.admin" && pid == 602:
			return CheckReply{Authorized: true, Temporary: true}, nil // a caching window: reported
		case action == "org.example.admin" && pid == 603:
			return CheckReply{Authorized: true}, nil // a plain grant: refused
		}
		return refuseAll(Subject{}, action)
	}
	got := k.ask(true)
	if got.Result != checker.ResultAdmin {
		t.Errorf("%+v", got)
	}
	if k.count(603, "org.example.admin") != 1 || k.count(603, "org.example.open") != 0 {
		t.Errorf("session 3 asked %v", k.asked[603])
	}
}

// An action kept by a temporary authorization is asked of every subject
// while the actions that imply it are shared by kind: each subject has the
// impliers' answers, so the kept one is judged (reported here) and the pass
// is clear, not "could not check".
func TestKindKeptActionWithSharedImpliers(t *testing.T) {
	acts := gateActions()
	acts["org.example.implier"] = admincheck.Action{ID: "org.example.implier", Any: admincheck.AuthAdmin,
		Inactive: admincheck.AuthAdmin, Active: admincheck.AuthAdmin, Implies: []string{helperID}}
	k := newKenv(two, three, four)
	k.b.actions = acts
	k.reply = func(pid int, action string) (CheckReply, error) {
		if action == helperID && (pid == 602 || pid == 603) {
			return CheckReply{Authorized: true, Temporary: true}, nil
		}
		return refuseAll(Subject{}, action)
	}
	got := k.ask(true)
	if got.Result != checker.ResultClear {
		t.Fatalf("%+v", got)
	}
	if k.count(603, helperID) != 1 || k.count(603, "org.example.implier") != 0 {
		t.Errorf("session 3 asked %v", k.asked[603])
	}
	if k.count(602, "org.example.implier") != 1 {
		t.Errorf("the implier was not asked of the representative: %v", k.asked[602])
	}
}

// Answers copied from the no-session subject go with it when it is dropped
// (it moved out of the checker's cgroup), and the pass says so.
func TestKindDroppedRepresentativeTakesItsCopies(t *testing.T) {
	// the member is signed in over ssh with no process the checker finds,
	// so the no-session subject is the representative of (false, false) and
	// the manager subject (Display: the ssh session) has its answers
	ssh := sess("2", "")
	k := newKenv(ssh)
	k.h.procs = map[string]Proc{}
	k.b.userActive = false
	k.b.display = func(int) (string, error) { return "2", nil }
	k.a.ManagerSubject = true
	k.reply = func(pid int, _ string) (CheckReply, error) { return CheckReply{Authorized: pid == 900}, nil }
	moved := false
	k.h.waiterMove = &moved
	k.a.Between = func() { moved = true }
	got := k.ask(true)
	if got.Result != checker.ResultNotChecked || !slices.Contains(got.NotChecked, checker.CodeNoSessionSubj) {
		t.Errorf("%+v (the manager subject kept the dropped subject's grants)", got)
	}
	if k.total(hopPID) != 0 {
		t.Errorf("the manager subject was asked %d", k.total(hopPID))
	}
}

// Each cause that drops a try after its questions keeps the administrator it
// found (point 4): the sessions changing, the display session changing (the
// manager retry), a key changing, a session gone at the second key reading,
// and the user gone at it. An administrator in the first try and a
// clear second try end not checked, never clear.
func TestKindDropKeepsTheAdministratorForEachCause(t *testing.T) {
	for _, tc := range []struct {
		name  string
		admin int // the pid granted in the first try
		setup func(k *kenv, first func() bool)
		sess  []Session
	}{
		{"the sessions", 602, func(k *kenv, first func() bool) {
			k.a.Between = func() {
				if first() {
					k.b.sessions = func(int) ([]Session, error) { return []Session{two}, nil }
				}
			}
		}, []Session{two, three}},
		{"the display session", 602, func(k *kenv, first func() bool) {
			k.a.ManagerSubject = true
			disp := "2"
			k.b.display = func(int) (string, error) { return disp, nil }
			k.a.Between = func() {
				if first() {
					disp = "3"
				}
			}
		}, []Session{two, three}},
		{"a key", 604, func(k *kenv, first func() bool) {
			k.a.Between = func() {
				if first() {
					k.b.userActive = !k.b.userActive
				}
			}
		}, []Session{four}},
		{"a session gone at the second reading", 602, func(k *kenv, first func() bool) {
			k.a.Between = func() { first() }
			n := 0
			k.b.seatHook = func() error {
				defer func() { n++ }()
				if n == 1 {
					return ErrNoSuchSession
				}
				return nil
			}
		}, []Session{two}},
		// with no seat, only the key readings read the State: 0, then 1
		{"the user gone at the second reading", 604, func(k *kenv, first func() bool) {
			k.a.Between = func() { first() }
			k.b.userState = func(n int) (bool, error) {
				if n == 1 {
					return false, ErrNoSuchUser
				}
				return true, nil
			}
		}, []Session{four}},
	} {
		k := newKenv(tc.sess...)
		tries := 0
		first := func() bool { tries++; return tries == 1 }
		tc.setup(k, first)
		k.reply = func(pid int, action string) (CheckReply, error) {
			if tries == 0 && pid == tc.admin {
				return CheckReply{Authorized: true}, nil
			}
			return refuseAll(Subject{}, action)
		}
		got := k.ask(true)
		if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogindChanged}) {
			t.Errorf("%s: %+v", tc.name, got)
		}
		if tries != 2 {
			t.Errorf("%s: %d tries", tc.name, tries)
		}
	}
}

// Two uncertain subjects in one pass: neither represents the other, and each
// is asked every action itself.
func TestKindTwoUncertainSubjects(t *testing.T) {
	k := newKenv(two, three)
	k.h.places = map[int]Place{602: {Session: "8"}, 603: {Session: "9"}}
	k.reply = func(pid int, action string) (CheckReply, error) {
		if pid == 603 {
			return CheckReply{Authorized: true}, nil
		}
		return refuseAll(Subject{}, action)
	}
	if got := k.ask(true); got.Result != checker.ResultAdmin {
		t.Errorf("%+v (session 3's grant was not judged)", got)
	}
	if k.total(602) != 2 || k.total(603) != 2 {
		t.Errorf("asked: %v", k.asked)
	}
}

// A logind property that fails at the second key reading, and the user's
// State that can't be read at either reading, end not checked with
// checker:logind.
func TestKindSecondReadingFails(t *testing.T) {
	bad := errors.New("no reply")
	for name, setup := range map[string]func(k *kenv){
		"Seat, second reading": func(k *kenv) {
			n := 0
			k.b.seatHook = func() error {
				defer func() { n++ }()
				if n == 1 {
					return bad
				}
				return nil
			}
		},
		// with no seat, only the key readings read the State: 0, then 1
		"State, first reading": func(k *kenv) {
			k.b.userState = func(n int) (bool, error) {
				if n == 0 {
					return false, bad
				}
				return true, nil
			}
		},
		"State, second reading": func(k *kenv) {
			k.b.userState = func(n int) (bool, error) {
				if n == 1 {
					return false, bad
				}
				return true, nil
			}
		},
	} {
		sessions := []Session{four}
		if name == "Seat, second reading" {
			sessions = []Session{two}
		}
		k := newKenv(sessions...)
		setup(k)
		got := k.ask(true)
		if got.Result != checker.ResultNotChecked || !slices.Equal(got.NotChecked, []string{checker.CodeLogind}) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Two sessions on different seats are one kind (the key has whether there is
// a seat, not which).
func TestKindTwoSeatsAreOneKind(t *testing.T) {
	k := newKenv(two, sess("3", "seat1"))
	if got := k.ask(true); got.Result != checker.ResultClear {
		t.Fatalf("%+v", got)
	}
	if k.total(602) != 2 || k.total(603) != 0 {
		t.Errorf("asked: %v", k.asked)
	}
}

// A two-step implication (A implies B, B implies C; A granted, B granted
// only through A, C refused whatever its defaults) with a kept authorization on C held by a
// session that isn't its kind's representative. polkitd follows one level of
// imply, so the kept C gives nothing beyond B, which is no grant of its own:
// clear is polkitd's answer. Asking every subject reads that session's own
// kept C and, finding no granted implier of C, says administrator (the limit,
// on the side of refusing); by kind, the session has its representative's
// refusal of C, and the pass is clear. Both results are pinned.
func TestKindTwoStepImplicationDependsOnTheRepresentative(t *testing.T) {
	const units = "org.freedesktop.systemd1.manage-units" // refuses whatever its defaults
	acts := map[string]admincheck.Action{
		"org.example.a": {ID: "org.example.a", Any: admincheck.No, Inactive: admincheck.No, Active: admincheck.Yes,
			Implies: []string{"org.example.b"}},
		"org.example.b": {ID: "org.example.b", Any: admincheck.AuthAdmin, Inactive: admincheck.AuthAdmin,
			Active: admincheck.AuthAdmin, Implies: []string{units}},
		units: {ID: units, Any: admincheck.AuthAdmin, Inactive: admincheck.AuthAdmin, Active: admincheck.AuthAdminKeep},
	}
	reply := func(pid int, action string) (CheckReply, error) {
		switch {
		case (action == "org.example.a" || action == "org.example.b") && (pid == 602 || pid == 603):
			return CheckReply{Authorized: true}, nil
		case action == units && pid == 603:
			return CheckReply{Authorized: true, Temporary: true}, nil
		}
		return refuseAll(Subject{}, action)
	}
	want := map[bool]string{false: checker.ResultAdmin, true: checker.ResultClear}
	for _, byKind := range []bool{false, true} {
		k := newKenv(two, three)
		k.b.actions = acts
		k.reply = reply
		if got := k.ask(byKind); got.Result != want[byKind] {
			t.Errorf("by kind %v: %+v, want %s", byKind, got, want[byKind])
		}
	}
}

// A subject that moves from one session that isn't listed to another is a
// changed session id (its key is uncertain both times): the repeat.
func TestKindUnlistedSessionMoveIsTheRepeat(t *testing.T) {
	k := newKenv(two, three)
	k.h.places = map[int]Place{602: {Session: "8"}}
	moved := 1
	k.a.Between = func() {
		if moved > 0 {
			moved--
			k.h.places = map[int]Place{602: {Session: "9"}}
		}
	}
	if got := k.ask(true); got.Result != checker.ResultClear || k.h.started != 2 {
		t.Errorf("%+v, %d attempts", got, k.h.started)
	}
}
