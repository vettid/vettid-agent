//go:build linux

package busask

import (
	"context"
	"errors"
	"github.com/vettid/vettid-agent/internal/checker"
	"slices"
	"sync"
	"testing"
	"time"
)

// The pass with the real asker over a fake bus: polkitd's identity from the
// bus and /proc feeds §5.2's rule (a) and step 5.

func askEnv(t *testing.T) (*env, *fakeBus, *fakeHost, *BusAsker) {
	t.Helper()
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	b, h := newBus(), newHost()
	a := asker(b, h)
	e.cfg.Asker, e.cfg.Polkit = a, a
	return e, b, h, a
}

func TestPassWithTheBusAskerAnswersClear(t *testing.T) {
	e, b, h, _ := askEnv(t)
	h.ticks = 5000 // started long before first_seen: rule (b) waits 2 s
	id := e.request()
	checker.Run(e.cfg)
	r, ok := e.result(id)
	if !ok || !isClear(r) || r.Polkit != "124" {
		t.Errorf("%+v", r)
	}
	if e.clock.slept() != checker.Settle {
		t.Errorf("an old polkitd: waited %d", e.clock.slept())
	}
	if !b.closed {
		t.Error("the bus connection outlived the pass")
	}
}

// Rule (a), with the start from /proc in ticks of 10 ms: polkitd started
// after first_seen loads at once; one that started before waits.
func TestPolkitStartFromTheBus(t *testing.T) {
	e, _, h, _ := askEnv(t)
	h.ticks = uint64(e.clock.ns/TickNS) + 1
	id := e.request()
	checker.Run(e.cfg)
	if r, ok := e.result(id); !ok || !isClear(r) || e.clock.slept() != 0 {
		t.Errorf("(a): %+v slept %v", r, e.clock.sleeps)
	}
	// started in the same tick as first_seen, or before: not strictly after
	e2, _, h2, _ := askEnv(t)
	h2.ticks = uint64(e2.clock.ns / TickNS)
	e2.request()
	checker.Run(e2.cfg)
	if e2.clock.slept() != checker.Settle {
		t.Errorf("a start at first_seen: waited %d", e2.clock.slept())
	}
}

// §5.2 step 5: a restart of polkitd during the pass (another pid) discards
// the answers, which are asked again.
func TestPolkitRestartedDuringThePass(t *testing.T) {
	e, b, h, _ := askEnv(t)
	h.ticks = 5000
	e.settle()
	e.cfg.Asker, e.cfg.Polkit = nil, nil
	a := asker(b, h)
	e.cfg.Asker, e.cfg.Polkit = a, a
	// each Identity reads the owner twice: 500 before the questions, 501
	// after, and 501 from then on
	b.pids, b.pidCalls = []uint32{500, 500, 501}, 0
	id := e.request()
	checker.Run(e.cfg)
	if r, ok := e.result(id); !ok || !isClear(r) {
		t.Errorf("%+v", r)
	}
	if b.listCalls < 4 {
		t.Errorf("the questions were asked once: %d reads of the sessions", b.listCalls)
	}
}

// The same restart with no time left in the budget is not checked.
func TestPolkitRestartedPastTheBudget(t *testing.T) {
	e, b, h, _ := askEnv(t)
	h.ticks = 5000
	e.settle()
	a := asker(b, h)
	e.cfg.Asker, e.cfg.Polkit = a, a
	b.pids, b.pidCalls = []uint32{500, 500, 501}, 0
	a.Between = func() { e.clock.ns += e.cfg.Budget } // the questions took it all
	if e.cfg.Budget == 0 {
		e.cfg.Budget = checker.DefaultBudget
	}
	id := e.request()
	checker.Run(e.cfg)
	r, ok := e.result(id)
	if !ok || !slices.Equal(r.NotChecked, []string{checker.CodeChanged}) {
		t.Errorf("%+v", r)
	}
}

func TestPolkitdStoppedIsNotChecked(t *testing.T) {
	e, b, h, _ := askEnv(t)
	b.versionErr = errors.New("ServiceUnknown")
	b.pidErr = ErrNoOwner
	h.installed = true // its unit is there, it is just not running
	id := e.request()
	checker.Run(e.cfg)
	r, ok := e.result(id)
	if !ok || r.Result != checker.ResultNotChecked || !slices.Equal(r.NotChecked, []string{checker.CodePolkitDown}) {
		t.Errorf("%+v", r)
	}
}

func TestNoPolkitRouteIsClear(t *testing.T) {
	e, b, _, _ := askEnv(t)
	b.versionErr = errors.New("ServiceUnknown")
	b.pidErr = ErrNoOwner
	id := e.request()
	checker.Run(e.cfg)
	r, ok := e.result(id)
	if !ok || !isClear(r) || r.Polkit != "" {
		t.Errorf("%+v", r)
	}
	if len(b.checkSeen) != 0 {
		t.Error("something was asked with no polkit")
	}
}

// A polkitd that appears during the pass makes the pass ask again: its
// identity was unknown before and is known after.
func TestPolkitAppearingDuringThePassIsAsked(t *testing.T) {
	e, b, h, _ := askEnv(t)
	h.ticks = 5000
	e.settle()
	a := asker(b, h)
	e.cfg.Asker, e.cfg.Polkit = a, a
	n := 0
	a.Between = nil
	b.versionErr = errors.New("ServiceUnknown")
	b.pidErr = ErrNoOwner
	wrap := &flipBus{fakeBus: b, flip: func() { b.versionErr, b.pidErr = nil, nil; n++ }}
	a.Open = func(context_ context.Context) (Bus, error) { return wrap, nil }
	id := e.request()
	checker.Run(e.cfg)
	r, ok := e.result(id)
	if !ok || n != 1 || !isClear(r) || r.Polkit != "124" {
		t.Errorf("flipped %d: %+v", n, r)
	}
}

type flipBus struct {
	*fakeBus
	flip func()
	done bool
}

// PolkitNames is read when polkit is absent, last before the answer: the
// route appears then.
func (f *flipBus) PolkitNames(c context.Context) (bool, bool, error) {
	if !f.done {
		f.done = true
		f.flip()
	}
	return f.fakeBus.PolkitNames(c)
}

// With polkit's route there and its identity unreadable (the owner's pid
// can't be read, though the questions themselves are answered), the pass is
// not checked, never clear; with no route at all, no identity is by design.
func TestUnreadableIdentityIsNotCheckedWithTheBusAsker(t *testing.T) {
	e, b, h, _ := askEnv(t)
	h.ticks = 5000
	b.pidErr = ErrNoOwner // BackendVersion is answered; the owner's pid is not
	id := e.request()
	checker.Run(e.cfg)
	r, ok := e.result(id)
	if !ok || r.Result != checker.ResultNotChecked || !slices.Equal(r.NotChecked, []string{checker.CodePolkitIdentity}) || r.Polkit != "124" {
		t.Errorf("%+v", r)
	}
	// a grant is still admin
	e, b, h, _ = askEnv(t)
	h.ticks = 5000
	b.pidErr = ErrNoOwner
	b.check = func(Subject, string) (CheckReply, error) { return CheckReply{Authorized: true}, nil }
	id = e.request()
	checker.Run(e.cfg)
	if r, ok := e.result(id); !ok || r.Result != checker.ResultAdmin {
		t.Errorf("%+v", r)
	}
}

// The result is written before the hop is cleaned up (AGENT-LINUX-CHECKER
// §3.2 step 5): when the hop ends, the result is already in res/ and the
// request is gone.
func TestPassWritesTheResultBeforeTheHopIsCleanedUp(t *testing.T) {
	e, b, h, a := askEnv(t)
	h.hopProc = Proc{PID: hopPID, Start: 88}
	h.ticks = 5000
	a.ManagerSubject = true
	b.check = refuseAll
	id := e.request()
	var resultThen bool
	var reqThen []string
	h.onHopClose = func() {
		_, resultThen = e.result(id)
		reqThen = e.names("req")
	}
	checker.Run(e.cfg)
	if h.hopClosed != 1 {
		t.Fatalf("hop closed %d times", h.hopClosed)
	}
	if !resultThen || len(reqThen) != 0 {
		t.Errorf("when the hop ended: result written %v, requests left %v", resultThen, reqThen)
	}
	if r, ok := e.result(id); !ok || !isClear(r) {
		t.Errorf("%+v", r)
	}
}

// A hop that failed is cleaned up after the result as well, whether its
// start failed (and left units) or its process was refused.
func TestPassWritesTheResultBeforeAFailedHopIsCleanedUp(t *testing.T) {
	for name, set := range map[string]func(h *fakeHost){
		"the start failed and left its units": func(h *fakeHost) {
			h.hopErr = &HopError{Code: checker.CodeHopTime}
			h.hopErrLeaves = true
		},
		"the process was refused": func(h *fakeHost) {
			h.hopRead = func(int) (HopFacts, error) { return HopFacts{}, errors.New("unreadable") }
		},
	} {
		e, b, h, a := askEnv(t)
		h.hopProc = Proc{PID: hopPID, Start: 88}
		h.ticks = 5000
		a.ManagerSubject = true
		b.check = refuseAll
		set(h)
		id := e.request()
		var resultThen bool
		h.onHopClose = func() { _, resultThen = e.result(id) }
		checker.Run(e.cfg)
		if h.hopClosed != 1 || !resultThen {
			t.Errorf("%s: closed %d times, result written when it was: %v", name, h.hopClosed, resultThen)
		}
		if r, ok := e.result(id); !ok || isClear(r) {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// A repeated round ends the earlier hop first, but waits for that at most the
// budget left, and Close waits for what it did not.
func TestReleaseHopIsBoundedByTheBudget(t *testing.T) {
	b, h, a := managerEnv()
	release := make(chan struct{})
	var once sync.Once
	h.onHopClose = func() { <-release }
	b.display = func(n int) (string, error) { return [...]string{"", "c9", "c9", "c9"}[min(n, 3)], nil }
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	start := time.Now()
	done := make(chan checker.Answer, 1)
	go func() { done <- a.Ask(ctx, member) }()
	select {
	case got := <-done:
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("took %v: the earlier hop's cleanup held the pass", d)
		}
		_ = got
	case <-time.After(5 * time.Second):
		t.Fatal("the pass waited for a cleanup that does not end")
	}
	closed := make(chan struct{})
	go func() { a.Close(); close(closed) }()
	select {
	case <-closed:
		t.Error("Close did not wait for the cleanup")
	case <-time.After(200 * time.Millisecond):
	}
	once.Do(func() { close(release) })
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("Close did not return after the cleanup ended")
	}
}
