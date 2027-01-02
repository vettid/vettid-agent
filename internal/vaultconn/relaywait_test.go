package vaultconn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"

	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
)

// deposits counts the deposits to the vault's mailbox the fake relay has
// served or refused.
func deposits(v *pairtest.Vault) int {
	n := 0
	for _, r := range v.Requests() {
		if strings.HasPrefix(r, "POST /v1/mailbox/") {
			n++
		}
	}
	return n
}

// refusedForAnHour starts Run, waits for a first contact, then has the
// relay refuse collects 429 with retry_after 3600 (3.6 s scaled) and
// waits until Run is in that wait.
func refusedForAnHour(t *testing.T) (*env, *opened) {
	t.Helper()
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	t.Cleanup(func() { _ = stop() })
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	e.v.SetCollectError(&pairtest.RelayError{Status: 429, Code: "rate_limited", RetryAfter: 3600})
	n := collects(e.v)
	eventually(t, "a collect refused 429", func() bool { return collects(e.v) > n })
	time.Sleep(100 * time.Millisecond) // into the wait
	return e, o
}

// TestACallDuringTheRelaysWaitIsAnsweredAtOnce: while Run waits out a
// collect the relay refused with a long retry_after, a request is
// answered at once with a *RelayWait naming the wait left, not held to
// the wait's end (nor to its own deadline), and nothing is deposited.
func TestACallDuringTheRelaysWaitIsAnsweredAtOnce(t *testing.T) {
	e, o := refusedForAnHour(t)
	before := deposits(e.v)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	_, err := o.conn.Request(ctx, "vault.status", json.RawMessage(`{}`))
	took := time.Since(start)
	var w *RelayWait
	if !errors.As(err, &w) {
		t.Fatalf("Request during the wait: %v (after %v), want a *RelayWait", err, took)
	}
	if took > 500*time.Millisecond {
		t.Fatalf("answered after %v, not at once", took)
	}
	if w.Type != "vault.status" || w.Wait <= 0 || w.Wait > 3600*time.Second/pollScale {
		t.Fatalf("RelayWait %+v: want type vault.status and a wait within the scaled 3.6 s", w)
	}
	if d := w.Until.Sub(start); d < w.Wait-time.Second || d > w.Wait+time.Second {
		t.Fatalf("Until %v is not about Wait (%v) from now", w.Until, w.Wait)
	}
	if !strings.Contains(err.Error(), "wait until") || !strings.Contains(err.Error(), "rate_limited") {
		t.Fatalf("text %q names neither the wait nor the relay's code", err)
	}
	if got := deposits(e.v); got != before {
		t.Fatalf("%d deposits for a request refused during the wait", got-before)
	}
}

// TestTheRelaysWaitTakesCallsUntilItEnds: each request during the wait
// is answered, and once the wait is over (the relay collects again) a
// request is sent as usual.
func TestTheRelaysWaitTakesCallsUntilItEnds(t *testing.T) {
	e, o := refusedForAnHour(t)
	for i := range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := o.conn.Request(ctx, "vault.status", json.RawMessage(`{}`))
		cancel()
		var w *RelayWait
		if !errors.As(err, &w) {
			t.Fatalf("request %d: %v", i+1, err)
		}
	}
	e.v.SetCollectError(nil)
	n := collects(e.v)
	eventually(t, "a collect after the wait", func() bool { return collects(e.v) > n })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if r, err := o.conn.Request(ctx, "vault.status", json.RawMessage(`{}`)); err != nil || !r.OK {
		t.Fatalf("after the wait: %v %+v", err, r)
	}
}

// TestTheClientsOwnBackoffTakesNoCalls: a wait after a failed collect
// with no retry_after (the vault client's backoff) answers no call: a
// request made during it is deposited after it, as before.
func TestTheClientsOwnBackoffTakesNoCalls(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	e.v.SetCollectError(&pairtest.RelayError{Status: 503, Code: "unavailable"})
	n := collects(e.v)
	eventually(t, "a collect refused 503", func() bool { return collects(e.v) > n })
	before := deposits(e.v)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := o.conn.Request(ctx, "vault.status", json.RawMessage(`{}`))
		done <- err
	}()
	// The relay client's own retries of the 503 inside the collect take
	// a few seconds; the request waits for them, then is deposited.
	eventually(t, "the request deposited", func() bool { return deposits(e.v) > before })
	select {
	case err := <-done:
		t.Fatalf("a request during the client's own backoff ended before its answer: %v", err)
	default:
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("after cancel: %v", err)
	}
}

// TestADepositRefusedWithRetryAfterIsARelayWait: a request whose deposit
// the relay refuses 429 with a retry_after ends with a *RelayWait of that
// wait (at most an hour); one refused without a retry_after ends with the
// plain send error. A 503 may have been taken, so its call is held for
// the vault's answer first (failedHold, shortened here), and its wait is
// what is left of it then.
func TestADepositRefusedWithRetryAfterIsARelayWait(t *testing.T) {
	shortFailedHold(t, 200*time.Millisecond)
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	for _, c := range []struct {
		re   *pairtest.RelayError
		want time.Duration
	}{
		{&pairtest.RelayError{Status: 429, Code: "rate_limited", RetryAfter: 120}, 2 * time.Minute},
		{&pairtest.RelayError{Status: 503, Code: "unavailable", RetryAfter: 1_000_000}, time.Hour},
		{&pairtest.RelayError{Status: 503, Code: "unavailable"}, 0},
	} {
		e.v.SetDepositError(c.re)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		start := time.Now()
		_, err := o.conn.Request(ctx, "leash.grant.list", json.RawMessage(`{}`))
		cancel()
		var w *RelayWait
		switch {
		case c.want == 0 && errors.As(err, &w):
			t.Errorf("%+v: a RelayWait %v without a retry_after", c.re, err)
		case c.want == 0 && (err == nil || !strings.Contains(err.Error(), "could not send leash.grant.list")):
			t.Errorf("%+v: %v", c.re, err)
		case c.want > 0 && !errors.As(err, &w):
			t.Errorf("%+v: %v, want a *RelayWait", c.re, err)
		case c.want > 0 && (w.Wait > c.want || w.Wait < c.want-2*time.Second || w.Type != "leash.grant.list" || w.Until.Sub(start) < c.want-time.Second || w.Until.Sub(start) > c.want+time.Second):
			t.Errorf("%+v: %+v, want a wait of %v", c.re, w, c.want)
		}
	}
}

// TestRefuseCall: a call taken during the relay's wait whose caller gave
// up gets its context's error, one after this agent was refused gets
// ErrRefused, and any other a *RelayWait of its type with the wait left
// by the connector's clock.
func TestRefuseCall(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	c := &Conn{o: Options{Now: func() time.Time { return now }}, log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))}
	c.relayWait = &RelayWait{Until: now.Add(40 * time.Second), Code: "relay HTTP 429 rate_limited"}
	call := func(ctx context.Context) error {
		cl := &call{typ: "agent.request", ctx: ctx, done: make(chan result, 1)}
		c.refuseCall(cl)
		return (<-cl.done).err
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if err := call(gone); !errors.Is(err, context.Canceled) {
		t.Errorf("a caller gone: %v", err)
	}
	err := call(context.Background())
	var w *RelayWait
	if !errors.As(err, &w) || w.Type != "agent.request" || w.Wait != 40*time.Second || !w.Until.Equal(now.Add(40*time.Second)) {
		t.Errorf("waiting: %v", err)
	}
	if c.relayWait.Type != "" {
		t.Error("the call's type was written into the shared wait")
	}
	now = now.Add(time.Minute)
	if err := call(context.Background()); !errors.As(err, &w) || w.Wait != 0 {
		t.Errorf("past Until: %v, want a wait of 0", err)
	}
	c.refused = true
	if err := call(context.Background()); !errors.Is(err, ErrRefused) {
		t.Errorf("refused: %v", err)
	}
	if want := "could not send agent.request to the vault: the relay asked this computer to wait until 2026-12-18T12:00:40Z (relay HTTP 429 rate_limited)"; (&RelayWait{Type: "agent.request", Until: time.Date(2026, 12, 18, 12, 0, 40, 0, time.UTC), Code: "relay HTTP 429 rate_limited"}).Error() != want {
		t.Errorf("text: want %q", want)
	}
}

// TestCallsHeldInTheWaitsLastCallHold: within the last callHold of the
// relay's wait a request is not refused but held, and deposited once the
// wait ends. Here callHold is 3 s of the scaled 3.6 s.
func TestCallsHeldInTheWaitsLastCallHold(t *testing.T) {
	old := callHold
	callHold = 3 * time.Second
	t.Cleanup(func() { callHold = old })
	e, o := refusedForAnHour(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_, err := o.conn.Request(ctx, "vault.status", json.RawMessage(`{}`))
	cancel()
	var w *RelayWait
	if !errors.As(err, &w) {
		t.Fatalf("in the wait's first 0.6 s: %v, want a *RelayWait", err)
	}
	time.Sleep(time.Second) // into the last callHold
	before := deposits(e.v)
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := o.conn.Request(ctx, "vault.status", json.RawMessage(`{}`))
		done <- err
	}()
	eventually(t, "the held request deposited", func() bool { return deposits(e.v) > before })
	if took := time.Since(start); took < time.Second {
		t.Errorf("deposited %v after it was made, before the wait's end (about 2.5 s left)", took)
	}
	select {
	case err := <-done:
		t.Fatalf("the held request ended: %v", err)
	default:
	}
	cancel()
	<-done
}

// TestAShortRelayWaitRefusesNone: a relay wait no longer than callHold
// (here 20 s, the wait 3.6 s) refuses no request: one made during it is
// held, so it ends only with its own context; and the wait stays the
// relay's, not callHold: the collect is asked again after it.
func TestAShortRelayWaitRefusesNone(t *testing.T) {
	old := callHold
	callHold = 20 * time.Second
	t.Cleanup(func() { callHold = old })
	e, o := refusedForAnHour(t)
	n := collects(e.v)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := o.conn.Request(ctx, "vault.status", json.RawMessage(`{}`)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("during a wait within callHold: %v, want it held until its deadline", err)
	}
	eventually(t, "the collect asked again after the 3.6 s wait, not callHold's 20 s", func() bool { return collects(e.v) > n })
}

// TestAJoinedPollErrorStillRefuses: a poll error that joins an error
// without a retry_after before the relay's long one (a failed save and a
// refused collect) still makes the wait refuse calls.
func TestAJoinedPollErrorStillRefuses(t *testing.T) {
	now := time.Now()
	c := &Conn{o: Options{Now: func() time.Time { return now }}, log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), calls: make(chan *call)}
	perr := errors.Join(errors.New("state not saved"), &relayclient.Error{Status: 400, Code: "bad_request"},
		&relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 3600})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.waitCollect(ctx, time.Hour, perr)
	}()
	cl := &call{typ: "vault.status", ctx: context.Background(), done: make(chan result, 1)}
	defer func() { cancel(); <-done }()
	select {
	case c.calls <- cl:
	case <-time.After(5 * time.Second):
		t.Fatal("the wait took no call")
	}
	var r result
	select {
	case r = <-cl.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the call taken during the wait was not answered")
	}
	var w *RelayWait
	if !errors.As(r.err, &w) || w.Wait != time.Hour {
		t.Fatalf("a call during the wait of a joined error: %v", r.err)
	}
}

// TestHeldCallsGoFirst: calls the wait held go out before the queue, in
// their order, each answered (one whose caller left, one past its
// deadline, then the queued one, to a refused agent), none left held.
func TestHeldCallsGoFirst(t *testing.T) {
	c := &Conn{log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), calls: make(chan *call, 1), refused: true}
	answers := make(chan result, 3)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	late, cancelLate := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelLate()
	c.held = []*call{{typ: "a", ctx: gone, done: answers}, {typ: "b", ctx: late, done: answers}}
	c.calls <- &call{typ: "q", ctx: context.Background(), done: answers}
	c.takeCalls(context.Background())
	for i, want := range []error{context.Canceled, context.DeadlineExceeded, ErrRefused} {
		select {
		case r := <-answers:
			if !errors.Is(r.err, want) {
				t.Fatalf("answer %d: %v, want %v (held first, in order, then the queue)", i+1, r.err, want)
			}
		default:
			t.Fatalf("answer %d missing", i+1)
		}
	}
	if len(c.held) != 0 {
		t.Fatalf("held left: %d", len(c.held))
	}
}

// slowRefusal is a log handler that blocks for its delay on each refusal
// line, so the wait's loop is still busy refusing a call when its timer
// fires: what comes next is decided at the boundary.
type slowRefusal struct {
	slog.Handler
	delay time.Duration
}

func (h slowRefusal) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "not sent: the relay asked to wait" {
		time.Sleep(h.delay)
	}
	return h.Handler.Handle(ctx, r)
}

// boundaryRun runs one relay wait of d (callHold 200 ms of it) through
// waitCollect: a first call refused (its line held 160 ms, past the
// timer at 100 ms) and a second one queued behind it. It returns how long
// the wait took and whether the second call was answered during it.
func boundaryRun(t *testing.T, d time.Duration) (took time.Duration, secondAnswered bool) {
	t.Helper()
	c := &Conn{o: Options{Now: time.Now}, calls: make(chan *call),
		log: slog.New(slowRefusal{slog.NewTextHandler(&bytes.Buffer{}, nil), 160 * time.Millisecond})}
	perr := &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 3600}
	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		c.waitCollect(context.Background(), d, perr)
	}()
	first := &call{typ: "a", ctx: context.Background(), done: make(chan result, 1)}
	second := &call{typ: "b", ctx: context.Background(), done: make(chan result, 1)}
	c.calls <- first
	go func() {
		select {
		case c.calls <- second:
		case <-done:
		}
	}()
	<-done
	took = time.Since(start)
	if r := <-first.done; r.err == nil {
		t.Fatal("the first call was not refused")
	}
	select {
	case <-second.done:
		secondAnswered = true
	default:
	}
	return took, secondAnswered
}

// TestACallAtTheWaitsBoundaryIsHeld: a call taken once the refusing
// part of the wait is over (callHold or less left: here the loop takes it
// when its timer has fired too) is held for after the wait, never
// refused. The loop picks between the timer and the call at random, so
// it is run 20 times: a refusal at the boundary shows in about half.
func TestACallAtTheWaitsBoundaryIsHeld(t *testing.T) {
	old := callHold
	callHold = 200 * time.Millisecond
	t.Cleanup(func() { callHold = old })
	for i := range 20 {
		if _, answered := boundaryRun(t, 300*time.Millisecond); answered {
			t.Fatalf("run %d: a call taken with callHold or less left was refused", i+1)
		}
	}
}

// TestTheWaitEndsOnTime: once the refusing part is over (here late, the
// loop busy refusing past its timer), the wait pauses to its own end,
// not for a fresh callHold: 300 ms, not 160 + 200.
func TestTheWaitEndsOnTime(t *testing.T) {
	old := callHold
	callHold = 200 * time.Millisecond
	t.Cleanup(func() { callHold = old })
	for i := range 3 {
		if took, _ := boundaryRun(t, 300*time.Millisecond); took > 345*time.Millisecond {
			t.Fatalf("run %d: the 300 ms wait took %v", i+1, took)
		}
	}
}
