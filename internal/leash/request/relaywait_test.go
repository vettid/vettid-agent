package request

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// relayWait is the connection's answer to a copy not sent because the
// relay asked this computer to wait d.
func relayWait(d time.Duration) error {
	return &vaultconn.RelayWait{Type: "agent.request", Until: time.Now().Add(d), Wait: d, Code: "relay HTTP 429 rate_limited"}
}

// TestARelayWaitWithinTheDeadlineIsWaited: a copy not sent because the
// relay asked to wait (150 ms here, longer than RetryPause's 10 ms) is
// sent again after that wait, not after RetryPause, when the wait ends
// within the attempt's deadline (1 s here); the request then gets its
// answer.
func TestARelayWaitWithinTheDeadlineIsWaited(t *testing.T) {
	const wait = 150 * time.Millisecond
	var mu sync.Mutex
	var at []time.Time
	e := newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		if n == 1 {
			return nil, relayWait(wait)
		}
		return ok(itemBody), nil
	}, func(o *Options) { o.Attempt = time.Second })
	out, err := e.c.Get(context.Background(), itemID, nil)
	var re *Error
	switch {
	case err == nil && out.Result != nil:
		out.Result.Wipe()
	case err == nil && out.Pending || errors.As(err, &re) && re.RequestID != "":
		// The tool call's 100 ms passed during the wait: the request goes
		// on.
		id := pendingID(out)
		if re != nil {
			id = re.RequestID
		}
		out, err = status(t, e, id)
		if err != nil || out.Result == nil {
			t.Fatalf("Status: %+v, %v", out, err)
		}
		out.Result.Wipe()
	default:
		t.Fatalf("Get: %+v, %v", out, err)
	}
	c := e.conn.copies()
	if len(c) != 2 || c[0].id != c[1].id {
		t.Fatalf("copies: %+v", c)
	}
	mu.Lock()
	defer mu.Unlock()
	if gap := at[1].Sub(at[0]); gap < wait {
		t.Fatalf("sent again %v after a relay wait of %v", gap, wait)
	}
}

// TestARelayWaitPastTheDeadlineEndsTheRequest: a relay wait that would
// pass the attempt's deadline ends the request at once with the final
// vault_unreachable (clock_wrong while the clock is suspect), not after
// the wait, nor after resending it every RetryPause; one copy only.
func TestARelayWaitPastTheDeadlineEndsTheRequest(t *testing.T) {
	for _, clock := range []bool{false, true} {
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return nil, relayWait(10 * time.Minute) },
			func(o *Options) { o.Attempt = time.Second })
		e.conn.mu.Lock()
		e.conn.clockStale = clock
		e.conn.mu.Unlock()
		start := time.Now()
		_, err := e.c.Get(context.Background(), itemID, nil)
		var re *Error
		if errors.As(err, &re) && re.RequestID != "" {
			_, err = status(t, e, re.RequestID)
		}
		want := ErrUnreachable
		if clock {
			want = ErrClockWrong
		}
		if !errors.Is(err, want) || !errors.As(err, &re) || re.RequestID != "" {
			t.Fatalf("clock suspect %v: %#v, want the final %v", clock, err, want.Code)
		}
		if took := time.Since(start); took > 700*time.Millisecond {
			t.Errorf("clock suspect %v: ended after %v, not at once (the attempt is 1 s)", clock, took)
		}
		if n := len(e.conn.copies()); n != 1 {
			t.Errorf("clock suspect %v: %d copies", clock, n)
		}
	}
}

// TestARelayWaitWithinAHeldRequestsDeadline: while the vault holds the
// request for approval, the attempt's deadline is the hold's exp plus
// Grace, so a relay wait longer than Attempt (300 ms) but within that is
// waited, and the copy sent again after it.
func TestARelayWaitWithinAHeldRequestsDeadline(t *testing.T) {
	const wait = 500 * time.Millisecond
	var mu sync.Mutex
	var at []time.Time
	held, proceed := make(chan string, 1), make(chan struct{})
	e := newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		if n == 1 {
			held <- id
			<-proceed
			return nil, relayWait(wait)
		}
		return ok(itemBody), nil
	}, nil)
	done := make(chan string, 1)
	go func() {
		out, err := e.c.Get(context.Background(), itemID, nil)
		var re *Error
		switch {
		case errors.As(err, &re):
			done <- re.RequestID
		case err == nil:
			done <- pendingID(out)
		default:
			done <- ""
		}
	}()
	wire := <-held
	waiting(e, wire, time.Now().Add(2*time.Second))
	close(proceed)
	id := <-done
	if id == "" {
		t.Fatal("the tool call named no request in flight")
	}
	out, err := status(t, e, id)
	if err != nil || out.Result == nil {
		t.Fatalf("Status: %+v, %v", out, err)
	}
	out.Result.Wipe()
	mu.Lock()
	defer mu.Unlock()
	if len(at) != 2 {
		t.Fatalf("%d copies, want 2", len(at))
	}
	if gap := at[1].Sub(at[0]); gap < wait {
		t.Fatalf("sent again %v after a relay wait of %v", gap, wait)
	}
}

// pendingID is a pending outcome's request id ("" for any other).
func pendingID(out *Outcome) string {
	if out == nil || !out.Pending {
		return ""
	}
	return out.RequestID
}

// TestTheLastCopyNotSentEndsAtOnce: when every copy is refused with a
// relay wait that fits its deadline, the request ends right after the
// last one, without a pause that nothing follows, and the vault's
// silence since a copy it never got does not make the session suspect
// (no OnUnanswered).
func TestTheLastCopyNotSentEndsAtOnce(t *testing.T) {
	const wait = 100 * time.Millisecond
	var mu sync.Mutex
	var at []time.Time
	unanswered := make(chan time.Time, 4)
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		return nil, relayWait(wait)
	}, func(o *Options) {
		// The tool call outlasts the request, so only the request's end
		// could call OnUnanswered (a tool call ending on a silent vault
		// does, on its own).
		o.Attempt, o.Wait = time.Second, 3*time.Second
		o.OnUnanswered = func(t time.Time) { unanswered <- t }
	})
	e.conn.mu.Lock()
	e.conn.alive = false // silent: OnUnanswered would fire for a copy sent
	e.conn.mu.Unlock()
	_, err := e.c.Get(context.Background(), itemID, nil)
	var re *Error
	if errors.As(err, &re) && re.RequestID != "" {
		_, err = status(t, e, re.RequestID)
	}
	end := time.Now()
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("final: %#v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(at) != Retransmissions+1 {
		t.Fatalf("%d copies, want %d", len(at), Retransmissions+1)
	}
	if after := end.Sub(at[len(at)-1]); after >= wait {
		t.Errorf("ended %v after the last copy: it paused the relay's wait (%v) for nothing", after, wait)
	}
	select {
	case <-unanswered:
		t.Error("OnUnanswered for copies the vault never got")
	default:
	}
}

// TestNotSentAgainOnceAbandoned: a tool call that ends without the
// request's id while the request pauses for the relay's wait ends it:
// no copy is sent after the pause.
func TestNotSentAgainOnceAbandoned(t *testing.T) {
	const wait = 300 * time.Millisecond
	e := newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		if n == 1 {
			return nil, relayWait(wait)
		}
		return ok(itemBody), nil
	}, func(o *Options) { o.Attempt = time.Second; o.Wait = time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := e.c.Get(ctx, itemID, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get: %v", err)
	}
	time.Sleep(wait + 300*time.Millisecond)
	if n := len(e.conn.copies()); n != 1 {
		t.Fatalf("%d copies after the tool call was abandoned during the pause", n)
	}
}

// TestUnansweredFromTheLastCopyGiven: a copy the vault was given and did
// not answer, then copies the relay kept back: the request ends at the
// last one, and the vault's silence since the copy it was given makes the
// session suspect (OnUnanswered with that copy's time).
func TestUnansweredFromTheLastCopyGiven(t *testing.T) {
	var mu sync.Mutex
	var at []time.Time
	unanswered := make(chan time.Time, 4)
	e := newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		if n == 1 {
			return nil, nil // given to the vault; no answer
		}
		return nil, relayWait(20 * time.Millisecond)
	}, func(o *Options) {
		o.Attempt, o.Wait = 300*time.Millisecond, 3*time.Second
		o.OnUnanswered = func(t time.Time) { unanswered <- t }
	})
	e.conn.mu.Lock()
	e.conn.alive = false
	e.conn.mu.Unlock()
	if _, err := e.c.Get(context.Background(), itemID, nil); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("Get: %#v", err)
	}
	mu.Lock()
	first, n := at[0], len(at)
	mu.Unlock()
	if n != Retransmissions+1 {
		t.Fatalf("%d copies", n)
	}
	select {
	case got := <-unanswered:
		if d := got.Sub(first); d < -50*time.Millisecond || d > 50*time.Millisecond {
			t.Fatalf("OnUnanswered(%v), want the first copy's time %v", got, first)
		}
	default:
		t.Fatal("no OnUnanswered: the vault was given a copy and stayed silent")
	}
	select {
	case <-unanswered:
		t.Fatal("OnUnanswered twice")
	default:
	}
}
