package vaultconn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/client"

	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
)

// TestRoundLostAnswerMarked: the relay takes a deposit and its answer is
// lost; the relay client sends it again, and by then the token is revoked
// with no newer one. The call ends as an open round marked ErrDeposited
// (VaultMayHave), not as a request never sent, and the vault got it once.
func TestRoundLostAnswerMarked(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetLoseAnswers(1, e.v.RevokeTokens)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	if !errors.Is(err, ErrRoundOpen) || !VaultMayHave(err) {
		t.Fatalf("Request: %v, want ErrRoundOpen marked ErrDeposited", err)
	}
	if n := count(e.v.Received(), "test.req"); n != 1 {
		t.Fatalf("the vault got %d copies, want 1", n)
	}
}

// TestRoundLostAnswerThenSettled: as TestRoundLostAnswerMarked, but the
// connector has run for DrainAfter already, so the Poll after the refusal
// settles the round: the call held for its once more ends refused after
// send ("may have been carried out"), not plainly refused.
func TestRoundLostAnswerThenSettled(t *testing.T) {
	e := newPaired(t)
	o := e.openOld(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.conn.Run(ctx) }()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetLoseAnswers(1, e.v.RevokeTokens)
	rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer rcancel()
	_, err := o.conn.Request(rctx, "test.req", json.RawMessage(`{}`))
	if !errors.Is(err, ErrRefusedAfterSend) {
		t.Fatalf("Request: %v, want ErrRefusedAfterSend", err)
	}
	if err := <-done; !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	o.store.Close()
}

// TestRoundOnceMoreSameInnerID: a request made without an id, whose first
// deposit was taken with its answer lost and whose next was refused,
// goes once more under a newer token with the same inner id as the copy
// the vault has (§8.2), so that the vault can tell the two apart from a
// new request.
func TestRoundOnceMoreSameInnerID(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetLoseAnswers(1, func() {
		e.v.RevokeTokens()
		if err := e.v.IssueToken(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _ = o.conn.Request(ctx, "test.req", json.RawMessage(`{}`)) }()
	eventually(t, "the copy sent once more", func() bool { return count(e.v.Received(), "test.req") >= 2 })
	var ids []string
	for i, typ := range e.v.Received() {
		if typ == "test.req" {
			ids = append(ids, e.v.ReceivedIDs()[i])
		}
	}
	if len(ids) != 2 || ids[0] == "" || ids[0] != ids[1] {
		t.Fatalf("inner ids %q: want the same id twice", ids)
	}
}

// TestRefusedStopsBeforeTheRelaysWait: the round settles in this run (its
// one more try is refused too), and the next collect is refused 429 with a
// long retry_after: Run stops refused at once, not after the relay's wait
// (3.6 s here, scaled).
func TestRefusedStopsBeforeTheRelaysWait(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.conn.Run(ctx) }()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	var mu sync.Mutex
	n := 0
	e.v.SetOnRevoked(func() {
		mu.Lock()
		defer mu.Unlock()
		n++
		switch n {
		case 1:
			if err := e.v.IssueToken(); err != nil {
				t.Error(err)
			}
			e.v.RevokeTokens()
		case 2:
			// The one more try is refused: the collect after it waits.
			e.v.SetCollectError(&pairtest.RelayError{Status: 429, Code: "rate_limited", RetryAfter: 3600})
		}
	})
	e.v.RevokeTokens()
	rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer rcancel()
	if _, err := o.conn.Request(rctx, "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRefused) {
		t.Fatalf("Request: %v, want ErrRefused", err)
	}
	t0 := time.Now()
	err := <-done
	o.store.Close()
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if took := time.Since(t0); took > 1500*time.Millisecond {
		t.Fatalf("Run stopped %v after the refusal: it waited out the relay", took)
	}
}

// TestStartedRefusedTwoWaits: started refused, two waits after failed
// collects in a row: the second would reach the drain's end, counted from
// the start with the first wait in it, so the drain ends at about 1 s,
// not after it.
func TestStartedRefusedTwoWaits(t *testing.T) {
	oldAfter := drainAfter
	drainAfter = 1800 * time.Millisecond
	t.Cleanup(func() { drainAfter = oldAfter })
	old := deviceRefused
	deviceRefused = func(*client.Device) error { return fmt.Errorf("%w: test", client.ErrRefused) }
	t.Cleanup(func() { deviceRefused = old })
	e := newPaired(t)
	e.v.CollectError = &pairtest.RelayError{Status: 503, Code: "unavailable", RetryAfter: 1000}
	o := e.open(nil)
	start := time.Now()
	if err := o.runUntilEnd(t); !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if took := time.Since(start); took > 1500*time.Millisecond {
		t.Fatalf("the drain took %v: a wait reaching the end of drainAfter (%v) did not end it", took, drainAfter)
	}
}

// TestStartedRefusedSavePauseBounded: started refused, the saves fail:
// the pause after a failed save is bounded by what is left of the drain,
// so Run stops at the drain's end, not after the pause.
func TestStartedRefusedSavePauseBounded(t *testing.T) {
	oldAfter, oldBase, oldMax := drainAfter, retryBase, retryMax
	drainAfter, retryBase, retryMax = 300*time.Millisecond, 5*time.Second, 5*time.Second
	t.Cleanup(func() { drainAfter, retryBase, retryMax = oldAfter, oldBase, oldMax })
	old := deviceRefused
	deviceRefused = func(*client.Device) error { return fmt.Errorf("%w: test", client.ErrRefused) }
	t.Cleanup(func() { deviceRefused = old })
	e := newPaired(t)
	if _, err := e.v.SendEvent("test.ping", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	fs := &failingStore{fail: true}
	o := e.open(func(s Store) Store { fs.Store = s; return fs })
	start := time.Now()
	if err := o.runUntilEnd(t); !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if fs.failures() == 0 {
		t.Fatal("no failed save")
	}
	if took := time.Since(start); took > 1500*time.Millisecond {
		t.Fatalf("Run took %v: the save pause ran past the drain", took)
	}
}

// TestRequestNotHeldByADeposit: while a deposit holds the vault client
// (here one the relay answers slowly), a Request whose caller gives up
// returns when its context ends, and as never sent.
func TestRequestNotHeldByADeposit(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	release := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	e.v.SetOnRevoked(func() { <-release })
	refused := e.v.DepositsRefused()
	e.v.RevokeTokens()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	}()
	eventually(t, "the deposit at the relay", func() bool { return e.v.DepositsRefused() > refused })
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	took := time.Since(t0)
	once.Do(func() { close(release) })
	if !errors.Is(err, context.DeadlineExceeded) || VaultMayHave(err) {
		t.Fatalf("Request: %v, want its deadline, not deposited", err)
	}
	if took > time.Second {
		t.Fatalf("Request took %v: it waited for the other deposit", took)
	}
}

// TestRequestAfterARefusedRun: after Run ended refused, a Request is
// refused, not merely stopped; and a connector started with a refusal
// stored refuses a Request at once, before Run.
func TestRequestAfterARefusedRun(t *testing.T) {
	e := newPaired(t)
	e.v.RevokeTokens()
	o := e.openOld(nil)
	if err := o.runUntilEnd(t); !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if _, err := o.conn.Request(context.Background(), "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRefused) {
		t.Fatalf("Request after the refused run: %v", err)
	}
	o2 := e.open(nil)
	defer o2.store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := o2.conn.Request(ctx, "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRefused) {
		t.Fatalf("Request with a stored refusal, before Run: %v", err)
	}
}

// TestRoundHeldCallEndsBeforeTheRelaysWait: a call held for its once more
// (§8.6 step 3), and the Poll after it finds the round still open with a
// long wait to follow (a collect refused 429): the call ends as an open
// round at once, not after the wait (3.6 s here, scaled).
func TestRoundHeldCallEndsBeforeTheRelaysWait(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	var once sync.Once
	e.v.SetOnRevoked(func() {
		once.Do(func() {
			e.v.SetCollectError(&pairtest.RelayError{Status: 429, Code: "rate_limited", RetryAfter: 3600})
		})
	})
	e.v.RevokeTokens()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	t0 := time.Now()
	_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	if !errors.Is(err, ErrRoundOpen) || VaultMayHave(err) {
		t.Fatalf("Request: %v, want ErrRoundOpen, not deposited", err)
	}
	if took := time.Since(t0); took > 1500*time.Millisecond {
		t.Fatalf("Request took %v: it waited out the relay", took)
	}
}

// TestNoSendBeforeTheTokenIsSaved: a batch carrying a new token is not
// saved (the save fails): nothing is deposited until a save works, so
// nothing goes out under a token the state file doesn't have.
func TestNoSendBeforeTheTokenIsSaved(t *testing.T) {
	e := newPaired(t)
	fs := &failingStore{}
	o := e.open(func(s Store) Store { fs.Store = s; return fs })
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	fs.mu.Lock()
	fs.fail = true
	fs.mu.Unlock()
	if err := e.v.IssueToken(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a failed save", func() bool { return fs.failures() >= 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Request while saves fail: %v", err)
	}
	if n := count(e.v.Received(), "test.req"); n != 0 {
		t.Fatalf("%d deposits while the new token wasn't saved", n)
	}
	fs.mu.Lock()
	fs.fail = false
	fs.mu.Unlock()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go func() { _, _ = o.conn.Request(ctx2, "test.req", json.RawMessage(`{}`)) }()
	eventually(t, "the request once a save worked", func() bool { return count(e.v.Received(), "test.req") == 1 })
}

// TestUnlinkedBatchNotDispatched: device.unlinked in a batch ends it for
// the application: an event in the same batch doesn't reach OnEvent.
func TestUnlinkedBatchNotDispatched(t *testing.T) {
	e := newPaired(t)
	if _, err := e.v.SendEvent("test.ping", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.v.SendEvent("device.unlinked", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	o := e.open(nil)
	if err := o.runUntilEnd(t); !errors.Is(err, ErrUnlinked) {
		t.Fatalf("Run: %v", err)
	}
	select {
	case ev := <-o.evs:
		t.Fatalf("event %s handed on from the unlinked batch", ev.Type)
	default:
	}
}

// TestStoppedWhileWaitingMarked: Run ends (its context) while a request
// it deposited waits for its answer: the request ends stopped, marked
// ErrDeposited, since the vault may have it.
func TestStoppedWhileWaitingMarked(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	errc := make(chan error, 1)
	go func() {
		_, err := o.conn.Request(context.Background(), "test.req", json.RawMessage(`{}`))
		errc <- err
	}()
	eventually(t, "the request deposited", func() bool { return count(e.v.Received(), "test.req") == 1 })
	_ = stop()
	if err := <-errc; !errors.Is(err, ErrStopped) || !VaultMayHave(err) {
		t.Fatalf("Request: %v, want ErrStopped marked ErrDeposited", err)
	}
}

// TestGivenUpMarked: a caller that stops waiting gets its context's error,
// marked ErrDeposited only if a deposit of its call was under way or
// taken: not while the call waited in the queue.
func TestGivenUpMarked(t *testing.T) {
	c := &Conn{calls: make(chan *call), stopped: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.request(ctx, "", "t", nil); !errors.Is(err, context.DeadlineExceeded) || VaultMayHave(err) {
		t.Fatalf("queued: %v", err)
	}
	go func() {
		cl := <-c.calls
		cl.startSend()
	}()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	if _, err := c.request(ctx2, "", "t", nil); !errors.Is(err, context.DeadlineExceeded) || !VaultMayHave(err) {
		t.Fatalf("deposit under way: %v", err)
	}
}

// TestMayBeTaken: which failed deposits may have been taken, by the POSTs
// written and the last answer.
func TestMayBeTaken(t *testing.T) {
	transport := errors.New("EOF")
	for _, tc := range []struct {
		name   string
		writes int
		err    error
		want   bool
	}{
		{"nothing written (sealing failed)", 0, transport, false},
		{"nothing written, held back by a round", 0, client.ErrRoundOpen, false},
		{"one write, no answer", 1, transport, true},
		{"one write, refused 403", 1, &relayclient.Error{Status: 403, Code: "forbidden"}, false},
		{"one write, 5xx", 1, &relayclient.Error{Status: 503, Code: "unavailable"}, true},
		{"one write, refused token_revoked (a round)", 1, client.ErrRoundOpen, false},
		{"one write, refused token_revoked (refused)", 1, fmt.Errorf("%w: x", client.ErrRefused), false},
		{"two writes, then refused", 2, client.ErrRoundOpen, true},
		{"three writes, then 403", 3, &relayclient.Error{Status: 403, Code: "forbidden"}, true},
	} {
		if got := mayBeTaken(tc.writes, tc.err); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
