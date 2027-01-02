package vaultconn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
)

// heldCall is a call held after a failed deposit that may have been
// taken, as sendCall leaves it: in pending and unanswered, failed at
// failedAt with err.
func heldCall(c *Conn, ctx context.Context, id string, failedAt time.Time, err error) *call {
	cl := &call{id: id, typ: "test.req", ctx: ctx, done: make(chan result, 1), unsure: true, failedAt: failedAt}
	cl.setFailed(err)
	c.pending[id] = cl
	c.unanswered = append(c.unanswered, cl)
	return cl
}

// startDeposits waits for the deposits a connector makes at its start,
// so that the next deposit is the test's own: vault.status, and the
// pairing's device.features deposited again (the same inner id). The
// pairing deposits it, but its removal from the client's outbox is saved
// only with the next save, so the connector's first Poll deposits it
// again. A test that uses this ends at its 10 s if the client stops
// sending that copy again.
func startDeposits(t *testing.T, e *env) {
	t.Helper()
	eventually(t, "vault.status and the pairing's device.features again at start", func() bool {
		r := e.v.Received()
		return count(r, "vault.status") >= 1 && count(r, "device.features") >= 2
	})
}

func bareConn() *Conn {
	return &Conn{o: Options{Now: time.Now}, log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), pending: map[string]*call{}}
}

// TestHeldCallsCallerLeft: a held call whose caller stopped waiting ends
// at the next turn, whatever the Poll and the time held, and leaves
// pending and unanswered; one whose caller still waits is kept.
func TestHeldCallsCallerLeft(t *testing.T) {
	c := bareConn()
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	left := heldCall(c, gone, "left", time.Now(), ErrUnanswered)
	kept := heldCall(c, context.Background(), "kept", time.Now(), ErrUnanswered)
	c.endHeld(false, false)
	select {
	case r := <-left.done:
		if !errors.Is(r.err, ErrUnanswered) || !VaultMayHave(r.err) {
			t.Fatalf("the left call ended with %v, want its failed send's error, marked", r.err)
		}
	default:
		t.Fatal("a held call whose caller left was kept")
	}
	if _, ok := c.pending["left"]; ok || len(c.unanswered) != 1 || c.unanswered[0] != kept {
		t.Fatalf("pending %v, unanswered %d: want only the kept call", c.pending, len(c.unanswered))
	}
	if kept.ended {
		t.Fatal("a held call whose caller waits ended")
	}
}

// TestHeldCallLeavesPendingAtOnce: a held call that ends leaves pending
// at once, not at the next dispatch; an entry of pending under the same
// inner id that is another call (a newer copy) stays.
func TestHeldCallLeavesPendingAtOnce(t *testing.T) {
	c := bareConn()
	old := time.Now().Add(-failedHold - time.Second)
	a := heldCall(c, context.Background(), "a", old, ErrUnanswered)
	b := heldCall(c, context.Background(), "b", old, ErrUnanswered)
	newer := &call{id: "b", typ: "test.req", ctx: context.Background(), done: make(chan result, 1)}
	c.pending["b"] = newer
	c.endHeld(true, false)
	if !a.ended || !b.ended {
		t.Fatal("held calls past failedHold after a clean Poll did not end")
	}
	if _, ok := c.pending["a"]; ok {
		t.Fatal("an ended held call stayed in pending")
	}
	if c.pending["b"] != newer {
		t.Fatal("another call under the same inner id left pending")
	}
	if len(c.unanswered) != 0 {
		t.Fatalf("%d calls left in unanswered", len(c.unanswered))
	}
}

// TestHeldCallEndsWithTheReasonToStop: device.unlinked comes in the
// first clean Poll after a held call's failed send, once failedHold has
// passed: the call ends stopped (Run ends unlinked), not with its failed
// send's error, since the reasons to stop are judged first.
func TestHeldCallEndsWithTheReasonToStop(t *testing.T) {
	shortFailedHold(t, 0)
	e := newPaired(t)
	o := e.open(nil)
	defer o.store.Close()
	runErr := make(chan error, 1)
	ctx, stopRun := context.WithCancel(context.Background())
	defer stopRun()
	go func() { runErr <- o.conn.Run(ctx) }()
	startDeposits(t, e)
	e.v.SetLoseAnswers(1, "test.req", func() {
		// Refused at once, so the send fails now; the unlink waits in the
		// mailbox for the next Poll.
		e.v.SetDepositError(&pairtest.RelayError{Status: http.StatusForbidden, Code: "forbidden"})
		if _, err := e.v.SendEvent("device.unlinked", []byte(`{}`)); err != nil {
			t.Error(err)
		}
	})
	rctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := o.conn.Request(rctx, "test.req", json.RawMessage(`{}`))
	if !errors.Is(err, ErrStopped) || !VaultMayHave(err) {
		t.Fatalf("Request: %v, want ErrStopped, marked", err)
	}
	if err := <-runErr; !errors.Is(err, ErrUnlinked) {
		t.Fatalf("Run: %v, want ErrUnlinked", err)
	}
}

// TestOneQueuedCallPerTurnWhileHeld: while a call waits for the vault's
// answer after a failed send, the calls queued meanwhile go one per turn,
// each followed by a collect, so that sends don't put off the Poll it
// waits for.
func TestOneQueuedCallPerTurnWhileHeld(t *testing.T) {
	shortFailedHold(t, 5*time.Second)
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	startDeposits(t, e)
	held := make(chan struct{})
	e.v.SetLoseAnswers(1, "test.held", func() {
		e.v.SetDepositError(&pairtest.RelayError{Status: http.StatusForbidden, Code: "forbidden"})
		close(held)
	})
	hctx, hcancel := context.WithCancel(context.Background())
	defer hcancel()
	go func() { _, _ = o.conn.Request(hctx, "test.held", json.RawMessage(`{}`)) }()
	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("the held call's deposit never came")
	}
	// The refusal ends the held call's send; the queued ones then go.
	eventually(t, "the held send refused", func() bool { return e.v.DepositsRefused() >= 1 })
	e.v.SetDepositError(nil)
	start := len(e.v.Requests())
	var wg sync.WaitGroup
	qctx, qcancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer qcancel()
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = o.conn.Request(qctx, "test.q", json.RawMessage(`{}`))
		}()
	}
	eventually(t, "the queued calls sent", func() bool { return count(e.v.Received(), "test.q") == 3 })
	qcancel()
	wg.Wait()
	deposit := "POST /v1/mailbox/" + e.v.Mailbox()
	last := ""
	for _, r := range e.v.Requests()[start:] {
		switch {
		case r == deposit && last == deposit:
			t.Fatalf("two deposits with no collect between while a call was held: %v", e.v.Requests()[start:])
		case r == deposit || strings.HasPrefix(r, "GET /v1/mailbox"):
			last = r
		}
	}
}
