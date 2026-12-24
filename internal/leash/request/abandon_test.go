package request

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// queueConn stands for a connection that has taken a copy but not yet
// deposited it (Run is in a long poll, or holds the copy for the relay's
// wait): like vaultconn, it deposits a copy only if the copy's context is
// still live when it gets to it, and then waits for an answer that the
// test never gives.
type queueConn struct {
	*fakeConn
	release   chan struct{} // closed: the connection gets to the queued copies
	mu        sync.Mutex
	taken     int
	deposited int
}

func (q *queueConn) RequestWithID(ctx context.Context, id, typ string, body json.RawMessage) (*vaultconn.Response, error) {
	q.mu.Lock()
	q.taken++
	q.mu.Unlock()
	<-q.release
	if err := ctx.Err(); err != nil {
		return nil, err // not deposited
	}
	q.mu.Lock()
	q.deposited++
	q.mu.Unlock()
	<-ctx.Done()
	return nil, ctx.Err()
}

func (q *queueConn) counts() (taken, deposited int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.taken, q.deposited
}

func entries(c *Client) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// TestQueuedCopyWithdrawnWhenAbandoned: a tool call that ends without the
// request's id while the connection still holds the first copy, not yet
// deposited: the copy is never deposited, no other copy is sent, and the
// request is dropped at once.
func TestQueuedCopyWithdrawnWhenAbandoned(t *testing.T) {
	q := &queueConn{fakeConn: &fakeConn{alive: true}, release: make(chan struct{})}
	acc := &fakeAccess{snap: session}
	c := New(q, acc, Options{Wait: 5 * time.Second, Attempt: 10 * time.Second, Grace: time.Second, RetryPause: 10 * time.Millisecond})
	t.Cleanup(c.Close)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		// Not eventually: t.Fatal is for the test's own goroutine.
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if n, _ := q.counts(); n == 1 {
				break
			}
		}
		cancel()
	}()
	if _, err := c.Get(ctx, itemID, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get: %v", err)
	}
	close(q.release)
	eventually(t, "the drop", func() bool { return entries(c) == 0 })
	time.Sleep(100 * time.Millisecond)
	if taken, deposited := q.counts(); taken != 1 || deposited != 0 {
		t.Fatalf("after the abandon: %d copies taken, %d deposited; want 1, 0", taken, deposited)
	}
}

// TestNoCopyAfterAbandonWhileWaiting: a tool call that ends without the
// request's id while the first copy waits for its answer: the wait ends
// at once, and no second or third copy is sent when its deadline would
// have come. The request ends without a warning about copies not sent.
func TestNoCopyAfterAbandonWhileWaiting(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		return nil, nil // no answer: waits until the copy's context ends
	}, func(o *Options) { o.Wait = 5 * time.Second; o.Attempt = 300 * time.Millisecond })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := e.c.Get(ctx, itemID, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get: %v", err)
	}
	// Dropped well before the first copy's 300 ms deadline.
	start := time.Now()
	eventually(t, "the drop", func() bool { return entries(e.c) == 0 })
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("dropped %v after the abandon; the copy's wait did not end with it", d)
	}
	time.Sleep(3 * 300 * time.Millisecond)
	if n := len(e.conn.copies()); n != 1 {
		t.Fatalf("%d copies sent; want 1", n)
	}
	notDeposited(t, e)
}

// notDeposited fails t if the log says the request was treated as a
// failed deposit (the relay kept a copy back) rather than abandoned.
func notDeposited(t *testing.T, e *env) {
	t.Helper()
	l := e.log.String()
	if strings.Contains(l, `msg="agent.request not sent"`) || strings.Contains(l, "no copy left within its deadline") {
		t.Fatalf("an abandoned request was treated as a failed deposit:\n%s", l)
	}
}

// TestNoCopyAfterAbandonWhenTheCopyFailsLate: a connection that does not
// give up its copy's wait when the tool call is abandoned, and fails the
// copy later: still no other copy is sent.
func TestNoCopyAfterAbandonWhenTheCopyFailsLate(t *testing.T) {
	e := newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		if n == 1 {
			time.Sleep(400 * time.Millisecond) // past the 300 ms deadline
			return nil, errors.New("no answer")
		}
		return ok(itemBody), nil
	}, func(o *Options) { o.Wait = 5 * time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := e.c.Get(ctx, itemID, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get: %v", err)
	}
	eventually(t, "the drop", func() bool { return entries(e.c) == 0 })
	time.Sleep(100 * time.Millisecond)
	if n := len(e.conn.copies()); n != 1 {
		t.Fatalf("%d copies sent; want 1", n)
	}
	notDeposited(t, e)
}

// TestPauseEndsWhenAbandoned: a tool call that ends without the id during
// the pause after a copy the relay kept back ends the request at once,
// not when the pause would have ended.
func TestPauseEndsWhenAbandoned(t *testing.T) {
	const wait = 2 * time.Second
	e := newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		if n == 1 {
			return nil, relayWait(wait)
		}
		return ok(itemBody), nil
	}, func(o *Options) { o.Attempt = 5 * time.Second; o.Wait = 5 * time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := e.c.Get(ctx, itemID, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get: %v", err)
	}
	start := time.Now()
	eventually(t, "the drop", func() bool { return entries(e.c) == 0 })
	if d := time.Since(start); d > wait/2 {
		t.Fatalf("dropped %v after the abandon; the pause did not end with it", d)
	}
	if n := len(e.conn.copies()); n != 1 {
		t.Fatalf("%d copies sent; want 1", n)
	}
}

// TestHandedRequestStillSentAgain: a tool call that returned the id
// (pending) leaves its request in flight: a copy with no answer by its
// deadline is sent again, and Status collects the answer.
func TestHandedRequestStillSentAgain(t *testing.T) {
	e := newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		if n == 1 {
			return nil, nil
		}
		return ok(itemBody), nil
	}, nil)
	start := time.Now()
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Pending {
		t.Fatalf("Get: %+v, %v; want pending", out, err)
	}
	got, err := status(t, e, out.RequestID)
	if err != nil || got.Result == nil {
		t.Fatalf("Status: %+v, %v", got, err)
	}
	got.Result.Wipe()
	// The second copy went at the first one's deadline (300 ms), not at
	// once: the handed request's wait was not cut short.
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Errorf("answered %v after the call: the first copy's wait was cut short", d)
	}
	notDeposited(t, e)
	cs := e.conn.copies()
	if len(cs) != 2 || cs[0].id != cs[1].id {
		t.Fatalf("copies %+v; want two under one inner id", cs)
	}
}

// TestAbandonedIsNotSilence: a request abandoned while the vault is
// silent, after a first copy the vault was given went unanswered, does
// not make the session suspect: it did not wait out its copies
// (OnUnanswered is not called).
func TestAbandonedIsNotSilence(t *testing.T) {
	const attempt = 100 * time.Millisecond
	e, u := silentEnv(t, func(o *Options) { o.Wait = 5 * time.Second; o.Attempt = attempt })
	// Abandoned during the second copy's wait.
	ctx, cancel := context.WithTimeout(context.Background(), attempt+attempt/2)
	defer cancel()
	if _, err := e.c.Get(ctx, itemID, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get: %v", err)
	}
	eventually(t, "the drop", func() bool { return entries(e.c) == 0 })
	if n := len(e.conn.copies()); n != 2 {
		t.Fatalf("%d copies sent before the abandon; want 2", n)
	}
	time.Sleep(4 * attempt) // past every copy's deadline
	if n := u.count(); n != 0 {
		t.Fatalf("OnUnanswered called %d times for an abandoned request", n)
	}
}

// TestFinishedRequestEndsItsContext: a request's own context ends once it
// is done, not only at Close: a request kept for Status holds nothing live.
func TestFinishedRequestEndsItsContext(t *testing.T) {
	release := make(chan struct{})
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		<-release
		return ok(itemBody), nil
	}, nil)
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Pending {
		t.Fatalf("Get: %+v, %v; want pending", out, err)
	}
	e.c.mu.Lock()
	en := e.c.entries[out.RequestID]
	e.c.mu.Unlock()
	if en == nil || en.ctx.Err() != nil {
		t.Fatal("the pending request has no live context")
	}
	close(release)
	eventually(t, "the request done", func() bool {
		e.c.mu.Lock()
		defer e.c.mu.Unlock()
		return en.done
	})
	if en.ctx.Err() == nil {
		t.Error("a finished request's context is still live")
	}
	if got, err := status(t, e, out.RequestID); err != nil || got.Result == nil {
		t.Fatalf("Status: %+v, %v", got, err)
	} else {
		got.Result.Wipe()
	}
}
