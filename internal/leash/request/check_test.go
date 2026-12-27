package request

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// TestCatalogCheckNotInTime: a check's catalog request with no answer
// within the budget is withdrawn: the call answers ErrNotInTime, never
// pending nor vault_unreachable with an id; Status does not know its id;
// a silent vault still makes the session suspect; a late answer is
// dropped.
func TestCatalogCheckNotInTime(t *testing.T) {
	t.Run("silent", func(t *testing.T) {
		e, u := silentEnv(t, nil)
		out, err := e.c.CatalogCheck(context.Background())
		if out != nil || !errors.Is(err, ErrNotInTime) {
			t.Fatalf("CatalogCheck: %+v %v", out, err)
		}
		id := sentOnce(e)
		if id == "" {
			t.Fatal("nothing was sent")
		}
		if _, err := e.c.Status(context.Background(), id); !errors.Is(err, ErrExpired) {
			t.Errorf("Status of the withdrawn request: %v", err)
		}
		if u.count() != 1 {
			t.Errorf("OnUnanswered told %d times", u.count())
		}
	})
	t.Run("alive, slow", func(t *testing.T) {
		release := make(chan struct{})
		var once sync.Once
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
			<-release
			return ok(`{"items":[]}`), nil
		}, nil)
		// After newEnv's, so it runs before Close waits for the request.
		t.Cleanup(func() { once.Do(func() { close(release) }) })
		if out, err := e.c.CatalogCheck(context.Background()); out != nil || !errors.Is(err, ErrNotInTime) {
			t.Fatalf("CatalogCheck: %+v %v", out, err)
		}
		once.Do(func() { close(release) })
		eventually(t, "the late answer dropped", func() bool {
			e.c.mu.Lock()
			defer e.c.mu.Unlock()
			return len(e.c.entries) == 0
		})
	})
	t.Run("in time", func(t *testing.T) {
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(`{"items":[]}`), nil }, nil)
		out, err := e.c.CatalogCheck(context.Background())
		if err != nil || out.Pending || out.Result == nil || out.Result.Catalog == nil {
			t.Fatalf("CatalogCheck: %+v %v", out, err)
		}
	})
}

// TestCallStartShared: requests made under WithCallStart share one
// budget from the call's start, so a check made first counts in the
// next request's wait; a start later than now is ignored.
func TestCallStartShared(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return nil, nil }, func(o *Options) { o.Wait = 400 * time.Millisecond })
	// The budget's start is read from the request itself, not from the
	// time taken, so a slow computer can't fail it.
	since := func(id string) time.Time {
		t.Helper()
		e.c.mu.Lock()
		defer e.c.mu.Unlock()
		en, ok := e.c.entries[id]
		if !ok {
			t.Fatalf("request %s not kept", id)
		}
		return en.since
	}
	begin := time.Now()
	start := begin.Add(-300 * time.Millisecond)
	out, err := e.c.Catalog(WithCallStart(context.Background(), start))
	if err != nil || !out.Pending {
		t.Fatalf("Catalog: %+v %v", out, err)
	}
	if got := since(out.RequestID); !got.Equal(start) {
		t.Errorf("the budget ran from %v, %v after the call's start", got, got.Sub(start))
	}
	begin = time.Now()
	out, err = e.c.Catalog(WithCallStart(context.Background(), begin.Add(time.Hour)))
	if err != nil || !out.Pending {
		t.Fatalf("Catalog: %+v %v", out, err)
	}
	if got := since(out.RequestID); got.Before(begin) || got.After(time.Now()) {
		t.Errorf("the budget ran from %v, not from the request (%v)", got, begin)
	}
	// A wait never ends early, however slow the computer.
	if d := time.Since(begin); d < 400*time.Millisecond {
		t.Errorf("waited %v: a later start shortened the budget", d)
	}
}

// TestCatalogCheckArrival: a check's answer is judged by when it
// arrived: one that came after the budget is not in time even if the
// call collects it then; one that came in time and is collected late
// counts.
func TestCatalogCheckArrival(t *testing.T) {
	t.Cleanup(func() { beforeCollect = nil })
	// After the budget (100 ms), and the collector waits for it.
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		time.Sleep(150 * time.Millisecond)
		return ok(`{"items":[]}`), nil
	}, nil)
	beforeCollect = func(c *Client) {
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			c.mu.Lock()
			done := false
			for _, en := range c.entries {
				done = done || en.done
			}
			c.mu.Unlock()
			if done {
				return
			}
		}
	}
	if out, err := e.c.CatalogCheck(context.Background()); out != nil || !errors.Is(err, ErrNotInTime) {
		t.Errorf("came after the budget: %+v %v", out, err)
	}
	e.c.mu.Lock()
	left := len(e.c.entries)
	e.c.mu.Unlock()
	if left != 0 {
		t.Errorf("came after the budget: %d entries kept", left)
	}
	// In time (50 ms), collected after the budget.
	e = newEnv(t, func(int, string) (*vaultconn.Response, error) {
		time.Sleep(50 * time.Millisecond)
		return ok(`{"items":[]}`), nil
	}, nil)
	beforeCollect = func(*Client) { time.Sleep(100 * time.Millisecond) }
	if out, err := e.c.CatalogCheck(context.Background()); err != nil || out == nil || out.Result == nil {
		t.Errorf("came in time: %+v %v", out, err)
	}
}

// slowLog is a log handler that takes `delay` to write the record
// named msg, as a slow disk might.
type slowLog struct {
	slog.Handler
	msg   string
	delay time.Duration
}

func (h slowLog) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.msg {
		time.Sleep(h.delay)
	}
	return h.Handler.Handle(ctx, r)
}

// TestCatalogCheckSlowLog: a check's answer that came within the budget
// is judged by when it was received, not by when it was read and logged:
// a log write that ends after the budget doesn't make it late.
func TestCatalogCheckSlowLog(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		time.Sleep(20 * time.Millisecond)
		return ok(`{"items":[]}`), nil
	}, func(o *Options) {
		o.Log = slog.New(slowLog{Handler: slog.NewTextHandler(io.Discard, nil), msg: "agent.request answered", delay: 250 * time.Millisecond})
	})
	start := time.Now()
	out, err := e.c.CatalogCheck(context.Background())
	if err != nil || out == nil || out.Result == nil {
		t.Fatalf("an answer received in time, logged after the budget: %+v %v", out, err)
	}
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Errorf("answered after %v, before the slow log write ended", d)
	}
}

// liveVault is an access.Conn with a live session that is never asked
// anything.
type liveVault struct{ a pairing.Access }

func (liveVault) Request(context.Context, string, json.RawMessage) (*vaultconn.Response, error) {
	return nil, errors.New("not asked")
}
func (v liveVault) Access() pairing.Access                     { return v.a }
func (liveVault) CompareAndSetAccess(_, _ pairing.Access) bool { return false }
func (liveVault) LastContact() time.Time                       { return time.Now() }
func (liveVault) ClockSuspect() bool                           { return false }

// TestSpentBudgetRealAccess: with the real access manager, a request made
// once an earlier request of its call spent the budget is still sent
// when the session is live, and handed back pending under its own id;
// with no session it is refused at once, without waiting.
func TestSpentBudgetRealAccess(t *testing.T) {
	for _, live := range []bool{true, false} {
		a := pairing.Access{State: pairing.AccessNone}
		if live {
			a = pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: time.Now().Add(time.Hour)}
		}
		conn := &fakeConn{answer: func(int, string) (*vaultconn.Response, error) { return nil, nil }, alive: true}
		c := New(conn, access.New(liveVault{a}, 0, nil), Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Wait: 200 * time.Millisecond, Attempt: time.Minute, Grace: 100 * time.Millisecond, Keep: time.Second, RetryPause: 10 * time.Millisecond})
		t.Cleanup(c.Close)
		begin := time.Now()
		out, err := c.Catalog(WithCallStart(context.Background(), begin.Add(-300*time.Millisecond)))
		d := time.Since(begin)
		switch {
		case live && (err != nil || out == nil || !out.Pending || out.RequestID == ""):
			t.Errorf("live session: %+v %v", out, err)
		case live:
			eventually(t, "the request sent", func() bool { return len(conn.copies()) == 1 })
		case !live && (!errors.Is(err, ErrUnreachable) || len(conn.copies()) != 0):
			t.Errorf("no session: %+v %v, %d sent", out, err, len(conn.copies()))
		}
		if d > 100*time.Millisecond {
			t.Errorf("live %v: waited %v past a spent budget", live, d)
		}
	}
}

// TestLocalUnreachable: only the connector's own vault_unreachable is
// local; the same code sent by the vault is not.
func TestLocalUnreachable(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{ErrUnreachable, true},
		{ErrStopped, true},
		{fmt.Errorf("wrapped: %w", ErrUnreachable), true},
		{fromAccess(access.ErrUnreachable), true},
		{(&Client{conn: &fakeConn{}}).unreachableIn(&entry{id: "r"}), true},
		{&Error{Code: "vault_unreachable", Text: "the vault's"}, false},
		{ErrClockWrong, false},
		{ErrDenied, false},
		{errors.New("vault_unreachable"), false},
		{nil, false},
	} {
		if got := LocalUnreachable(tc.err); got != tc.want {
			t.Errorf("LocalUnreachable(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// A check whose answer in hand, at the end of the budget, turns out to be
// a copy without the value stops waiting when it is asked again: the
// budget is over, and the next answer is not waited for.
func TestCatalogCheckWithheldInHand(t *testing.T) {
	e := newEnv(t, func(n int, _ string) (*vaultconn.Response, error) {
		if n == 1 {
			return ok(`{"items":[],"withheld":true}`), nil
		}
		time.Sleep(2 * time.Second)
		return ok(`{"items":[]}`), nil
	}, func(o *Options) {
		o.Log = slog.New(slowLog{Handler: slog.NewTextHandler(io.Discard, nil), msg: "agent.request answered without the value", delay: 250 * time.Millisecond})
	})
	start := time.Now()
	_, err := e.c.CatalogCheck(context.Background())
	if d := time.Since(start); d > time.Second {
		t.Errorf("answered after %v: it waited for the answer asked again", d)
	}
	if !errors.Is(err, ErrNotInTime) {
		t.Errorf("CatalogCheck: %v, want ErrNotInTime", err)
	}
}

// The same, when asking again first checks the session with the vault (as
// after a resume or a clock jump) and that check is slow: the check's call
// is not held by it, since the copy in hand was known to be without the
// value before the session check began.
func TestCatalogCheckWithheldSlowVerify(t *testing.T) {
	e := newEnv(t, func(n int, _ string) (*vaultconn.Response, error) {
		if n == 1 {
			return ok(`{"items":[],"withheld":true}`), nil
		}
		return ok(`{"items":[]}`), nil
	}, func(o *Options) {
		o.Log = slog.New(slowLog{Handler: slog.NewTextHandler(io.Discard, nil), msg: "agent.request answered without the value", delay: 250 * time.Millisecond})
	})
	e.acc.mu.Lock()
	e.acc.verifyDelay = 2 * time.Second
	e.acc.mu.Unlock()
	start := time.Now()
	_, err := e.c.CatalogCheck(context.Background())
	if d := time.Since(start); d > time.Second {
		t.Errorf("answered after %v: it waited for the session check of the request asked again", d)
	}
	if !errors.Is(err, ErrNotInTime) {
		t.Errorf("CatalogCheck: %v, want ErrNotInTime", err)
	}
}

// TestCatalogCheckBudgetEndsDuringVerify: the answer without the value
// comes within the budget, and the budget ends while the request asked
// again waits for its session check. The call returns then, not after
// the check and the second answer.
func TestCatalogCheckBudgetEndsDuringVerify(t *testing.T) {
	e := newEnv(t, func(n int, _ string) (*vaultconn.Response, error) {
		if n == 1 {
			return ok(`{"items":[],"withheld":true}`), nil
		}
		time.Sleep(3 * time.Second)
		return ok(`{"items":[]}`), nil
	}, func(o *Options) {
		o.Attempt = 10 * time.Second
	})
	e.acc.mu.Lock()
	e.acc.verifyDelay = time.Second
	e.acc.mu.Unlock()
	start := time.Now()
	_, err := e.c.CatalogCheck(context.Background())
	if d := time.Since(start); d > 700*time.Millisecond {
		t.Errorf("answered after %v: it waited past its budget for the request asked again", d)
	}
	if !errors.Is(err, ErrNotInTime) {
		t.Errorf("CatalogCheck: %v, want ErrNotInTime", err)
	}
}
