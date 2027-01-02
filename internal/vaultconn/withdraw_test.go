package vaultconn

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
	"github.com/vettid/vettid-agent/internal/state"
)

// TestRefusedDepositStopsWithItsCaller: a deposit the relay refuses with a
// short retry_after is tried again by the relay client; a caller that gives
// up meanwhile (cancelled, or past its deadline) stops it, so the copy
// never lands, even once the relay would take it.
func TestRefusedDepositStopsWithItsCaller(t *testing.T) {
	for _, c := range []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
		stop bool // cancel once the first deposit is refused
		want error
	}{
		{"cancelled", func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) }, true, context.Canceled},
		{"past its deadline", func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 1500*time.Millisecond)
		}, false, context.DeadlineExceeded},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPaired(t)
			var mu sync.Mutex
			got := 0
			e.v.SetOnRequest(func(_, typ string, _ []byte) {
				if typ == "test.req" {
					mu.Lock()
					got++
					mu.Unlock()
				}
			})
			o := e.open(nil)
			stop := o.run()
			defer stop()
			eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
			e.v.SetDepositError(&pairtest.RelayError{Status: 429, Code: "rate_limited", RetryAfter: 2})
			ctx, cancel := c.ctx()
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
				done <- err
			}()
			// The first deposit refused: the client now waits its retry_after.
			eventually(t, "the first deposit refused", func() bool { return e.v.DepositsRefused() >= 1 })
			e.v.SetDepositError(nil) // a retry would now land
			// From here the relay refuses nothing, and the call is still
			// in the relay's wait: a failed send logged after this mark is
			// the withdrawn call's.
			mark := len(e.log.String())
			if c.stop {
				cancel()
			}
			select {
			case err := <-done:
				if !errors.Is(err, c.want) {
					t.Fatalf("the caller got %v, want %v", err, c.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the request did not end with its caller")
			}
			time.Sleep(3 * time.Second) // past the retry_after
			// Withdrawn, not failed: no warning, and the relay's state
			// (its clock verdict) as it was.
			if after := e.log.String()[mark:]; strings.Contains(after, "send failed") {
				t.Errorf("a withdrawn call was logged as a failed send:\n%s", after)
			}
			if o.conn.ClockSuspect() {
				t.Error("a withdrawn call changed the relay's clock verdict")
			}
			mu.Lock()
			n := got
			mu.Unlock()
			if n != 0 {
				t.Fatalf("%d copies landed after their caller gave up", n)
			}
		})
	}
}

// openHTTP is env.open with the HTTP client hc.
func (e *env) openHTTP(hc *http.Client) *opened {
	e.t.Helper()
	s, err := state.Open(e.dir)
	if err != nil {
		e.t.Fatal(err)
	}
	raw, err := s.Load(e.resolve)
	if err != nil {
		s.Close()
		e.t.Fatal(err)
	}
	rec, err := pairing.DecodeRecord(raw)
	if err != nil {
		s.Close()
		e.t.Fatal(err)
	}
	o := &opened{store: s, rec: rec, evs: make(chan Event, 100)}
	o.conn, err = New(Options{Store: s, Resolve: e.resolve, Record: rec, Out: e.out, HTTP: hc,
		Log:      slog.New(slog.NewTextHandler(e.log, nil)),
		PollWait: 10 * time.Millisecond, OnEvent: func(ev Event) { o.evs <- ev }})
	if err != nil {
		s.Close()
		e.t.Fatal(err)
	}
	return o
}

// cancelOnDeposit is a transport that, armed, cancels the caller as the
// device's deposit to the vault goes out, and notes whether the request's
// own context had ended by then (checked on the same goroutine, at once).
type cancelOnDeposit struct {
	base    http.RoundTripper
	mu      sync.Mutex
	armed   func()
	ended   []bool
	mailbox string
}

func (c *cancelOnDeposit) RoundTrip(r *http.Request) (*http.Response, error) {
	c.mu.Lock()
	cancel := c.armed
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/v1/mailbox/"+c.mailbox) && cancel != nil {
		c.armed = nil
		cancel()
		c.ended = append(c.ended, r.Context().Err() != nil)
	}
	c.mu.Unlock()
	return c.base.RoundTrip(r)
}

// TestDepositRunsUnderItsCaller: the deposit's context is the caller's own:
// a caller ended as its deposit goes out has ended that request's context
// at once, not later through another goroutine.
func TestDepositRunsUnderItsCaller(t *testing.T) {
	e := newPaired(t)
	hc := *e.v.HTTPClient()
	base := hc.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	tr := &cancelOnDeposit{base: base, mailbox: e.v.Mailbox()}
	hc.Transport = tr
	o := e.openHTTP(&hc)
	stop := o.run()
	defer stop()
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	for i := 0; i < 20; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		tr.mu.Lock()
		tr.armed = cancel
		tr.mu.Unlock()
		_, _ = o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
		cancel()
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.ended) == 0 {
		t.Fatal("no deposit went out")
	}
	for i, ended := range tr.ended {
		if !ended {
			t.Fatalf("deposit %d: the caller ended, its request's context still live", i)
		}
	}
}

// TestRunEndStopsADepositInItsRelayWait: a deposit waiting out the relay's
// retry_after for a caller still waiting ends when Run does, at once.
func TestRunEndStopsADepositInItsRelayWait(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	e.v.SetDepositError(&pairtest.RelayError{Status: 429, Code: "rate_limited", RetryAfter: 5})
	done := make(chan error, 1)
	go func() {
		_, err := o.conn.Request(context.Background(), "test.req", json.RawMessage(`{}`))
		done <- err
	}()
	eventually(t, "the first deposit refused", func() bool { return e.v.DepositsRefused() >= 1 })
	start := time.Now()
	stop()
	select {
	case <-done:
		if d := time.Since(start); d > time.Second {
			t.Fatalf("the call ended %v after Run did", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the call did not end with Run")
	}
}

// TestNothingDepositedAfterRun: calls taken once Run has ended are not
// deposited; each answers ErrStopped.
func TestNothingDepositedAfterRun(t *testing.T) {
	e := newPaired(t)
	var mu sync.Mutex
	got := 0
	e.v.SetOnRequest(func(_, typ string, _ []byte) {
		if typ == "test.req" {
			mu.Lock()
			got++
			mu.Unlock()
		}
	})
	o := e.open(nil)
	stop := o.run()
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	stop()
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	var cls []*call
	for i := 0; i < 100; i++ {
		cl := &call{typ: "test.req", body: json.RawMessage(`{}`), done: make(chan result, 1), ctx: context.Background()}
		cls = append(cls, cl)
		o.conn.held = append(o.conn.held, cl)
	}
	o.conn.takeCalls(ended)
	for i, cl := range cls {
		if r := <-cl.done; !errors.Is(r.err, ErrStopped) {
			t.Fatalf("call %d: %v, want ErrStopped", i, r.err)
		}
	}
	time.Sleep(500 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if got != 0 {
		t.Fatalf("%d calls deposited after Run ended", got)
	}
}
