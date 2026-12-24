package vaultconn

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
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
			return context.WithTimeout(context.Background(), time.Second)
		}, false, context.DeadlineExceeded},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPaired(t)
			var mu sync.Mutex
			got := 0
			e.v.OnRequest = func(_, typ string, _ []byte) {
				if typ == "test.req" {
					mu.Lock()
					got++
					mu.Unlock()
				}
			}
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
			if c.stop {
				cancel()
			}
			e.v.SetDepositError(nil) // a retry would now land
			// From here the relay refuses nothing: a failed send logged
			// after this mark is the withdrawn call's.
			mark := len(e.log.String())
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
