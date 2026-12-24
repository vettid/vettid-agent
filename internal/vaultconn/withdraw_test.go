package vaultconn

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
)

// TestRefusedDepositStopsWithItsCaller: a deposit the relay refuses with a
// short retry_after is tried again by the relay client; a caller that gives
// up meanwhile (a request abandoned, or past its deadline) stops it, so the
// copy never lands, even once the relay would take it.
func TestRefusedDepositStopsWithItsCaller(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
		done <- err
	}()
	time.Sleep(500 * time.Millisecond) // the first deposit refused; the client waits its retry_after
	cancel()
	e.v.SetDepositError(nil) // a retry would now land
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the caller got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the request did not end with its caller")
	}
	time.Sleep(3 * time.Second) // past the retry_after
	mu.Lock()
	n := got
	mu.Unlock()
	if n != 0 {
		t.Fatalf("%d copies landed after their caller gave up", n)
	}
}
