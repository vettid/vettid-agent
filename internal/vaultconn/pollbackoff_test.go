package vaultconn

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/client"

	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
)

// pollScale shortens the vault client's waits after a failed poll in
// tests: its backoff (at most 30 s) to at most 30 ms, a retry_after of an
// hour to 3.6 s.
const pollScale = 1000

// defaultPollBackoff is pollBackoff as the package sets it, read before
// TestMain shortens it.
var defaultPollBackoff = pollBackoff

// The connector's wait after a failed poll is the vault client's own
// (client.PollBackoff), not a copy of it.
func TestPollBackoffIsTheClients(t *testing.T) {
	if reflect.ValueOf(defaultPollBackoff).Pointer() != reflect.ValueOf(client.PollBackoff).Pointer() {
		t.Fatal("pollBackoff is not client.PollBackoff")
	}
}

// scaledPollBackoff is client.PollBackoff, pollScale times shorter.
func scaledPollBackoff(n int, err error) time.Duration {
	return client.PollBackoff(n, err) / pollScale
}

// TestCollectWaitsTheRelaysRetryAfter: a collect the relay refuses 429
// with a retry_after longer than the relay client waits out itself (an
// hour) is not asked again until that wait has passed, not after the
// fixed pause of a failed collect. The wait is the vault client's
// PollBackoff, scaled down here: 3.6 s.
func TestCollectWaitsTheRelaysRetryAfter(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	e.v.SetCollectError(&pairtest.RelayError{Status: 429, Code: "rate_limited", RetryAfter: 3600})
	n := collects(e.v)
	eventually(t, "a collect refused 429", func() bool { return collects(e.v) > n })
	refused := collects(e.v)
	time.Sleep(time.Second) // 50 times the test's fixed pause (retryBase), well within the 3.6 s
	if got := collects(e.v); got != refused {
		t.Fatalf("%d more collects within 1 s of a 429 with retry_after 3600", got-refused)
	}
	e.v.SetCollectError(nil)
	eventually(t, "the collect asked again after the wait", func() bool { return collects(e.v) > refused })
}

// TestRefusedDrainNotHeldByRetryAfter: once the relay refused this agent,
// a collect refused 429 with a long retry_after does not hold the drain
// past drainMaxTime: Run still ends with the refused text within it,
// rather than after the wait.
func TestRefusedDrainNotHeldByRetryAfter(t *testing.T) {
	oldMax := drainMaxTime
	drainMaxTime = 300 * time.Millisecond
	t.Cleanup(func() { drainMaxTime = oldMax })
	old := deviceRefused
	deviceRefused = func(*client.Device) error { return fmt.Errorf("%w: test", client.ErrRefused) }
	t.Cleanup(func() { deviceRefused = old })
	e := newPaired(t)
	e.v.CollectError = &pairtest.RelayError{Status: 429, Code: "rate_limited", RetryAfter: 3600}
	o := e.open(nil)
	start := time.Now()
	if err := o.runUntilEnd(t); !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the drain took %v with drainMaxTime %v (the scaled retry_after is 3.6 s)", took, drainMaxTime)
	}
	if !strings.Contains(e.out.String(), TextRefused) {
		t.Error("no refused text")
	}
}
