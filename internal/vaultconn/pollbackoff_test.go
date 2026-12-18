package vaultconn

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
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
	if took := time.Since(start); took > drainMaxTime+500*time.Millisecond {
		t.Fatalf("the drain took %v with drainMaxTime %v (the scaled retry_after is 3.6 s)", took, drainMaxTime)
	}
	if !strings.Contains(e.out.String(), TextRefused) {
		t.Error("no refused text")
	}
}

// TestRunStopsDuringALongWait: a stop during the wait a relay's long
// retry_after asked for ends Run at once, not after the wait.
func TestRunStopsDuringALongWait(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	e.v.SetCollectError(&pairtest.RelayError{Status: 429, Code: "rate_limited", RetryAfter: 3600})
	n := collects(e.v)
	eventually(t, "a collect refused 429", func() bool { return collects(e.v) > n })
	start := time.Now()
	_ = stop()
	if took := time.Since(start); took > time.Second {
		t.Fatalf("Run took %v to stop during a 3.6 s wait", took)
	}
}

// TestPollBackoffCounts: the wait after a failed collect is asked for
// with the count of consecutive failed collects, from 1, starting again
// at 1 after a collect that works.
func TestPollBackoffCounts(t *testing.T) {
	var mu sync.Mutex
	var counts []int
	old := pollBackoff
	pollBackoff = func(n int, err error) time.Duration {
		mu.Lock()
		counts = append(counts, n)
		mu.Unlock()
		return 20 * time.Millisecond
	}
	t.Cleanup(func() { pollBackoff = old })
	got := func() []int {
		mu.Lock()
		defer mu.Unlock()
		return append([]int(nil), counts...)
	}
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	e.v.SetCollectError(&pairtest.RelayError{Status: 503, Code: "unavailable"})
	eventually(t, "three failed collects", func() bool { return len(got()) >= 3 })
	e.v.SetCollectError(nil)
	n := collects(e.v)
	eventually(t, "a collect that works", func() bool { return collects(e.v) > n+1 })
	before := len(got())
	e.v.SetCollectError(&pairtest.RelayError{Status: 503, Code: "unavailable"})
	eventually(t, "a failed collect again", func() bool { return len(got()) > before })
	c := got()
	for i, want := range []int{1, 2, 3} {
		if c[i] != want {
			t.Fatalf("counts %v: the %d. failure asked with %d", c, i+1, c[i])
		}
	}
	if c[before] != 1 {
		t.Fatalf("counts %v: after a collect that worked, %d, want 1", c, c[before])
	}
}

// TestRefusedDrainCountsItsElapsedTime: during the refused drain, a wait
// that would reach the end of drainMaxTime, counted from the refusal,
// ends the drain at once. Here the second wait (1 s, the scaled 1,000 s)
// would: the drain ends at about 1 s, not after it.
func TestRefusedDrainCountsItsElapsedTime(t *testing.T) {
	oldMax := drainMaxTime
	drainMaxTime = 1800 * time.Millisecond
	t.Cleanup(func() { drainMaxTime = oldMax })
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
		t.Fatalf("the drain took %v: a wait reaching the end of drainMaxTime (%v) did not end it", took, drainMaxTime)
	}
}

func TestDrainEnds(t *testing.T) {
	for _, c := range []struct {
		d, left time.Duration
		want    bool
	}{
		{100 * time.Millisecond, 200 * time.Millisecond, false},
		{200 * time.Millisecond, 200 * time.Millisecond, true},
		{time.Hour, time.Minute, true},
		{time.Millisecond, 0, true},
		{time.Millisecond, -time.Second, true},
	} {
		if got := drainEnds(c.d, c.left); got != c.want {
			t.Errorf("drainEnds(%v, %v) = %v", c.d, c.left, got)
		}
	}
}

// TestStatusWaitsTheRelaysRetryAfter: a vault.status the relay refuses
// 429 with a long retry_after is not sent again before it, though its
// own backoff is short.
func TestStatusWaitsTheRelaysRetryAfter(t *testing.T) {
	e := newPaired(t)
	e.v.DepositError = &pairtest.RelayError{Status: 429, Code: "rate_limited", RetryAfter: 3600}
	deposits := func() int {
		n := 0
		for _, r := range e.v.Requests() {
			if strings.HasPrefix(r, "POST /v1/mailbox/") {
				n++
			}
		}
		return n
	}
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "a vault.status refused 429", func() bool { return strings.Contains(e.log.String(), "send failed") })
	// The outbox's own deposits refused with it wait the retry_after too
	// (the vault client), after one try: settled after this.
	time.Sleep(300 * time.Millisecond)
	n := deposits()
	time.Sleep(time.Second) // 10 times statusRetryMax in these tests
	if got := deposits(); got != n {
		t.Fatalf("%d more vault.status within 1 s of a 429 with retry_after 3600", got-n)
	}
}

func TestRelayRetryAfter(t *testing.T) {
	for _, c := range []struct {
		err  error
		want time.Duration
	}{
		{&relayclient.Error{Status: 429, RetryAfter: 120}, 2 * time.Minute},
		{&relayclient.Error{Status: 503, RetryAfter: 60}, time.Minute},
		{&relayclient.Error{Status: 429, RetryAfter: 7200}, time.Hour},
		{&relayclient.Error{Status: 429, RetryAfter: 1 << 62}, time.Hour},
		{&relayclient.Error{Status: 400, RetryAfter: 60}, 0},
		{&relayclient.Error{Status: 429}, 0},
		{fmt.Errorf("wrapped: %w", &relayclient.Error{Status: 429, RetryAfter: 5}), 5 * time.Second},
		{errors.New("other"), 0},
		// Joined: the longest wait anywhere in it, not only the first
		// relay error.
		{errors.Join(&relayclient.Error{Status: 400}, &relayclient.Error{Status: 429, RetryAfter: 3600}), time.Hour},
		{errors.Join(errors.New("save failed"), fmt.Errorf("collect: %w", &relayclient.Error{Status: 503, RetryAfter: 60}), &relayclient.Error{Status: 429, RetryAfter: 120}), 2 * time.Minute},
		{errors.Join(&relayclient.Error{Status: 429, RetryAfter: 30}, &relayclient.Error{Status: 400, RetryAfter: 600}), 30 * time.Second},
		{errors.Join(&relayclient.Error{Status: 429, RetryAfter: 3600}, &relayclient.Error{Status: 503, RetryAfter: 60}), time.Hour},
	} {
		if got := relayRetryAfter(c.err); got != c.want {
			t.Errorf("relayRetryAfter(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

// TestLongWaitLoggedOnce: a wait after a failed collect longer than 30 s
// is logged once in an episode, with its length; a shorter one is not.
func TestLongWaitLoggedOnce(t *testing.T) {
	var buf bytes.Buffer
	c := &Conn{log: slog.New(slog.NewTextHandler(&buf, nil))}
	c.noteLongWait(longWait)
	if buf.Len() != 0 {
		t.Fatalf("a %v wait was logged: %s", longWait, buf.String())
	}
	c.noteLongWait(time.Hour)
	c.noteLongWait(2 * time.Hour)
	if n := strings.Count(buf.String(), "the relay asked to wait"); n != 1 || !strings.Contains(buf.String(), "wait=1h0m0s") {
		t.Fatalf("logged %d times:\n%s", n, buf.String())
	}
	c.collectFails = 1
	c.collectOK()
	c.noteLongWait(time.Hour)
	if n := strings.Count(buf.String(), "the relay asked to wait"); n != 2 {
		t.Fatalf("not logged again in a new episode (%d):\n%s", n, buf.String())
	}
}
