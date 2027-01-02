//go:build linux

package checker

import (
	"context"
	"errors"
	"testing"
	"time"
)

// testBootNow is bootNow for a test that has a clock.
func testBootNow() func() int64 {
	now, err := bootNow()
	if err != nil {
		panic(err)
	}
	return now
}

// subgidFakeClock replaces the clock of the subgid and nsswitch.conf bounds.
// It reads ok times and then fails, so 0 fails at the start and 1 fails in
// the read that follows a start; each call of reset starts the count again.
type subgidFakeClock struct{ ok, n int }

func (c *subgidFakeClock) read() (int64, error) {
	c.n++
	if c.n > c.ok {
		return 0, errors.New("no clock")
	}
	return int64(c.n) * int64(time.Millisecond), nil
}

func (c *subgidFakeClock) reset(ok int) { c.ok, c.n = ok, 0 }

func useSubgidClock(t *testing.T, c *subgidFakeClock) {
	t.Helper()
	old := subgidClock
	t.Cleanup(func() { subgidClock = old })
	subgidClock = c.read
}

// A clock that can't be read at the start gives an error, not a clock whose
// bound never ends; one that fails in the read ends the bound
// (AGENT-LINUX-CHECKER §3.3).
func TestBootNowClockFailures(t *testing.T) {
	c := &subgidFakeClock{}
	useSubgidClock(t, c)
	if now, err := bootNow(); err == nil || now != nil {
		t.Fatalf("a clock that fails at the start: %v", err)
	}
	c.reset(1)
	now, err := bootNow()
	if err != nil {
		t.Fatal(err)
	}
	start := now()
	if late := now(); late-start < int64(time.Hour) {
		t.Errorf("a clock that failed in the read gave %d after the start %d", late, start)
	}
}

// LoadSubgid: a clock that fails at the start gives an unread file, and one
// that fails in the read does too, as the bound is over (§3.3).
func TestLoadSubgidClockFailures(t *testing.T) {
	for name, ok := range map[string]int{"at the start": 0, "in the read": 1} {
		t.Run(name, func(t *testing.T) {
			fx := newScanFx(t, "alice:100:5\n")
			useSubgidClock(t, &subgidFakeClock{ok: ok})
			_, err := LoadSubgid(fx.path("subgid"), fx.path("passwd"), 1000)
			var se *SubgidError
			if !errors.As(err, &se) || se.Reason != ScanReasonUnread {
				t.Errorf("got %v", err)
			}
		})
	}
}

// The scan's second look at nsswitch.conf: a clock that fails there, at the
// start or in the read, gives "changed", never a clean answer.
func TestScanSecondNsswitchLookClockFailures(t *testing.T) {
	for name, ok := range map[string]int{"at the start": 0, "in the read": 1} {
		t.Run(name, func(t *testing.T) {
			fx := newScanFx(t, "alice:100:5\n")
			a, b := fx.digests()
			c := &subgidFakeClock{ok: 1 << 20}
			useSubgidClock(t, c)
			// The first reading of the scan (LoadSubgid's) and the lookup
			// pass; the clock fails from the second look on.
			fx.hook = func(int) { c.reset(ok) }
			got := fx.sc.Verdict(context.Background(), a, b)
			if got != UndecidedScan(ScanReasonChanged) {
				t.Errorf("got %+v", got)
			}
		})
	}
}
