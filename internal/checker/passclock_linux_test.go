//go:build linux

package checker

import (
	"errors"
	"os"
	"testing"
	"time"
)

// A bounded read's clock: the first reading is the start, later ones are the
// clock's; a clock that can't be read at the start gives an error, and one that
// fails afterwards gives the start plus an hour, for every later reading, not
// the last good time.
func TestPassReadClock(t *testing.T) {
	ticks := []int64{100, 105, 110}
	fail := false
	clock := func() (int64, error) {
		if fail {
			return 0, os.ErrInvalid
		}
		v := ticks[0]
		ticks = ticks[1:]
		return v, nil
	}
	now, err := passReadClock(clock)
	if err != nil {
		t.Fatal(err)
	}
	if got := now(); got != 100 {
		t.Errorf("first reading %d, want the start", got)
	}
	if got := now(); got != 105 {
		t.Errorf("second reading %d", got)
	}
	fail = true
	for i := 0; i < 2; i++ {
		if got := now(); got != 100+int64(time.Hour) {
			t.Errorf("a reading that fails: %d, want the start plus an hour", got)
		}
	}
	if _, err := passReadClock(clock); err == nil {
		t.Error("a clock that can't be read at the start")
	}
}

// failingAfter is a clock that is read n times and then fails.
type failingAfter struct {
	fakeClock
	n, reads int
}

func (c *failingAfter) Now() (int64, error) {
	c.reads++
	if c.reads > c.n {
		return 0, errors.New("clock gone")
	}
	return c.ns, nil
}

// A clock that fails during the digest ends the digest's bound (its answer is
// slow, not a read that runs on with a time that repeats), and is the pass's
// clock failure too, so that the answer stays no_clock; one that fails at the
// start makes no read.
func TestSnapshotClockFailureEndsTheDigestBound(t *testing.T) {
	for _, c := range []struct {
		name string
		ok   int
		slow bool
	}{{"fails at the start", 0, false}, {"fails during the read", 1, true}} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.rule("50-a.rules", "A")
			e.cfg.Clock = &failingAfter{fakeClock: fakeClock{ns: 1e12}, n: c.ok}
			e.cfg.defaults()
			p := &pass{c: e.cfg}
			_, err := p.snapshot()
			if err == nil || p.clockErr == nil {
				t.Fatalf("err %v, clock error %v", err, p.clockErr)
			}
			var slow *SlowError
			if errors.As(err, &slow) != c.slow {
				t.Errorf("err %v, slow wanted: %v", err, c.slow)
			}
		})
	}
}
