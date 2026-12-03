//go:build windows

package access

import (
	"testing"
	"time"
)

// monoNow reads QueryUnbiasedInterruptTime: it advances with Go's own
// clock while the computer is awake. (That it stops while asleep is the
// call's documented behavior; no sleep is tried here.)
func TestMonoNowAdvances(t *testing.T) {
	a, start := monoNow(), time.Now()
	time.Sleep(200 * time.Millisecond)
	d, want := monoNow()-a, time.Since(start)
	if d <= 0 || d < want-50*time.Millisecond || d > want+50*time.Millisecond {
		t.Fatalf("monoNow advanced %v over %v", d, want)
	}
}

// On Windows the bound is 10 s: just under it is no jump, just over is;
// a sleep of about 20 s that showed only half its length is still caught.
func TestClockJumpWindows(t *testing.T) {
	if ClockJump != 10*time.Second {
		t.Fatalf("ClockJump %v, want 10s", ClockJump)
	}
	base := time.Hour
	for _, c := range []struct {
		wall, mono time.Duration
		want       bool
	}{
		{base + 10*time.Second, base, false},
		{base + 10*time.Second + time.Millisecond, base, true},
		{base - 10*time.Second - time.Millisecond, base, true},
		{base + 20*time.Second, base + 10*time.Second - time.Millisecond, true}, // 20 s asleep, 10 s of it counted
	} {
		if got := jumped(c.wall, c.mono); got != c.want {
			t.Errorf("jumped(%v, %v) = %v", c.wall, c.mono, got)
		}
	}
}

// The tick: a Manager looks at the clocks every 5 s, half the bound.
func TestClockEveryWindows(t *testing.T) {
	if clockEvery != 5*time.Second || clockEvery > ClockJump/2 {
		t.Fatalf("clockEvery %v with ClockJump %v", clockEvery, ClockJump)
	}
	m := New(nil, 60, time.Now)
	if m.clockEvery != clockEvery {
		t.Errorf("a Manager looks every %v, want %v", m.clockEvery, clockEvery)
	}
}
