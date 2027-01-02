//go:build linux

package checker

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// The pass's one wait for the package lock (§11.4): a first wait spends part of
// it and a second wait gets the lesser of its own limit and what is left;
// without a budget each wait has its own limit.
func TestLockBudgetSharedByTheWaits(t *testing.T) {
	f := newFakeSys(t)
	var clock int64
	d := f.dpkg()
	d.LockWait = 4 * time.Minute
	d.Poll = time.Second
	d.Now = func() (int64, error) { return clock, nil }
	d.Sleep = func(_ context.Context, dur time.Duration) error { clock += int64(dur); return nil }
	holdLock(t, f)
	b := NewLockBudget(5 * time.Minute)
	ctx := WithLockBudget(context.Background(), b)
	if err := d.WaitLock(ctx); !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("%v", err)
	}
	if got := time.Duration(clock); got != 4*time.Minute || b.Left() != time.Minute {
		t.Fatalf("first wait %v, left %v", got, b.Left())
	}
	clock = 0
	if err := d.WaitLock(ctx); !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("%v", err)
	}
	if time.Duration(clock) != time.Minute || b.Left() != 0 {
		t.Errorf("second wait %v, left %v", time.Duration(clock), b.Left())
	}
	clock = 0
	if err := d.WaitLock(ctx); !errors.Is(err, ErrPkgLocked) || clock != 0 {
		t.Errorf("a spent budget waits no more: %v %v", err, time.Duration(clock))
	}
	clock = 0
	if err := d.WaitLock(context.Background()); !errors.Is(err, ErrPkgLocked) || time.Duration(clock) != 4*time.Minute {
		t.Errorf("no budget: %v %v", err, time.Duration(clock))
	}
	if PassLockWait != 5*time.Minute {
		t.Error("the pass's wait for the lock is 5 minutes")
	}
}

// No wait sleeps past what is left of the allowance: with a poll that does
// not divide the limit, the last sleep is the rest, so the whole wait is the
// limit and never more, for each package manager, and the budget is spent
// to the same time.
func TestLockWaitNeverSleepsPastTheLimit(t *testing.T) {
	const limit = 2500 * time.Millisecond
	type waiter interface {
		WaitLock(context.Context) error
	}
	for name, mk := range map[string]func(t *testing.T, clock *int64) waiter{
		"dpkg": func(t *testing.T, clock *int64) waiter {
			f := newFakeSys(t)
			d := f.dpkg()
			d.LockWait, d.Poll = limit, time.Second
			d.Now = func() (int64, error) { return *clock, nil }
			d.Sleep = func(_ context.Context, dur time.Duration) error { *clock += int64(dur); return nil }
			holdLock(t, f)
			return d
		},
		"rpm": func(t *testing.T, clock *int64) waiter {
			a := newFakeRpmSys(t)
			r := a.rpm()
			r.LockWait, r.Poll = limit, time.Second
			r.Now = func() (int64, error) { return *clock, nil }
			r.Sleep = func(_ context.Context, dur time.Duration) error { *clock += int64(dur); return nil }
			holdRpmLock(t, filepath.Join(a.fs.root, "var/lib/rpm/.rpm.lock"))
			return r
		},
		"pacman": func(t *testing.T, clock *int64) waiter {
			a := newFakeArch(t)
			p := a.pacman()
			p.LockWait, p.Poll = limit, time.Second
			p.Now = func() (int64, error) { return *clock, nil }
			p.Sleep = func(_ context.Context, dur time.Duration) error { *clock += int64(dur); return nil }
			put(t, filepath.Join(a.fs.root, a.dbRel, "db.lck"), "")
			return p
		},
	} {
		t.Run(name, func(t *testing.T) {
			var clock int64
			w := mk(t, &clock)
			b := NewLockBudget(5 * time.Minute)
			if err := w.WaitLock(WithLockBudget(context.Background(), b)); !errors.Is(err, ErrPkgLocked) {
				t.Fatalf("%v", err)
			}
			if time.Duration(clock) != limit || b.Left() != 5*time.Minute-limit {
				t.Errorf("waited %v, left %v: want %v", time.Duration(clock), b.Left(), limit)
			}
			// the allowance's rest is shorter than the poll
			clock = 0
			b = NewLockBudget(1500 * time.Millisecond)
			if err := w.WaitLock(WithLockBudget(context.Background(), b)); !errors.Is(err, ErrPkgLocked) {
				t.Fatalf("%v", err)
			}
			if time.Duration(clock) != 1500*time.Millisecond || b.Left() != 0 {
				t.Errorf("waited %v, left %v", time.Duration(clock), b.Left())
			}
		})
	}
}
