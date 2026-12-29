//go:build linux

package checker

import (
	"context"
	"errors"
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
