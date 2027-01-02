//go:build linux

package checker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// pairingMarker is the name of pairing n's pending marker.
func pairingMarker(n string) string { return PendingPrefix + n }

// seedLifted seeds the pairings with a clear part that lifts any record of
// this test (written long after its start) and a record with no end, so that
// the run sets no marker of its own before a write.
func (p *passT) seedLifted(names ...string) {
	for i, n := range names {
		p.seed(n, bootA, 2_000_000_000+int64(i), 2_000_000_000+int64(i))
	}
	_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 50, End: NoEnd})
}

// RUNTIME §11.4, "When nothing can be written": the record counts as removed
// only when its removal worked, so the next marker that can't be set tries to
// remove it again.
func TestPassRecordRemovalIsTriedAtEveryFailingMarkerUntilItWorks(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	p.seedLifted("alpha", "bravo")
	var failing atomic.Bool
	attempts := 0
	p.failPut = func(name string) error {
		if strings.HasPrefix(name, PendingPrefix) {
			failing.Store(true)
			return unix.ENOSPC
		}
		return nil
	}
	p.failDel = func(name string) error {
		if name == RecordName && failing.Load() {
			attempts++
			if attempts == 1 {
				return unix.EIO
			}
		}
		return nil
	}
	sum := p.run()
	if attempts < 2 {
		t.Errorf("the record's removal was tried %d times", attempts)
	}
	if _, err := p.record(); !errors.Is(err, ErrNoRecord) || sum.Ended {
		t.Errorf("record %v, ended %v", err, sum.Ended)
	}
	eq(t, "written", sum.Written, []string{"alpha", "bravo"})
}

// A marker that can't be set and a record that can't be removed: nothing
// stands for the pairing, so it gets no clear in this run, and its old clear
// does not stand either; a result that is not clear is still written.
func TestPassNoClearWhenTheMarkerAndTheRecordBothFail(t *testing.T) {
	setup := func(t *testing.T) *passT {
		p := newPassT(t, "alpha")
		p.seedLifted("alpha")
		var failing atomic.Bool
		p.failPut = func(name string) error {
			if strings.HasPrefix(name, PendingPrefix) {
				failing.Store(true)
				return unix.ENOSPC
			}
			return nil
		}
		p.failDel = func(name string) error {
			if name == RecordName && failing.Load() {
				return unix.EIO
			}
			return nil
		}
		return p
	}
	t.Run("clear", func(t *testing.T) {
		p := setup(t)
		sum := p.run()
		eq(t, "written", sum.Written, nil)
		eq(t, "failed", sum.Failed, []string{"alpha"})
		if _, ok := p.admin("alpha"); ok {
			t.Error("the old clear stands")
		}
		if sum.Ended {
			t.Error("the record has an end")
		}
	})
	t.Run("not clear", func(t *testing.T) {
		p := setup(t)
		p.round = func(context.Context) *PkgRound { return &PkgRound{c: &PkgChecker{}, err: ErrPkgLocked} }
		base := p.env.Base
		p.env.Base = func(pr *Pairing) func(context.Context) AdminPolicy {
			return func(ctx context.Context) AdminPolicy {
				q := base(pr)(ctx)
				q.Result, q.NotChecked = ResultNotChecked, []string{CodePolicyReadChanged}
				return q
			}
		}
		sum := p.run()
		eq(t, "written", sum.Written, []string{"alpha"})
		if got, ok := p.admin("alpha"); !ok || got.Result != ResultNotChecked {
			t.Errorf("%v %+v", ok, got)
		}
	})
}

// afterLockFailure makes pairing alpha's marker fail only at the third time it
// is set: after the mark before the writes and the one at the start of the
// write, which is after the lock is taken.
func afterLockFailure(p *passT, removeFails bool) {
	n := 0
	p.failPut = func(name string) error {
		if name == pairingMarker("alpha") {
			n++
			if n >= 3 {
				return unix.ENOSPC
			}
		}
		return nil
	}
	if removeFails {
		p.failDel = func(name string) error {
			if name == RecordName && n >= 3 {
				return unix.EIO
			}
			return nil
		}
	}
}

// RUNTIME §11.4, "When nothing can be written": a marker that can't be set
// after the lock (it was set before, and is gone) removes the record before the
// write, as one that failed at the start does.
func TestPassMarkerThatFailsAfterTheLockRemovesTheRecordBeforeTheWrite(t *testing.T) {
	p := newPassT(t, "alpha")
	p.seedLifted("alpha")
	afterLockFailure(p, false)
	recordAtWrite := -1
	p.failAdm = func() error {
		_, err := p.record()
		if errors.Is(err, ErrNoRecord) {
			recordAtWrite = 1
		} else {
			recordAtWrite = 0
		}
		return nil
	}
	sum := p.run()
	if recordAtWrite != 1 {
		t.Errorf("the record was there at the write: %d", recordAtWrite)
	}
	eq(t, "written", sum.Written, []string{"alpha"})
	if _, err := p.record(); !errors.Is(err, ErrNoRecord) || sum.Ended {
		t.Errorf("record %v, ended %v", err, sum.Ended)
	}
}

// The same marker with a record that can't be removed: no clear is written
// (the old file stays: the marker set before it is on disk).
func TestPassNoClearWhenTheMarkerFailsAfterTheLockAndTheRecordStays(t *testing.T) {
	p := newPassT(t, "alpha")
	p.seedLifted("alpha")
	afterLockFailure(p, true)
	sum := p.run()
	eq(t, "written", sum.Written, nil)
	eq(t, "failed", sum.Failed, []string{"alpha"})
	if got, ok := p.admin("alpha"); !ok || got.Written != 2_000_000_000 {
		t.Errorf("%v %+v", ok, got)
	}
	eq(t, "markers", p.markers(), []string{"alpha"})
	if _, err := p.record(); err != nil || sum.Ended {
		t.Errorf("record %v, ended %v", err, sum.Ended)
	}
}

// The settled run marks every pairing before its first write: a marker that
// fails only then (the marking of the first run stood) takes the record away
// before the first pairing is written.
func TestPassSettledRunMarksEveryPairingBeforeItsFirstWrite(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	p.seedLifted("alpha", "bravo")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.readsAndChanges(f, 100)
	p.env.PassTime = 5 * time.Second
	p.env.RerunMin = time.Minute // no rerun: the second run is the settled one
	runs := 0
	p.env.NewRun = func() { runs++ }
	p.failPut = func(name string) error {
		if runs >= 2 && name == pairingMarker("bravo") {
			return unix.ENOSPC
		}
		return nil
	}
	writes, recordAtWrite := 0, 0
	p.failAdm = func() error {
		if runs >= 2 {
			writes++
			if _, err := p.record(); errors.Is(err, ErrNoRecord) {
				recordAtWrite++
			}
		}
		return nil
	}
	p.run()
	if writes == 0 || recordAtWrite != writes {
		t.Errorf("the record was missing at %d of %d writes of the settled run", recordAtWrite, writes)
	}
}

// The end of the late writes is set by Run: the pass's start plus its time and
// the late time, however late the late end is first asked for. A free
// pairing is written at that end, and a lock that stays held is given up at
// it.
func TestPassHardEndIsSetByRun(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	p.env.PassTime = 50 * time.Millisecond
	p.env.LateTime = 300 * time.Millisecond
	p.env.lateStart = func() time.Time { return time.Now().Add(3 * time.Second) }
	var inRound atomic.Int64 // the time of the first package round, just after Run's start
	p.round = func(ctx context.Context) *PkgRound {
		inRound.CompareAndSwap(0, time.Now().UnixNano())
		<-ctx.Done()
		return &PkgRound{c: &PkgChecker{}, err: ctx.Err(), ended: true}
	}
	p.hold("alpha")
	// The late end comes when the held pairing is first waited for under it,
	// after the free one is written, whatever the speed of the computer.
	le := p.ownLateEnd()
	le.bound = 5 * time.Second // the test's own end, should the late wait lose its context
	p.onWaitCtx = func(ctx context.Context) {
		if _, ok := p.admin("bravo"); ok && le.is(ctx) {
			le.reached()
		}
	}
	before := time.Now()
	sum := p.run()
	if le.timedOut.Load() {
		t.Fatal("the late wait did not see the late context, so the late end was not reached")
	}
	if he := p.env.hardEnd; he.Before(before.Add(350*time.Millisecond)) || he.After(time.Unix(0, inRound.Load()).Add(350*time.Millisecond)) {
		t.Errorf("hard end %v after the start, want 350ms", he.Sub(before))
	}
	ends := le.ends()
	if len(ends) == 0 {
		t.Error("no late write was made")
	}
	for _, at := range ends {
		if !at.Equal(p.env.hardEnd) {
			t.Errorf("a late end %v from the hard end", at.Sub(p.env.hardEnd))
		}
	}
	eq(t, "written", sum.Written, []string{"bravo"})
	eq(t, "failed", sum.Failed, []string{"alpha"})
}

// A pairing that is locked when the pass's time runs out is waited for under
// the late end, and its result is written as it was worked out, not as a
// deadline.
//
// The pass's time is on the real clock, so it must hold all the pass's work
// but the locked pairing's wait, on a loaded machine too: with 50 ms, two
// package rounds that took longer made every part a deadline. The lock is
// let go at the first wait under the late end (a wait whose context ends
// after the pass's own end), not at a time guessed from the start.
func TestPassLockedPairingIsWrittenInTheLateWaitWithItsOwnResult(t *testing.T) {
	for _, slow := range []time.Duration{0, 200 * time.Millisecond} {
		t.Run(fmt.Sprintf("rounds taking %v", slow), func(t *testing.T) {
			p := newPassT(t, "alpha", "bravo")
			p.env.PassTime = time.Second
			p.env.LateTime = 30 * time.Second
			p.onRound = func(int) { time.Sleep(slow) }
			rel := p.hold("alpha")
			var late atomic.Bool
			p.onWaitCtx = func(ctx context.Context) {
				if d, ok := ctx.Deadline(); ok && d.After(p.env.hardEnd.Add(-p.env.LateTime+time.Millisecond)) {
					late.Store(true)
					rel()
				}
			}
			sum := p.run()
			if !late.Load() {
				t.Error("the lock was never waited for under the late end")
			}
			eq(t, "written (the free one first)", sum.Written, []string{"bravo", "alpha"})
			eq(t, "no deadline", sum.Deadline, nil)
			if got, _ := p.admin("alpha"); got.Result != ResultClear {
				t.Errorf("%+v", got)
			}
		})
	}
}

// The last try of a lock that stayed held, made after the wait, is cut short by
// the pass's deadline: the pairing goes to the late round, and is written
// there once its lock is free.
func TestPassLastTryThatReachesTheDeadlineGoesToTheLateRound(t *testing.T) {
	p := newPassT(t, "alpha")
	p.env.PassTime = 400 * time.Millisecond
	p.env.LockWait = 50 * time.Millisecond
	p.env.LateTime = 5 * time.Second
	rel := p.hold("alpha")
	var waitEnded atomic.Bool
	orig := p.env.Wait
	p.env.Wait = func(ctx context.Context, d time.Duration) error {
		err := orig(ctx, d)
		if err != nil {
			waitEnded.Store(true)
		}
		return err
	}
	p.onWait = func() {
		if waitEnded.Load() && rel != nil { // a wait of the late round
			rel()
			rel = nil
		}
	}
	p.failPut = func(name string) error {
		if name == pairingMarker("alpha") && waitEnded.Load() {
			time.Sleep(450 * time.Millisecond) // the last try runs into the deadline
		}
		return nil
	}
	sum := p.run()
	eq(t, "written", sum.Written, []string{"alpha"})
	eq(t, "deadline", sum.Deadline, []string{"alpha"})
	if got, _ := p.admin("alpha"); !slices.Equal(got.NotChecked, []string{CodePolicyDeadline}) {
		t.Errorf("%+v", got)
	}
}
