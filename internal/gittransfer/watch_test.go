package gittransfer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A measurement hung in one call ends the run at its deadline, without
// the watch waiting for it; no second measurement starts while it hangs;
// and its answer, when it comes, changes nothing.
func TestSizeWatchHungMeasurement(t *testing.T) {
	work := t.TempDir()
	hung := filepath.Join(work, "held")
	if err := os.WriteFile(hung, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old, within := lstat, measureWithin
	t.Cleanup(func() { lstat, measureWithin = old, within })
	measureWithin = 150 * time.Millisecond
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	var inside, most, calls atomic.Int32
	lstat = func(q string) (os.FileInfo, error) {
		if q == hung {
			calls.Add(1)
			n := inside.Add(1)
			for {
				m := most.Load()
				if n <= m || most.CompareAndSwap(m, n) {
					break
				}
			}
			<-release
			inside.Add(-1)
		}
		return old(q)
	}
	tr := &Transfer{Work: work, interval: 10 * time.Millisecond}
	start := time.Now()
	ctx, stop := tr.watch(context.Background())
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a hung measurement did not end the run")
	}
	if took := time.Since(start); took > measureWithin+time.Second {
		t.Fatalf("ended after %v with %v allowed", took, measureWithin)
	}
	if !errors.Is(context.Cause(ctx), errUnmeasured) {
		t.Fatalf("cause: %v", context.Cause(ctx))
	}
	done := make(chan struct{})
	go func() { stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the stop waited for the hung measurement")
	}
	if n := calls.Load(); n != 1 || most.Load() != 1 {
		t.Fatalf("%d measurements reached the file (%d at once); want one", n, most.Load())
	}
	// Its late answer, a success, changes nothing.
	once.Do(func() { close(release) })
	time.Sleep(50 * time.Millisecond)
	if !errors.Is(context.Cause(ctx), errUnmeasured) {
		t.Fatalf("cause after the late answer: %v", context.Cause(ctx))
	}
}

// A measurement whose last call ends past measureWithin is not counted,
// though it found everything.
func TestMeasureLateSuccess(t *testing.T) {
	work := t.TempDir()
	slow := filepath.Join(work, "slow")
	if err := os.WriteFile(slow, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old, within := lstat, measureWithin
	t.Cleanup(func() { lstat, measureWithin = old, within })
	measureWithin = 50 * time.Millisecond
	lstat = func(q string) (os.FileInfo, error) {
		if q == slow {
			time.Sleep(3 * measureWithin)
		}
		return old(q)
	}
	if _, err := measure(context.Background(), work, maxWork); !errors.Is(err, errUnmeasured) {
		t.Fatalf("a success past the deadline: %v", err)
	}
	lstat = old
	if n, err := measure(context.Background(), work, maxWork); err != nil || n != 1 {
		t.Fatalf("in time: %d, %v", n, err)
	}
}

// One measurement of a work folder at a time, across watches: a watch
// that finds one still under way there (an earlier transfer's, hung)
// starts none, and ends the run at its deadline; once that one ends, a
// later watch measures again.
func TestSizeWatchOneWalkerPerFolder(t *testing.T) {
	work := t.TempDir()
	old := measureWithin
	t.Cleanup(func() { measureWithin = old })
	measureWithin = 150 * time.Millisecond
	done, ok := walkers.start(work) // an earlier transfer's, hung
	if !ok {
		t.Fatal("the folder is taken already")
	}
	var reads atomic.Int32
	oldL := lstat
	t.Cleanup(func() { lstat = oldL })
	lstat = func(q string) (os.FileInfo, error) { reads.Add(1); return oldL(q) }
	os.WriteFile(filepath.Join(work, "f"), []byte("x"), 0o600)
	tr := &Transfer{Work: work, interval: 10 * time.Millisecond}
	ctx, stop := tr.watch(context.Background())
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the run was not ended while the folder could not be measured")
	}
	stop()
	if !errors.Is(context.Cause(ctx), errUnmeasured) || reads.Load() != 0 {
		t.Fatalf("cause %v after %d reads; want unmeasured, none read", context.Cause(ctx), reads.Load())
	}
	walkers.end(work, done)
	ctx, stop = tr.watch(context.Background())
	defer stop()
	time.Sleep(100 * time.Millisecond)
	if ctx.Err() != nil || reads.Load() == 0 {
		t.Fatalf("after the earlier one ended: %v, %d reads", context.Cause(ctx), reads.Load())
	}
}

// The measurement's deadline is the watch's: counted from when it began
// to want one, the wait for an earlier walker included, so a slow
// measurement started late ends the run at that same deadline.
func TestSizeWatchOneDeadline(t *testing.T) {
	work := t.TempDir()
	slow := filepath.Join(work, "slow")
	os.WriteFile(slow, []byte("x"), 0o600)
	oldW, oldL := measureWithin, lstat
	t.Cleanup(func() { measureWithin, lstat = oldW, oldL })
	measureWithin = time.Second
	lstat = func(q string) (os.FileInfo, error) {
		if q == slow {
			time.Sleep(700 * time.Millisecond)
		}
		return oldL(q)
	}
	done, _ := walkers.start(work)
	time.AfterFunc(600*time.Millisecond, func() { walkers.end(work, done) })
	tr := &Transfer{Work: work, interval: 10 * time.Millisecond}
	start := time.Now()
	ctx, stop := tr.watch(context.Background())
	defer stop()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("not ended")
	}
	// 600 ms waiting and 700 ms measuring: past the one 1 s deadline,
	// though within a second of the measurement's own start.
	if took := time.Since(start); !errors.Is(context.Cause(ctx), errUnmeasured) || took > 1250*time.Millisecond {
		t.Fatalf("cause %v after %v; want unmeasured at about 1 s", context.Cause(ctx), took)
	}
}

// The stop waits, up to stopWait, for a measurement under way that ends
// once the watch's context does: none is left reading the folder.
func TestSizeWatchStopWaitsForItsWalker(t *testing.T) {
	work := t.TempDir()
	for i := range 20 {
		os.WriteFile(filepath.Join(work, fmt.Sprintf("f%02d", i)), []byte("x"), 0o600)
	}
	oldL := lstat
	t.Cleanup(func() { lstat = oldL })
	inside := make(chan struct{}, 1)
	var reading atomic.Int32
	lstat = func(q string) (os.FileInfo, error) {
		reading.Add(1)
		defer reading.Add(-1)
		select {
		case inside <- struct{}{}:
		default:
		}
		time.Sleep(50 * time.Millisecond)
		return oldL(q)
	}
	tr := &Transfer{Work: work, interval: 10 * time.Millisecond}
	_, stop := tr.watch(context.Background())
	<-inside
	stop()
	if n := reading.Load(); n != 0 {
		t.Fatalf("%d reads under way after the stop", n)
	}
	if _, ok := walkers.start(work); !ok {
		t.Fatal("the folder's walker outlived the stop")
	}
}

// A measurement that ends at or after its deadline is not a success,
// even while its context does not say so yet; a walk's own error is
// returned as it is.
func TestMeasureJudgedByTheDeadline(t *testing.T) {
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Hour)
	t.Cleanup(func() { measureNow = time.Now })
	measureNow = func() time.Time { return deadline }
	if _, err := measureUntil(context.Background(), work, maxWork, deadline); !errors.Is(err, errUnmeasured) {
		t.Fatalf("done at the deadline: %v", err)
	}
	measureNow = time.Now
	if n, err := measureUntil(context.Background(), work, maxWork, deadline); err != nil || n != 1 {
		t.Fatalf("in time: %d, %v", n, err)
	}
	old := lstat
	t.Cleanup(func() { lstat = old })
	denied := errors.New("a read refused")
	lstat = func(string) (os.FileInfo, error) { return nil, denied }
	if _, err := measureUntil(context.Background(), work, maxWork, deadline); !errors.Is(err, denied) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a walk's own error: %v", err)
	}
}
