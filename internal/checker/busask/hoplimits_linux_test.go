//go:build linux

package busask

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
)

// stopSD is a manager that records what state the connection and the call's
// context were in when the hop unit was stopped.
type stopSD struct {
	*fakeSD
	stopErr    error
	closedAtSt bool
	stops      int
}

func (s *stopSD) Stop(ctx context.Context, name string) error {
	s.mu.Lock()
	s.stops++
	s.closedAtSt = s.closed
	s.stopErr = ctx.Err()
	s.mu.Unlock()
	return s.fakeSD.Stop(ctx, name)
}

// The connection lives past Start's time limit: the units are stopped after
// it, over the same connection, under a context that has not ended.
func TestHopConnectionOutlivesTheTimeLimit(t *testing.T) {
	r := newRig(t)
	sd := &stopSD{fakeSD: r.sd}
	r.h.Open = func(context.Context) (Systemd, error) { return sd, nil }
	r.h.Bound = 300 * time.Millisecond
	r.sd.onStart = func(f *fakeSD, name string, props []Prop) error {
		f.set(name, UnitState{Active: "active", Sub: "running", MainPID: 99})
		return nil
	}
	if res, err := r.h.Start(context.Background(), uid1); res != nil || HopCode(err) != checker.CodeHopTime {
		t.Fatalf("%v %v", res, err)
	}
	sd.mu.Lock()
	stops, closedAt, stopErr := sd.stops, sd.closedAtSt, sd.stopErr
	sd.mu.Unlock()
	if stops != 1 || closedAt || stopErr != nil {
		t.Errorf("stops %d, closed when stopped %v, context error %v", stops, closedAt, stopErr)
	}
	r.checkEnded(t)

	// and openBounded itself: the connection's context outlives the parent's
	parent, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var cctx context.Context
	_, drop, err := openBounded(parent, time.Second, func(c context.Context) (*closer, error) {
		cctx = c
		return &closer{new(bool)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if cctx.Err() != nil {
		t.Error("the connection's context ended with the parent's")
	}
	drop()
	if cctx.Err() == nil {
		t.Error("the connection's context is not ended by drop")
	}
}

// A waiting unit queued at the manager (inactive with a job) while the hop
// holds is still there: the hop does not end, and ends when it is gone.
func TestHopRunHoldsWhileTheWaitingUnitIsQueued(t *testing.T) {
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("the hop is the member's, not root's")
	}
	states := []UnitState{{Active: "active", Sub: "running", MainPID: 5}}
	for i := 0; i < 3; i++ {
		states = append(states, UnitState{Active: "inactive", Sub: "dead", Job: 7})
	}
	states = append(states, UnitState{Active: "inactive", Sub: "dead"})
	sd := &userSD{fakeSD: newFakeSD(), waitStates: states}
	h := hopRun(t, sd, uint32(uid), uid)
	h.Look = 100 * time.Millisecond
	done := make(chan int, 1)
	go func() { done <- h.Run(uint32(uid)) }()
	// the hop looks every 100 ms: three queued looks keep it for 300 ms or so
	select {
	case c := <-done:
		t.Fatalf("the hop ended (exit %d) while the unit was queued", c)
	case <-time.After(220 * time.Millisecond):
	}
	select {
	case c := <-done:
		if c != hopOK {
			t.Errorf("exit %d", c)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("the hop did not end when the unit was gone")
	}
}
