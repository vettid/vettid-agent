//go:build windows

package main

import (
	"os"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/runstart"
)

// A launched run is Aborted only when its own context (the member's run
// context) ended while the service's ran: then it carries the processes
// the end killed. One stopped by the service's stop is not Aborted.
func TestRunAbortedCountsProcesses(t *testing.T) {
	for _, c := range []struct {
		name        string
		memberAbort bool
	}{{"member abort", true}, {"service stop", false}} {
		t.Run(c.name, func(t *testing.T) {
			f := newRunFixture(t)
			endWith(t, runstart.EndResult{Processes: 3})
			origWait := runWait
			t.Cleanup(func() { runWait = origWait })
			runWait = func(*runstart.Run) func(time.Duration) (uint32, error) {
				return func(d time.Duration) (uint32, error) {
					time.Sleep(min(d, 10*time.Millisecond))
					return 0, runstart.ErrNotExited
				}
			}
			// The member's run context, within the service's, as a link's
			// runs get it.
			ctx := f.ss.memberRunCtx()
			startProgram = func(s runstart.Spec) (*runstart.Run, error) {
				clear(s.Password)
				s.AfterLogon(0, nil)
				outR, outW, err := os.Pipe()
				if err != nil {
					return nil, err
				}
				errR, errW, err := os.Pipe()
				if err != nil {
					outR.Close()
					outW.Close()
					return nil, err
				}
				outW.Close()
				errW.Close()
				// The run is going when the stop comes.
				if c.memberAbort {
					f.ss.abortMemberRuns()
				} else {
					f.ss.runCancel()
				}
				return &runstart.Run{Stdout: outR, Stderr: errR, Deadline: time.Now().Add(time.Minute)}, nil
			}
			o := f.ss.startRun(ctx, f.h, f.prog, nil, time.Minute)
			if !o.Started || !o.Stopped || o.Aborted != c.memberAbort || o.Processes != 3 {
				t.Errorf("started %v, stopped %v, aborted %v, processes %d", o.Started, o.Stopped, o.Aborted, o.Processes)
			}
		})
	}
}

// A member's abort between the arming and the launch starts nothing:
// the run is Aborted with no process ended.
func TestRunAbortedBeforeLaunch(t *testing.T) {
	f := newRunFixture(t)
	started := false
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		started = true
		clear(s.Password)
		return nil, &runstart.Error{Step: runstart.StepJob}
	}
	ctx := f.ss.memberRunCtx()
	origBefore := beforeLaunch
	t.Cleanup(func() { beforeLaunch = origBefore })
	beforeLaunch = func(ss *serviceSlots) { ss.abortMemberRuns() }
	o := f.ss.startRun(ctx, f.h, f.prog, nil, time.Minute)
	if started || o.Started || !o.Stopped || !o.Aborted || o.Processes != 0 {
		t.Errorf("launched %v; started %v, stopped %v, aborted %v, processes %d", started, o.Started, o.Stopped, o.Aborted, o.Processes)
	}
}
