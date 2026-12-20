//go:build windows

package main

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// fakeRunning makes startProgram give a run whose program never exits
// (runWait), after calling stop: the stop comes while the run is going.
func fakeRunning(t *testing.T, stop func()) {
	t.Helper()
	origWait := runWait
	t.Cleanup(func() { runWait = origWait })
	runWait = func(*runstart.Run) func(time.Duration) (uint32, error) {
		return func(d time.Duration) (uint32, error) {
			time.Sleep(min(d, 10*time.Millisecond))
			return 0, runstart.ErrNotExited
		}
	}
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
		stop()
		return &runstart.Run{Stdout: outR, Stderr: errR, Deadline: time.Now().Add(time.Minute)}, nil
	}
}

// A launched run is OwnStop only when its own context (here the
// member's run context) ended while the service's ran; one stopped by the
// service's stop is not. Either way it carries the end's count of the
// job's processes and whether the end was confirmed, each read apart: a
// count that could not be read (-1) and an end not confirmed.
func TestRunOwnStopCountsProcesses(t *testing.T) {
	for _, c := range []struct {
		name        string
		memberAbort bool
		end         runstart.EndResult
	}{
		{"member abort", true, runstart.EndResult{Processes: 3, JobEnded: true}},
		{"service stop", false, runstart.EndResult{Processes: 3, JobEnded: true}},
		{"count not read", true, runstart.EndResult{Processes: -1, JobEnded: true}},
		{"end not confirmed", true, runstart.EndResult{Processes: 2, JobEnded: false}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRunFixture(t)
			endWith(t, c.end)
			// The member's run context, within the service's, as a link's
			// runs get it.
			ctx := f.ss.memberRunCtx()
			fakeRunning(t, func() {
				if c.memberAbort {
					f.ss.abortMemberRuns()
				} else {
					f.ss.runCancel()
				}
			})
			o := f.ss.startRun(ctx, f.h, f.prog, nil, time.Minute)
			if !o.Started || !o.Stopped || o.OwnStop != c.memberAbort || o.Processes != c.end.Processes || o.EndConfirmed != c.end.JobEnded {
				t.Errorf("started %v, stopped %v, own stop %v, processes %d, confirmed %v",
					o.Started, o.Stopped, o.OwnStop, o.Processes, o.EndConfirmed)
			}
		})
	}
}

// A member's abort between the arming and the launch starts nothing:
// OwnStop, no process, and nothing left to end.
func TestRunOwnStopBeforeLaunch(t *testing.T) {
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
	if started || o.Started || !o.Stopped || !o.OwnStop || o.Processes != 0 || !o.EndConfirmed {
		t.Errorf("launched %v; started %v, stopped %v, own stop %v, processes %d, confirmed %v",
			started, o.Started, o.Stopped, o.OwnStop, o.Processes, o.EndConfirmed)
	}
}

// A member's abort while the program's standard input is written cuts
// the write (Spec.Stop, StopCut): Start refuses after the resume, and
// the run is OwnStop with the count and confirmation Done gives. A
// refusal of its own is not, even when the abort comes during its
// cleanup (Done); nor is one before the resume.
func TestRunOwnStopDuringStdinWrite(t *testing.T) {
	for _, c := range []struct {
		name         string
		abort        bool // the member's abort, before Start returns
		abortInDone  bool // the member's abort, during Done
		stopCut      bool
		started      bool
		wantOwnStop  bool
		processes    int
		jobEnded     bool
		doneOverride bool // Done gives another count than the refusal's
	}{
		{name: "cut by the abort", abort: true, stopCut: true, started: true, wantOwnStop: true, processes: 2, jobEnded: true},
		{name: "cut, end not confirmed", abort: true, stopCut: true, started: true, wantOwnStop: true, processes: 1},
		{name: "refused, no abort", started: true, processes: 1, jobEnded: true},
		{name: "refused, abort during the cleanup", abortInDone: true, started: true, processes: 1, jobEnded: true},
		{name: "refused, abort before it returned", abort: true, started: true, processes: 1, jobEnded: true},
		{name: "refused before the resume", abort: true, stopCut: true, processes: 0, jobEnded: true},
		{name: "count from Done", abort: true, stopCut: true, started: true, wantOwnStop: true, processes: 2, jobEnded: true, doneOverride: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRunFixture(t)
			ctx := f.ss.memberRunCtx()
			startProgram = func(s runstart.Spec) (*runstart.Run, error) {
				clear(s.Password)
				s.AfterLogon(0, nil)
				if c.abort {
					f.ss.abortMemberRuns()
				}
				return nil, &runstart.Error{Step: runstart.StepSecretWrite, Started: c.started, Pending: !c.jobEnded,
					Processes: c.processes, JobEnded: c.jobEnded, StopCut: c.stopCut, Err: errors.New("the write was cut")}
			}
			orig := leaseDone
			t.Cleanup(func() { leaseDone = orig })
			leaseDone = func(l *runslots.Lease, r *runstart.Run, startErr, why error) (runstart.EndResult, error) {
				if c.abortInDone {
					f.ss.abortMemberRuns()
				}
				res, err := orig(l, r, startErr, why)
				if c.doneOverride {
					// What the refusal's fields say after Done is not read.
					var re *runstart.Error
					if errors.As(startErr, &re) {
						re.Processes, re.JobEnded = 9, false
					}
				}
				return res, err
			}
			o := f.ss.startRun(ctx, f.h, f.prog, nil, time.Minute)
			if o.Started != c.started || o.OwnStop != c.wantOwnStop || o.Processes != c.processes || o.EndConfirmed != c.jobEnded {
				t.Errorf("started %v, own stop %v, processes %d, confirmed %v", o.Started, o.OwnStop, o.Processes, o.EndConfirmed)
			}
		})
	}
}
