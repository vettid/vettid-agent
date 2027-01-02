//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/leash/request"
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
		// thenStop: the service's stop begins after the abort, while the
		// run is being ended; stopFirst: before it.
		thenStop, stopFirst bool
		wantOwnStop         bool
		end                 runstart.EndResult
	}{
		{"member abort", true, false, false, true, runstart.EndResult{Processes: 3, JobEnded: true}},
		{"service stop", false, false, false, false, runstart.EndResult{Processes: 3, JobEnded: true}},
		{"abort, then the stop", true, true, false, true, runstart.EndResult{Processes: 3, JobEnded: true}},
		{"the stop, then an abort", true, false, true, false, runstart.EndResult{Processes: 3, JobEnded: true}},
		{"count not read", true, false, false, true, runstart.EndResult{Processes: -1, JobEnded: true}},
		{"end not confirmed", true, false, false, true, runstart.EndResult{Processes: 2, JobEnded: false}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRunFixture(t)
			endWith(t, c.end)
			// The member's run context, within the service's, as a link's
			// runs get it.
			ctx := f.ss.memberRunCtx()
			fakeRunning(t, func() {
				if c.stopFirst {
					f.ss.runCancel()
				}
				if c.memberAbort {
					f.ss.abortMemberRuns()
				} else {
					f.ss.runCancel()
				}
				if c.thenStop {
					f.ss.runCancel()
				}
			})
			o := f.ss.startRun(ctx, f.h, f.prog, nil, time.Minute)
			if !o.Started || !o.Stopped || o.OwnStop != c.wantOwnStop || o.Processes != c.end.Processes || o.EndConfirmed != c.end.JobEnded {
				t.Errorf("started %v, stopped %v, own stop %v, processes %d, confirmed %v",
					o.Started, o.Stopped, o.OwnStop, o.Processes, o.EndConfirmed)
			}
		})
	}
}

// A member's abort between the arming and the launch starts nothing:
// OwnStop, no process, and nothing left to end. A service stop that
// begins after the abort keeps it so; one before it does not.
func TestRunOwnStopBeforeLaunch(t *testing.T) {
	for _, c := range []struct {
		name                string
		thenStop, stopFirst bool
		wantOwnStop         bool
	}{
		{"abort", false, false, true},
		{"abort, then the stop", true, false, true},
		{"the stop, then the abort", false, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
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
			beforeLaunch = func(ss *serviceSlots) {
				if c.stopFirst {
					ss.runCancel()
				}
				ss.abortMemberRuns()
				if c.thenStop {
					ss.runCancel()
				}
			}
			o := f.ss.startRun(ctx, f.h, f.prog, nil, time.Minute)
			if started || o.Started || !o.Stopped || o.OwnStop != c.wantOwnStop || o.Processes != 0 || !o.EndConfirmed {
				t.Errorf("launched %v; started %v, stopped %v, own stop %v, processes %d, confirmed %v",
					started, o.Started, o.Stopped, o.OwnStop, o.Processes, o.EndConfirmed)
			}
		})
	}
}

// A member's abort during the set-up (runstart.ErrStoppedBeforeResume)
// is OwnStop with nothing of the program run; a service stop after the
// abort keeps it so, one before it does not.
func TestRunOwnStopBeforeResume(t *testing.T) {
	for _, c := range []struct {
		name                string
		thenStop, stopFirst bool
		wantOwnStop         bool
	}{
		{"abort", false, false, true},
		{"abort, then the stop", true, false, true},
		{"the stop, then the abort", false, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRunFixture(t)
			ctx := f.ss.memberRunCtx()
			startProgram = func(s runstart.Spec) (*runstart.Run, error) {
				clear(s.Password)
				if c.stopFirst {
					f.ss.runCancel()
				}
				f.ss.abortMemberRuns()
				if c.thenStop {
					f.ss.runCancel()
				}
				return nil, &runstart.Error{Step: runstart.StepProgramResume, StopCut: true, Err: runstart.ErrStoppedBeforeResume}
			}
			o := f.ss.startRun(ctx, f.h, f.prog, nil, time.Minute)
			if o.Started || !o.Stopped || o.OwnStop != c.wantOwnStop {
				t.Errorf("started %v, stopped %v, own stop %v", o.Started, o.Stopped, o.OwnStop)
			}
		})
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
		thenStop     bool // the service's stop, after the abort and before Start returns
		stopFirst    bool // the service's stop, before the abort
		stopCut      bool
		started      bool
		wantOwnStop  bool
		processes    int
		jobEnded     bool
		doneOverride bool // Done gives another count than the refusal's
	}{
		{name: "cut by the abort", abort: true, stopCut: true, started: true, wantOwnStop: true, processes: 2, jobEnded: true},
		{name: "cut, end not confirmed", abort: true, stopCut: true, started: true, wantOwnStop: true, processes: 1},
		{name: "cut by the abort, then the stop", abort: true, thenStop: true, stopCut: true, started: true, wantOwnStop: true, processes: 2, jobEnded: true},
		{name: "the stop, then the abort", abort: true, stopFirst: true, stopCut: true, started: true, processes: 2, jobEnded: true},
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
				if c.stopFirst {
					f.ss.runCancel()
				}
				if c.abort {
					f.ss.abortMemberRuns()
				}
				if c.thenStop {
					f.ss.runCancel()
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
			// Done's copy of the refusal's Pending (a cleanup with nothing
			// to retry stays pending as Start left it).
			if o.RefusalSettled != c.jobEnded {
				t.Errorf("refusal settled %v, want %v", o.RefusalSettled, c.jobEnded)
			}
		})
	}
}

// A refusal after the start for which Done gave no result (its early
// returns give a zero EndResult) is not settled, even if the refusal's
// own cleanup has finished: answer then says the safe-start text, never
// that the program was stopped.
func TestRunRefusalWithoutDonesWord(t *testing.T) {
	f := newRunFixture(t)
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		clear(s.Password)
		s.AfterLogon(0, nil)
		return nil, &runstart.Error{Step: runstart.StepCwdAfterResume, Started: true, JobEnded: true, Err: errors.New("refused")}
	}
	orig := leaseDone
	t.Cleanup(func() { leaseDone = orig })
	leaseDone = func(l *runslots.Lease, r *runstart.Run, startErr, why error) (runstart.EndResult, error) {
		_, _ = orig(l, r, startErr, why)
		return runstart.EndResult{}, errors.New("runslots: the lease is already done")
	}
	o := f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Minute)
	if !o.Started || o.RefusalSettled || o.EndConfirmed {
		t.Fatalf("started %v, settled %v, confirmed %v", o.Started, o.RefusalSettled, o.EndConfirmed)
	}
	tr := &toolRuns{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	_, err := tr.answer(o)
	var re *request.Error
	if !errors.As(err, &re) || re.Text != fmt.Sprintf(launcher.TextStartedSafely, runstart.ClassResume) {
		t.Fatalf("answer: %v", err)
	}
}
