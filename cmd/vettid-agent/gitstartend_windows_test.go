//go:build windows

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/gittransfer"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"

	"golang.org/x/sys/windows"
)

// A git command's start that doesn't end cleanly never frees its slot
// at Close: a panic during the start (nothing known of its job) leaves
// the lease taken and shares refused; a refusal with its cleanup
// pending that no Wait or End finished is given to Done, which
// finishes it before the slot is freed.
func TestGitCloseAfterAStartNotEnded(t *testing.T) {
	t.Run("a panic during the start", func(t *testing.T) {
		f := newRunFixture(t)
		useGitStandIn(t)
		startProgram = func(spec runstart.Spec) (*runstart.Run, error) {
			clear(spec.Password)
			spec.AfterLogon(0, nil)
			panic("a start that panics")
		}
		g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
		if !ok {
			t.Fatal("reserveGit")
		}
		c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "init", "-q"}, Env: []string{"PATH=x"}, Dir: g.Work()}
		func() {
			defer func() { _ = recover() }()
			g.Start(gitCtx(t), c)
		}()
		if err := g.Close(); !errors.Is(err, errGitStartNotEnded) {
			t.Fatalf("Close: %v", err)
		}
		// As an ordinary run's interrupted start: the lease stays taken
		// (a process of it may be left), no run takes the slot, and a
		// share is refused as while a run lives.
		if st := f.ss.slots.Status()[g.rr.lease.Slot()-1]; st.State != runslots.InUse {
			t.Fatalf("after Close: %v (%s); want the slot kept taken", st.State, st.Reason)
		}
		release, err := f.ss.slots.HoldForShare()
		var busy *runslots.ShareBusyError
		if err == nil {
			release()
		}
		if !errors.As(err, &busy) || !busy.Live || busy.Slot != g.rr.lease.Slot() {
			t.Fatalf("HoldForShare after the panic: %v", err)
		}
	})
	t.Run("a pending refusal never waited", func(t *testing.T) {
		f := newRunFixture(t)
		useGitStandIn(t)
		refusal := &runstart.Error{Step: runstart.StepCwdAfterResume, Started: true, Pending: true, Err: errors.New("a check after the resume")}
		startProgram = func(spec runstart.Spec) (*runstart.Run, error) {
			clear(spec.Password)
			spec.AfterLogon(0, nil)
			return nil, refusal
		}
		var gotStartErr error
		orig := leaseDone
		t.Cleanup(func() { leaseDone = orig })
		leaseDone = func(l *runslots.Lease, r *runstart.Run, startErr, why error) (runstart.EndResult, error) {
			gotStartErr = startErr
			// The refusal's cleanup, as Done finishes it, confirmed.
			return orig(l, r, nil, why)
		}
		g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
		if !ok {
			t.Fatal("reserveGit")
		}
		c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "fetch"}, Env: []string{"PATH=x"}, Dir: g.Work()}
		if p, err := g.Start(gitCtx(t), c); err != nil || p == nil {
			t.Fatalf("Start: %v", err)
		}
		g.Close()
		if gotStartErr != refusal {
			t.Fatalf("Done got %v; want the pending refusal", gotStartErr)
		}
		if st := f.ss.slots.Status()[g.rr.lease.Slot()-1]; st.State != runslots.Free {
			t.Fatalf("after Close with the cleanup confirmed: %v (%s)", st.State, st.Reason)
		}
	})
	t.Run("a command ended", func(t *testing.T) {
		f := newRunFixture(t)
		useGitStandIn(t)
		g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
		if !ok {
			t.Fatal("reserveGit")
		}
		c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "init", "-q"}, Env: []string{"PATH=x"}, Dir: g.Work()}
		if werr, eerr := runCmd(t, g, gitCtx(t), c); werr != nil || eerr != nil {
			t.Fatal(werr, eerr)
		}
		g.Close()
		if st := f.ss.slots.Status()[g.rr.lease.Slot()-1]; st.State != runslots.Free {
			t.Fatalf("after Close: %v (%s)", st.State, st.Reason)
		}
	})
}

// A git command's set-up stops with the service's own end, as a run's
// does, not only with the transfer's context.
func TestGitSetupStopsWithTheService(t *testing.T) {
	f := newRunFixture(t)
	useGitStandIn(t)
	inStart := make(chan struct{})
	startProgram = func(spec runstart.Spec) (*runstart.Run, error) {
		clear(spec.Password)
		spec.AfterLogon(0, nil)
		close(inStart)
		select {
		case <-spec.Stop:
		case <-time.After(10 * time.Second):
			return nil, errors.New("the stop never came")
		}
		return nil, &runstart.Error{Step: runstart.StepProgramResume, Err: runstart.ErrStoppedBeforeResume}
	}
	g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatal("reserveGit")
	}
	defer g.Close()
	c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "init", "-q"}, Env: []string{"PATH=x"}, Dir: g.Work()}
	go func() { <-inStart; f.ss.runCancel() }()
	_, err := g.Start(gitCtx(t), c) // its own context never ends
	if !errors.Is(err, runstart.ErrStoppedBeforeResume) {
		t.Fatalf("Start: %v; want stopped by the service's end", err)
	}
}

// A panic while the command's spec is made (under the service's read
// lock, before the starter) releases that lock, and costs no slot: no
// start was tried, so Close frees it.
func TestGitSpecPanicReleasesTheLock(t *testing.T) {
	f := newRunFixture(t)
	useGitStandIn(t)
	g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatal("reserveGit")
	}
	// runSpec's look-up of the runner account panics: after the arming,
	// under the service's read lock.
	origSID := localSID
	t.Cleanup(func() { localSID = origSID })
	inLookup := false
	localSID = func(string, int) (*windows.SID, bool, error) {
		inLookup = true
		panic("a test panic while the spec is made")
	}
	c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "init", "-q"}, Env: []string{"PATH=x"}, Dir: g.Work()}
	panicked := func() (p any) {
		defer func() { p = recover() }()
		g.Start(gitCtx(t), c)
		return nil
	}()
	localSID = origSID
	if panicked == nil || !inLookup {
		t.Fatalf("no panic in the spec's making (%v)", panicked)
	}
	if !f.ss.mu.TryLock() {
		t.Fatal("the service's lock is still held after the panic")
	}
	f.ss.mu.Unlock()
	if err := g.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if st := f.ss.slots.Status()[g.rr.lease.Slot()-1]; st.State != runslots.Free {
		t.Fatalf("after Close: %v (%s); want free", st.State, st.Reason)
	}
}

// A panic after the command's logon attempt mark was begun and before
// the starter: no logon was tried, so the mark goes, and Close frees the
// slot (no start may have happened).
func TestGitArmingPanicClearsItsMark(t *testing.T) {
	f := newRunFixture(t)
	useGitStandIn(t)
	t.Cleanup(func() { armHook = nil })
	armHook = func(*runstart.Spec) { panic("a test panic before the starter") }
	g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatal("reserveGit")
	}
	slot := g.rr.lease.Slot()
	c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "fetch"}, Env: []string{"PATH=x"}, Dir: g.Work()}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("no panic")
			}
		}()
		g.Start(gitCtx(t), c)
	}()
	armHook = nil
	if m, why, err := f.ss.pws.MarkOf(g.rr.gen, slot); err != nil || m != runslots.NotTried {
		t.Errorf("the slot's attempt mark after the panic: %v %q %v; want none", m, why, err)
	}
	if err := g.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if st := f.ss.slots.Status()[slot-1]; st.State != runslots.Free {
		t.Errorf("after Close the slot is %v (%s); want free", st.State, st.Reason)
	}
}

// A refusal with nothing left is recorded as such at once: a panic in
// what follows (here the logon attempt mark's end) leaves no job that
// may exist, and Close frees the slot.
func TestGitCleanRefusalThenPanicFreesTheSlot(t *testing.T) {
	f := newRunFixture(t)
	useGitStandIn(t)
	startProgram = func(spec runstart.Spec) (*runstart.Run, error) {
		clear(spec.Password)
		return nil, errors.New("a clean refusal before the logon")
	}
	origEnd := endAttempt
	t.Cleanup(func() { endAttempt = origEnd })
	endAttempt = func(*runslots.Passwords, string, int) error { panic("a test panic after the starter") }
	g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatal("reserveGit")
	}
	slot := g.rr.lease.Slot()
	c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "fetch"}, Env: []string{"PATH=x"}, Dir: g.Work()}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("no panic")
			}
		}()
		g.Start(gitCtx(t), c)
	}()
	endAttempt = origEnd
	if err := g.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if st := f.ss.slots.Status()[slot-1]; st.State != runslots.Free {
		t.Errorf("after Close the slot is %v (%s); want free", st.State, st.Reason)
	}
}
