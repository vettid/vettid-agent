//go:build windows && runtest

package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/vettid/vettid-agent/internal/gittransfer"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"

	"golang.org/x/sys/windows"
)

// A git command's refusal with its cleanup pending is recorded as soon as
// the starter returns it: a panic in what follows (here the logon
// attempt mark's end) still leaves Close handing it to Done, not the
// slot kept as for a start that never returned. Its cleanup failing once
// at Done keeps the slot out of use; Tidy finishes it and frees it.
func TestGitRefusalRecordedFirst(t *testing.T) {
	f := newRunFixture(t)
	// This build sets the runners' stat entries when the slots open, and
	// the fixture's runner is the test's own account, which an elevated
	// run's entries refuse; not what is tested here. The slots are
	// opened again in a new state folder with no run account found
	// (no entries); the look-up is the fixture's again for the starts.
	f.ss.Close()
	dir, svc := testStateDir(t)
	fixtureSID := localSID
	localSID = func(string, int) (*windows.SID, bool, error) { return nil, false, nil }
	f.dir, f.logon.dir = dir, dir
	f.ss = openSlots("test", dir, svc, testLog)
	if err := f.ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	f.ss.Close()
	f.ss = openSlots("test", dir, svc, testLog)
	localSID = fixtureSID
	t.Cleanup(f.ss.Close)
	useGitStandIn(t)
	var tries atomic.Int32
	refusal := runstart.PendingError(runstart.StepLauncherResume, errors.New("a refusal after the launcher's creation"), func() error {
		if tries.Add(1) == 1 {
			return errors.New("the job could not be confirmed empty yet")
		}
		return nil
	})
	startProgram = func(spec runstart.Spec) (*runstart.Run, error) {
		clear(spec.Password)
		return nil, refusal // no logon: the mark's end follows
	}
	origEnd := endAttempt
	t.Cleanup(func() { endAttempt = origEnd })
	endAttempt = func(*runslots.Passwords, string, int) error { panic("a test panic after the starter") }
	g, o, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatalf("reserveGit: %v", o.Err)
	}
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
	slot := g.rr.lease.Slot()
	if err := g.Close(); errors.Is(err, errGitStartNotEnded) {
		t.Fatalf("Close took the returned refusal for a start that never returned: %v", err)
	}
	if st := f.ss.slots.Status()[slot-1]; st.State != runslots.OutOfUse || tries.Load() != 1 {
		t.Fatalf("after Close: %v (%s), %d cleanups; want out of use after one failed cleanup", st.State, st.Reason, tries.Load())
	}
	if st := f.ss.slots.Tidy()[slot-1]; st.State != runslots.Free || tries.Load() != 2 {
		t.Fatalf("after Tidy: %v (%s), %d cleanups; want free", st.State, st.Reason, tries.Load())
	}
}
