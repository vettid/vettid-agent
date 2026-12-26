//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// endWith makes the lease's end give res: the real end runs (so the slot
// is freed as ever) on no run, the stand-in run's mark cleared first so
// Done doesn't end it, and its result is replaced.
func endWith(t *testing.T, res runstart.EndResult) {
	t.Helper()
	orig := leaseDone
	t.Cleanup(func() { leaseDone = orig })
	leaseDone = func(l *runslots.Lease, _ *runstart.Run, startErr, why error) (runstart.EndResult, error) {
		_ = l.Started(nil)
		_, err := orig(l, nil, startErr, why)
		return res, err
	}
}

// A refused start's folder result comes from the end (Done), not from
// the refusal's own fields: the end's link and tag reach the outcome even
// when the refusal says otherwise.
func TestRunFolderReadFromTheEnd(t *testing.T) {
	for _, e := range []*runstart.Error{
		{Step: runstart.StepLauncherResume, Started: true},
		{Step: runstart.StepLauncherResume, Started: true, Pending: true, LinkRead: true, BecameLink: false, Tag: 0xa0000003},
	} {
		f := newRunFixture(t)
		endWith(t, runstart.EndResult{LinkRead: true, BecameLink: true, Tag: 0xa0000099})
		startProgram = func(s runstart.Spec) (*runstart.Run, error) {
			clear(s.Password)
			s.AfterLogon(0, nil)
			e.Err = errors.New("a test refusal after the resume")
			return nil, e
		}
		o := f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second)
		if !o.Started || !o.LinkRead || !o.BecameLink || o.Tag != 0xa0000099 {
			t.Errorf("refusal %+v: the outcome read %v, link %v, tag %#x; want the end's", e, o.LinkRead, o.BecameLink, o.Tag)
		}
	}
}

// A run that started and exited carries the end's folder result: read
// with a link and its tag, or read and clean, or not read (not known
// clean).
func TestRunLinkReadAfterARun(t *testing.T) {
	for _, res := range []runstart.EndResult{
		{Exited: true, LinkRead: true, BecameLink: true, Tag: 0xa000000c},
		{Exited: true, LinkRead: true},
		{Exited: true},
	} {
		f := newRunFixture(t)
		endWith(t, res)
		origWait := runWait
		t.Cleanup(func() { runWait = origWait })
		runWait = func(*runstart.Run) func(time.Duration) (uint32, error) {
			return func(time.Duration) (uint32, error) { return 0, nil }
		}
		startProgram = func(s runstart.Spec) (*runstart.Run, error) {
			clear(s.Password)
			s.AfterLogon(0, nil)
			outR, outW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			errR, errW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			outW.Close()
			errW.Close()
			return &runstart.Run{Stdout: outR, Stderr: errR}, nil
		}
		o := f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second)
		if !o.Started || !o.Exited || o.LinkRead != res.LinkRead || o.BecameLink != res.BecameLink || o.Tag != res.Tag {
			t.Errorf("end %+v: the outcome started %v, exited %v, read %v, link %v, tag %#x", res, o.Started, o.Exited, o.LinkRead, o.BecameLink, o.Tag)
		}
		if got := joined(f.ss); got != "Run slot 1: free.\nRun slot 2: free." {
			t.Errorf("end %+v: the slots after: %q", res, got)
		}
	}
}
