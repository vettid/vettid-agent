//go:build windows

package runstart

import (
	"errors"
	"testing"

	"github.com/vettid/vettid-agent/internal/launcher"
)

// TestStartRefusesAnIncompleteSpec: without Folders or Record, or with an
// unknown Way, Start refuses before anything is made.
func TestStartRefusesAnIncompleteSpec(t *testing.T) {
	var calls []string
	f, r := testFolders{calls: &calls}, testRecord{calls: &calls}
	for _, s := range []Spec{
		{Record: r},
		{Folders: f},
		{Folders: f, Record: r, Way: WayStdin + 1},
		{Folders: f, Record: r, Way: -1},
	} {
		if run, err := Start(s); run != nil || !errors.Is(err, errBadSpec) {
			t.Errorf("Start(%+v) = %v, %v; want %v", s, run, err, errBadSpec)
		}
	}
	if len(calls) != 0 {
		t.Errorf("calls %v, want none", calls)
	}
}

// TestErrorText: a program that started is said to be stopped only once
// its end is confirmed; while the cleanup is pending the safe-start text
// with "the resume" is shown.
func TestErrorText(t *testing.T) {
	for _, c := range []struct {
		e    Error
		want string
	}{
		{Error{Step: StepCwdAfterResume, Started: true}, TextStopped},
		{Error{Step: StepCwdAfterResume, Started: true, Pending: true}, "The program could not be started safely (the resume)."},
		{Error{Step: StepSecretWrite, Started: true, Pending: true}, "The program could not be started safely (the resume)."},
		{Error{Step: launcher.StepCwdEntriesDenied}, launcher.TextEntriesDenied},
		{Error{Step: StepLauncherGone, Pending: true}, "The program could not be started safely (the lock)."},
	} {
		if got, ok := c.e.Text(); got != c.want || !ok {
			t.Errorf("%+v: Text() = %q, %v; want %q", c.e, got, ok, c.want)
		}
	}
}

// TestErrorFinish: Finish runs the pending cleanup again until it
// succeeds, then clears Pending; with nothing pending it does nothing.
func TestErrorFinish(t *testing.T) {
	tries := 0
	e := &Error{Step: StepCwdAfterResume, Started: true, Pending: true, Err: errors.New("x")}
	e.retry = func() error {
		tries++
		if tries < 2 {
			return errors.New("still pending")
		}
		return nil
	}
	if err := e.Finish(); err == nil || !e.Pending {
		t.Fatalf("first Finish: %v, pending %v", err, e.Pending)
	}
	if err := e.Finish(); err != nil || e.Pending {
		t.Fatalf("second Finish: %v, pending %v", err, e.Pending)
	}
	if err := e.Finish(); err != nil || tries != 2 {
		t.Fatalf("third Finish: %v, tries %d", err, tries)
	}
	if got, _ := e.Text(); got != TextStopped {
		t.Errorf("after Finish: %q", got)
	}
}
