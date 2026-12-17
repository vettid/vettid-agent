//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/runstart"
)

// The service reads a run's outputs from Spec.Output, before Start
// returns: what the program wrote while Start was still running (as
// while a stdin value is written) is read, more than a pipe holds
// included, and Start is not blocked by it.
func TestRunReadsOutputsBeforeStartReturns(t *testing.T) {
	f := newRunFixture(t)
	big := bytes.Repeat([]byte("w"), 256<<10)
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		clear(s.Password)
		s.AfterLogon(0, nil)
		// Runs off the test goroutine: errors, not Fatal.
		if s.Output == nil {
			t.Error("no Output given")
			return nil, errors.New("no Output")
		}
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Error(err)
			return nil, err
		}
		errR, errW, err := os.Pipe()
		if err != nil {
			outR.Close()
			outW.Close()
			t.Error(err)
			return nil, err
		}
		s.Output(outR, errR)
		// Written before Start returns: it blocks unless already read.
		if _, err := outW.Write(big); err != nil {
			t.Errorf("writing before Start returned: %v", err)
		}
		_, _ = errW.Write([]byte("to-standard-error"))
		outW.Close()
		errW.Close()
		return &runstart.Run{Stdout: outR, Stderr: errR}, nil
	}
	done := make(chan runOutcome, 1)
	go func() { done <- f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second) }()
	select {
	case o := <-done:
		// All of it was read (the writer did not block); the answer holds
		// its first 64 KiB, said truncated.
		if !bytes.Equal(o.Output, big[:maxAnswerOutput]) || !o.Truncated || string(o.ErrOutput) != "to-standard-error" {
			t.Errorf("outputs: %d bytes of standard output (truncated %v), standard error %q", len(o.Output), o.Truncated, o.ErrOutput)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the run blocked on an output not read during Start")
	}
}

// A start refused after Output: the starter closes the files it gave
// (here, the stand-in does), the readers end, their results are taken
// and cleared, the service closes nothing again, and the outcome holds
// no output.
func TestRunRefusedAfterOutput(t *testing.T) {
	f := newRunFixture(t)
	var given [2]*os.File
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		clear(s.Password)
		s.AfterLogon(0, nil)
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Error(err)
			return nil, err
		}
		errR, errW, err := os.Pipe()
		if err != nil {
			outR.Close()
			outW.Close()
			t.Error(err)
			return nil, err
		}
		given = [2]*os.File{outR, errR}
		s.Output(outR, errR)
		_, _ = outW.Write([]byte("read before the refusal"))
		_, _ = errW.Write([]byte("and on standard error"))
		outW.Close()
		errW.Close()
		// As the starter's cleanup: the files it gave are closed.
		outR.Close()
		errR.Close()
		return nil, &runstart.Error{Step: runstart.StepSecretWrite, Started: true, Err: errors.New("a test refusal after Output")}
	}
	done := make(chan runOutcome, 1)
	go func() { done <- f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second) }()
	select {
	case o := <-done:
		if o.Err == nil || o.Output != nil || o.ErrOutput != nil || o.Truncated || o.Redacted != 0 {
			t.Errorf("the outcome: %+v", o)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the refused run did not end")
	}
	// Closed once, by the starter: a second close is refused.
	for _, g := range given {
		if g != nil && g.Close() == nil {
			t.Error("a given output was not closed by its owner, or not at all")
		}
	}
}
