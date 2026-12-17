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
		if !bytes.Equal(o.Output, big) || string(o.ErrOutput) != "to-standard-error" {
			t.Errorf("outputs: %d bytes of standard output, standard error %q", len(o.Output), o.ErrOutput)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the run blocked on an output not read during Start")
	}
}
