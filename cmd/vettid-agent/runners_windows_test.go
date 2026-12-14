//go:build windows

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
	installer "github.com/vettid/vettid-agent/internal/install"
)

// fakeRunnersService answers one runners request over an in-memory pipe:
// it reads the request, then gives answer (nil: closes without one).
func fakeRunnersService(t *testing.T, answer func(io.Writer, channel.RunnersRequest)) {
	t.Helper()
	origPipe, origDial := stubReadPipe, stubDial
	t.Cleanup(func() { stubReadPipe, stubDial = origPipe, origDial })
	stubReadPipe = func(string) (string, error) { return `\\.\pipe\test`, nil }
	stubDial = func(context.Context, channel.DialConfig) (io.ReadWriteCloser, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			req, err := channel.ReadRunners(server)
			if err != nil {
				return
			}
			if answer != nil {
				answer(server, req)
			}
		}()
		return client, nil
	}
}

// The hand-over's client: a dial that fails is not delivered; a request
// written whose answer is lost, or answered as maybe stored, is
// ErrHandOverNoAnswer; a refusal is neither.
func TestSendRunnersOutcomes(t *testing.T) {
	pws := [][]byte{[]byte("Aa1!-first"), []byte("Bb2@-second")}
	fakeRunnersService(t, nil)
	if _, err := sendRunners("test", pws); !errors.Is(err, installer.ErrHandOverNoAnswer) {
		t.Errorf("no answer: %v", err)
	}
	fakeRunnersService(t, func(w io.Writer, _ channel.RunnersRequest) {
		_ = channel.WriteText(w, "The runner passwords could not be stored: the folder is gone")
		_ = channel.WriteExit(w, 1)
	})
	if _, err := sendRunners("test", pws); err == nil || errors.Is(err, installer.ErrHandOverNoAnswer) {
		t.Errorf("refused: %v", err)
	}
	fakeRunnersService(t, func(w io.Writer, _ channel.RunnersRequest) {
		_ = channel.WriteText(w, "Whether the runner passwords are stored is not known: flushing passwords: a disk error")
		_ = channel.WriteExit(w, runnersMaybe)
	})
	if _, err := sendRunners("test", pws); !errors.Is(err, installer.ErrHandOverNoAnswer) {
		t.Errorf("maybe stored: %v", err)
	}
	fakeRunnersService(t, func(w io.Writer, _ channel.RunnersRequest) {
		_ = channel.WriteText(w, "The runner passwords are stored.")
		_ = channel.WriteExit(w, 0)
	})
	if _, err := sendRunners("test", pws); err != nil {
		t.Errorf("stored: %v", err)
	}
	stubDial = func(context.Context, channel.DialConfig) (io.ReadWriteCloser, error) {
		return nil, channel.ErrNoService
	}
	if _, err := sendRunners("test", pws); err == nil || errors.Is(err, installer.ErrHandOverNoAnswer) {
		t.Errorf("not delivered: %v", err)
	}
}

// The stored query sends no password and reads 0 as stored,
// runnersAbsent as none, and anything else as an error.
func TestQueryRunners(t *testing.T) {
	for _, c := range []struct {
		code   int
		stored bool
		ok     bool
	}{{0, true, true}, {runnersAbsent, false, true}, {1, false, false}} {
		fakeRunnersService(t, func(w io.Writer, req channel.RunnersRequest) {
			if len(req.Runners) != 0 {
				t.Errorf("the query carried %d passwords", len(req.Runners))
			}
			_ = channel.WriteExit(w, c.code)
		})
		stored, err := queryRunners("test")
		if stored != c.stored || (err == nil) != c.ok {
			t.Errorf("exit %d: %v, %v", c.code, stored, err)
		}
	}
	fakeRunnersService(t, nil)
	if _, err := queryRunners("test"); err == nil {
		t.Error("no answer: no error")
	}
}
