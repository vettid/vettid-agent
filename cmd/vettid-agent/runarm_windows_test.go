//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// A tool's run: reserveRun takes the slot and holds the program, and
// neither marks a logon attempt nor reads the password; releaseRun gives
// the slot back with no mark left; armRun gives the spec the secret by
// its way (a file's in the run's secret/ folder, its path in the
// variable and in place of each {secret_file} argument).
func TestRunReservedThenArmed(t *testing.T) {
	f := newRunFixture(t)
	f.ss.run.vars = []runs.Var{{Name: "OPVAR", Value: "op"}}
	started := 0
	var got runstart.Spec
	var fileValue []byte
	var fileErr error
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		started++
		got = s
		got.Value = slices.Clone(s.Value)
		if s.Way == runstart.WayFile {
			fileValue, fileErr = os.ReadFile(filepath.Join(s.Folders.(*runfolders.Run).Path(runfolders.Secret), secretFileName))
		}
		clear(s.Password)
		s.AfterLogon(0, nil)
		return nil, &runstart.Error{Step: runstart.StepLauncherResume, Err: errors.New("a test refusal")}
	}
	rr, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog)
	if !ok || o.Slot != 1 || rr.path != f.prog || len(rr.sha) != 64 {
		t.Fatalf("reserve: %+v %v", o, ok)
	}
	if f.attemptMarked(t, 1) || started != 0 {
		t.Error("a reserved run marked a logon attempt or started")
	}
	if got := joined(f.ss); got != "Run slot 1: in use.\nRun slot 2: free." {
		t.Errorf("the slots while reserved: %q", got)
	}
	if err := f.ss.releaseRun(f.h, rr); err != nil {
		t.Fatal(err)
	}
	if got := joined(f.ss); got != "Run slot 1: free.\nRun slot 2: free." || f.attemptMarked(t, 1) {
		t.Errorf("the slots after the release: %q", got)
	}
	for _, sec := range []runSecret{
		{way: runstart.WayEnv, name: "TOKEN", value: []byte("S3cret-env")},
		{way: runstart.WayStdin, value: []byte("S3cret-stdin")},
		{way: runstart.WayFile, name: "TOKEN_FILE", value: []byte("S3cret-file")},
	} {
		rr, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog)
		if !ok {
			t.Fatalf("reserve: %+v", o)
		}
		pr, o, ok := f.ss.armRun(f.h, rr, []string{"a", "{secret_file}"}, []runs.Var{{Name: "REQ", Value: "r"}}, sec, o)
		if !ok {
			t.Fatalf("arm %v: %+v", sec.way, o)
		}
		f.ss.launch(context.Background(), f.h, pr, time.Second, runFiles{}, o)
		if got.Way != sec.way {
			t.Errorf("way %v: the spec's %v", sec.way, got.Way)
		}
		// §4.9's order: the service's and the operator's variables, then
		// the request's, then (file) the secret's.
		op, req := slices.Index(got.Env, "OPVAR=op"), slices.Index(got.Env, "REQ=r")
		if op < 0 || req != op+1 {
			t.Errorf("way %v: the environment %q", sec.way, got.Env)
		}
		if sec.way == runstart.WayFile && !strings.HasPrefix(got.Env[len(got.Env)-1], "TOKEN_FILE=") || sec.way != runstart.WayFile && req != len(got.Env)-1 {
			t.Errorf("way %v: the environment's end %q", sec.way, got.Env)
		}
		switch sec.way {
		case runstart.WayEnv:
			if got.SecretName != "TOKEN" || string(got.Value) != "S3cret-env" || !strings.HasSuffix(got.CmdLine, " a {secret_file}") {
				t.Errorf("env: %q %q %q", got.SecretName, got.Value, got.CmdLine)
			}
		case runstart.WayStdin:
			if got.SecretName != "" || string(got.Value) != "S3cret-stdin" {
				t.Errorf("stdin: %q %q", got.SecretName, got.Value)
			}
		case runstart.WayFile:
			path := filepath.Join(got.Folders.(*runfolders.Run).Path(runfolders.Secret), secretFileName)
			if len(got.Value) != 0 || !slices.Contains(got.Env, "TOKEN_FILE="+path) || !strings.HasSuffix(got.CmdLine, " a "+path) {
				t.Errorf("file: %q %q %q", got.Value, got.Env, got.CmdLine)
			}
			if fileErr != nil || string(fileValue) != "S3cret-file" {
				t.Errorf("the secret's file: %q %v", fileValue, fileErr)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the secret's file after the run: %v", err)
			}
		}
	}
	if got := joined(f.ss); got != "Run slot 1: free.\nRun slot 2: free." {
		t.Errorf("the slots after the runs: %q", got)
	}
}

// A third run is refused with errTwoRunning while both slots hold runs,
// and with errSlotOutOfUse when no slot is free and one is out of use.
func TestRunNoFreeSlot(t *testing.T) {
	f := newRunFixture(t)
	a, _, ok1 := f.ss.reserveRun(context.Background(), f.h, f.prog)
	b, _, ok2 := f.ss.reserveRun(context.Background(), f.h, f.prog)
	if !ok1 || !ok2 {
		t.Fatal("two reserves")
	}
	if _, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog); ok || !errors.Is(o.Err, errTwoRunning) || errors.Is(o.Err, errSlotOutOfUse) {
		t.Errorf("a third run: %v", o.Err)
	}
	if err := f.ss.releaseRun(f.h, a); err != nil {
		t.Fatal(err)
	}
	if err := f.ss.slots.Unusable(1, errors.New("a test reason")); err != nil {
		t.Fatal(err)
	}
	if _, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog); ok || !errors.Is(o.Err, errSlotOutOfUse) || errors.Is(o.Err, errTwoRunning) {
		t.Errorf("a run with one slot out of use and one busy: %v", o.Err)
	}
	if err := f.ss.releaseRun(f.h, b); err != nil {
		t.Fatal(err)
	}
}

// TestArmRunPanicGivesBack: a panic inside armRun, once the secret's file
// is written and the runner's password read, gives back the count of
// runs and the hold, clears the password and removes the file, and goes
// on to the caller; the slot stays taken.
func TestArmRunPanicGivesBack(t *testing.T) {
	f := newRunFixture(t)
	t.Cleanup(func() { armHook = nil })
	var password []byte
	armHook = func(s *runstart.Spec) {
		password = s.Password
		panic("a test panic")
	}
	rr, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatalf("reserve: %+v", o)
	}
	secretPath := filepath.Join(rr.lease.Folders.Path(runfolders.Secret), secretFileName)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic did not go on to the caller")
			}
		}()
		f.ss.armRun(f.h, rr, []string{"a"}, nil, runSecret{way: runstart.WayFile, name: "TOKEN_FILE", value: []byte("S3cret-file")}, o)
	}()
	if len(password) == 0 || strings.Trim(string(password), "\x00") != "" {
		t.Errorf("the runner's password was not cleared (%d bytes)", len(password))
	}
	if _, err := os.Lstat(secretPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the secret's file: %v, want it gone", err)
	}
	done := make(chan struct{})
	go func() { f.ss.runs.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the count of runs was not given back")
	}
	deadline := time.Now().Add(5 * time.Second)
	for holds, _ := f.h.now(); holds != 0; holds, _ = f.h.now() {
		if time.Now().After(deadline) {
			t.Fatalf("holds %d, want 0", holds)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := joined(f.ss); got != "Run slot 1: in use.\nRun slot 2: free." {
		t.Errorf("the slots: %q", got)
	}
}

// TestRunStdinWithinTimeLimit: the run's time limit covers its start, the
// stdin write included: Start gets the limit as StdinTimeout for a stdin
// run, and the wait after it gets only what is left.
func TestRunStdinWithinTimeLimit(t *testing.T) {
	const limit, startTakes = 1500 * time.Millisecond, 900 * time.Millisecond
	for _, sec := range []runSecret{
		{way: runstart.WayStdin, value: []byte("S3cret-stdin")},
		{way: runstart.WayEnv, name: "TOKEN", value: []byte("S3cret-env")},
	} {
		f := newRunFixture(t)
		origWait := runWait
		t.Cleanup(func() { runWait = origWait })
		runWait = func(*runstart.Run) func(time.Duration) (uint32, error) {
			return func(d time.Duration) (uint32, error) {
				time.Sleep(d)
				return 0, runstart.ErrNotExited
			}
		}
		var stdinTimeout time.Duration
		startProgram = func(s runstart.Spec) (*runstart.Run, error) {
			stdinTimeout = s.StdinTimeout
			clear(s.Password)
			s.AfterLogon(0, nil)
			time.Sleep(startTakes) // the stdin write, say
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
			return &runstart.Run{Stdout: outR, Stderr: errR}, nil
		}
		endWith(t, runstart.EndResult{JobEmpty: true})
		rr, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog)
		if !ok {
			t.Fatalf("reserve: %+v", o)
		}
		pr, o, ok := f.ss.armRun(f.h, rr, nil, nil, sec, o)
		if !ok {
			t.Fatalf("arm: %+v", o)
		}
		began := time.Now()
		o = f.ss.launch(context.Background(), f.h, pr, limit, runFiles{}, o)
		took := time.Since(began)
		want := time.Duration(0)
		if sec.way == runstart.WayStdin {
			want = limit
		}
		if stdinTimeout != want {
			t.Errorf("way %v: StdinTimeout %v, want %v", sec.way, stdinTimeout, want)
		}
		// The wait had limit-startTakes left, not limit: the whole run
		// ends near limit, well before limit+startTakes.
		if !o.TimedOut || took >= limit+startTakes/2 {
			t.Errorf("way %v: timed out %v after %v; want timed out within %v", sec.way, o.TimedOut, took, limit+startTakes/2)
		}
	}
}
