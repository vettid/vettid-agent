//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/leash/request"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runslots"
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
// runs and the hold, clears the password, removes the file and the
// logon attempt mark it began, and goes on to the caller; the slot stays
// taken.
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
	// No logon is made while arming: the attempt mark this arming began
	// goes again.
	if m, why, err := f.ss.pws.MarkOf(rr.gen, rr.lease.Slot()); err != nil || m != runslots.NotTried {
		t.Errorf("the slot's attempt mark after the panic: %v %q %v; want none", m, why, err)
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

// TestRunWaitsUntilTheDeadline: Start gets the run's time limit
// (Limit) and the service's stop (Stop), for every way, and the wait
// after it ends at the Run's Deadline, not a full limit after Start
// returned.
func TestRunWaitsUntilTheDeadline(t *testing.T) {
	const limit = 3 * time.Second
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
		var got runstart.Spec
		startProgram = func(s runstart.Spec) (*runstart.Run, error) {
			got = s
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
			// Most of the limit went to the start (the stdin write, say).
			return &runstart.Run{Stdout: outR, Stderr: errR, Deadline: time.Now().Add(300 * time.Millisecond)}, nil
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
		if got.Limit != limit || got.Stop == nil {
			t.Errorf("way %v: Limit %v, Stop %v", sec.way, got.Limit, got.Stop != nil)
		}
		if !o.TimedOut || took >= limit/2 {
			t.Errorf("way %v: timed out %v after %v; want timed out at the Run's deadline", sec.way, o.TimedOut, took)
		}
	}
}

// TestRunStdinStopAtTheCallsEnd: the Stop that cuts a blocked stdin
// write short is closed when the run's call ends, and when the service
// stops, and not before either.
func TestRunStdinStopAtTheCallsEnd(t *testing.T) {
	for _, by := range []string{"the call's end", "the service's stop"} {
		t.Run(by, func(t *testing.T) {
			f := newRunFixture(t)
			sec := runSecret{way: runstart.WayStdin, value: []byte("S3cret-stdin")}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var openBefore, closedAfter bool
			startProgram = func(s runstart.Spec) (*runstart.Run, error) {
				clear(s.Password)
				select {
				case <-s.Stop:
				default:
					openBefore = true
				}
				if by == "the call's end" {
					cancel()
				} else {
					f.ss.runCancel()
				}
				select {
				case <-s.Stop:
					closedAfter = true
				case <-time.After(5 * time.Second):
				}
				return nil, &runstart.Error{Step: runstart.StepSecretWrite, Err: errors.New("a test write cut short")}
			}
			rr, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog)
			if !ok {
				t.Fatalf("reserve: %+v", o)
			}
			pr, o, ok := f.ss.armRun(f.h, rr, nil, nil, sec, o)
			if !ok {
				t.Fatalf("arm: %+v", o)
			}
			o = f.ss.launch(ctx, f.h, pr, 3*time.Second, runFiles{}, o)
			if !openBefore || !closedAfter {
				t.Errorf("Stop open before %v, closed after %s %v", openBefore, by, closedAfter)
			}
			if o.Err == nil {
				t.Errorf("launch: %+v, want the refused write", o)
			}
		})
	}
}

// TestRunStoppedBeforeResume: a start refused because its call ended
// during the set-up (runstart.ErrStoppedBeforeResume) is a stop, as one
// before the launch: not started, stopped by its own call, and answered
// "could not be started", not as a refusal of the resume's checks; the
// slot is free after.
func TestRunStoppedBeforeResume(t *testing.T) {
	f := newRunFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		clear(s.Password)
		cancel()
		return nil, &runstart.Error{Step: runstart.StepProgramResume, StopCut: true, Err: runstart.ErrStoppedBeforeResume}
	}
	rr, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatalf("reserve: %+v", o)
	}
	pr, o, ok := f.ss.armRun(f.h, rr, nil, nil, runSecret{}, o)
	if !ok {
		t.Fatalf("arm: %+v", o)
	}
	o = f.ss.launch(ctx, f.h, pr, 3*time.Second, runFiles{}, o)
	if o.Started || !o.Stopped || !o.OwnStop {
		t.Fatalf("launch: started %v, stopped %v, own stop %v", o.Started, o.Stopped, o.OwnStop)
	}
	tr := &toolRuns{log: f.ss.log}
	var re *request.Error
	if err := tr.refusal(o.Err); !errors.As(err, &re) || re.Text != TextRunFailed {
		t.Errorf("the refusal: %v", err)
	}
	if got := joined(f.ss); got != "Run slot 1: free.\nRun slot 2: free." {
		t.Errorf("the slots after: %q", got)
	}
}

// TestArmRunSecondPanicGivesBack: a panic in arming whose cleanup panics
// again (here, clearing the attempt mark) still gives back the count of
// runs and the hold, so the service's stop does not hang on them.
func TestArmRunSecondPanicGivesBack(t *testing.T) {
	f := newRunFixture(t)
	origEnd := endAttempt
	t.Cleanup(func() { armHook, endAttempt = nil, origEnd })
	armHook = func(*runstart.Spec) {
		endAttempt = func(*runslots.Passwords, string, int) error { panic("a test panic in the cleanup") }
		panic("a test panic")
	}
	rr, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatalf("reserve: %+v", o)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic went on to the caller")
			}
		}()
		f.ss.armRun(f.h, rr, nil, nil, runSecret{way: runstart.WayEnv, name: "TOKEN", value: []byte("S3cret-env")}, o)
	}()
	endAttempt = origEnd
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
}

// TestArmRunSecretRemovalPanics: a panic in arming whose secret file's
// removal panics again still closes the program's handle, clears the
// attempt mark this arming began, and gives back the count of runs and
// the hold.
func TestArmRunSecretRemovalPanics(t *testing.T) {
	f := newRunFixture(t)
	t.Cleanup(func() { armHook, removeSecret = nil, (*runfolders.Run).RemoveSecret })
	armHook = func(*runstart.Spec) {
		removeSecret = func(*runfolders.Run) error { panic("a test panic in the cleanup") }
		panic("a test panic")
	}
	rr, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatalf("reserve: %+v", o)
	}
	// While the program is held, it can't be opened for writing.
	if w, err := os.OpenFile(f.prog, os.O_WRONLY, 0); err == nil {
		w.Close()
		t.Fatal("the program is not held while the run is reserved")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic went on to the caller")
			}
		}()
		f.ss.armRun(f.h, rr, []string{"a"}, nil, runSecret{way: runstart.WayFile, name: "TOKEN_FILE", value: []byte("S3cret-file")}, o)
	}()
	removeSecret = (*runfolders.Run).RemoveSecret
	w, err := os.OpenFile(f.prog, os.O_WRONLY, 0)
	if err != nil {
		t.Errorf("the program's handle was not closed: %v", err)
	} else {
		w.Close()
	}
	if m, why, err := f.ss.pws.MarkOf(rr.gen, rr.lease.Slot()); err != nil || m != runslots.NotTried {
		t.Errorf("the slot's attempt mark after the panic: %v %q %v; want none", m, why, err)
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
}

// A share op while a run is only reserved: the hold is taken; the value
// that arrives meanwhile starts nothing (no secret's file, no logon), the
// slot is given back, and the refusal is the share's; an armed run
// refuses the hold.
func TestArmDuringShare(t *testing.T) {
	f := newRunFixture(t)
	started := 0
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		started++
		clear(s.Password)
		s.AfterLogon(0, nil)
		return nil, &runstart.Error{Step: runstart.StepLauncherResume, Err: errors.New("a test refusal")}
	}
	rr, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatalf("reserve: %+v", o)
	}
	release, err := f.ss.shareHoldRuns()
	if err != nil {
		t.Fatalf("the share's hold with a run only reserved: %v", err)
	}
	sec := runSecret{way: runstart.WayFile, name: "TOKEN_FILE", value: []byte("S3cret-file")}
	pr, o, ok := f.ss.armRun(f.h, rr, []string{"a"}, nil, sec, o)
	if ok {
		// Started during the share: end it, so the fixture can close.
		f.ss.launch(context.Background(), f.h, pr, time.Second, runFiles{}, o)
		t.Fatal("a run was armed while a share held the slots")
	}
	if !errors.Is(o.Err, errShareInProgress) {
		t.Fatalf("armed during the share: %v %v", ok, o.Err)
	}
	if started != 0 || f.attemptMarked(t, 1) {
		t.Error("a start or a logon attempt during the share")
	}
	if _, err := os.Stat(filepath.Join(rr.lease.Folders.Path(runfolders.Secret), secretFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the secret's file: %v", err)
	}
	if got := joined(f.ss); got != "Run slot 1: free.\nRun slot 2: free." {
		t.Errorf("the slots after the refused start: %q", got)
	}
	tr := &toolRuns{log: f.ss.log}
	var re *request.Error
	if err := tr.refusal(o.Err); !errors.As(err, &re) || re.Text != TextShareInProgress {
		t.Errorf("the refusal: %v", err)
	}
	release()

	// Armed: the hold is refused.
	rr, o, ok = f.ss.reserveRun(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatalf("reserve: %+v", o)
	}
	if err := rr.lease.Arm(); err != nil {
		t.Fatal(err)
	}
	var busy *runBusyError
	if _, err := f.ss.shareHoldRuns(); !errors.As(err, &busy) || !busy.live {
		t.Errorf("the hold with a run armed: %v", err)
	}
	if err := f.ss.releaseRun(f.h, rr); err != nil {
		t.Fatal(err)
	}
}

// With no run slots, the share's refusal says why.
func TestShareHoldNoSlots(t *testing.T) {
	ss := &serviceSlots{why: "the slots' folder can't be opened"}
	_, err := ss.shareHoldRuns()
	if got := shareBusyText(err); !strings.Contains(got, "the slots' folder can't be opened") {
		t.Errorf("text: %q", got)
	}
}

// TestArmMemberCwd: a member-folder cwd's share is read once the run is
// armed. A read-only entry in a share with write is refused there, before
// any logon or start; in a read-only share the run is armed with the
// folder as given, held within the deeper of the entry and the share,
// and the read-only check asked for.
func TestArmMemberCwd(t *testing.T) {
	f := newRunFixture(t)
	var got []runstart.Spec
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		got = append(got, s)
		clear(s.Password)
		s.AfterLogon(0, nil)
		return nil, &runstart.Error{Step: runstart.StepLauncherResume, Err: errors.New("a test refusal")}
	}
	writeShares(t, f.dir, `{"shares":[{"folder":"C:\\m\\rw","write":true,"state":"final"},{"folder":"C:\\m\\ro","write":false,"state":"final"}]}`)

	rr, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatalf("reserve: %+v", o)
	}
	rr.cwd = &memberCwd{path: `C:\m\rw\src`, entry: request.CatalogFolder{Path: `C:\m\rw`}}
	pr, o, ok := f.ss.armRun(f.h, rr, nil, nil, runSecret{}, o)
	if ok {
		// Armed: end it, so the fixture can close.
		f.ss.launch(context.Background(), f.h, pr, time.Second, runFiles{}, o)
		t.Fatal("a read-only entry in a share with write was armed")
	}
	var re *request.Error
	if err := (&toolRuns{log: f.ss.log}).refusal(o.Err); !errors.As(err, &re) || re.Code != "cwd_not_allowed" || re.Where != "cwd" ||
		re.Text != fmt.Sprintf(TextCwdReadOnly, `C:\m\rw`, `C:\m\rw`, "test") {
		t.Errorf("the refusal: %v", err)
	}
	if len(got) != 0 || f.attemptMarked(t, 1) {
		t.Error("a start or a logon attempt for a refused cwd")
	}
	if s := joined(f.ss); s != "Run slot 1: free.\nRun slot 2: free." {
		t.Errorf("the slots after the refusal: %q", s)
	}

	rr, o, ok = f.ss.reserveRun(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatalf("reserve: %+v", o)
	}
	rr.cwd = &memberCwd{path: `C:\m\ro\src\x`, entry: request.CatalogFolder{Path: `C:\m\ro\src`}}
	pr, o, ok = f.ss.armRun(f.h, rr, nil, nil, runSecret{}, o)
	if !ok {
		t.Fatalf("armed in a read-only share: %v", o.Err)
	}
	if pr.spec.Cwd != `C:\m\ro\src\x` || pr.spec.CwdWithin != `C:\m\ro\src` || pr.spec.CwdEntry != `C:\m\ro\src` || pr.spec.CwdShared != `C:\m\ro` || !pr.spec.ReadOnly || pr.shared != `C:\m\ro` {
		t.Errorf("spec cwd %q within %q entry %q shared %q read-only %v, shared %q", pr.spec.Cwd, pr.spec.CwdWithin, pr.spec.CwdEntry, pr.spec.CwdShared, pr.spec.ReadOnly, pr.shared)
	}
	o = f.ss.launch(context.Background(), f.h, pr, time.Second, runFiles{}, o)
	if len(got) != 1 || got[0].Cwd != `C:\m\ro\src\x` {
		t.Errorf("started with %+v", got)
	}

	// A cwd written with / (VAULT-MESSAGING §10.11: / separates as \
	// does): the launcher is given \, and its command line parses.
	rr, o, ok = f.ss.reserveRun(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatalf("reserve: %+v", o)
	}
	rr.cwd = &memberCwd{path: `C:/m/ro/src/x`, entry: request.CatalogFolder{Path: `C:/m/ro/src`}}
	pr, o, ok = f.ss.armRun(f.h, rr, nil, nil, runSecret{}, o)
	if !ok {
		t.Fatalf("armed with a /: %v", o.Err)
	}
	if pr.spec.Cwd != `C:\m\ro\src\x` || pr.spec.CwdEntry != `C:/m/ro/src` {
		t.Errorf("spec cwd %q entry %q", pr.spec.Cwd, pr.spec.CwdEntry)
	}
	if _, err := launcher.ParseArgs([]string{"-report", `\\.\pipe\vettid-run-0123456789abcdef`, "-service", "S-1-5-18",
		"-cwd", pr.spec.Cwd, "-program", `C:\tools\git.exe`, "-cmdline", "git"}); err != nil {
		t.Errorf("the launcher refuses the cwd it is given: %v", err)
	}
	f.ss.launch(context.Background(), f.h, pr, time.Second, runFiles{}, o)
}

// TestLaunchMapsCwdStep: launch gives a start refused at a working-folder
// step its member-folder answer (cwdStepRefused), and leaves a work/
// run's refusal as it is.
func TestLaunchMapsCwdStep(t *testing.T) {
	f := newRunFixture(t)
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		clear(s.Password)
		s.AfterLogon(0, nil)
		return nil, &runstart.Error{Step: runstart.StepCwdCase, Err: errors.New("a test refusal")}
	}
	writeShares(t, f.dir, `{"shares":[{"folder":"C:\\m\\ro","write":false,"state":"final"}]}`)
	for _, member := range []bool{true, false} {
		rr, o, ok := f.ss.reserveRun(context.Background(), f.h, f.prog)
		if !ok {
			t.Fatalf("reserve: %+v", o)
		}
		if member {
			rr.cwd = &memberCwd{path: `C:\m\ro\src`, entry: request.CatalogFolder{Path: `C:\m\ro`}}
		}
		pr, o, ok := f.ss.armRun(f.h, rr, nil, nil, runSecret{}, o)
		if !ok {
			t.Fatalf("arm (member %v): %v", member, o.Err)
		}
		o = f.ss.launch(context.Background(), f.h, pr, time.Second, runFiles{}, o)
		code, text := codeOf((&toolRuns{log: f.ss.log}).refusal(o.Err))
		switch {
		case member && (code != "cwd_not_allowed" || text != TextCwdCase):
			t.Errorf("member folder: %q %q", code, text)
		case !member && (code != "run_failed" || text == TextCwdCase):
			t.Errorf("work/: %q %q", code, text)
		}
	}
}
