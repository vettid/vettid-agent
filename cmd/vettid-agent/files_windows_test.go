//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/files"
	"github.com/vettid/vettid-agent/internal/redact"
	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runstart"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

// The inputs are in the run's work\in when the start begins; outputs
// named for a run that did not start are not read, and the outcome says
// so.
func TestRunFilesHandedIn(t *testing.T) {
	f := newRunFixture(t)
	var seen string
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		clear(s.Password)
		s.AfterLogon(0, nil)
		if r, ok := s.Folders.(*runfolders.Run); ok {
			b, err := os.ReadFile(filepath.Join(r.Path(runfolders.In), "in.txt"))
			if err == nil {
				seen = string(b)
			}
		}
		return nil, &runstart.Error{Step: runstart.StepLauncherResume, Err: errors.New("a test refusal")}
	}
	fl := runFiles{Inputs: []files.Input{{Name: "in.txt", Approved: 5, Data: []byte("hello")}}, Outputs: []string{"out.txt"}, Redact: redact.NewSet([]byte("a-test-value"))}
	o := f.ss.startRunFiles(context.Background(), f.h, f.prog, nil, time.Second, fl)
	if seen != "hello" {
		t.Errorf("work\\in\\in.txt at the start: %q", seen)
	}
	if o.Outputs != nil || o.FilesErr == nil {
		t.Errorf("a refused start's outputs: %+v, %v", o.Outputs, o.FilesErr)
	}
	if got := joined(f.ss); got != "Run slot 1: free.\nRun slot 2: free." {
		t.Errorf("the slots: %q", got)
	}
}

// Inputs that fail their check (a size not approved, a reserved name) or
// output names that do (a 17th, a bad name) take no slot and start
// nothing; a refused write into work\in starts nothing, clears the
// attempt mark and frees the slot.
func TestRunFilesRefusedBeforeStart(t *testing.T) {
	f := newRunFixture(t)
	started := 0
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		started++
		clear(s.Password)
		return nil, errors.New("not reached")
	}
	many := make([]string, files.MaxOutputs+1)
	for i := range many {
		many[i] = "o" + strings.Repeat("x", i+1)
	}
	for name, fl := range map[string]runFiles{
		"a size not approved": {Inputs: []files.Input{{Name: "a", Approved: 2, Data: []byte("abc")}}},
		"a reserved name":     {Inputs: []files.Input{{Name: "LPT³.txt"}}},
		"a 17th output":       {Outputs: many},
		"a bad output name":   {Outputs: []string{`a\b`}},
		"outputs, no value":   {Outputs: []string{"out.txt"}},
		"outputs, a cleared value": {Outputs: []string{"out.txt"}, Redact: func() redact.Set {
			s := redact.NewSet([]byte("a-test-value"))
			s.Clear()
			return s
		}()},
	} {
		o := f.ss.startRunFiles(context.Background(), f.h, f.prog, nil, time.Second, fl)
		if o.Err == nil || o.Slot != 0 || started != 0 {
			t.Errorf("%s: %+v, started %d", name, o, started)
		}
	}
	orig := writeInputs
	t.Cleanup(func() { writeInputs = orig })
	writeInputs = func(*runfolders.Run, []files.Input) error { return os.ErrPermission }
	o := f.ss.startRunFiles(context.Background(), f.h, f.prog, nil, time.Second,
		runFiles{Inputs: []files.Input{{Name: "a", Approved: 1, Data: []byte("x")}}})
	if o.Err == nil || !strings.Contains(o.Err.Error(), "could not be handed in") || started != 0 {
		t.Errorf("a refused write: %+v, started %d", o, started)
	}
	if f.attemptMarked(t, o.Slot) {
		t.Error("the attempt mark is left after a refused write")
	}
	if got := joined(f.ss); got != "Run slot 1: free.\nRun slot 2: free." {
		t.Errorf("the slots after a refused write: %q", got)
	}
}

// The copy-back reads in the slot's end and redacts only after it: what
// the read holds is the file's own bytes, and the outcome gets nothing
// until finish, which redacts them.
func TestCopyBackRedactsAfterTheRead(t *testing.T) {
	f := newRunFixture(t)
	lease, err := f.ss.slots.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Done(nil, nil)
	p := filepath.Join(lease.Folders.Path(runfolders.Out), "out.txt")
	if err := os.WriteFile(p, []byte("token=stand-in-value"), 0o600); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _ := sd.Owner()
	cb := &copyBack{names: []string{"out.txt"}, redact: redact.NewSet([]byte("stand-in-value")), runner: owner.String()}
	var o runOutcome
	cb.read(lease.Folders)
	if cb.err != nil || len(cb.out) != 1 || string(cb.out[0].Data) != "token=stand-in-value" || o.Outputs != nil {
		t.Fatalf("after the read: %+v, %v; outcome %+v", cb.out, cb.err, o.Outputs)
	}
	cb.finish(&o)
	if len(o.Outputs) != 1 || !o.Outputs[0].Redacted || string(o.Outputs[0].Data) != "token="+redact.Mark || o.FilesErr != nil {
		t.Errorf("after finish: %+v, %v", o.Outputs, o.FilesErr)
	}
	failed := &copyBack{err: errors.New("a test refusal")}
	var o2 runOutcome
	failed.finish(&o2)
	if o2.Outputs != nil || o2.FilesErr == nil {
		t.Errorf("a refused read: %+v, %v", o2.Outputs, o2.FilesErr)
	}
}

// A run refused because a run account is not denied scheduled tasks
// holds runs: the next run is refused before it takes a slot, and no
// start is made. Task folders that could not be read refuse that run
// only. The hold is latched before it is written: one whose write fails
// still holds this start.
func TestTaskDenyRunHolds(t *testing.T) {
	for _, missing := range []bool{true, false} {
		f := newRunFixture(t)
		starts := 0
		cause := errors.New("the task folder C:\\Windows\\Tasks could not be read: Access is denied.")
		if missing {
			cause = fmt.Errorf("%w: C:\\Windows\\Tasks has no deny entry for it", taskdeny.ErrMissing)
		}
		startProgram = func(s runstart.Spec) (*runstart.Run, error) {
			starts++
			clear(s.Password)
			return nil, &runstart.Error{Step: runstart.StepTaskDeny, Err: cause}
		}
		o := f.ss.startRunFiles(context.Background(), f.h, f.prog, nil, time.Second, runFiles{})
		if o.Err == nil || !strings.Contains(o.Err.Error(), "refused at task_deny") {
			t.Fatalf("missing %v: the refused run: %v", missing, o.Err)
		}
		o = f.ss.startRunFiles(context.Background(), f.h, f.prog, nil, time.Second, runFiles{})
		held := o.Err != nil && strings.HasPrefix(o.Err.Error(), "runs are held: ")
		if held != missing || (missing && starts != 1) || (!missing && starts != 2) {
			t.Errorf("missing %v: the next run: held %v, starts %d, %v", missing, held, starts, o.Err)
		}
		if missing && (!strings.Contains(o.Err.Error(), "install --repair --name ") || !strings.Contains(o.Err.Error(), "removes this pairing and installs it again")) {
			t.Errorf("the hold's text: %v", o.Err)
		}
	}
	f := newRunFixture(t)
	f.ss.pws.Close() // the hold can't be written
	why := f.ss.holdTasks(fmt.Errorf("%w: C:\\Windows\\Tasks has no deny entry for it", taskdeny.ErrMissing), 1)
	if got, held := f.ss.taskHeld(); !held || got != why.Error() {
		t.Errorf("latched: %v %q, want %q", held, got, why)
	}
}
