//go:build windows

package main

import (
	"context"
	"errors"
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
	fl := runFiles{Inputs: []files.Input{{Name: "in.txt", Approved: 5, Data: []byte("hello")}}, Outputs: []string{"out.txt"}}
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
