//go:build windows

package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/leash/request"
)

// fakeJob is a kept entry of another kind than a run.
type fakeJob struct {
	mu        sync.Mutex
	begun     []context.Context
	values    [][]byte
	gaveBack  int
	forgotten []any
	answer    any
	err       error
	panics    bool
	block     chan struct{} // if set, begin waits for it
}

func (j *fakeJob) begin(ctx context.Context, res *request.Result) (any, error) {
	defer res.Wipe()
	j.mu.Lock()
	j.begun = append(j.begun, ctx)
	j.values = append(j.values, append([]byte(nil), res.Run.Value...))
	block, panics := j.block, j.panics
	j.mu.Unlock()
	if block != nil {
		<-block
	}
	if panics {
		panic("a test panic")
	}
	return j.answer, j.err
}

func (j *fakeJob) giveBack() {
	j.mu.Lock()
	j.gaveBack++
	j.mu.Unlock()
}

func (j *fakeJob) forget(a any) {
	j.forgotten = append(j.forgotten, a)
}

func (j *fakeJob) counts() (begun, gaveBack, forgotten int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.begun), j.gaveBack, len(j.forgotten)
}

type fakeAnswer struct{ text string }

func valueResult(v string) *request.Result {
	return &request.Result{Op: request.OpRun, Run: &request.RunValue{ItemID: testRunItem, FieldID: "pw", Value: []byte(v)}}
}

// keptJobEntry keeps a job entry of kind under testRunID for
// testMemberSID, waiting for the vault.
func keptJobEntry(t *testing.T, tr *toolRuns, j *fakeJob) *referred {
	t.Helper()
	r := &referred{t: tr, kind: keptGitTransfer, job: j, caller: testMemberSID}
	if !tr.keep(testRunID, r, true) {
		t.Fatal("not kept")
	}
	return r
}

// waitDone waits for r's outcome to be recorded.
func waitDone(t *testing.T, r *referred) {
	t.Helper()
	for range 500 {
		r.mu.Lock()
		done := r.done
		r.mu.Unlock()
		if done {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("the entry did not end")
}

// A job entry is kept as a run is: waiting, then begun with the vault's
// late value under the member's run context, answered for keepFor, then
// forgotten (its answer and what it names) and no longer counted. Its
// answer is given only as its own kind: a run's check does not know its
// id, and a check of its kind does not know a run's.
func TestKeptJobKind(t *testing.T) {
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	bg, cancel := context.WithCancel(context.Background())
	defer cancel()
	tr.bg = bg
	emptied := 0
	tr.SetOnEmpty(func() { emptied++ })
	tr.keepFor = 50 * time.Millisecond
	ans := &fakeAnswer{"pushed"}
	j := &fakeJob{answer: ans}
	r := keptJobEntry(t, tr, j)
	ctx := withCaller(context.Background(), testMemberSID)
	if o, known, _ := tr.Status(ctx, testRunID); known || o != nil {
		t.Fatalf("a run's check knows a transfer: %+v", o)
	}
	if p, _, err := tr.lookup(ctx, testRunID, keptGitTransfer).jobOutcome(testRunID); err != nil || p == nil || !p.Waiting {
		t.Fatalf("waiting: %+v %v", p, err)
	}
	if tr.lookup(withCaller(context.Background(), "S-1-5-21-9"), testRunID, keptGitTransfer) != nil {
		t.Error("another caller reads it")
	}
	if tr.lookup(context.Background(), testRunID, keptGitTransfer) != nil {
		t.Error("a caller with no token user reads it")
	}
	r.late(testRunID, valueResult("S3cret"), nil)
	waitDone(t, r)
	if begun, gaveBack, _ := j.counts(); begun != 1 || gaveBack != 0 || string(j.values[0]) != "S3cret" || j.begun[0] != bg {
		t.Fatalf("begun %d (under the member's context: %v), given back %d", begun, j.begun[0] == bg, gaveBack)
	}
	if _, o, err := tr.lookup(ctx, testRunID, keptGitTransfer).jobOutcome(testRunID); err != nil || o != ans {
		t.Fatalf("the answer: %+v %v", o, err)
	}
	if tr.Kept() != 1 {
		t.Fatalf("kept %d", tr.Kept())
	}
	time.Sleep(200 * time.Millisecond)
	if _, _, forgotten := j.counts(); forgotten != 1 || j.forgotten[0] != ans {
		t.Fatalf("the expired answer was not forgotten: %v", j.forgotten)
	}
	if tr.Kept() != 0 || emptied != 1 || tr.lookup(ctx, testRunID, keptGitTransfer) != nil {
		t.Fatalf("after expiry: kept %d, onEmpty %d", tr.Kept(), emptied)
	}

	// A run's entry is not known to a check of the other kind.
	run := &referred{t: tr, caller: testMemberSID}
	if !tr.keep("run-id", run, true) {
		t.Fatal("not kept")
	}
	if tr.lookup(ctx, "run-id", keptGitTransfer) != nil {
		t.Error("a transfer's check knows a run")
	}
	if _, known, _ := tr.Status(ctx, "run-id"); !known {
		t.Error("a run's check does not know its run")
	}
}

// Every way a job entry ends brings the count back to zero: no value
// (given back), an error, a panic in begin (contained), a value after
// the link closed (wiped, given back), Close while waiting (given back)
// or once answered (forgotten).
func TestKeptJobEnds(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		do                      func(tr *toolRuns, r *referred)
		begun, gaveBack, forgot int
		code                    string
	}{
		{"no value", func(tr *toolRuns, r *referred) {
			r.late(testRunID, nil, &request.Error{Code: "denied"})
		}, 0, 1, 0, "denied"},
		{"begin fails", func(tr *toolRuns, r *referred) {
			r.job.(*fakeJob).err = errors.New("refused")
			r.late(testRunID, valueResult("v"), nil)
		}, 1, 0, 0, ""},
		{"begin panics", func(tr *toolRuns, r *referred) {
			r.job.(*fakeJob).panics = true
			r.late(testRunID, valueResult("v"), nil)
		}, 1, 0, 0, "run_failed"},
		{"closed, then a value", func(tr *toolRuns, r *referred) {
			tr.Close()
			r.late(testRunID, valueResult("v"), nil)
		}, 0, 1, 0, ""},
		{"closed while waiting", func(tr *toolRuns, r *referred) {
			tr.Close()
		}, 0, 1, 0, ""},
		{"closed once answered", func(tr *toolRuns, r *referred) {
			r.job.(*fakeJob).answer = &fakeAnswer{"x"}
			r.late(testRunID, valueResult("v"), nil)
			for range 500 {
				r.mu.Lock()
				d := r.done
				r.mu.Unlock()
				if d {
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
			tr.Close()
		}, 1, 0, 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
			tr.keepFor = 20 * time.Millisecond
			j := &fakeJob{}
			r := keptJobEntry(t, tr, j)
			tc.do(tr, r)
			// Recorded, then expired (or closed).
			deadline := time.Now().Add(5 * time.Second)
			for tr.Kept() != 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if tr.Kept() != 0 {
				t.Fatalf("still kept: %d", tr.Kept())
			}
			begun, gaveBack, forgot := j.counts()
			if begun != tc.begun || gaveBack != tc.gaveBack || forgot != tc.forgot {
				t.Errorf("begun %d, given back %d, forgotten %d; want %d %d %d", begun, gaveBack, forgot, tc.begun, tc.gaveBack, tc.forgot)
			}
			if tc.code != "" {
				r.mu.Lock()
				err := r.err
				r.mu.Unlock()
				if c, _ := codeOf(err); c != tc.code {
					t.Errorf("the outcome %v; want %s", err, tc.code)
				}
			}
		})
	}
}

// A job begun and still going is answered running; Close does not give
// it back (it holds its reservation until begin returns), and its answer
// is forgotten at once when it ends with no one to read it.
func TestKeptJobRunningAtClose(t *testing.T) {
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	j := &fakeJob{block: make(chan struct{}), answer: &fakeAnswer{"late"}}
	r := keptJobEntry(t, tr, j)
	r.late(testRunID, valueResult("v"), nil)
	ctx := withCaller(context.Background(), testMemberSID)
	for range 500 {
		if p, _, _ := r.jobOutcome(testRunID); p != nil && p.Text == request.TextRunRunning {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if p, _, _ := tr.lookup(ctx, testRunID, keptGitTransfer).jobOutcome(testRunID); p == nil || p.Text != request.TextRunRunning {
		t.Fatalf("not running: %+v", p)
	}
	tr.Close()
	close(j.block)
	waitDone(t, r)
	if _, gaveBack, forgot := j.counts(); gaveBack != 0 || forgot != 1 {
		t.Fatalf("given back %d, forgotten %d", gaveBack, forgot)
	}
	if tr.Kept() != 0 {
		t.Fatalf("kept %d", tr.Kept())
	}
}
