//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/leash/request"
)

var fakeTexts = keptTexts{pending: "transfer waiting", starting: "transfer starting", running: "transfer running", interrupted: "transfer interrupted"}

// fakeJob is a kept entry of another kind than a run. It keeps the
// value's own buffer, never wipes it (the keeper must), locks its own
// fields, and signals each release.
type fakeJob struct {
	mu       sync.Mutex
	begun    []context.Context
	values   [][]byte // the buffers begin was given, not copies
	releases []bool   // each release's started
	answer   *fakeAnswer
	err      error
	panics   bool
	// releasePanics: release panics after recording itself.
	releasePanics bool
	block         chan struct{} // if set, begin waits for it
	inBegin       chan struct{} // if set, closed when begin is entered
	released      chan struct{} // closed at the first release
}

func newFakeJob() *fakeJob { return &fakeJob{released: make(chan struct{})} }

func (j *fakeJob) kind() keptKind   { return keptGitTransfer }
func (j *fakeJob) texts() keptTexts { return fakeTexts }

func (j *fakeJob) begin(ctx context.Context, res *request.Result) (keptAnswer, error) {
	j.mu.Lock()
	j.begun = append(j.begun, ctx)
	j.values = append(j.values, res.Run.Value)
	block, panics, a, err, in := j.block, j.panics, j.answer, j.err, j.inBegin
	j.mu.Unlock()
	if in != nil {
		close(in)
	}
	if block != nil {
		<-block
	}
	if panics {
		panic("a test panic")
	}
	if a == nil {
		return nil, err
	}
	return a, err
}

func (j *fakeJob) release(started bool) {
	j.mu.Lock()
	j.releases = append(j.releases, started)
	first := len(j.releases) == 1
	panics := j.releasePanics
	j.mu.Unlock()
	if first {
		close(j.released)
	}
	if panics {
		panic("a release that panics")
	}
}

func (j *fakeJob) state() (begun int, releases []bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.begun), append([]bool(nil), j.releases...)
}

// fakeAnswer is a job's answer: text is zeroed when forgotten.
type fakeAnswer struct {
	mu        sync.Mutex
	text      []byte
	hold      bool
	forgotten int
	panics    bool
	// holdPanics: holds panics.
	holdPanics bool
	gone       chan struct{} // closed at the first forget
}

func newFakeAnswer(text string) *fakeAnswer {
	return &fakeAnswer{text: []byte(text), gone: make(chan struct{})}
}

func (a *fakeAnswer) copy() keptAnswer {
	a.mu.Lock()
	defer a.mu.Unlock()
	return &fakeAnswer{text: bytes.Clone(a.text), gone: make(chan struct{})}
}

func (a *fakeAnswer) holds() bool {
	if a.holdPanics {
		panic("a holds that panics")
	}
	return a.hold
}

func (a *fakeAnswer) forget() {
	a.mu.Lock()
	clear(a.text)
	a.forgotten++
	first := a.forgotten == 1
	panics := a.panics
	a.mu.Unlock()
	if first {
		close(a.gone)
	}
	if panics {
		panic("a forget that panics")
	}
}

func (a *fakeAnswer) forgets() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.forgotten
}

func valueResult(v string) *request.Result {
	return &request.Result{Op: request.OpRun, Run: &request.RunValue{ItemID: testRunItem, FieldID: "pw", Value: []byte(v)}}
}

// keptJobEntry keeps a job entry under testRunID for testMemberSID,
// waiting for the vault.
func keptJobEntry(t *testing.T, tr *toolRuns, j *fakeJob) *referred {
	t.Helper()
	r := &referred{t: tr, job: j, caller: testMemberSID}
	if !tr.keep(testRunID, r, true) {
		t.Fatal("not kept")
	}
	return r
}

// signalled waits for ch, failing after 5 s.
func signalled(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not happen", what)
	}
}

// keptEmptied returns a channel closed when the last kept entry is
// dropped.
func keptEmptied(tr *toolRuns) <-chan struct{} {
	ch := make(chan struct{})
	var once sync.Once
	tr.SetOnEmpty(func() { once.Do(func() { close(ch) }) })
	return ch
}

func zeroed(b []byte) bool { return bytes.Equal(b, make([]byte, len(b))) }

// A job entry is kept as a run is: waiting (with its own texts), begun
// with the vault's late value under the member's run context, the value
// wiped by the keeper, answered with a copy, then forgotten at expiry
// and no longer counted. Its kind is its job's: a run's check does not
// know its id, and a check of its kind does not know a run's.
func TestKeptJobKind(t *testing.T) {
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	bg, cancel := context.WithCancel(context.Background())
	defer cancel()
	tr.bg = bg
	tr.keepFor = 50 * time.Millisecond
	emptied := keptEmptied(tr)
	ans := newFakeAnswer("pushed")
	j := newFakeJob()
	j.answer = ans
	r := keptJobEntry(t, tr, j)
	if r.kind() != keptGitTransfer {
		t.Fatalf("kind %v", r.kind())
	}
	ctx := withCaller(context.Background(), testMemberSID)
	if o, known, _ := tr.Status(ctx, testRunID); known || o != nil {
		t.Fatalf("a run's check knows a transfer: %+v", o)
	}
	if p, _, err := tr.lookup(ctx, testRunID, keptGitTransfer).jobOutcome(testRunID); err != nil || p == nil || !p.Waiting || p.Text != fakeTexts.pending {
		t.Fatalf("waiting: %+v %v", p, err)
	}
	if tr.lookup(withCaller(context.Background(), "S-1-5-21-9"), testRunID, keptGitTransfer) != nil {
		t.Error("another caller reads it")
	}
	if tr.lookup(context.Background(), testRunID, keptGitTransfer) != nil {
		t.Error("a caller with no token user reads it")
	}
	res := valueResult("S3cret")
	r.late(testRunID, res, nil)
	signalled(t, j.released, "the release")
	if begun, rel := j.state(); begun != 1 || len(rel) != 1 || !rel[0] || j.begun[0] != bg {
		t.Fatalf("begun %d (under the member's context: %v), releases %v", begun, j.begun[0] == bg, rel)
	}
	_, got, err := tr.lookup(ctx, testRunID, keptGitTransfer).jobOutcome(testRunID)
	if err != nil || got == nil || string(got.(*fakeAnswer).text) != "pushed" || got == keptAnswer(ans) {
		t.Fatalf("the answer: %+v %v (a copy: %v)", got, err, got != keptAnswer(ans))
	}
	if !zeroed(j.values[0]) {
		t.Error("the value was not wiped by the keeper")
	}
	signalled(t, ans.gone, "the expired answer's forget")
	signalled(t, emptied, "the count's end")
	if ans.forgets() != 1 || !zeroed(ans.text) || tr.Kept() != 0 || tr.lookup(ctx, testRunID, keptGitTransfer) != nil {
		t.Fatalf("after expiry: forgotten %d, kept %d", ans.forgets(), tr.Kept())
	}
	if string(got.(*fakeAnswer).text) != "pushed" {
		t.Error("the reader's copy was zeroed with the kept answer")
	}

	// A run's entry is not known to a check of the other kind.
	run := &referred{t: tr, caller: testMemberSID}
	if !tr.keep("run-id", run, true) {
		t.Fatal("not kept")
	}
	if run.kind() != keptRun || tr.lookup(ctx, "run-id", keptGitTransfer) != nil {
		t.Error("a transfer's check knows a run")
	}
	if _, known, _ := tr.Status(ctx, "run-id"); !known {
		t.Error("a run's check does not know its run")
	}
}

// Every way a job entry ends releases it exactly once (started false
// when it was never claimed), wipes the value it was given, forgets an
// answer it does not keep, and brings the count back to zero.
func TestKeptJobEnds(t *testing.T) {
	type outcome struct {
		begun    int
		started  bool // the one release's
		code     string
		forgets  int // the answer's
		answered bool
	}
	for _, tc := range []struct {
		name string
		do   func(t *testing.T, tr *toolRuns, r *referred, j *fakeJob, res *request.Result)
		want outcome
	}{
		{"no value", func(t *testing.T, tr *toolRuns, r *referred, j *fakeJob, res *request.Result) {
			r.late(testRunID, nil, &request.Error{Code: "denied"})
		}, outcome{code: "denied"}},
		{"begin fails", func(t *testing.T, tr *toolRuns, r *referred, j *fakeJob, res *request.Result) {
			j.err = &request.Error{Code: "run_failed", Text: "refused"}
			r.late(testRunID, res, nil)
		}, outcome{begun: 1, started: true, code: "run_failed"}},
		{"an answer with an error", func(t *testing.T, tr *toolRuns, r *referred, j *fakeJob, res *request.Result) {
			j.answer, j.err = newFakeAnswer("partial"), &request.Error{Code: "run_failed"}
			r.late(testRunID, res, nil)
		}, outcome{begun: 1, started: true, code: "run_failed", forgets: 1}},
		{"begin panics", func(t *testing.T, tr *toolRuns, r *referred, j *fakeJob, res *request.Result) {
			j.panics = true
			r.late(testRunID, res, nil)
		}, outcome{begun: 1, started: true, code: "run_failed"}},
		{"done with no answer", func(t *testing.T, tr *toolRuns, r *referred, j *fakeJob, res *request.Result) {
			r.late(testRunID, res, nil)
		}, outcome{begun: 1, started: true, code: request.ErrStopped.Code}},
		{"closed, then a value", func(t *testing.T, tr *toolRuns, r *referred, j *fakeJob, res *request.Result) {
			tr.Close()
			r.late(testRunID, res, nil)
		}, outcome{}},
		{"closed before the claim", func(t *testing.T, tr *toolRuns, r *referred, j *fakeJob, res *request.Result) {
			tr.beforeClaim = tr.Close
			r.late(testRunID, res, nil)
		}, outcome{}},
		{"closed while waiting", func(t *testing.T, tr *toolRuns, r *referred, j *fakeJob, res *request.Result) {
			tr.Close()
		}, outcome{}},
		{"closed once answered", func(t *testing.T, tr *toolRuns, r *referred, j *fakeJob, res *request.Result) {
			j.answer = newFakeAnswer("x")
			r.late(testRunID, res, nil)
			signalled(t, j.released, "the release")
			for !doneOf(r) {
				time.Sleep(time.Millisecond)
			}
			tr.Close()
		}, outcome{begun: 1, started: true, forgets: 1, answered: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
			tr.keepFor = 20 * time.Millisecond
			emptied := keptEmptied(tr)
			j := newFakeJob()
			r := keptJobEntry(t, tr, j)
			res := valueResult("S3cret")
			v := res.Run.Value
			tc.do(t, tr, r, j, res)
			signalled(t, j.released, "the release")
			if tr.Kept() != 0 {
				signalled(t, emptied, "the count's end")
			}
			begun, rel := j.state()
			if begun != tc.want.begun || len(rel) != 1 || rel[0] != tc.want.started {
				t.Errorf("begun %d, releases %v; want %d, one with started %v", begun, rel, tc.want.begun, tc.want.started)
			}
			if given := tc.name != "no value" && tc.name != "closed while waiting"; given && !zeroed(v) {
				t.Error("the value was not wiped")
			}
			if j.answer != nil && j.answer.forgets() != tc.want.forgets {
				t.Errorf("the answer was forgotten %d times; want %d", j.answer.forgets(), tc.want.forgets)
			}
			if tc.want.code != "" {
				_, _, err := r.jobOutcome(testRunID)
				if c, _ := codeOf(err); c != tc.want.code {
					t.Errorf("the outcome %v; want %s", err, tc.want.code)
				}
			}
			if tc.name == "begin panics" {
				r.mu.Lock()
				_, text := codeOf(r.err)
				r.mu.Unlock()
				if text != fakeTexts.interrupted {
					t.Errorf("the interrupted text %q", text)
				}
			}
		})
	}
}

func doneOf(r *referred) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.done
}

// A job begun and still going is answered with its running text; Close
// does not release it (begin holds its reservation until it returns);
// once it ends with no one to read it, it is released once, as started,
// and its answer forgotten.
func TestKeptJobRunningAtClose(t *testing.T) {
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	j := newFakeJob()
	j.block, j.inBegin, j.answer = make(chan struct{}), make(chan struct{}), newFakeAnswer("late")
	r := keptJobEntry(t, tr, j)
	r.late(testRunID, valueResult("v"), nil)
	signalled(t, j.inBegin, "begin")
	ctx := withCaller(context.Background(), testMemberSID)
	if p, _, _ := tr.lookup(ctx, testRunID, keptGitTransfer).jobOutcome(testRunID); p == nil || p.Text != fakeTexts.running {
		t.Fatalf("not running: %+v", p)
	}
	tr.Close()
	if _, rel := j.state(); len(rel) != 0 {
		t.Fatalf("released at Close: %v", rel)
	}
	close(j.block)
	signalled(t, j.answer.gone, "the answer's forget")
	if _, rel := j.state(); len(rel) != 1 || !rel[0] {
		t.Fatalf("releases %v", rel)
	}
	if tr.Kept() != 0 {
		t.Fatalf("kept %d", tr.Kept())
	}
}

// A reader's copy, taken before the kept answer expires or the link
// closes, keeps its bytes; the kept one is forgotten once; a forget that
// panics is contained.
func TestKeptJobReaderCopy(t *testing.T) {
	for _, closeIt := range []bool{false, true} {
		tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
		tr.keepFor = 30 * time.Millisecond
		j := newFakeJob()
		j.answer = newFakeAnswer("a bundle ref")
		j.answer.panics = true
		r := keptJobEntry(t, tr, j)
		r.late(testRunID, valueResult("v"), nil)
		signalled(t, j.released, "the release")
		for !doneOf(r) {
			time.Sleep(time.Millisecond)
		}
		_, got, err := r.jobOutcome(testRunID)
		if err != nil || got == nil {
			t.Fatalf("no answer: %v", err)
		}
		if closeIt {
			tr.Close()
		}
		signalled(t, j.answer.gone, "the forget")
		if string(got.(*fakeAnswer).text) != "a bundle ref" || !zeroed(j.answer.text) || j.answer.forgets() != 1 {
			t.Errorf("close %v: the copy %q, the kept answer %q forgotten %d times", closeIt, got.(*fakeAnswer).text, j.answer.text, j.answer.forgets())
		}
	}
}

// An answer that comes within its call reaches the caller (a copy):
// one that holds nothing to collect is dropped and forgotten at once;
// one that holds a file stays kept until it expires, then is forgotten.
// A call that ends first is answered pending, and the entry is dropped
// at its end.
func TestKeptJobInCall(t *testing.T) {
	for _, hold := range []bool{false, true} {
		tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
		tr.keepFor = 50 * time.Millisecond
		emptied := keptEmptied(tr)
		j := newFakeJob()
		j.answer = newFakeAnswer("fetched")
		j.answer.hold = hold
		r := &referred{t: tr, job: j, caller: testMemberSID}
		res := valueResult("S3cret")
		v := res.Run.Value
		p, a, err := tr.startKeptJob(context.Background(), testRunID, r, res)
		if err != nil || p != nil || a == nil || string(a.(*fakeAnswer).text) != "fetched" {
			t.Fatalf("hold %v: %+v %+v %v", hold, p, a, err)
		}
		if !zeroed(v) {
			t.Error("the value was not wiped")
		}
		if hold {
			if tr.Kept() != 1 || j.answer.forgets() != 0 {
				t.Fatalf("a held answer: kept %d, forgotten %d", tr.Kept(), j.answer.forgets())
			}
		}
		signalled(t, j.answer.gone, "the forget")
		signalled(t, emptied, "the count's end")
		if string(a.(*fakeAnswer).text) != "fetched" || j.answer.forgets() != 1 {
			t.Errorf("hold %v: the caller's copy %q; forgotten %d", hold, a.(*fakeAnswer).text, j.answer.forgets())
		}
	}

	// The call ends first.
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	emptied := keptEmptied(tr)
	j := newFakeJob()
	j.block, j.inBegin, j.answer = make(chan struct{}), make(chan struct{}), newFakeAnswer("late")
	j.answer.hold = true
	r := &referred{t: tr, job: j, caller: testMemberSID}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-j.inBegin; cancel() }()
	p, a, err := tr.startKeptJob(ctx, testRunID, r, valueResult("v"))
	if err != nil || a != nil || p == nil || p.Text != fakeTexts.running {
		t.Fatalf("the call ended first: %+v %+v %v", p, a, err)
	}
	close(j.block)
	signalled(t, j.answer.gone, "the unseen answer's forget")
	signalled(t, emptied, "the count's end")
}

// The run path is unchanged by the job's: a run entry has no job, and
// releasing it never calls one.
func TestKeptJobRunHasNone(t *testing.T) {
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	r := &referred{t: tr, caller: testMemberSID}
	if r.kind() != keptRun || r.job != nil {
		t.Fatal("a run entry has a job")
	}
	r.releaseJob(false) // nothing to call
	if r.released {
		t.Error("a run entry was marked released")
	}
}

// startJob's own contract, outside the keeping's paths: an entry whose
// claim is lost (here, one never kept, after Close) begins nothing, is
// released once as not started and has its value wiped; the job's
// release runs once however often it is asked for; a second wipe forgets
// nothing again; and a job's entry never gives back a run's slot.
func TestKeptJobContract(t *testing.T) {
	slots := &fakeSlotOps{}
	tr := newTestToolRuns(slots, &fakeAsker{})
	tr.Close()
	j := newFakeJob()
	r := &referred{t: tr, job: j, caller: testMemberSID}
	res := valueResult("S3cret")
	v := res.Run.Value
	if o, err := r.startJob(context.Background(), res); o != nil || !errors.Is(err, request.ErrStopped) {
		t.Fatalf("a lost claim: %v %v", o, err)
	}
	if begun, rel := j.state(); begun != 0 || len(rel) != 1 || rel[0] {
		t.Fatalf("begun %d, releases %v", begun, rel)
	}
	if !zeroed(v) {
		t.Error("the value was not wiped")
	}
	r.releaseJob(false)
	r.releaseJob(true)
	r.release()
	if _, rel := j.state(); len(rel) != 1 {
		t.Fatalf("released %d times", len(rel))
	}
	slots.mu.Lock()
	calls := slots.calls
	slots.mu.Unlock()
	if len(calls) != 0 {
		t.Errorf("a job's entry used the run slots: %v", calls)
	}

	a := newFakeAnswer("x")
	r2 := &referred{t: tr, job: newFakeJob(), other: a, done: true}
	r2.wipe()
	r2.wipe()
	if a.forgets() != 1 {
		t.Errorf("forgotten %d times", a.forgets())
	}
}

// An answer given with an error is forgotten at once, not kept until
// expiry, and the check gives the error alone.
func TestKeptJobAnswerWithError(t *testing.T) {
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	tr.keepFor = time.Hour
	j := newFakeJob()
	j.answer, j.err = newFakeAnswer("partial"), &request.Error{Code: "run_failed"}
	r := keptJobEntry(t, tr, j)
	r.late(testRunID, valueResult("v"), nil)
	signalled(t, j.answer.gone, "the forget")
	for !doneOf(r) {
		time.Sleep(time.Millisecond)
	}
	if p, a, err := r.jobOutcome(testRunID); p != nil || a != nil || err == nil {
		t.Fatalf("%+v %+v %v", p, a, err)
	}
	if tr.Kept() != 1 {
		t.Fatalf("kept %d", tr.Kept())
	}
	tr.Close()
	if j.answer.forgets() != 1 {
		t.Errorf("forgotten %d times", j.answer.forgets())
	}
}

// Within its call, an answer that holds nothing is dropped and forgotten
// at once, not at expiry.
func TestKeptJobInCallDroppedAtOnce(t *testing.T) {
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	tr.keepFor = time.Hour
	j := newFakeJob()
	j.answer = newFakeAnswer("pushed")
	r := &referred{t: tr, job: j, caller: testMemberSID}
	_, a, err := tr.startKeptJob(context.Background(), testRunID, r, valueResult("v"))
	if err != nil || a == nil {
		t.Fatalf("%+v %v", a, err)
	}
	if j.answer.forgets() != 1 || tr.Kept() != 0 {
		t.Fatalf("forgotten %d, kept %d", j.answer.forgets(), tr.Kept())
	}
}

// A release that panics is contained: the entry still ends, is
// answered, and the count comes back to zero.
func TestKeptJobReleasePanics(t *testing.T) {
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	tr.keepFor = 20 * time.Millisecond
	emptied := keptEmptied(tr)
	j := newFakeJob()
	j.releasePanics, j.answer = true, newFakeAnswer("x")
	r := keptJobEntry(t, tr, j)
	r.late(testRunID, valueResult("v"), nil)
	signalled(t, j.answer.gone, "the forget at expiry")
	signalled(t, emptied, "the count's end")
	if _, rel := j.state(); len(rel) != 1 || !rel[0] {
		t.Fatalf("releases %v", rel)
	}
	// Unclaimed, the same.
	tr2 := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	j2 := newFakeJob()
	j2.releasePanics = true
	keptJobEntry(t, tr2, j2)
	tr2.Close()
	if _, rel := j2.state(); len(rel) != 1 || rel[0] || tr2.Kept() != 0 {
		t.Fatalf("releases %v, kept %d", rel, tr2.Kept())
	}
}

// Between the vault's answer and the claim, the entry is answered with
// its starting text.
func TestKeptJobStartingText(t *testing.T) {
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	j := newFakeJob()
	r := keptJobEntry(t, tr, j)
	atClaim, goOn := make(chan struct{}), make(chan struct{})
	tr.beforeClaim = func() { close(atClaim); <-goOn }
	r.late(testRunID, valueResult("v"), nil)
	signalled(t, atClaim, "the claim")
	if p, _, _ := r.jobOutcome(testRunID); p == nil || p.Text != fakeTexts.starting {
		t.Errorf("starting: %+v", p)
	}
	close(goOn)
	signalled(t, j.released, "the release")
}

// A panic in the job's code that the in-call answer runs under the
// entry's lock (here, holds) leaves the lock free: Close returns.
func TestKeptJobInCallPanicFreesLock(t *testing.T) {
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	j := newFakeJob()
	j.answer = newFakeAnswer("x")
	j.answer.holdPanics = true
	r := &referred{t: tr, job: j, caller: testMemberSID}
	func() {
		defer func() { _ = recover() }()
		tr.startKeptJob(context.Background(), testRunID, r, valueResult("v"))
	}()
	closed := make(chan struct{})
	go func() { tr.Close(); close(closed) }()
	signalled(t, closed, "Close")
	r.mu.Lock()
	r.mu.Unlock()
}
