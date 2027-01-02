//go:build linux

package checker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/readlog"
)

// readsAndChanges makes the pass's own check read the file at f (noting it,
// as the real readers do) and lets the test change it from inside the check
// of the first nth runs.
func (p *passT) readsAndChanges(f string, changeFirst int) *int {
	runs := 0
	p.env.Base = func(pr *Pairing) func(context.Context) AdminPolicy {
		return func(context.Context) AdminPolicy {
			readlog.File(f)
			if pr.Name == "alpha" {
				runs++
				if runs <= changeFirst {
					if err := os.WriteFile(f, []byte{byte('a' + runs)}, 0o644); err != nil {
						p.t.Fatal(err)
					}
				}
			}
			return clearPolicy(hexD)
		}
	}
	return &runs
}

// RUNTIME §11.4, "Limits of the pass": a file the pass read that was
// rewritten in place while it ran (same inode, same folder time) makes the
// pass run again, and the second run, which reads it as it is, stands.
func TestPassRunsAgainWhenWhatItReadChanged(t *testing.T) {
	p := newPassT(t, "alpha")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	runs := p.readsAndChanges(f, 1)
	sum := p.run()
	if p.rounds != 4 || *runs < 2 { // two rounds of the package check in each of two runs
		t.Errorf("rounds %d, checks %d", p.rounds, *runs)
	}
	got, ok := p.admin("alpha")
	if !ok || got.Result != ResultClear {
		t.Fatalf("%v %+v", ok, got)
	}
	eq(t, "markers", p.markers(), nil)
	if !sum.Ended || !p.logged("the pass runs again") || p.logged("keeps its parts not checked") {
		t.Errorf("ended %v, logs %v", sum.Ended, p.logs)
	}
}

// A file that keeps changing is reread twice, and then the part stays "not
// checked" with policycheck:read_changed and a pending marker.
func TestPassKeepsNotCheckedWhenItKeepsChanging(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.readsAndChanges(f, 100)
	sum := p.run()
	for _, n := range []string{"alpha", "bravo"} {
		got, ok := p.admin(n)
		if !ok || got.Result != ResultNotChecked || !slices.Contains(got.NotChecked, CodePolicyReadChanged) {
			t.Errorf("%s: %v %+v", n, ok, got)
		}
	}
	eq(t, "markers", p.markers(), []string{"alpha", "bravo"})
	// three runs (the first and two reruns), each with its own two rounds of
	// the package check
	if p.rounds != 6 {
		t.Errorf("rounds %d", p.rounds)
	}
	if !sum.Ended || !p.logged("keeps its parts not checked") {
		t.Errorf("ended %v, logs %v", sum.Ended, p.logs)
	}
}

// A rerun is not begun when the pass's time is nearly used: the parts are
// kept not checked at once.
func TestPassNoRerunWithoutTime(t *testing.T) {
	p := newPassT(t, "alpha")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.readsAndChanges(f, 100)
	p.env.PassTime = 5 * time.Second
	p.env.RerunMin = time.Minute
	p.run()
	if p.rounds != 2 {
		t.Errorf("rounds %d", p.rounds)
	}
	got, _ := p.admin("alpha")
	if !slices.Contains(got.NotChecked, CodePolicyReadChanged) {
		t.Errorf("%+v", got)
	}
}

// A pass that reads only what stays as it was runs once.
func TestPassReadsThatStayRunOnce(t *testing.T) {
	p := newPassT(t, "alpha")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.readsAndChanges(f, 0)
	p.run()
	if p.rounds != 2 || p.logged("the pass runs again") {
		t.Errorf("rounds %d, logs %v", p.rounds, p.logs)
	}
}

// A file changed after the run's reads and before its writes leaves no
// result of that run on disk: what is written is the rerun's. The
// package check's first round of the rerun is the moment between the runs.
func TestPassWritesNothingFromAReadThatChangedBeforeTheWrites(t *testing.T) {
	p := newPassT(t, "alpha")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.readsAndChanges(f, 0)
	hooks, between := 0, false
	p.env.BeforeWrites = func(context.Context) {
		hooks++
		if hooks == 1 {
			if err := os.WriteFile(f, []byte("changed"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	rounds := p.env.Round
	p.env.Round = func(ctx context.Context) *PkgRound {
		if hooks == 1 && !between {
			between = true
			// the first run has ended: it wrote nothing
			if _, ok := p.admin("alpha"); ok {
				t.Error("a result of the run whose read changed is on disk")
			}
		}
		return rounds(ctx)
	}
	p.run()
	if !between || hooks != 2 {
		t.Fatalf("the rerun did not start (%d)", hooks)
	}
	got, ok := p.admin("alpha")
	if !ok || got.Result != ResultClear {
		t.Fatalf("%v %+v", ok, got)
	}
	eq(t, "markers", p.markers(), nil)
}

// RUNTIME §11.4: a rerun reads the subgid and group files again, so the
// subgid scanners are made new for each run, and the production wiring says so:
// the two checks of one run share a pairing's scanner, the next run's is
// another, and another pairing's is its own.
func TestProdPassEnvMakesNewScannersForEachRun(t *testing.T) {
	env, scanners := prodPassEnv("test-build", func(string, ...any) {})
	if env.NewRun == nil {
		t.Fatal("the production pass has no start of a run")
	}
	if env.Build != "test-build" {
		t.Errorf("the production pass records the build %q", env.Build)
	}
	a, b := &Pairing{Name: "alpha", Member: 1001}, &Pairing{Name: "bravo", Member: 1002}
	env.NewRun()
	first := scanners.For(a)
	if scanners.For(a) != first {
		t.Error("the two checks of a run have different scanners")
	}
	if scanners.For(b) == first || scanners.For(b).UID != 1002 {
		t.Error("another pairing shares the scanner or its member")
	}
	env.NewRun()
	if scanners.For(a) == first {
		t.Error("the next run reuses the first run's scanner")
	}
}

// Each run of the pass, a rerun included, starts with NewRun.
func TestPassCallsNewRunForEachRun(t *testing.T) {
	p := newPassT(t, "alpha")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.readsAndChanges(f, 1)
	n := 0
	p.env.NewRun = func() { n++ }
	p.run()
	if n != 2 {
		t.Errorf("%d runs began", n)
	}
}

// One decision for a run (RUNTIME §11.4): a run whose results were held back
// for a change is a changed run even if what changed is back as it was when
// Run looks, so it runs again, writes the result of the rerun and ends its
// record; it does not leave no result, no rerun and the record open.
func TestPassHeldRunIsAChangedRunEvenIfTheChangeIsUndone(t *testing.T) {
	p := newPassT(t, "alpha")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.readsAndChanges(f, 0)
	first := true
	p.env.BeforeWrites = func(context.Context) {
		if first {
			first = false
			if err := os.WriteFile(f, []byte("changed"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	logf := p.env.Logf
	p.env.Logf = func(format string, a ...any) {
		logf(format, a...)
		if strings.Contains(format, "none is written") { // the change is undone as the run is held
			if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	sum := p.run()
	if p.rounds != 4 || !p.logged("the pass runs again") {
		t.Errorf("rounds %d, logs %v", p.rounds, p.logs)
	}
	got, ok := p.admin("alpha")
	if !ok || got.Result != ResultClear || sum.Held || !sum.Ended {
		t.Errorf("%v %+v held %v ended %v", ok, got, sum.Held, sum.Ended)
	}
	eq(t, "markers", p.markers(), nil)
}

// A held run writes nothing, not even a late write, and leaves its record
// open (a pass that is under way); the settled run after it ends the record.
func TestPassHeldRunWritesNothingAndKeepsItsRecordOpen(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.readsAndChanges(f, 100)
	p.env.PassTime = 5 * time.Second
	p.env.RerunMin = time.Minute // no rerun: the next is the settled run
	var atSettle []string
	var openRecord bool
	logf := p.env.Logf
	p.env.Logf = func(format string, a ...any) {
		logf(format, a...)
		if strings.Contains(format, "keeps its parts not checked") {
			// between the held run and the settled one
			for _, n := range []string{"alpha", "bravo"} {
				if _, ok := p.admin(n); ok {
					atSettle = append(atSettle, n)
				}
			}
			rec, err := p.record()
			openRecord = err == nil && !rec.Ended()
		}
	}
	sum := p.run()
	eq(t, "results on disk after the held run", atSettle, nil)
	if !openRecord {
		t.Error("the held run's record is not left open")
	}
	if !sum.Ended {
		t.Errorf("the settled run ends the record: %+v", sum)
	}
	if rec, _ := p.record(); !rec.Ended() {
		t.Errorf("%+v", rec)
	}
}

// Markers (RUNTIME §11.4): every pairing is marked before the first result is
// written, and a result's marker stays until the last comparison, so a pass
// that dies between two writes leaves no early clear standing. The state at
// the second write is the state a death there leaves.
func TestPassMarkersStayFromTheFirstWriteToTheLastComparison(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	p.seed("alpha", bootA, 100, 100)
	p.seed("bravo", bootA, 200, 200)
	// the record of the last pass has no end, and both clears were written
	// after its start: neither pairing has a marker from the listing
	_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 50, End: NoEnd})
	writes := 0
	var atFirst, atSecond []string
	var firstOnDisk bool
	p.failAdm = func() error {
		writes++
		switch writes {
		case 1:
			atFirst = p.markers()
		case 2:
			atSecond = p.markers()
			_, firstOnDisk = p.admin("alpha")
		}
		return nil
	}
	p.run()
	eq(t, "markers at the first write", atFirst, []string{"alpha", "bravo"})
	eq(t, "markers at the second write (the first result is written)", atSecond, []string{"alpha", "bravo"})
	if !firstOnDisk {
		t.Error("the first result was not on disk at the second write")
	}
	eq(t, "markers after the last comparison", p.markers(), nil)
}

// A result written before Run finds the change stands as pending, not as a
// clear: its marker is on disk when the rerun begins.
func TestPassResultOfAChangedRunIsPendingUntilTheRerun(t *testing.T) {
	p := newPassT(t, "alpha")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.readsAndChanges(f, 0)
	// the change comes at the write itself, after the run's own comparison
	writes := 0
	p.failAdm = func() error {
		writes++
		if writes == 1 {
			return os.WriteFile(f, []byte("late"), 0o644)
		}
		return nil
	}
	var atRerun []string
	var onDisk bool
	rounds := p.env.Round
	p.env.Round = func(ctx context.Context) *PkgRound {
		if writes == 1 && atRerun == nil {
			atRerun = p.markers()
			_, onDisk = p.admin("alpha")
		}
		return rounds(ctx)
	}
	p.run()
	if !onDisk {
		t.Error("the first run wrote nothing; the test needs its write")
	}
	eq(t, "markers when the rerun begins", atRerun, []string{"alpha"})
	eq(t, "markers at the end", p.markers(), nil)
}

// A result that is finished is written when the pass's deadline comes before
// its write: under the late time, as the result and not as policycheck:deadline.
func TestPassFinishedResultIsWrittenAfterTheDeadline(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	p.env.PassTime = time.Second
	// the results are worked out well inside the pass's time; the hook then
	// waits for the deadline itself, whatever the speed of the computer
	p.env.BeforeWrites = func(ctx context.Context) { <-ctx.Done() }
	// the late end never comes: both writes are made under it, however slow
	// the disk is
	le := p.ownLateEnd()
	sum := p.run()
	if len(le.ends()) == 0 {
		t.Error("no write was made under the late end")
	}
	for _, n := range []string{"alpha", "bravo"} {
		got, ok := p.admin(n)
		if !ok || got.Result != ResultClear {
			t.Errorf("%s: %v %+v", n, ok, got)
		}
	}
	eq(t, "deadline parts", sum.Deadline, nil)
	eq(t, "markers", p.markers(), nil)
}

// One lock allowance and one late end for the whole pass: the runs share the
// budget, and a lock that stays held is given up at the first late round's
// end, which the settled run's late round after it does not begin again.
func TestPassHasOneLockBudgetAndOneLateEnd(t *testing.T) {
	p := newPassT(t, "alpha")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.readsAndChanges(f, 100)
	var budgets []*LockBudget
	rounds := p.env.Round
	p.env.Round = func(ctx context.Context) *PkgRound {
		b, _ := ctx.Value(lockBudgetKey{}).(*LockBudget)
		if len(budgets) == 0 || budgets[len(budgets)-1] != b {
			budgets = append(budgets, b)
		}
		return rounds(ctx)
	}
	p.env.LateTime = 300 * time.Millisecond
	p.hold("alpha")
	started := time.Now()
	p.run()
	if len(budgets) != 1 || budgets[0] == nil {
		t.Errorf("%d lock budgets", len(budgets))
	}
	// the changed runs write nothing; the settled run's late round gives up at
	// the one late end, not later
	if d := time.Since(started); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

// The late end is one for the pass: a run that runs out of time and writes
// late, and the settled run after it, share the late time, not one each.
func TestPassLateEndIsSharedByTheRunAndTheSettledRun(t *testing.T) {
	for _, pause := range latePauses {
		t.Run(pause, func(t *testing.T) {
			p := newPassT(t, "alpha")
			f := filepath.Join(p.root, "input")
			if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
				t.Fatal(err)
			}
			p.env.PassTime = 50 * time.Millisecond
			p.env.LateTime = 20 * time.Second
			p.env.RerunMin = time.Hour // the settled run follows the first
			// Every late end is cut to the hard end (the start plus the pass's time
			// plus the late time), so an end for each would still end there. The late
			// end's first use is dated back 19 s of the 20: the one end comes 1 s
			// after that use, with 19 s of room before the hard end, so a pause on
			// a slow machine fails neither. The pauses show it.
			p.env.lateStart = func() time.Time {
				if pause == pauseBefore {
					time.Sleep(400 * time.Millisecond)
				}
				at := time.Now().Add(-19 * time.Second)
				if pause == pauseBetween {
					time.Sleep(400 * time.Millisecond)
				}
				return at
			}
			p.round = func(ctx context.Context) *PkgRound {
				<-ctx.Done()
				return &PkgRound{c: &PkgChecker{}, err: ctx.Err(), ended: true}
			}
			// the file is noted and changed while the late round waits for the lock
			n := 0
			p.onWait = func() {
				readlog.File(f)
				n++
				if err := os.WriteFile(f, []byte{byte('a' + n)}, 0o644); err != nil {
					t.Error(err)
				}
			}
			// the deadline of each wait under the late end (one that ends after the
			// pass's own end), by run: the late end itself, not the time the pass
			// took, so that a slow machine can't fail this and an end for each run
			// always does (the settled run would then wait late, until a later end)
			var mu sync.Mutex
			run := 0
			late := map[int][]time.Time{}
			p.env.NewRun = func() { mu.Lock(); run++; mu.Unlock() }
			p.onWaitCtx = func(ctx context.Context) {
				d, ok := ctx.Deadline()
				if !ok || !d.After(p.env.hardEnd.Add(-p.env.LateTime)) {
					return
				}
				mu.Lock()
				late[run] = append(late[run], d)
				mu.Unlock()
			}
			p.hold("alpha")
			started := time.Now()
			p.run()
			if !p.logged("keeps its parts not checked") {
				t.Fatalf("the run was not settled: %v", p.logs)
			}
			mu.Lock()
			defer mu.Unlock()
			// the first run waits late until the end; the settled run, finding that
			// end passed, doesn't wait (with an end of its own it would, until later)
			if run != 2 || len(late[1]) == 0 {
				t.Fatalf("%d runs, %d late waits in the first: want two runs, the first waiting late", run, len(late[1]))
			}
			one := late[1][0]
			for r, ds := range late {
				if i := slices.IndexFunc(ds, func(d time.Time) bool { return !d.Equal(one) }); i >= 0 {
					t.Errorf("run %d waited late until %v after the first late wait's end: not one late end", r, ds[i].Sub(one))
				}
			}
			if !one.Before(p.env.hardEnd) {
				t.Errorf("the late end is %v past the hard end: it hides an end for each run", one.Sub(p.env.hardEnd))
			}
			// a hang guard only, far from any real time
			if d := time.Since(started); d > 30*time.Second {
				t.Errorf("took %v", d)
			}
		})
	}
}

// No rerun after a failed listing or a canceled pass: the pass returns at
// once, whatever the log says.
func TestPassNoRerunAfterAFailedListingOrACancel(t *testing.T) {
	p := newPassT(t, "alpha")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.readsAndChanges(f, 100)
	p.env.ListDir = func(int) ([]os.DirEntry, error) {
		readlog.File(f)
		_ = os.WriteFile(f, []byte("x"), 0o644)
		return nil, unix.EIO
	}
	sum := p.run()
	if !sum.ListFailed || p.logged("the pass runs again") || p.logged("keeps its parts") {
		t.Errorf("%+v %v", sum, p.logs)
	}

	p = newPassT(t, "alpha")
	p.readsAndChanges(f, 100)
	ctx, cancel := context.WithCancel(context.Background())
	p.env.BeforeWrites = func(context.Context) { cancel() }
	p.env.Run(ctx)
	if p.logged("the pass runs again") || p.logged("keeps its parts") {
		t.Errorf("%v", p.logs)
	}
	if p.rounds > 2 {
		t.Errorf("rounds %d", p.rounds)
	}
}

// A held run's late writes are held with it: the pairings the deadline
// reached are written "not checked" by no run that was held back.
func TestPassHeldRunWritesNoLateResultEither(t *testing.T) {
	p := newPassT(t, "alpha")
	f := filepath.Join(p.root, "input")
	if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.readsAndChanges(f, 0)
	p.env.PassTime = 20 * time.Millisecond
	p.round = func(ctx context.Context) *PkgRound {
		<-ctx.Done()
		return &PkgRound{c: &PkgChecker{}, err: ctx.Err(), ended: true}
	}
	first := true
	p.env.BeforeWrites = func(context.Context) {
		if first {
			first = false
			readlog.File(f) // the pass read it before it changed
			if err := os.WriteFile(f, []byte("changed"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	onDisk := false
	logf := p.env.Logf
	p.env.Logf = func(format string, a ...any) {
		logf(format, a...)
		if strings.Contains(format, "keeps its parts not checked") { // after the held run, before the settled one
			_, onDisk = p.admin("alpha")
		}
	}
	p.run()
	if onDisk {
		t.Error("a late result was written by a held run")
	}
	got, ok := p.admin("alpha")
	if !ok || !slices.Contains(got.NotChecked, CodePolicyDeadline) && !slices.Contains(got.NotChecked, CodePolicyReadChanged) {
		t.Errorf("%v %+v", ok, got)
	}
}

// RUNTIME §11.4, "When nothing can be written": at the first pending marker
// that can't be set, before any write, last-pass is removed (a missing record
// counts as a marker for every pairing), so that a clear written beside the
// marker that failed does not stand under a record that is young and has no
// end. The disk takes admin.json here and refuses the markers.
func TestPassFirstMarkerThatFailsRemovesTheRecordBeforeAnyWrite(t *testing.T) {
	for _, settle := range []bool{false, true} {
		p := newPassT(t, "alpha", "bravo")
		// the last record has no end and both clears are younger than it:
		// the listing sets no marker, so the first one set is before a write
		p.seed("alpha", bootA, 100, 100)
		p.seed("bravo", bootA, 200, 200)
		_ = p.env.State.WriteRecord(PassRecord{BootID: bootA, Start: 50, End: NoEnd})
		f := filepath.Join(p.root, "input")
		if err := os.WriteFile(f, []byte("0"), 0o644); err != nil {
			t.Fatal(err)
		}
		if settle {
			p.readsAndChanges(f, 100)
		}
		p.failPut = func(name string) error {
			// only the second pairing's marker fails: the record is gone
			// before the first pairing is written
			if name == PendingPrefix+"bravo" {
				return unix.ENOSPC
			}
			return nil
		}
		writes, recordAtWrite := 0, 0
		p.failAdm = func() error {
			writes++
			if _, err := p.record(); errors.Is(err, ErrNoRecord) {
				recordAtWrite++
			}
			return nil
		}
		sum := p.run()
		if writes == 0 || recordAtWrite != writes {
			t.Errorf("settle %v: the record was missing at %d of %d writes", settle, recordAtWrite, writes)
		}
		if _, err := p.record(); !errors.Is(err, ErrNoRecord) || sum.Ended {
			t.Errorf("settle %v: record %v, ended %v", settle, err, sum.Ended)
		}
	}
}

// A free lock is not kept waiting for the locked ones before it: with two
// older pairings whose locks stay held, the newest is written before any wait
// for a lock is made, not after each of them has waited out its lock.
func TestPassFreeLockIsNotKeptWaitingForLockedOnes(t *testing.T) {
	p := newPassT(t, "alpha", "bravo", "charlie")
	p.seed("alpha", bootA, 100, 100)
	p.seed("bravo", bootA, 200, 200)
	p.seed("charlie", bootA, 300, 300)
	p.env.LockWait = 600 * time.Millisecond
	p.hold("alpha")
	p.hold("bravo")
	waitsAt := func() int { p.mu.Lock(); defer p.mu.Unlock(); return len(p.waits) }
	base, atFirstWrite := -1, -1
	p.env.BeforeWrites = func(context.Context) { base = waitsAt() }
	p.failAdm = func() error {
		if atFirstWrite < 0 {
			atFirstWrite = waitsAt() // the first write made is the free one
		}
		return nil
	}
	sum := p.run()
	if base < 0 || atFirstWrite != base {
		t.Errorf("waits for a lock before the free pairing was written: %d before the writes, %d at the first", base, atFirstWrite)
	}
	eq(t, "written", sum.Written, []string{"charlie"})
	eq(t, "failed (their locks stayed held)", sum.Failed, []string{"alpha", "bravo"})
}

// The late end is the late time from its first use, and never after the
// pass's start plus its time and the late time: the comparisons' own time then
// falls inside the margin under TimeoutStartSec, not beyond it.
func TestLateEndIsClampedToTheWholePassTime(t *testing.T) {
	e := &PassEnv{PassTime: 600 * time.Second, LateTime: 60 * time.Second}
	start := time.Now()
	e.hardEnd = start.Add(660 * time.Second)
	e.lateEnd = time.Time{}
	// first used 650 s into the pass: not 710 s
	e.lateStart = func() time.Time { return start.Add(650 * time.Second) }
	ctx, cancel := e.lateCtx(context.Background())
	defer cancel()
	dl, _ := ctx.Deadline()
	if !dl.Equal(start.Add(660 * time.Second)) {
		t.Errorf("deadline %v after the start", dl.Sub(start))
	}
	// first used early: the late time from then
	e2 := &PassEnv{PassTime: 600 * time.Second, LateTime: 60 * time.Second}
	e2.hardEnd = start.Add(660 * time.Second)
	e2.lateStart = func() time.Time { return start.Add(100 * time.Second) }
	ctx2, cancel2 := e2.lateCtx(context.Background())
	defer cancel2()
	dl2, _ := ctx2.Deadline()
	if !dl2.Equal(start.Add(160 * time.Second)) {
		t.Errorf("deadline %v after the start", dl2.Sub(start))
	}
}
