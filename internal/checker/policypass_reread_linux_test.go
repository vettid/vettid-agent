//go:build linux

package checker

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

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
	p.env.BeforeWrites = func() {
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
	env, scanners := prodPassEnv(func(string, ...any) {})
	if env.NewRun == nil {
		t.Fatal("the production pass has no start of a run")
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
