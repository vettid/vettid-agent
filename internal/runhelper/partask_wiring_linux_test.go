//go:build linux

package runhelper

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

// askEnv is the comparison of a fake world with a schedule of fakes.
func askEnv(pw *partWorld, aw *askWorld) *partEnv {
	e := pw.env()
	e.sched = aw.sched()
	return e
}

// Every "not checked" code of the comparison, a pending marker included,
// asks for a pass, once, and the comparison's answer is the same code.
func TestPartCompareAsksForEveryNotChecked(t *testing.T) {
	bad := errors.New("unreadable")
	adminPart := func(w *partWorld, mut func(p *checker.AdminPolicy)) {
		p := clearPolicyFor()
		p.Result, p.Admin = checker.ResultAdmin, []string{"sudo_nopasswd"}
		if mut != nil {
			mut(&p)
		}
		w.file = adminBytes(t, p)
	}
	cases := []struct {
		name string
		mut  func(w *partWorld)
		want string
	}{
		{"no file", func(w *partWorld) { w.fileErr = errPartMissing }, CodePartMissing},
		{"a file that can't be used", func(w *partWorld) { w.fileErr = bad }, CodePartUnread},
		{"not the format", func(w *partWorld) { w.file = []byte("{}") }, CodePartUnread},
		{"not checked itself", func(w *partWorld) {
			w.file = adminBytes(t, checker.NotCheckedPolicy(checker.CodePolicyDeadline))
		}, CodePartNotChecked},
		{"a pending marker", func(w *partWorld) { w.mv.file = true }, CodePartPending},
		{"no record", func(w *partWorld) { w.mv = markerView{state: recNone} }, CodePartPending},
		{"the boot can't be read", func(w *partWorld) { w.bootErr = bad }, CodePartPending},
		{"another build", func(w *partWorld) { w.build = "v0.1.3/ffff" }, CodePartBuild},
		{"subgid differs", func(w *partWorld) { w.sub.Sum = strings.Repeat("e", 64) }, CodePartSubgidNotChecked},
		{"subgid can't be read", func(w *partWorld) { w.subErr = bad }, CodePartSubgidUndecided},
		{"a local group in the member's range", func(w *partWorld) {
			w.sub.Ranges = []checker.SubRange{{Start: 100000, Count: 10}}
			w.local = []admincheck.Group{{Name: "sub", GID: 100005}}
		}, CodePartSubgidOverlap},
		{"the group sources differ", func(w *partWorld) { w.sources.Digest = strings.Repeat("e", 64) }, CodePartGroupSources},
		{"an admin part whose build differs", func(w *partWorld) { adminPart(w, nil); w.build = "other" }, CodePartNotChecked},
		{"an admin part with a marker", func(w *partWorld) { adminPart(w, nil); w.mv.file = true }, CodePartNotChecked},
		{"an admin part whose group sources differ", func(w *partWorld) { adminPart(w, nil); w.sources.Digest = "x" }, CodePartNotChecked},
		{"the view never settles", func(w *partWorld) {
			flip := func() { w.mv.file = !w.mv.file }
			w.after[1], w.after[5] = flip, flip
		}, CodePartView},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pw, aw := newPartWorld(t), newAskWorld()
			c.mut(pw)
			e := askEnv(pw, aw)
			if got := e.Compare(context.Background()); got != c.want {
				t.Fatalf("code %q, want %q", got, c.want)
			}
			if aw.sent != 1 {
				t.Errorf("%d requests, want 1", aw.sent)
			}
			// The same check a second later asks for nothing more, and
			// refuses all the same.
			if c.want == CodePartView {
				return // its events are for the first comparison's reads
			}
			if got := e.Compare(context.Background()); got != c.want || aw.sent != 1 {
				t.Errorf("second check: %q, %d requests", got, aw.sent)
			}
		})
	}
}

// A clear or admin part whose digests match, with no marker, asks for
// nothing and restarts the first request's time (and only that does).
func TestPartCompareSettledPartRestartsTheWindow(t *testing.T) {
	for _, admin := range []bool{false, true} {
		pw, aw := newPartWorld(t), newAskWorld()
		want := ""
		if admin {
			p := clearPolicyFor()
			p.Result, p.Admin = checker.ResultAdmin, []string{"sudo_nopasswd"}
			pw.file = adminBytes(t, p)
			want = CodePartNotChecked // refused until the reasons are given
		}
		e := askEnv(pw, aw)
		// A cause first: one request, and the window opens.
		pw.mv.file = true
		e.Compare(context.Background())
		if aw.sent != 1 || aw.file.First == 0 {
			t.Fatalf("admin=%v: %d, %+v", admin, aw.sent, aw.file)
		}
		// Still not settled: the window stays.
		first := aw.file.First
		aw.at(aw.now, 2, 0)
		e.Compare(context.Background())
		if aw.file.First != first {
			t.Errorf("admin=%v: the first time moved while the marker stood: %+v", admin, aw.file)
		}
		// Settled: no request, the window restarts.
		pw.mv.file = false
		sent := aw.sent
		if got := e.Compare(context.Background()); got != want {
			t.Errorf("admin=%v: %q", admin, got)
		}
		if aw.sent != sent || aw.file.First != 0 {
			t.Errorf("admin=%v: %d requests, %+v", admin, aw.sent-sent, aw.file)
		}
	}
}

// A comparison that did not finish (the budget) neither asks nor restarts
// the window.
func TestPartCompareBudgetNeitherAsksNorSettles(t *testing.T) {
	pw, aw := newPartWorld(t), newAskWorld()
	// A window opened long ago: a request would be due, and so would be the
	// second reason.
	old := aw.now - 20*minNs
	aw.file, aw.fileOK = checker.PolicyAsk{Boot: pcBoot, First: old, Last: old}, true
	e := askEnv(pw, aw)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := e.Compare(ctx); got != checker.CodeBudget {
		t.Fatalf("%q", got)
	}
	// The clear part that answers after the time is up.
	pw.file = adminBytes(t, clearPolicyFor())
	ctx2, cancel2 := context.WithCancel(context.Background())
	pw.onLive["sources"] = map[int]func(){1: cancel2}
	if got := e.Compare(ctx2); got != checker.CodeBudget {
		t.Fatalf("%q", got)
	}
	// And an admin part that ran out of time.
	p := clearPolicyFor()
	p.Result, p.Admin = checker.ResultAdmin, []string{"sudo_nopasswd"}
	pw.file = adminBytes(t, p)
	ctx3, cancel3 := context.WithCancel(context.Background())
	cancel3()
	e.Compare(ctx3)
	if aw.sent != 0 || aw.stores != 0 || aw.file.First != old {
		t.Errorf("%d requests, %d writes, %+v", aw.sent, aw.stores, aw.file)
	}
}

// An admin part whose digests all match, and whose time ends during the last
// live read (the group sources), neither asks nor restarts the window, and
// its code stays.
func TestPartCompareAdminEndingDuringTheLastReadNeitherAsksNorSettles(t *testing.T) {
	pw, aw := newPartWorld(t), newAskWorld()
	old := aw.now - 20*minNs
	aw.file, aw.fileOK = checker.PolicyAsk{Boot: pcBoot, First: old, Last: old}, true
	e := askEnv(pw, aw)
	p := clearPolicyFor()
	p.Result, p.Admin = checker.ResultAdmin, []string{"sudo_nopasswd"}
	pw.file = adminBytes(t, p)
	ctx, cancel := context.WithCancel(context.Background())
	pw.onLive["sources"] = map[int]func(){1: cancel}
	if got := e.Compare(ctx); got != CodePartNotChecked {
		t.Fatalf("%q", got)
	}
	if aw.sent != 0 || aw.stores != 0 || aw.file.First != old {
		t.Errorf("%d requests, %d writes, %+v", aw.sent, aw.stores, aw.file)
	}
	// With the time left, the same part settles.
	pw2 := newPartWorld(t)
	pw2.file = adminBytes(t, p)
	aw2 := newAskWorld()
	aw2.file, aw2.fileOK = checker.PolicyAsk{Boot: pcBoot, First: old, Last: old}, true
	if got := askEnv(pw2, aw2).Compare(context.Background()); got != CodePartNotChecked {
		t.Fatalf("%q", got)
	}
	if aw2.file.First != 0 {
		t.Errorf("not settled: %+v", aw2.file)
	}
}

// A result that turns to checker:budget on the stage's own check never carries
// the second reason, whatever the comparison said on the way.
func TestPartStillNotOnBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(fullScan())
	ctx, _ = withStageEnd(ctx)
	cmp := func(c context.Context) string {
		stageEndOf(c).still = true
		cancel() // the time is up as the comparison says "no difference"
		return ""
	}
	r := withPartCompare(extOf(admincheck.ExternalResult{}), cmp)(ctx)
	if !slices.Equal(r.NotChecked, []string{checker.CodeBudget}) {
		t.Errorf("%v", r.NotChecked)
	}
}

// The helper asks at a run's start, a proxy's opening and a check (the same
// stage), and not otherwise: making the comparison asks for nothing; a
// checker that did not answer clear leaves the part unread, so nothing is
// asked then (the comparison only turns clear into not checked).
func TestPartAskOnlyWhenChecking(t *testing.T) {
	pw, aw := newPartWorld(t), newAskWorld()
	pw.mv.file = true
	e := askEnv(pw, aw)
	aw.at(aw.now, 30, 0)
	if aw.sent != 0 {
		t.Fatal("asked with nobody checking")
	}
	for _, k := range []askKind{askStart, askCheck} {
		aw = newAskWorld()
		e = askEnv(pw, aw)
		ext := productionExternal(extOf(admincheck.ExternalResult{}), 1001, fakeScan(&scanSeen{}, "", ""), e.Compare)
		r := ext(withKind(fullScan(), k))
		if aw.sent != 1 || !slices.Equal(r.NotChecked, []string{CodePartPending}) {
			t.Errorf("kind %d: %d requests, %+v", k, aw.sent, r)
		}
	}
	// The checker's own not-checked and admin answers compare nothing.
	aw = newAskWorld()
	e = askEnv(pw, aw)
	for _, in := range []admincheck.ExternalResult{{NotChecked: []string{checker.CodeTimeout}}, {Admin: []string{"a"}}} {
		productionExternal(extOf(in), 1001, fakeScan(&scanSeen{}, "", ""), e.Compare)(fullScan())
	}
	// A scan that found a process that differs stops before the comparison.
	productionExternal(extOf(admincheck.ExternalResult{}), 1001, fakeScan(&scanSeen{}, checker.CodeGroupsDiffer, "x"), e.Compare)(fullScan())
	if aw.sent != 0 {
		t.Errorf("%d requests", aw.sent)
	}
}

// While external:policycheck stands the helper still asks: a part that
// differs is refused with its own code and a request is made; a part that
// matches is held by external:policycheck and asks for nothing.
func TestPartAskWhileTheHoldStands(t *testing.T) {
	pw, aw := newPartWorld(t), newAskWorld()
	e := askEnv(pw, aw)
	chain := productionExternal(extOf(admincheck.ExternalResult{}), 1001, fakeScan(&scanSeen{}, "", ""), e.Compare)
	if r := chain(fullScan()); !slices.Equal(r.NotChecked, []string{CodePolicyCheck}) || aw.sent != 0 {
		t.Fatalf("a matching part: %+v, %d requests", r, aw.sent)
	}
	e.build = "other"
	if r := chain(fullScan()); !slices.Equal(r.NotChecked, []string{CodePartBuild}) || aw.sent != 1 {
		t.Fatalf("a part that differs: %+v, %d requests", r, aw.sent)
	}
	if partComparesDAndM {
		t.Fatal("the hold must go before this changes")
	}
}

// After five minutes without a settled check the answer carries a second
// reason, CodePartStill, after the code of the comparison; before that it
// does not, and a comparison that is clear does not carry it.
func TestPartStillAfterFiveMinutes(t *testing.T) {
	pw, aw := newPartWorld(t), newAskWorld()
	e := askEnv(pw, aw)
	e.build = "other"
	chain := productionExternal(extOf(admincheck.ExternalResult{}), 1001, fakeScan(&scanSeen{}, "", ""), e.Compare)
	base := aw.now
	for _, c := range []struct {
		m, sec int64
		want   []string
	}{
		{0, 0, []string{CodePartBuild}},
		{4, 59, []string{CodePartBuild}},
		{5, 0, []string{CodePartBuild, CodePartStill}},
		{20, 0, []string{CodePartBuild, CodePartStill}},
	} {
		aw.at(base, c.m, c.sec)
		if r := chain(fullScan()); !slices.Equal(r.NotChecked, c.want) {
			t.Errorf("at %dm%ds: %v, want %v", c.m, c.sec, r.NotChecked, c.want)
		}
	}
	// Settled again: the next cause is a first request, with no second reason.
	e.build = pcBuild
	chain(fullScan())
	e.build = "other"
	if r := chain(fullScan()); !slices.Equal(r.NotChecked, []string{CodePartBuild}) {
		t.Errorf("a new window: %v", r.NotChecked)
	}
	// A comparison that did not finish never carries it.
	aw.file = checker.PolicyAsk{Boot: pcBoot, First: 1, Last: 1}
	ctx, cancel := context.WithCancel(fullScan())
	cancel()
	if r := chain(ctx); slices.Contains(r.NotChecked, CodePartStill) {
		t.Errorf("%v", r.NotChecked)
	}
}

// The run is refused whether a request was made or not: the schedule's
// answer changes nothing of the code.
func TestPartRefusedWhetherOrNotAsked(t *testing.T) {
	pw, aw := newPartWorld(t), newAskWorld()
	pw.mv.file = true
	e := askEnv(pw, aw)
	aw.sendErr = errors.New("no folder")
	for i := 0; i < 2; i++ {
		if got := e.Compare(context.Background()); got != CodePartPending {
			t.Errorf("a request that could not be written: %q", got)
		}
	}
	aw.sendErr = nil
	for i := 0; i < 3; i++ {
		if got := e.Compare(context.Background()); got != CodePartPending {
			t.Errorf("%q", got)
		}
	}
	if aw.sent != 1 {
		t.Errorf("%d requests", aw.sent)
	}
}
