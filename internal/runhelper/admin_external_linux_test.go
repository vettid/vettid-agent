//go:build linux

package runhelper

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
)

func externalChecker(noBus func(admincheck.Config) AdminResult, ext admincheck.External) *AdminChecker {
	a := NewAdminChecker(channel.ServiceConfig{MemberUID: 1001, ConnectorUID: 990, RunnerUIDs: []uint32{991, 992}}, unreadableSys{}, ext)
	a.noBus = noBus
	return a
}

func clearNoBus(admincheck.Config) AdminResult { return AdminResult{Result: AdminClear} }

// Every Check asks the checker for itself; the answers are merged with the
// no-bus part's, and each gets its own count.
func TestEachCheckMakesItsOwnExternalRequest(t *testing.T) {
	var calls atomic.Int32
	a := externalChecker(clearNoBus, func(context.Context) admincheck.ExternalResult {
		calls.Add(1)
		return admincheck.ExternalResult{}
	})
	r1, r2 := a.Check(1001), a.Check(1001)
	if r1.Result != AdminClear || r2.Result != AdminClear || calls.Load() != 2 || r2.Gen <= r1.Gen {
		t.Errorf("%+v %+v, %d calls", r1, r2, calls.Load())
	}
}

// Callers that share the no-bus part's flight still ask separately. A clear
// takes its count when its check begins, an admin when it completes, so the
// admin outranks a clear whose check began before it was found, whichever
// answered first.
func TestConcurrentCallersShareTheNoBusPartButNotTheRequest(t *testing.T) {
	gate := make(chan struct{})
	var noBusRuns atomic.Int32
	noBus := func(admincheck.Config) AdminResult {
		noBusRuns.Add(1)
		<-gate
		return AdminResult{Result: AdminClear}
	}
	release := map[int]chan struct{}{1: make(chan struct{}), 2: make(chan struct{})}
	var n atomic.Int32
	started := make(chan int, 2)
	ext := func(context.Context) admincheck.ExternalResult {
		i := int(n.Add(1))
		started <- i
		<-release[i]
		if i == 1 {
			return admincheck.ExternalResult{Admin: []string{"polkit:x"}}
		}
		return admincheck.ExternalResult{}
	}
	a := externalChecker(noBus, ext)
	var wg sync.WaitGroup
	out := make([]AdminResult, 2)
	for i := range out {
		wg.Add(1)
		go func() { defer wg.Done(); out[i] = a.Check(1001) }()
	}
	time.Sleep(50 * time.Millisecond) // both are in the one flight
	close(gate)
	<-started
	<-started
	if noBusRuns.Load() != 1 {
		t.Errorf("the no-bus part ran %d times", noBusRuns.Load())
	}
	// The second request answers first: its caller completes first.
	close(release[2])
	time.Sleep(30 * time.Millisecond)
	close(release[1])
	wg.Wait()
	var clear, admin AdminResult
	for _, r := range out {
		if r.Result == AdminAdmin {
			admin = r
		} else {
			clear = r
		}
	}
	if clear.Result != AdminClear || admin.Result != AdminAdmin || admin.Reasons[0] != "polkit:x" || clear.Gen == 0 || clear.Gen >= admin.Gen {
		t.Errorf("%+v %+v", clear, admin)
	}
}

// A clear built before an admin was found must not lift it: A's no-bus part
// is clear and its checker slow; B finds an admin and completes; A's checker
// then says clear. The connector, given them in that order, keeps the admin.
func TestAClearThatBeganBeforeAnAdminDoesNotOutrankIt(t *testing.T) {
	release := make(chan struct{})
	var calls atomic.Int32
	var n atomic.Int32
	noBus := func(admincheck.Config) AdminResult {
		if n.Add(1) == 1 {
			return AdminResult{Result: AdminClear}
		}
		return AdminResult{Result: AdminAdmin, Reasons: []string{"group:sudo"}}
	}
	a := externalChecker(noBus, func(context.Context) admincheck.ExternalResult {
		if calls.Add(1) == 1 {
			<-release // A's checker is slow
		}
		return admincheck.ExternalResult{}
	})
	aDone := make(chan AdminResult, 1)
	go func() { aDone <- a.Check(1001) }()
	for calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	b := a.Check(1001) // finds the admin, completes while A waits
	close(release)
	aRes := <-aDone
	if b.Result != AdminAdmin || aRes.Result != AdminClear || aRes.Gen >= b.Gen || aRes.Gen == 0 {
		t.Fatalf("A %+v, B %+v", aRes, b)
	}
}

// Every reply, a retry reply too, has a count that no other has.
func TestEveryGenIsUniqueAndNonzero(t *testing.T) {
	a := externalChecker(func(admincheck.Config) AdminResult {
		return AdminResult{Result: AdminNotChecked, Reasons: []string{"timeout"}}
	}, nil)
	seen := map[uint64]bool{}
	for i := 0; i < 5; i++ {
		g := a.Check(1001).Gen
		if g == 0 || seen[g] {
			t.Errorf("gen %d", g)
		}
		seen[g] = true
	}
	a = externalChecker(func(cf admincheck.Config) AdminResult {
		return AdminResult{Result: AdminAdmin, Reasons: []string{"group:sudo"}}
	}, nil)
	seen = map[uint64]bool{}
	for i := 0; i < 5; i++ {
		g := a.Check(1001).Gen
		if g == 0 || seen[g] {
			t.Errorf("admin gen %d", g)
		}
		seen[g] = true
	}
}

// The minute's wait is the no-bus part's own: a checker that did not answer
// starts none, and the next Check asks again.
func TestExternalNotCheckedStartsNoMinuteWait(t *testing.T) {
	var calls atomic.Int32
	a := externalChecker(clearNoBus, func(context.Context) admincheck.ExternalResult {
		calls.Add(1)
		return admincheck.ExternalResult{NotChecked: []string{"checker:timeout"}}
	})
	at := time.Unix(1_000_000, 0)
	a.now = func() time.Time { return at }
	for i := 0; i < 3; i++ {
		r := a.Check(1001)
		if r.Result != AdminNotChecked || len(r.Reasons) != 1 || r.Reasons[0] != "checker:timeout" {
			t.Fatalf("%d: %+v", i, r)
		}
		at = at.Add(time.Second)
	}
	if calls.Load() != 3 {
		t.Errorf("%d requests", calls.Load())
	}
}

// A no-bus part that already refuses asks nothing of the checker.
func TestNoRequestWhenTheNoBusPartAlreadyRefuses(t *testing.T) {
	var calls atomic.Int32
	ext := func(context.Context) admincheck.ExternalResult { calls.Add(1); return admincheck.ExternalResult{} }
	for _, o := range []AdminResult{
		{Result: AdminAdmin, Reasons: []string{"group:sudo"}},
		{Result: AdminNotChecked, Reasons: []string{"timeout"}},
	} {
		a := externalChecker(func(admincheck.Config) AdminResult { return o }, ext)
		if r := a.Check(1001); r.Result != o.Result {
			t.Errorf("%+v", r)
		}
	}
	// After a failure the minute's wait answers without either.
	a := externalChecker(func(admincheck.Config) AdminResult {
		return AdminResult{Result: AdminNotChecked, Reasons: []string{"timeout"}}
	}, ext)
	a.Check(1001)
	if r := a.Check(1001); r.Reasons[0] != admincheck.NRetryLater {
		t.Errorf("%+v", r)
	}
	if calls.Load() != 0 {
		t.Errorf("%d requests were made", calls.Load())
	}
}

func TestExternalAdminAndNotCheckedAreMerged(t *testing.T) {
	cases := []struct {
		ex   admincheck.ExternalResult
		want string
	}{
		{admincheck.ExternalResult{Admin: []string{"polkit:rule"}}, AdminAdmin},
		{admincheck.ExternalResult{NotChecked: []string{"checker:busy"}}, AdminNotChecked},
		{admincheck.ExternalResult{}, AdminClear},
	}
	for _, c := range cases {
		a := externalChecker(clearNoBus, func(context.Context) admincheck.ExternalResult { return c.ex })
		if r := a.Check(1001); r.Result != c.want {
			t.Errorf("%+v: %+v", c.ex, r)
		}
	}
}

// A caller that joins a no-bus check already in flight takes its count from
// the flight's start: its clear can't rank above an admin that was found
// after that check began, though the caller itself came later. Every count
// stays unique and nonzero.
func TestAJoinersClearDoesNotOutrankAnAdminFoundAfterTheFlightBegan(t *testing.T) {
	var n atomic.Int32
	gate := make(chan struct{}) // holds the second no-bus check (the flight)
	noBus := func(admincheck.Config) AdminResult {
		if n.Add(1) > 1 {
			<-gate
		}
		return AdminResult{Result: AdminClear}
	}
	var ext atomic.Int32
	xRelease := make(chan struct{})
	a := externalChecker(noBus, func(context.Context) admincheck.ExternalResult {
		if ext.Add(1) == 1 {
			<-xRelease // X's checker is slow, and then finds an admin
			return admincheck.ExternalResult{Admin: []string{"polkit:x"}}
		}
		return admincheck.ExternalResult{}
	})
	xDone := make(chan AdminResult, 1)
	go func() { xDone <- a.Check(1001) }() // its no-bus part is done at once
	for ext.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	lDone, jDone := make(chan AdminResult, 1), make(chan AdminResult, 1)
	go func() { lDone <- a.Check(1001) }() // the flight begins, and waits
	for n.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	close(xRelease)
	x := <-xDone // an admin found after the flight began
	if x.Result != AdminAdmin {
		t.Fatalf("%+v", x)
	}
	go func() { jDone <- a.Check(1001) }() // joins the flight, later than X's admin
	for stop := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
		a.mu.Lock()
		joined := a.running != nil && a.running.joined > 0
		a.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(stop) {
			t.Fatal("the second caller did not join the flight")
		}
	}
	close(gate)
	l, j := <-lDone, <-jDone
	if l.Result != AdminClear || j.Result != AdminClear {
		t.Fatalf("%+v %+v", l, j)
	}
	gens := map[uint64]bool{x.Gen: true}
	for _, g := range []uint64{l.Gen, j.Gen} {
		if g == 0 || gens[g] {
			t.Errorf("gen %d is not unique and nonzero", g)
		}
		gens[g] = true
	}
	if l.Gen >= x.Gen || j.Gen >= x.Gen {
		t.Errorf("a clear of the flight began before the admin was found: leader %d, joiner %d, admin %d", l.Gen, j.Gen, x.Gen)
	}
}

// The helper's own part is 10 s in all (AGENT-LINUX-RUNTIME §11.3, "The
// cost"): the held-groups scan has what the no-bus part left of
// admincheck.Overall, from the check's start, and the wait for the checker is
// not counted. With nothing left, the answer is checker:budget.
func TestScanHasWhatTheNoBusPartLeft(t *testing.T) {
	for name, c := range map[string]struct {
		spent    time.Duration
		scans    int32
		left     time.Duration // at most, and above zero
		wantCode string
	}{
		"nothing spent":  {0, 1, admincheck.Overall, ""},
		"most of it":     {8 * time.Second, 1, 2 * time.Second, ""},
		"all of it":      {admincheck.Overall, 0, 0, "checker:budget"},
		"more than that": {admincheck.Overall + time.Second, 0, 0, "checker:budget"},
	} {
		clock := time.Unix(1000, 0)
		var scans atomic.Int32
		var deadl time.Duration
		scan := func(ctx context.Context, _ uint32, _ func(context.Context, uint32) (int, error), _ uint64) (string, string) {
			scans.Add(1)
			d, _ := ctx.Deadline()
			deadl = time.Until(d)
			return "", ""
		}
		waitsOutside := func(ctx context.Context) admincheck.ExternalResult {
			// The wait for the checker is long and is not the scan's.
			clock = clock.Add(ResultWait)
			return admincheck.ExternalResult{}
		}
		a := externalChecker(func(admincheck.Config) AdminResult {
			clock = clock.Add(c.spent)
			return AdminResult{Result: AdminClear}
		}, withGroupScan(waitsOutside, 1001, scan))
		a.now = func() time.Time { return clock }
		out := a.Check(1001)
		if scans.Load() != c.scans {
			t.Errorf("%s: %d scans", name, scans.Load())
		}
		if c.scans == 1 && (deadl <= 0 || deadl > c.left) {
			t.Errorf("%s: the scan had %v, at most %v", name, deadl, c.left)
		}
		if c.wantCode == "" && out.Result != AdminClear || c.wantCode != "" && (out.Result != AdminNotChecked || len(out.Reasons) != 1 || out.Reasons[0] != c.wantCode) {
			t.Errorf("%s: %+v", name, out)
		}
	}
}

// A caller that shares a check in flight has its own time: the scan's is what
// is left of its 10 s from when it began, not the flight's.
func TestJoinerScanHasItsOwnTimeLeft(t *testing.T) {
	var off atomic.Int64
	base := time.Unix(1000, 0)
	var mu sync.Mutex
	left := map[uint32]time.Duration{}
	release := make(chan struct{})
	started := make(chan struct{})
	scan := func(ctx context.Context, uid uint32, _ func(context.Context, uint32) (int, error), _ uint64) (string, string) {
		d, _ := ctx.Deadline()
		mu.Lock()
		left[uint32(len(left))] = time.Until(d)
		mu.Unlock()
		return "", ""
	}
	a := externalChecker(func(admincheck.Config) AdminResult {
		close(started)
		<-release
		return AdminResult{Result: AdminClear}
	}, withGroupScan(func(context.Context) admincheck.ExternalResult { return admincheck.ExternalResult{} }, 1001, scan))
	a.now = func() time.Time { return base.Add(time.Duration(off.Load())) }
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a.Check(1001) }()
	<-started
	off.Store(int64(3 * time.Second))
	go func() { defer wg.Done(); a.CheckProxy(1001) }()
	// The joiner is in the flight once it has taken its count.
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		a.mu.Lock()
		n := a.running.joined
		a.mu.Unlock()
		if n > 0 {
			break
		}
	}
	off.Store(int64(8 * time.Second))
	close(release)
	wg.Wait()
	if len(left) != 2 {
		t.Fatalf("%d scans", len(left))
	}
	var lo, hi time.Duration = time.Hour, 0
	for _, d := range left {
		lo, hi = min(lo, d), max(hi, d)
	}
	// The first began at 0 and has 2 s; the joiner began at 3 s and has 5 s.
	if lo <= 0 || lo > 2*time.Second || hi <= 2*time.Second || hi > 5*time.Second {
		t.Errorf("the scans had %v", left)
	}
}
