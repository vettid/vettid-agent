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
