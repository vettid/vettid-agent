//go:build linux

package runhelper

import (
	"context"
	"sync"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
)

// AdminResult is what the administrator check of the member says
// (AGENT-LINUX-RUNTIME §11.3): admin, clear or not_checked, with fixed
// reason codes.
type AdminResult = admincheck.Outcome

// AdminChecker is the helper's administrator check (§11.5): the checks of
// §11.1 that need no bus, one at a time (a second caller shares the one in
// flight), and after one that could not be completed, none for a minute
// (§11.3, chosen there): until then a run or a proxy is refused without a
// check, as "not checked".
//
// The polkit and logind half of §11.1 comes from the checker oneshot
// through External (AGENT-LINUX-CHECKER), and the helper never touches the
// system bus. It is asked for every Check call of its own, never shared
// between callers (§11.4: no cached result), after the no-bus part and
// apart from its bound; the answer is merged with the no-bus part's, and
// each caller gets its own Gen. A no-bus part that already refuses (admin,
// not checked, or the minute's wait) asks nothing of it (chosen; not in the
// spec). The minute's wait is started by the no-bus part's own failure only:
// a checker that did not answer must not refuse every run for a minute.
type AdminChecker struct {
	mu   sync.Mutex
	base admincheck.Config
	// external is the checker's half, nil for a helper that has none.
	external admincheck.External
	// now is the clock, and noBus the no-bus part: replaced by tests.
	now   func() time.Time
	noBus func(admincheck.Config) AdminResult

	failed  bool
	gen     uint64 // the last count taken: a multiple of genStride
	at      time.Time
	running *flight
}

// NewAdminChecker makes the checker for a pairing: the member's account,
// the connector's and the runners' (§11.3, "held to more"). external is
// the seam for the checker oneshot's result; nil for none, when every check
// ends "not checked: external:polkit".
func NewAdminChecker(svc channel.ServiceConfig, sys admincheck.Sys, external admincheck.External) *AdminChecker {
	var service []uint32
	service = append(service, svc.ConnectorUID)
	service = append(service, svc.RunnerUIDs...)
	return &AdminChecker{
		base: admincheck.Config{
			Sys: sys, MemberUID: svc.MemberUID, Service: service,
			Refusing: channel.AdminGroups(), ExternalByCaller: external != nil,
		},
		external: external,
		now:      time.Now,
		noBus:    func(cf admincheck.Config) AdminResult { return cf.Run(context.Background()) },
	}
}

// flight is a check that is running; a second request for one shares its
// no-bus result instead of queueing a second run, so the time a request
// waits stays inside the checks' own bound (Overall), which the connector's
// wait is longer than.
type flight struct {
	done   chan struct{}
	res    AdminResult
	start  uint64 // the count taken when the check began
	joined uint64 // callers that have joined it
}

// genStride is the room between two counts taken (chosen; not in the spec):
// the callers that join a check in flight take the counts just above the
// flight's own, below every count taken after it began, so each is unique
// and none outranks what was found after the check began read its data.
const genStride = 1 << 16

// next takes the next count. a.mu is held.
func (a *AdminChecker) next() uint64 {
	a.gen += genStride
	return a.gen
}

// Check makes the checks for a run start (the helper's Config.Admin).
func (a *AdminChecker) Check(memberUID uint32) AdminResult {
	return a.check(memberUID, askStart)
}

// CheckProxy is Check for a proxy opening (a `check`): its request counts
// among the four checks, not the two run starts (§3.5).
func (a *AdminChecker) CheckProxy(memberUID uint32) AdminResult {
	return a.check(memberUID, askCheck)
}

// check numbers each call when it begins, from one count (unique, never 0),
// and gives a clear or a not-checked result that number: a clear built from
// account data read at the start of a check then ranks below any admin found
// by a check that completed after that start, however long this call waited
// for the checker. An admin result takes a fresh number when it completes
// (chosen; not in the spec).
func (a *AdminChecker) check(memberUID uint32, kind askKind) AdminResult {
	a.mu.Lock()
	start := a.next()
	if a.failed && a.now().Sub(a.at) < admincheck.RetryAfter {
		a.mu.Unlock()
		return AdminResult{Result: AdminNotChecked, Reasons: []string{admincheck.NRetryLater}, Gen: start}
	}
	var noBus AdminResult
	if f := a.running; f != nil {
		// The no-bus part this caller shares read its data when f began: a
		// clear from it can't rank above anything found after that. The
		// joiner takes the count just above f.start, below every count
		// taken after f began.
		f.joined++
		if f.joined >= genStride {
			a.mu.Unlock() // not reachable: the checks are bounded
			return AdminResult{Result: AdminNotChecked, Reasons: []string{checker.CodeBusy}, Gen: start}
		}
		start = f.start + f.joined
		a.mu.Unlock()
		<-f.done
		noBus = f.res
	} else {
		f := &flight{done: make(chan struct{}), start: start}
		a.running = f
		a.mu.Unlock()

		cf := a.base
		cf.MemberUID = memberUID
		noBus = a.noBus(cf)

		a.mu.Lock()
		// Only the no-bus part's own failure starts the minute's wait.
		a.failed = noBus.Result == AdminNotChecked
		a.at = a.now()
		a.running = nil
		f.res = noBus
		close(f.done)
		a.mu.Unlock()
	}
	out := noBus
	if a.external != nil && noBus.Result == AdminClear {
		// This caller's own request, after the no-bus part and outside
		// its bound.
		out = admincheck.Merge(noBus, a.external(withKind(context.Background(), kind)))
		// Held until the policy-check oneshot lands (AGENT-LINUX-CHECKER
		// §3.6): the admin.json half of the check (package-owned .policy
		// files, helper digests, subgids, the member's service-manager
		// subject) is not made yet, so no result is clear (chosen; not in
		// the spec). An admin result stays admin and another not-checked
		// result keeps its own codes.
		if out.Result == AdminClear {
			out.Result = AdminNotChecked
			out.Reasons = []string{admincheck.NExternal + ":" + admincheck.NPolicyCheck}
		}
		if !a.base.Report {
			out.Reported = nil
		}
	}
	out.Gen = start
	if out.Result == AdminAdmin {
		a.mu.Lock()
		out.Gen = a.next()
		a.mu.Unlock()
	}
	return out
}

// now is the clock of the protocol's time stamps, replaced by tests.
var now = time.Now
