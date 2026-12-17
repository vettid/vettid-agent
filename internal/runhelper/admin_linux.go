//go:build linux

package runhelper

import (
	"context"
	"sync"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
)

// AdminResult is what the administrator check of the member says
// (AGENT-LINUX-RUNTIME §11.3): admin, clear or not_checked, with fixed
// reason codes.
type AdminResult = admincheck.Outcome

// AdminChecker is the helper's administrator check (§11.5): the checks of
// §11.1 that need no bus, one at a time, and after one that could not be
// completed, none for a minute (§11.3, chosen there): until then a run or a
// proxy is refused without a check, as "not checked".
//
// The polkit and logind half of §11.1 is not here: it will come from the
// policy checker's result file through External (a missing, stale or
// unreadable result refuses runs there), and the helper never touches the
// system bus. Until it is built, "clear" from this check does not cover
// polkit.
type AdminChecker struct {
	mu   sync.Mutex
	base admincheck.Config
	// now is the clock, replaced by tests.
	now func() time.Time

	failed  bool
	gen     uint64 // checks completed
	at      time.Time
	running *flight
}

// NewAdminChecker makes the checker for a pairing: the member's account,
// the connector's and the runners' (§11.3, "held to more"). external is
// the seam for the part that comes from the policy checker's result; nil
// for none.
func NewAdminChecker(svc channel.ServiceConfig, sys admincheck.Sys, external admincheck.External) *AdminChecker {
	var service []uint32
	service = append(service, svc.ConnectorUID)
	service = append(service, svc.RunnerUIDs...)
	return &AdminChecker{
		base: admincheck.Config{
			Sys: sys, MemberUID: svc.MemberUID, Service: service,
			Refusing: channel.AdminGroups(), External: external,
		},
		now: time.Now,
	}
}

// flight is a check that is running; a second request for one shares its
// result instead of queueing a second run, so the time a request waits
// stays inside the checks' own bound (Overall), which the connector's wait
// is longer than.
type flight struct {
	done chan struct{}
	res  AdminResult
}

// Check makes the checks for the member (the helper's Config.Admin).
func (a *AdminChecker) Check(memberUID uint32) AdminResult {
	a.mu.Lock()
	if a.failed && a.now().Sub(a.at) < admincheck.RetryAfter {
		// A reply from the same count as the answers: the connector orders
		// them all by it.
		a.gen++
		gen := a.gen
		a.mu.Unlock()
		return AdminResult{Result: AdminNotChecked, Reasons: []string{admincheck.NRetryLater}, Gen: gen}
	}
	if f := a.running; f != nil {
		a.mu.Unlock()
		<-f.done
		return f.res
	}
	f := &flight{done: make(chan struct{})}
	a.running = f
	a.mu.Unlock()

	cf := a.base
	cf.MemberUID = memberUID
	out := cf.Run(context.Background())

	a.mu.Lock()
	a.gen++
	out.Gen = a.gen
	a.failed = out.Result == AdminNotChecked
	a.at = a.now()
	a.running = nil
	f.res = out
	close(f.done)
	a.mu.Unlock()
	return out
}

// now is the clock of the protocol's time stamps, replaced by tests.
var now = time.Now
