//go:build linux

package checker

// The shared policy-check oneshot's part that serves requests
// (AGENT-LINUX-CHECKER §3.6): at its start it empties
// /run/vettid-policycheck/req with §3.1's checks, removal and quarantine,
// and cleans tmp/. It shares the checker's code for both. It writes nothing
// else here: the policy check itself is a later part's. The format of
// admin.json, its strict parser and its writer (the pairing's lock, the
// carrying forward of the other findings, the two agreeing checks) are
// adminjson.go and adminwrite_linux.go (part C7d); nothing calls the writer
// from here yet.

import (
	"time"

	"golang.org/x/sys/unix"
)

// PolicyCheckRel is the shared policy-check folder, as a chain's elements.
var PolicyCheckRel = []string{"run", "vettid-policycheck"}

// PolicyCheckQuarantine is where an entry that can't be removed goes,
// below the policy-check folder (§2: /run/vettid-policycheck/quarantine).
var PolicyCheckQuarantine = []string{"quarantine"}

// ProdPolicyChain is the policy-check folder as production walks it.
func ProdPolicyChain() Chain {
	return Chain{Start: "/", Rel: PolicyCheckRel}
}

// EmptyPolicyRequests empties req/ of the policy-check folder named by ch:
// a valid request (§3.1) is removed, since no result is waited for, and
// anything else is removed or, if it can't be, quarantined; then tmp/ is
// cleaned of entries older than StaleAfter by ctime at wall (a helper that
// died while writing). It never fails: a folder that can't be opened is
// left alone, and the path unit's next trigger tries again.
func EmptyPolicyRequests(ch Chain, wall time.Time) {
	if req, err := ch.Open(ReqName); err == nil {
		for _, id := range listRequests(ch, PolicyCheckQuarantine, req, ch.Owner) {
			_ = unix.Unlinkat(req, id, 0)
		}
		unix.Close(req)
	}
	if tmp, err := ch.Open(TmpName); err == nil {
		cleanTmpIn(ch, PolicyCheckQuarantine, tmp, wall)
		unix.Close(tmp)
	}
}
