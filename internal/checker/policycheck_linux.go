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
	"context"
	"errors"
	"slices"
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

// CodeReqStuck is the not-checked code of an entry that the pass could
// neither remove from req/ nor move to quarantine/, with the entry's name
// after the colon ("req_stuck:<name>"; "other" for a name that is not a
// request's id): chosen; not in the spec, which has the entry removed or quarantined
// and says nothing of one that can be neither (AGENT-LINUX-CHECKER §3.1,
// §3.5).
const CodeReqStuck = "req_stuck"

// maxStuckCodes is how many entries the codes name; the rest are not named.
const maxStuckCodes = 4

// StuckName is how a code and the commands that follow from it name an entry
// of req/: by the name itself if it is a request's id (32 lowercase
// hexadecimal digits), else "other". Nothing else is a name the commands can
// safely carry: a lowercased or trimmed name would name a file that is not
// there, and a name such as "..." would name the folder above.
func StuckName(n string) string {
	if ValidID(n) {
		return n
	}
	return "other"
}

// StuckCodes are the not-checked codes for the entries of req/ that are
// still there after the pass's removal and quarantine, in name order and
// without repeats.
func StuckCodes(names []string) []string {
	var codes []string
	for _, n := range names {
		c := CodeReqStuck + ":" + StuckName(n)
		if !slices.Contains(codes, c) {
			codes = append(codes, c)
		}
	}
	slices.Sort(codes)
	if len(codes) > maxStuckCodes {
		codes = codes[:maxStuckCodes]
	}
	return codes
}

// WithStuckCodes is base, a pass's own parts of one check, with codes added to
// each part's not-checked list. A part that found an administrator stays as
// it is: it holds no not-checked code (AGENT-LINUX-RUNTIME §11.4).
func WithStuckCodes(base func(p *Pairing) func(context.Context) AdminPolicy, codes []string) func(p *Pairing) func(context.Context) AdminPolicy {
	return func(p *Pairing) func(context.Context) AdminPolicy {
		b := base(p)
		return func(ctx context.Context) AdminPolicy {
			a := b(ctx)
			if len(a.Admin) == 0 {
				a.NotChecked = append(a.NotChecked, codes...)
			}
			return a
		}
	}
}

// HasOtherRequests says whether req/ of the folder named by ch holds an entry
// that is not among names (the stuck ones EmptyPolicyRequests returned): a
// request that came after, which the next pass is to serve.
func HasOtherRequests(ch Chain, names []string) bool {
	req, err := ch.Open(ReqName)
	if err != nil {
		return false
	}
	defer unix.Close(req)
	for _, n := range listNames(req) {
		if !slices.Contains(names, n) {
			return true
		}
	}
	return false
}

// stuckStat looks at one entry of req/; a test replaces it to make the look
// fail.
var stuckStat = unix.Fstatat

// StuckLeft says whether any of names, the entries EmptyPolicyRequests
// returned, is still in req/ of the folder named by ch. An entry that can't be
// looked at, or a req/ that can't be opened, counts as still there: nothing
// is decided on a guess.
func StuckLeft(ch Chain, names []string) bool {
	req, err := ch.Open(ReqName)
	if err != nil {
		return true
	}
	defer unix.Close(req)
	for _, n := range names {
		var st unix.Stat_t
		if err := stuckStat(req, n, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return true
		}
	}
	return false
}

// EmptyPolicyRequests empties req/ of the policy-check folder named by ch:
// each entry is removed or, if it can't be, quarantined (§3.1), a valid
// request too, since no result is waited for; then tmp/ is cleaned of entries
// older than StaleAfter by ctime at wall (a helper that died while writing).
// It never fails: a folder that can't be opened is left alone, and the path
// unit's next trigger tries again. It returns the entries it listed that are
// still in req/, neither removed nor quarantined (a file root can't unlink or
// rename, as one with the immutable attribute, or a /run that is read only):
// the path unit would start the pass again at once for each, so the caller
// says so and waits. An entry that arrived after the listing is not among
// them.
func EmptyPolicyRequests(ch Chain, wall time.Time) (stuck []string) {
	if req, err := ch.Open(ReqName); err == nil {
		listed := listNames(req)
		if len(listed) > maxListed {
			listed = listed[:maxListed]
		}
		for _, id := range listRequests(ch, PolicyCheckQuarantine, req, ch.Owner) {
			discardIn(ch, PolicyCheckQuarantine, req, id)
		}
		for _, name := range listed {
			var st unix.Stat_t
			if unix.Fstatat(req, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
				stuck = append(stuck, name)
			}
		}
		unix.Close(req)
	}
	if tmp, err := ch.Open(TmpName); err == nil {
		cleanTmpIn(ch, PolicyCheckQuarantine, tmp, wall)
		unix.Close(tmp)
	}
	return stuck
}
