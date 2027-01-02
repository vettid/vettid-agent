//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/install"
)

// runPolicyCheck is `vettid-agent policycheck` (the shared policy-check
// oneshot, root, started by vettid-policycheck.service;
// AGENT-LINUX-CHECKER §3.6). It empties the requests folder, cleans its
// tmp/, and makes one pass over every pairing (AGENT-LINUX-RUNTIME §11.4):
// the package check once for all, each pairing's admin.json policy part
// written as soon as its parts are done, the record of the pass and the
// pending markers in /var/lib/vettid-policycheck. It has no bus, and it
// always exits 0 when it ends by itself: a failure would count against the
// service's trigger (systemd's own kill at 720 seconds is the only failure).
func runPolicyCheck(args []string, _, stderr io.Writer) int {
	return policyCheckWith(args, stderr, func() *checker.PassEnv {
		return checker.ProdPassEnv(buildString(readVersion()), func(f string, a ...any) { fmt.Fprintf(stderr, "policycheck: "+f+"\n", a...) })
	})
}

// policyCheckWith is runPolicyCheck with the pass's environment given (tests).
func policyCheckWith(args []string, stderr io.Writer, env func() *checker.PassEnv) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "Usage: vettid-agent policycheck (started by systemd only)")
		return 2
	}
	start := policyStuckNow()
	stuck := checker.EmptyPolicyRequests(policyChain(), start)
	e := env()
	if len(stuck) != 0 {
		// Once for the pass: the entries, the folder and what to do. The part
		// of each pairing says it too, for the elevated status.
		fmt.Fprintf(stderr, "policycheck: %d entries of %s can be neither removed nor moved to %s (%s); remove them as root\n",
			len(stuck), install.PolicyCheckDir+"/req", install.PolicyCheckDir+"/quarantine", strings.Join(checker.StuckCodes(stuck), " "))
		e.Base = checker.WithStuckCodes(e.Base, checker.StuckCodes(stuck))
	}
	e.Run(context.Background())
	if len(stuck) != 0 {
		waitStuck(stuck, start, stderr)
	}
	return 0
}

// policyChain is the policy-check folder as the pass walks it; tests replace
// it.
var policyChain = checker.ProdPolicyChain

// The pass that could not empty req/ waits before it ends (chosen; not in the
// spec). The path unit starts the pass again the moment it ends while req/ is
// not empty, and a pass lasts seconds, so its trigger limit (AGENT-LINUX-
// CHECKER §3.5) is never reached and a limit hit would stop every check: the
// wait keeps the starts to one in policyStuckWait, a minute, the rate the
// helpers ask at. It is made in steps of policyStuckStep, and it looks at req/
// before each step, so that it also ends:
//   - when a request comes that is not one of the stuck entries: the next
//     pass, which is started at once, serves it;
//   - when no stuck entry is left: req/ is then empty, so nothing would start
//     the next pass and admin.json would keep the req_stuck code, and the wait
//     writes a request (RequestPolicyPass) for the pass to run and clear it;
//   - at the pass's start plus the service's TimeoutStartSec less a margin,
//     so that a pass that lasted long and its wait stay inside the limit.
//
// A helper's request is not written while the stuck entry is a valid request:
// RequestPolicyPass takes it for a pending one. The next pass, at most a
// minute later, serves that helper as well, since it answers every pairing
// (chosen; not in the spec). Tests replace the sleep and the clock.
var (
	policyStuckWait  = 60 * time.Second
	policyStuckStep  = time.Second
	policyStuckSleep = time.Sleep
	policyStuckNow   = time.Now
)

// policyServiceLimit is TimeoutStartSec of vettid-policycheck.service
// (install.PolicyCheckServiceText): a pass may take 660 seconds of it, and the
// wait ends policyStuckMargin before the limit, whatever the pass has left.
const (
	policyServiceLimit = 720 * time.Second
	policyStuckMargin  = 30 * time.Second
)

// waitStuck is the wait of a pass that started at start and left the entries
// stuck in req/.
func waitStuck(stuck []string, start time.Time, stderr io.Writer) {
	end := start.Add(policyServiceLimit - policyStuckMargin)
	for waited := time.Duration(0); ; waited += policyStuckStep {
		ch := policyChain()
		if checker.HasOtherRequests(ch, stuck) {
			return
		}
		if !checker.StuckLeft(ch, stuck) {
			if err := checker.RequestPolicyPass(ch); err != nil {
				fmt.Fprintf(stderr, "policycheck: the stuck entries are gone, but a request for a new pass could not be written: %v\n", err)
			}
			return
		}
		if waited >= policyStuckWait || !policyStuckNow().Before(end) {
			return
		}
		policyStuckSleep(policyStuckStep)
	}
}
