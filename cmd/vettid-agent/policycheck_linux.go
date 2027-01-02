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
	stuck := checker.EmptyPolicyRequests(policyChain(), time.Now())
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
		waitStuck(stuck)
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
// helpers ask at. It is made in steps of policyStuckStep and ends early when a
// request comes that is not one of the stuck entries, so that the next pass,
// which is started at once, serves it. Tests replace the sleep.
var (
	policyStuckWait  = 60 * time.Second
	policyStuckStep  = time.Second
	policyStuckSleep = time.Sleep
)

func waitStuck(stuck []string) {
	for waited := time.Duration(0); waited < policyStuckWait; waited += policyStuckStep {
		policyStuckSleep(policyStuckStep)
		if checker.HasOtherRequests(policyChain(), stuck) {
			return
		}
	}
}
