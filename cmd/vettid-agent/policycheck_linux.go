//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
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
	checker.EmptyPolicyRequests(checker.ProdPolicyChain(), time.Now())
	env().Run(context.Background())
	return 0
}
