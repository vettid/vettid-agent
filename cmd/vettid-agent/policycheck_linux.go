//go:build linux

package main

import (
	"fmt"
	"io"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
)

// runPolicyCheck is `vettid-agent policycheck` (the shared policy-check
// oneshot, root, started by vettid-agent-polkitcheck.service;
// AGENT-LINUX-CHECKER §3.6). For now it only empties the requests folder
// and cleans its tmp/; the policy check itself comes in a later part. It
// has no bus and writes nothing else, and it always exits 0 when started by
// systemd: a failure would count against the service's trigger and leave a
// request that starts it again.
func runPolicyCheck(args []string, _, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "Usage: vettid-agent policycheck (started by systemd only)")
		return 2
	}
	checker.EmptyPolicyRequests(checker.ProdPolicyChain(), time.Now())
	return 0
}
