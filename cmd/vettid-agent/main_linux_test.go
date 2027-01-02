//go:build linux

package main

import (
	"os"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
)

// TestMain lets the root tests use this test binary as the program the
// run helper starts the launcher from, and as the helper itself: the
// helper starts `<program> run-launcher` and systemd starts `<program>
// runhelper --name <n>`. No flag of `go test` is spelled like these.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && (os.Args[1] == "run-launcher" || os.Args[1] == "run-keysweep" || os.Args[1] == "runhelper" || os.Args[1] == "policycheck" || os.Args[1] == "checker") {
		// the root tests of a stuck request ask for a short wait
		if d, err := time.ParseDuration(os.Getenv("VETTID_TEST_STUCK_WAIT")); err == nil {
			switch os.Args[1] {
			case "policycheck":
				policyStuckWait = d
			case "checker":
				checker.ReqWaitTotal = d
			}
		}
		os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}
