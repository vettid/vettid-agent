//go:build linux

package install

import (
	"os"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
)

// TestMain lets the root tests use this test binary as the program the
// policy-check service starts: `<program> policycheck`, which here is the
// same function the real subcommand calls. No flag of `go test` is spelled
// like it.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "policycheck" {
		checker.EmptyPolicyRequests(checker.ProdPolicyChain(), time.Now())
		os.Exit(0)
	}
	os.Exit(m.Run())
}
