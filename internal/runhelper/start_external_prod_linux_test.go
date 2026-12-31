//go:build linux && !runtest

package runhelper

import (
	"context"
	"log/slog"
	"slices"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// The helper's start of a request goes through productionExternal: a checker
// that answers clear and a scan that finds nothing still give
// external:policycheck, whatever the policy part of admin.json says
// (AGENT-LINUX-RUNTIME §11.4, "Before `external:policycheck` is lifted").
func TestStartExternalHoldsAClearAnswer(t *testing.T) {
	oldC, oldG := checkerExternalFor, groupScanFor
	t.Cleanup(func() { checkerExternalFor, groupScanFor = oldC, oldG })
	checkerExternalFor = func(string, uint32, *slog.Logger) admincheck.External {
		return func(context.Context) admincheck.ExternalResult { return admincheck.ExternalResult{} }
	}
	var seen scanSeen
	groupScanFor = func(string) groupScan { return fakeScan(&seen, "", "") }
	r := startExternal("work", 1001, nil)(fullScan())
	if !slices.Equal(r.NotChecked, []string{CodePolicyCheck}) || len(r.Admin) != 0 || seen.calls != 1 {
		t.Fatalf("%+v (scan calls %d)", r, seen.calls)
	}
}
