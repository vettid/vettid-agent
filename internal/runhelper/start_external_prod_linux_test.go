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
	oldC, oldG, oldP := checkerExternalFor, groupScanFor, partCompareFor
	t.Cleanup(func() { checkerExternalFor, groupScanFor, partCompareFor = oldC, oldG, oldP })
	var gotName string
	var gotMember uint32
	partCompareFor = func(name string, member uint32) partCompare {
		gotName, gotMember = name, member
		return passPart
	}
	checkerExternalFor = func(string, uint32, *slog.Logger) admincheck.External {
		return func(context.Context) admincheck.ExternalResult { return admincheck.ExternalResult{} }
	}
	var seen scanSeen
	groupScanFor = func(string) groupScan { return fakeScan(&seen, "", "") }
	r := startExternal("work", 1001, nil)(fullScan())
	if !slices.Equal(r.NotChecked, []string{CodePolicyCheck}) || len(r.Admin) != 0 || seen.calls != 1 {
		t.Fatalf("%+v (scan calls %d)", r, seen.calls)
	}
	if gotName != "work" || gotMember != 1001 {
		t.Errorf("the comparison was made for %q, %d", gotName, gotMember)
	}
	// The comparison is between the scan and the hold: a part that differs
	// shows its own code, for a run start, a proxy's opening and a check.
	partCompareFor = func(string, uint32) partCompare {
		return func(context.Context) string { return CodePartBuild }
	}
	for _, kind := range []context.Context{withKind(fullScan(), askStart), withKind(fullScan(), askCheck)} {
		r = startExternal("work", 1001, nil)(kind)
		if !slices.Equal(r.NotChecked, []string{CodePartBuild}) {
			t.Errorf("%+v", r)
		}
	}
}
