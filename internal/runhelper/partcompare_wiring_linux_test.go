//go:build linux

package runhelper

import (
	"context"
	"reflect"
	"slices"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

// SetOwnBuild gives the comparison the build it compares the part's with, and
// the production comparison of a pairing uses it (and no other): a part of
// that build matches, a part of another, or of none known, does not.
func TestPartCompareForUsesTheHelpersOwnBuild(t *testing.T) {
	f := newPartFS(t)
	oldPaths, oldBuild := partPathsFor, ownBuild
	t.Cleanup(func() { partPathsFor, ownBuild = oldPaths, oldBuild })
	partPathsFor = func(string) partPaths { return f.pp }

	SetOwnBuild(pcBuild)
	if ownBuild != pcBuild {
		t.Fatalf("SetOwnBuild left %q", ownBuild)
	}
	if got := partCompareFor("work", 1001)(context.Background()); got != "" {
		t.Errorf("the part of the helper's own build: %q", got)
	}
	for _, b := range []string{"another", ""} {
		SetOwnBuild(b)
		if got := partCompareFor("work", 1001)(context.Background()); got != CodePartBuild {
			t.Errorf("own build %q: %q", b, got)
		}
	}
	// The comparison of the helper's start is the one built from these.
	SetOwnBuild(pcBuild)
	if e := partEnvFor("work", 1001); e.build != pcBuild {
		t.Errorf("the environment's build %q", e.build)
	}
}

// Where the production comparison reads: the pairing's own folders and the
// system's (or the test's stand-ins for them), for the pairing named.
func TestProdPartPaths(t *testing.T) {
	oldRoot, oldUserdb := groupsRoot, groupsUserdb
	t.Cleanup(func() { groupsRoot, groupsUserdb = oldRoot, oldUserdb })
	groupsRoot, groupsUserdb = "", ""
	pp := prodPartPaths("work")
	if !reflect.DeepEqual(pp.Admin, checker.AdminChain("work")) || !reflect.DeepEqual(pp.State, checker.StateChain()) {
		t.Errorf("the folders: %+v %+v", pp.Admin, pp.State)
	}
	if reflect.DeepEqual(pp.Admin, checker.AdminChain("other")) {
		t.Error("the folder does not depend on the pairing")
	}
	if pp.Root != "" || pp.Userdb != ViewUserdb("work") || pp.Clock != nil {
		t.Errorf("%+v", pp)
	}
	// The helper's requests for a pass: the pairing's own folders and the
	// shared policy-check folder, so the production comparison has a
	// schedule (without either, it would never ask).
	if !reflect.DeepEqual(pp.Pairing, checker.ProdChain("work")) || reflect.DeepEqual(pp.Pairing, checker.ProdChain("other")) {
		t.Errorf("the pairing's folders: %+v", pp.Pairing)
	}
	if !reflect.DeepEqual(pp.Policy, checker.ProdPolicyChain()) {
		t.Errorf("the policy-check folder: %+v", pp.Policy)
	}
	if e := newPartEnv("work", 1000, "b", pp); e.sched == nil {
		t.Error("the production comparison has no schedule of requests")
	}
	// The part's group is the named pairing's connector group.
	oldGID := connectorGID
	t.Cleanup(func() { connectorGID = oldGID })
	asked := ""
	connectorGID = func(n string) (uint32, error) { asked = n; return 4242, nil }
	if gid, err := pp.GID(); gid != 4242 || err != nil || asked != "work" {
		t.Errorf("the group: %d %v for %q", gid, err, asked)
	}
	groupsRoot, groupsUserdb = "/r", "/u"
	pp = prodPartPaths("work")
	if pp.Root != "/r" || pp.Userdb != "/u" {
		t.Errorf("the test's folders: %+v", pp)
	}
}

// The scan comes first and the comparison after it, and only on a clear
// scan; the hold comes last.
func TestProductionExternalScansBeforeComparing(t *testing.T) {
	var order []string
	scan := func(code string) groupScan {
		return func(ctx context.Context, uid uint32, mp func(context.Context, uint32) (int, error), start uint64) (string, string) {
			order = append(order, "scan")
			return code, ""
		}
	}
	cmp := func(code string) partCompare {
		return func(context.Context) string { order = append(order, "compare"); return code }
	}
	clear := extOf(admincheck.ExternalResult{})
	r := productionExternal(clear, 1001, scan(""), cmp(""))(fullScan())
	if !slices.Equal(order, []string{"scan", "compare"}) || !slices.Equal(r.NotChecked, []string{CodePolicyCheck}) {
		t.Errorf("%v %+v", order, r)
	}
	// A scan that finds a difference has its own code, and nothing is
	// compared.
	order = nil
	r = productionExternal(clear, 1001, scan(checker.CodeGroupsDiffer), cmp(CodePartBuild))(fullScan())
	if !slices.Equal(order, []string{"scan"}) || !slices.Equal(r.NotChecked, []string{checker.CodeGroupsDiffer}) {
		t.Errorf("%v %+v", order, r)
	}
	// A comparison that differs comes after a clean scan, with its own code.
	order = nil
	r = productionExternal(clear, 1001, scan(""), cmp(CodePartBuild))(fullScan())
	if !slices.Equal(order, []string{"scan", "compare"}) || !slices.Equal(r.NotChecked, []string{CodePartBuild}) {
		t.Errorf("%v %+v", order, r)
	}
}

// The hold external:policycheck stays until the comparison compares D and M
// (AGENT-LINUX-RUNTIME §11.4, item 7 of "Before `external:policycheck` is
// lifted"). When it is taken out of productionExternal, partComparesDAndM must
// be true: set it with the comparison of D and M, the helper's request for a
// new pass, the admin reasons and the member's texts.
func TestTheHoldStaysUntilDAndMAreCompared(t *testing.T) {
	r := productionExternal(extOf(admincheck.ExternalResult{}), 1001,
		func(context.Context, uint32, func(context.Context, uint32) (int, error), uint64) (string, string) {
			return "", ""
		},
		func(context.Context) string { return "" })(fullScan())
	held := slices.Equal(r.NotChecked, []string{CodePolicyCheck})
	if !held && !partComparesDAndM {
		t.Error("a clear part of a clear check is clear, and D and M are not compared")
	}
	if held && partComparesDAndM {
		t.Log("D and M are compared: the hold may go once the rest of the list is done")
	}
}
