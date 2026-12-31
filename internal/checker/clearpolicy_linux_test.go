//go:build linux

package checker

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The conditions of a clear policy part (decideClear): a part that meets all
// of them is clear, and each of the tests below breaks exactly one and
// expects the part not to be clear, with the code that names it.

// clearFx is a stock system: one `.policy` file a package owns.
func clearFx(t *testing.T) *fakeSys {
	f := newFakeSys(t)
	f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
	return f
}

// withBase is stubBase (a base that found nothing wrong) changed by mut.
func withBase(mut func(*AdminPolicy)) func(context.Context) AdminPolicy {
	return func(ctx context.Context) AdminPolicy {
		p := stubBase(ctx)
		mut(&p)
		return p
	}
}

func TestClearPolicyEveryConditionMet(t *testing.T) {
	p := clearFx(t).checker().PackagePolicy(stubBase, InputsUnder(""), HelperPrograms())(context.Background())
	if p.Result != ResultClear || len(p.NotChecked) != 0 || len(p.Admin) != 0 || p.Detail != "" || p.Build != testBuild {
		t.Fatalf("%+v", p)
	}
	// and the format holds it
	clr := AdminPart{Made: 1, Result: ResultClear}
	af := AdminFile{V: 1, Made: 1, Result: ResultClear, Policy: p, Parts: AdminParts{Groups: clr, Kubernetes: clr, Pam: clr, Snapd: clr, Sudo: clr}}
	if _, err := af.Canon().Marshal(); err != nil {
		t.Fatalf("not in the format: %v", err)
	}
}

// Each test below breaks one condition of decideClear's list.
func TestClearPolicyEachConditionBreaksClear(t *testing.T) {
	long := strings.Repeat("x", maxBuildLen+1)
	for _, c := range []struct {
		name string
		mut  func(*AdminPolicy)
		want string // a code the part holds
	}{
		{"3 the rules verdict is found", func(p *AdminPolicy) { p.Rules = rulesFound }, CodePolicyRules},
		{"3 the rules verdict is undecided (read changed)", func(p *AdminPolicy) { p.Rules = UndecidedRules(RulesReasonChanged) }, CodePolicyRules},
		{"3 the rules verdict is not set", func(p *AdminPolicy) { p.Rules = AdminRules{} }, CodePolicyRules},
		{"3 D is missing (a verdict not bound to D)", func(p *AdminPolicy) { p.D = "" }, CodePolicyRules},
		{"3 M is missing (a verdict not bound to M)", func(p *AdminPolicy) { p.M = "" }, CodePolicyRules},
		{"4 the subgid scan overlaps", func(p *AdminPolicy) { p.Scan = AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap} }, CodePolicyScan},
		{"4 the subgid scan is undecided", func(p *AdminPolicy) { p.Scan = UndecidedScan(ScanReasonGetent) }, CodePolicyScan},
		{"4 the subgid scan was not run", func(p *AdminPolicy) { p.Scan = UndecidedScan(ScanReasonUnset) }, CodePolicyScan},
		{"5 the subgid digest is missing (the scan is then undecided)", func(p *AdminPolicy) { p.Subgid = "" }, CodePolicyScan},
		{"5 the nsswitch digest is missing (the scan is then undecided)", func(p *AdminPolicy) { p.Nsswitch = "" }, CodePolicyScan},
		{"5 the group sources' digest is missing", func(p *AdminPolicy) { p.GroupSrc = "" }, CodePolicyDigests},
		{"1 the base holds a not-checked code", func(p *AdminPolicy) { p.NotChecked = []string{CodeNoSubgid} }, CodeNoSubgid},
		{"6 the build is empty", func(p *AdminPolicy) { p.Build = "" }, CodePolicyBuild},
		{"6 the build has a control character", func(p *AdminPolicy) { p.Build = "v1\n" }, CodePolicyBuild},
		{"6 the build is not ASCII", func(p *AdminPolicy) { p.Build = "v1/é" }, CodePolicyBuild},
		{"6 the build is too long", func(p *AdminPolicy) { p.Build = long }, CodePolicyBuild},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := clearFx(t).checker().PackagePolicy(withBase(c.mut), InputsUnder(""), HelperPrograms())(context.Background())
			if p.Result != ResultNotChecked || !slices.Contains(p.NotChecked, c.want) || len(p.Admin) != 0 {
				t.Fatalf("%+v", p)
			}
			// a part that is not clear is one the format holds (a code is there)
			af := AdminFile{V: 1, Made: 1, Result: ResultNotChecked, Policy: p, Parts: unbuiltParts()}
			if _, err := af.Canon().Marshal(); err != nil {
				t.Fatalf("not in the format: %v", err)
			}
		})
	}
}

// 2: an admin reason of the package check ends the part as admin, never clear.
func TestClearPolicyAdminCodeBreaksClear(t *testing.T) {
	f := clearFx(t)
	f.write(actionsDir+"/unowned.policy", policyXML("unowned.act", "no", "no", "yes"))
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), HelperPrograms())(context.Background())
	if p.Result != ResultAdmin || len(p.Admin) == 0 || len(p.NotChecked) != 0 {
		t.Fatalf("%+v", p)
	}
}

// 1: a package check that was not made adds its own code, so the part is not
// clear.
func TestClearPolicyPackageCheckNotMadeBreaksClear(t *testing.T) {
	f := clearFx(t)
	c := f.checker()
	holdLock(t, f)
	p := c.PackagePolicy(stubBase, InputsUnder(""), HelperPrograms())(context.Background())
	if p.Result != ResultNotChecked || !slices.Contains(p.NotChecked, CodePkgLocked) {
		t.Fatalf("%+v", p)
	}
}

// 1: a `.policy` file that could not be judged (a file no package has a digest
// for) adds its own code.
func TestClearPolicyUnjudgedFileBreaksClear(t *testing.T) {
	f := clearFx(t)
	f.write(actionsDir+"/y.policy", policyXML("y.act", "no", "no", "yes"))
	f.own("polkit", actionsDir+"/y.policy", "", false)
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), HelperPrograms())(context.Background())
	if p.Result != ResultNotChecked || !slices.Contains(p.NotChecked, "pkg_no_digest:y.policy") {
		t.Fatalf("%+v", p)
	}
}

// 7: a round that ended (the pass's deadline) is the deadline's part.
func TestClearPolicyEndedRoundBreaksClear(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := clearFx(t).checker().PackagePolicy(stubBase, InputsUnder(""), HelperPrograms())(ctx)
	if p.Result != ResultNotChecked || !slices.Equal(p.NotChecked, []string{CodePolicyDeadline}) {
		t.Fatalf("%+v", p)
	}
}

// The code of a failed condition is added only where nothing else in the part
// says why it is not clear, and the build's always.
func TestClearPolicyCodesDoNotPileUp(t *testing.T) {
	p := clearFx(t).checker().PackagePolicy(withBase(func(p *AdminPolicy) { p.Rules, p.Scan, p.Subgid = rulesFound, UndecidedScan(ScanReasonUnset), "" }), InputsUnder(""), HelperPrograms())(context.Background())
	if !slices.Equal(sortedUnique(p.NotChecked), []string{CodePolicyRules}) {
		t.Fatalf("%v", p.NotChecked)
	}
	p = clearFx(t).checker().PackagePolicy(withBase(func(p *AdminPolicy) { p.Rules, p.Build = rulesFound, "" }), InputsUnder(""), HelperPrograms())(context.Background())
	if !slices.Equal(sortedUnique(p.NotChecked), []string{CodePolicyBuild, CodePolicyRules}) {
		t.Fatalf("%v", p.NotChecked)
	}
}

// The base as production has it (the real digests, rules scan and subgid
// scan over a test root), through the package check: rules that matter to none
// give a clear part, found rules and rules that change while they are scanned
// do not.
func TestClearPolicyRealBase(t *testing.T) {
	run := func(t *testing.T, rule string, afterRead func(rules string)) AdminPolicy {
		fx := newScanFx(t, "alice:100:5\n")
		polk := filepath.Join(fx.dir, "polk")
		rules := filepath.Join(polk, "etc/polkit-1/rules.d")
		if err := os.MkdirAll(rules, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rules, "50-a.rules"), []byte(rule), 0o644); err != nil {
			t.Fatal(err)
		}
		in := InputsUnder(polk)
		in.Root = fx.sc.GroupsRoot
		src := &fileSource{}
		if afterRead != nil {
			src.afterRead = func() { afterRead(rules) }
		}
		base := PolicyBaseScan(in, fx.sc.Subgid, fx.sc.Nsswitch, src, fx.sc)
		withBuild := func(ctx context.Context) AdminPolicy { p := base(ctx); p.Build = testBuild; return p }
		return clearFx(t).checker().PackagePolicy(withBuild, InputsUnder(""), HelperPrograms())(context.Background())
	}
	if p := run(t, plainRule, nil); p.Result != ResultClear || p.Rules != rulesNone || p.Scan.Verdict != ScanClean || len(p.NotChecked) != 0 {
		t.Errorf("none: %+v", p)
	}
	if p := run(t, absenceRule, nil); p.Result != ResultNotChecked || p.Rules != rulesFound || !slices.Contains(p.NotChecked, CodePolicyRules) {
		t.Errorf("found: %+v", p)
	}
	changed := func(rules string) {
		os.WriteFile(filepath.Join(rules, "60-b.rules"), []byte(absenceRule), 0o644)
	}
	if p := run(t, plainRule, changed); p.Result != ResultNotChecked || p.Rules != UndecidedRules(RulesReasonChanged) || !slices.Contains(p.NotChecked, CodePolicyRules) {
		t.Errorf("changed: %+v", p)
	}
}
