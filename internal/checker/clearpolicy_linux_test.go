//go:build linux

package checker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/polkitscan"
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
	p.BootID, p.Written = testBootID, 1 // the writer's stamps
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
		{"3 the scan of the rules was not read", func(p *AdminPolicy) { p.Rules = UndecidedRules(RulesReasonUnset) }, CodePolicyRules},
		{"3 what the scan read changed", func(p *AdminPolicy) { p.Rules = UndecidedRules(RulesReasonChanged) }, CodePolicyRules},
		{"3 the scan was canceled", func(p *AdminPolicy) { p.Rules = UndecidedRules(RulesReasonCanceled) }, CodePolicyRules},
		{"3 the scan failed itself", func(p *AdminPolicy) { p.Rules = UndecidedRules("polkitscan:internal") }, CodePolicyRules},
		{"3 the verdict is not set", func(p *AdminPolicy) { p.Rules = AdminRules{} }, CodePolicyRules},
		{"4 a rules file can reach the process", func(p *AdminPolicy) {
			p.NotChecked, p.Detail = []string{CodePolicyRuleReachesProcess}, "/etc/polkit-1/rules.d/50-a.rules:3"
		}, CodePolicyRuleReachesProcess},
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

// 3: each pair of the closed list stands in a clear part as it is recorded:
// none, found (absence_grant, early_return) and undecided for each reason about
// a fully read file's content.
func TestClearPolicyEveryListedPairStands(t *testing.T) {
	pairs := []AdminRules{rulesNone}
	for _, r := range clearFoundReasons {
		pairs = append(pairs, AdminRules{Verdict: RulesFound, Reason: r})
	}
	for _, r := range clearUndecidedReasons {
		pairs = append(pairs, UndecidedRules(r))
	}
	if len(pairs) != 1+2+20 {
		t.Fatalf("%d pairs", len(pairs))
	}
	for _, r := range pairs {
		p := clearFx(t).checker().PackagePolicy(withBase(func(p *AdminPolicy) { p.Rules = r }), InputsUnder(""), HelperPrograms())(context.Background())
		if p.Result != ResultClear || p.Rules != r || len(p.NotChecked) != 0 {
			t.Errorf("%+v: %+v", r, p)
		}
	}
}

// 3: a pair off the list is not clear (policycheck:rules): the reasons about a
// file or folder not read or trusted, the scan itself, a reach-only reason, a
// found with a reason it does not have, and a reason nobody has listed.
func TestClearPolicyPairsOffTheListAreNotClear(t *testing.T) {
	for _, r := range []AdminRules{
		UndecidedRules("polkitscan:untrusted"), UndecidedRules("polkitscan:read"), UndecidedRules("polkitscan:gone"),
		UndecidedRules("polkitscan:symlink"), UndecidedRules("polkitscan:not_regular"), UndecidedRules("polkitscan:too_large"),
		UndecidedRules("polkitscan:too_many"), UndecidedRules("polkitscan:hidden_name"), UndecidedRules("polkitscan:encoding"),
		UndecidedRules("polkitscan:internal"), UndecidedRules("polkitscan:system_unit"), UndecidedRules("polkitscan:brand_new"),
		{Verdict: RulesFound, Reason: "polkitscan:clear"}, {Verdict: RulesFound, Reason: "polkitscan:parse"},
		{Verdict: RulesNone, Reason: "polkitscan:clear"},
	} {
		p := clearFx(t).checker().PackagePolicy(withBase(func(p *AdminPolicy) { p.Rules = r }), InputsUnder(""), HelperPrograms())(context.Background())
		if p.Result != ResultNotChecked || !slices.Equal(p.NotChecked, []string{CodePolicyRules}) {
			t.Errorf("%+v: %+v", r, p)
		}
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
	p := clearFx(t).checker().PackagePolicy(withBase(func(p *AdminPolicy) {
		p.Rules, p.Scan, p.Subgid = UndecidedRules(RulesReasonUnset), UndecidedScan(ScanReasonUnset), ""
	}), InputsUnder(""), HelperPrograms())(context.Background())
	if !slices.Equal(sortedUnique(p.NotChecked), []string{CodePolicyRules}) {
		t.Fatalf("%v", p.NotChecked)
	}
	p = clearFx(t).checker().PackagePolicy(withBase(func(p *AdminPolicy) { p.Rules, p.Build = UndecidedRules(RulesReasonUnset), "" }), InputsUnder(""), HelperPrograms())(context.Background())
	if !slices.Equal(sortedUnique(p.NotChecked), []string{CodePolicyBuild, CodePolicyRules}) {
		t.Fatalf("%v", p.NotChecked)
	}
}

// errSource is a fileSource that gives an error for one file name, as a source
// that sees a file of another kind, owner or size.
type errSource struct {
	fileSource
	name string
	err  error
}

func (s *errSource) OpenDir(dir string) (polkitscan.Folder, error) {
	f, err := s.fileSource.OpenDir(dir)
	if err != nil {
		return nil, err
	}
	return errFolder{f, s}, nil
}

type errFolder struct {
	polkitscan.Folder
	s *errSource
}

func (f errFolder) ReadFile(name string, max int) ([]byte, error) {
	if name == f.s.name {
		return nil, f.s.err
	}
	return f.Folder.ReadFile(name, max)
}

const (
	systemUnitRule = `polkit.addRule(function(a, s) { if (s.system_unit != "a.service") { return polkit.Result.YES; } });`
	noNewPrivsRule = `polkit.addRule(function(a, s) { if (s.no_new_privileges) { return polkit.Result.NO; } });`
)

// The base as production has it (the real digests, the rules scan with its
// reach result and the subgid scan over a test root), through the package
// check.
func realBasePart(t *testing.T, files map[string]string, mkSrc func() polkitscan.Source, afterRead func(rules string)) AdminPolicy {
	t.Helper()
	fx := newScanFx(t, "alice:100:5\n")
	polk := filepath.Join(fx.dir, "polk")
	rules := filepath.Join(polk, "etc/polkit-1/rules.d")
	if err := os.MkdirAll(rules, 0o755); err != nil {
		t.Fatal(err)
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(rules, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	in := InputsUnder(polk)
	in.Root = fx.sc.GroupsRoot
	var src polkitscan.Source = &fileSource{}
	if afterRead != nil {
		src = &fileSource{afterRead: func() { afterRead(rules) }}
	}
	if mkSrc != nil {
		src = mkSrc()
	}
	base := PolicyBaseScan(in, fx.sc.Subgid, fx.sc.Nsswitch, src, fx.sc)
	withBuild := func(ctx context.Context) AdminPolicy { p := base(ctx); p.Build = testBuild; return p }
	return clearFx(t).checker().PackagePolicy(withBuild, InputsUnder(""), HelperPrograms())(context.Background())
}

func TestClearPolicyRealBase(t *testing.T) {
	// rules that matter to none, and rules the scan finds or can't decide, are
	// all clear: the verdict is recorded as it is
	for name, c := range map[string]struct {
		rule string
		want AdminRules
	}{
		"none":      {plainRule, rulesNone},
		"found":     {absenceRule, rulesFound},
		"undecided": {"var x = 1;", UndecidedRules("polkitscan:alias")},
	} {
		p := realBasePart(t, map[string]string{"50-a.rules": c.rule}, nil, nil)
		if p.Result != ResultClear && c.want.Verdict != RulesUndecided {
			t.Errorf("%s: %+v", name, p)
		}
		if c.want.Verdict == RulesUndecided {
			if p.Rules.Verdict != RulesUndecided || !strings.HasPrefix(p.Rules.Reason, "polkitscan:") {
				t.Errorf("%s: %+v", name, p.Rules)
			}
			continue
		}
		if p.Rules != c.want || p.Scan.Verdict != ScanClean || len(p.NotChecked) != 0 {
			t.Errorf("%s: %+v", name, p)
		}
	}
	// rules that change while they are scanned are not a completed scan
	changed := func(rules string) { os.WriteFile(filepath.Join(rules, "60-b.rules"), []byte(absenceRule), 0o644) }
	if p := realBasePart(t, map[string]string{"50-a.rules": plainRule}, nil, changed); p.Result != ResultNotChecked || p.Rules != UndecidedRules(RulesReasonChanged) || !slices.Contains(p.NotChecked, CodePolicyRules) || slices.Contains(p.NotChecked, CodePolicyRuleReachesProcess) {
		t.Errorf("changed: %+v", p)
	}
}

// 4: a rules file that can reach the process is not clear, with the code and
// the first file and line as the detail (the scan with its reach result).
func TestClearPolicyRuleReach(t *testing.T) {
	for name, c := range map[string]struct {
		files  map[string]string
		reach  bool
		detail string
	}{
		"a rule on subject.system_unit":     {map[string]string{"50-a.rules": systemUnitRule}, true, "/etc/polkit-1/rules.d/50-a.rules:1"},
		"a rule on subject.no_new_priv":     {map[string]string{"50-a.rules": noNewPrivsRule}, true, "/etc/polkit-1/rules.d/50-a.rules:1"},
		"a rule that does not reach":        {map[string]string{"50-a.rules": plainRule}, false, ""},
		"the first file in polkit's order":  {map[string]string{"50-a.rules": plainRule, "60-b.rules": systemUnitRule, "70-c.rules": noNewPrivsRule}, true, "/etc/polkit-1/rules.d/60-b.rules:1"},
		"a file with no rule in it (empty)": {map[string]string{"50-a.rules": "// nothing\n"}, false, ""},
	} {
		p := realBasePart(t, c.files, nil, nil)
		if c.reach {
			if p.Result != ResultNotChecked || !slices.Equal(p.NotChecked, []string{CodePolicyRuleReachesProcess}) || !strings.HasSuffix(p.Detail, strings.TrimPrefix(c.detail, "/etc/polkit-1/rules.d/")) {
				t.Errorf("%s: %+v", name, p)
			}
			af := AdminFile{V: 1, Made: 1, Result: ResultNotChecked, Policy: p, Parts: unbuiltParts()}
			if _, err := af.Canon().Marshal(); err != nil {
				t.Errorf("%s: not in the format: %v", name, err)
			}
		} else if p.Result != ResultClear || len(p.NotChecked) != 0 || p.Detail != "" {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

// 4: each reason a file can't be trusted or read is a rule that may reach the
// process: not clear, with the code, and the file as the detail; the verdict
// beside it is the scan's own.
func TestClearPolicyRuleReachFileLevelReasons(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		reason string
	}{
		"untrusted":   {polkitscan.ErrUntrusted, "polkitscan:untrusted"},
		"gone":        {polkitscan.ErrAbsent, "polkitscan:gone"},
		"too large":   {polkitscan.ErrTooLarge, "polkitscan:too_large"},
		"not regular": {polkitscan.ErrNotRegular, "polkitscan:not_regular"},
		"a link":      {polkitscan.ErrSymlink, "polkitscan:symlink"},
		"unreadable":  {errors.New("input/output error"), "polkitscan:read"},
	} {
		p := realBasePart(t, map[string]string{"50-a.rules": plainRule, "60-b.rules": plainRule}, func() polkitscan.Source {
			return &errSource{name: "60-b.rules", err: c.err}
		}, nil)
		if p.Result != ResultNotChecked || p.Rules.Reason != c.reason || !strings.HasSuffix(p.Detail, "/etc/polkit-1/rules.d/60-b.rules") {
			t.Errorf("%s: rules %+v, detail %q, codes %v", name, p.Rules, p.Detail, p.NotChecked)
			continue
		}
		if !slices.Equal(p.NotChecked, []string{CodePolicyRuleReachesProcess}) {
			t.Errorf("%s: %v", name, p.NotChecked)
		}
	}
}

// A part is written clear only with both stamps: a boot id or a time that
// could not be read, or no source of either, gives not checked with
// policycheck:stamp, and the file holds no clear part without them.
func TestWritePolicyClearNeedsTheStamps(t *testing.T) {
	for name, mut := range map[string]func(w *AdminWriter){
		"the boot id fails":   func(w *AdminWriter) { w.Boot = func() (string, error) { return "", errors.New("no boot id") } },
		"the clock fails":     func(w *AdminWriter) { w.BootNow = func() (int64, error) { return 0, errors.New("no clock") } },
		"a time before 0":     func(w *AdminWriter) { w.BootNow = func() (int64, error) { return -1, nil } },
		"a time of 0":         func(w *AdminWriter) { w.BootNow = func() (int64, error) { return 0, nil } },
		"no source of the id": func(w *AdminWriter) { w.Boot = nil },
		"no source of time":   func(w *AdminWriter) { w.BootNow = nil },
	} {
		e := newAdminEnv(t)
		mut(e.w)
		if _, err := e.w.WritePolicy(context.Background(), agreed(clearPolicy(hexD))); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		f := e.read()
		if f.Policy.Result != ResultNotChecked || !slices.Equal(f.Policy.NotChecked, []string{CodePolicyStamp}) || f.Result != ResultNotChecked {
			t.Errorf("%s: %+v", name, f.Policy)
		}
	}
	e := newAdminEnv(t)
	if _, err := e.w.WritePolicy(context.Background(), agreed(clearPolicy(hexD))); err != nil {
		t.Fatal(err)
	}
	if f := e.read(); f.Policy.Result != ResultClear || f.Policy.BootID != testBootID || f.Policy.Written != 5_000_000_000 {
		t.Errorf("with both stamps: %+v", f.Policy)
	}
}

// A not-checked result that names no code is not settled: it is a part the
// format can't hold.
func TestSettledPolicyNeedsACode(t *testing.T) {
	p := NotCheckedPolicy(CodePolicyConfig)
	if _, ok := SettledPolicy(ran(p)); !ok {
		t.Fatal("a not-checked part with a code did not settle")
	}
	p.NotChecked = nil
	if _, ok := SettledPolicy(ran(p)); ok {
		t.Error("a not-checked part with no code settled")
	}
}

// The base's own failures are its fixed codes (§3.2's), with the input's
// label where there is one, and none of them is clear.
func TestPolicyBaseOwnFailureCodes(t *testing.T) {
	root := t.TempDir()
	fx := newScanFx(t, "alice:100:5\n")
	good := InputsUnder(filepath.Join(fx.dir, "polk"))
	os.MkdirAll(filepath.Join(fx.dir, "polk", "etc/polkit-1/rules.d"), 0o755)
	run := func(in Inputs) AdminPolicy {
		p := PolicyBaseScan(in, fx.sc.Subgid, fx.sc.Nsswitch, &fileSource{}, fx.sc)(context.Background())
		return decideClear(p)
	}
	// no clock
	old := policyClock
	t.Cleanup(func() { policyClock = old })
	policyClock = func() (int64, error) { return 0, errors.New("no clock") }
	if p := run(good); !slices.Equal(p.NotChecked, []string{CodeNoClock, CodePolicyBuild}) || p.Result != ResultNotChecked {
		t.Errorf("no clock: %+v", p.NotChecked)
	}
	// slow: every reading of the clock is two seconds later than the last
	var tick int64
	policyClock = func() (int64, error) { tick += 2 * int64(time.Second); return tick, nil }
	if p := run(good); len(p.NotChecked) == 0 || p.NotChecked[0] != CodeSlow+good.Inputs[0].Label || p.Result != ResultNotChecked {
		t.Errorf("slow: %+v", p.NotChecked)
	}
	policyClock = old
	// an input that can't be read: a folder under a file
	if os.Geteuid() == 0 {
		t.Skip("a folder the program can't read is not one for root")
	}
	shut := filepath.Join(root, "shut")
	if err := os.Mkdir(shut, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(shut, 0o700) })
	bad := Inputs{Inputs: []Input{{Label: "etc.rules.d", Path: shut}}}
	if p := run(bad); !slices.Contains(p.NotChecked, CodeNoDigest+"etc.rules.d") || p.Result != ResultNotChecked || p.D != "" {
		t.Errorf("unread: %+v", p)
	}
	// a file it can't digest (subgid, nsswitch): the two codes of the base
	p := PolicyBaseScan(good, root, root, &fileSource{}, fx.sc)(context.Background()) // folders, not files
	if !slices.Contains(p.NotChecked, CodeNoSubgid) || !slices.Contains(p.NotChecked, CodeNoNsswitch) {
		t.Errorf("no subgid or nsswitch: %+v", p.NotChecked)
	}
}

// The production environment records the build it was given and invents none:
// with an empty one the parts that come out are not clear, with
// policycheck:build.
func TestProdPassEnvWithAnEmptyBuild(t *testing.T) {
	env, _ := prodPassEnv("", func(string, ...any) {})
	if env.Build != "" {
		t.Fatalf("a build %q from nothing", env.Build)
	}
	got := env.base(&Pairing{Name: "alpha", Member: 1001})
	_ = got
	p := decideClear(AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked}, D: hexD, M: hexD, Subgid: hexD, Nsswitch: hexD, GroupSrc: hexD,
		Rules: rulesNone, Scan: AdminScan{Verdict: ScanClean}, Build: env.Build})
	if p.Result != ResultNotChecked || !slices.Equal(p.NotChecked, []string{CodePolicyBuild}) {
		t.Errorf("%+v", p)
	}
}
