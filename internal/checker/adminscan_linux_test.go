//go:build linux

package checker

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The policy part with the subgid scan: the verdict is the part's "subgid_scan"
// under the digests it was made with, and its codes join the not-checked ones.
func TestPolicyBaseScanVerdicts(t *testing.T) {
	setup := func(t *testing.T, subgid string) (*scanFx, func() AdminPolicy) {
		fx := newScanFx(t, subgid)
		polk := filepath.Join(fx.dir, "polk")
		os.MkdirAll(filepath.Join(polk, "etc/polkit-1/rules.d"), 0o755)
		in := InputsUnder(polk)
		in.Root = fx.sc.GroupsRoot // the sources the scan reads
		return fx, func() AdminPolicy {
			return PolicyBaseScan(in, fx.sc.Subgid, fx.sc.Nsswitch, &fileSource{}, fx.sc)(context.Background())
		}
	}
	t.Run("clean", func(t *testing.T) {
		fx, run := setup(t, "alice:100:5\n")
		p := run()
		if p.Scan != (AdminScan{Verdict: ScanClean, Ranges: "100:5"}) || len(p.NotChecked) != 0 || p.Result != ResultNotChecked { // open: Apply decides
			t.Fatalf("%+v", p)
		}
		a, b := fx.digests()
		if p.Subgid != a || p.Nsswitch != b {
			t.Fatal("the digests are not those the scan was made under")
		}
		if _, err := (AdminFile{V: 1, Made: 1, Result: ResultNotChecked, Policy: decideClear(p), Parts: unbuiltParts()}).Marshal(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("overlap", func(t *testing.T) {
		fx, run := setup(t, "alice:100:5\n")
		fx.resolved[103] = "Dom-Users"
		p := run()
		if p.Scan.Verdict != ScanOverlap || !slicesHas(p.NotChecked, "subgid_overlap:dom-users") {
			t.Fatalf("%+v", p)
		}
		if _, err := (AdminFile{V: 1, Made: 1, Result: ResultNotChecked, Policy: p, Parts: unbuiltParts()}).Marshal(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("an overlap with a group name no code can hold", func(t *testing.T) {
		fx, run := setup(t, "alice:100:5\n")
		fx.resolved[103] = "A Group With Spaces!"
		if p := run(); !slicesHas(p.NotChecked, "subgid_overlap:other") {
			t.Fatalf("%+v", p.NotChecked)
		}
	})
	t.Run("undecided", func(t *testing.T) {
		fx, run := setup(t, "alice:100:5\n")
		fx.override = func(context.Context, int, []string) ([]byte, int, error) { return nil, 1, nil }
		p := run()
		if p.Scan != UndecidedScan(ScanReasonGetent) || !slicesHas(p.NotChecked, "subgid_getent") {
			t.Fatalf("%+v", p)
		}
	})
	t.Run("a bad line", func(t *testing.T) {
		_, run := setup(t, "alice:0100:5\n")
		p := run()
		if p.Scan != UndecidedScan(ScanReasonSyntax) || !slicesHas(p.NotChecked, "subgid_syntax") {
			t.Fatalf("%+v", p)
		}
	})
	t.Run("a digest that could not be made", func(t *testing.T) {
		fx, run := setup(t, "alice:100:5\n")
		os.Remove(fx.path("nsswitch.conf"))
		os.Mkdir(fx.path("nsswitch.conf"), 0o755)
		p := run()
		if p.Scan != UndecidedScan(ScanReasonNoDigest) || !slicesHas(p.NotChecked, CodeNoNsswitch) || slicesHas(p.NotChecked, "subgid_no_digest") || len(fx.calls) != 0 {
			t.Fatalf("%+v", p)
		}
	})
	t.Run("no scanner", func(t *testing.T) {
		fx := newScanFx(t, "alice:100:5\n")
		in := InputsUnder(filepath.Join(fx.dir, "polk"))
		p := PolicyBaseScan(in, fx.sc.Subgid, fx.sc.Nsswitch, &fileSource{}, nil)(context.Background())
		if p.Scan != UndecidedScan(ScanReasonUnset) || len(p.NotChecked) != 0 {
			t.Fatalf("%+v", p)
		}
	})
}

func unbuiltParts() AdminParts {
	var p AdminParts
	for _, n := range p.Named() {
		*n.Part = UnbuiltPart(n.Name, 1)
	}
	return p
}

// The oneshot's two checks share one scan, and what is written is the scan's
// verdict with the digests it was read under.
func TestRecordPolicyScansOnce(t *testing.T) {
	e := newAdminEnv(t)
	fx := newScanFx(t, "alice:100:5\n")
	fx.resolved[101] = "grp"
	in := InputsUnder(filepath.Join(fx.dir, "polk"))
	in.Root = fx.sc.GroupsRoot
	check := PolicyBaseScan(in, fx.sc.Subgid, fx.sc.Nsswitch, &fileSource{}, fx.sc)
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	if len(fx.calls) != 1 {
		t.Fatalf("%d getent calls for two checks", len(fx.calls))
	}
	f := e.read()
	a, b := fx.digests()
	if f.Policy.Scan.Verdict != ScanOverlap || f.Policy.Subgid != a || f.Policy.Nsswitch != b || !slicesHas(f.Policy.NotChecked, "subgid_overlap:grp") {
		t.Fatalf("%+v", f.Policy)
	}
}

// A file that changes between the two checks leaves the scan undecided (the
// oneshot's two checks no longer agree).
func TestRecordPolicyScanFileChangesBetweenChecks(t *testing.T) {
	e := newAdminEnv(t)
	fx := newScanFx(t, "alice:100:5\n")
	in := InputsUnder(filepath.Join(fx.dir, "polk"))
	in.Root = fx.sc.GroupsRoot
	check := PolicyBaseScan(in, fx.sc.Subgid, fx.sc.Nsswitch, &fileSource{}, fx.sc)
	e.w.Wait = func(context.Context, time.Duration) error {
		fx.write("subgid", "alice:100:5\nalice:900:5\n")
		return nil
	}
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	f := e.read()
	if f.Policy.Scan != UndecidedScan(ScanReasonChanged) || !slicesHas(f.Policy.NotChecked, CodePolicyChanged) {
		t.Fatalf("%+v", f.Policy)
	}
}

// The writer never records a verdict without the digests, and an
// unrecordable policy says so in the scan too.
func TestRecordPolicyScanNeedsDigests(t *testing.T) {
	clean := AdminScan{Verdict: ScanClean}
	for name, mod := range map[string]func(*AdminPolicy){
		"no subgid digest":   func(p *AdminPolicy) { p.Subgid = "" },
		"no nsswitch digest": func(p *AdminPolicy) { p.Nsswitch = "" },
	} {
		e := newAdminEnv(t)
		p := clearPolicy(hexD)
		p.Scan = clean
		mod(&p)
		p.Result, p.NotChecked = ResultNotChecked, []string{"checker:no_digest"}
		check, _ := checks(p, p)
		if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
			t.Fatal(name, err)
		}
		if f := e.read(); f.Policy.Scan != UndecidedScan(ScanReasonNoDigest) {
			t.Errorf("%s: %+v", name, f.Policy.Scan)
		}
	}
	// Two checks that gave different verdicts agree on nothing.
	for _, c := range []struct{ a, b AdminScan }{
		{clean, AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}},
		{AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}, clean},
		{clean, UndecidedScan(ScanReasonGetent)},
	} {
		e := newAdminEnv(t)
		p, q := clearPolicy(hexD), clearPolicy(hexD)
		p.Scan, q.Scan = c.a, c.b
		check, _ := checks(p, q)
		if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
			t.Fatal(err)
		}
		if f := e.read(); f.Policy.Scan != UndecidedScan(ScanReasonChanged) || f.Policy.Result == ResultClear {
			t.Errorf("%+v", f.Policy)
		}
	}
	// The same verdict twice stands with its digests.
	e := newAdminEnv(t)
	p := clearPolicy(hexD)
	check, _ := checks(p, p)
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	if f := e.read(); f.Policy.Scan != clean || f.Policy.Subgid != hexD {
		t.Errorf("%+v", f.Policy)
	}
}

// An admin.json from before "subgid_scan" is refused once: logged, replaced,
// and the other parts read "not checked" (intended; nothing reads the file in
// production yet).
func TestRecordPolicyReplacesAnOlderFile(t *testing.T) {
	e := newAdminEnv(t)
	e.w.Logf = e.log
	f := sampleAdmin()
	f.Policy.Scan = AdminScan{Verdict: ScanClean}
	b := mustMarshal(t, f)
	old := strings.Replace(string(b), `,"subgid_scan":{"verdict":"clean","reason":"","ranges":""}`, ``, 1)
	if old == string(b) {
		t.Fatal("no change")
	}
	if err := os.WriteFile(e.path(), []byte(old), 0o640); err != nil {
		t.Fatal(err)
	}
	os.Chmod(e.path(), AdminMode)
	check, _ := checks(clearPolicy(hexD), clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	got := e.read()
	if got.Parts.Sudo.Result != ResultNotChecked || got.Policy.Scan.Verdict != ScanClean {
		t.Fatalf("%+v", got)
	}
	n := 0
	for _, ev := range e.events {
		if ev == LogFileFormat {
			n++
		}
	}
	if n != 1 {
		t.Errorf("logged %d times: %v", n, e.events)
	}
}

// An admin.json from before "build" is refused once too: logged, replaced.
func TestRecordPolicyReplacesAFileWithoutABuild(t *testing.T) {
	e := newAdminEnv(t)
	e.w.Logf = e.log
	f := sampleAdmin()
	b := mustMarshal(t, f)
	old := strings.Replace(string(b), `"build":"`+f.Policy.Build+`",`, ``, 1)
	if old == string(b) || strings.Contains(old, `"build"`) {
		t.Fatalf("no change: %q", f.Policy.Build)
	}
	if _, err := ParseAdmin([]byte(old)); err == nil {
		t.Fatal("a file without the build field is read")
	}
	if err := os.WriteFile(e.path(), []byte(old), 0o640); err != nil {
		t.Fatal(err)
	}
	os.Chmod(e.path(), AdminMode)
	check, _ := checks(clearPolicy(hexD), clearPolicy(hexD))
	if _, err := e.w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	got := e.read()
	if got.Policy.Build != testBuild || got.Parts.Sudo.Result != ResultNotChecked {
		t.Fatalf("%+v", got)
	}
	n := 0
	for _, ev := range e.events {
		if ev == LogFileFormat {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the refusal was logged %d times", n)
	}
}

// The build of the two rounds is compared: a build that changed between them
// is a change (external:policy_changed), not a clear.
func TestAgreePolicyComparesTheBuild(t *testing.T) {
	a, b := clearPolicy(hexD), clearPolicy(hexD)
	b.Build = "test-build/1"
	if agree(a, b) {
		t.Fatal("two builds agreed")
	}
	g, ok := AgreePolicy(ran(a), ran(b))
	if ok || g.Policy().Result != ResultNotChecked || !slices.Equal(g.Policy().NotChecked, []string{CodePolicyChanged}) {
		t.Fatalf("%v %+v", ok, g.Policy())
	}
	if c := clearPolicy(hexD); !agree(a, c) {
		t.Fatal("the same build did not agree")
	}
}
