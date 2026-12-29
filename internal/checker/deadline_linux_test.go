//go:build linux

package checker

// The codes of the policy pass, AgreePolicy and WritePolicy, and that none
// of them lifts a "not checked" (AGENT-LINUX-RUNTIME §11.4).

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPolicyDeadlineConstants(t *testing.T) {
	if PolicyPassDeadline != 10*time.Minute || PolicyNotCheckedWriteTime != 60*time.Second {
		t.Fatal(PolicyPassDeadline, PolicyNotCheckedWriteTime)
	}
}

// Each new code is one the format takes, in the part's not-checked list.
func TestPolicyCodesAreValid(t *testing.T) {
	for _, code := range []string{CodePolicyDeadline, CodePolicyManagerUnbuilt, CodePolicyConfig} {
		if !codeRE.MatchString(code) {
			t.Fatalf("%q is not a code", code)
		}
		e := newAdminEnv(t)
		if _, err := e.w.WritePolicy(context.Background(), NotCheckedAgreed(code)); err != nil {
			t.Fatalf("%s: %v", code, err)
		}
		f := e.read() // parses and validates
		if !slices.Equal(f.Policy.NotChecked, []string{code}) || f.Result != ResultNotChecked {
			t.Fatalf("%s: %+v", code, f)
		}
	}
	if CodePolicyDeadline != "policycheck:deadline" || CodePolicyManagerUnbuilt != "policycheck:manager_unbuilt" || CodePolicyConfig != "policycheck:config" {
		t.Fatal("the codes are spelled as the spec's")
	}
}

func TestAgreePolicy(t *testing.T) {
	a, b := clearPolicy(hexD), clearPolicy(hexD)
	a.Made, b.Made = 5, 9
	if got, ok := AgreePolicy(ran(a), ran(b)); !ok || got.Policy().Result != ResultClear || got.Policy().Made != 9 {
		t.Fatalf("%v %+v", ok, got)
	}
	c := clearPolicy(hexD)
	c.Files = []FileDigest{{Path: "/usr/bin/y", Digest: hexD}}
	g, ok := AgreePolicy(ran(a), ran(c))
	got := g.Policy()
	if ok || got.Result != ResultNotChecked || !slices.Equal(got.NotChecked, []string{CodePolicyChanged}) ||
		got.D != c.D || got.Files[0].Path != "/usr/bin/y" || got.Rules.Reason != RulesReasonChanged || got.Scan.Reason != ScanReasonChanged {
		t.Fatalf("%v %+v", ok, got)
	}
	if !agree(a, b) || agree(a, c) { // the helper RecordPolicy uses is the same comparison
		t.Fatal("agree")
	}
}

func TestWritePolicyWrites(t *testing.T) {
	e := newAdminEnv(t)
	if _, err := e.w.WritePolicy(context.Background(), agreed(clearPolicy(hexD))); err != nil {
		t.Fatal(err)
	}
	f := e.read()
	if f.Policy.Result != ResultClear || f.Policy.Made != 1000 || f.Result != ResultNotChecked { // the other parts are unbuilt
		t.Fatalf("%+v", f)
	}
	// a verdict with no digest is not kept
	p := clearPolicy("")
	p.Result, p.NotChecked = ResultNotChecked, []string{CodeNoDigest + "x"}
	p.Rules = AdminRules{Verdict: RulesNone}
	if _, err := e.w.WritePolicy(context.Background(), agreed(p)); err != nil {
		t.Fatal(err)
	}
	if got := e.read(); got.Policy.Rules.Verdict != RulesUndecided || got.Policy.Rules.Reason != RulesReasonNoDigest {
		t.Fatalf("%+v", got.Policy.Rules)
	}
}

// ---- nothing is lifted

func clearParts() AdminParts {
	var p AdminParts
	for _, n := range p.Named() {
		*n.Part = AdminPart{Result: ResultClear, Made: 1}
	}
	return p
}

// managerUnbuilt is the policy part as the pass leaves it while the member's
// service-manager subject is not built: every digest read, the code the one
// reason.
func managerUnbuilt() AdminPolicy {
	p := clearPolicy(hexD)
	p.Result, p.NotChecked = ResultNotChecked, []string{CodePolicyManagerUnbuilt}
	return p
}

func TestManagerUnbuiltIsNeverClear(t *testing.T) {
	f := AdminFile{V: 1, Made: 1, Parts: clearParts(), Policy: managerUnbuilt()}
	if got := f.Canon().Merge(); got != ResultNotChecked {
		t.Fatalf("every other part clear and the merge is %q", got)
	}
	f.Result = f.Canon().Merge()
	if _, err := f.Marshal(); err != nil {
		t.Fatal(err)
	}
}

// An older admin.json with a clear policy and clear parts does not lift it:
// the part the pass writes is the one that counts.
func TestManagerUnbuiltOverAnOlderClearFile(t *testing.T) {
	e := newAdminEnv(t)
	old := AdminFile{V: 1, Made: 5, Parts: clearParts(), Policy: clearPolicy(hexD)}
	old.Result = old.Canon().Merge()
	if old.Result != ResultClear {
		t.Fatalf("the old file is meant to be clear: %q", old.Result)
	}
	e.put(old)
	if _, err := e.w.WritePolicy(context.Background(), agreed(managerUnbuilt())); err != nil {
		t.Fatal(err)
	}
	got := e.read()
	if got.Result != ResultNotChecked || got.Merge() != ResultNotChecked || got.Policy.Result != ResultNotChecked ||
		!slices.Equal(got.Policy.NotChecked, []string{CodePolicyManagerUnbuilt}) {
		t.Fatalf("%+v", got)
	}
	// the other parts are carried forward as they were
	if got.Parts.Groups.Result != ResultClear || got.Parts.Sudo.Result != ResultClear {
		t.Fatalf("%+v", got.Parts)
	}
}

// A foreign admin.json is not carried forward, so it can't lift anything:
// every part reads "not checked" and so does the whole, even where the
// foreign file says clear throughout.
func TestManagerUnbuiltOverAForeignFile(t *testing.T) {
	clearFile := func() []byte {
		f := AdminFile{V: 1, Made: 5, Parts: clearParts(), Policy: clearPolicy(hexD)}
		f.Result = f.Canon().Merge()
		b, err := f.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := map[string]func(t *testing.T, e *adminEnv){
		"a link": func(t *testing.T, e *adminEnv) {
			target := filepath.Join(e.dir, "elsewhere.json")
			if err := os.WriteFile(target, clearFile(), 0o640); err != nil {
				t.Fatal(err)
			}
			os.Chmod(target, AdminMode)
			if err := os.Symlink(target, e.path()); err != nil {
				t.Fatal(err)
			}
		},
		"a FIFO": func(t *testing.T, e *adminEnv) {
			if err := unix.Mkfifo(e.path(), 0o640); err != nil {
				t.Fatal(err)
			}
		},
		"a wrong group": func(t *testing.T, e *adminEnv) {
			other := -1 // a group of the test's user that is not the writer's
			if gs, err := os.Getgroups(); err == nil {
				for _, g := range gs {
					if g != os.Getegid() {
						other = g
					}
				}
			}
			if os.Geteuid() == 0 {
				other = 4343
			}
			if other < 0 {
				t.Skip("the user has no second group")
			}
			if err := os.WriteFile(e.path(), clearFile(), 0o640); err != nil {
				t.Fatal(err)
			}
			os.Chmod(e.path(), AdminMode)
			if err := os.Chown(e.path(), -1, other); err != nil {
				t.Skip(err)
			}
		},
		"a wrong mode": func(t *testing.T, e *adminEnv) {
			if err := os.WriteFile(e.path(), clearFile(), 0o666); err != nil {
				t.Fatal(err)
			}
			os.Chmod(e.path(), 0o666)
		},
		"a wrong owner": func(t *testing.T, e *adminEnv) {
			if os.Geteuid() != 0 {
				t.Skip("a file of another owner takes root")
			}
			if err := os.WriteFile(e.path(), clearFile(), 0o640); err != nil {
				t.Fatal(err)
			}
			os.Chmod(e.path(), AdminMode)
			os.Chown(e.path(), 65534, os.Getegid())
		},
		"an unknown field": func(t *testing.T, e *adminEnv) {
			var m map[string]any
			if err := json.Unmarshal(clearFile(), &m); err != nil {
				t.Fatal(err)
			}
			m["lifted"] = true
			b, _ := json.Marshal(m)
			if err := os.WriteFile(e.path(), b, 0o640); err != nil {
				t.Fatal(err)
			}
			os.Chmod(e.path(), AdminMode)
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			e := newAdminEnv(t)
			setup(t, e)
			var logs []string
			e.w.Logf = func(c string) { logs = append(logs, c) }
			if _, found, err := e.w.Read(); err != nil || found {
				t.Fatalf("a foreign file is read as found=%v err=%v", found, err)
			}
			if _, err := e.w.WritePolicy(context.Background(), agreed(managerUnbuilt())); err != nil {
				t.Fatal(err)
			}
			got := e.read()
			if got.Result != ResultNotChecked || got.Merge() != ResultNotChecked {
				t.Fatalf("%+v", got)
			}
			for _, n := range got.Parts.Named() {
				if n.Part.Result != ResultNotChecked {
					t.Fatalf("%s is %q: a foreign file's finding was carried forward", n.Name, n.Part.Result)
				}
			}
			if len(logs) == 0 {
				t.Fatal("a foreign file is told")
			}
		})
	}
}

// ran is one run of a check that gives p.
func ran(p AdminPolicy) CheckedPolicy {
	return RunCheck(context.Background(), func(context.Context) AdminPolicy { return p })
}

// agreed is what AgreePolicy makes of two runs that agree.
func agreed(p AdminPolicy) AgreedPolicy {
	g, _ := AgreePolicy(ran(p), ran(p))
	return g
}

// One run handed over twice is not two checks (§11.4): never agreed, never
// clear, whatever the part says. The reverse order and a result no run made
// are no agreement either, and a "not checked" one run is recorded as it is.
func TestAgreePolicySealed(t *testing.T) {
	one := ran(clearPolicy(hexD))
	g, ok := AgreePolicy(one, one)
	if ok || g.Policy().Result != ResultNotChecked || !slices.Equal(g.Policy().NotChecked, []string{CodePolicyChanged}) {
		t.Fatalf("the same run twice: %v %+v", ok, g.Policy())
	}
	a, b := ran(clearPolicy(hexD)), ran(clearPolicy(hexD))
	if _, ok := AgreePolicy(b, a); ok {
		t.Error("a later run first agreed")
	}
	if _, ok := AgreePolicy(CheckedPolicy{}, CheckedPolicy{}); ok {
		t.Error("no run agreed with no run")
	}
	if _, ok := AgreePolicy(a, b); !ok {
		t.Error("two runs did not agree")
	}
	if _, ok := SettledPolicy(one); ok {
		t.Error("a clear result settled without a second run")
	}
	nc := ran(NotCheckedPolicy(CodePolicyConfig))
	if g, ok := SettledPolicy(nc); !ok || g.Policy().NotChecked[0] != CodePolicyConfig {
		t.Errorf("a not-checked result did not settle: %v", ok)
	}
	if _, ok := SettledPolicy(CheckedPolicy{}); ok {
		t.Error("no run settled")
	}
}

// A package round whose context ended (or that was made after it ended) is the
// deadline's result and holds nothing, whatever it read: not pkg_canceled, and
// not the codes of what it found.
func TestPkgRoundEndedIsTheDeadline(t *testing.T) {
	base := func() AdminPolicy {
		p := clearPolicy(hexD)
		p.Result, p.NotChecked = ResultNotChecked, []string{CodePolicyCheck}
		return p
	}
	for name, r := range map[string]*PkgRound{
		"ended with the context's error": {c: &PkgChecker{}, err: context.Canceled, ended: true},
		"ended with files read":          {c: &PkgChecker{}, files: []PkgFile{{PkgInput: PkgInput{Path: "/usr/bin/x"}, Status: PkgUnowned}}, ended: true},
	} {
		got := r.Apply(context.Background(), base())
		if !slices.Equal(got.NotChecked, []string{CodePolicyDeadline}) || got.D != "" || len(got.Files) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
		if r.Whole() {
			t.Errorf("%s: a round that ended is no whole-check failure", name)
		}
	}
	// a live round, applied after the pass's context ended
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := (&PkgRound{c: &PkgChecker{}}).Apply(ctx, base()); !slices.Equal(got.NotChecked, []string{CodePolicyDeadline}) {
		t.Errorf("%+v", got)
	}
}
