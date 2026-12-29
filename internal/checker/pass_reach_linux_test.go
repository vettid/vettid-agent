//go:build linux

package checker

// The pass and the rules that reach the process (AGENT-LINUX-RUNTIME §11.4,
// "Rules that reach the process"; AGENT-LINUX-CHECKER §3.2 step 3): a clear
// answer becomes not checked with rule_reaches_process and the first failing
// file and line in the result's detail; an admin answer stays admin.

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const reachingRule = "polkit.addRule(function(action, subject) {\n" +
	"    polkit.spawn([\"/bin/cat\", \"/proc/\" + subject.pid + \"/comm\"]);\n" +
	"});\n"

// reachEnv is a pass with a clean scan of the groups, a clear answer and the
// given rules file, settled.
func reachEnv(t *testing.T, name, rule string) (*env, *fileSource) {
	t.Helper()
	e := newEnv(t)
	e.rule(name, rule)
	e.settle()
	src := &fileSource{mask: true}
	e.cfg.RulesSource = src
	e.cfg.Groups = cleanScan{}
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear, Polkit: "124"} })
	return e, src
}

func (e *env) rulePath(name string) string {
	return filepath.Join(e.polk, "etc", "polkit-1", "rules.d", name)
}

func TestPassReachingRuleMakesAClearAnswerNotChecked(t *testing.T) {
	for name, tc := range map[string]struct {
		file, text string
		line       int
	}{
		"subject.pid":            {"50-a.rules", reachingRule, 2},
		"after a group finding":  {"50-a.rules", absenceRule + "\n" + reachingRule, 3},
		"a replaced Subject":     {"50-a.rules", plainRule + "\nSubject = function() { };\n", 2},
		"outside the grammar":    {"50-a.rules", "var x = 1;\npolkit.addRule(function(a, s) { });\n", 1},
		"a hidden name":          {".50-a.rules", plainRule, 0},
		"a name starting with #": {"#50-a.rules", plainRule, 0},
		"not valid UTF-8":        {"50-a.rules", "// \xc0\x8a\n", 0},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := reachEnv(t, tc.file, tc.text)
			id := e.request()
			Run(e.cfg)
			r, ok := e.result(id)
			want := e.rulePath(tc.file)
			if tc.line > 0 {
				want += ":" + string(rune('0'+tc.line))
			}
			want = strings.ReplaceAll(want, "#", "?") // outside the alphabet
			if len(want) > MaxDetail {                // the path is cut from the left
				want = "..." + want[len(want)-(MaxDetail-3):]
			}
			if !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeRuleReachesProcess}) || r.Detail != want {
				t.Errorf("%+v, want detail %q", r, want)
			}
			if r.Polkit != "124" || r.ManagerPID != 0 || len(r.Reasons) != 0 {
				t.Errorf("%+v", r)
			}
		})
	}
}

// The detail is the safe form of the path and line, cut from the left.
func TestPassReachDetailIsSafeAndShort(t *testing.T) {
	e, _ := reachEnv(t, "50-"+strings.Repeat("long", 20)+".rules", reachingRule)
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || !slices.Equal(r.NotChecked, []string{CodeRuleReachesProcess}) || len(r.Detail) != MaxDetail || !strings.HasSuffix(r.Detail, ".rules:2") || !strings.HasPrefix(r.Detail, "...") ||
		r.Detail != SafeDetail(r.Detail) {
		t.Errorf("%+v", r)
	}
}

// A clean rules file leaves a clear answer clear; no rules at all too.
func TestPassCleanRulesLeaveAClearAnswerClear(t *testing.T) {
	for _, text := range []string{plainRule, absenceRule, earlyRule, "// only a comment\n"} {
		e, _ := reachEnv(t, "50-a.rules", text)
		id := e.request()
		Run(e.cfg)
		if r, ok := e.result(id); !ok || r.Result != ResultClear || len(r.NotChecked) != 0 || r.Detail != "" {
			t.Errorf("%q: %+v", text, r)
		}
	}
	e := newEnv(t)
	e.settle()
	e.cfg.RulesSource = &fileSource{}
	e.cfg.Groups = cleanScan{}
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear} })
	id := e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || r.Result != ResultClear {
		t.Errorf("no rules: %+v", r)
	}
}

// An admin answer stays admin, and a not-checked answer keeps its codes.
func TestPassReachingRuleKeepsAdminAndOtherCodes(t *testing.T) {
	e, _ := reachEnv(t, "50-a.rules", reachingRule)
	e.cfg.Asker = askerFunc2(func(context.Context) Answer {
		return Answer{Result: ResultAdmin, Reasons: []string{ReasonGrant + ":org.example.x"}, Polkit: "124"}
	})
	id := e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || r.Result != ResultAdmin || len(r.NotChecked) != 0 || r.Detail != "" || len(r.Reasons) != 1 {
		t.Errorf("admin: %+v", r)
	}

	e, _ = reachEnv(t, "50-a.rules", reachingRule)
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return notChecked(CodePolkitDown) })
	id = e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodePolkitDown}) || r.Detail != "" {
		t.Errorf("not checked: %+v", r)
	}
}

// A finding of the held-groups scan, which the member can fix, keeps its own
// code and detail beside a rule that reaches the process.
func TestPassGroupsFindingOutranksAReachingRule(t *testing.T) {
	e, _ := reachEnv(t, "50-a.rules", reachingRule)
	e.cfg.Groups = scanDetailFunc(func() (string, string) { return CodeGroupsDiffer, "pid 7 (sleep)" })
	id := e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || !slices.Equal(r.NotChecked, []string{CodeGroupsDiffer}) || r.Detail != "pid 7 (sleep)" {
		t.Errorf("%+v", r)
	}
}

// With the subset scan wired in, the same walk gives both answers. A rule
// that reaches the process is never one the group scan reads as None, so
// the thread that holds fewer groups is refused for its groups first.
func TestPassSubsetPassWithAReachingRule(t *testing.T) {
	e, _, _ := subsetEnv(t, plainRule)
	asker := e.cfg.Asker
	e.rule("60-b.rules", reachingRule)
	e.settle()
	e.cfg.Asker = asker
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || !slices.Equal(r.NotChecked, []string{CodeGroupsDiffer}) {
		t.Errorf("%+v", r)
	}
	// and a clean rules file leaves the subset pass as it was
	e, _, _ = subsetEnv(t, plainRule)
	id = e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || r.Result != ResultClear {
		t.Errorf("%+v", r)
	}
}

// A reaching rule added after the scan, before the second reading of the
// digests: the answers are discarded and the next round refuses.
func TestPassReachingRuleAddedAfterTheScanIsCaught(t *testing.T) {
	e, _ := reachEnv(t, "50-a.rules", plainRule)
	scans, asks := 0, 0
	e.cfg.Groups = scanFunc(func(context.Context, uint32) string {
		if scans++; scans == 1 {
			e.rule("60-b.rules", reachingRule) // after the rules scan, before the second reading
		}
		return ""
	})
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { asks++; return Answer{Result: ResultClear} })
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeRuleReachesProcess}) ||
		!strings.HasSuffix(r.Detail, "/60-b.rules:2") || asks != 2 || scans != 2 {
		t.Errorf("%+v after %d asks and %d scans", r, asks, scans)
	}
}

// With no time left for the scan the answer is late, as before, and not the
// reach refusal.
func TestPassReachWithNoTimeIsLate(t *testing.T) {
	e, src := reachEnv(t, "50-a.rules", reachingRule)
	src.afterRead = func() { e.clock.ns += DefaultBudget }
	id := e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || !slices.Equal(r.NotChecked, []string{CodeLate}) || r.Detail != "" {
		t.Errorf("%+v", r)
	}
}

// Folders other than the four standard ones: the rules can't be judged, and
// no file is blamed, so the result has no detail.
func TestPassReachWithOtherFoldersBlamesNoFile(t *testing.T) {
	e, _ := reachEnv(t, "50-a.rules", plainRule)
	var kept []Input
	dropped := false
	for _, in := range e.cfg.Inputs.Inputs {
		if !dropped && strings.HasSuffix(in.Label, ".rules.d") {
			dropped = true
			continue
		}
		kept = append(kept, in)
	}
	if !dropped {
		t.Fatal("no rules folder among the inputs")
	}
	e.cfg.Inputs.Inputs = kept
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeRuleReachesProcess}) || r.Detail != "" {
		t.Errorf("%+v", r)
	}
}
