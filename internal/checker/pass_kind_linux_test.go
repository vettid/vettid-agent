//go:build linux

package checker

// The pass and one polkit question for each kind of subject (AGENT-LINUX-
// RUNTIME §11.4 "One polkit question for each kind of subject", point 3):
// the scan of polkit's rules is made first, and the asker is told that by
// kind is allowed only where the scan found no rule that can reach the
// process.

import (
	"context"
	"slices"
	"testing"
)

// kindAsker is an Asker that is a KindAsker too: it records what it was told,
// and whether the scan had been made when it was asked.
type kindAsker struct {
	byKind []bool
	plain  int
	onAsk  func()
}

func (k *kindAsker) Ask(context.Context, uint32) Answer {
	k.plain++
	return Answer{Result: ResultClear, Polkit: "124"}
}

func (k *kindAsker) AskKinds(_ context.Context, _ uint32, byKind bool) Answer {
	k.byKind = append(k.byKind, byKind)
	if k.onAsk != nil {
		k.onAsk()
	}
	return Answer{Result: ResultClear, Polkit: "124"}
}

// A rule the scan passes allows by kind; a rule that can reach the process
// (subject.pid), one that reads a per-subject property the grammar refuses
// (subject.session) and one outside the grammar do not, and so every subject
// is asked, as today.
func TestPassTellsTheAskerWhetherByKindIsAllowed(t *testing.T) {
	for name, tc := range map[string]struct {
		rule string
		want bool
	}{
		"a rule the scan passes": {plainRule, true},
		"no rule at all":         {"// only a comment\n", true},
		"subject.pid":            {reachingRule, false},
		"subject.session":        {`polkit.addRule(function(a, subject) { if (subject.session == "1") { return polkit.Result.YES; } });`, false},
		"outside the grammar":    {"var x = 1;\npolkit.addRule(function(a, s) { });\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := reachEnv(t, "50-a.rules", tc.rule)
			k := &kindAsker{}
			e.cfg.Asker = k
			id := e.request()
			Run(e.cfg)
			if !slices.Equal(k.byKind, []bool{tc.want}) || k.plain != 0 {
				t.Errorf("asked %v (plain %d), want by kind %v", k.byKind, k.plain, tc.want)
			}
			if _, ok := e.result(id); !ok {
				t.Error("no result")
			}
		})
	}
}

// The scan of the rules is made before the questions begin (point 3).
func TestPassScansBeforeTheQuestions(t *testing.T) {
	e, src := reachEnv(t, "50-a.rules", plainRule)
	scanned := 0
	src.afterRead = func() { scanned++ }
	k := &kindAsker{}
	seen := -1
	k.onAsk = func() { seen = scanned }
	e.cfg.Asker = k
	e.request()
	Run(e.cfg)
	if seen < 1 {
		t.Errorf("the rules had been read %d times when the questions began", seen)
	}
}

// An asker that is not a KindAsker is asked as before, and the scan's
// answer about the rules is used after a clear answer as before.
func TestPassAskerThatIsNotAKindAsker(t *testing.T) {
	e, _ := reachEnv(t, "50-a.rules", reachingRule)
	calls := 0
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { calls++; return Answer{Result: ResultClear, Polkit: "124"} })
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || calls != 1 || !slices.Equal(r.NotChecked, []string{CodeRuleReachesProcess}) {
		t.Errorf("%d asks: %+v", calls, r)
	}
}
