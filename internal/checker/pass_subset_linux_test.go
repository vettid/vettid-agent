//go:build linux

package checker

// The pass with the subset rule: the scan of polkit's rules runs
// between the two readings of polkit's inputs, and only None lets a member's
// thread hold fewer groups than the database gives.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/polkitscan"
)

// fileSource reads the folders as they are, whoever owns the files (the
// tests don't run as root), and calls afterRead after each file.
type fileSource struct {
	afterRead func()
	mask      bool // a text that holds no rule is read as a comment (asRules)
}

type fileFolder struct {
	dir string
	s   *fileSource
}

func (s *fileSource) OpenDir(dir string) (polkitscan.Folder, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, polkitscan.ErrAbsent
	}
	return fileFolder{dir, s}, nil
}

func (f fileFolder) Names() ([]string, error) {
	ents, err := os.ReadDir(f.dir)
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out, err
}

func (f fileFolder) ReadFile(name string, max int) ([]byte, error) {
	// As the real source: only a regular file is read, so a FIFO or a
	// device among the rules (a test of the digest's odd entries) never
	// blocks the scan, which every pass now makes before its questions.
	if st, err := os.Stat(filepath.Join(f.dir, name)); err == nil && !st.Mode().IsRegular() {
		return nil, polkitscan.ErrNotRegular
	}
	b, err := os.ReadFile(filepath.Join(f.dir, name))
	if err != nil {
		return nil, errors.Join(polkitscan.ErrAbsent, err)
	}
	if f.s.afterRead != nil {
		f.s.afterRead()
	}
	if f.s.mask {
		b = asRules(b)
	}
	return b, nil
}

// asRules is what the scan reads of a file the tests wrote: a text that holds
// no rule stands for a rules file that only changes the digests, and is read as
// a comment, which the strict grammar passes.
func asRules(b []byte) []byte {
	if bytes.Contains(b, []byte("polkit.")) {
		return b
	}
	return []byte("// " + strings.ReplaceAll(string(b), "\n", " ") + "\n")
}

func (f fileFolder) Check() error { return nil }
func (f fileFolder) Close() error { return nil }

const (
	absenceRule = `polkit.addRule(function(action, subject) { if (!subject.isInGroup("x")) { return polkit.Result.YES; } });`
	earlyRule   = `polkit.addRule(function(a, s) { if (s.isInGroup("x")) return polkit.Result.NOT_HANDLED; return polkit.Result.YES; });`
	plainRule   = `polkit.addRule(function(a, s) { if (s.isInGroup("x")) { return polkit.Result.YES; } });`
)

// subsetEnv is a pass for the fake /proc member (uid 1000) that holds a
// subset of its groups, with a clear answer and the given rules.
func subsetEnv(t *testing.T, rule string) (*env, *fileSource, *int) {
	t.Helper()
	e := newEnv(t)
	e.rule("50-a.rules", rule)
	e.settle()
	f := newFakeProc(t)
	f.proc(10, statusText("a", 1, 1000, 1000, 1000))
	db := func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil }
	e.cfg.Member = func() (uint32, error) { return 1000, nil }
	e.cfg.Groups = &ProcGroups{GroupsRoot: passRoot(f.t), Proc: f.root, DB: db, statOwner: f.statOwner, fstatOwner: f.fstatOwner}
	src := &fileSource{}
	e.cfg.RulesSource = src
	asks := new(int)
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { *asks++; return Answer{Result: ResultClear} })
	return e, src, asks
}

func TestPassSubsetIsClearWhenNoRuleGrantsOnAbsence(t *testing.T) {
	e, _, _ := subsetEnv(t, plainRule)
	id := e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || r.Result != ResultClear {
		t.Errorf("%+v", r)
	}
}

// A list of rules folders short of the four is no None: the folders left out
// are not scanned, so the exact rule stays.
func TestPassSubsetNeedsEveryRulesFolder(t *testing.T) {
	e, _, _ := subsetEnv(t, plainRule)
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
	if r, ok := e.result(id); !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeGroupsDiffer}) {
		t.Errorf("%+v", r)
	}
}

// One rules folder in place of another is no None either: the list must be
// the four folders, each once.
func TestPassSubsetNeedsTheFourDistinctRulesFolders(t *testing.T) {
	e, _, _ := subsetEnv(t, plainRule)
	var first string
	for i, in := range e.cfg.Inputs.Inputs {
		if !strings.HasSuffix(in.Label, ".rules.d") {
			continue
		}
		if first == "" {
			first = in.Path
			continue
		}
		e.cfg.Inputs.Inputs[i].Path = first // a repeat in place of the second
		break
	}
	id := e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeGroupsDiffer}) {
		t.Errorf("%+v", r)
	}
}

// A rule that grants on absence in any of the four folders keeps the exact
// rule, not only one in the first folder.
func TestPassSubsetScansEveryRulesFolder(t *testing.T) {
	for _, base := range []string{"run", "usr/local/share", "usr/share"} {
		t.Run(base, func(t *testing.T) {
			e, _, _ := subsetEnv(t, plainRule)
			p := filepath.Join(e.polk, base, "polkit-1", "rules.d", "60-absence.rules")
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(absenceRule), 0o644); err != nil {
				t.Fatal(err)
			}
			e.settle()
			e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear} })
			id := e.request()
			Run(e.cfg)
			if r, ok := e.result(id); !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeGroupsDiffer}) {
				t.Errorf("%+v", r)
			}
		})
	}
}

func TestPassSubsetIsDifferWhenARuleMightGrantOnAbsence(t *testing.T) {
	for name, rule := range map[string]string{
		"found: the absence of a group":      absenceRule,
		"found: a return after a group test": earlyRule,
		"undecided: not in the grammar":      `var x = 1; polkit.addRule(function(a, s) { while (x) { x = 0; } });`,
	} {
		t.Run(name, func(t *testing.T) {
			if v, _ := polkitscan.ScanFile("50-a.rules", []byte(rule)); (v == polkitscan.Found) != strings.HasPrefix(name, "found") || v == polkitscan.None {
				t.Fatalf("the scan says %s", v)
			}
			e, _, _ := subsetEnv(t, rule)
			var logs []string
			e.cfg.Logf = func(f string, a ...any) { logs = append(logs, f) }
			id := e.request()
			Run(e.cfg)
			r, ok := e.result(id)
			if !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeGroupsDiffer}) {
				t.Errorf("%+v", r)
			}
			if len(logs) < 2 || !strings.Contains(logs[0], "polkit's rules") {
				t.Errorf("the verdict is logged: %v", logs)
			}
		})
	}
}

// With no time left the scan of the rules is Undecided, never None.
func TestPassSubsetWithNoTimeForTheRulesIsNotClear(t *testing.T) {
	e, src, _ := subsetEnv(t, plainRule)
	src.afterRead = func() { e.clock.ns += DefaultBudget }
	id := e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || r.Result != ResultNotChecked || !slices.Equal(r.NotChecked, []string{CodeLate}) {
		t.Errorf("%+v", r)
	}
}

// The scan of the rules is inside the two readings: a rules file that
// changes after it was read makes the pass ask again, and one that never
// settles is "changed", never clear.
func TestPassSubsetRulesChangeAfterTheScanIsNotChecked(t *testing.T) {
	e, src, asks := subsetEnv(t, plainRule)
	n := 0
	src.afterRead = func() {
		if n++; n == 1 {
			e.rule("50-a.rules", plainRule+"\n// changed")
		}
	}
	id := e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || r.Result != ResultClear || *asks != 2 {
		t.Errorf("%+v after %d asks", r, *asks)
	}

	e, src, _ = subsetEnv(t, plainRule)
	n = 0
	src.afterRead = func() {
		n++
		e.rule("50-a.rules", plainRule+"\n//"+strings.Repeat("x", n))
		e.clock.ns += 6e9
	}
	id = e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || !slices.Equal(r.NotChecked, []string{CodeChanged}) {
		t.Errorf("%+v", r)
	}
}

// A scan that has no subset rule (a fake) is run as before; the rules are
// read for the answer on whether a rule can reach the process, and a clean
// file leaves the answer clear.
func TestPassWithAnExactScanReadsTheRulesOnlyForReach(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", plainRule)
	e.settle()
	read := false
	e.cfg.RulesSource = &fileSource{afterRead: func() { read = true }}
	e.cfg.Groups = cleanScan{}
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear} })
	id := e.request()
	Run(e.cfg)
	if r, ok := e.result(id); !ok || r.Result != ResultClear || !read {
		t.Errorf("%+v read=%v", r, read)
	}
}

// The scan of the rules and the digest read the same folders.
func TestRulesFoldersAreTheDigests(t *testing.T) {
	for _, root := range []string{"", "/t"} {
		in := InputsUnder(root)
		if got, want := in.RulesDirs(), polkitscan.DefaultDirs(root); !slices.Equal(got, want) {
			t.Errorf("%v != %v", got, want)
		}
	}
	// and every one of them is an input that the digest lists with content
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	d1, _, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	e.rule("50-a.rules", "B")
	d2, _, _ := Digest(e.cfg.Inputs, e.clock.n, DefaultDigestBound)
	if d1 == d2 {
		t.Error("a rules file's content is not in D")
	}
}
