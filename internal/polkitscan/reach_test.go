package polkitscan

import (
	"fmt"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// The five reasons that are about groups alone (AGENT-LINUX-RUNTIME §11.4,
// "Rules that reach the process").
var groupOnly = map[Reason]bool{
	ReasonNegGroup: true, ReasonNonYesGroup: true, ReasonAdminGroup: true,
	ReasonAbsence: true, ReasonEarlyReturn: true,
}

func reachOf(t *testing.T, name, src string) ReachResult {
	t.Helper()
	m := newMem().put(etc, name, src)
	_, _, rr := ScanRulesBoth(m, DefaultDirs(""))
	return rr
}

// forms that tell two processes, or two moments, apart: each is a statement
// of a rule function (inside is true) or of the top level of the file.
var reachForms = []struct {
	name, text string
	inside     bool
}{
	{"subject.pid in a test", `if (subject.pid == 1) return polkit.Result.YES;`, true},
	{"subject.pid in a spawn", `polkit.spawn(["/bin/cat", "/proc/" + subject.pid + "/comm"]);`, true},
	{"spawn with the user and the pid", `polkit.spawn(["/bin/echo", subject.user, subject.pid]);`, true},
	{"subject passed whole", `polkit.spawn(["/bin/echo", subject]);`, true},
	{"subject printed", `polkit.log(subject);`, true},
	{"subject looped over", `for (var k in subject) { }`, true},
	{"subject stored", `var s = subject;`, true},
	{"computed key", `var v = subject["pid"];`, true},
	{"computed key from a variable", `if (subject[key] == 1) return polkit.Result.YES;`, true},
	{"arguments[1]", `if (arguments[1].pid == 1) return polkit.Result.YES;`, true},
	{"eval of a built string", `eval("subject." + "pid");`, true},
	{"a counter in the rule", `n++;`, true},
	{"the clock", `if (Date.now() > 1) return polkit.Result.YES;`, true},
	{"chance", `if (Math.random() > 0.5) return polkit.Result.YES;`, true},
	{"a named handler", `polkit.addRule(handler);`, false},
	{"a named function", `polkit.addRule(function handler(action, subject) { return; });`, false},
	{"a replaced _runRules", `polkit._runRules = function() { };`, false},
	{"a replaced Subject", `Subject = function() { };`, false},
	{"a prototype setter", `Object.prototype.user = "x";`, false},
	{"a method on a prototype", `Object.setPrototypeOf(subject, null);`, false},
	{"a counter between calls", `var count = 0;`, false},
	{"a counter incremented", `count = count + 1;`, false},
	{"eval at the top", `eval("polkit.addRule(function(a, s) { })");`, false},
}

// A group finding of each kind, as a rule of its own before the form (a
// file's earlier rule), and as the first statements of the same rule.
var groupFindings = []struct {
	name   string
	admin  bool
	body   string
	v      Verdict
	reason Reason
}{
	{"absence_grant", false, `if (!subject.isInGroup("g")) return polkit.Result.YES;`, Found, ReasonAbsence},
	{"neg_group", false, `if (!subject.isInGroup("g")) return polkit.Result.NO;`, Undecided, ReasonNegGroup},
	{"nonyes_group", false, `if (subject.isInGroup("g")) return polkit.Result.NO;`, Undecided, ReasonNonYesGroup},
	{"early_return", false, "if (subject.isInGroup(\"g\")) return polkit.Result.NO;\nreturn polkit.Result.YES;", Found, ReasonEarlyReturn},
	{"admin_group", true, `if (subject.isInGroup("g")) return null;`, Undecided, ReasonAdminGroup},
}

func wrap(admin bool, body string) string {
	if admin {
		return "polkit.addAdminRule(function(action, subject) {\n" + body + "\n});\n"
	}
	return "polkit.addRule(function(action, subject) {\n" + body + "\n});\n"
}

// Every form refuses, in an addRule and in an addAdminRule, alone and after
// a group finding of each kind (in an earlier rule and in the same rule),
// and never with a group reason.
func TestReachForms(t *testing.T) {
	for _, f := range reachForms {
		for _, admin := range []bool{false, true} {
			if !f.inside && admin {
				continue
			}
			build := func(prefixRule, prefixStmt string) string {
				body := prefixStmt + f.text
				if f.inside {
					return prefixRule + wrap(admin, body)
				}
				return prefixRule + wrap(admin, prefixStmt+"return;") + f.text + "\n"
			}
			name := fmt.Sprintf("%s admin=%v", f.name, admin)
			t.Run(name, func(t *testing.T) {
				rr := reachOf(t, "10-a.rules", build("", ""))
				if rr.OK || groupOnly[rr.Reason] || rr.Reason == "" || rr.Path != etc+"/10-a.rules" || rr.Line < 1 {
					t.Fatalf("alone: %+v", rr)
				}
				for _, g := range groupFindings {
					for _, same := range []bool{false, true} {
						var src string
						if same {
							if g.admin != admin {
								continue
							}
							src = build("", g.body+"\n")
						} else {
							src = build(wrap(g.admin, g.body), "")
						}
						m := newMem().put(etc, "10-a.rules", src)
						gv, gr, rr := ScanRulesBoth(m, DefaultDirs(""))
						if rr.OK || groupOnly[rr.Reason] || rr.Path != etc+"/10-a.rules" || rr.Line < 1 {
							t.Errorf("after %s (same rule %v): %+v", g.name, same, rr)
						}
						// the group verdict is what ScanRules gives alone
						wv, wr := ScanRules(m, DefaultDirs(""))
						if gv != wv || gr != wr {
							t.Errorf("after %s: both %s, alone %s", g.name, Describe(gv, gr), Describe(wv, wr))
						}
					}
				}
			})
		}
	}
}

// A group finding alone doesn't refuse; the group verdict is unchanged.
func TestReachGroupReasonsAlone(t *testing.T) {
	for _, g := range groupFindings {
		t.Run(g.name, func(t *testing.T) {
			src := wrap(g.admin, g.body)
			m := newMem().put(etc, "10-a.rules", src)
			gv, gr, rr := ScanRulesBoth(m, DefaultDirs(""))
			if gv != g.v || gr != g.reason {
				t.Errorf("group: %s", Describe(gv, gr))
			}
			if !rr.OK || rr.Path != "" || rr.Line != 0 {
				t.Errorf("reach: %+v", rr)
			}
			// all five in one file, in a mix of rules, and clean rules after them
			var all strings.Builder
			for _, h := range groupFindings {
				all.WriteString(wrap(h.admin, h.body))
			}
			all.WriteString(wrap(false, `if (subject.user == "x" && subject.local) return polkit.Result.YES;`))
			if rr := reachOf(t, "10-a.rules", all.String()); !rr.OK {
				t.Errorf("all five: %+v", rr)
			}
		})
	}
	// group_name refuses, in a group test and in a user test
	for _, body := range []string{
		`if (subject.isInGroup(g)) return polkit.Result.YES;`,
		`if (subject.user == eval("x")) return polkit.Result.YES;`,
		`if (subject.isInGroup(1)) return polkit.Result.YES;`,
	} {
		rr := reachOf(t, "10-a.rules", wrap(false, body))
		if rr.OK || rr.Reason != ReasonGroupName || rr.Line != 2 {
			t.Errorf("%s: %+v", body, rr)
		}
	}
}

// The failure is in a later rule than a group finding that hid it before:
// an absence grant followed by a spawn on the pid answers Found for the
// groups and refuses for reaching the process.
func TestReachNotHiddenByFound(t *testing.T) {
	src := wrap(false, `if (!subject.isInGroup("g")) return polkit.Result.YES;`) +
		wrap(false, `polkit.spawn(["/bin/cat", "/proc/" + subject.pid + "/comm"]);`)
	m := newMem().put(etc, "10-a.rules", src)
	gv, gr, rr := ScanRulesBoth(m, DefaultDirs(""))
	if gv != Found || gr != ReasonAbsence {
		t.Errorf("group: %s", Describe(gv, gr))
	}
	if rr.OK || groupOnly[rr.Reason] || rr.Line != 5 {
		t.Errorf("reach: %+v", rr)
	}
}

func TestReachHiddenName(t *testing.T) {
	clean := wrap(false, `if (subject.user == "x") return polkit.Result.YES;`)
	for _, n := range []string{".a.rules", "#a.rules", ".rules", "#.rules"} {
		gv, gr, rr := ScanRulesBoth(newMem().put(usr, n, clean), DefaultDirs(""))
		if rr.OK || rr.Reason != ReasonHiddenName || rr.Path != usr+"/"+n || rr.Line != 0 {
			t.Errorf("%s: %+v", n, rr)
		}
		if gv != Undecided || gr != ReasonHiddenName {
			t.Errorf("%s group: %s", n, Describe(gv, gr))
		}
	}
	// not a rules name: polkit doesn't load it, nothing refuses
	for _, n := range []string{".a.rules.bak", "#a", "a.rules~"} {
		gv, _, rr := ScanRulesBoth(newMem().put(usr, n, "`"), DefaultDirs(""))
		if !rr.OK || gv != None {
			t.Errorf("%s: %+v %s", n, rr, gv)
		}
	}
	// a name with the dot inside is an ordinary name
	if rr := reachOf(t, "a.b.rules", clean); !rr.OK {
		t.Errorf("%+v", rr)
	}
	// and a hidden name refuses even for the own file and a listed one
	own, _ := admincheck.RenderRulesFile(nil)
	if ok, r, _ := ReachFile(".40-vettid-agent.rules", []byte(own)); ok || r != ReasonHiddenName {
		t.Errorf("own: %v %s", ok, r)
	}
	b := stockText(t, "fedora-45/upower/org.freedesktop.upower.rules")
	if ok, r, _ := ReachFile("#x.rules", b); ok || r != ReasonHiddenName {
		t.Errorf("listed: %v %s", ok, r)
	}
}

// A file is passed if it is our own, listed for reach, or parses to its end.
func TestReachListedProperties(t *testing.T) {
	own, _ := admincheck.RenderRulesFile([]admincheck.RulesEntry{{Member: "vettid-a", Pairing: "p1"}})
	if rr := reachOf(t, "40-vettid-agent.rules", own); !rr.OK {
		t.Errorf("own: %+v", rr)
	}
	// own file edited: no longer exact, the grammar decides (a regular expression)
	if rr := reachOf(t, "40-vettid-agent.rules", own+" "); rr.OK || rr.Path == "" {
		t.Errorf("edited own file: %+v", rr)
	}
	for _, e := range Listed {
		rel := e.Name + "/" + e.Path[strings.LastIndex(e.Path, "/")+1:]
		b := stockText(t, rel)
		if rr := reachOf(t, "x.rules", string(b)); !rr.OK {
			t.Errorf("%s: %+v", e.Name, rr)
		}
		// one changed byte: no longer listed, and outside the grammar
		for _, edit := range [][]byte{append(append([]byte{}, b...), ' '), append([]byte{'/', '/', '\n'}, b...)} {
			rr := reachOf(t, "x.rules", string(edit))
			if rr.OK || rr.Path != etc+"/x.rules" || rr.Reason == "" {
				t.Errorf("%s edited: %+v", e.Name, rr)
			}
		}
		// the same for the property the entry doesn't have: what the group
		// scan says without the table
		gv, gr := ScanRules(newMem().put(etc, "x.rules", string(b)), DefaultDirs(""))
		if e.Vouches(PropAbsence) != (gv == None) {
			t.Errorf("%s group scan: %s", e.Name, Describe(gv, gr))
		}
	}
	// a table without the entry: reach refuses where the grammar can't read it
	withoutList(t, func() {
		b := stockText(t, "fedora-45/upower/org.freedesktop.upower.rules")
		if rr := reachOf(t, "x.rules", string(b)); rr.OK {
			t.Errorf("unlisted: %+v", rr)
		}
	})
	// a table entry for the other property only doesn't pass
	saved := Listed
	defer func() { Listed = saved }()
	Listed = append([]ListedEntry(nil), saved...)
	for i := range Listed {
		Listed[i].Props = PropAbsence
	}
	b := stockText(t, "fedora-45/upower/org.freedesktop.upower.rules")
	if rr := reachOf(t, "x.rules", string(b)); rr.OK {
		t.Errorf("absence-only entry passed reach: %+v", rr)
	}
}

// The first failing file is the first in polkit's order, and the line is the
// line of the failure, counting LF.
func TestReachOrderAndLine(t *testing.T) {
	good := wrap(false, `if (subject.user == "x") return polkit.Result.YES;`)
	bad := "\n\n" + wrap(false, `var s = subject;`) // the failure is on line 4
	m := newMem().
		put(etc, "50-b.rules", bad).
		put(usr, "20-a.rules", bad+"x").
		put(etc, "10-ok.rules", good).
		put("/run/polkit-1/rules.d", "20-a.rules", bad)
	_, _, rr := ScanRulesBoth(m, DefaultDirs(""))
	// by name first (20-a before 50-b), then by path (/run before /usr)
	if rr.OK || rr.Path != "/run/polkit-1/rules.d/20-a.rules" || rr.Line != 4 || rr.Reason != ReasonAlias {
		t.Errorf("%+v", rr)
	}
	// the line counts LF only: CR, U+2028 and a block comment's LFs
	for _, tc := range []struct {
		src  string
		line int
	}{
		{"polkit.addRule(function(a, s) {\nvar x = 1;\n});", 2},
		{"/* one\ntwo\nthree */\npolkit.addRule(function(a, s) {\nvar x;\n});", 5},
		{"\r\r\rpolkit.addRule(function(a, s) { var x; });", 1},
		{"// a\u2028\npolkit.addRule(function(a, s) { var x; });", 2},
		{"polkit.addRule(function(a, s) {\n\n\n  s.pid;\n});", 4},
		// the tokenizer's failures: a template, an unterminated string, a regular expression
		{"\n\npolkit.addRule(function(a, s) { `x` });", 3},
		{"\n\n\npolkit.addRule(function(a, s) { if (a.id == 'x", 4},
		{"\n// c\n\nvar r = /x/;", 4},
		// a failure at the end of the file (a rule not closed) is on the last token's line
		{"polkit.addRule(function(a, s) {\n if (s.local) return;\n", 2},
	} {
		rr := reachOf(t, "10-a.rules", tc.src)
		if rr.OK || rr.Line != tc.line {
			t.Errorf("%q: %+v, want line %d", tc.src, rr, tc.line)
		}
	}
}

// File-level and folder-level refusals carry the path and no line, and the
// group scan's answer is the one it always gave.
func TestReachFileLevel(t *testing.T) {
	for name, tc := range map[string]struct {
		m    *memSource
		want Reason
		path string
	}{
		"read":        {newMem().putErr(etc, "a.rules", errTest), ReasonRead, etc + "/a.rules"},
		"untrusted":   {newMem().putErr(etc, "a.rules", ErrUntrusted), ReasonUntrusted, etc + "/a.rules"},
		"symlink":     {newMem().putErr(usr, "a.rules", ErrSymlink), ReasonSymlink, usr + "/a.rules"},
		"too large":   {newMem().putErr(etc, "a.rules", ErrTooLarge), ReasonTooLarge, etc + "/a.rules"},
		"not regular": {newMem().putErr(etc, "a.rules", ErrNotRegular), ReasonNotRegular, etc + "/a.rules"},
		"gone":        {newMem().putErr(etc, "a.rules", ErrAbsent), ReasonGone, etc + "/a.rules"},
		"encoding":    {newMem().put(etc, "a.rules", "// \xc0\x8a\npolkit.addRule(function(a, s) { });"), ReasonEncoding, etc + "/a.rules"},
		"folder link": {func() *memSource { m := newMem().put(etc, "a.rules", ""); m.dirErr[etc] = ErrSymlink; return m }(), ReasonSymlink, etc},
		"folder read": {func() *memSource { m := newMem().put(etc, "a.rules", ""); m.dirErr[etc] = errTest; return m }(), ReasonRead, etc},
		"folder swapped": {func() *memSource {
			m := newMem().put(etc, "a.rules", "")
			m.checkErr[etc] = ErrSymlink
			return m
		}(), ReasonSymlink, etc},
	} {
		t.Run(name, func(t *testing.T) {
			gv, gr, rr := ScanRulesBoth(tc.m, DefaultDirs(""))
			wv, wr := ScanRules(tc.m, DefaultDirs(""))
			if gv != wv || gr != wr || gv != Undecided {
				t.Errorf("group: %s, alone %s", Describe(gv, gr), Describe(wv, wr))
			}
			if rr.OK || rr.Reason != tc.want || rr.Path != tc.path || rr.Line != 0 {
				t.Errorf("reach: %+v", rr)
			}
		})
	}
	// too large as a whole, and too many files
	big := newMem()
	chunk := "// " + strings.Repeat("x", 200<<10) + "\n"
	for i := 0; i < 50; i++ {
		big.put(etc, fmt.Sprintf("%02d.rules", i), chunk)
	}
	if _, _, rr := ScanRulesBoth(big, DefaultDirs("")); rr.OK || rr.Reason != ReasonTooLarge || rr.Line != 0 {
		t.Errorf("total: %+v", rr)
	}
	many := newMem()
	for i := 0; i <= MaxFiles; i++ {
		many.put(etc, fmt.Sprintf("%05d.rules", i), "")
	}
	if _, _, rr := ScanRulesBoth(many, DefaultDirs("")); rr.OK || rr.Reason != ReasonTooMany || rr.Path != etc {
		t.Errorf("many: %+v", rr)
	}
	// an earlier file's failure beats a folder's
	m := newMem().put(usr, "z.rules", "x").put(etc, "a.rules", "")
	m.checkErr[etc] = ErrSymlink
	if _, _, rr := ScanRulesBoth(m, DefaultDirs("")); rr.Path != usr+"/z.rules" {
		t.Errorf("order: %+v", rr)
	}
	// nothing at all, and clean files
	if _, _, rr := ScanRulesBoth(newMem(), DefaultDirs("")); !rr.OK {
		t.Errorf("empty: %+v", rr)
	}
}

// A folder that is gone, or can't be read, after its files were read, and a
// folder with too many names, refuse with the folder's path and no line.
func TestReachFolderLevelRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want Reason
	}{"gone": {ErrAbsent, ReasonGone}, "unreadable": {errTest, ReasonRead}, "a link": {ErrSymlink, ReasonSymlink}} {
		t.Run(name, func(t *testing.T) {
			m := newMem().put(etc, "a.rules", "// ok\n")
			m.checkErr[etc] = tc.err
			gv, gr, rr := ScanRulesBoth(m, DefaultDirs(""))
			if gv != Undecided || gr != tc.want {
				t.Errorf("group: %s", Describe(gv, gr))
			}
			if rr.OK || rr.Reason != tc.want || rr.Path != etc || rr.Line != 0 {
				t.Errorf("reach: %+v", rr)
			}
		})
	}
	// the folder is the second one opened: the path is its own
	m := newMem().put(etc, "a.rules", "").put(usr, "b.rules", "")
	m.checkErr[usr] = ErrAbsent
	if _, _, rr := ScanRulesBoth(m, DefaultDirs("")); rr.Path != usr || rr.Reason != ReasonGone {
		t.Errorf("second folder: %+v", rr)
	}
	// more names than the folder bound (the source says so), and more rules
	// files than MaxFiles over two folders
	m = newMem().put(etc, "a.rules", "")
	m.dirErr[usr] = ErrTooLarge
	if _, _, rr := ScanRulesBoth(m, DefaultDirs("")); rr.OK || rr.Reason != ReasonTooMany || rr.Path != usr {
		t.Errorf("names: %+v", rr)
	}
	m = newMem()
	for i := 0; i <= MaxFiles/2; i++ {
		m.put(etc, fmt.Sprintf("%05d.rules", i), "")
		m.put(usr, fmt.Sprintf("%05d.rules", i+10000), "")
	}
	gv, gr, rr := ScanRulesBoth(m, DefaultDirs(""))
	if gv != Undecided || gr != ReasonTooMany || rr.OK || rr.Reason != ReasonTooMany || rr.Path != usr || rr.Line != 0 {
		t.Errorf("files: %s %+v", Describe(gv, gr), rr)
	}
}

func TestReachFileGuards(t *testing.T) {
	big := []byte("// " + strings.Repeat("x", MaxFileSize) + "\n")
	if ok, r, l := ReachFile("a.rules", big); ok || r != ReasonTooLarge || l != 0 {
		t.Errorf("too large: %v %s %d", ok, r, l)
	}
	if ok, _, _ := ReachFile("a.rules", big[:MaxFileSize]); !ok {
		t.Error("a file of exactly MaxFileSize refused")
	}
	// a panic in the parse is an internal refusal, never a pass
	reachTestHook = func() { panic("boom") }
	defer func() { reachTestHook = nil }()
	if ok, r, l := ReachFile("a.rules", []byte("// x\n")); ok || r != ReasonInternal || l != 0 {
		t.Errorf("panic: %v %s %d", ok, r, l)
	}
}

// The line is that of the refused token, not of what follows it: a misspelled
// result on line 2 with its semicolon on line 3 is a finding on line 2.
func TestReachLineIsTheRefusedToken(t *testing.T) {
	src := "polkit.addRule(function(a, s) {\n  return polkit.Result.YEZ\n;\n});\n"
	if rr := reachOf(t, "10-a.rules", src); rr.OK || rr.Reason != ReasonParse || rr.Line != 2 {
		t.Errorf("%+v", rr)
	}
}

// A named function given to addAdminRule or addRule, alone and after a group
// finding, and two registrations on one line.
func TestReachNamedHandlersAndGluedRegistrations(t *testing.T) {
	for _, reg := range []string{"addRule", "addAdminRule"} {
		named := "polkit." + reg + "(function handler(action, subject) { return null; });\n"
		byName := "polkit." + reg + "(handler);\n"
		for _, g := range groupFindings {
			for _, text := range []string{named, byName} {
				src := wrap(g.admin, g.body) + text
				rr := reachOf(t, "10-a.rules", src)
				if rr.OK || groupOnly[rr.Reason] || rr.Line < 1 {
					t.Errorf("%s after %s: %+v", reg, g.name, rr)
				}
				gv, gr, _ := ScanRulesBoth(newMem().put(etc, "10-a.rules", src), DefaultDirs(""))
				if gv == None {
					t.Errorf("%s after %s: group %s", reg, g.name, Describe(gv, gr))
				}
			}
		}
		for _, text := range []string{named, byName} {
			if rr := reachOf(t, "10-a.rules", text); rr.OK || groupOnly[rr.Reason] || rr.Line != 1 {
				t.Errorf("%s alone: %+v", reg, rr)
			}
		}
	}
	glued := "polkit.addRule(function(a, s) { return; }); polkit.addRule(function(a, s) { return; });\n"
	// the same on one line with no semicolon between them is a syntax error
	glued = strings.Replace(glued, "); polkit", ") polkit", 1)
	if rr := reachOf(t, "10-a.rules", "\n"+glued); rr.OK || rr.Reason != ReasonParse || rr.Line != 2 {
		t.Errorf("glued: %+v", rr)
	}
}
