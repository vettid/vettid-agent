package polkitscan

import (
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

const bs = "\\"

func scan(t *testing.T, src string) (Verdict, Reason) {
	t.Helper()
	return ScanFile("x.rules", []byte(src))
}

// A corpus of only presence grants is None: a process holding no groups
// is accepted by the checker with such a rule set.
func TestPresenceGrantsAreNone(t *testing.T) {
	cases := map[string]string{
		"empty":         "",
		"comments only": "// nothing\n/* here */\n",
		"ubuntu style": rule(lines(
			`if (action.id == "org.freedesktop.NetworkManager.settings.modify.system" &&`,
			`    subject.local && subject.active &&`,
			`    (subject.isInGroup ("sudo") || subject.isInGroup ("netdev"))) {`,
			`    return polkit.Result.YES;`,
			`}`)),
		"single quotes and ===": rule(`if (action.id === 'a.b' && subject.active === true && subject.isInGroup('wheel')) { return polkit.Result.YES; }`),
		"indexOf prefix":        rule(`if (action.id.indexOf("org.x.") == 0 && subject.isInGroup("g")) return polkit.Result.YES;`),
		"net group":             rule(`if (subject.isInNetGroup("n")) return polkit.Result.YES;`),
		"group alone":           rule(`if (subject.isInGroup("empower")) { return polkit.Result.YES; }`),
		"or of groups":          rule(`if (subject.isInGroup("a") || subject.isInGroup("b")) return polkit.Result.YES;`),
		"non-YES after the if": rule(lines(
			`if (action.id == "a" && subject.isInGroup("wheel")) { return polkit.Result.YES; }`,
			`return polkit.Result.NOT_HANDLED;`)),
		"nested group ifs":    rule(`if (action.id == "a") { if (subject.isInGroup("brlapi")) { return polkit.Result.YES; } }`),
		"user rule, no group": rule(`if (subject.user == "geoclue" && action.id == "x") { return polkit.Result.YES; }`),
		"non-group negation":  rule(`if (!subject.local) return polkit.Result.NO;`),
		"user !==":            rule(`if (subject.user !== "x") { return; } return polkit.Result.YES;`),
		"no group, NO":        rule(`if (action.id == "a") { return polkit.Result.NO; }`),
		"else of a plain if":  rule(`if (action.id == "a") { return polkit.Result.NO; } else if (subject.isInGroup("g")) { return polkit.Result.YES; }`),
		"two rules": rule(`if (subject.isInGroup("a")) return polkit.Result.YES;`) +
			rule(`if (subject.isInGroup("b")) return polkit.Result.YES;`),
		"semicolons between": ";;" + rule(`return;`) + ";",
		"admin list":         admin(`return ["unix-group:sudo", "unix-group:admin"];`),
		"admin null":         admin(`return null;`),
		"admin if":           admin(`if (action.id == "a" && subject.user == "u") { return ["unix-user:root"]; } return ["unix-group:wheel"];`),
		"comment in a rule":  rule("// hi\nif (/* c */ subject.isInGroup(\"g\")) // yes\n return polkit.Result.YES;"),
		"slashes in strings": rule(`if (action.id == "a//b/*c" && subject.isInGroup("g")) return polkit.Result.YES;`),
	}
	for name, src := range cases {
		if v, r := scan(t, src); v != None {
			t.Errorf("%s: %s", name, Describe(v, r))
		}
	}
}

func TestAbsenceGrantsAreFound(t *testing.T) {
	cases := map[string]struct {
		src  string
		want Reason
	}{
		"not in group, YES":             {rule(`if (!subject.isInGroup("x")) return polkit.Result.YES;`), ReasonAbsence},
		"not in group, block":           {rule(`if (!subject.isInGroup("x")) { return polkit.Result.YES; }`), ReasonAbsence},
		"not net group":                 {rule(`if (!subject.isInNetGroup("x") && subject.local) return polkit.Result.YES;`), ReasonAbsence},
		"negated or":                    {rule(`if (!(subject.isInGroup("a") || subject.isInGroup("b"))) return polkit.Result.YES;`), ReasonAbsence},
		"double negation hides nothing": {rule(`if (!!!subject.isInGroup("x")) return polkit.Result.YES;`), ReasonAbsence},
		"early return": {rule(lines(
			`if (subject.isInGroup("x")) return polkit.Result.NO;`,
			`return polkit.Result.YES;`)), ReasonEarlyReturn},
		"early return, block, not handled": {rule(lines(
			`if (subject.isInGroup("x")) { return polkit.Result.NOT_HANDLED; }`,
			`if (action.id == "a") { return polkit.Result.YES; }`)), ReasonEarlyReturn},
		"early bare return": {rule(lines(
			`if (subject.isInGroup("x")) { return; }`,
			`return polkit.Result.YES;`)), ReasonEarlyReturn},
		"else of a group":                        {rule(`if (subject.isInGroup("x")) { return polkit.Result.NO; } else { return polkit.Result.YES; }`), ReasonAbsence},
		"else YES alone":                         {rule(`if (subject.isInGroup("x")) { } else return polkit.Result.YES;`), ReasonAbsence},
		"found, then a rule that fails to parse": {rule(`if (!subject.isInGroup("x")) return polkit.Result.YES;`) + `var z = 1;`, ReasonAbsence},
	}
	for name, c := range cases {
		v, r := scan(t, c.src)
		if v != Found || r != c.want {
			t.Errorf("%s: %s, want found (%s)", name, Describe(v, r), c.want)
		}
	}
}

// The early-return form is Found or Undecided, never None, in each shape.
func TestEarlyReturnNeverNone(t *testing.T) {
	for _, src := range []string{
		rule("if (subject.isInGroup(\"x\")) return polkit.Result.NO;\nreturn polkit.Result.YES;"),
		rule("if (subject.isInGroup(\"x\")) return polkit.Result.AUTH_ADMIN;\nreturn polkit.Result.YES;"),
		rule("if (subject.isInGroup(\"x\")) return polkit.Result.NO;"),
		rule("if (subject.isInGroup(\"x\")) { if (action.id == \"a\") return polkit.Result.NO; }\nreturn polkit.Result.YES;"),
		rule("if (!subject.isInGroup(\"x\")) return polkit.Result.NO;\nreturn polkit.Result.YES;"),
		rule("if (!subject.isInGroup(\"x\")) return;"),
	} {
		if v, r := scan(t, src); v == None {
			t.Errorf("none (%s) for %q", r, src)
		}
	}
	// a non-YES under a group with no YES after it: undecided, not found
	if v, r := scan(t, rule(`if (subject.isInGroup("x")) return polkit.Result.NO;`)); v != Undecided || r != ReasonNonYesGroup {
		t.Errorf("%s", Describe(v, r))
	}
	// a YES that a group also stands in front of is no absence grant
	if v, r := scan(t, rule("if (subject.isInGroup(\"x\")) return polkit.Result.NO;\nif (subject.isInGroup(\"y\")) return polkit.Result.YES;")); v != Undecided || r != ReasonNonYesGroup {
		t.Errorf("%s", Describe(v, r))
	}
}

func TestUndecided(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want Reason
	}{
		{"parse failure: half a rule", `polkit.addRule(function(action, subject) {`, ReasonParse},
		{"parse failure: a stray token", `foo;`, ReasonParse},
		{"parse failure: missing semicolon", rule(`return polkit.Result.YES`), ReasonParse},
		{"unterminated string", rule(`if (action.id == "abc) return polkit.Result.YES;`), ReasonUnterminated},
		{"unterminated string at end", `polkit.addRule("`, ReasonUnterminated},
		{"string over a line", "polkit.addRule(\"a\nb\")", ReasonUnterminated},
		{"unterminated block comment", rule(`return;`) + "/* x", ReasonUnterminated},
		{"template literal", rule("if (action.id == `x`) return polkit.Result.YES;"), ReasonTemplate},
		{"eval", rule(`eval("x");`), ReasonEval},
		{"Function", rule(`Function("x")();`), ReasonEval},
		{"regex", rule(`if (/^a/.test(subject.user)) return polkit.Result.YES;`), ReasonRegex},
		{"division", rule(`if (1 / 2) return;`), ReasonRegex},
		{"unknown token", rule(`if (action.id == "a") return polkit.Result.YES; #`), ReasonUnknownToken},
		{"unknown call", rule(`foo(1);`), ReasonUnknownCall},
		{"polkit.log", rule(`polkit.log("x");`), ReasonParse},
		{"polkit.spawn", rule(`if (polkit.spawn(["id"])) return polkit.Result.YES;`), ReasonParse},
		{"unknown subject property", rule(`if (subject.pid == 1) return polkit.Result.YES;`), ReasonUnknownToken},
		{"unknown subject method", rule(`if (subject.lookup("a")) return polkit.Result.YES;`), ReasonUnknownCall},
		{"unknown action method", rule(`if (action.lookup("a") == "b") return polkit.Result.YES;`), ReasonUnknownCall},
		{"alias var", rule("var s = subject;\nif (s.isInGroup(\"x\")) return polkit.Result.YES;"), ReasonAlias},
		{"alias let", rule(`let s = subject;`), ReasonAlias},
		{"alias const", rule(`const g = subject.isInGroup("x");`), ReasonAlias},
		{"alias assignment", rule(`subject = 1;`), ReasonAlias},
		{"parameter as an argument", rule(`if (check(subject)) return polkit.Result.YES;`), ReasonUnknownCall},
		{"parameter as a value", rule(`if (subject) return polkit.Result.YES;`), ReasonParse},
		{"loop over group names", rule(lines(`var groups = ["a", "b"];`, `for (var i = 0; i < groups.length; i++) {`, `if (subject.isInGroup(groups[i])) return polkit.Result.YES; }`)), ReasonAlias},
		{"for loop", rule(`for (;;) { }`), ReasonLoop},
		{"while loop", rule(`while (true) { }`), ReasonLoop},
		{"group name from a variable", rule(`if (subject.isInGroup(g)) return polkit.Result.YES;`), ReasonGroupName},
		{"group name concatenated", rule(`if (subject.isInGroup("a" + "b")) return polkit.Result.YES;`), ReasonParse},
		{"group name with an escape", rule(`if (subject.isInGroup("a\x62")) return polkit.Result.YES;`), ReasonEscape},
		{"helper function inside", rule(`function f() { return 1; }`), ReasonHelper},
		{"helper function outside", "function f(a, b) { return b.isInGroup(\"x\"); }\npolkit.addRule(f);", ReasonHelper},
		{"rule that is not a literal function", `polkit.addRule(f);`, ReasonHelper},
		{"arrow function", `polkit.addRule((action, subject) => { return polkit.Result.YES; });`, ReasonHelper},
		{"IIFE wrapper", "(function () {\n" + rule(`return;`) + "})();", ReasonParse},
		{"computed property", rule(`if (subject["isInGroup"]("x")) return polkit.Result.YES;`), ReasonComputed},
		{"computed action property", rule(`if (action["id"] == "x") return;`), ReasonComputed},
		{"unicode escape in an identifier", rule("if (subject." + bs + "u0069sInGroup(\"x\")) return polkit.Result.YES;"), ReasonEscape},
		{"unicode escape in a name", rule("action." + bs + "u0069d;"), ReasonEscape},
		{"unicode escape in a variable", rule("var s" + bs + "u0061 = 1;"), ReasonEscape},
		{"non-ASCII identifier", rule(`if (subject.isInGroup\u00e9("x")) return;`), ReasonEscape},
		{"non-ASCII outside strings", rule("if (action.id == \"a\") return polkit.Result.YES; \u00a0"), ReasonUnicode},
		{"line break after return", rule("if (!subject.local) return\npolkit.Result.NO;"), ReasonReturnLine},
		{"negated group, NO", rule(`if (!subject.isInGroup("x")) return polkit.Result.NO;`), ReasonNegGroup},
		{"negated group, nothing", rule(`if (!subject.isInGroup("x")) { }`), ReasonNegGroup},
		{"negated group bail idiom", rule("if (!subject.isInGroup(\"x\")) return undefined;\nreturn polkit.Result.YES;"), ReasonParse},
		{"non-YES under a group: NO", rule(`if (subject.isInGroup("x")) return polkit.Result.NO;`), ReasonNonYesGroup},
		{"non-YES under a group: AUTH_ADMIN", rule(`if (subject.isInGroup("x")) return polkit.Result.AUTH_ADMIN;`), ReasonNonYesGroup},
		{"non-YES under a group: NOT_HANDLED", rule(`if (subject.isInGroup("x")) { return polkit.Result.NOT_HANDLED; }`), ReasonNonYesGroup},
		{"unknown result", rule(`if (subject.isInGroup("x")) return polkit.Result.MAYBE;`), ReasonParse},
		{"string result", rule(`if (subject.isInGroup("x")) return "yes";`), ReasonParse},
		{"group compared", rule(`if (subject.isInGroup("x") == false) return polkit.Result.YES;`), ReasonParse},
		{"group with two arguments", rule(`if (subject.isInGroup("x", "y")) return polkit.Result.YES;`), ReasonParse},
		{"switch", rule(`switch (action.id) { case "a": return polkit.Result.YES; }`), ReasonUnknownCall},
		{"ternary", rule(`if (subject.local ? 1 : 0) return;`), ReasonParse},
		{"same parameter names", `polkit.addRule(function(a, a) { });`, ReasonAlias},
		{"admin with a group predicate", admin(`if (subject.isInGroup("x")) { return ["unix-group:a"]; }`), ReasonAdminGroup},
		{"admin with a computed list", admin(`return ["a" + b];`), ReasonParse},
		{"admin returning a result", admin(`return polkit.Result.YES;`), ReasonParse},
		{"other polkit api", `polkit.foo(1);`, ReasonUnknownCall},
		{"depth", rule(strings.Repeat("{", 200) + strings.Repeat("}", 200)), ReasonDeep},
		{"depth of parentheses", rule("if " + strings.Repeat("(", 200) + "subject.local" + strings.Repeat(")", 200) + " return;"), ReasonDeep},
		{"too large", strings.Repeat(" ", MaxFileSize+1), ReasonTooLarge},
	}
	for _, c := range cases {
		v, r := scan(t, c.src)
		if v != Undecided || r != c.want {
			t.Errorf("%s: %s, want undecided (%s)", c.name, Describe(v, r), c.want)
		}
	}
}

// Comments never hide code, and never swallow it.
func TestComments(t *testing.T) {
	absence := `if (!subject.isInGroup("x")) return polkit.Result.YES;`
	cases := map[string]struct {
		src  string
		want Verdict
	}{
		"line comment ends at LF":            {"polkit.addRule(function(action, subject) { // c\n" + absence + "\n});", Found},
		"line comment ends at CR":            {"polkit.addRule(function(action, subject) { // c\r" + absence + "\r});", Found},
		"line comment ends at U+2028":        {"polkit.addRule(function(action, subject) { // c\u2028" + absence + "\n});", Found},
		"line comment ends at U+2029":        {"polkit.addRule(function(action, subject) { // c\u2029" + absence + "\n});", Found},
		"block comment closes at the first":  {"polkit.addRule(function(action, subject) { /* a */ " + absence + " /* b */ });", Found},
		"comment text that looks like code":  {rule("// " + absence + "\nreturn;"), None},
		"block comment text like code":       {rule("/* " + absence + " */ return;"), None},
		"comment in the middle of a token":   {rule("if (!/**/subject.isInGroup(\"x\")) return polkit.Result.YES;"), Found},
		"comment opener inside a string":     {rule(`if (action.id == "/*" && subject.isInGroup("g")) return polkit.Result.YES; ` + absence), Found},
		"comment between ! and the call":     {rule("if (! // x\n subject.isInGroup(\"x\")) return polkit.Result.YES;"), Found},
		"non-ASCII text in a comment":        {rule("// caf\u00e9 \u2603\nreturn;"), None},
		"block comment closer inside string": {rule(`if (action.id == "*/") return; ` + absence), Found},
	}
	for name, c := range cases {
		if v, r := scan(t, c.src); v != c.want {
			t.Errorf("%s: %s, want %s", name, Describe(v, r), c.want)
		}
	}
}

// Every prefix of a good file that cuts into a rule is not None.
func TestTruncationIsNeverNone(t *testing.T) {
	for _, src := range []string{
		"// header\n" + rule(`if (action.id == "a" && subject.isInGroup("g")) { return polkit.Result.YES; }`),
		"// header\n" + admin(`return ["unix-group:sudo"];`),
	} {
		start := strings.Index(src, "polkit.add")
		end := strings.LastIndex(src, ")")
		for n := start + 1; n <= end; n++ {
			if v, r := scan(t, src[:n]); v == None {
				t.Errorf("prefix %d of %d is none (%s): %q", n, len(src), r, src[:n])
			}
		}
		if v, r := scan(t, src[:end+1]); v != None {
			t.Errorf("the rule itself: %s", Describe(v, r))
		}
	}
}

// A name that polkit doesn't read is not a rules file.
func TestNotARulesName(t *testing.T) {
	if v, r := ScanFile("x.rules.bak", []byte("garbage ` !")); v != None || r != ReasonNotLoaded {
		t.Errorf("%s", Describe(v, r))
	}
	if v, _ := ScanFile("x.rules", []byte("garbage ` !")); v != Undecided {
		t.Error(v)
	}
}

// This tool's own file is None by exact recognition; the same text edited is not.
func TestOwnFile(t *testing.T) {
	text, err := admincheck.RenderRulesFile([]admincheck.RulesEntry{{Member: "vettid-a", Pairing: "p1"}, {Member: "u.2", Pairing: "p2"}})
	if err != nil {
		t.Fatal(err)
	}
	if v, r := ScanFile("40-vettid-agent.rules", []byte(text)); v != None || r != ReasonOwnFile {
		t.Errorf("%s", Describe(v, r))
	}
	empty, _ := admincheck.RenderRulesFile(nil)
	if v, r := ScanFile("40-vettid-agent.rules", []byte(empty)); v != None || r != ReasonOwnFile {
		t.Errorf("%s", Describe(v, r))
	}
	// the exact recognition is only as good as the template: it must name no group and grant nothing
	for _, bad := range []string{"isInGroup", "isInNetGroup", "Result.YES", "Result.NO", "NOT_HANDLED", "groups", "Subject", "Action", "Details", "prototype", "Object", "globalThis", "this", "eval", "Function", "polkit.log", "spawn"} {
		if strings.Contains(text, bad) {
			t.Errorf("the rules file template holds %q", bad)
		}
	}
	// edited: a group grant added, the file is no longer recognized and the whitelist decides
	edited := strings.Replace(text, "        switch (action.id) {", "        if (!subject.isInGroup(\"x\")) { return polkit.Result.YES; }\n        switch (action.id) {", 1)
	if edited == text {
		t.Fatal("edit missed")
	}
	if v, r := ScanFile("40-vettid-agent.rules", []byte(edited)); v == None {
		t.Errorf("an edited own file is none (%s)", r)
	}
}

func TestScanRules(t *testing.T) {
	presence := rule(`if (subject.isInGroup("g")) return polkit.Result.YES;`)
	absence := rule(`if (!subject.isInGroup("g")) return polkit.Result.YES;`)
	dirs := DefaultDirs("")
	run := func(m *memSource) (Verdict, Reason) { return ScanRules(m, dirs) }

	t.Run("nothing at all", func(t *testing.T) {
		if v, r := run(newMem()); v != None || r != ReasonClear {
			t.Errorf("%s", Describe(v, r))
		}
	})
	t.Run("presence only, in every folder", func(t *testing.T) {
		m := newMem()
		for i, d := range dirs {
			m.put(d, "10-a"+string(rune('a'+i))+".rules", presence)
		}
		if v, r := run(m); v != None {
			t.Errorf("%s", Describe(v, r))
		}
	})
	t.Run("an absence grant in each folder is found", func(t *testing.T) {
		for _, d := range dirs {
			if v, r := run(newMem().put(d, "10-a.rules", absence)); v != Found || r != ReasonAbsence {
				t.Errorf("%s: %s", d, Describe(v, r))
			}
		}
	})
	t.Run("a file of /usr of the same name as a good /etc one is not shadowed", func(t *testing.T) {
		m := newMem().put(etc, "10-a.rules", presence).put(usr, "10-a.rules", absence)
		if v, _ := run(m); v != Found {
			t.Error(v)
		}
		// and the other way round: polkit loads both, so both count
		m = newMem().put(etc, "10-a.rules", absence).put(usr, "10-a.rules", presence)
		if v, _ := run(m); v != Found {
			t.Error(v)
		}
	})
	t.Run("found beats undecided beats none", func(t *testing.T) {
		m := newMem().put(etc, "10-a.rules", presence).put(etc, "20-b.rules", "garbage `")
		if v, r := run(m); v != Undecided || r != ReasonTemplate {
			t.Errorf("%s", Describe(v, r))
		}
		m.put(usr, "30-c.rules", absence)
		if v, r := run(m); v != Found || r != ReasonAbsence {
			t.Errorf("%s", Describe(v, r))
		}
	})
	t.Run("files that are not .rules are not read", func(t *testing.T) {
		m := newMem().put(etc, "10-a.rules.bak", absence).put(etc, "README", "`").put(usr, "x.rules.example", absence).put(etc, "ok.rules", presence).
			putErr(etc, "dir.d", ErrNotRegular).putErr(usr, "unreadable.conf", errTest)
		if v, r := run(m); v != None {
			t.Errorf("%s", Describe(v, r))
		}
	})
	t.Run("hidden .rules is read", func(t *testing.T) {
		if v, _ := run(newMem().put(etc, ".rules", absence)); v != Found {
			t.Error(v)
		}
	})
	t.Run("what can't be read is undecided", func(t *testing.T) {
		for name, tc := range map[string]struct {
			m    *memSource
			want Reason
		}{
			"file read error": {newMem().putErr(etc, "a.rules", errTest), ReasonRead},
			"not regular":     {newMem().putErr(etc, "a.rules", ErrNotRegular), ReasonNotRegular},
			"symlink":         {newMem().putErr(usr, "a.rules", ErrSymlink), ReasonSymlink},
			"too large":       {newMem().put(etc, "a.rules", strings.Repeat(" ", MaxFileSize+1)), ReasonTooLarge},
			"folder error":    {func() *memSource { m := newMem(); m.dirErr[usr] = errTest; return m }(), ReasonRead},
			"folder link":     {func() *memSource { m := newMem(); m.dirErr[etc] = ErrSymlink; return m }(), ReasonSymlink},
			"folder huge":     {func() *memSource { m := newMem(); m.dirErr[etc] = ErrTooLarge; return m }(), ReasonTooMany},
		} {
			if v, r := run(tc.m); v != Undecided || r != tc.want {
				t.Errorf("%s: %s", name, Describe(v, r))
			}
		}
	})
	t.Run("a file gone since the listing is undecided", func(t *testing.T) {
		// polkitd may still hold the rules it read before the file went
		if v, r := run(newMem().putErr(etc, "a.rules", ErrAbsent).put(etc, "b.rules", presence)); v != Undecided || r != ReasonGone {
			t.Error(Describe(v, r))
		}
	})
	t.Run("an untrusted link target is undecided", func(t *testing.T) {
		if v, r := run(newMem().putErr(etc, "a.rules", ErrUntrusted)); v != Undecided || r != ReasonUntrusted {
			t.Error(Describe(v, r))
		}
	})
	t.Run("a folder that is not what it was after the reads is undecided", func(t *testing.T) {
		m := newMem().put(etc, "a.rules", presence)
		m.dirs[usr] = map[string]memFile{} // no .rules name at all
		m.checkErr[usr] = ErrAbsent
		if v, r := run(m); v != Undecided || r != ReasonGone {
			t.Error(Describe(v, r))
		}
		m.checkErr[usr] = ErrSymlink
		if v, r := run(m); v != Undecided || r != ReasonSymlink {
			t.Error(Describe(v, r))
		}
	})
	t.Run("too many files", func(t *testing.T) {
		m := newMem()
		for i := 0; i <= MaxFiles; i++ {
			m.put(etc, "f"+itoa(i)+".rules", "")
		}
		if v, r := run(m); v != Undecided || r != ReasonTooMany {
			t.Errorf("%s", Describe(v, r))
		}
	})
	t.Run("too many bytes in all", func(t *testing.T) {
		m := newMem()
		chunk := strings.Repeat(" ", MaxFileSize)
		for i := 0; i <= MaxTotal/MaxFileSize; i++ {
			m.put(etc, "f"+itoa(i)+".rules", chunk)
		}
		if v, r := run(m); v != Undecided || r != ReasonTooLarge {
			t.Errorf("%s", Describe(v, r))
		}
	})

}

type testErr string

func (e testErr) Error() string { return string(e) }

const errTest = testErr("boom")

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func TestDefaultDirs(t *testing.T) {
	got := strings.Join(DefaultDirs("/r"), " ")
	want := "/r/etc/polkit-1/rules.d /r/run/polkit-1/rules.d /r/usr/local/share/polkit-1/rules.d /r/usr/share/polkit-1/rules.d"
	if got != want {
		t.Error(got)
	}
}

// The "else" of a condition with a negated group predicate runs on the
// group's presence (or on a mix): a YES in it is no absence grant, so it is
// not Found; the negated predicate makes the rule Undecided, never None.
func TestElseOfNegatedGroupTest(t *testing.T) {
	cases := []struct {
		name string
		body string
		want Verdict
		why  Reason
	}{
		{"braces", `if (!subject.isInGroup("x")) { return polkit.Result.NO; } else { return polkit.Result.YES; }`, Undecided, ReasonNegGroup},
		{"no braces", `if (!subject.isInGroup("x")) return polkit.Result.NO; else return polkit.Result.YES;`, Undecided, ReasonNegGroup},
		{"empty then", `if (!subject.isInGroup("x")) { } else { return polkit.Result.YES; }`, Undecided, ReasonNegGroup},
		{"net group", `if (!subject.isInNetGroup("x")) { } else return polkit.Result.YES;`, Undecided, ReasonNegGroup},
		{"negated or", `if (!(subject.isInGroup("a") || subject.isInGroup("b"))) { } else { return polkit.Result.YES; }`, Undecided, ReasonNegGroup},
		{"mixed predicates", `if (subject.isInGroup("x") && !subject.isInGroup("y")) { } else { return polkit.Result.YES; }`, Undecided, ReasonNegGroup},
		{"nested in a then", `if (action.id == "a") { if (!subject.isInGroup("x")) { } else { return polkit.Result.YES; } }`, Undecided, ReasonNegGroup},
		{"nested in the else", `if (action.id == "a") { return polkit.Result.NO; } else { if (!subject.isInGroup("x")) { } else { return polkit.Result.YES; } }`, Undecided, ReasonNegGroup},
		{"else if chain", `if (!subject.isInGroup("x")) { } else if (subject.local) { return polkit.Result.YES; }`, Undecided, ReasonNegGroup},
		// a YES under the negated test itself is still the absence grant
		{"YES in the then, NO in the else", `if (!subject.isInGroup("x")) { return polkit.Result.YES; } else { return polkit.Result.NO; }`, Found, ReasonAbsence},
		// the else of an un-negated test is the absence
		{"else of a plain group test", `if (subject.isInGroup("x")) { return polkit.Result.NO; } else { return polkit.Result.YES; }`, Found, ReasonAbsence},
		{"else of a double negation", `if (!!subject.isInGroup("x")) { } else return polkit.Result.YES;`, Found, ReasonAbsence},
		{"else of an or of groups", `if (subject.isInGroup("a") || subject.isInGroup("b")) { } else return polkit.Result.YES;`, Found, ReasonAbsence},
		{"negated in a nested else of a negation", `if (!subject.isInGroup("x")) { } else { if (subject.isInGroup("y")) { } else { return polkit.Result.YES; } }`, Found, ReasonAbsence},
	}
	for _, c := range cases {
		if v, r := scan(t, rule(c.body)); v != c.want || r != c.why {
			t.Errorf("%s: %s, want %s (%s)", c.name, Describe(v, r), c.want, c.why)
		}
	}
}

// A rule function can't take a reserved word of JavaScript as a parameter.
func TestReservedParameterNames(t *testing.T) {
	words := []string{"if", "return", "function", "var", "this", "null", "true", "false", "new", "typeof", "delete", "in", "instanceof", "void", "with", "class", "const", "let", "yield", "await", "enum", "export", "import", "super", "extends", "static", "implements", "interface", "package", "private", "protected", "public", "arguments", "eval"}
	for _, w := range words {
		for _, src := range []string{
			"polkit.addRule(function(" + w + ", subject) { });",
			"polkit.addRule(function(action, " + w + ") { });",
			"polkit.addAdminRule(function(" + w + ", subject) { });",
		} {
			if v, r := scan(t, src); v != Undecided || r != ReasonParse {
				t.Errorf("%q: %s", src, Describe(v, r))
			}
		}
	}
	for _, src := range []string{
		"polkit.addRule(function(a, s) { if (!s.isInGroup(\"x\")) return polkit.Result.YES; });",
		"polkit.addRule(function(act, subj) { });",
	} {
		if v, r := scan(t, src); v == Undecided && r == ReasonParse {
			t.Errorf("ordinary names refused: %q", src)
		}
	}
	if v, _ := scan(t, "polkit.addRule(function(a, s) { });"); v != None {
		t.Error(v)
	}
}

// Two registrations on one line with no ";" are a syntax error in JavaScript;
// a line break between them is automatic semicolon insertion.
func TestTwoRegistrationsOnALine(t *testing.T) {
	one := `polkit.addRule(function(action, subject) { return; })`
	for name, c := range map[string]struct {
		src  string
		want Verdict
	}{
		"same line":                               {one + " " + one, Undecided},
		"same line, no space":                     {one + one, Undecided},
		"same line, comment":                      {one + " /* c */ " + one, Undecided},
		"after a block comment with a line break": {one + " /* c\n */ " + one, None},
		"semicolon":                               {one + "; " + one, None},
		"line break":                              {one + "\n" + one, None},
		"CR":                                      {one + "\r" + one, None},
		"line comment, then line":                 {one + " // c\n" + one, None},
		"semicolon and none":                      {one + ";", None},
		"no semicolon at the end":                 {one, None},
		"admin, same line":                        {`polkit.addAdminRule(function(action, subject) { return null; }) ` + one, Undecided},
		"junk after":                              {one + " foo", Undecided},
	} {
		if v, r := scan(t, c.src); v != c.want {
			t.Errorf("%s: %s, want %s", name, Describe(v, r), c.want)
		}
	}
	if v, r := scan(t, one+" "+one); r != ReasonParse {
		t.Errorf("same line: %s", Describe(v, r))
	}
	// a Found before the second registration stays Found
	abs := `polkit.addRule(function(action, subject) { if (!subject.isInGroup("x")) return polkit.Result.YES; })`
	if v, _ := scan(t, abs+" "+one); v != Found {
		t.Error(v)
	}
}

// A trailing comma in an admin rule's list is valid JavaScript and accepted;
// an empty element is not.
func TestAdminListCommas(t *testing.T) {
	for name, c := range map[string]struct {
		body string
		want Verdict
	}{
		"trailing comma":        {`return ["unix-group:wheel",];`, None},
		"trailing comma, two":   {`return ["a", "b",];`, None},
		"no trailing comma":     {`return ["unix-group:wheel"];`, None},
		"empty list":            {`return [];`, None},
		"only a comma":          {`return [,];`, Undecided},
		"double comma":          {`return ["a",,"b"];`, Undecided},
		"double trailing comma": {`return ["a",,];`, Undecided},
		"leading comma":         {`return [,"a"];`, Undecided},
		"missing comma":         {`return ["a" "b"];`, Undecided},
	} {
		if v, r := scan(t, admin(c.body)); v != c.want {
			t.Errorf("%s: %s, want %s", name, Describe(v, r), c.want)
		}
	}
}
