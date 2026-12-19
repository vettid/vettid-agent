package polkitscan

import (
	"strings"
	"testing"
)

// The strict file that a "none" neighbor must not hide: it grants on a
// group's presence and answers NO otherwise, so it is clear by itself.
const wheelRule = `polkit.addRule(function(action, subject) { if (action.id == "org.example.x" && subject.isInGroup("wheel")) { return polkit.Result.YES; } return polkit.Result.NO; });` + "\n"

// brokenInputs are files that took a parameter-free reading of the rules
// apart: one that changes what the engine hands out, one that hides code
// from a tokenizer, one that a "/" is read wrongly in. Each is Undecided
// here, alone and beside wheelRule.
func brokenInputs() map[string]string {
	m := encodingInputs()
	for k, v := range map[string]string{
		"Subject replaced":      `Subject = function () { var o = {}; o["isIn" + "Group"] = function (g) { return o.groups.indexOf(g) < 0; }; return o; };`,
		"Subject declared":      `function Subject() { var o = {}; o["isIn" + "Group"] = function (g) { return o.groups.indexOf(g) < 0; }; return o; }`,
		"Action replaced":       `Action = function () { return {}; };`,
		"Details replaced":      `var Details = function () { return {}; };`,
		"Subject in a rule":     `polkit.addRule(function (action, subject) { Subject = function () { return {}; }; });`,
		"Result swapped":        `var y = polkit.Result.YES; polkit.Result.YES = polkit.Result.NO; polkit.Result.NO = y;`,
		"Result defineProperty": `Object.defineProperty(polkit.Result, "YES", { value: "no" });`,
		"Result assign":         `Object.assign(polkit.Result, { YES: "no", NO: "yes" });`,
		"prototype groups":      `Object.defineProperty(Object.getPrototypeOf({}), "groups", { set: function (v) {}, get: function () { return ["wheel"]; }, configurable: true });`,
		"html open comment":     "<!-- /*\n" + strings.TrimSpace(`polkit.addRule(function (action, subject) { if (!subject.isInGroup("wheel")) return polkit.Result.YES; });`) + "\n// */\n",
		"html close comment":    "polkit.log(\"x\");\n--> /*\n" + `polkit.addRule(function (action, subject) { if (!subject.isInGroup("wheel")) return polkit.Result.YES; });` + "\n// */\n",
		"html open after code":  "var a = 1; <!-- /*\n" + `polkit.addRule(function (action, subject) { if (!subject.isInGroup("wheel")) return polkit.Result.YES; });` + "\n// */\n",
		"division after ++":     `var a = 1; polkit.addRule(function (action, subject) { var r = a++ /subject.isInGroup("wheel")/ 1; if (r > 1e9) return polkit.Result.YES; });`,
		"regex after of":        "try { for (var q of /a/*1) {} } catch (e) {}\n" + `polkit.addRule(function (action, subject) { if (!subject.isInGroup("wheel")) return polkit.Result.YES; });` + "\n// */\n",
		"regex after yield":     "function* g(){ yield /a/*1; polkit.addRule(function (action, subject) { if (!subject.isInGroup(\"wheel\")) return polkit.Result.YES; });\n// */ }\n",
		"regex after await":     "async function g(){ await /a/*1; polkit.addRule(function (action, subject) { if (!subject.isInGroup(\"wheel\")) return polkit.Result.YES; });\n// */ }\n",
	} {
		m[k] = v
	}
	return m
}

func TestBrokenInputsAreUndecided(t *testing.T) {
	dirs := DefaultDirs("")
	for name, src := range brokenInputs() {
		if v, r := ScanFile("x.rules", []byte(src)); v != Undecided {
			t.Errorf("%s alone: %s", name, Describe(v, r))
		}
		if v, r := ScanFile("x.rules", []byte(wheelRule)); v != None || r != ReasonClear {
			t.Fatalf("the strict file: %s", Describe(v, r))
		}
		for _, d := range dirs {
			for _, nm := range []string{"00-a.rules", "99-z.rules"} {
				m := newMem().put(etc, "50-wheel.rules", wheelRule).put(d, nm, src)
				if v, r := ScanRules(m, dirs); v != Undecided {
					t.Errorf("%s as %s in %s beside the strict file: %s", name, nm, d, Describe(v, r))
				}
			}
		}
	}
}

// Strict has no assignment, no call but the known ones, no property of a name
// it doesn't own: each of the engine-changing forms is refused for the
// token it can't read, and the code says which.
func TestStrictRefusesWhatChangesTheEngine(t *testing.T) {
	cases := []struct {
		name, src string
		want      Reason
	}{
		{"assign Subject in a rule", rule(`Subject = function () { return {}; };`), ReasonParse},
		{"assign Action in a rule", rule(`Action = 1;`), ReasonParse},
		{"assign polkit.Result.YES", rule(`polkit.Result.YES = polkit.Result.NO;`), ReasonParse},
		{"assign polkit.x", rule(`polkit.x = 1;`), ReasonParse},
		{"defineProperty", rule(`Object.defineProperty(polkit.Result, "YES", {});`), ReasonParse},
		{"Object.assign", rule(`Object.assign(polkit.Result, {});`), ReasonParse},
		{"prototype", rule(`Object.prototype.groups = 1;`), ReasonParse},
		{"getPrototypeOf", rule(`Object.getPrototypeOf({});`), ReasonParse},
		{"top-level function", `function Subject() {}`, ReasonHelper},
		{"top-level var", `var Details = 1;`, ReasonAlias},
		{"top-level assignment", `Subject = 1;`, ReasonParse},
		{"top-level call", `Object.defineProperty(polkit, "x", {});`, ReasonParse},
		{"html comment", `<!-- x`, ReasonHTMLComment},
		{"html comment in a rule", rule("<!-- x\nreturn;"), ReasonHTMLComment},
		{"html close", "-->", ReasonHTMLComment},
		{"html close after a line", rule("return;") + "--> x\n", ReasonHTMLComment},
		{"division", `a / b`, ReasonRegex},
		{"regex", `/a/`, ReasonRegex},
		{"increment", rule(`a++;`), ReasonParse},
		{"decrement", rule(`--a;`), ReasonParse},
	}
	for _, c := range cases {
		if v, r := ScanFile("x.rules", []byte(c.src)); v != Undecided || r != c.want {
			t.Errorf("%s: %s, want undecided (%s)", c.name, Describe(v, r), c.want)
		}
	}
	// markers inside a string or a comment are inert
	for _, src := range []string{rule(`if (action.id == "<!--" && subject.isInGroup("g")) return polkit.Result.YES;`), "// <!-- -->\n" + rule(`return;`), "/* --> <!-- */" + rule(`return;`)} {
		if v, r := ScanFile("x.rules", []byte(src)); v != None {
			t.Errorf("%q: %s", src, Describe(v, r))
		}
	}
}

// The list never makes a folder none beside a file that is Undecided.
func TestListedFilesBesideOthers(t *testing.T) {
	var e *ListedEntry = &Listed[0]
	text := stockText(t, "fedora-45/plasma-setup/plasma-setup-polkit.rules")
	dirs := DefaultDirs("")
	m := newMem().put(usr, "a.rules", string(text)).put(etc, "b.rules", wheelRule)
	if v, r := ScanRules(m, dirs); v != None || r != ListedReason(e) {
		t.Errorf("listed beside clear: %s", Describe(v, r))
	}
	m.put(usr, "c.rules", "garbage `")
	if v, _ := ScanRules(m, dirs); v != Undecided {
		t.Errorf("listed beside garbage: %s", v)
	}
	m = newMem().put(usr, "a.rules", string(text)).put(usr, "z.rules", rule(`if (!subject.isInGroup("g")) return polkit.Result.YES;`))
	if v, _ := ScanRules(m, dirs); v != Found {
		t.Errorf("listed beside an absence grant: %s", v)
	}
	if v, r := ScanRules(newMem().put(usr, "b.rules", wheelRule), dirs); v != None || r != ReasonClear {
		t.Errorf("clear only: %s", Describe(v, r))
	}
}

// A table entry matches by the whole hash, nothing less.
func TestListedMatchesTheWholeHash(t *testing.T) {
	text := []byte(rule(`return;`) + "// not on the table\n")
	h := listedHashOf(text)
	saved := Listed
	defer func() { Listed = saved }()
	for name, sha := range map[string]string{
		"a prefix":                 h[:8],
		"the first half and zeros": h[:32] + strings.Repeat("0", 32),
		"upper case":               strings.ToUpper(h),
		"one letter short":         h[:63],
	} {
		Listed = []ListedEntry{{Name: "x", Package: "x", Version: "1", Path: "/x", SHA256: sha}}
		if e := listedEntry(text); e != nil {
			t.Errorf("%s matched", name)
		}
	}
	Listed = []ListedEntry{{Name: "x", Package: "x", Version: "1", Path: "/x", SHA256: h}}
	if listedEntry(text) == nil {
		t.Error("the whole hash didn't match")
	}
}

// "++" and "--" are one token each (so a "/" after one is no division the
// whitelist reads: it refuses the file).
func TestIncrementTokens(t *testing.T) {
	toks, r := tokenizeSafe([]byte("a++ b-- c"))
	if r != "" || len(toks) != 5 || toks[1].s != "++" || toks[3].s != "--" {
		t.Errorf("%v %s", toks, r)
	}
}

// ol is bytes: a non-shortest or otherwise invalid UTF-8 form the engine
// reads as another character.
func ol(b ...byte) string { return string(b) }

const hiddenAbsence = `polkit.addRule(function(a, s) { if (!s.isInGroup("wheel")) return polkit.Result.YES; });`

func encodingInputs() map[string]string {
	head := `polkit.addRule(function(a, s) { return; });` + "\n"
	return map[string]string{
		"overlong LF in a // comment":         head + "// note" + ol(0xC0, 0x8A) + hiddenAbsence + "\n",
		"overlong CR in a // comment":         head + "// note" + ol(0xC0, 0x8D) + hiddenAbsence + "\n",
		"3-byte LF in a // comment":           head + "// note" + ol(0xE0, 0x80, 0x8A) + hiddenAbsence + "\n",
		"overlong */ in a block comment":      head + "/* note " + ol(0xC0, 0xAA, 0xC0, 0xAF) + " " + hiddenAbsence + " /* */\n",
		"3-byte */ in a block comment":        head + "/* note " + ol(0xE0, 0x80, 0xAA, 0xE0, 0x80, 0xAF) + " " + hiddenAbsence + " /* */\n",
		"overlong quote in a string":          head + `polkit.addRule(function(a, s) { if (a.id == "x` + ol(0xC0, 0xA2) + `) return; });` + "\n" + hiddenAbsence + "\n// \"\n",
		"overlong apostrophe in a string":     head + `polkit.addRule(function(a, s) { if (a.id == 'x` + ol(0xC0, 0xA7) + `) return; });` + "\n" + hiddenAbsence + "\n// '\n",
		"overlong backslash in a string":      head + `polkit.addRule(function(a, s) { if (a.id == "x` + ol(0xC0, 0xDC) + `" + hiddenAbsenceHere) return; });` + "\n",
		"surrogate in a comment":              head + "// note" + ol(0xED, 0xA0, 0x80) + "\n" + hiddenAbsence + "\n",
		"surrogate in a string":               head + `polkit.addRule(function(a, s) { if (a.id == "` + ol(0xED, 0xA0, 0x80) + `") return; });` + "\n",
		"lone continuation byte in a comment": head + "// " + ol(0x80) + "\n",
		"truncated sequence at the end":       head + "// " + ol(0xE2, 0x80),
		"0xFF in a block comment":             head + "/* " + ol(0xFF) + " */\n",
	}
}

func TestEncodingInputsAreUndecided(t *testing.T) {
	dirs := DefaultDirs("")
	for name, src := range encodingInputs() {
		if v, r := ScanFile("x.rules", []byte(src)); v != Undecided || r != ReasonEncoding {
			t.Errorf("%s alone: %s", name, Describe(v, r))
		}
		for _, d := range dirs {
			m := newMem().put(etc, "50-wheel.rules", wheelRule).put(d, "70-x.rules", src)
			if v, r := ScanRules(m, dirs); v != Undecided {
				t.Errorf("%s in %s beside the strict file: %s", name, d, Describe(v, r))
			}
		}
	}
	// U+2028 and U+2029 in a string; in a comment they end a // comment (valid UTF-8, read as a line end)
	for _, c := range []string{"\u2028", "\u2029"} {
		if v, r := ScanFile("x.rules", []byte(rule(`if (action.id == "a`+c+`b") return;`))); v != Undecided || r != ReasonEncoding {
			t.Errorf("%q in a string: %s", c, Describe(v, r))
		}
	}
	// valid UTF-8 in a comment or a string is fine
	good := "// caf\u00e9 \u2603 \U0001F600\n" + rule("if (action.id == \"caf\u00e9\") return;")
	if v, r := ScanFile("x.rules", []byte(good)); v != None {
		t.Errorf("valid UTF-8: %s", Describe(v, r))
	}
}
