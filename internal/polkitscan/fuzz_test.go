package polkitscan

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var negGroup = regexp.MustCompile(`![ \t\r\n\v\f]*[A-Za-z_$][A-Za-z0-9_$]*[ \t\r\n\v\f]*\.[ \t\r\n\v\f]*isIn`)

var banned = regexp.MustCompile(`(^|[^A-Za-z0-9_$])(isInGroup|isInNetGroup|eval|Function|arguments|constructor)($|[^A-Za-z0-9_$])`)

var addCall = regexp.MustCompile(`polkit[ \t\r\n\v\f]*\.[ \t\r\n\v\f]*add(Admin)?Rule`)

var stringLit = regexp.MustCompile(`"(\\[\s\S]|[^"\\\n])*"|'(\\[\s\S]|[^'\\\n])*'`)

// noneOracle holds for every input the strict scan answers None to and
// that has no "/" (so no comment can hide anything from a plain text
// search): the text is empty, or it is made of addRule and addAdminRule
// calls, and (leaving out the string literals) holds none of the things the
// whitelist refuses.
func noneOracle(src string) string {
	if strings.Trim(src, " \t\r\n\v\f;\u2028\u2029") == "" {
		return ""
	}
	if !addCall.MatchString(src) {
		return "none without a rule"
	}
	code := stringLit.ReplaceAllString(src, `""`)
	for _, op := range []string{"===", "!==", "==", "!="} {
		code = strings.ReplaceAll(code, op, " ")
	}
	for _, bad := range []string{"`", "eval", "Function", "\\", "=", "var ", "let ", "const ", "for", "while", "arguments", "switch", "["} {
		if strings.Contains(code, bad) && !(bad == "[" && strings.Contains(code, "addAdminRule")) {
			return "none with " + bad
		}
	}
	if negGroup.MatchString(code) {
		return "none with a negated group predicate"
	}
	return ""
}

func fuzzSeeds(f *testing.F) {
	for _, s := range []string{
		"", "polkit.addRule(", "`", "\"", "'", "/*", "//", "/", "\\u0061",
		rule(`if (subject.isInGroup("x")) return polkit.Result.YES;`),
		rule(`if (!subject.isInGroup("x")) return polkit.Result.YES;`),
		rule(`if (subject.isInGroup("x")) return polkit.Result.NO; return polkit.Result.YES;`),
		rule(`var s = subject; if (s.isInGroup("x")) return polkit.Result.YES;`),
		rule(`if (subject["isInGroup"]("x")) return polkit.Result.YES;`),
		rule("if (action.id == `a`) return;"),
		rule("// c  if (!subject.isInGroup(\"x\")) return polkit.Result.YES;"),
		admin(`return ["unix-group:sudo"];`),
		"polkit.addRule(function(action, subject) { if (!/^[0-9]+$/.test(subject.user)) return; });",
		"\x00\xff\xfe polkit.addRule",
	} {
		f.Add([]byte(s))
	}
	if files, _ := filepath.Glob(filepath.Join("testdata", "stock", "*", "*", "*.rules")); len(files) > 0 {
		for _, p := range files {
			if b, err := os.ReadFile(p); err == nil {
				f.Add(b)
			}
		}
	}
}

// FuzzScanFile: the scan never panics, never gives None to something the
// oracle doesn't allow, and the extended scan never turns a Found into
// anything else.
func FuzzScanFile(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, src []byte) {
		sv, sr := ScanFile("x.rules", src)
		ev, er := ScanFileExtended("x.rules", src)
		if sv == "" || ev == "" || sr == "" || er == "" {
			t.Fatalf("empty answer: %q %q", sv, ev)
		}
		if sv == Found && ev != Found {
			t.Fatalf("extended %s for strict found", Describe(ev, er))
		}
		if sv == Undecided && ev == Found {
			t.Fatalf("extended found for strict undecided")
		}
		if sv == None && sr == ReasonClear && !strings.Contains(string(src), "/") {
			if why := noneOracle(string(src)); why != "" {
				t.Fatalf("%s: %q", why, src)
			}
		}
		if ev == None && er == ReasonNoParams && !strings.Contains(string(src), "/") {
			code := stringLit.ReplaceAllString(string(src), `""`)
			if banned.MatchString(code) || strings.Contains(code, "`") {
				t.Fatalf("extended none with a banned word: %q", src)
			}
		}
	})
}

// FuzzTokenize: the tokenizer never panics except by its own failure,
// in both modes, and every token has text but a regular expression's.
func FuzzTokenize(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, src []byte) {
		for _, loose := range []bool{false, true} {
			toks, r := tokenizeSafe(src, loose)
			if r != "" && toks != nil {
				t.Fatal("tokens with a failure")
			}
			for _, k := range toks {
				if k.s == "" && k.kind != tRegex && k.kind != tStr {
					t.Fatalf("empty token %v", k.kind)
				}
			}
		}
	})
}

// Garbage is never None: every byte string of a seed set, cut and
// mangled, is None only when the oracle says it may be.
func TestGarbageIsNeverNone(t *testing.T) {
	good := rule(`if (action.id == "a" && subject.isInGroup("g")) { return polkit.Result.YES; }`)
	for i := 0; i < len(good); i++ {
		for _, b := range []byte{0, '`', '"', '\'', '\\', '!', '[', '(', '{', '='} {
			m := []byte(good)
			m[i] = b
			if v, r := ScanFile("x.rules", m); v == None && !strings.Contains(string(m), "/") {
				if why := noneOracle(string(m)); why != "" {
					t.Errorf("%s (%s): %q", why, r, m)
				}
			}
		}
	}
}
