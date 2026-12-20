package polkitscan

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

var negGroup = regexp.MustCompile(`(![ \t\r\n\v\f]*)+[A-Za-z_$][A-Za-z0-9_$]*[ \t\r\n\v\f]*\.[ \t\r\n\v\f]*isIn`)

var elseWord = regexp.MustCompile(`(^|[^A-Za-z0-9_$])else($|[^A-Za-z0-9_$])`)

// guardedReturn: a group predicate's call, the rest of its condition, and the
// return that follows it, with or without braces.
var guardedReturn = regexp.MustCompile(`isIn[A-Za-z]*\([^)]*\)[^;{}]*\)[ \t\r\n\v\f]*\{?[ \t\r\n\v\f]*return([^;]*);`)

var paramList = regexp.MustCompile(`function[ \t\r\n\v\f]*\([^)]*\)`)

var addCall = regexp.MustCompile(`polkit[ \t\r\n\v\f]*\.[ \t\r\n\v\f]*add(Admin)?Rule`)

// codeOf is src with its strings replaced by "" and its comments removed, by
// a second, independent reading (a plain left-to-right state machine). ok is
// false when a string or a comment doesn't end.
func codeOf(src string) (code string, ok bool) {
	var b strings.Builder
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '"' || c == '\'':
			j := i + 1
			for ; j < len(src) && src[j] != c; j++ {
				if src[j] == '\\' {
					j++
				}
				if j < len(src) && (src[j] == '\n' || src[j] == '\r') && src[j-1] != '\\' {
					return "", false
				}
			}
			if j >= len(src) {
				return "", false
			}
			b.WriteString(`""`)
			i = j + 1
		case strings.HasPrefix(src[i:], "//"):
			j := i + 2
			for j < len(src) && src[j] != '\n' && src[j] != '\r' && !strings.HasPrefix(src[j:], "\u2028") && !strings.HasPrefix(src[j:], "\u2029") {
				j++
			}
			b.WriteByte(' ')
			i = j
		case strings.HasPrefix(src[i:], "/*"):
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				return "", false
			}
			b.WriteByte(' ')
			i += 2 + j + 2
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), true
}

// noneOracle holds for every input the scan answers None (clear) to: the
// text, leaving out its strings and comments, is empty, or it is made of
// addRule and addAdminRule calls and holds none of the things the whitelist
// refuses. It gives the reason it fails, or "".
func noneOracle(src string) string {
	if !utf8.Valid([]byte(src)) {
		return "none with invalid UTF-8"
	}
	code, ok := codeOf(src)
	if !ok {
		return "none with a string or comment that doesn't end"
	}
	if strings.Trim(code, " \t\r\n\v\f;\u2028\u2029") == "" {
		return ""
	}
	code = paramList.ReplaceAllString(code, "function()") // a parameter may be named anything
	if !addCall.MatchString(code) {
		return "none without a rule"
	}
	for _, op := range []string{"===", "!==", "==", "!="} {
		code = strings.ReplaceAll(code, op, " ")
	}
	for _, bad := range []string{"`", "eval", "Function", "\\", "=", "var ", "let ", "const ", "for", "while", "arguments", "switch", "[",
		"/", "<!--", "-->", "++", "--", "this", "Object", "prototype", "defineProperty", "assign", "spawn", "globalThis"} {
		if strings.Contains(code, bad) && !(bad == "[" && strings.Contains(code, "addAdminRule")) {
			return "none with " + bad
		}
	}
	if strings.Contains(code, "isIn") {
		// a group predicate: no else (its branch runs on the group's absence), no
		// admin rule (a group predicate is refused there), and no return of
		// anything but YES right under a condition that holds one
		if elseWord.MatchString(code) || strings.Contains(code, "addAdminRule") {
			return "none with a group predicate and an else or an admin rule"
		}
		for _, m := range guardedReturn.FindAllStringSubmatch(code, -1) {
			if strings.Join(strings.Fields(m[1]), "") != "polkit.Result.YES" {
				return "none with a non-YES return under a group condition"
			}
		}
	}
	for _, m := range negGroup.FindAllString(code, -1) {
		if strings.Count(m, "!")%2 == 1 {
			return "none with a negated group predicate"
		}
	}
	return ""
}

func fuzzSeeds(f *testing.F) {
	for _, s := range []string{
		"", "polkit.addRule(", "`", "\"", "'", "/*", "//", "/", "\\u0061", "<!--", "-->", "++", "a++ /b/ 1",
		rule(`if (subject.isInGroup("x")) return polkit.Result.YES;`),
		rule(`if (!subject.isInGroup("x")) return polkit.Result.YES;`),
		rule(`if (subject.isInGroup("x")) return polkit.Result.NO; return polkit.Result.YES;`),
		rule(`var s = subject; if (s.isInGroup("x")) return polkit.Result.YES;`),
		rule(`if (subject["isInGroup"]("x")) return polkit.Result.YES;`),
		rule("if (action.id == `a`) return;"),
		rule("// c\u2028 if (!subject.isInGroup(\"x\")) return polkit.Result.YES;"),
		admin(`return ["unix-group:sudo"];`),
		"polkit.addRule(function(action, subject) { if (!/^[0-9]+$/.test(subject.user)) return; });",
		"\x00\xff\xfe polkit.addRule",
	} {
		f.Add([]byte(s))
	}
	for _, s := range brokenInputs() {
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

// FuzzScanFile: the scan never panics, and never gives None (by the
// whitelist) to what the oracle doesn't allow. The list is switched off: it
// is exact files, and the fuzzer can't reach them.
func FuzzScanFile(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, src []byte) {
		v, r := ScanFile("x.rules", src)
		if v == "" || r == "" {
			t.Fatalf("empty answer: %q %q", v, r)
		}
		if v == None && r == ReasonClear {
			if why := noneOracle(string(src)); why != "" {
				t.Fatalf("%s: %q", why, src)
			}
		}
	})
}

// FuzzTokenize: the tokenizer never panics except by its own failure, and
// every token has text but a string's.
func FuzzTokenize(f *testing.F) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, src []byte) {
		toks, r := tokenizeSafe(src)
		if r != "" && toks != nil {
			t.Fatal("tokens with a failure")
		}
		for _, k := range toks {
			if k.s == "" && k.kind != tStr {
				t.Fatalf("empty token %v", k.kind)
			}
		}
	})
}

// Garbage is never None: a good file with one byte changed is None only when
// the oracle says it may be.
func TestGarbageIsNeverNone(t *testing.T) {
	good := rule(`if (action.id == "a" && subject.isInGroup("g")) { return polkit.Result.YES; }`)
	for i := 0; i < len(good); i++ {
		for _, b := range []byte{0, '`', '"', '\'', '\\', '!', '[', '(', '{', '=', '/', '<', '-', '+'} {
			m := []byte(good)
			m[i] = b
			if v, r := ScanFile("x.rules", m); v == None && r == ReasonClear {
				if why := noneOracle(string(m)); why != "" {
					t.Errorf("%s (%s): %q", why, r, m)
				}
			}
		}
	}
}
