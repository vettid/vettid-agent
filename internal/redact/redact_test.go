package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// redacts checks that set replaces each of forms, written out by hand,
// wherever it stands, keeping the text around it.
func redacts(t *testing.T, what string, set Set, forms ...string) {
	t.Helper()
	for _, f := range forms {
		out, found := set.Redact([]byte("<<" + f + ">>"))
		if !found || string(out) != "<<"+Mark+">>" {
			t.Errorf("%s: %q -> %q", what, f, out)
		}
	}
}

// The base64 forms, each apart, of a value whose base64 has `+`, `/` and
// padding; and its hex, lower and upper case.
func TestBase64AndHexForms(t *testing.T) {
	set := NewSet([]byte{0xfb, 0xef, 0xbe, 0xff, 0x3e})
	redacts(t, "base64 standard", set, "++++/z4=")
	redacts(t, "base64 standard unpadded", set, "++++/z4")
	redacts(t, "base64 URL-safe", set, "----_z4=")
	redacts(t, "base64 URL-safe unpadded", set, "----_z4")
	redacts(t, "hex lower", set, "fbefbeff3e")
	redacts(t, "hex upper", set, "FBEFBEFF3E")
	// Not a form: hex in mixed case (§4.9 names lower and upper case).
	if _, found := set.Redact([]byte("fBefbeff3e")); found {
		t.Error("hex in mixed case is redacted")
	}
}

// A value with characters each encoding treats apart: a space, a slash,
// a quote, `<`, `&`, `>`, a backspace, an escape, a newline and a
// non-ASCII rune.
const tricky = "a b/\"<&>\x08\x1b\né"

// Its bytes, and its percent and form encodings, with hex digits in
// either case, digit by digit.
func TestPercentForms(t *testing.T) {
	set := NewSet([]byte(tricky))
	redacts(t, "bytes", set, tricky)
	redacts(t, "percent", set,
		"a%20b%2F%22%3C%26%3E%08%1B%0A%C3%A9",
		"a%20b%2f%22%3c%26%3e%08%1b%0a%c3%a9",
		"a%20b%2f%22%3C%26%3e%08%1B%0a%c3%A9")
	redacts(t, "form", set,
		"a+b%2F%22%3C%26%3E%08%1B%0A%C3%A9",
		"a+b%2f%22%3c%26%3e%08%1b%0a%C3%a9")
	// Only escape digits fold: an unreserved letter does not.
	if _, found := set.Redact([]byte("A%20b%2F%22%3C%26%3E%08%1B%0A%C3%A9")); found {
		t.Error("a letter outside an escape matched in the other case")
	}
}

// Its JSON string forms: as Go writes it with HTML escaping and without;
// with short escapes or `\u00XX`; with `/` or `\/`; and with any `\uXXXX`'s
// digits in either case.
func TestJSONForms(t *testing.T) {
	set := NewSet([]byte(tricky))
	redacts(t, "JSON, HTML escaped", set,
		`a b/\"\u003c\u0026\u003e\b\u001b\n`+"é",
		`a b\/\"\u003c\u0026\u003e\b\u001b\n`+"é",
		`a b/\"\u003C\u0026\u003E\b\u001B\n`+"é")
	redacts(t, "JSON, not HTML escaped", set,
		`a b/\"<&>\b\u001b\n`+"é",
		`a b\/\"<&>\b\u001B\n`+"é")
	redacts(t, "JSON, controls written long", set,
		`a b/\"\u003c\u0026\u003e\u0008\u001b\u000a`+"é",
		`a b\/\"<&>\u0008\u001B\u000A`+"é",
		`a b/\"<&>\u0008\u001b\u000A`+"é")
	// An escaped backslash followed by a letter is not a short escape.
	bs := NewSet([]byte(`x\ny`))
	redacts(t, "JSON, an escaped backslash", bs, `x\\ny`)
	for _, f := range Forms([]byte(`x\ny`)) {
		if bytes.Contains(f, []byte(`\u000A`)) {
			t.Errorf("a form takes an escaped backslash for a newline: %q", f)
		}
	}
}

// Every occurrence is replaced, overlapping ones together; text with no
// occurrence is returned as it was; an empty value redacts nothing; a set
// formats no value, even held unexported, and a cleared set redacts
// nothing.
func TestRedact(t *testing.T) {
	set := NewSet([]byte("abcabc"))
	out, found := set.Redact([]byte("x abcabcabc y abcabc"))
	if !found || string(out) != "x "+Mark+" y "+Mark {
		t.Errorf("overlapping: %q", out)
	}
	in := []byte("nothing here")
	if out, found := set.Redact(in); found || !bytes.Equal(out, in) {
		t.Errorf("nothing found: %q %v", out, found)
	}
	if out, found := NewSet(nil).Redact([]byte("anything")); found || string(out) != "anything" {
		t.Errorf("an empty value: %q %v", out, found)
	}
	if s := fmt.Sprintf("%v %+v %s", set, set, set); strings.Contains(s, "abcabc") {
		t.Errorf("a set formats its value: %q", s)
	}
	type inner struct{ s Set }
	type holder struct{ in inner }
	h := holder{inner{set}}
	if s := fmt.Sprintf("%v %+v %#v", h, h, h); strings.Contains(s, "abcabc") || strings.Contains(s, "97 98 99") {
		t.Errorf("a set held unexported formats its value: %q", s)
	}
	set.Clear()
	if out, found := set.Redact([]byte("abcabc")); found || string(out) != "abcabc" {
		t.Errorf("a cleared set: %q %v", out, found)
	}
}

// RedactMax stops once the result would pass the limit: a short value
// repeated, which a mark longer than it would grow; bytes with nothing to
// redact; and with a zero or cleared set. Within the limit it is Redact.
func TestRedactMax(t *testing.T) {
	set := NewSet([]byte("x"))
	data := []byte(strings.Repeat("x", 1000))
	if out, _, err := set.RedactMax(data, 5000); !errors.Is(err, ErrTooLong) || out != nil {
		t.Errorf("a short value repeated past the limit: %d bytes, %v", len(out), err)
	}
	if out, found, err := set.RedactMax([]byte("<x>"), 20); err != nil || !found || string(out) != "<"+Mark+">" {
		t.Errorf("within the limit: %q, %v", out, err)
	}
	if out, _, err := NewSet([]byte("abab")).RedactMax([]byte("ababababab"), 20); err != nil || string(out) != Mark {
		t.Errorf("overlapping occurrences: %q, %v", out, err)
	}
	if _, _, err := NewSet([]byte("q")).RedactMax(data, 999); !errors.Is(err, ErrTooLong) {
		t.Errorf("unredacted bytes past the limit: %v", err)
	}
	cleared := NewSet([]byte("q"))
	cleared.Clear()
	for name, s := range map[string]Set{"a zero set": {}, "a cleared set": cleared} {
		if _, _, err := s.RedactMax(data, 999); !errors.Is(err, ErrTooLong) {
			t.Errorf("%s past the limit: %v", name, err)
		}
		if out, found, err := s.RedactMax(data, 1000); err != nil || found || len(out) != 1000 {
			t.Errorf("%s within the limit: %d bytes, %v, %v", name, len(out), found, err)
		}
	}
	spaced := []byte(strings.Repeat("x.", 600))
	if out, _, err := set.RedactMax(spaced, -1); err != nil || len(out) != 600*(len(Mark)+1) {
		t.Errorf("600 occurrences, no limit: %d bytes, %v", len(out), err)
	}
}

// The limit applies to the whole result, the bytes after the last mark
// included, and a result exactly at the limit is kept.
func TestRedactMaxFinalLimit(t *testing.T) {
	set := NewSet([]byte("x"))
	if _, _, err := set.RedactMax([]byte("x"+strings.Repeat("y", 30)), 20); !errors.Is(err, ErrTooLong) {
		t.Errorf("past the limit only after the last mark: %v", err)
	}
	out, found, err := set.RedactMax([]byte("x"+strings.Repeat("y", 10)), 20)
	if err != nil || !found || len(out) != 20 {
		t.Errorf("exactly at the limit: %q, %v", out, err)
	}
}

// A result that ends in a mark exactly at the limit is kept: the check
// made after each mark lets it through. One a byte past it is stopped;
// which check stops it (after the mark, or at the end) does not show in
// the result, only in how early the work stops.
func TestRedactMaxLimitAtMark(t *testing.T) {
	set := NewSet([]byte("x"))
	data := []byte("ab x")
	want := "ab " + Mark
	out, found, err := set.RedactMax(data, len(want))
	if err != nil || !found || string(out) != want {
		t.Errorf("a mark ending exactly at the limit: %q, %v, %v", out, found, err)
	}
	if out, _, err := set.RedactMax(data, len(want)-1); !errors.Is(err, ErrTooLong) || out != nil {
		t.Errorf("a mark ending a byte past the limit: %q, %v", out, err)
	}
}

// Every hex digit of a `\uXXXX` escape matches in either case, the first
// two included. Go writes no escape with a letter there, so the form is
// built directly.
func TestJSONFormEscapeDigitsFolded(t *testing.T) {
	f := jsonForm([]byte(`a\uabcd`), false, false)
	if string(f.b) != `a\uABCD` {
		t.Fatalf("the form: %q", f.b)
	}
	wantFold := []bool{false, false, false, true, true, true, true}
	if fmt.Sprint(f.fold) != fmt.Sprint(wantFold) {
		t.Errorf("the digits folded: %v, want %v", f.fold, wantFold)
	}
	for _, s := range []string{`a\uabcd`, `a\uABCD`, `a\uaBcD`, `a\uAbcd`, `a\uaBCD`} {
		if !f.match([]byte(s)) {
			t.Errorf("%q not matched", s)
		}
	}
	for _, s := range []string{`A\uabcd`, `a\Uabcd`, `a\uabce`} {
		if f.match([]byte(s)) {
			t.Errorf("%q matched", s)
		}
	}
	// A short escape written long folds its four digits the same way.
	if l := jsonForm([]byte(`\n`), true, false); string(l.b) != `\u000A` || fmt.Sprint(l.fold) != fmt.Sprint(wantFold[1:]) {
		t.Errorf("a short escape written long: %q, %v", l.b, l.fold)
	}
}

// Clear overwrites each form's bytes and empties the set: each half alone
// is seen (the copies a set held are zero; a cleared set finds nothing,
// not even in zero bytes).
func TestClear(t *testing.T) {
	set := NewSet([]byte("abc"))
	held := set.f.list[0].b
	set.Clear()
	if !bytes.Equal(held, make([]byte, len(held))) {
		t.Errorf("a form's bytes after Clear: %q", held)
	}
	if _, found := set.Redact(make([]byte, 64)); found {
		t.Error("a cleared set still finds forms")
	}
}

// appendJSONText writes a string's contents exactly as encoding/json
// does, with and without HTML escaping: every ASCII byte, U+2028 and
// U+2029, and random valid text.
func TestAppendJSONTextMatchesEncodingJSON(t *testing.T) {
	var cases []string
	for c := range 0x80 {
		cases = append(cases, "a"+string(rune(c))+"b")
	}
	cases = append(cases, " ", "x y", "é€𝄞", "<a href=\"x\">&amp;</a>", "")
	rng := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		var sb strings.Builder
		for range rng.IntN(12) {
			switch rng.IntN(4) {
			case 0:
				sb.WriteByte(byte(rng.IntN(0x80)))
			case 1:
				sb.WriteRune(rune(0x2020 + rng.IntN(16)))
			default:
				r := rune(rng.IntN(0x10FFFF))
				if utf8.ValidRune(r) && r != utf8.RuneError {
					sb.WriteRune(r)
				}
			}
		}
		cases = append(cases, sb.String())
	}
	for _, s := range cases {
		for _, html := range []bool{true, false} {
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(html)
			if err := enc.Encode(s); err != nil {
				t.Fatal(err)
			}
			want := strings.TrimSuffix(strings.TrimSuffix(buf.String(), "\n"), `"`)[1:]
			if got := appendJSONText(nil, []byte(s), html); string(got) != want {
				t.Fatalf("%q (html %v): %q, want %q", s, html, got, want)
			}
			if got := appendJSONText(nil, []byte(s), html); len(got) > 6*len(s) {
				t.Fatalf("%q: %d bytes, more than 6 per byte", s, len(got))
			}
		}
	}
}

// Clear zeroes every form's bytes: no form is kept outside the list.
func TestClearZeroesEveryForm(t *testing.T) {
	set, err := NewRunSet([]byte("p\xffa<ss/\"w d\n"))
	if err != nil {
		t.Fatal(err)
	}
	var bufs [][]byte
	var folds [][]bool
	for _, f := range set.f.list {
		bufs = append(bufs, f.b[:cap(f.b)])
		folds = append(folds, f.fold[:cap(f.fold)])
	}
	set.Clear()
	for _, b := range bufs {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("a form not zeroed: %q", b)
		}
	}
	for _, fl := range folds {
		if slices.Contains(fl, true) {
			t.Fatalf("a form's fold flags not zeroed: %v", fl)
		}
	}
}
