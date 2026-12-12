package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A stand-in secret with characters each encoding treats apart: a space,
// a slash, a quote, a plus, an ampersand, a newline and a non-ASCII rune.
const secret = "s3cr/et \"v+al&ue\"\né!"

// Each form of §4.9 is replaced, in any text around it, and the text
// around it is kept.
func TestEachForm(t *testing.T) {
	v := []byte(secret)
	jsonGo, _ := json.Marshal(secret)
	forms := map[string]string{
		"bytes":             secret,
		"base64 std":        base64.StdEncoding.EncodeToString(v),
		"base64 std raw":    base64.RawStdEncoding.EncodeToString(v),
		"base64 url":        base64.URLEncoding.EncodeToString(v),
		"base64 url raw":    base64.RawURLEncoding.EncodeToString(v),
		"hex lower":         hex.EncodeToString(v),
		"hex upper":         strings.ToUpper(hex.EncodeToString(v)),
		"percent upper":     percent(v, true, false),
		"percent lower":     percent(v, false, false),
		"form upper":        percent(v, true, true),
		"form lower":        percent(v, false, true),
		"json":              strings.Trim(string(jsonGo), `"`),
		"json slash":        strings.ReplaceAll(strings.Trim(string(jsonGo), `"`), "/", `\/`),
		"json control u00x": strings.ReplaceAll(strings.Trim(string(jsonGo), `"`), `\n`, `\u000a`),
	}
	set := NewSet(v)
	for name, f := range forms {
		in := []byte("before:" + f + ":after")
		out, found := set.Redact(in)
		if !found || string(out) != "before:"+Mark+":after" {
			t.Errorf("%s: %q -> %q (found %v)", name, f, out, found)
		}
	}
	// The percent forms keep unreserved characters and nothing else.
	if p := percent([]byte("a b/~"), true, false); p != "a%20b%2F~" {
		t.Errorf("percent: %q", p)
	}
	if p := percent([]byte("a b"), false, true); p != "a+b" {
		t.Errorf("form: %q", p)
	}
}

// Every occurrence is replaced, overlapping ones together; text with no
// occurrence is returned as it was; an empty value redacts nothing.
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
	// Held unexported, fmt prints it by reflection, without its Format:
	// still no value.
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

// The `\u00XX` JSON forms cover every short escape Go writes (`\b` and
// `\f` too), in lower and upper case hex; an escaped backslash followed
// by a letter is not taken for one.
func TestJSONControlForms(t *testing.T) {
	v := []byte("a\bb\fc\nd\re\tf\\ng\x01")
	set := NewSet(v)
	for _, f := range []string{
		`a\bb\fc\nd\re\tf\\ng\u0001`,
		`a\u0008b\u000cc\u000ad\u000de\u0009f\\ng\u0001`,
		`a\u0008b\u000Cc\u000Ad\u000De\u0009f\\ng\u0001`,
	} {
		if out, found := set.Redact([]byte("<" + f + ">")); !found || string(out) != "<"+Mark+">" {
			t.Errorf("%s: %q", f, out)
		}
	}
	for _, f := range Forms(v) {
		if strings.Contains(string(f), `\\u000a`) {
			t.Errorf("a bogus form from an escaped backslash: %q", f)
		}
	}
}

// RedactMax stops once the redacted bytes would pass the limit: a short
// value repeated, which a mark longer than it would grow; within the
// limit it is Redact. Overlapping occurrences are one mark, adjacent
// ones a mark each.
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
	spaced := []byte(strings.Repeat("x.", 600))
	if out, _, err := set.RedactMax(spaced, -1); err != nil || len(out) != 600*(len(Mark)+1) {
		t.Errorf("600 occurrences, no limit: %d bytes, %v", len(out), err)
	}
}
