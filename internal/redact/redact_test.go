package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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
}

// A secret split across the reads of its stream is still found, since
// the whole stream is read before it is redacted.
func TestSplitAcrossReads(t *testing.T) {
	set := NewSet([]byte(secret))
	data := []byte(strings.Repeat("x", 4093) + secret + strings.Repeat("y", 100))
	got, err := io.ReadAll(&chunks{data: data, n: 4096})
	if err != nil {
		t.Fatal(err)
	}
	out, found := set.Redact(got)
	if !found || bytes.Contains(out, []byte(secret)) || !bytes.HasPrefix(out, []byte(strings.Repeat("x", 4093)+Mark)) {
		t.Errorf("a secret across a 4096-byte boundary: found %v", found)
	}
}

// chunks reads data n bytes at a time.
type chunks struct {
	data []byte
	n    int
}

func (c *chunks) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	k := min(len(p), c.n, len(c.data))
	copy(p, c.data[:k])
	c.data = c.data[k:]
	return k, nil
}
