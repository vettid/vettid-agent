// Package redact replaces a secret value in bytes a run produced
// (AGENT-PLAN §4.9 "Redaction"): every occurrence of the value's bytes,
// its base64 (standard and URL-safe, each with and without padding), its
// hex (lower and upper case), its percent-encoding (RFC 3986 unreserved
// characters kept, hex digits in either case) and form encoding (`+` for
// a space), and its JSON string escaping as Go's encoding/json writes it
// (with and without `\/`, and with control characters as `\u00XX`), is
// replaced with [REDACTED]. It does not find other encodings: compressed
// or encrypted bytes, base64 of a longer text holding the value at
// another offset, or part of the value. A short value is still redacted,
// and may also replace unrelated text.
package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Mark replaces each occurrence.
const Mark = "[REDACTED]"

// Forms is every form of value Redact replaces, longest first, each
// once; none for an empty value.
func Forms(value []byte) [][]byte {
	if len(value) == 0 {
		return nil
	}
	var forms []string
	add := func(f string) {
		if f != "" {
			forms = append(forms, f)
		}
	}
	add(string(value))
	add(base64.StdEncoding.EncodeToString(value))
	add(base64.RawStdEncoding.EncodeToString(value))
	add(base64.URLEncoding.EncodeToString(value))
	add(base64.RawURLEncoding.EncodeToString(value))
	add(hex.EncodeToString(value))
	add(strings.ToUpper(hex.EncodeToString(value)))
	for _, upper := range []bool{true, false} {
		add(percent(value, upper, false))
		add(percent(value, upper, true))
	}
	for _, j := range jsonForms(value) {
		add(j)
	}
	seen := map[string]bool{}
	var out [][]byte
	for _, f := range forms {
		if !seen[f] {
			seen[f] = true
			out = append(out, []byte(f))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// percent is value percent-encoded (RFC 3986: unreserved characters
// kept), with upper or lower case hex digits; form encodes a space as
// `+` (application/x-www-form-urlencoded).
func percent(value []byte, upper, form bool) string {
	digits := "0123456789abcdef"
	if upper {
		digits = "0123456789ABCDEF"
	}
	var b strings.Builder
	for _, c := range value {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		case form && c == ' ':
			b.WriteByte('+')
		default:
			b.WriteByte('%')
			b.WriteByte(digits[c>>4])
			b.WriteByte(digits[c&15])
		}
	}
	return b.String()
}

// jsonForms is value as a JSON string's contents (without its quotes):
// as Go's encoding/json writes it, with and without its HTML escaping;
// each with `/` also written `\/`; and each with every control character
// written `\u00XX` (lower and upper case hex) instead of a short escape
// (`\b`, `\f`, `\n`, `\r`, `\t`).
func jsonForms(value []byte) []string {
	var out []string
	for _, html := range []bool{true, false} {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(html)
		if err := enc.Encode(string(value)); err != nil {
			continue
		}
		s := strings.TrimSuffix(buf.String(), "\n")
		s = strings.TrimSuffix(strings.TrimPrefix(s, `"`), `"`)
		for _, f := range []string{s, longControls(s, false), longControls(s, true)} {
			out = append(out, f, strings.ReplaceAll(f, "/", `\/`))
		}
	}
	return out
}

// longControls rewrites each short escape of a JSON string's contents
// (`\b`, `\f`, `\n`, `\r`, `\t`) as `\u00XX`, reading escape by escape so
// an escaped backslash followed by a letter is left alone.
func longControls(s string, upper bool) string {
	short := map[byte]byte{'b': 8, 'f': 12, 'n': 10, 'r': 13, 't': 9}
	format := `\u%04x`
	if upper {
		format = `\u%04X`
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		if c, ok := short[s[i+1]]; ok {
			fmt.Fprintf(&b, format, c)
		} else {
			b.WriteByte(s[i])
			b.WriteByte(s[i+1])
		}
		i++
	}
	return b.String()
}

// Redact returns data with every occurrence of any of forms (Forms)
// replaced with Mark, and whether any was found. Overlapping occurrences
// are replaced together. One pass, keeping no list of matches: its memory
// is the output's, whatever the data repeats.
func Redact(data []byte, forms [][]byte) ([]byte, bool) {
	out, found, _ := RedactMax(data, forms, -1)
	return out, found
}

// ErrTooLong: the redacted bytes would pass the limit.
var ErrTooLong = errors.New("the redacted bytes pass the limit")

// RedactMax is Redact, stopping with ErrTooLong as soon as the redacted
// bytes would pass limit (a negative limit: none), so a short value
// repeated cannot grow the output past it.
func RedactMax(data []byte, forms [][]byte, limit int) ([]byte, bool, error) {
	var first [256]bool
	any := false
	for _, f := range forms {
		if len(f) > 0 {
			first[f[0]], any = true, true
		}
	}
	if !any {
		return data, false, nil
	}
	// longest is the length of the longest form at data[i:], 0 for none.
	longest := func(i int) int {
		if !first[data[i]] {
			return 0
		}
		for _, f := range forms { // longest first
			if len(f) > 0 && bytes.HasPrefix(data[i:], f) {
				return len(f)
			}
		}
		return 0
	}
	var out bytes.Buffer
	found := false
	pos := 0
	for i := 0; i < len(data); {
		n := longest(i)
		if n == 0 {
			i++
			continue
		}
		end := i + n
		for j := i + 1; j < end; j++ {
			end = max(end, j+longest(j))
		}
		if !found {
			out.Grow(len(data))
			found = true
		}
		out.Write(data[pos:i])
		out.WriteString(Mark)
		pos, i = end, end
		if limit >= 0 && out.Len() > limit {
			clear(out.Bytes())
			return nil, true, ErrTooLong
		}
	}
	if !found {
		if limit >= 0 && len(data) > limit {
			return nil, false, ErrTooLong
		}
		return data, false, nil
	}
	out.Write(data[pos:])
	if limit >= 0 && out.Len() > limit {
		clear(out.Bytes())
		return nil, true, ErrTooLong
	}
	return out.Bytes(), true, nil
}

// Set is a value's forms, for redacting many outputs with one value. Its
// forms sit behind a pointer, so a Set printed by reflection (inside a
// struct that holds it unexported) shows an address, never the value.
type Set struct{ f *forms }

type forms struct{ b [][]byte }

// NewSet is value's forms (Forms); the caller clears value, and Clear
// clears the set's copies.
func NewSet(value []byte) Set { return Set{f: &forms{b: Forms(value)}} }

// Redact is Redact with the set's forms; a zero or cleared Set redacts
// nothing.
func (s Set) Redact(data []byte) ([]byte, bool) {
	if s.f == nil {
		return data, false
	}
	return Redact(data, s.f.b)
}

// RedactMax is RedactMax with the set's forms.
func (s Set) RedactMax(data []byte, limit int) ([]byte, bool, error) {
	if s.f == nil {
		return RedactMax(data, nil, limit)
	}
	return RedactMax(data, s.f.b, limit)
}

// Clear overwrites the set's forms and empties it.
func (s Set) Clear() {
	if s.f == nil {
		return
	}
	for _, b := range s.f.b {
		clear(b)
	}
	s.f.b = nil
}

// String keeps a value's forms out of a formatted string.
func (Set) String() string { return "redact.Set" }

// Format writes String for every verb.
func (s Set) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(s.String())) }
