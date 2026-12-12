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
// written `\u00XX` instead of `\n`, `\r` or `\t`.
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
		out = append(out, s, strings.ReplaceAll(s, "/", `\/`))
		u := strings.NewReplacer(`\n`, `\u000a`, `\r`, `\u000d`, `\t`, `\u0009`).Replace(s)
		out = append(out, u, strings.ReplaceAll(u, "/", `\/`))
	}
	return out
}

// Redact returns data with every occurrence of any of forms (Forms)
// replaced with Mark, and whether any was found. Overlapping occurrences
// are replaced together.
func Redact(data []byte, forms [][]byte) ([]byte, bool) {
	type span struct{ start, end int }
	var spans []span
	for _, f := range forms {
		if len(f) == 0 {
			continue
		}
		for off := 0; off < len(data); {
			i := bytes.Index(data[off:], f)
			if i < 0 {
				break
			}
			spans = append(spans, span{off + i, off + i + len(f)})
			off += i + 1
		}
	}
	if len(spans) == 0 {
		return data, false
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var out bytes.Buffer
	out.Grow(len(data))
	pos := 0
	for i := 0; i < len(spans); {
		start, end := spans[i].start, spans[i].end
		for i++; i < len(spans) && spans[i].start < end; i++ {
			end = max(end, spans[i].end)
		}
		out.Write(data[pos:start])
		out.WriteString(Mark)
		pos = end
	}
	out.Write(data[pos:])
	return out.Bytes(), true
}

// String keeps a value's forms out of a formatted string.
func (Set) String() string { return "redact.Set" }

// Set is a value's forms, for redacting many outputs with one value.
type Set struct{ forms [][]byte }

// NewSet is value's forms (Forms); the caller clears value.
func NewSet(value []byte) Set { return Set{forms: Forms(value)} }

// Redact is Redact with the set's forms.
func (s Set) Redact(data []byte) ([]byte, bool) { return Redact(data, s.forms) }

// Format writes String for every verb.
func (s Set) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(s.String())) }
