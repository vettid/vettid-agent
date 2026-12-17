// Package redact replaces a secret value in bytes a run produced
// (AGENT-PLAN §4.9 "Redaction"): every occurrence of the value's bytes,
// its base64 (standard and URL-safe, each with and without padding), its
// hex (lower and upper case), its percent-encoding (RFC 3986 unreserved
// characters kept, hex digits in either case) and form encoding (`+` for
// a space), and its JSON string escaping as Go's encoding/json writes it
// (with and without its HTML escaping, with and without `\/`, and with
// control characters as `\u00XX`), is replaced with [REDACTED]. The hex
// digits of a percent escape and of a JSON `\uXXXX` escape match in either
// case, digit by digit. It does not find other encodings: compressed or
// encrypted bytes, base64 of a longer text holding the value at another
// offset, or part of the value. A short value is still redacted, and may
// also replace unrelated text. Its cost is about the data's length times
// the number of forms at each byte where one starts, up to each form's
// length: the caller bounds the value's length.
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
	"unicode/utf8"
)

// Mark replaces each occurrence.
const Mark = "[REDACTED]"

// form is one form of the value: its bytes, and which of them are hex
// digits of an escape, matched in either case.
type form struct {
	b    []byte
	fold []bool
}

// match says whether data starts with f.
func (f form) match(data []byte) bool {
	if len(data) < len(f.b) {
		return false
	}
	for k, c := range f.b {
		d := data[k]
		if d != c && (!f.fold[k] || lower(d) != lower(c)) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// formsOf is every form of value, longest first, each once; none for an
// empty value.
func formsOf(value []byte) []form {
	if len(value) == 0 {
		return nil
	}
	var all []form
	plain := func(s string) {
		if s != "" {
			all = append(all, form{b: []byte(s), fold: make([]bool, len(s))})
		}
	}
	plain(string(value))
	// A value that is not UTF-8, with each invalid byte as U+FFFD (as
	// utf8.DecodeRune reads it): what a program, or a reader of its
	// output, often makes of it. Built here, not by a library, so it is
	// the same whatever the Go version.
	var valid []byte
	if !utf8.Valid(value) {
		valid = validRunes(value)
		plain(string(valid))
	}
	plain(base64.StdEncoding.EncodeToString(value))
	plain(base64.RawStdEncoding.EncodeToString(value))
	plain(base64.URLEncoding.EncodeToString(value))
	plain(base64.RawURLEncoding.EncodeToString(value))
	plain(hex.EncodeToString(value))
	plain(strings.ToUpper(hex.EncodeToString(value)))
	all = append(all, percent(value, false), percent(value, true))
	all = append(all, jsonForms(value)...)
	if valid != nil {
		all = append(all, jsonForms(valid)...)
	}
	seen := map[string]bool{}
	var out []form
	for _, f := range all {
		key := string(f.b) + "\x00" + fmt.Sprint(f.fold)
		if !seen[key] {
			seen[key] = true
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].b) > len(out[j].b) })
	return out
}

// Forms is the bytes of every form of value (the hex digits of escapes in
// upper case), longest first; none for an empty value.
func Forms(value []byte) [][]byte {
	var out [][]byte
	for _, f := range formsOf(value) {
		out = append(out, f.b)
	}
	return out
}

// percent is value percent-encoded (RFC 3986: unreserved characters
// kept), its hex digits matched in either case; form encodes a space as
// `+` (application/x-www-form-urlencoded).
func percent(value []byte, form_ bool) form {
	const digits = "0123456789ABCDEF"
	var f form
	for _, c := range value {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
			f.b, f.fold = append(f.b, c), append(f.fold, false)
		case form_ && c == ' ':
			f.b, f.fold = append(f.b, '+'), append(f.fold, false)
		default:
			f.b = append(f.b, '%', digits[c>>4], digits[c&15])
			f.fold = append(f.fold, false, true, true)
		}
	}
	return f
}

// validRunes is b with each byte utf8.DecodeRune reads as invalid
// replaced with U+FFFD.
func validRunes(b []byte) []byte {
	var out []byte
	for i := 0; i < len(b); {
		c, w := utf8.DecodeRune(b[i:])
		if c == utf8.RuneError && w == 1 {
			out = utf8.AppendRune(out, utf8.RuneError)
		} else {
			out = append(out, b[i:i+w]...)
		}
		i += w
	}
	return out
}

// jsonForms is value as a JSON string's contents (without its quotes):
// as Go's encoding/json writes it, with and without its HTML escaping,
// each with every U+FFFD written as the character and as the escape
// `\uFFFD`. encoding/json writes an invalid byte one way or the other
// depending on the Go version (1.26 the escape, 1.27 the character):
// of all the forms, these alone come from a library that may change, and
// both spellings are made so neither version misses one;
// each also with every short escape (`\b`, `\f`, `\n`, `\r`, `\t`) written
// `\u00XX`; and each of those with and without `/` written `\/`. The hex
// digits of every `\uXXXX` match in either case.
func jsonForms(value []byte) []form {
	var out []form
	for _, html := range []bool{true, false} {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(html)
		if err := enc.Encode(string(value)); err != nil {
			continue
		}
		enc0 := strings.TrimSuffix(buf.String(), "\n")
		enc0 = strings.TrimSuffix(strings.TrimPrefix(enc0, `"`), `"`)
		fffd := string(utf8.RuneError)
		asChar := strings.ReplaceAll(strings.ReplaceAll(enc0, `\ufffd`, fffd), `\uFFFD`, fffd)
		for _, s := range []string{enc0, asChar, strings.ReplaceAll(asChar, fffd, `\ufffd`)} {
			for _, long := range []bool{false, true} {
				for _, slash := range []bool{false, true} {
					out = append(out, jsonForm(s, long, slash))
				}
			}
		}
	}
	return out
}

// jsonForm rewrites a JSON string's contents escape by escape (so an
// escaped backslash followed by a letter is left alone): long writes each
// short escape as `\u00XX`, slash writes `/` as `\/`; the four hex digits
// of each `\uXXXX` are marked to match in either case.
func jsonForm(s string, long, slash bool) form {
	short := map[byte]byte{'b': 8, 'f': 12, 'n': 10, 'r': 13, 't': 9}
	var f form
	add := func(b string, fold ...bool) {
		f.b = append(f.b, b...)
		for k := range len(b) {
			f.fold = append(f.fold, k < len(fold) && fold[k])
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '/' && slash:
			add(`\/`)
		case c != '\\' || i+1 == len(s):
			add(s[i : i+1])
		case s[i+1] == 'u' && i+6 <= len(s):
			add(s[i:i+2]+strings.ToUpper(s[i+2:i+6]), false, false, true, true, true, true)
			i += 5
		default:
			if v, ok := short[s[i+1]]; ok && long {
				add(fmt.Sprintf(`\u%04X`, v), false, false, true, true, true, true)
			} else {
				add(s[i : i+2])
			}
			i++
		}
	}
	return f
}

// ErrTooLong: the redacted bytes would pass the limit.
var ErrTooLong = errors.New("the redacted bytes pass the limit")

// redactMax replaces every occurrence of any of forms with Mark, and says
// how many it replaced, stopping with ErrTooLong as soon as the result
// would pass limit (a negative limit: none), whether or not anything was
// found, so a short value repeated cannot grow the output past it.
// Overlapping occurrences are replaced together, adjacent ones each. One
// pass, keeping no list of matches: its memory is the output's.
func redactMax(data []byte, forms []form, limit int) ([]byte, int, error) {
	var first [256]bool
	for _, f := range forms {
		first[f.b[0]] = true // a form never starts with an escape's digit
	}
	// longest is the length of the longest form at data[i:], 0 for none.
	longest := func(i int) int {
		if !first[data[i]] {
			return 0
		}
		for _, f := range forms { // longest first
			if f.match(data[i:]) {
				return len(f.b)
			}
		}
		return 0
	}
	var out bytes.Buffer
	count := 0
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
		if count == 0 {
			out.Grow(len(data))
		}
		count++
		out.Write(data[pos:i])
		out.WriteString(Mark)
		pos, i = end, end
		if limit >= 0 && out.Len() > limit {
			clear(out.Bytes())
			return nil, count, ErrTooLong
		}
	}
	if count == 0 {
		if limit >= 0 && len(data) > limit {
			return nil, 0, ErrTooLong
		}
		return data, 0, nil
	}
	out.Write(data[pos:])
	if limit >= 0 && out.Len() > limit {
		clear(out.Bytes())
		return nil, count, ErrTooLong
	}
	return out.Bytes(), count, nil
}

// Set is a value's forms, for redacting many outputs with one value. Its
// forms sit behind a pointer, so a Set printed by reflection (inside a
// struct that holds it unexported) shows an address, never the value. A
// zero or cleared Set redacts nothing.
type Set struct{ f *forms }

type forms struct{ list []form }

// NewSet is value's forms; the caller clears value, and Clear clears the
// set's copies.
func NewSet(value []byte) Set { return Set{f: &forms{list: formsOf(value)}} }

// MaxValue bounds the value a run's Set is made for: the vault's own
// limit on an item's value (VAULT-MESSAGING §10, 16 KiB per value). The
// cost of redacting grows with the value's length, so a longer value is
// refused rather than redacted slowly.
const MaxValue = 16 << 10

// ErrValue: a run's value is empty, so nothing could be redacted, or
// longer than MaxValue.
var ErrValue = errors.New("the value can't be redacted")

// NewRunSet is NewSet for a run's value: refused (ErrValue) when empty
// or longer than MaxValue. Its error never holds the value.
func NewRunSet(value []byte) (Set, error) {
	if len(value) == 0 {
		return Set{}, fmt.Errorf("%w: it is empty", ErrValue)
	}
	if len(value) > MaxValue {
		return Set{}, fmt.Errorf("%w: it is %d bytes, more than %d", ErrValue, len(value), MaxValue)
	}
	return NewSet(value), nil
}

// Empty says the set redacts nothing: zero, cleared, or made for an empty
// value.
func (s Set) Empty() bool { return len(s.list()) == 0 }

func (s Set) list() []form {
	if s.f == nil {
		return nil
	}
	return s.f.list
}

// Redact returns data with every occurrence of the value's forms
// replaced with Mark, and whether any was found.
func (s Set) Redact(data []byte) ([]byte, bool) {
	out, n, _ := redactMax(data, s.list(), -1)
	return out, n > 0
}

// RedactCount is Redact, saying how many occurrences it replaced (the
// answer's `redacted`, AGENT-PLAN §4.9 "The output"). Occurrences that
// overlap are one replacement.
func (s Set) RedactCount(data []byte) ([]byte, int) {
	out, n, _ := redactMax(data, s.list(), -1)
	return out, n
}

// RedactMax is Redact, stopping with ErrTooLong as soon as the result
// would pass limit (a negative limit: none); the limit applies whether or
// not anything is found, and to a zero or cleared Set too.
func (s Set) RedactMax(data []byte, limit int) ([]byte, bool, error) {
	out, n, err := redactMax(data, s.list(), limit)
	return out, n > 0, err
}

// Clear overwrites the set's forms and empties it.
func (s Set) Clear() {
	if s.f == nil {
		return
	}
	for _, f := range s.f.list {
		clear(f.b)
	}
	s.f.list = nil
}

// String keeps a value's forms out of a formatted string.
func (Set) String() string { return "redact.Set" }

// Format writes String for every verb.
func (s Set) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(s.String())) }

// PartialTail is how many bytes at the end of data could be the start
// of one of the value's forms: the longest end of data that is a proper
// prefix of a form, compared with case folded everywhere (so it is never
// shorter than the exact answer). A capture that is not the whole of
// what the program wrote can end inside an occurrence, which redaction
// does not replace: the caller withholds this many bytes. Its cost is
// linear in the forms' lengths.
func (s Set) PartialTail(data []byte) int {
	longest := 0
	for _, f := range s.list() {
		if k := prefixTail(data, f.b); k > longest {
			longest = k
		}
	}
	return longest
}

// prefixTail is the length of the longest end of data that is a proper
// prefix of p (len(p)-1 at most), bytes compared with ASCII case folded:
// Knuth-Morris-Pratt over the last len(p)-1 bytes of data.
func prefixTail(data, p []byte) int {
	if len(p) < 2 || len(data) == 0 {
		return 0
	}
	fail := make([]int, len(p))
	for i, k := 1, 0; i < len(p); i++ {
		for k > 0 && lower(p[i]) != lower(p[k]) {
			k = fail[k-1]
		}
		if lower(p[i]) == lower(p[k]) {
			k++
		}
		fail[i] = k
	}
	start := max(0, len(data)-(len(p)-1))
	k := 0
	for _, c := range data[start:] {
		for k > 0 && (k == len(p) || lower(c) != lower(p[k])) {
			k = fail[k-1]
		}
		if lower(c) == lower(p[k]) {
			k++
		}
	}
	if k == len(p) {
		k = fail[k-1]
	}
	return k
}

// Span is a part of data: plain bytes, or an occurrence (Mark) to be
// replaced with Mark.
type Span struct {
	Start, End int
	Mark       bool
}

// Spans splits data[:end] into plain spans and occurrences, as Redact
// finds them (overlapping occurrences together), and counts the
// occurrences. An occurrence that starts before end is kept whole, even
// where it runs past end; nothing else at or past end is in a span. The
// caller turns each plain span into text on its own, so occurrences are
// never scanned again and a cut inside a character in one span cannot
// hide a match.
func (s Set) Spans(data []byte, end int) ([]Span, int) {
	end = min(max(end, 0), len(data))
	forms := s.list()
	var first [256]bool
	for _, f := range forms {
		first[f.b[0]] = true
	}
	longest := func(i int) int {
		if !first[data[i]] {
			return 0
		}
		for _, f := range forms { // longest first
			if f.match(data[i:]) {
				return len(f.b)
			}
		}
		return 0
	}
	var spans []Span
	count, pos := 0, 0
	for i := 0; i < end; {
		n := longest(i)
		if n == 0 {
			i++
			continue
		}
		e := i + n
		for j := i + 1; j < e; j++ {
			e = max(e, j+longest(j))
		}
		if pos < i {
			spans = append(spans, Span{Start: pos, End: i})
		}
		spans = append(spans, Span{Start: i, End: e, Mark: true})
		count++
		pos, i = e, e
	}
	if pos < end {
		spans = append(spans, Span{Start: pos, End: end})
	}
	return spans, count
}
