// Package redact replaces a secret value in bytes a run produced
// (AGENT-PLAN §4.9 "Redaction"): every occurrence of the value's bytes,
// its base64 (standard and URL-safe, each with and without padding), its
// hex (lower and upper case), its percent-encoding (RFC 3986 unreserved
// characters kept, hex digits in either case) and form encoding (`+` for
// a space), and its JSON string escaping as Go's encoding/json writes it
// (with and without its HTML escaping, with and without `\/`, and with
// control characters as `\u00XX`), is replaced with [REDACTED]. A U+FFFD
// in a JSON form is matched written as the character and as the escape
// `\uFFFD`. A value that is not UTF-8 also has its bytes with the invalid
// ones as U+FFFD, one per invalid byte (Go's rule) and one per maximal
// ill-formed subpart (Unicode's recommended practice), and the JSON forms
// of each, an invalid part written either way; these are built here, not
// by encoding/json, so they are the same on every Go version. The hex
// digits of a percent escape and of a JSON `\uXXXX` escape match in either
// case, digit by digit. It does not find other encodings: compressed or
// encrypted bytes, base64 of a longer text holding the value at another
// offset, or part of the value. A short value is still redacted, and may
// also replace unrelated text. Its cost is linear in the data's length
// for a given value, and grows with the number of the value's forms (see
// match.go); building a set grows with the value's length, which the
// caller bounds. A Set may be read by several goroutines at once; Clear,
// and Merge of it, only when no reader is left.
package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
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

// scratchCleared, if set, is told for each scratch buffer formsOf makes
// (each decoding's tokens, jsonForms' all and joined) whether it is all
// zeros where formsOf is done with it; tests only. Only a bool leaves, so
// the buffers do not escape for it.
var scratchCleared func(what string, zero bool)

func noteCleared(what string, bs ...[]byte) {
	if scratchCleared == nil {
		return
	}
	zero := true
	for _, b := range bs {
		for _, c := range b {
			zero = zero && c == 0
		}
	}
	scratchCleared(what, zero)
}

// formsOf is every form of value, longest first, each once; none for an
// empty value. Every form is built in bytes, in a buffer sized before it
// is filled (so no copy is left behind by a buffer that grew), and every
// buffer that does not become a form is cleared: no copy of the value or
// of a form is kept anywhere a later Clear does not reach (no string, no
// map key).
func formsOf(value []byte) []form {
	if len(value) == 0 {
		return nil
	}
	var all []form
	// own adds b, which the form then owns.
	own := func(b []byte) {
		if len(b) > 0 {
			all = append(all, form{b: b, fold: make([]bool, len(b))})
		}
	}
	plain := func(b []byte) { own(append(make([]byte, 0, len(b)), b...)) }
	plain(value)
	// A value that is not UTF-8, with its invalid bytes as U+FFFD, as a
	// program, or a reader of its output, often makes of it: one per
	// invalid byte (Go's rule), and one per maximal ill-formed subpart
	// (Unicode's recommended practice, used by .NET, Python, Rust and
	// browsers). Built here, so the same on every Go version.
	decodings := [][]token{tokens(value, false)}
	defer func() {
		for _, d := range decodings {
			for _, t := range d {
				clear(t.b)
			}
			if scratchCleared != nil {
				// Every byte of the decoding's buffer is in one token.
				for _, t := range d {
					noteCleared("tokens part", t.b)
				}
				noteCleared("tokens")
			}
		}
	}()
	if !utf8.Valid(value) {
		decodings = append(decodings, tokens(value, true))
		for _, d := range decodings {
			own(joinTokens(d))
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		b := make([]byte, enc.EncodedLen(len(value)))
		enc.Encode(b, value)
		own(b)
	}
	for _, upper := range []bool{false, true} {
		b := make([]byte, hex.EncodedLen(len(value)))
		hex.Encode(b, value)
		if upper {
			for k, c := range b {
				if c >= 'a' && c <= 'f' {
					b[k] = c - 'a' + 'A'
				}
			}
		}
		own(b)
	}
	all = append(all, percent(value, false), percent(value, true))
	for _, d := range decodings {
		all = append(all, jsonForms(d)...)
	}
	out := uniqueForms(all)
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].b) > len(out[j].b) })
	return out
}

// uniqueForms keeps each form once, in order: a later copy of an earlier
// one (the same bytes and fold flags) is dropped, and its bytes cleared.
func uniqueForms(all []form) []form {
	var out []form
	for _, f := range all {
		dup := slices.ContainsFunc(out, func(g form) bool { return bytes.Equal(f.b, g.b) && slices.Equal(f.fold, g.fold) })
		if dup {
			clear(f.b)
			continue
		}
		out = append(out, f)
	}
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
	f := form{b: make([]byte, 0, 3*len(value)), fold: make([]bool, 0, 3*len(value))}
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

// token is a part of a value: valid UTF-8 holding no U+FFFD (tokText),
// a U+FFFD the value holds (tokFFFD), or invalid bytes that a decoder
// writes as one U+FFFD (tokInvalid).
type token struct {
	kind int
	b    []byte
}

const (
	tokText = iota
	tokFFFD
	tokInvalid
)

// tokens splits value into tokens. Invalid bytes are one token each, as
// utf8.DecodeRune reads them, or, when maximal, one token per maximal
// ill-formed subpart (Unicode §3.9, "U+FFFD Substitution of Maximal
// Subparts"): the longest start of a well-formed sequence (Table 3-7)
// that does not finish, or a single byte that starts none.
func tokens(value []byte, maximal bool) []token {
	// Every byte of value goes into exactly one token, in order: one
	// buffer of len(value) holds them all, each token a part of it, so it
	// never grows (no copy left behind) and clearing the tokens clears it.
	buf := make([]byte, 0, len(value))
	var out []token
	add := func(kind int, b []byte) {
		start := len(buf)
		buf = append(buf, b...)
		if k := len(out); kind == tokText && k > 0 && out[k-1].kind == tokText {
			// The last token ends where this one starts: extend it.
			from := start - len(out[k-1].b)
			out[k-1].b = buf[from:len(buf):len(buf)]
			return
		}
		out = append(out, token{kind, buf[start:len(buf):len(buf)]})
	}
	for i := 0; i < len(value); {
		c, w := utf8.DecodeRune(value[i:])
		switch {
		case c == utf8.RuneError && w == 1:
			n := 1
			if maximal {
				n = illFormedSubpart(value[i:])
			}
			add(tokInvalid, value[i:i+n])
			i += n
		case c == utf8.RuneError:
			add(tokFFFD, value[i:i+w])
			i += w
		default:
			add(tokText, value[i:i+w])
			i += w
		}
	}
	return out
}

// IllFormedSubpart is the length of the maximal ill-formed subpart
// (Unicode §3.9) at the start of b, which does not start a well-formed
// sequence: what a decoder that writes one U+FFFD per subpart replaces.
func IllFormedSubpart(b []byte) int { return illFormedSubpart(b) }

// illFormedSubpart is the length of the maximal ill-formed subpart at
// the start of b, which does not start a well-formed sequence: its lead
// byte and the continuation bytes after it that Table 3-7 allows there,
// or 1.
func illFormedSubpart(b []byte) int {
	lo, hi, need := byte(0x80), byte(0xBF), 0
	switch c := b[0]; {
	case c >= 0xC2 && c <= 0xDF:
		need = 1
	case c == 0xE0:
		lo, need = 0xA0, 2
	case c >= 0xE1 && c <= 0xEC, c == 0xEE, c == 0xEF:
		need = 2
	case c == 0xED:
		hi, need = 0x9F, 2
	case c == 0xF0:
		lo, need = 0x90, 3
	case c >= 0xF1 && c <= 0xF3:
		need = 3
	case c == 0xF4:
		hi, need = 0x8F, 3
	default:
		return 1
	}
	n := 1
	for ; n <= need && n < len(b); n++ {
		if b[n] < lo || b[n] > hi {
			break
		}
		lo, hi = 0x80, 0xBF
	}
	return n
}

// joinTokens is the tokens with each invalid token as U+FFFD.
func joinTokens(ts []token) []byte {
	n := 0
	for _, t := range ts {
		n += max(len(t.b), utf8.RuneLen(utf8.RuneError))
	}
	out := make([]byte, 0, n)
	for _, t := range ts {
		if t.kind == tokInvalid {
			out = utf8.AppendRune(out, utf8.RuneError)
		} else {
			out = append(out, t.b...)
		}
	}
	return out
}

// jsonForms is the value split into tokens as a JSON string's contents
// (without its quotes), joined here: its text as encoding/json writes it
// (valid UTF-8, the same on every Go version; appendJSONText), with and
// without HTML escaping; each U+FFFD it holds, and each invalid token,
// written as the character or as the escape `\uFFFD`, each kind either
// way (encoding/json writes an invalid byte as the escape in Go 1.26 and
// as the character in 1.27, and a U+FFFD as the character); and each of
// those through jsonForm. Its own buffers are cleared before it returns.
func jsonForms(ts []token) []form {
	var out []form
	for _, html := range []bool{true, false} {
		// One buffer for every text token's escaped form (at most 6 bytes
		// per byte), each token a part of it: it never grows, and clearing
		// it clears them all.
		size := 0
		for _, t := range ts {
			if t.kind == tokText {
				size += 6 * len(t.b)
			}
		}
		all := make([]byte, 0, size)
		text := make([][]byte, len(ts))
		n := 0
		for k, t := range ts {
			if t.kind == tokText {
				start := len(all)
				all = appendJSONText(all, t.b, html)
				text[k] = all[start:len(all):len(all)]
				n += len(text[k])
			} else {
				n += len(`\ufffd`)
			}
		}
		for _, escFFFD := range []bool{false, true} {
			for _, escInvalid := range []bool{false, true} {
				joined := make([]byte, 0, n)
				for k, t := range ts {
					switch esc := (t.kind == tokFFFD && escFFFD) || (t.kind == tokInvalid && escInvalid); {
					case t.kind == tokText:
						joined = append(joined, text[k]...)
					case esc:
						joined = append(joined, `\ufffd`...)
					default:
						joined = utf8.AppendRune(joined, utf8.RuneError)
					}
				}
				for _, long := range []bool{false, true} {
					for _, slash := range []bool{false, true} {
						out = append(out, jsonForm(joined, long, slash))
					}
				}
				clear(joined)
				noteCleared("joined", joined[:cap(joined)])
			}
		}
		clear(all[:cap(all)])
		noteCleared("all", all[:cap(all)])
	}
	return out
}

// appendJSONText appends s, valid UTF-8, as encoding/json writes a
// string's contents (without its quotes): `"` and `\` escaped, `\b`,
// `\f`, `\n`, `\r` and `\t` short, every other control character as
// `\u00xx` (lower-case hex), U+2028 and U+2029 as `\u2028` and `\u2029`,
// and, when html, `<`, `>` and `&` as `\u003c`, `\u003e` and `\u0026`.
// It writes at most 6 bytes per byte of s.
func appendJSONText(dst, s []byte, html bool) []byte {
	const hexDigits = "0123456789abcdef"
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\':
				dst = append(dst, '\\', c)
			case c == '\b':
				dst = append(dst, '\\', 'b')
			case c == '\f':
				dst = append(dst, '\\', 'f')
			case c == '\n':
				dst = append(dst, '\\', 'n')
			case c == '\r':
				dst = append(dst, '\\', 'r')
			case c == '\t':
				dst = append(dst, '\\', 't')
			case c < 0x20 || (html && (c == '<' || c == '>' || c == '&')):
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xF])
			default:
				dst = append(dst, c)
			}
			i++
			continue
		}
		r, w := utf8.DecodeRune(s[i:])
		if r == '\u2028' || r == '\u2029' {
			dst = append(dst, '\\', 'u', '2', '0', '2', hexDigits[r&0xF])
		} else {
			dst = append(dst, s[i:i+w]...)
		}
		i += w
	}
	return dst
}

// jsonForm rewrites a JSON string's contents escape by escape (so an
// escaped backslash followed by a letter is left alone): long writes each
// short escape as `\u00XX`, slash writes `/` as `\/`; the four hex digits
// of each `\uXXXX` are marked to match in either case. Its buffer is sized
// before it is filled (at most 3 bytes per byte of s).
func jsonForm(s []byte, long, slash bool) form {
	const hexDigits = "0123456789ABCDEF"
	f := form{b: make([]byte, 0, 3*len(s)), fold: make([]bool, 0, 3*len(s))}
	add := func(fold bool, b ...byte) {
		f.b = append(f.b, b...)
		for range b {
			f.fold = append(f.fold, fold)
		}
	}
	// uXXXX adds `\u` and four hex digits, the digits folded.
	uXXXX := func(d0, d1, d2, d3 byte) {
		add(false, '\\', 'u')
		add(true, d0, d1, d2, d3)
	}
	upper := func(c byte) byte {
		if c >= 'a' && c <= 'f' {
			return c - 'a' + 'A'
		}
		return c
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '/' && slash:
			add(false, '\\', '/')
		case c != '\\' || i+1 == len(s):
			add(false, c)
		case s[i+1] == 'u' && i+6 <= len(s):
			uXXXX(upper(s[i+2]), upper(s[i+3]), upper(s[i+4]), upper(s[i+5]))
			i += 5
		default:
			if v, ok := shortEscape(s[i+1]); ok && long {
				uXXXX('0', '0', hexDigits[v>>4], hexDigits[v&0xF])
			} else {
				add(false, s[i], s[i+1])
			}
			i++
		}
	}
	return f
}

// shortEscape is the byte a JSON short escape `\x` (b, f, n, r or t)
// stands for.
func shortEscape(x byte) (byte, bool) {
	switch x {
	case 'b':
		return 8, true
	case 'f':
		return 12, true
	case 'n':
		return 10, true
	case 'r':
		return 13, true
	case 't':
		return 9, true
	}
	return 0, false
}

// ErrTooLong: the redacted bytes would pass the limit.
var ErrTooLong = errors.New("the redacted bytes pass the limit")

// redactMax replaces every occurrence of any of forms with Mark, and says
// how many it replaced, stopping with ErrTooLong as soon as the result
// would pass limit (a negative limit: none), whether or not anything was
// found, so a short value repeated cannot grow the output past it.
// Overlapping occurrences are replaced together, adjacent ones each. One
// pass, keeping no list of matches: its memory is the output's.
func redactMax(data []byte, list []form, m *matcher, limit int) ([]byte, int, error) {
	// longest is the length of the longest form at data[i:], 0 for none,
	// asked for each i in order.
	fd := newFinder(list, m, data)
	defer fd.done()
	longest := fd.at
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

type forms struct {
	list []form
	m    *matcher // finds them; holds copies of some
}

func newForms(list []form) *forms { return &forms{list: list, m: newMatcher(list)} }

// NewSet is value's forms; the caller clears value, and Clear clears the
// set's copies.
func NewSet(value []byte) Set { return Set{f: newForms(formsOf(value))} }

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

func (s Set) matcher() *matcher {
	if s.f == nil {
		return nil
	}
	return s.f.m
}

// Redact returns data with every occurrence of the value's forms
// replaced with Mark, and whether any was found.
func (s Set) Redact(data []byte) ([]byte, bool) {
	out, n, _ := redactMax(data, s.list(), s.matcher(), -1)
	return out, n > 0
}

// RedactCount is Redact, saying how many occurrences it replaced (the
// answer's `redacted`, AGENT-PLAN §4.9 "The output"). Occurrences that
// overlap are one replacement.
func (s Set) RedactCount(data []byte) ([]byte, int) {
	out, n, _ := redactMax(data, s.list(), s.matcher(), -1)
	return out, n
}

// RedactMax is Redact, stopping with ErrTooLong as soon as the result
// would pass limit (a negative limit: none); the limit applies whether or
// not anything is found, and to a zero or cleared Set too.
func (s Set) RedactMax(data []byte, limit int) ([]byte, bool, error) {
	out, n, err := redactMax(data, s.list(), s.matcher(), limit)
	return out, n > 0, err
}

// Clear overwrites the set's forms (their bytes and fold flags) and
// empties it, once no call that reads the set is still running (one
// running may then fail). It reaches the heap buffers the forms were built in; a
// copy the compiler kept on a stack while building them is not reached.
func (s Set) Clear() {
	if s.f == nil {
		return
	}
	for _, f := range s.f.list {
		clear(f.b)
		clear(f.fold)
	}
	s.f.list = nil
	s.f.m.clear()
	s.f.m = nil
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
	fd := newFinder(s.list(), s.matcher(), data)
	defer fd.done()
	longest := fd.at // each i in order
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

// LongestAt is the length of the longest form that occurs whole at
// data[i:], as Redact and Spans choose it, or 0 for none.
func (s Set) LongestAt(data []byte, i int) int {
	for _, f := range s.list() { // longest first
		if f.match(data[i:]) {
			return len(f.b)
		}
	}
	return 0
}

// Merge is one Set holding the forms of every set given, each once,
// longest first, so one pass finds an occurrence of any of them
// (overlapping ones together, as Redact does). The forms move: the sets
// given are left empty, and the merged Set's Clear clears them all. Like
// Clear, it is called once nothing still reads the sets given.
func Merge(sets ...Set) Set {
	var all []form
	for _, s := range sets {
		all = append(all, s.list()...)
		if s.f != nil {
			s.f.list = nil
			s.f.m.clear() // its copies: the merged set makes its own
			s.f.m = nil
		}
	}
	out := uniqueForms(all)
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].b) > len(out[j].b) })
	return Set{f: newForms(out)}
}

// Longest is the length of the set's longest form, 0 for an empty set:
// a stream that holds back this many bytes less one sees every
// occurrence that starts before what it passes on.
func (s Set) Longest() int {
	if l := s.list(); len(l) > 0 {
		return len(l[0].b)
	}
	return 0
}

// ContainsFold reports whether any form occurs in data with ASCII case
// folded everywhere (for text whose case may have been changed, such as
// a header name net/http canonicalized).
func (s Set) ContainsFold(data []byte) bool {
	for _, f := range s.list() {
		for i := 0; i+len(f.b) <= len(data); i++ {
			k := 0
			for k < len(f.b) && lower(data[i+k]) == lower(f.b[k]) {
				k++
			}
			if k == len(f.b) {
				return true
			}
		}
	}
	return false
}
