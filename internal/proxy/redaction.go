package proxy

import (
	"bytes"
	"slices"

	"github.com/vettid/vettid-agent/internal/redact"
)

// redactor replaces the secret in what the host answers (§4.9 "Echoes",
// "Redaction"): every form internal/redact knows (the bytes, base64,
// hex, percent and JSON forms) of each of the value, the prefix and value
// together (the header's whole field value), and each of those with the
// spaces and tabs HTTP trims from a field's ends removed. The forms of
// all four texts are one set, matched in one pass, longest first, with
// overlapping occurrences replaced together: an echo of the whole field
// becomes one [REDACTED]. An empty value leaves nothing to redact: the
// prefix alone is not secret (it is shown on the approval).
type redactor struct{ set redact.Set }

func newRedactor(prefix, value []byte) *redactor {
	r := &redactor{}
	if len(value) == 0 {
		return r
	}
	whole := make([]byte, 0, len(prefix)+len(value))
	whole = append(append(whole, prefix...), value...)
	defer clear(whole)
	var texts [][]byte
	for _, t := range [][]byte{whole, trimOWS(whole), value, trimOWS(value)} {
		if len(t) > 0 && !slices.ContainsFunc(texts, func(u []byte) bool { return bytes.Equal(u, t) }) {
			texts = append(texts, t)
		}
	}
	sets := make([]redact.Set, 0, len(texts))
	for _, t := range texts {
		sets = append(sets, redact.NewSet(t))
	}
	r.set = redact.Merge(sets...)
	return r
}

// trimOWS is b without the spaces and tabs at its ends (RFC 9110 §5.5:
// a field value's surrounding whitespace is not part of it).
func trimOWS(b []byte) []byte { return bytes.Trim(b, " \t") }

// all redacts data whole: data itself when nothing is replaced, else a
// new buffer. The caller's data is its own to zero.
func (r *redactor) all(data []byte) []byte {
	out, _ := r.set.Redact(data)
	return out
}

// text is all for a string: the copy it redacts is zeroed once the
// result is made. (The string given, net/http's, cannot be.)
func (r *redactor) text(s string) string {
	b := []byte(s)
	out := string(r.all(b))
	clear(b)
	return out
}

// hidesIn reports whether a form occurs in name with case folded: a
// header name net/http canonicalized may hold an echo in another case.
func (r *redactor) hidesIn(name string) bool { return r.set.ContainsFold([]byte(name)) }

// hold is how many bytes a stream holds back: the longest form's length
// less one (§4.9 "Redaction"), whatever the bytes are.
func (r *redactor) hold() int { return max(r.set.Longest()-1, 0) }

// clear zeroes the forms.
func (r *redactor) clear() { r.set.Clear() }

// stream redacts a body read in pieces through a sliding window (§4.9
// "Redaction"). It holds back the last hold() raw bytes, whatever they
// are, and passes on the rest, redacted: every occurrence that starts in
// what it passes on is complete in what it holds, so it is found. Where
// to cut depends on the bytes only through a complete occurrence: one
// that starts before the cut and runs past it (with the occurrences
// overlapping it) is passed on whole, as one [REDACTED], and the cut
// moves to its end.
//
// The result is what redacting the whole body gives, except where
// occurrences overlap in a run that crosses into bytes not yet read: the
// part already passed on was replaced, and a later occurrence that
// overlapped it passes only in part (for the value "abcab", the stream
// "abcabcab" can give a mark and then "cab"). No complete form passes.
type stream struct {
	r       *redactor
	pending []byte // the raw bytes held, at most hold() between feeds
}

// newStream makes a stream whose held bytes never move: its buffer has
// room for what it holds and one piece of at most piece bytes.
func newStream(r *redactor, piece int) *stream {
	return &stream{r: r, pending: make([]byte, 0, r.hold()+piece)}
}

// feed takes the next piece (at most the piece size newStream was given)
// and returns what may be passed on, in a buffer of its own (the caller
// zeroes it once written), or nil.
func (s *stream) feed(p []byte) []byte {
	s.pending = append(s.pending, p...)
	cut := len(s.pending) - s.r.hold()
	if cut <= 0 {
		return nil
	}
	spans, _ := s.r.set.Spans(s.pending, cut)
	if n := len(spans); n > 0 && spans[n-1].Mark {
		cut = max(cut, spans[n-1].End)
	}
	out := s.r.all(s.pending[:cut])
	if sameStart(out, s.pending[:cut]) {
		out = slices.Clone(out)
	}
	rest := copy(s.pending, s.pending[cut:])
	clear(s.pending[rest:])
	s.pending = s.pending[:rest]
	return out
}

// sameStart reports whether a and b are the same buffer (redaction
// returns its input when it replaces nothing).
func sameStart(a, b []byte) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// end returns the rest, redacted, once the body has ended.
func (s *stream) end() []byte {
	out := s.r.all(s.pending)
	if sameStart(out, s.pending) {
		out = slices.Clone(out)
	}
	s.wipe()
	return out
}

// wipe zeroes what is held.
func (s *stream) wipe() {
	clear(s.pending[:cap(s.pending)])
	s.pending = s.pending[:0]
}
