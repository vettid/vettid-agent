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
// spaces and tabs HTTP trims from a field's ends removed. The shortest
// texts are replaced first, so the result is the same whether a body is
// redacted whole or in pieces: a stream sees a shorter text complete
// before a longer one that holds it, and replacing the longer first
// would leave the shorter one's surroundings (the trimmed spaces, or in
// base64 a character mixing their bits with the value's last byte)
// behind in a stream only. An echo of the whole field becomes the
// prefix and a [REDACTED]; the forms of the longer texts that do not hold
// the shorter one's (base64 of the whole field, say) are still replaced
// whole. An empty value leaves nothing to redact: the prefix alone is
// not secret (it is shown on the approval).
type redactor struct{ sets []redact.Set }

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
	slices.SortStableFunc(texts, func(a, b []byte) int { return len(a) - len(b) })
	for _, t := range texts {
		r.sets = append(r.sets, redact.NewSet(t))
	}
	return r
}

// trimOWS is b without the spaces and tabs at its ends (RFC 9110 §5.5:
// a field value's surrounding whitespace is not part of it).
func trimOWS(b []byte) []byte { return bytes.Trim(b, " \t") }

// all redacts data whole. Each set's pass makes a new buffer when it
// replaces anything; the ones between passes still hold forms of the
// longer texts, and are zeroed. The caller's data is its own to zero.
func (r *redactor) all(data []byte) []byte {
	out, _ := r.allMax(data, -1)
	return out
}

// allMax is all, refused (redact.ErrTooLong) once the result would pass
// limit bytes (a negative limit: none): a short value echoed often grows
// the output.
func (r *redactor) allMax(data []byte, limit int) ([]byte, error) {
	cur := data
	for _, s := range r.sets {
		next, _, err := s.RedactMax(cur, limit)
		if err != nil {
			if !sameStart(cur, data) {
				clear(cur)
			}
			return nil, err
		}
		if !sameStart(next, cur) && !sameStart(cur, data) {
			clear(cur)
		}
		cur = next
	}
	return cur, nil
}

// sameStart reports whether a and b are the same buffer (redaction
// returns its input when it replaces nothing).
func sameStart(a, b []byte) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// tail is how many bytes at the end of data could start a form of any
// text: a stream holds them back until more comes.
func (r *redactor) tail(data []byte) int {
	n := 0
	for _, s := range r.sets {
		n = max(n, s.PartialTail(data))
	}
	return n
}

// clear zeroes every set's forms.
func (r *redactor) clear() {
	for _, s := range r.sets {
		s.Clear()
	}
	r.sets = nil
}

// holdLimit bounds what a stream holds back while no cut is safe
// (below); past it the stream takes the backstop. A test lowers it.
var holdLimit = 1 << 20

// stream redacts a body read in pieces (§4.9: a sliding window). It
// holds the bytes not yet passed on, raw, and cuts them where nothing
// can be in progress: before the longest end that could still start a
// form of any text (so a form that is complete but could grow, base64
// without its padding, waits for the rest), and only where redacting the
// two sides apart gives what redacting them together does (so no
// complete occurrence is split). Before the cut it passes on the
// redacted bytes, and keeps the rest raw for the next piece. Below
// holdLimit, what it passes on is exactly what redacting the whole body
// would give.
//
// Past holdLimit with no such cut (occurrences overlapping in a chain
// that keeps growing, such as a long run of one byte for a value of
// that byte repeated), the backstop redacts what it holds, passes on all
// but the end that could still start a form, and keeps that end, now
// redacted text, as the start of what it holds next. No complete form
// passes, but the result can differ from the whole body's: a chain
// redacted whole becomes several marks, and an occurrence that overlaps
// one already replaced can pass in part (for the value "abcab", the
// stream "abcabcab" can give a mark and then "cab").
type stream struct {
	r       *redactor
	pending []byte
}

// feed takes the next piece and returns what may be passed on, in a
// buffer of its own (the caller zeroes it once written).
func (s *stream) feed(p []byte) []byte {
	s.pending = append(s.pending, p...)
	cut := len(s.pending) - s.r.tail(s.pending)
	if cut == 0 {
		return nil
	}
	head := s.redacted(s.pending[:cut])
	rest := s.redacted(s.pending[cut:])
	whole := s.redacted(s.pending)
	joined := append(slices.Clone(head), rest...)
	same := bytes.Equal(whole, joined)
	clear(joined)
	clear(rest)
	if !same {
		clear(head)
		if len(s.pending) < holdLimit {
			clear(whole)
			return nil // an occurrence crosses the cut: wait for more
		}
		t := s.r.tail(whole)
		s.keep(whole[len(whole)-t:])
		out := slices.Clone(whole[:len(whole)-t])
		clear(whole)
		return out
	}
	clear(whole)
	s.keep(s.pending[cut:])
	return head
}

// redacted is b redacted, in a buffer of its own.
func (s *stream) redacted(b []byte) []byte {
	c := slices.Clone(b)
	out := s.r.all(c)
	if !sameStart(out, c) {
		clear(c)
	}
	return out
}

// keep makes b, a part of what is held or of a buffer about to be
// zeroed, the whole of what is held, zeroing the old buffer.
func (s *stream) keep(b []byte) {
	next := slices.Clone(b)
	clear(s.pending)
	s.pending = next
}

// end returns the rest, redacted, once the body has ended.
func (s *stream) end() []byte {
	out := s.redacted(s.pending)
	s.wipe()
	return out
}

// wipe zeroes what is held.
func (s *stream) wipe() {
	clear(s.pending[:cap(s.pending)])
	s.pending = nil
}
