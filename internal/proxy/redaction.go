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

// all redacts data whole.
func (r *redactor) all(data []byte) []byte {
	for _, s := range r.sets {
		data, _ = s.Redact(data)
	}
	return data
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
// (below); past it the stream cuts as the redacted text allows.
const holdLimit = 1 << 20

// stream redacts a body read in pieces (§4.9: a sliding window), so
// that what it passes on is exactly what redacting the whole body would
// give. It holds the bytes not yet passed on, raw, and cuts them where
// nothing can be in progress: before the longest end that could still
// start a form of any text (so a form that is complete but could grow,
// base64 without its padding, waits for the rest), and only where
// redacting the two sides apart gives what redacting them together does
// (so no complete occurrence is split). Before the cut it passes on the
// redacted bytes, and keeps the rest raw for the next piece.
type stream struct {
	r       *redactor
	pending []byte
}

// feed takes the next piece and returns what may be passed on.
func (s *stream) feed(p []byte) []byte {
	s.pending = append(s.pending, p...)
	cut := len(s.pending) - s.r.tail(s.pending)
	if cut == 0 {
		return nil
	}
	head := s.r.all(slices.Clone(s.pending[:cut]))
	rest := s.r.all(slices.Clone(s.pending[cut:]))
	if whole := s.r.all(slices.Clone(s.pending)); !bytes.Equal(whole, append(slices.Clone(head), rest...)) {
		if len(s.pending) < holdLimit {
			return nil // an occurrence crosses the cut: wait for more
		}
		// A pathological body: cut after redacting, as a backstop.
		t := s.r.tail(whole)
		s.pending = slices.Clone(whole[len(whole)-t:])
		return whole[:len(whole)-t]
	}
	s.pending = slices.Clone(s.pending[cut:])
	return head
}

// end returns the rest, redacted, once the body has ended.
func (s *stream) end() []byte {
	out := s.r.all(s.pending)
	s.pending = nil
	return out
}
