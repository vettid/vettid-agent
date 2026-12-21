package proxy

import (
	"bytes"
	"errors"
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
func (r *redactor) hidesIn(name string) bool {
	b := []byte(name)
	defer clear(b)
	return r.set.ContainsFold(b)
}

// hold is how many bytes a stream holds back: the longest form's length
// less one (§4.9 "Redaction"), whatever the bytes are.
func (r *redactor) hold() int { return max(r.set.Longest()-1, 0) }

// clear zeroes the forms.
func (r *redactor) clear() { r.set.Clear() }

// stream redacts a body read in pieces through a sliding window (§4.9
// "Redaction"), and passes on exactly what redacting the whole body would
// give. It holds back the last hold() raw bytes, whatever they are: an
// occurrence that starts before that point is complete in what it has
// read, so it is found. A run of overlapping occurrences that starts
// before that point and ends past it is held whole, from its start,
// until it ends at or before that point: then every occurrence that
// overlaps it starts before that point too, and so is complete and in
// the run. What it holds depends on the bytes only through complete
// occurrences, never on a partial match.
//
// A held run is scanned once: each feed goes on from where the last one
// stopped. A run longer than runRoom (64 KiB) cuts the answer, on its
// length alone: occurrences of forms that overlap themselves or one
// another, chained, make one. Open refuses a value whose longest form is
// longer than runRoom, so a single occurrence never does. Each read is
// taken in parts that fit, so whether the answer is cut depends on the
// bytes, not on how the host's writes were split.
type stream struct {
	r       *redactor
	pending []byte // the raw bytes held: hold(), or a run and what follows it
	run     int    // held: the run is pending[:run]; 0 when none is held
	next    int    // held: the first place in the run not yet scanned for a longer one
	work    int    // places scanned, for tests
}

// runRoom is the longest run of occurrences a stream holds; its buffer
// has room for that, hold() and one piece. A package variable tests
// shorten; no test that changes it runs in parallel.
var runRoom = 64 << 10

// errRunTooLong: a run of overlapping occurrences outgrew the stream.
var errRunTooLong = errors.New("proxy: a run of occurrences of the value is too long to hold")

// newStream makes a stream whose held bytes never move: its buffer has
// room for what it holds, a run, and one piece of at most piece bytes.
func newStream(r *redactor, piece int) *stream {
	return &stream{r: r, pending: make([]byte, 0, r.hold()+piece+runRoom)}
}

// feed takes the next piece and returns what may be passed on, in a
// buffer of its own (the caller zeroes it once written), or nil; or
// errRunTooLong, when the answer must be cut. The piece is taken in
// parts that fit the free room, each handled before the next.
func (s *stream) feed(p []byte) ([]byte, error) {
	var out []byte
	for len(p) > 0 {
		free := cap(s.pending) - len(s.pending)
		if free == 0 {
			clear(out)
			return nil, errRunTooLong
		}
		n := min(free, len(p))
		s.pending = append(s.pending, p[:n]...)
		p = p[n:]
		part, err := s.step()
		if err != nil {
			clear(out)
			return nil, err
		}
		if len(part) > 0 {
			if out == nil {
				out = part
			} else {
				grown := append(out, part...)
				if &grown[0] != &out[0] {
					clear(out) // the old buffer, left behind by the growth
				}
				out = grown
				clear(part)
			}
		}
	}
	return out, nil
}

// step passes on what it can of what is held, or gives errRunTooLong.
func (s *stream) step() ([]byte, error) {
	cut := len(s.pending) - s.r.hold()
	if s.run > 0 {
		// Go on scanning the held run where the last step stopped, at
		// places whose every form has been read whole.
		for ; s.next < s.run && s.next < cut; s.next++ {
			s.work++
			s.run = max(s.run, s.next+s.r.set.LongestAt(s.pending, s.next))
		}
		if s.run > runRoom {
			return nil, errRunTooLong
		}
		if s.run > cut {
			return nil, nil // still held
		}
		s.run, s.next = 0, 0 // released: it ends before the hold
	}
	if cut <= 0 {
		return nil, nil
	}
	s.work += cut
	spans, _ := s.r.set.Spans(s.pending, cut)
	for _, sp := range spans {
		if sp.Mark && sp.End-sp.Start > runRoom {
			return nil, errRunTooLong // whether it was held or came whole
		}
	}
	if n := len(spans); n > 0 && spans[n-1].Mark && spans[n-1].End > cut {
		// Held whole until it ends before the hold; the places before
		// the hold are scanned already.
		start := spans[n-1].Start
		s.run, s.next = spans[n-1].End-start, cut-start
		cut = start
	}
	if cut == 0 {
		return nil, nil
	}
	out := s.r.all(s.pending[:cut])
	if sameStart(out, s.pending[:cut]) {
		out = slices.Clone(out)
	}
	rest := copy(s.pending, s.pending[cut:])
	clear(s.pending[rest:])
	s.pending = s.pending[:rest]
	return out, nil
}

// sameStart reports whether a and b are the same buffer (redaction
// returns its input when it replaces nothing).
func sameStart(a, b []byte) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// end returns the rest, redacted, once the body has ended; or
// errRunTooLong for a run in it longer than runRoom, as feed would.
func (s *stream) end() ([]byte, error) {
	spans, _ := s.r.set.Spans(s.pending, len(s.pending))
	for _, sp := range spans {
		if sp.Mark && sp.End-sp.Start > runRoom {
			s.wipe()
			return nil, errRunTooLong
		}
	}
	out := s.r.all(s.pending)
	if sameStart(out, s.pending) {
		out = slices.Clone(out)
	}
	s.wipe()
	return out, nil
}

// wipe zeroes what is held.
func (s *stream) wipe() {
	clear(s.pending[:cap(s.pending)])
	s.pending = s.pending[:0]
	s.run, s.next = 0, 0
}
