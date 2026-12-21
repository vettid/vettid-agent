package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"net/url"
	"testing"
)

// TestStreamMatchesWhole: for values that do not overlap themselves,
// values with spaces HTTP trims, and short ones, a body made of their
// forms and noise, fed in pieces of random sizes (one byte included),
// gives exactly what redacting the whole body gives.
func TestStreamMatchesWhole(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	values := []string{" ab  ", "sk-0123", "x", "Bearer", "ab\t", "k3y-Value_9"}
	for _, value := range values {
		r := newRedactor([]byte(prefix), []byte(value))
		forms := []string{value, prefix + value, base64.StdEncoding.EncodeToString([]byte(value)),
			base64.RawURLEncoding.EncodeToString([]byte(prefix + value)), hex.EncodeToString([]byte(value)),
			url.QueryEscape(value), "[REDACTED]", "q", "z", " ", "=", "--"}
		for range 300 {
			var body []byte
			for range rng.IntN(12) {
				body = append(body, forms[rng.IntN(len(forms))]...)
			}
			want := r.all(bytes.Clone(body))
			got := streamed(r, body, rng, 7)
			if !bytes.Equal(got, want) {
				t.Fatalf("value %q, body %q: the stream gave %q, the whole %q", value, body, got, want)
			}
		}
		r.clear()
	}
}

// streamed feeds body to a new stream in pieces of random sizes, at most
// most bytes each, and gives all it passed on.
func streamed(r *redactor, body []byte, rng *rand.Rand, most int) []byte {
	s := newStream(r, most)
	var got []byte
	for rest := body; len(rest) > 0; {
		n := 1 + rng.IntN(min(len(rest), most))
		got = append(got, s.feed(rest[:n])...)
		rest = rest[n:]
	}
	return append(got, s.end()...)
}

// TestStreamNoFormPasses: for values that overlap themselves, in runs of
// occurrences that cross what the stream has read, no complete form of
// the value passes, though the result can differ from the whole body's.
func TestStreamNoFormPasses(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	for _, value := range []string{"abcab", "aa", "aba", "xyx", "abab", "aaaa"} {
		r := newRedactor(nil, []byte(value))
		for range 300 {
			var body []byte
			for range 4 + rng.IntN(40) {
				body = append(body, value[rng.IntN(len(value))])
			}
			body = append(body, value...)
			if got := streamed(r, body, rng, 5); bytes.Contains(got, []byte(value)) {
				t.Fatalf("value %q, body %q: the stream gave %q", value, body, got)
			}
		}
		r.clear()
	}
}

// TestStreamHoldFixed: what a stream passes on depends on how much it
// has read, not on whether the end of it could start a form (§4.9
// "Redaction"): for every end of a body, the length passed on is the
// body's less the hold, and the bytes are the same whether that end is a
// start of the value or other bytes of the same length.
func TestStreamHoldFixed(t *testing.T) {
	const value = "sk-Q7x2Lm9Pz4"
	r := newRedactor([]byte(prefix), []byte(value))
	defer r.clear()
	hold := r.hold()
	// The longest form of these texts is the hex of the whole field.
	if want := 2*len(prefix+value) - 1; hold != want {
		t.Fatalf("hold %d, want %d", hold, want)
	}
	filler := bytes.Repeat([]byte("0123456789"), 20)
	for k := 1; k < len(value); k++ {
		var outs [2][]byte
		for i, guess := range []string{value[:k], string(bytes.Repeat([]byte("#"), k))} {
			s := newStream(r, 1024)
			outs[i] = s.feed(append(bytes.Clone(filler), guess...))
			if spare := s.pending[len(s.pending):cap(s.pending)]; bytes.ContainsFunc(spare, func(r rune) bool { return r != 0 }) {
				t.Fatal("the bytes moved out of the held part were left behind")
			}
			s.wipe()
		}
		if len(outs[0]) != len(filler)+k-hold || !bytes.Equal(outs[0], outs[1]) {
			t.Fatalf("a %d-byte start of the value: passed %q, other bytes: %q (hold %d)", k, outs[0], outs[1], hold)
		}
	}
}

// TestStreamWipe: wipe zeroes the bytes a stream holds, and the spare
// room behind them, and leaves it holding none.
func TestStreamWipe(t *testing.T) {
	r := newRedactor([]byte(prefix), []byte("sk-Q7x2Lm9Pz4"))
	defer r.clear()
	s := newStream(r, 64)
	if out := s.feed([]byte("abc sk-Q7x2")); len(out) != 0 {
		t.Fatalf("passed %q", out)
	}
	held := s.pending[:cap(s.pending)]
	if !bytes.Contains(held, []byte("sk-Q7x2")) {
		t.Fatal("the stream holds no start of the value")
	}
	// Bytes in the spare room too, as a larger feed leaves before it is
	// cut back.
	for i := len(s.pending); i < cap(s.pending); i++ {
		held[i] = 'x'
	}
	s.wipe()
	if len(s.pending) != 0 || bytes.ContainsFunc(held, func(r rune) bool { return r != 0 }) {
		t.Errorf("after wipe: %d held, %q", len(s.pending), held)
	}
}

// TestRedactorTexts: the texts redacted are the value, the prefix and
// value, and each trimmed, in one set; an echo of the whole field is one
// mark; an empty value gives none.
func TestRedactorTexts(t *testing.T) {
	if r := newRedactor([]byte(prefix), nil); !r.set.Empty() || r.hold() != 0 {
		t.Errorf("an empty value: forms, hold %d", r.hold())
	}
	r := newRedactor([]byte(prefix), []byte(" v "))
	for _, in := range []string{"v", " v ", prefix + " v ", prefix + " v"} {
		if out := r.all([]byte("<" + in + ">")); string(out) != "<[REDACTED]>" {
			t.Errorf("%q: %q", in, out)
		}
	}
	r.clear()
	if !r.set.Empty() {
		t.Error("clear left forms")
	}
}
