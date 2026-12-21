package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"net/url"
	"testing"
)

// TestStreamMatchesWhole: for values that overlap themselves, values
// with spaces HTTP trims, and short ones, a body made of their forms and
// noise, fed in pieces of random sizes (one byte included), gives exactly
// what redacting the whole body gives.
func TestStreamMatchesWhole(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	values := []string{"aba", "abab", "aaaa", " ab  ", "sk-0123", "x", "Bearer", "ab\t"}
	for _, value := range values {
		r := newRedactor([]byte(prefix), []byte(value))
		forms := []string{value, prefix + value, base64.StdEncoding.EncodeToString([]byte(value)),
			base64.RawURLEncoding.EncodeToString([]byte(prefix + value)), hex.EncodeToString([]byte(value)),
			url.QueryEscape(value), "[REDACTED]", "a", "b", " ", "=", "abab"}
		for range 200 {
			var body []byte
			for range rng.IntN(12) {
				body = append(body, forms[rng.IntN(len(forms))]...)
			}
			want := r.all(bytes.Clone(body))
			s := &stream{r: r}
			var got []byte
			for rest := body; len(rest) > 0; {
				n := 1 + rng.IntN(min(len(rest), 7))
				got = append(got, s.feed(rest[:n])...)
				rest = rest[n:]
			}
			got = append(got, s.end()...)
			if !bytes.Equal(got, want) {
				t.Fatalf("value %q, body %q: the stream gave %q, the whole %q", value, body, got, want)
			}
		}
		r.clear()
	}
}

// TestRedactorTexts: the texts redacted are the value, the prefix and
// value, and each trimmed, each once, shortest first; an empty value
// gives none.
func TestRedactorTexts(t *testing.T) {
	if r := newRedactor([]byte(prefix), nil); len(r.sets) != 0 {
		t.Errorf("an empty value: %d sets", len(r.sets))
	}
	// "v" and "Bearer v": trimming changes neither.
	if r := newRedactor([]byte(prefix), []byte("v")); len(r.sets) != 2 {
		t.Errorf("a plain value: %d sets", len(r.sets))
	}
	// " v ": four texts.
	r := newRedactor([]byte(prefix), []byte(" v "))
	if len(r.sets) != 4 {
		t.Fatalf("a spaced value: %d sets", len(r.sets))
	}
	// Shortest first: "v" alone is replaced by the first set.
	if out, _ := r.sets[0].Redact([]byte("v")); string(out) != "[REDACTED]" {
		t.Errorf("the first set does not replace the trimmed value: %q", out)
	}
	r.clear()
	if len(r.sets) != 0 {
		t.Error("clear left sets")
	}
}

// TestStreamBackstop: past holdLimit, with occurrences chained so no cut
// is safe, the stream still passes on no complete form of the value.
func TestStreamBackstop(t *testing.T) {
	holdLimit = 16
	t.Cleanup(func() { holdLimit = 1 << 20 })
	rng := rand.New(rand.NewPCG(3, 4))
	for _, value := range []string{"abcab", "aa", "aba", "xyx"} {
		r := newRedactor(nil, []byte(value))
		for range 300 {
			var body []byte
			for range 4 + rng.IntN(40) {
				body = append(body, value[rng.IntN(len(value))])
			}
			body = append(body, value...)
			s := &stream{r: r}
			var got []byte
			for rest := body; len(rest) > 0; {
				n := 1 + rng.IntN(min(len(rest), 5))
				got = append(got, s.feed(rest[:n])...)
				rest = rest[n:]
			}
			got = append(got, s.end()...)
			if bytes.Contains(got, []byte(value)) {
				t.Fatalf("value %q, body %q: the stream gave %q", value, body, got)
			}
		}
		r.clear()
	}
}
