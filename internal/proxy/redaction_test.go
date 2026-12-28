package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"net/url"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/redact"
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
			got := streamed(t, r, body, rng, 7)
			if !bytes.Equal(got, want) {
				t.Fatalf("value %q, body %q: the stream gave %q, the whole %q", value, body, got, want)
			}
		}
		r.clear()
	}
}

// streamed feeds body to a new stream in pieces of random sizes, at most
// most bytes each, and gives all it passed on.
func streamed(t *testing.T, r *redactor, body []byte, rng *rand.Rand, most int) []byte {
	t.Helper()
	s := newStream(r, most)
	var got []byte
	for rest := body; len(rest) > 0; {
		n := 1 + rng.IntN(min(len(rest), most))
		out, err := s.feed(rest[:n])
		if err != nil {
			t.Fatalf("body %q: %v", body, err)
		}
		got = append(got, out...)
		rest = rest[n:]
	}
	return append(got, ended(t, s)...)
}

// ended is s.end(), failing the test on an error.
func ended(t *testing.T, s *stream) []byte {
	t.Helper()
	out, err := s.end()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// chain is copies of f, each overlapping the one before by the longest
// border f has (its longest proper prefix that is also a suffix), or
// back to back when it has none.
func chain(f string, copies int) string {
	k := 0
	for b := len(f) - 1; b > 0; b-- {
		if f[:b] == f[len(f)-b:] {
			k = b
			break
		}
	}
	out := f
	for range copies - 1 {
		out += f[k:]
	}
	return out
}

// TestStreamOverlapsWhole: for values whose forms overlap themselves,
// and the whole field's forms (base64, hex, JSON), a body of chained
// copies of a form, its cut-off rests, and noise, fed in pieces of random
// sizes, gives exactly what redacting the whole body gives.
func TestStreamOverlapsWhole(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	cases := []struct{ prefix, value string }{
		{"", "abcab"}, {"", "aa"}, {"", "aba"}, {"", "xyx"}, {"", "abab"}, {"", "aaaa"}, {"", "abcabcabcabc"},
		{prefix, "abcdeqwP"}, {prefix, "k3yValuead"}, {"", "Zk3yU"}, {prefix, "Zk3yU"}, {"", `\ntok9X\`}, {prefix, `\ntok9X\`},
	}
	for _, c := range cases {
		r := newRedactor([]byte(c.prefix), []byte(c.value))
		var parts []string
		for _, f := range append(redact.Forms([]byte(c.value)), redact.Forms([]byte(c.prefix+c.value))...) {
			parts = append(parts, string(f), chain(string(f), 2), chain(string(f), 3), string(f[1:]), string(f[:len(f)-1]))
		}
		parts = append(parts, "-", "Q", "a", "5", `\`, " ")
		for range 400 {
			var body []byte
			for range 1 + rng.IntN(8) {
				body = append(body, parts[rng.IntN(len(parts))]...)
			}
			want := r.all(bytes.Clone(body))
			for _, most := range []int{1, 3, 17} {
				if got := streamed(t, r, body, rng, most); !bytes.Equal(got, want) {
					t.Fatalf("%q %q, body %q, pieces of %d: the stream gave %q, the whole %q", c.prefix, c.value, body, most, got, want)
				}
			}
		}
		r.clear()
	}
}

// TestStreamReadSizes: whether a run near what the stream can hold is
// passed on or cuts the answer depends on the bytes, not on how they were
// read: reads of 1, 4 and 32,768 bytes give the same outcome, and the
// same output, for runs on both sides of the limit.
func TestStreamReadSizes(t *testing.T) {
	runRoom = 64
	t.Cleanup(func() { runRoom = 64 << 10 })
	const piece = 32 << 10
	r := newRedactor(nil, []byte("aaaa"))
	defer r.clear()
	cut, passed := 0, 0
	for l := runRoom - 6; l <= runRoom+6; l++ {
		body := []byte("x" + strings.Repeat("a", l) + strings.Repeat("z", 2*r.hold()))
		var first string
		for i, size := range []int{1, 4, piece} {
			s := newStream(r, piece)
			var got []byte
			var err error
			for rest := body; len(rest) > 0 && err == nil; {
				n := min(size, len(rest))
				var out []byte
				out, err = s.feed(rest[:n])
				got = append(got, out...)
				rest = rest[n:]
			}
			outcome := "cut"
			if err == nil {
				got = append(got, ended(t, s)...)
				if want := r.all(bytes.Clone(body)); !bytes.Equal(got, want) {
					t.Fatalf("run %d, reads of %d: %q", l, size, got)
				}
				outcome = "passed"
			}
			s.wipe()
			if i == 0 {
				first = outcome
			} else if outcome != first {
				t.Fatalf("run %d: reads of 1 byte %s, reads of %d %s", l, first, size, outcome)
			}
		}
		if first == "cut" {
			cut++
		} else {
			passed++
		}
		if want := l > runRoom; (first == "cut") != want {
			t.Errorf("run %d (runRoom %d): %s", l, runRoom, first)
		}
	}
	if cut == 0 || passed == 0 {
		t.Errorf("runs cut %d, passed %d: the limit was not crossed", cut, passed)
	}
}

// TestStreamRunScannedOnce: a run held across many small reads is
// scanned once, not again at each read: a 64 KiB run in 7-byte reads
// costs a few places scanned per byte.
func TestStreamRunScannedOnce(t *testing.T) {
	r := newRedactor(nil, []byte("aaaa"))
	defer r.clear()
	body := []byte("x" + strings.Repeat("a", 60<<10) + strings.Repeat("z", 64))
	s := newStream(r, 7)
	var got []byte
	for rest := body; len(rest) > 0; {
		n := min(7, len(rest))
		out, err := s.feed(rest[:n])
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, out...)
		rest = rest[n:]
	}
	got = append(got, ended(t, s)...)
	if want := r.all(bytes.Clone(body)); !bytes.Equal(got, want) {
		t.Fatalf("%.80q", got)
	}
	if s.work > 4*len(body) {
		t.Errorf("%d places scanned for %d bytes", s.work, len(body))
	}
}

// TestStreamRunCutAtLength: a run that keeps growing is cut as soon as
// what has been read shows it longer than runRoom, not later when the
// buffer fills.
func TestStreamRunCutAtLength(t *testing.T) {
	runRoom = 64
	t.Cleanup(func() { runRoom = 64 << 10 })
	r := newRedactor(nil, []byte("aaaa"))
	defer r.clear()
	s := newStream(r, 32)
	defer s.wipe()
	fed := 0
	for ; fed < 10*runRoom; fed++ {
		if _, err := s.feed([]byte("a")); err == errRunTooLong {
			break
		}
	}
	// The run is known once runRoom+1 places are read whole: hold() more.
	if fed > runRoom+r.hold()+1 {
		t.Errorf("cut after %d bytes; runRoom %d, hold %d", fed, runRoom, r.hold())
	}
}

// TestStreamRunAtEnd: a run longer than runRoom that ends the body,
// within the last hold() bytes, is cut too: by end, as feed would.
func TestStreamRunAtEnd(t *testing.T) {
	runRoom = 64
	t.Cleanup(func() { runRoom = 64 << 10 })
	r := newRedactor(nil, []byte("aaaa"))
	defer r.clear()
	for _, l := range []int{runRoom, runRoom + 1, runRoom + r.hold()} {
		s := newStream(r, 8)
		body := []byte("x" + strings.Repeat("a", l))
		var err error
		var got []byte
		for i := 0; i < len(body) && err == nil; i += 8 {
			var out []byte
			out, err = s.feed(body[i:min(i+8, len(body))])
			got = append(got, out...)
		}
		if err == nil {
			var out []byte
			out, err = s.end()
			got = append(got, out...)
		}
		if l > runRoom && (err != errRunTooLong || bytes.Contains(got, []byte("a"))) {
			t.Errorf("run %d: %v, %q", l, err, got)
		}
		if l <= runRoom && (err != nil || !bytes.Equal(got, r.all(bytes.Clone(body)))) {
			t.Errorf("run %d: %v, %q", l, err, got)
		}
		s.wipe()
	}
}

// TestStreamRunTooLong: a run of overlapping occurrences longer than the
// stream can hold is errRunTooLong, with nothing of it passed on; one
// that fits is passed on as the whole body's redaction gives it.
func TestStreamRunTooLong(t *testing.T) {
	runRoom = 64
	t.Cleanup(func() { runRoom = 64 << 10 })
	r := newRedactor(nil, []byte("aaaa"))
	defer r.clear()
	s := newStream(r, 8)
	var got []byte
	var err error
	for i := 0; i < 200 && err == nil; i++ {
		var out []byte
		out, err = s.feed([]byte("aaaaaaaa"))
		got = append(got, out...)
	}
	if err != errRunTooLong || bytes.Contains(got, []byte("a")) {
		t.Errorf("%v, passed %q", err, got)
	}
	s.wipe()
	s = newStream(r, 8)
	body := []byte("x" + strings.Repeat("a", 40) + "y")
	got = nil
	for i := 0; i < len(body); i += 8 {
		out, err := s.feed(body[i:min(i+8, len(body))])
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, out...)
	}
	got = append(got, ended(t, s)...)
	if want := r.all(bytes.Clone(body)); !bytes.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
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
	filler := bytes.Repeat([]byte("_~"), 100)
	for _, form := range encodedStarts(value) {
		for k := 1; k < len(form); k++ {
			var outs [2][]byte
			for i, guess := range []string{form[:k], string(bytes.Repeat([]byte("#"), k))} {
				s := newStream(r, 1024)
				outs[i], _ = s.feed(append(bytes.Clone(filler), guess...))
				if spare := s.pending[len(s.pending):cap(s.pending)]; bytes.ContainsFunc(spare, func(r rune) bool { return r != 0 }) {
					t.Fatal("the bytes moved out of the held part were left behind")
				}
				s.wipe()
			}
			if len(outs[0]) != len(filler)+k-hold || !bytes.Equal(outs[0], outs[1]) {
				t.Fatalf("a %d-byte start of %q: passed %q, other bytes: %q (hold %d)", k, form, outs[0], outs[1], hold)
			}
		}
	}
	// After a held run: an occurrence that ends within the hold is held
	// whole; the guess that follows releases it, and what passes is the
	// same whether the guess starts a form or not.
	pad := bytes.Repeat([]byte("_"), hold-1)
	first := append(append(bytes.Clone(filler), value...), pad...)
	want := r.all(append(bytes.Clone(first), "#"...))
	for _, form := range encodedStarts(value) {
		for k := 1; k < len(form); k++ {
			var outs [2][]byte
			for i, guess := range []string{form[:k], string(bytes.Repeat([]byte("#"), k))} {
				s := newStream(r, 1024)
				a, _ := s.feed(bytes.Clone(first))
				if s.run == 0 {
					t.Fatal("the occurrence is not held")
				}
				b, _ := s.feed([]byte(guess))
				outs[i] = append(a, b...)
				s.wipe()
			}
			if !bytes.Equal(outs[0], outs[1]) || len(outs[0]) != len(want)-hold-1+k {
				t.Fatalf("after a held run, a %d-byte start of %q: passed %q, other bytes: %q", k, form, outs[0], outs[1])
			}
		}
	}
}

// TestStreamAfterRelease: once a held run is released, the stream holds
// no run: each byte that follows passes as soon as hold() more have come.
func TestStreamAfterRelease(t *testing.T) {
	r := newRedactor(nil, []byte("sk-Q7x2Lm9Pz4"))
	defer r.clear()
	hold := r.hold()
	s := newStream(r, 64)
	defer s.wipe()
	body := "sk-Q7x2Lm9Pz4" + strings.Repeat("_", hold-1)
	if out, _ := s.feed([]byte(body)); len(out) != 0 || s.run == 0 {
		t.Fatalf("not held: %q", out)
	}
	out, _ := s.feed([]byte("_"))
	if string(out) != "[REDACTED]" {
		t.Fatalf("released as %q", out)
	}
	for i := range 3 * hold {
		out, err := s.feed([]byte{'0' + byte(i%10)})
		if err != nil || len(out) != 1 {
			t.Fatalf("byte %d after the release: %q %v", i, out, err)
		}
	}
}

// TestStreamEndWipes: end, refusing a run too long, wipes what it held.
func TestStreamEndWipes(t *testing.T) {
	runRoom = 64
	t.Cleanup(func() { runRoom = 64 << 10 })
	r := newRedactor(nil, []byte("aaaa"))
	defer r.clear()
	s := newStream(r, 128)
	s.pending = append(s.pending, strings.Repeat("a", runRoom+1)...)
	all := s.pending[:cap(s.pending)]
	if _, err := s.end(); err != errRunTooLong {
		t.Fatalf("%v", err)
	}
	if len(s.pending) != 0 || bytes.ContainsFunc(all, func(r rune) bool { return r != 0 }) {
		t.Error("end left the run")
	}
}

// encodedStarts is what a guess may be a start of: the value, the whole
// field, and the base64 (all four kinds) and hex (both cases) of each.
func encodedStarts(value string) []string {
	var out []string
	for _, text := range []string{value, prefix + value} {
		b := []byte(text)
		out = append(out, text, base64.StdEncoding.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b),
			base64.URLEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b),
			hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)))
	}
	return out
}

// TestStreamHoldFixedRaw is TestStreamHoldFixed's first case, kept by
// its own name: raw starts of the value.
func TestStreamHoldFixedRaw(t *testing.T) {
	const value = "sk-Q7x2Lm9Pz4"
	r := newRedactor([]byte(prefix), []byte(value))
	defer r.clear()
	hold := r.hold()
	filler := bytes.Repeat([]byte("0123456789"), 20)
	for k := 1; k < len(value); k++ {
		var outs [2][]byte
		for i, guess := range []string{value[:k], string(bytes.Repeat([]byte("#"), k))} {
			s := newStream(r, 1024)
			outs[i], _ = s.feed(append(bytes.Clone(filler), guess...))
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
	if out, _ := s.feed([]byte("abc sk-Q7x2")); len(out) != 0 {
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
	s.run, s.next = 3, 2 // as a held run leaves them
	s.wipe()
	if s.run != 0 || s.next != 0 {
		t.Error("wipe left a held run")
	}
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

// A harmless body fed in pieces of any size costs redaction a few units
// of work a byte (redact.Work), not a scan of the longest form per piece,
// for a short value and a long one.
func TestStreamWorkInPieces(t *testing.T) {
	line := []byte("data: {\"id\":\"x\",\"delta\":{\"content\":\" hello world\"}}\n\n")
	body := bytes.Repeat(line, (32<<10)/len(line))
	for _, value := range [][]byte{
		[]byte("sk-proj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z0123456789"),
		bytes.Repeat([]byte("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVC/+"), 444),
	} {
		r := newRedactor([]byte("Bearer "), value)
		for _, piece := range []int{1, 64, 32 << 10} {
			s := newStream(r, 32<<10)
			before := redact.Work()
			var got []byte
			for off := 0; off < len(body); off += piece {
				out, err := s.feed(body[off:min(off+piece, len(body))])
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, out...)
			}
			got = append(got, ended(t, s)...)
			if !bytes.Equal(got, body) {
				t.Fatalf("pieces of %d: the body changed", piece)
			}
			if w := redact.Work() - before; w > 8*int64(len(body)) {
				t.Errorf("value of %d bytes, pieces of %d: %d units of work for %d bytes", len(value), piece, w, len(body))
			}
		}
		r.clear()
	}
}
