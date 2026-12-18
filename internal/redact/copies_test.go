package redact

import (
	"bytes"
	"testing"
)

// TestUniqueFormsClearsDropped: a form dropped as a later copy of an
// earlier one has its bytes cleared; the kept one is untouched, and a
// form with the same bytes but other fold flags is kept.
func TestUniqueFormsClearsDropped(t *testing.T) {
	first := form{b: []byte("abc"), fold: []bool{false, false, false}}
	copied := form{b: []byte("abc"), fold: []bool{false, false, false}}
	folded := form{b: []byte("abc"), fold: []bool{true, false, false}}
	out := uniqueForms([]form{first, copied, folded})
	if len(out) != 2 || &out[0].b[0] != &first.b[0] || &out[1].b[0] != &folded.b[0] {
		t.Fatalf("kept %d forms; want the first and the folded one", len(out))
	}
	if !bytes.Equal(copied.b, make([]byte, 3)) {
		t.Errorf("the dropped copy's bytes: %q; want cleared", copied.b)
	}
	if string(first.b) != "abc" || string(folded.b) != "abc" {
		t.Errorf("a kept form changed: %q %q", first.b, folded.b)
	}
}

// TestFormsMakeNoHiddenCopies: building a value's forms allocates no
// more than the buffers Clear reaches and their bookkeeping. An extra
// allocation is a copy of the value that nothing clears: a conversion to
// a string (a map key, a form built through a string) or a buffer that
// grows and leaves its old bytes behind. The counts are today's, the
// same on Go 1.26 and 1.27; if a Go release changes them, check that no
// copy was added before raising one.
func TestFormsMakeNoHiddenCopies(t *testing.T) {
	if raceOn {
		t.Skip("the race detector changes allocation counts")
	}
	for _, c := range []struct {
		value string
		most  float64
	}{
		{"p", 104},
		{"pass word", 105},
		{"a<b>&c/\"d\\e\n", 106},
		{"x\xe2\x82y\xc3", 195},
		{"\xef\xbf\xbdz", 109},
		// Long enough that no buffer is kept on the stack.
		{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 112},
	} {
		v := []byte(c.value)
		if n := testing.AllocsPerRun(20, func() { formsOf(v) }); n > c.most {
			t.Errorf("%q: %v allocations; want at most %v", c.value, n, c.most)
		}
	}
}

// TestFormsMemoryLinear: the memory used for a value's forms grows with
// the value, not with its square, also for a value of alternating
// invalid and valid bytes (a token each).
func TestFormsMemoryLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	v := make([]byte, 64<<10)
	for i := range v {
		v[i] = "\xffa"[i%2]
	}
	r := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			formsOf(v)
		}
	})
	// About 1,600 bytes per value byte today (the JSON forms' buffers);
	// a cost that grew with the square would be far above this.
	if per := r.AllocedBytesPerOp() / int64(len(v)); per > 4096 {
		t.Errorf("%d bytes allocated per value byte; want at most 4096", per)
	}
}

// TestFormsClearScratch: every scratch buffer formsOf makes is all zeros
// where it is done with it: each decoding's tokens (the deferred clear),
// and jsonForms' all and joined (for each decoding, with and without
// HTML escaping, each joined variant).
func TestFormsClearScratch(t *testing.T) {
	count, dirty := map[string]int{}, map[string]int{}
	scratchCleared = func(what string, zero bool) {
		count[what]++
		if !zero {
			dirty[what]++
		}
	}
	defer func() { scratchCleared = nil }()
	// Text, an HTML character, a quote, a U+FFFD, invalid bytes and a
	// truncated sequence: two decodings (not UTF-8), every token kind.
	value := []byte("a<\"\xef\xbf\xbd\xff b\xe2\x82")
	forms := formsOf(value)
	if len(forms) == 0 {
		t.Fatal("no forms")
	}
	if len(dirty) > 0 {
		t.Errorf("scratch not cleared: %v", dirty)
	}
	// Two decodings; jsonForms per decoding: two all (HTML or not), each
	// with four joined.
	if count["tokens"] != 2 || count["all"] != 4 || count["joined"] != 16 || count["tokens part"] == 0 {
		t.Errorf("scratch buffers seen %v; want tokens 2, all 4, joined 16, and the tokens' parts", count)
	}
	for _, f := range forms {
		clear(f.b)
	}
}
