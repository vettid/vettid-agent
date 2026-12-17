package redact

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
)

// RedactCount counts the replacements: each occurrence once, any form,
// and overlapping occurrences as one.
func TestRedactCount(t *testing.T) {
	const v = "s3cr3t-value"
	s := NewSet([]byte(v))
	defer s.Clear()
	for _, c := range []struct {
		in   string
		want int
	}{
		{"nothing here", 0},
		{"a=" + v, 1},
		{v + " " + v + " " + v, 3},
		{"two forms: " + v + " and " + string(Forms([]byte(v))[0]), 2},
		{v + v, 2},
	} {
		out, n := s.RedactCount([]byte(c.in))
		if n != c.want || bytes.Contains(out, []byte(v)) {
			t.Errorf("%q: %d replacements (want %d), %q", c.in, n, c.want, out)
		}
		if _, found := s.Redact([]byte(c.in)); found != (c.want > 0) {
			t.Errorf("%q: Redact says found %v", c.in, found)
		}
	}
	// Two occurrences that overlap are one replacement.
	o := NewSet([]byte("aba"))
	defer o.Clear()
	if out, n := o.RedactCount([]byte("x ababa y")); n != 1 || string(out) != "x "+Mark+" y" {
		t.Errorf("overlapping: %d, %q", n, out)
	}
	if out, n := (Set{}).RedactCount([]byte("a=" + v)); n != 0 || string(out) != "a="+v {
		t.Errorf("a zero Set: %d, %q", n, out)
	}
}

// A run's value must be there and at most MaxValue bytes; the error never
// holds it.
func TestNewRunSet(t *testing.T) {
	if _, err := NewRunSet(nil); !errors.Is(err, ErrValue) {
		t.Errorf("an empty value: %v", err)
	}
	long := bytes.Repeat([]byte("v"), MaxValue+1)
	if _, err := NewRunSet(long); !errors.Is(err, ErrValue) || strings.Contains(err.Error(), "vvvv") {
		t.Errorf("a value over the bound: %v", err)
	}
	s, err := NewRunSet(bytes.Repeat([]byte("v"), MaxValue))
	if err != nil || s.Empty() {
		t.Fatalf("a value at the bound: %v", err)
	}
	s.Clear()
	if !s.Empty() {
		t.Error("a cleared Set is not empty")
	}
	if !(Set{}).Empty() || !NewSet(nil).Empty() {
		t.Error("a zero Set, or one for an empty value, is not empty")
	}
}

// PartialTail finds the longest end that is a proper prefix of any form,
// case folded: never a whole occurrence, never less than the exact one.
func TestPartialTail(t *testing.T) {
	const v = "Partial-Tail-Value-0451"
	s := NewSet([]byte(v))
	defer s.Clear()
	hexForm := strings.ToUpper(fmt.Sprintf("%x", v))
	for _, c := range []struct {
		data string
		want int
	}{
		{"", 0},
		{"no relation", 0},
		{"x" + v[:1], 1},
		{"x" + v[:10], 10},
		{"x" + v[:len(v)-1], len(v) - 1},
		{"x" + strings.ToLower(v[:10]), 10},
		{"x" + hexForm[:30], 30},
		{"x" + strings.ToLower(hexForm[:30]), 30},
		{v[:5] + " then text", 0},
	} {
		if got := s.PartialTail([]byte(c.data)); got != c.want {
			t.Errorf("%q: %d, want %d", c.data, got, c.want)
		}
	}
	// A whole occurrence at the end is not a partial one; the longest
	// proper prefix that ends there still counts (here, none).
	if got := s.PartialTail([]byte("x" + v)); got >= len(v) {
		t.Errorf("a whole occurrence: %d", got)
	}
	// A repeating value: the longest proper prefix, found in linear time.
	rep := NewSet(bytes.Repeat([]byte("ab"), 4000))
	defer rep.Clear()
	data := append([]byte("z"), bytes.Repeat([]byte("ab"), 3999)...)
	if got := rep.PartialTail(data); got != 7998 {
		t.Errorf("a repeating value: %d, want 7998", got)
	}
	if (Set{}).PartialTail([]byte(v[:5])) != 0 {
		t.Error("a zero Set finds a tail")
	}
}

// Spans: plain parts and occurrences up to end; an occurrence that starts
// before end is kept whole, nothing else at or past end.
func TestSpans(t *testing.T) {
	s := NewSet([]byte("ab-XY-ab"))
	defer s.Clear()
	data := []byte("x ab-XY-ab-XY-ab y ab-XY-ab")
	show := func(sp []Span) string {
		var b strings.Builder
		for _, p := range sp {
			if p.Mark {
				b.WriteString("<" + string(data[p.Start:p.End]) + ">")
			} else {
				b.WriteString(string(data[p.Start:p.End]))
			}
		}
		return b.String()
	}
	for _, c := range []struct {
		end   int
		want  string
		count int
	}{
		{len(data), "x <ab-XY-ab-XY-ab> y <ab-XY-ab>", 2},
		{4, "x <ab-XY-ab-XY-ab>", 1},
		{2, "x ", 0},
		{0, "", 0},
		{-1, "", 0},
		{len(data) + 5, "x <ab-XY-ab-XY-ab> y <ab-XY-ab>", 2},
	} {
		sp, n := s.Spans(data, c.end)
		if got := show(sp); got != c.want || n != c.count {
			t.Errorf("end %d: %q (%d), want %q (%d)", c.end, got, n, c.want, c.count)
		}
	}
	if sp, n := (Set{}).Spans(data, len(data)); n != 0 || len(sp) != 1 || sp[0].Mark {
		t.Errorf("a zero Set: %v, %d", sp, n)
	}
}

// A value that is not UTF-8 has, on every Go version, its bytes with the
// invalid ones as U+FFFD, one per byte and one per maximal ill-formed
// subpart, and JSON forms with U+FFFD and invalid parts each as the
// character or the escape.
func TestFormsOfAnInvalidValue(t *testing.T) {
	fffd := "\uFFFD"
	for _, c := range []struct {
		value string
		want  []string
	}{
		{"\x80key-\xffЀ", []string{fffd + "key-" + fffd + "Ѐ", "\\uFFFDkey-\\uFFFDЀ"}},
		{"\x80key" + fffd + "more", []string{"\\uFFFDkey" + fffd + "more", fffd + "key" + fffd + "more"}},
		// Maximal subparts: a truncated sequence is one U+FFFD.
		{"key-\xe2\x82-s3cret", []string{"key-" + fffd + "-s3cret", "key-" + fffd + fffd + "-s3cret"}},
		{"\xf0\x90\x80key-s3cret", []string{fffd + "key-s3cret", fffd + fffd + fffd + "key-s3cret"}},
		{"\xe0\x80x", []string{fffd + fffd + "x"}}, // E0 80: two subparts (Table 3-7)
		{"\xed\xa0\x80x", []string{fffd + fffd + fffd + "x"}},
	} {
		have := map[string]bool{}
		for _, f := range Forms([]byte(c.value)) {
			have[string(f)] = true
		}
		for _, w := range c.want {
			if !have[w] {
				t.Errorf("%q: no form %q in %q", c.value, w, Forms([]byte(c.value)))
			}
		}
	}
	// The whole set for a value holding an invalid byte and a U+FFFD, the
	// same on Go 1.26 and 1.27.
	var got []string
	for _, f := range Forms([]byte("\x80key" + fffd + "more")) {
		got = append(got, string(f))
	}
	sort.Strings(got)
	want := []string{
		"%80key%EF%BF%BDmore",
		"806B6579EFBFBD6D6F7265",
		"806b6579efbfbd6d6f7265",
		"\\uFFFDkey\\uFFFDmore",
		"\\uFFFDkey�more",
		"\x80key�more",
		"gGtlee+/vW1vcmU",
		"gGtlee+/vW1vcmU=",
		"gGtlee-_vW1vcmU",
		"gGtlee-_vW1vcmU=",
		"�key\\uFFFDmore",
		"�key�more",
	}
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Errorf("the forms:\n%q\nwant\n%q", got, want)
	}
}
