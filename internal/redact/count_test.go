package redact

import (
	"bytes"
	"errors"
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
