package redact

import (
	"bytes"
	"testing"
)

// TestMerge: a merged set redacts every form of each value given, in one
// pass (overlapping occurrences together); the sets given are left
// empty; Clear clears every form.
func TestMerge(t *testing.T) {
	a, b := NewSet([]byte("Bearer sk-9")), NewSet([]byte("sk-9"))
	m := Merge(a, b)
	if !a.Empty() || !b.Empty() {
		t.Error("the sets given still hold forms")
	}
	for in, want := range map[string]string{
		"<sk-9>":            "<[REDACTED]>",
		"<Bearer sk-9>":     "<[REDACTED]>",
		"<c2stOQ==>":        "<[REDACTED]>",
		"<Bearer sk-9sk-9>": "<[REDACTED][REDACTED]>",
		"<sk-8>":            "<sk-8>",
	} {
		if out, _ := m.Redact([]byte(in)); string(out) != want {
			t.Errorf("%q: %q, want %q", in, out, want)
		}
	}
	if m.Longest() != len(longestForm(t, "Bearer sk-9")) {
		t.Errorf("Longest %d", m.Longest())
	}
	list := m.list()
	m.Clear()
	if !m.Empty() {
		t.Error("Clear left forms")
	}
	for _, f := range list {
		if bytes.ContainsFunc(f.b, func(r rune) bool { return r != 0 }) {
			t.Errorf("a form was left: %d bytes", len(f.b))
		}
	}
}

// longestForm is the longest of value's forms.
func longestForm(t *testing.T, value string) []byte {
	t.Helper()
	var l []byte
	for _, f := range Forms([]byte(value)) {
		if len(f) > len(l) {
			l = f
		}
	}
	return l
}

// TestLongestEmpty: an empty set's longest form is 0 bytes.
func TestLongestEmpty(t *testing.T) {
	if (Set{}).Longest() != 0 || NewSet(nil).Longest() != 0 {
		t.Error("an empty set has a form")
	}
}

// TestContainsFold: a form is found with case folded everywhere,
// anywhere in the data; other data is not.
func TestContainsFold(t *testing.T) {
	s := NewSet([]byte("not-a-key"))
	defer s.Clear()
	for in, want := range map[string]bool{
		"X-Not-A-Key":      true,
		"x-NOT-A-KEY-tail": true,
		"bm90LWEta2V5":     true,
		"BM90LWETA2V5":     true,
		"X-Not-A-Ke":       false,
		"":                 false,
	} {
		if got := s.ContainsFold([]byte(in)); got != want {
			t.Errorf("%q: %v", in, got)
		}
	}
	if (Set{}).ContainsFold([]byte("x")) {
		t.Error("an empty set found something")
	}
}
