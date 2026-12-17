//go:build windows

package main

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/redact"
)

// A stream's answer is redacted over all of what was read, before the
// 64 KiB cut: a value past the cut is still counted, one across it is
// never half shown. Invalid UTF-8 is replaced, the cut falls at a
// character's end, and what was read is cleared.
func TestAnswerOutput(t *testing.T) {
	const v = "answer-test-value-0451"
	set := redact.NewSet([]byte(v))
	defer set.Clear()

	small := []byte("ok " + v + "\n")
	got, n, cut := answerOutput(set, small, true)
	if string(got) != "ok "+redact.Mark+"\n" || n != 1 || cut {
		t.Errorf("a small output: %q, %d, cut %v", got, n, cut)
	}
	if !bytes.Equal(small, make([]byte, len(small))) {
		t.Error("what was read is not cleared")
	}

	// The value straddles the 64 KiB mark, and once more far past it.
	raw := []byte(strings.Repeat("x", maxAnswerOutput-5) + v + strings.Repeat("y", 200<<10) + v)
	got, n, cut = answerOutput(set, raw, true)
	if n != 2 || !cut || len(got) != maxAnswerOutput || bytes.Contains(got, []byte(v[:5])) {
		t.Errorf("past the cut: %d replacements, cut %v, %d bytes, tail %q", n, cut, len(got), got[len(got)-20:])
	}

	// Exactly the bound, all ASCII: whole.
	got, n, cut = answerOutput(set, bytes.Repeat([]byte("a"), maxAnswerOutput), true)
	if len(got) != maxAnswerOutput || n != 0 || cut {
		t.Errorf("at the bound: %d bytes, cut %v", len(got), cut)
	}

	// An invalid byte becomes U+FFFD; a three-byte character is never
	// split by the cut.
	got, _, _ = answerOutput(set, []byte("a\xffb"), true)
	if string(got) != "a\uFFFDb" {
		t.Errorf("an invalid byte: %q", got)
	}
	euro := strings.Repeat("a", maxAnswerOutput-2) + "\u20ac" + "tail"
	got, _, cut = answerOutput(set, []byte(euro), true)
	if !utf8.Valid(got) || len(got) != maxAnswerOutput-2 || !cut {
		t.Errorf("a character across the cut: %d bytes, valid %v, cut %v", len(got), utf8.Valid(got), cut)
	}
	// Invalid bytes that grow by replacement are cut by what they become.
	got, _, cut = answerOutput(set, bytes.Repeat([]byte{0xff}, maxAnswerOutput), true)
	if len(got) > maxAnswerOutput || !utf8.Valid(got) || !cut {
		t.Errorf("invalid bytes: %d bytes, cut %v", len(got), cut)
	}

	// With no value, nothing is replaced.
	got, n, _ = answerOutput(redact.Set{}, []byte("plain "+v), true)
	if string(got) != "plain "+v || n != 0 {
		t.Errorf("no value: %q, %d", got, n)
	}
}
