//go:build windows

package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/redact"
)

// A capture that is not all the program wrote can end inside an
// occurrence of the value: that start of it is withheld, and the answer
// says truncated. A complete capture keeps its end, and says nothing.
func TestAnswerOutputPartialTail(t *testing.T) {
	value := []byte(strings.Repeat("0123456789abcdef", 312) + "tail") // 4,996 bytes
	set := redact.NewSet(value)
	defer set.Clear()

	// Output that is mostly the value, cut in the middle of one.
	raw := append(bytes.Repeat(value, 3), value[:3500]...)
	got, n, cut := answerOutput(set, raw, false)
	if n != 3 || !cut || string(got) != strings.Repeat(redact.Mark, 3) {
		t.Errorf("cut mid-value: %d replacements, cut %v, %d bytes: %q", n, cut, len(got), got)
	}
	// The same bytes, complete (the program wrote just that): kept, as
	// written.
	raw = append(bytes.Repeat(value, 3), value[:3500]...)
	got, _, cut = answerOutput(set, raw, true)
	if cut || len(got) != 3*len(redact.Mark)+3500 {
		t.Errorf("complete: cut %v, %d bytes", cut, len(got))
	}
	// Incomplete with no partial occurrence: nothing withheld, still
	// said truncated.
	got, _, cut = answerOutput(set, []byte("plain output"), false)
	if string(got) != "plain output" || !cut {
		t.Errorf("incomplete, no partial: %q, cut %v", got, cut)
	}
}

// A value across the 1 MiB mark: the read keeps the first part, and the
// answer withholds it.
func TestAnswerOutputValueAcrossTheReadBound(t *testing.T) {
	value := []byte(strings.Repeat("v", 5000))
	set := redact.NewSet(value)
	defer set.Clear()
	var w bytes.Buffer
	for w.Len() < maxRunOutput-2000 {
		w.Write(value)
	}
	w.Truncate(maxRunOutput - 2000)
	w.Write(value) // across the mark: 2,000 bytes before it
	w.WriteString("more after")
	rd := readOutput(&w)
	if !rd.truncated || len(rd.b) != maxRunOutput {
		t.Fatalf("the read: %d bytes, truncated %v", len(rd.b), rd.truncated)
	}
	got, _, cut := answerOutput(set, rd.b, !rd.truncated)
	if !cut || bytes.Contains(got, []byte("v")) {
		t.Errorf("across the bound: cut %v, %d bytes, holds part of the value", cut, len(got))
	}
}

// An invalid byte that U+FFFD replaces can complete a value holding
// U+FFFD: the second pass redacts it, and counts it.
func TestAnswerOutputReplacementCompletesTheValue(t *testing.T) {
	value := []byte("key-" + string(utf8.RuneError) + "-end")
	set := redact.NewSet(value)
	defer set.Clear()
	raw := []byte("out: key-")
	raw = append(raw, 0xff)
	raw = append(raw, "-end"...)
	got, n, _ := answerOutput(set, raw, true)
	if string(got) != "out: "+redact.Mark || n != 1 {
		t.Errorf("%q, %d replacements", got, n)
	}
}

// readOutput keeps the first maxRunOutput bytes in a buffer of its own
// and drains the rest; a read error says truncated.
func TestReadOutputOwnBuffer(t *testing.T) {
	rd := readOutput(io.LimitReader(strings.NewReader(strings.Repeat("x", maxRunOutput+100)), maxRunOutput+100))
	if len(rd.b) != maxRunOutput || !rd.truncated || cap(rd.b) != maxRunOutput {
		t.Errorf("past the bound: %d bytes (cap %d), truncated %v", len(rd.b), cap(rd.b), rd.truncated)
	}
	rd = readOutput(strings.NewReader("short"))
	if string(rd.b) != "short" || rd.truncated {
		t.Errorf("short: %q, %v", rd.b, rd.truncated)
	}
}
