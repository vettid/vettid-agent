//go:build windows

package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/redact"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// holdsPart says got holds n consecutive bytes of value.
func holdsPart(got, value []byte, n int) bool {
	for i := 0; i+n <= len(value); i++ {
		if bytes.Contains(got, value[i:i+n]) {
			return true
		}
	}
	return false
}

// The hold-back works on the bytes as read: a capture cut inside a
// multi-byte character of the value withholds the value's start, which
// the conversion to U+FFFD would otherwise hide.
func TestAnswerOutputCutInsideACharacter(t *testing.T) {
	value := []byte("пароль-секрет-значение-0451") // two bytes a letter
	set := redact.NewSet(value)
	defer set.Clear()
	for cut := 1; cut < len(value); cut++ {
		raw := append([]byte("before "), value[:cut]...)
		got, _, trunc := answerOutput(set, raw, false)
		if string(got) != "before " || !trunc {
			t.Errorf("cut at %d: %q, truncated %v", cut, got, trunc)
		}
	}
}

// A non-ASCII value across the 1 MiB mark: nothing of it comes back.
func TestAnswerOutputNonASCIIAcrossTheReadBound(t *testing.T) {
	value := []byte(strings.Repeat("ключ", 600)) // 4,800 bytes
	set := redact.NewSet(value)
	defer set.Clear()
	var w bytes.Buffer
	for w.Len() < maxRunOutput {
		w.WriteString("line of plain output\n")
	}
	w.Truncate(maxRunOutput - 1297)
	w.Write(value)
	rd := readOutput(&w)
	got, _, trunc := answerOutput(set, rd.b, !rd.truncated)
	if !trunc || holdsPart(got, value, 2) {
		t.Errorf("truncated %v; part of the value came back", trunc)
	}
}

// A value holding an invalid byte, and one holding U+FFFD whose start
// shows only once an invalid byte is converted: neither comes back,
// whole or cut.
func TestAnswerOutputValueWithInvalidBytes(t *testing.T) {
	inv := []byte("key-\xff-invalid-end")
	set := redact.NewSet(inv)
	got, n, _ := answerOutput(set, append([]byte("a "), inv...), true)
	if string(got) != "a "+redact.Mark || n != 1 {
		t.Errorf("whole, an invalid byte: %q, %d", got, n)
	}
	got, _, _ = answerOutput(set, append([]byte("a "), inv[:6]...), false)
	if string(got) != "a " {
		t.Errorf("cut, an invalid byte: %q", got)
	}
	set.Clear()

	rep := []byte("key-" + string(utf8.RuneError) + "-replaced-end")
	set = redact.NewSet(rep)
	defer set.Clear()
	got, _, trunc := answerOutput(set, []byte("a key-\xff-repl"), false)
	if string(got) != "a " || !trunc {
		t.Errorf("cut, U+FFFD after the conversion: %q, truncated %v", got, trunc)
	}
}

// A trailing start of the value that overlaps a whole occurrence: the
// occurrence keeps its mark, and nothing after the start comes back.
func TestAnswerOutputPartialOverlapsAMatch(t *testing.T) {
	value := []byte("ab-XY-ab")
	set := redact.NewSet(value)
	defer set.Clear()
	got, n, trunc := answerOutput(set, []byte("ab-XY-ab-XY"), false)
	if string(got) != redact.Mark || n != 1 || !trunc {
		t.Errorf("%q, %d replacements, truncated %v", got, n, trunc)
	}
}

// Marks are not scanned again: a value that is part of the mark, or the
// mark's own text, is replaced once and counted once.
func TestAnswerOutputMarksNotRescanned(t *testing.T) {
	for _, v := range []string{"ED", "REDACTED", "[REDACTED]"} {
		set := redact.NewSet([]byte(v))
		got, n, _ := answerOutput(set, []byte("x "+v+" y"), true)
		if string(got) != "x "+redact.Mark+" y" || n != 1 {
			t.Errorf("%q: %q, %d replacements", v, got, n)
		}
		set.Clear()
	}
}

// A rune map's conversion replaces each invalid byte with U+FFFD, and allocates
// exactly what it returns.
func TestToValidUTF8Exact(t *testing.T) {
	r := string(utf8.RuneError)
	for _, c := range []struct{ in, want string }{
		{"", ""},
		{"plain", "plain"},
		{"a\xffb\xfe", "a" + r + "b" + r},
		{"\xff\xff\xff", r + r + r},
		{"ключ\xc0", "ключ" + r},
	} {
		b := []byte(c.in)
		got := newRuneMap(b).convert(b)
		if string(got) != c.want || len(got) != cap(got) {
			t.Errorf("%q: %q (len %d, cap %d)", c.in, got, len(got), cap(got))
		}
	}
}

// A stream is complete only when the job held no process at the end: a
// child still writing when the end killed it gave a clean end of file.
func TestRunCompleteOnlyWithJobEmpty(t *testing.T) {
	for _, empty := range []bool{true, false} {
		f := newRunFixture(t)
		endWith(t, runstart.EndResult{Exited: true, JobEmpty: empty})
		origWait := runWait
		t.Cleanup(func() { runWait = origWait })
		runWait = func(*runstart.Run) func(time.Duration) (uint32, error) {
			return func(time.Duration) (uint32, error) { return 0, nil }
		}
		startProgram = func(s runstart.Spec) (*runstart.Run, error) {
			clear(s.Password)
			s.AfterLogon(0, nil)
			outR, outW, err := os.Pipe()
			if err != nil {
				return nil, err
			}
			errR, errW, err := os.Pipe()
			if err != nil {
				outR.Close()
				outW.Close()
				return nil, err
			}
			_, _ = outW.Write([]byte("output"))
			outW.Close()
			errW.Close()
			return &runstart.Run{Stdout: outR, Stderr: errR}, nil
		}
		o := f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second)
		if !o.Exited || string(o.Output) != "output" || o.Truncated == empty {
			t.Errorf("job empty %v: exited %v, %q, truncated %v", empty, o.Exited, o.Output, o.Truncated)
		}
	}
}
