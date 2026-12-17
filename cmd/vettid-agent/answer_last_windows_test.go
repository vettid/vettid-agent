//go:build windows

package main

import (
	"bytes"
	"encoding/base64"
	"math/rand/v2"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/redact"
)

// A value holding U+FFFD, written with an invalid byte there, cut inside
// a later multi-byte character: neither pass sees a prefix unless the
// unfinished character is dropped first.
func TestAnswerOutputUnfinishedCharacter(t *testing.T) {
	value := []byte(string(utf8.RuneError) + "п  \"дальше-конец")
	set := redact.NewSet(value)
	defer set.Clear()
	raw := []byte("##\n\n \xfeп  \"\xd0")
	got, _, trunc := answerOutput(set, raw, false)
	if string(got) != "##\n\n " || !trunc {
		t.Errorf("%q, truncated %v", got, trunc)
	}
}

// The second pass's unresolved end overlaps an occurrence it found: the
// occurrence keeps its mark, and nothing of the start comes back.
func TestAnswerOutputConvertedPartialOverlapsAMatch(t *testing.T) {
	value := []byte("ab" + string(utf8.RuneError) + "ab")
	set := redact.NewSet(value)
	defer set.Clear()
	got, n, _ := answerOutput(set, []byte("x ab\xffab\xffa"), false)
	if string(got) != "x "+redact.Mark || n != 1 {
		t.Errorf("%q, %d replacements", got, n)
	}
}

// A whole occurrence at the end of an incomplete capture that is also
// the start of a longer form (unpadded base64, the start of the padded
// one): replaced and counted, not dropped unseen.
func TestAnswerOutputWholeMatchAtTheHoldBack(t *testing.T) {
	value := []byte("abcd") // base64 YWJjZA==
	set := redact.NewSet(value)
	defer set.Clear()
	raw := []byte("x " + base64.RawStdEncoding.EncodeToString(value))
	got, n, trunc := answerOutput(set, raw, false)
	if string(got) != "x "+redact.Mark || n != 1 || !trunc {
		t.Errorf("%q, %d replacements, truncated %v", got, n, trunc)
	}
}

// Random captures of a value holding U+FFFD and two-byte letters, written
// with U+FFFD or an invalid byte in its place, after ASCII text that
// shares no two bytes with it: an incomplete capture ending inside the
// value gives back no two consecutive bytes of it, written or held, and
// every answer is valid UTF-8, at any size (one in ten is past the
// answer's bound, where the cut decides).
func TestAnswerOutputRandomCaptures(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	letters := []string{"п", "д", string(utf8.RuneError), "\"", "-"}
	junk := []string{"#", "\n", " ", "z"}
	for i := 0; i < 20000; i++ {
		var v strings.Builder
		for n := 2 + rng.IntN(10); n > 0; n-- {
			v.WriteString(letters[rng.IntN(len(letters))])
		}
		value := []byte(v.String())
		var w []byte // as written
		for _, c := range v.String() {
			if c == utf8.RuneError && rng.IntN(2) == 0 {
				w = append(w, []byte{0xfe, 0xff}[rng.IntN(2)])
			} else {
				w = utf8.AppendRune(w, c)
			}
		}
		var raw []byte
		for n := rng.IntN(4); n > 0; n-- {
			raw = append(raw, junk[rng.IntN(len(junk))]...)
		}
		if rng.IntN(2) == 0 {
			raw = append(raw, w...)
			raw = append(raw, ' ')
		}
		raw = append(raw, w[:1+rng.IntN(len(w)-1)]...)
		big := rng.IntN(10) == 0
		if big {
			raw = append(bytes.Repeat([]byte("z"), maxAnswerOutput-len(raw)+rng.IntN(8)-4), raw...)
		}
		in := string(raw)
		set := redact.NewSet(value)
		got, _, trunc := answerOutput(set, raw, false)
		set.Clear()
		if !utf8.Valid(got) || !trunc {
			t.Fatalf("%q: not valid UTF-8, or not truncated: %q", in, got)
		}
		if big {
			continue
		}
		plain := bytes.ReplaceAll(got, []byte(redact.Mark), []byte(" "))
		if holdsPart(plain, value, 2) || holdsPart(plain, w, 2) {
			t.Fatalf("value %q written %q, capture %q: %q", value, w, in, got)
		}
	}
}

// A value of bytes that are not UTF-8 found inside a U+FFFD the
// conversion made: its mark covers the whole character, and the answer
// stays valid UTF-8.
func TestAnswerOutputMarkWidenedToACharacter(t *testing.T) {
	value := []byte("\xbf\xbdX-tail")
	set := redact.NewSet(value)
	defer set.Clear()
	got, n, _ := answerOutput(set, []byte("a \xffX-tail b"), true)
	if string(got) != "a "+redact.Mark+" b" || n != 1 || !utf8.Valid(got) {
		t.Errorf("%q, %d replacements", got, n)
	}
}
