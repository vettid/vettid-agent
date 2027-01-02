//go:build windows

package main

import (
	"bytes"
	"math/rand/v2"
	"testing"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/redact"
)

// unifyValues are values holding U+FFFD that a program can write with
// an invalid byte in its place.
var unifyValues = []string{
	"<\n" + string(utf8.RuneError) + "\"<\n" + string(utf8.RuneError),
	"key-s3cret-" + string(utf8.RuneError) + "Ѐ",
	"ua-s3cret-" + string(utf8.RuneError) + "-пароль",
	"ab" + string(utf8.RuneError) + "ab",
}

// writtenVariants are form as is, and with each U+FFFD in it written as
// an invalid byte (all of them, or only the first).
func writtenVariants(form []byte) [][]byte {
	fffd := []byte(string(utf8.RuneError))
	out := [][]byte{form}
	if bytes.Contains(form, fffd) {
		out = append(out, bytes.ReplaceAll(form, fffd, []byte{0xff}), bytes.Replace(form, fffd, []byte{0x80}, 1))
	}
	return out
}

// For every form of each value, written as is or with invalid bytes in
// place of U+FFFD, after text that shares no two bytes with it: a
// capture ending at any byte of a copy, alone or right after a whole
// copy, gives back no two consecutive bytes of what was written or of
// the value, and is valid UTF-8; a complete capture counts exactly the
// marks it shows.
func TestAnswerOutputEveryFormWritten(t *testing.T) {
	for _, v := range unifyValues {
		value := []byte(v)
		set := redact.NewSet(value)
		for _, form := range redact.Forms(value) {
			for _, w := range writtenVariants(form) {
				for k := 1; k < len(w); k++ {
					for _, lead := range [][]byte{[]byte("# "), append([]byte("# "), w...)} {
						raw := append(append([]byte(nil), lead...), w[:k]...)
						in := string(raw)
						got, _, trunc := answerOutput(set, raw, false)
						plain := bytes.ReplaceAll(got, []byte(redact.Mark), []byte(" "))
						if !utf8.Valid(got) || !trunc || holdsPart(plain, w, 2) || holdsPart(plain, value, 2) {
							t.Fatalf("value %q, written %q, capture %q: %q, truncated %v", v, w, in, got, trunc)
						}
					}
				}
				raw := append(append([]byte("# "), w...), " # "...)
				raw = append(raw, w...)
				in := string(raw)
				got, n, _ := answerOutput(set, raw, true)
				if c := bytes.Count(got, []byte(redact.Mark)); c != n || !utf8.Valid(got) {
					t.Errorf("value %q, complete capture %q: %q, %d replacements, %d marks", v, in, got, n, c)
				}
			}
		}
		set.Clear()
	}
}

// A capture with a stray continuation byte before a value whose U+FFFD
// is written as an invalid byte, cut inside its last character.
func TestAnswerOutputStrayByteBeforeTheValue(t *testing.T) {
	value := []byte("key-s3cret-" + string(utf8.RuneError) + "Ѐ")
	set := redact.NewSet(value)
	defer set.Clear()
	got, _, _ := answerOutput(set, []byte("\x80key-s3cret-\xffЀ"), true)
	if string(got) != string(utf8.RuneError)+redact.Mark {
		t.Errorf("complete: %q", got)
	}
	got, _, _ = answerOutput(set, []byte("\x80key-s3cret-\xff\xd0"), false)
	if string(got) != string(utf8.RuneError) {
		t.Errorf("cut: %q", got)
	}
}

// A value whose U+FFFD a program wrote as an invalid byte, among other
// output.
func TestAnswerOutputNamedValue(t *testing.T) {
	value := []byte("ua-s3cret-" + string(utf8.RuneError) + "-пароль")
	set := redact.NewSet(value)
	defer set.Clear()
	got, n, _ := answerOutput(set, []byte("user ua-s3cret-\xff-пароль ok"), true)
	if string(got) != "user "+redact.Mark+" ok" || n != 1 {
		t.Errorf("%q, %d", got, n)
	}
}

// An occurrence found only after the conversion that overlaps one found
// as read, and a hold-back inside the first: one mark, counted once, and
// nothing of either.
func TestAnswerOutputRawAndConvertedOverlap(t *testing.T) {
	value := []byte("ab" + string(utf8.RuneError) + "ab")
	set := redact.NewSet(value)
	defer set.Clear()
	written := "ab\xffab" + string(utf8.RuneError) + "ab"
	got, n, _ := answerOutput(set, []byte(written), true)
	if string(got) != redact.Mark || n != 1 {
		t.Errorf("complete: %q, %d", got, n)
	}
	got, n, _ = answerOutput(set, []byte(written+"\xffa"), false)
	if string(got) != redact.Mark || n != 1 {
		t.Errorf("cut: %q, %d", got, n)
	}
}

// referenceAnswer is answerOutput written plainly, character by
// character, from the same rules and without its position arithmetic
// (set is made from value): a test's yardstick. Each character of raw
// is in a mark when any byte of it, or of it as UTF-8, is in an
// occurrence; marks that overlap are one. When not complete, plain
// characters are withheld from the first that starts an unfinished
// sequence, or from which raw, or raw as UTF-8 up to that sequence, is a
// proper prefix of a form (ASCII case folded).
func referenceAnswer(set redact.Set, value, raw []byte, complete bool) ([]byte, int) {
	type rn struct {
		start, end int
		conv       []byte
	}
	var runes []rn
	for i := 0; i < len(raw); {
		c, w := utf8.DecodeRune(raw[i:])
		cv := raw[i : i+w]
		if c == utf8.RuneError && w == 1 {
			cv = []byte(string(utf8.RuneError))
		}
		runes = append(runes, rn{i, i + w, cv})
		i += w
	}
	runeOf := func(pos int) int { // the rune holding source byte pos
		for k, r := range runes {
			if pos < r.end {
				return k
			}
		}
		return len(runes)
	}
	var conv []byte
	var convRune []int
	for k, r := range runes {
		conv = append(conv, r.conv...)
		for range r.conv {
			convRune = append(convRune, k)
		}
	}
	type iv struct{ a, b int } // rune indexes, b exclusive
	var ivs []iv
	sp, _ := set.Spans(raw, len(raw))
	for _, x := range sp {
		if x.Mark {
			ivs = append(ivs, iv{runeOf(x.Start), runeOf(x.End-1) + 1})
		}
	}
	sp, _ = set.Spans(conv, len(conv))
	for _, x := range sp {
		if x.Mark {
			ivs = append(ivs, iv{convRune[x.Start], convRune[x.End-1] + 1})
		}
	}
	// As UTF-8 by maximal subparts: units of runes, a subpart's invalid
	// bytes one U+FFFD.
	type unit struct {
		a, b int // runes
		conv []byte
	}
	var units []unit
	unitOf := make([]int, len(runes)+1) // the unit a rune starts or is in
	for k := 0; k < len(runes); {
		r := runes[k]
		n := 1
		if c, w := utf8.DecodeRune(raw[r.start:]); c == utf8.RuneError && w == 1 {
			n = redact.IllFormedSubpart(raw[r.start:])
		}
		for j := k; j < k+n; j++ {
			unitOf[j] = len(units)
		}
		units = append(units, unit{k, k + n, r.conv})
		k += n
	}
	unitOf[len(runes)] = len(units)
	var conv2 []byte
	var conv2Unit []int
	for k, u := range units {
		conv2 = append(conv2, u.conv...)
		for range u.conv {
			conv2Unit = append(conv2Unit, k)
		}
	}
	sp, _ = set.Spans(conv2, len(conv2))
	for _, x := range sp {
		if x.Mark {
			ivs = append(ivs, iv{units[conv2Unit[x.Start]].a, units[conv2Unit[x.End-1]].b})
		}
	}
	for i := 1; i < len(ivs); i++ {
		for j := i; j > 0 && ivs[j].a < ivs[j-1].a; j-- {
			ivs[j], ivs[j-1] = ivs[j-1], ivs[j]
		}
	}
	var joined []iv
	for _, x := range ivs {
		if k := len(joined); k > 0 && x.a < joined[k-1].b {
			joined[k-1].b = max(joined[k-1].b, x.b)
			continue
		}
		joined = append(joined, x)
	}
	forms := redact.Forms(value)
	lowerAll := func(b []byte) []byte { // ASCII only, as redact folds
		out := make([]byte, len(b))
		for i, c := range b {
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			out[i] = c
		}
		return out
	}
	proper := func(b []byte) bool {
		for _, f := range forms {
			if len(b) > 0 && len(b) < len(f) && bytes.HasPrefix(lowerAll(f), lowerAll(b)) {
				return true
			}
		}
		return false
	}
	hold := len(runes)
	if !complete {
		// An unfinished sequence: a lead byte in the last three, only
		// continuation bytes after it, not enough of them.
		u := len(runes)
		for k := len(runes) - 1; k >= 0 && runes[k].start > len(raw)-utf8.UTFMax; k-- {
			if utf8.RuneStart(raw[runes[k].start]) {
				if !utf8.FullRune(raw[runes[k].start:]) {
					u = k
				}
				break
			}
		}
		for k := 0; k < len(runes); k++ {
			var cv, cv2 []byte
			for _, r := range runes[k:u] {
				cv = append(cv, r.conv...)
			}
			if k < u && units[unitOf[k]].a == k {
				for _, un := range units[unitOf[k]:unitOf[u]] {
					cv2 = append(cv2, un.conv...)
				}
			}
			if k >= u || proper(raw[runes[k].start:]) || proper(cv) || proper(cv2) {
				hold = k
				break
			}
		}
	}
	var out []byte
	k := 0
	for _, x := range joined {
		for ; k < x.a; k++ {
			if k < hold {
				out = append(out, runes[k].conv...)
			}
		}
		out = append(out, redact.Mark...)
		k = x.b
	}
	for ; k < len(runes); k++ {
		if k < hold {
			out = append(out, runes[k].conv...)
		}
	}
	return out, len(joined)
}

// answerOutput gives what the plain reference gives, on random values
// holding U+FFFD and captures made of pieces of their forms, written as
// they are or with invalid bytes in place of U+FFFD, overlapping, cut
// anywhere, complete or not.
func TestAnswerOutputMatchesAReference(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 9))
	fffd := []byte(string(utf8.RuneError))
	alpha := []string{"a", "b", string(utf8.RuneError), "п", "<", "\n", "\""}
	for i := 0; i < 100000; i++ {
		var v []byte
		for n := 2 + rng.IntN(6); n > 0; n-- {
			v = append(v, alpha[rng.IntN(len(alpha))]...)
		}
		if !bytes.Contains(v, fffd) {
			v = append(v, fffd...)
		}
		forms := redact.Forms(v)
		var raw []byte
		for n := 1 + rng.IntN(4); n > 0; n-- {
			f := forms[rng.IntN(len(forms))]
			switch rng.IntN(4) {
			case 1:
				f = bytes.ReplaceAll(f, fffd, []byte{0xff})
			case 2:
				f = bytes.Replace(f, fffd, []byte{0x80}, 1)
			case 3:
				f = bytes.ReplaceAll(f, fffd, [][]byte{{0xe2, 0x82}, {0xf0, 0x90, 0x80}, {0xc3}}[rng.IntN(3)])
			}
			a := 0
			if rng.IntN(2) == 0 {
				a = rng.IntN(len(f))
			}
			raw = append(raw, f[a:a+1+rng.IntN(len(f)-a)]...)
			if rng.IntN(4) == 0 {
				raw = append(raw, '#')
			}
		}
		complete := rng.IntN(2) == 0
		set := redact.NewSet(v)
		want, wn := referenceAnswer(set, v, append([]byte(nil), raw...), complete)
		in := string(raw)
		got, n, _ := answerOutput(set, raw, complete)
		set.Clear()
		if !bytes.Equal(got, want) || n != wn {
			t.Fatalf("value %q, capture %q, complete %v: %q (%d), want %q (%d)", v, in, complete, got, n, want, wn)
		}
	}
}

// Values holding U+FFFD written differently from themselves, in copies
// that overlap: each found by a random search against the plain
// reference, where an answer that looked only as read, then only at the
// converted parts between, gave back part of the value.
func TestAnswerOutputTransformedOverlaps(t *testing.T) {
	for _, c := range []struct {
		value, capture string
		complete       bool
		want           string
	}{
		{"b\"\"�ab", "2222efbfbdab\\\"\\\"�ab\"\"\x80a", false, "2222efbfbda" + redact.Mark},
		{"a\"�\n\n", "a%22%EF%BF%BD%0A%0a\\\"\xff\\u000A\\u000Aa", true, redact.Mark + "a"},
		{"��\n<\"�", "��\\n\\u003C\\\"�\xbd\n<\"\xef", true, redact.Mark},
		{"<�п\"a<", "PO+/vdC/I<\x80п\\\"a#<�п\\\"a<\xffп\\\"a<", false, "PO+/vdC/I<�п\\\"a#" + redact.Mark},
	} {
		set := redact.NewSet([]byte(c.value))
		got, n, _ := answerOutput(set, []byte(c.capture), c.complete)
		set.Clear()
		if string(got) != c.want || n != 1 {
			t.Errorf("value %q, capture %q: %q (%d), want %q", c.value, c.capture, got, n, c.want)
		}
	}
}

// A value that is not UTF-8, written with other invalid bytes in place of
// its own: found as UTF-8, where both are U+FFFD, whatever the Go version
// (encoding/json writes an invalid byte differently in 1.26 and 1.27).
func TestAnswerOutputInvalidValueWrittenDifferently(t *testing.T) {
	value := []byte("\x80key-s3cret-\xffЀ")
	set := redact.NewSet(value)
	defer set.Clear()
	capture := "log: \xfekey-s3cret-\xfeЀ"
	got, n, _ := answerOutput(set, []byte(capture), true)
	if string(got) != "log: "+redact.Mark || n != 1 {
		t.Errorf("complete: %q, %d", got, n)
	}
	for cut := len("log: ") + 1; cut < len(capture); cut++ {
		got, _, _ = answerOutput(set, []byte(capture[:cut]), false)
		if string(got) != "log: " {
			t.Errorf("cut at %d: %q", cut, got)
		}
	}
}

// A value holding both an invalid byte and U+FFFD, written with another
// invalid byte for its U+FFFD.
func TestAnswerOutputInvalidAndReplacementInTheValue(t *testing.T) {
	value := []byte("\x80key" + string(utf8.RuneError) + "more")
	set := redact.NewSet(value)
	defer set.Clear()
	got, n, _ := answerOutput(set, []byte("a \x80key\xfemore b"), true)
	if string(got) != "a "+redact.Mark+" b" || n != 1 {
		t.Errorf("complete: %q, %d", got, n)
	}
	got, _, _ = answerOutput(set, []byte("a \x80key\xfemo"), false)
	if string(got) != "a " {
		t.Errorf("cut: %q", got)
	}
}

// A value holding a truncated UTF-8 sequence, written by a decoder that
// makes each maximal ill-formed subpart one U+FFFD (.NET, Python, Rust,
// browsers), or by one that makes each invalid byte one (Go): found
// either way, complete and cut at every byte.
func TestAnswerOutputTruncatedSequenceInTheValue(t *testing.T) {
	fffd := string(utf8.RuneError)
	for _, c := range []struct{ value, written string }{
		{"key-\xe2\x82-s3cret", "key-" + fffd + "-s3cret"},
		{"key-\xe2\x82-s3cret", "key-" + fffd + fffd + "-s3cret"},
		{"key-\xe2\x82-s3cret", "key-\xe2\x82-s3cret"},
		{"\xf0\x90\x80key-s3cret", fffd + "key-s3cret"},
		{"\xf0\x90\x80key-s3cret", "\xf0\x90\x80key-s3cret"},
		// Both: a truncated sequence and lone invalid bytes.
		{"\xffkey-\xe2\x82-s\x80cret", fffd + "key-" + fffd + "-s" + fffd + "cret"},
		{"\xffkey-\xe2\x82-s\x80cret", "\xfekey-\xff\xff-s\xffcret"},
		// A U+FFFD, then text, then a truncated sequence, back to back.
		{fffd + "ab\xc3", fffd + "ab" + fffd},
		{fffd + "ab\xc3", "\xffab\xc3"},
	} {
		set := redact.NewSet([]byte(c.value))
		capture := "log: " + c.written
		got, n, _ := answerOutput(set, []byte(capture), true)
		if string(got) != "log: "+redact.Mark || n != 1 {
			t.Errorf("value %q, capture %q: %q, %d", c.value, capture, got, n)
		}
		for cut := len("log: ") + 1; cut < len(capture); cut++ {
			// Nothing of the value, marked or withheld (a cut can end in
			// a sequence that converts to a whole form).
			got, _, _ = answerOutput(set, []byte(capture[:cut]), false)
			if g := string(got); g != "log: " && g != "log: "+redact.Mark {
				t.Errorf("value %q, capture %q cut at %d: %q", c.value, capture, cut, got)
			}
		}
		set.Clear()
	}
}

// A value holding U+FFFD, written with a truncated sequence in its place
// that a decoder by maximal subparts makes one U+FFFD (and Go's rule
// more than one): found, complete and cut at every byte.
func TestAnswerOutputReplacementWrittenAsASubpart(t *testing.T) {
	fffd := string(utf8.RuneError)
	for _, c := range []struct{ value, written string }{
		{"key-" + fffd + "-s3cret", "key-\xe2\x82-s3cret"},
		{"key-" + fffd + "-s3cret", "key-\xf0\x90\x80-s3cret"},
		{fffd + "key-s3cret" + fffd, "\xf4\x8fkey-s3cret\xed\x9f"},
		// The subpart next to an invalid byte that is not part of it.
		{"key-" + fffd + fffd + "s3cret", "key-\xe2\x82\xffs3cret"},
	} {
		set := redact.NewSet([]byte(c.value))
		capture := "log: " + c.written
		got, n, _ := answerOutput(set, []byte(capture), true)
		if string(got) != "log: "+redact.Mark || n != 1 {
			t.Errorf("value %q, capture %q: %q, %d", c.value, capture, got, n)
		}
		for cut := len("log: ") + 1; cut < len(capture); cut++ {
			got, _, _ = answerOutput(set, []byte(capture[:cut]), false)
			if g := string(got); g != "log: " && g != "log: "+redact.Mark {
				t.Errorf("value %q, capture %q cut at %d: %q", c.value, capture, cut, got)
			}
		}
		set.Clear()
	}
}

// A capture whose invalid bytes are each a subpart of their own builds
// nothing for the second text; one with a longer subpart builds an entry
// per subpart.
func TestSubpartMapOnlyWhenLonger(t *testing.T) {
	b := bytes.Repeat([]byte("\xffa\x80"), 1000)
	rm := newRuneMap(b)
	defer rm.clear()
	if sm := newSubpartMap(b, rm); sm.longer || sm.start != nil || sm.end != nil || sm.shift != nil {
		t.Errorf("built for no longer subpart: %v, %d", sm.longer, len(sm.start))
	}
	b = append(b, "\xe2\x82"...)
	rm2 := newRuneMap(b)
	defer rm2.clear()
	sm := newSubpartMap(b, rm2)
	if !sm.longer || len(sm.start) != 2001 || cap(sm.start) != 2001 || len(sm.shift) != 2002 || cap(sm.shift) != 2002 {
		t.Errorf("longer %v, %d subparts (cap %d), %d shifts (cap %d)", sm.longer, len(sm.start), cap(sm.start), len(sm.shift), cap(sm.shift))
	}
}
