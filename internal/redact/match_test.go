package redact

import (
	"bytes"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// takeOverAnywhere makes the matcher take over after a random, small
// amount of direct comparing, for the rest of t: also at once, and never
// (a budget of -1 left at the first position, or none spent).
func takeOverAnywhere(t *testing.T, rng *rand.Rand) {
	old := budget
	t.Cleanup(func() { budget = old })
	budget = func(nforms, n int) int {
		if rng.IntN(8) == 0 {
			return 1 << 40
		}
		return rng.IntN(40) - 1
	}
}

// naiveSpans is Spans as it was written before the matcher: every form
// tried at every position, longest first. The matcher's yardstick.
func naiveSpans(list []form, data []byte, end int) ([]Span, int) {
	end = min(max(end, 0), len(data))
	longest := func(i int) int {
		for _, f := range list {
			if f.match(data[i:]) {
				return len(f.b)
			}
		}
		return 0
	}
	var spans []Span
	count, pos := 0, 0
	for i := 0; i < end; {
		n := longest(i)
		if n == 0 {
			i++
			continue
		}
		e := i + n
		for j := i + 1; j < e; j++ {
			e = max(e, j+longest(j))
		}
		if pos < i {
			spans = append(spans, Span{Start: pos, End: i})
		}
		spans = append(spans, Span{Start: i, End: e, Mark: true})
		count++
		pos, i = e, e
	}
	if pos < end {
		spans = append(spans, Span{Start: pos, End: end})
	}
	return spans, count
}

// matchAlphabet holds what decides the folded places (percent signs,
// backslashes, u in both cases, hex letters in both cases) and bytes
// that are escaped or invalid.
var matchAlphabet = []string{
	"%", "\\", "u", "U", "0", "1", "a", "A", "c", "C", "f", "F", "g", "<", ">", "&", "\n", "\x01", "\x1f", "\"", "/",
	" ", "+", "~", "\xff", "\xe2\x82", "\xef\xbf\xbd", "п",
}

func randomBytes(rng *rand.Rand, n int) []byte {
	var b []byte
	for ; n > 0; n-- {
		b = append(b, matchAlphabet[rng.IntN(len(matchAlphabet))]...)
	}
	return b
}

// flipCase changes the case of some ASCII letters of b.
func flipCase(rng *rand.Rand, b []byte) []byte {
	b = slices.Clone(b)
	for i, c := range b {
		if isLetter(c) && rng.IntN(3) == 0 {
			b[i] = c ^ 0x20
		}
	}
	return b
}

// The matcher finds what trying every form at every position finds, on
// random values and data made of their forms (whole, cut, with letters
// in another case, after a percent sign, backslashes or `\u`), and every
// form of every value is searched for by a rule, none compared at every
// position.
func TestMatcherAgreesWithNaive(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 11))
	takeOverAnywhere(t, rng)
	n := 40000
	if testing.Short() {
		n = 4000
	}
	for i := 0; i < n; i++ {
		v := randomBytes(rng, 1+rng.IntN(6))
		set := NewSet(v)
		for _, p := range set.f.m.pats {
			if p.fam == famOther {
				t.Fatalf("value %q: form %q is in no family", v, p.f.b)
			}
		}
		list := set.f.list
		var data []byte
		for k := 1 + rng.IntN(5); k > 0; k-- {
			switch rng.IntN(5) {
			case 0:
				data = append(data, randomBytes(rng, 1+rng.IntN(4))...)
			case 1:
				data = append(data, []string{"%", "\\", "\\\\", "\\u", "\\\\u", "%2", "\\u00"}[rng.IntN(7)]...)
			}
			f := list[rng.IntN(len(list))].b
			if rng.IntN(2) == 0 {
				f = flipCase(rng, f)
			}
			a := 0
			if rng.IntN(3) == 0 {
				a = rng.IntN(len(f))
			}
			data = append(data, f[a:a+1+rng.IntN(len(f)-a)]...)
		}
		end := len(data)
		if rng.IntN(3) == 0 {
			end = rng.IntN(len(data) + 1)
		}
		got, gn := set.Spans(data, end)
		want, wn := naiveSpans(list, data, end)
		if !slices.Equal(got, want) || gn != wn {
			t.Fatalf("value %q, data %q, end %d:\n got %v (%d)\nwant %v (%d)", v, data, end, got, gn, want, wn)
		}
		set.Clear()
	}
}

// Merged sets are searched as the union of their forms.
func TestMatcherMerged(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 13))
	takeOverAnywhere(t, rng)
	for i := 0; i < 5000; i++ {
		a, b := randomBytes(rng, 1+rng.IntN(5)), randomBytes(rng, 1+rng.IntN(5))
		set := Merge(NewSet(a), NewSet(b))
		var data []byte
		for k := 1 + rng.IntN(5); k > 0; k-- {
			f := set.f.list[rng.IntN(len(set.f.list))].b
			if rng.IntN(2) == 0 {
				f = flipCase(rng, f)
			}
			data = append(data, randomBytes(rng, rng.IntN(3))...)
			data = append(data, f[:1+rng.IntN(len(f))]...)
		}
		got, gn := set.Spans(data, len(data))
		want, wn := naiveSpans(set.f.list, data, len(data))
		if !slices.Equal(got, want) || gn != wn {
			t.Fatalf("values %q %q, data %q:\n got %v (%d)\nwant %v (%d)", a, b, data, got, gn, want, wn)
		}
		set.Clear()
	}
}

// A hostile value (one byte repeated, the longest a run takes) and
// output made to look like it everywhere: 1 MiB is redacted in time
// linear in its length, not in its length times the value's.
func TestMatcherHostileTime(t *testing.T) {
	cases := []struct {
		name  string
		value []byte
		data  func(n int) []byte
	}{
		// Each: the data matches a long form up to a byte near its end,
		// at every position.
		{"its own bytes", bytes.Repeat([]byte("a"), MaxValue), func(n int) []byte {
			d := bytes.Repeat([]byte("a"), n)
			for i := MaxValue - 1; i < n; i += MaxValue {
				d[i] = 'b'
			}
			return d
		}},
		{"its own bytes, another case", bytes.Repeat([]byte("a"), MaxValue), func(n int) []byte {
			d := bytes.Repeat([]byte("a"), n)
			for i := MaxValue - 1; i < n; i += MaxValue {
				d[i] = 'A'
			}
			return d
		}},
		{"JSON escapes", bytes.Repeat([]byte("\x1f"), MaxValue), func(n int) []byte {
			d := bytes.Repeat([]byte(`\u001f`), n/6)
			for i := 0; i < len(d); i += 6 {
				if i/6%2 == 0 {
					d[i+5] = 'F' // folded: still a match
				}
				if i/6%MaxValue == MaxValue-1 {
					d[i+1] = 'U' // not folded
				}
			}
			return d
		}},
		{"percent escapes", bytes.Repeat([]byte("\xaf"), MaxValue), func(n int) []byte {
			d := bytes.Repeat([]byte("%af"), n/3)
			for i := 0; i < len(d); i += 3 {
				if i/3%2 == 0 {
					d[i+1] = 'A'
				}
				if i/3%MaxValue == MaxValue-1 {
					d[i] = '#'
				}
			}
			return d
		}},
	}
	for _, c := range cases {
		set, err := NewRunSet(c.value)
		if err != nil {
			t.Fatal(err)
		}
		data := c.data(1 << 20)
		start := time.Now()
		set.Spans(data, len(data))
		set.RedactCount(data)
		// About 50 ms here, where trying every form at every position
		// took about 7 s; the bound leaves room for a slow machine. The
		// race detector slows both by tens of times.
		bound := 2 * time.Second
		if raceOn {
			bound = 60 * time.Second
		}
		if d := time.Since(start); d > bound {
			t.Errorf("%s: %v for 1 MiB twice", c.name, d)
		} else {
			t.Logf("%s: %v for 1 MiB twice", c.name, d)
		}
		set.Clear()
	}
}

// Clear zeroes the matcher's own copies of the forms, and a cleared set's
// matcher is gone.
func TestClearZeroesMatcher(t *testing.T) {
	set := NewSet([]byte("p\x1fa<ss%/\"w d\n"))
	var bufs [][]byte
	for _, p := range set.f.m.pats {
		if p.own {
			bufs = append(bufs, p.suf)
		}
	}
	if len(bufs) == 0 {
		t.Fatal("no copies to see cleared")
	}
	var fails [][]int32
	for _, p := range set.f.m.pats {
		fails = append(fails, p.fail)
	}
	set.Clear()
	for _, f := range fails {
		if slices.ContainsFunc(f, func(k int32) bool { return k != 0 }) {
			t.Fatalf("a failure table not zeroed: %v", f)
		}
	}
	for _, b := range bufs {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("a copy not zeroed: %q", b)
		}
	}
	if set.f.m != nil {
		t.Error("the matcher is still there")
	}
}

// The second byte's limits of Unicode's Table 3-7, which end a subpart
// early after E0, ED, F0 and F4, and the usual range after the others.
func TestIllFormedSubpartLimits(t *testing.T) {
	for _, c := range []struct {
		b    string
		want int
	}{
		{"\xe0\x9f", 1}, {"\xe0\xa0", 2}, {"\xe0\xbf\x41", 2},
		{"\xed\x9f", 2}, {"\xed\xa0", 1},
		{"\xf0\x8f", 1}, {"\xf0\x90", 2}, {"\xf0\x90\x80", 3}, {"\xf0\xbf\x80\x41", 3},
		{"\xf4\x8f", 2}, {"\xf4\x90", 1},
		{"\xe1\x80", 2}, {"\xe1\x7f", 1}, {"\xf1\xc0", 1}, {"\xc2\x41", 1}, {"\xc1\x80", 1}, {"\x80", 1}, {"\xf5\x80", 1},
	} {
		if got := IllFormedSubpart([]byte(c.b)); got != c.want {
			t.Errorf("%x: %d, want %d", c.b, got, c.want)
		}
	}
}

// Merge clears the matchers of the sets it empties: their copies of the
// forms are zero.
func TestMergeClearsMatchers(t *testing.T) {
	a, b := NewSet([]byte("p\x1fa%")), NewSet([]byte("q\x1eb%"))
	var bufs [][]byte
	var fails [][]int32
	for _, s := range []Set{a, b} {
		for _, p := range s.f.m.pats {
			if p.own {
				bufs = append(bufs, p.suf)
			}
			fails = append(fails, p.fail)
		}
	}
	merged := Merge(a, b)
	defer merged.Clear()
	for _, buf := range bufs {
		if !bytes.Equal(buf, make([]byte, len(buf))) {
			t.Errorf("a copy not zeroed: %q", buf)
		}
	}
	for _, f := range fails {
		if slices.ContainsFunc(f, func(k int32) bool { return k != 0 }) {
			t.Errorf("a failure table not zeroed: %v", f)
		}
	}
	if a.f.m != nil || b.f.m != nil {
		t.Error("an emptied set kept its matcher")
	}
}

// A form whose folded places hold a letter that is not a hex digit is in
// no family, even where its places fit a rule: compared at every
// position (and still found).
func TestClassifyHexOnly(t *testing.T) {
	f := form{b: []byte("x%gZ"), fold: []bool{false, false, true, true}}
	if p := classify(f); p.fam != famOther {
		t.Errorf("family %d", p.fam)
	}
	f = form{b: []byte("x%aF"), fold: []bool{false, false, true, true}}
	if p := classify(f); p.fam != famPercent {
		t.Errorf("hex digits: family %d", p.fam)
	}
	m := newMatcher([]form{{b: []byte("x%gZ"), fold: []bool{false, false, true, true}}})
	sc := m.scan([]byte("..x%Gz.."))
	if n := sc.at(2); n != 4 {
		t.Errorf("not found: %d", n)
	}
}

// stepPieces redacts data fed in pieces of size piece as the proxy's
// stream does (hold back the longest form less one, keep a run that
// crosses the cut whole), and says the work it took.
func stepPieces(set Set, data []byte, piece int) int64 {
	before := Work()
	hold := max(set.Longest()-1, 0)
	var pending []byte
	for off := 0; off < len(data); off += piece {
		pending = append(pending, data[off:min(off+piece, len(data))]...)
		cut := len(pending) - hold
		if cut <= 0 {
			continue
		}
		spans, _ := set.Spans(pending, cut)
		if n := len(spans); n > 0 && spans[n-1].Mark && spans[n-1].End > cut {
			cut = spans[n-1].Start
		}
		if cut == 0 {
			continue
		}
		set.Redact(pending[:cut])
		pending = append(pending[:0], pending[cut:]...)
	}
	set.Spans(pending, len(pending))
	set.Redact(pending)
	return Work() - before
}

// The work redaction takes, fed in pieces as a stream is: never more than
// a small constant times what the direct compare alone takes (redaction
// before the matcher), whatever the pieces, for harmless and hostile
// values; and for a hostile value in large pieces, linear in the data,
// far below the direct compare.
func TestWorkInPieces(t *testing.T) {
	rng := rand.New(rand.NewPCG(9, 4))
	alnum := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[rng.IntN(62)]
		}
		return b
	}
	text := func(n int) []byte {
		line := []byte("data: {\"id\":\"x\",\"delta\":{\"content\":\" hello world\"}}\n\n")
		return bytes.Repeat(line, n/len(line)+1)[:n]
	}
	hostile := func(n int) []byte {
		d := bytes.Repeat([]byte("a"), n)
		for i := 4000 - 1; i < n; i += 4000 {
			d[i] = 'b'
		}
		return d
	}
	direct := func(f func() int64) int64 {
		old := budget
		budget = func(int, int) int { return 1 << 40 }
		defer func() { budget = old }()
		return f()
	}
	for _, c := range []struct {
		name  string
		value []byte
		data  func(int) []byte
	}{
		{"50 bytes, text", alnum(50), text},
		{"1700 bytes, text", alnum(1700), text},
		{"16000 bytes, text", alnum(16000), text},
		{"hostile", bytes.Repeat([]byte("a"), 4000), hostile},
	} {
		set := NewSet(c.value)
		for _, piece := range []int{1, 64, 32 << 10} {
			n := 256 << 10
			if piece == 1 {
				n = 16 << 10
			}
			data := c.data(n)
			got := stepPieces(set, data, piece)
			old := direct(func() int64 { return stepPieces(set, data, piece) })
			t.Logf("%s, pieces of %d: %d (%.1f a byte), direct %d", c.name, piece, got, float64(got)/float64(n), old)
			if got > 3*old+int64(n) {
				t.Errorf("%s, pieces of %d: %d, more than 3 times the direct compare's %d", c.name, piece, got, old)
			}
			if c.name == "hostile" && piece == 32<<10 && got > old/10 {
				t.Errorf("hostile in large pieces: %d, not far below the direct compare's %d", got, old)
			}
		}
		set.Clear()
	}
}
