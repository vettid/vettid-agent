package redact

import (
	"bytes"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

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
	set.Clear()
	for _, b := range bufs {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("a copy not zeroed: %q", b)
		}
	}
	if set.f.m != nil {
		t.Error("the matcher is still there")
	}
}
