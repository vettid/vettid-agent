package redact

// The matcher finds, for each position of data, the longest form that
// occurs there (as form.match finds it), in time linear in len(data)
// for a given set: each form is searched for with Knuth-Morris-Pratt, so
// no position is compared again for a form, whatever the value and the
// data are. The bytes of a form that match in either case (an escape's
// hex digits) are handled by searching a copy of data in which the same
// places are lowered, computed from the bytes before each place:
//
//   - a percent form (and the form encoding) has its folded digits
//     exactly at the two places after each '%', and every '%' in it starts
//     an escape (a '%' of the value is "%25"); data is searched with the
//     letters at the two places after any '%' lowered;
//   - a JSON form has its folded digits exactly at the four places after
//     each `\u` that starts an escape, which is each `\u` after an odd
//     number of backslashes (a backslash of the value is `\\`); data is
//     searched with the letters at the four places after any such `\u`
//     lowered.
//
// Inside an occurrence these places are the same in data and in the
// form, as long as what decides them lies inside the occurrence: for a
// percent form, from its third byte on; for a JSON form, from six bytes
// after the backslashes it starts with. The bytes before that are
// compared directly, as form.match does, and a form no longer than that
// is compared whole. A form whose folded places fit neither rule (none
// is built today) is compared at every position.

const (
	famExact = iota // no folded letters: data as it is
	famPercent
	famJSON
	famOther
)

// pat is one form, as the matcher searches for it.
type pat struct {
	f    form
	fam  int
	r    int     // famJSON: how many backslashes the form starts with
	c    int     // bytes compared directly at an occurrence's start (r of them by run length)
	suf  []byte  // f.b[c:] as the searched copy of data holds it; nil when len(f.b) <= c
	own  bool    // suf is the matcher's own buffer
	fail []int32 // the failure function of suf
}

type matcher struct {
	pats  []pat
	lmax  int
	which [famOther + 1]bool // families present
}

func isLetter(c byte) bool { c |= 0x20; return c >= 'a' && c <= 'z' }

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'f'
}

// percentPlace says whether place t of b is one of the two after a '%'.
func percentPlace(b []byte, t int) bool {
	return t >= 1 && b[t-1] == '%' || t >= 2 && b[t-2] == '%'
}

// jsonPlace says whether place t of b is one of the four after a `\u`
// whose backslash ends an odd run of them; run(i) is the length of the
// run of backslashes ending at i.
func jsonPlace(b []byte, t int, run func(int) int) bool {
	for i := max(t-5, 0); i <= t-2; i++ {
		if b[i] == '\\' && b[i+1] == 'u' && run(i)%2 == 1 {
			return true
		}
	}
	return false
}

func newMatcher(list []form) *matcher {
	m := &matcher{}
	for _, f := range list {
		p := classify(f)
		m.pats = append(m.pats, p)
		m.which[p.fam] = true
		m.lmax = max(m.lmax, len(f.b))
	}
	return m
}

// classify finds f's family and builds what is searched for.
func classify(f form) pat {
	b := f.b
	p := pat{f: f, fam: famExact}
	folded, hexOnly := false, true
	for k, fl := range f.fold {
		if fl {
			folded = folded || isLetter(b[k])
			hexOnly = hexOnly && isHex(b[k])
		}
	}
	if folded {
		p.fam = famOther
		runs := make([]int, len(b))
		for i, c := range b {
			if c == '\\' {
				runs[i] = 1
				if i > 0 {
					runs[i] += runs[i-1]
				}
			}
		}
		run := func(i int) int { return runs[i] }
		agrees := func(place func(int) bool) bool {
			for k, c := range b {
				if isLetter(c) && place(k) != f.fold[k] {
					return false
				}
			}
			return true
		}
		switch {
		case !hexOnly:
		case agrees(func(t int) bool { return percentPlace(b, t) }):
			p.fam, p.c = famPercent, 2
		case agrees(func(t int) bool { return jsonPlace(b, t, run) }):
			for p.r < len(b) && b[p.r] == '\\' {
				p.r++
			}
			p.fam, p.c = famJSON, p.r+6
		}
		clear(runs)
		if p.fam == famOther {
			return p
		}
		if len(b) > p.c {
			p.suf, p.own = make([]byte, len(b)-p.c), true
			for k := p.c; k < len(b); k++ {
				p.suf[k-p.c] = b[k]
				if f.fold[k] {
					p.suf[k-p.c] = lower(b[k])
				}
			}
		}
	} else {
		p.suf = b
	}
	if len(p.suf) > 0 {
		p.fail = make([]int32, len(p.suf))
		for i, k := 1, int32(0); i < len(p.suf); i++ {
			for k > 0 && p.suf[i] != p.suf[k] {
				k = p.fail[k-1]
			}
			if p.suf[i] == p.suf[k] {
				k++
			}
			p.fail[i] = k
		}
	}
	return p
}

// clear zeroes the matcher's own copies of the forms and what was
// derived from them.
func (m *matcher) clear() {
	if m == nil {
		return
	}
	for i := range m.pats {
		if m.pats[i].own {
			clear(m.pats[i].suf)
		}
		clear(m.pats[i].fail)
		m.pats[i] = pat{}
	}
	m.pats = nil
}

// scanner gives the longest form at each position of data, positions
// asked for in order (none asked twice is needed, none skipped is
// needed): it reads ahead the longest form's length, keeping only that
// much state.
type scanner struct {
	m    *matcher
	data []byte
	fed  int     // data[:fed] has been read
	size int     // of the rings
	best []int32 // ring: the longest form found at each start
	run  []int32 // ring: the run of backslashes ending at each place
	k    []int32 // each form's matched length
}

func (m *matcher) scan(data []byte) *scanner {
	sc := &scanner{m: m, data: data}
	if m == nil || len(m.pats) == 0 {
		return sc
	}
	sc.size = max(min(m.lmax, len(data)), 8)
	sc.best = make([]int32, sc.size)
	sc.run = make([]int32, sc.size)
	sc.k = make([]int32, len(m.pats))
	return sc
}

// at is the length of the longest form that occurs at data[q:], 0 for
// none; q is never less than an earlier call's.
func (sc *scanner) at(q int) int {
	if sc.size == 0 {
		return 0
	}
	for sc.fed < len(sc.data) && sc.fed < q+sc.m.lmax {
		sc.feed(sc.fed)
		sc.fed++
	}
	return int(sc.best[q%sc.size])
}

func (sc *scanner) runAt(i int) int { return int(sc.run[i%sc.size]) }

// feed reads data[t]: every occurrence that ends there is found.
func (sc *scanner) feed(t int) {
	d := sc.data
	c := d[t]
	n := int32(0)
	if c == '\\' {
		n = 1
		if t > 0 {
			n += sc.run[(t-1)%sc.size]
		}
	}
	sc.run[t%sc.size] = n
	sc.best[t%sc.size] = 0
	var stream [famOther + 1]byte
	stream[famExact] = c
	if sc.m.which[famPercent] {
		stream[famPercent] = c
		if percentPlace(d, t) {
			stream[famPercent] = lower(c)
		}
	}
	if sc.m.which[famJSON] {
		stream[famJSON] = c
		if jsonPlace(d, t, sc.runAt) {
			stream[famJSON] = lower(c)
		}
	}
	for i := range sc.m.pats {
		p := &sc.m.pats[i]
		m := len(p.f.b)
		if p.fam == famOther || p.suf == nil {
			// Compared whole where it would end here.
			if s := t - m + 1; s >= 0 && sc.starts(p, s, m) {
				sc.found(s, m)
			}
			continue
		}
		x := stream[p.fam]
		k := sc.k[i]
		for k > 0 && p.suf[k] != x {
			k = p.fail[k-1]
		}
		if p.suf[k] == x {
			k++
		}
		if int(k) == len(p.suf) {
			if s := t - m + 1; s >= 0 && sc.starts(p, s, p.c) {
				sc.found(s, m)
			}
			k = p.fail[k-1]
		}
		sc.k[i] = k
	}
}

// starts says whether data[s:] starts with p's first n bytes (all of
// them for a form compared whole), compared as form.match compares.
func (sc *scanner) starts(p *pat, s, n int) bool {
	n = min(n, len(p.f.b))
	from := 0
	if p.fam == famJSON && p.r > 0 {
		r := min(p.r, n)
		if sc.runAt(s+r-1) < r {
			return false
		}
		from = r
	}
	d := sc.data[s:]
	for k := from; k < n; k++ {
		if x, y := d[k], p.f.b[k]; x != y && (!p.f.fold[k] || lower(x) != lower(y)) {
			return false
		}
	}
	return true
}

func (sc *scanner) found(s, m int) {
	if b := &sc.best[s%sc.size]; int32(m) > *b {
		*b = int32(m)
	}
}
