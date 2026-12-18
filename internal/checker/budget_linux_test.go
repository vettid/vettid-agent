//go:build linux

package checker

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// tickClock moves by a nanosecond at each reading: a pass with a 1 ns
// budget has spent it by its first look at the clock after the start, while
// every bound of the load and digest reading (1 s) is far away.
type tickClock struct{ *fakeClock }

func (c *tickClock) Now() (int64, error) { c.ns++; return c.ns, nil }

// No budget left when the questions would start: the asker is not called,
// and the answer is the late code. The digest reading is quick, so its own
// bound does not decide this.
func TestNoBudgetLeftAsksNothing(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle() // a record that long ago saw the inputs: no wait for them
	slept := e.clock.slept()
	calls := 0
	e.cfg.Asker = askerFunc2(func(context.Context) Answer { calls++; return Answer{Result: ResultClear} })
	e.cfg.Clock = &tickClock{e.clock}
	e.cfg.Budget = 1
	id := e.request()
	Run(e.cfg)
	r, ok := e.result(id)
	if !ok || r.Result != ResultNotChecked || len(r.NotChecked) != 1 || r.NotChecked[0] != CodeLate {
		t.Errorf("%+v", r)
	}
	if calls != 0 {
		t.Errorf("the asker was called %d times", calls)
	}
	if e.clock.slept() != slept {
		t.Errorf("the pass waited: %v", e.clock.sleeps)
	}
}

// A load record that is not the canonical bytes is no record: the pass
// starts its own wait for polkit's inputs, and writes the canonical record.
func TestNonCanonicalLoadRecordIsNoRecord(t *testing.T) {
	e := newEnv(t)
	e.rule("50-a.rules", "A")
	e.settle()
	old := e.record()
	path := filepath.Join(e.dir("state"), LoadFile)
	run := func() (waited int64) {
		e.cfg.Asker = askerFunc2(func(context.Context) Answer { return Answer{Result: ResultClear} })
		before := e.clock.slept()
		Run(e.cfg)
		return e.clock.slept() - before
	}
	// The record as it is, canonical: no wait.
	e.request()
	if w := run(); w != 0 {
		t.Fatalf("a canonical settled record waited %d", w)
	}
	// The same fields with other bytes: refused as a record.
	canon, _ := os.ReadFile(path)
	for name, b := range map[string][]byte{
		"a space":      append(append([]byte{}, canon[:len(canon)-1]...), ' ', '}'),
		"a newline":    append(append([]byte{}, canon...), '\n'),
		"an extra key": append(append([]byte{}, canon[:len(canon)-1]...), []byte(`,"x":1}`)...),
	} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		e.clock.ns += 10e9
		e.request()
		if w := run(); w == 0 {
			t.Errorf("%s: the pass took the record", name)
		}
		if got := e.record(); got.FirstSeen <= old.FirstSeen {
			t.Errorf("%s: first_seen %d, not a new record", name, got.FirstSeen)
		}
		if b2, _ := os.ReadFile(path); string(b2) == string(b) {
			t.Errorf("%s: the file was not replaced by the canonical one", name)
		}
		old = e.record()
	}
}
