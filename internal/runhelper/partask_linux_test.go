//go:build linux

package runhelper

import (
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
)

// askWorld is the schedule's surroundings: a clock, the pass's record, the
// file, and the request writer, all fake.
type askWorld struct {
	now     int64
	boot    string
	bootErr error
	nowErr  error
	rec     checker.PassRecord
	recErr  error
	file    checker.PolicyAsk
	fileOK  bool
	storeEr error
	stores  int
	sent    int
	sendErr error
}

const (
	sec   = int64(time.Second)
	minNs = 60 * sec
)

func newAskWorld() *askWorld {
	return &askWorld{now: 1000 * minNs, boot: pcBoot, recErr: checker.ErrNoRecord}
}

func (w *askWorld) sched() *askSchedule {
	return &askSchedule{
		boot:   func() (string, error) { return w.boot, w.bootErr },
		now:    func() (int64, error) { return w.now, w.nowErr },
		record: func() (checker.PassRecord, error) { return w.rec, w.recErr },
		load:   func() (checker.PolicyAsk, bool) { return w.file, w.fileOK },
		store: func(a checker.PolicyAsk) error {
			w.stores++
			if w.storeEr != nil {
				return w.storeEr
			}
			w.file, w.fileOK = a, true
			return nil
		},
		send: func() error {
			if w.sendErr != nil {
				return w.sendErr
			}
			w.sent++
			return nil
		},
	}
}

// at moves the clock to m minutes (plus s seconds) after the first check.
func (w *askWorld) at(base int64, m, s int64) { w.now = base + m*minNs + s*sec }

// The first request is made at once; the first five minutes allow one a
// minute, so the checks in between ask for nothing.
func TestAskFirstAtOnceThenOneAMinute(t *testing.T) {
	w := newAskWorld()
	s := w.sched()
	base := w.now
	s.Ask()
	if w.sent != 1 {
		t.Fatalf("the first request is not made at once: %d", w.sent)
	}
	for _, c := range []struct{ m, sec, want int64 }{
		{0, 1, 1}, {0, 30, 1}, {0, 59, 1}, // inside the minute
		{1, 0, 2}, {1, 30, 2}, // the second, a minute after the first
		{2, 0, 3}, {2, 59, 3},
		{3, 0, 4}, {3, 59, 4},
		{4, 0, 5}, {4, 59, 5}, // the fifth, and no sixth inside the five minutes
	} {
		w.at(base, c.m, c.sec)
		s.Ask()
		if int64(w.sent) != c.want {
			t.Errorf("at %dm%ds: %d requests, want %d", c.m, c.sec, w.sent, c.want)
		}
	}
}

// After the first five minutes at most one in ten minutes, counted from the
// helper's own last request when there is no record of a pass.
func TestAskThenOneInTenFromTheOwnLastRequest(t *testing.T) {
	w := newAskWorld()
	s := w.sched()
	base := w.now
	for m := int64(0); m < 5; m++ {
		w.at(base, m, 0)
		s.Ask()
	}
	if w.sent != 5 {
		t.Fatalf("%d", w.sent)
	}
	// The last request was at 4m: the next is due at 14m, not at 5m.
	for _, c := range []struct {
		m, sec int64
		want   int
	}{{5, 0, 5}, {6, 0, 5}, {13, 59, 5}, {14, 0, 6}, {14, 1, 6}, {23, 59, 6}, {24, 0, 7}} {
		w.at(base, c.m, c.sec)
		s.Ask()
		if w.sent != c.want {
			t.Errorf("at %dm%ds: %d requests, want %d", c.m, c.sec, w.sent, c.want)
		}
	}
}

// The ten minutes count from the end of the last pass too: a pass that ended
// at 9m holds the next request back until 19m.
func TestAskTenMinutesCountFromThePassEnd(t *testing.T) {
	w := newAskWorld()
	s := w.sched()
	base := w.now
	for m := int64(0); m < 5; m++ {
		w.at(base, m, 0)
		s.Ask()
	}
	w.rec = checker.PassRecord{BootID: pcBoot, Start: base + 8*minNs, End: base + 9*minNs}
	w.recErr = nil
	for _, c := range []struct {
		m, sec int64
		want   int
	}{{14, 0, 5}, {18, 59, 5}, {19, 0, 6}} {
		w.at(base, c.m, c.sec)
		s.Ask()
		if w.sent != c.want {
			t.Errorf("at %dm%ds: %d requests, want %d", c.m, c.sec, w.sent, c.want)
		}
	}
}

// A record from another boot, with an end in the future, with no end, or that
// can't be read counts as long ago: only the helper's own last request holds
// the next one back.
func TestAskRecordThatCountsAsLongAgo(t *testing.T) {
	cases := []struct {
		name   string
		rec    func(now int64) checker.PassRecord
		recErr error
	}{
		{"another boot", func(now int64) checker.PassRecord {
			return checker.PassRecord{BootID: pcOtherBoot, Start: now - 2*minNs, End: now - minNs}
		}, nil},
		{"an end in the future", func(now int64) checker.PassRecord {
			return checker.PassRecord{BootID: pcBoot, Start: now, End: now + 100*minNs}
		}, nil},
		{"no end", func(now int64) checker.PassRecord {
			return checker.PassRecord{BootID: pcBoot, Start: now - 2*minNs, End: checker.NoEnd}
		}, nil},
		{"none", func(int64) checker.PassRecord { return checker.PassRecord{} }, checker.ErrNoRecord},
		{"unreadable", func(int64) checker.PassRecord { return checker.PassRecord{} }, errors.New("bad")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newAskWorld()
			s := w.sched()
			base := w.now
			for m := int64(0); m < 5; m++ {
				w.at(base, m, 0)
				s.Ask()
			}
			// 14m: ten minutes after the last request at 4m, whatever the
			// record says (it would hold back until 24m, if it counted).
			w.at(base, 14, 0)
			w.rec, w.recErr = c.rec(w.now), c.recErr
			s.Ask()
			if w.sent != 6 {
				t.Errorf("%d requests, want 6", w.sent)
			}
		})
	}
	// A record that ended a moment ago counts, and holds the request back.
	w := newAskWorld()
	s := w.sched()
	base := w.now
	for m := int64(0); m < 5; m++ {
		w.at(base, m, 0)
		s.Ask()
	}
	w.at(base, 14, 0)
	w.rec, w.recErr = checker.PassRecord{BootID: pcBoot, Start: w.now - 30*sec, End: w.now - 1}, nil
	s.Ask()
	if w.sent != 5 {
		t.Errorf("a pass that just ended did not hold the request back: %d", w.sent)
	}
}

// A file of another boot, a file that can't be used, or one with a time in
// the future counts as no request yet: the next check asks.
func TestAskFileThatCountsAsNoRequest(t *testing.T) {
	cases := []struct {
		name string
		mut  func(w *askWorld)
	}{
		{"another boot", func(w *askWorld) {
			w.file, w.fileOK = checker.PolicyAsk{Boot: pcOtherBoot, First: w.now - sec, Last: w.now - sec}, true
		}},
		{"a first in the future", func(w *askWorld) {
			w.file, w.fileOK = checker.PolicyAsk{Boot: pcBoot, First: w.now + minNs, Last: w.now + minNs}, true
		}},
		{"a last in the future", func(w *askWorld) {
			w.file, w.fileOK = checker.PolicyAsk{Boot: pcBoot, First: w.now - sec, Last: w.now + minNs}, true
		}},
		{"unusable", func(w *askWorld) { w.fileOK = false }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newAskWorld()
			c.mut(w)
			w.sched().Ask()
			if w.sent != 1 || w.file.Boot != pcBoot || w.file.First != w.now || w.file.Last != w.now {
				t.Errorf("%d requests, file %+v", w.sent, w.file)
			}
		})
	}
	// The same file of this boot holds the request back.
	w := newAskWorld()
	w.file, w.fileOK = checker.PolicyAsk{Boot: pcBoot, First: w.now - sec, Last: w.now - sec}, true
	w.sched().Ask()
	if w.sent != 0 {
		t.Errorf("a request a second after the last: %d", w.sent)
	}
}

// A second helper for the same pairing, which starts with the file the first
// left, keeps to the same schedule.
func TestAskScheduleHoldsAcrossAHelperRestart(t *testing.T) {
	w := newAskWorld()
	w.sched().Ask()
	w.at(w.now, 0, 20)
	w.sched().Ask() // a new schedule value: nothing in memory
	if w.sent != 1 {
		t.Errorf("a restarted helper asked again inside the minute: %d", w.sent)
	}
	w.at(w.now, 1, 0)
	w.sched().Ask()
	if w.sent != 2 {
		t.Errorf("%d", w.sent)
	}
}

// The first request's time restarts only when Settle is called, and then the
// next check asks at once, at any time since the last request.
func TestAskSettleRestartsTheWindowOnly(t *testing.T) {
	w := newAskWorld()
	s := w.sched()
	base := w.now
	s.Ask()
	// Asks that find the part still not checked do not restart it.
	w.at(base, 7, 0)
	if !s.Ask() {
		t.Error("five minutes passed and the schedule does not say so")
	}
	if w.file.First != base {
		t.Errorf("the first time moved: %+v", w.file)
	}
	// Settle clears the first time; the last request is kept.
	w.at(base, 7, 10)
	s.Settle()
	if w.file.First != 0 || w.file.Last == 0 {
		t.Fatalf("%+v", w.file)
	}
	// The next cause asks at once, though the last request was seconds ago,
	// and it is a new first request: five minutes have not passed.
	w.at(base, 7, 20)
	sent := w.sent
	if s.Ask() {
		t.Error("a new window says five minutes have passed")
	}
	if w.sent != sent+1 || w.file.First != w.now {
		t.Errorf("%d -> %d requests, %+v", sent, w.sent, w.file)
	}
}

// A settled check with no first request to restart writes nothing (it happens
// at every run that is clear).
func TestAskSettleWithNothingToRestartWritesNothing(t *testing.T) {
	w := newAskWorld()
	s := w.sched()
	s.Settle()
	s.Settle()
	if w.stores != 0 || w.sent != 0 {
		t.Errorf("%d writes, %d requests", w.stores, w.sent)
	}
}

// Whether five minutes have passed since the first request is said from the
// first request's time: not before 5m, and at 5m and after.
func TestAskSaysWhenFiveMinutesPassed(t *testing.T) {
	w := newAskWorld()
	s := w.sched()
	base := w.now
	for _, c := range []struct {
		m, sec int64
		want   bool
	}{{0, 0, false}, {1, 0, false}, {4, 59, false}, {5, 0, true}, {30, 0, true}} {
		w.at(base, c.m, c.sec)
		if got := s.Ask(); got != c.want {
			t.Errorf("at %dm%ds: %v", c.m, c.sec, got)
		}
	}
}

// A request that could not be written is not counted: the next check tries
// again. A file that can't be written leaves the schedule in memory.
func TestAskFailuresDoNotLoseTheSchedule(t *testing.T) {
	w := newAskWorld()
	s := w.sched()
	w.sendErr = errors.New("no folder")
	s.Ask()
	if w.stores != 0 || w.sent != 0 {
		t.Fatalf("a failed request was kept: %d", w.stores)
	}
	w.sendErr = nil
	w.at(w.now, 0, 1)
	s.Ask()
	if w.sent != 1 {
		t.Fatalf("the next check did not try again: %d", w.sent)
	}
	// The file can't be written now: the memory holds the schedule.
	w2 := newAskWorld()
	w2.storeEr = errors.New("read only")
	s2 := w2.sched()
	s2.Ask()
	w2.at(w2.now, 0, 30)
	s2.Ask()
	if w2.sent != 1 {
		t.Errorf("a file that can't be written let a request through: %d", w2.sent)
	}
	w2.at(w2.now, 1, 0)
	s2.Ask()
	if w2.sent != 2 {
		t.Errorf("%d", w2.sent)
	}
	// And a restart that could not be written is not undone by the old file.
	w2.storeEr = errors.New("read only")
	w2.file, w2.fileOK = checker.PolicyAsk{Boot: pcBoot, First: w2.now - 10*minNs, Last: w2.now - 10*minNs}, true
	s3 := w2.sched()
	s3.mem = checker.PolicyAsk{Boot: pcBoot, First: w2.now - 10*minNs, Last: w2.now - 10*minNs}
	s3.Settle()
	if s3.mem.First != 0 || !s3.memWins {
		t.Errorf("%+v %v", s3.mem, s3.memWins)
	}
	w2.storeEr = nil
	w2.at(w2.now, 0, 1)
	before := w2.sent
	if s3.Ask(); w2.sent != before+1 {
		t.Errorf("a restart kept only in memory was lost: %d", w2.sent)
	}
}

// A clock or a boot id that can't be read asks for nothing.
func TestAskNeedsTheClockAndTheBoot(t *testing.T) {
	w := newAskWorld()
	w.nowErr = errors.New("no clock")
	w.sched().Ask()
	w.nowErr, w.bootErr = nil, errors.New("no boot")
	w.sched().Ask()
	w.bootErr, w.boot = nil, ""
	w.sched().Ask()
	if w.sent != 0 || w.stores != 0 {
		t.Errorf("%d requests", w.sent)
	}
}
