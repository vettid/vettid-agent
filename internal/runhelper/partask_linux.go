//go:build linux

package runhelper

// The helper's act on "not checked" (AGENT-LINUX-RUNTIME §11.4, "C7h" point
// 5 and "Who tries again"; AGENT-LINUX-CHECKER §3.6): when the run start's
// comparison finds the policy part not checked, or a pending marker, the
// helper asks for a new pass of the policy-check oneshot by a request, on
// this schedule:
//   - the first request is made at once;
//   - then at most one a minute for the first five minutes after the first;
//   - then at most one in ten minutes, counted from the end of the last
//     pass (the pass's record) and from the helper's own last request. A
//     record from another boot, or with an end in the future, counts as long
//     ago; a record with no end counts for nothing, so it does not make
//     every check ask;
//   - the first request's time restarts only when the comparison finds a
//     clear or admin part whose digests all match, with no pending marker.
//
// The helper asks only when it checks (a run start, a proxy's opening or a
// `check`), never by a timer, and the run is refused whether it asks or not.
// A request costs one write and no wait. "Requests that arrive during a pass
// are answered by one more pass" is the path unit's (DirectoryNotEmpty=, so a
// request left in req/ starts the service again when the pass ends) and the
// oneshot's (it empties req/ at its start): the helper does nothing for it
// but keep to the schedule above.
//
// The times are kept in the pairing's state/policycheck.json, with the boot
// id (AGENT-LINUX-CHECKER §3.6), so a helper that starts again keeps to the
// same schedule, and in memory, for a file that can't be written. A file that
// can't be read, or is from another boot, counts as no request yet: a request
// is cheap, and rate-limited from then on.

import (
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/checker"
)

// The schedule's intervals (AGENT-LINUX-RUNTIME §11.4, "Who tries again").
const (
	askMinGap      = time.Minute     // between requests in the first five minutes
	askEarlyWindow = 5 * time.Minute // after the first request
	askLateGap     = 10 * time.Minute
)

// askSchedule is one pairing's schedule of requests.
type askSchedule struct {
	mu  sync.Mutex
	mem checker.PolicyAsk
	// memWins: the last write of the file failed, so the memory is newer
	// than the file.
	memWins bool
	boot    func() (string, error)
	now     func() (int64, error) // CLOCK_BOOTTIME, nanoseconds
	// record is the pass's record as ReadRecord gives it.
	record func() (checker.PassRecord, error)
	load   func() (checker.PolicyAsk, bool) // false: none, or one that can't be used
	store  func(checker.PolicyAsk) error
	send   func() error // writes one request
}

// newAskSchedule is the production schedule of the pairing whose folders are
// state (its state/ below the checker's folder, where policycheck.json is
// kept), policy (the shared policy-check folder) and pass (the pass's record).
func newAskSchedule(state, policy checker.Chain, pass *checker.PassState) *askSchedule {
	return &askSchedule{
		boot:   checker.BootID,
		now:    checker.Boottime,
		record: pass.ReadRecord,
		load: func() (checker.PolicyAsk, bool) {
			fd, err := state.Open(checker.StateName)
			if err != nil {
				return checker.PolicyAsk{}, false
			}
			defer unix.Close(fd)
			b, err := checker.ReadFileAt(fd, checker.PolicyAskFile, checker.MaxRecord, state.Owner)
			if err != nil {
				return checker.PolicyAsk{}, false
			}
			a, err := checker.ParsePolicyAsk(b)
			return a, err == nil
		},
		store: func(a checker.PolicyAsk) error {
			st, err := state.Open(checker.StateName)
			if err != nil {
				return err
			}
			defer unix.Close(st)
			tmp, err := state.Open(checker.TmpName)
			if err != nil {
				return err
			}
			defer unix.Close(tmp)
			id, err := checker.NewID()
			if err != nil {
				return err
			}
			data, _ := a.Marshal()
			return checker.WriteFileAt(tmp, "policycheck-"+id, st, checker.PolicyAskFile, data)
		},
		send: func() error { return checker.RequestPolicyPass(policy) },
	}
}

// current is the schedule's state for boot: the file's, or the memory's when
// the file can't be used; a state of another boot, or with a time after now
// (which no reading of this boot can give), is none.
func (s *askSchedule) current(boot string, now int64) checker.PolicyAsk {
	a, ok := s.load()
	if s.memWins || !ok {
		a = s.mem
	}
	if a.Boot != boot || a.First > now || a.Last > now {
		return checker.PolicyAsk{Boot: boot}
	}
	return a
}

// due says whether a request is allowed at now, given the state and the end
// of the last pass of this boot (-1 when there is none that counts).
func askDue(a checker.PolicyAsk, now, passEnd int64) bool {
	switch {
	case a.First == 0:
		// The first request after a cause appears, but never sooner than a
		// minute after the last one: a cause that comes and goes gives one
		// request, not one for each change.
		return a.Last == 0 || now-a.Last >= int64(askMinGap)
	case now-a.First < int64(askEarlyWindow):
		return now-a.Last >= int64(askMinGap)
	}
	ref := max(a.Last, passEnd)
	return now-ref >= int64(askLateGap)
}

// stillNotChecked says five minutes have passed since the first request
// without a settled check: the member's text then says to ask the
// administrator (§11.4, "Who tries again", the text is the connector's).
func stillNotChecked(a checker.PolicyAsk, now int64) bool {
	return a.First != 0 && now-a.First >= int64(askEarlyWindow)
}

// Ask is called when the comparison found the part not checked (or a pending
// marker). It requests a pass if the schedule allows, and says whether five
// minutes have passed since the first request. It never waits.
func (s *askSchedule) Ask() (still bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	boot, err := s.boot()
	if err != nil || boot == "" {
		return false
	}
	now, err := s.now()
	if err != nil {
		return false
	}
	a := s.current(boot, now)
	// Only a record of this boot, with an end that is not in the future,
	// counts; anything else counts as long ago (chosen; not in the spec
	// beyond that sentence: a record that can't be read counts so too).
	passEnd := int64(-1)
	if rec, err := s.record(); err == nil && rec.BootID == boot && rec.Ended() && rec.End <= now {
		passEnd = rec.End
	}
	if !askDue(a, now, passEnd) {
		return stillNotChecked(a, now)
	}
	// The schedule is written before the request is sent, so a helper that
	// stops between the two costs one minute, not a request at once after
	// the restart. If the send fails, the former state is put back: nothing
	// was asked, so the next check tries again (chosen; not in the spec).
	// Where the file can't be written at all the memory holds the new state
	// (keep), and the order only matters to this helper.
	former := a
	if a.First == 0 {
		a.First = now
	}
	a.Last = now
	s.keep(a)
	if err := s.send(); err != nil {
		s.keep(former)
		return stillNotChecked(former, now)
	}
	return stillNotChecked(a, now)
}

// Settle is called when the comparison found a clear or admin part whose
// digests all match, with no pending marker: the first request's time
// restarts. The last request's time is kept, so the next request waits for
// the minute after it.
func (s *askSchedule) Settle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	boot, err := s.boot()
	if err != nil || boot == "" {
		return
	}
	now, err := s.now()
	if err != nil {
		return
	}
	a := s.current(boot, now)
	if a.First == 0 {
		return // nothing to restart; no write at each clear run
	}
	a.First = 0
	s.keep(a)
}

// keep stores a in the file and in memory.
func (s *askSchedule) keep(a checker.PolicyAsk) {
	s.mem = a
	s.memWins = s.store(a) != nil
}
