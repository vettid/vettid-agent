package runslots

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// Count is the number of slots per pairing (owner's answer 6 a).
const Count = 2

// State is a slot's state.
type State int

const (
	// Free: the slot can take a run.
	Free State = iota
	// InUse: a run holds the slot.
	InUse
	// OutOfUse: something of the slot's last run, or of a crash, is not
	// confirmed gone; the slot takes no run until it is (Tidy).
	OutOfUse
)

func (s State) String() string {
	switch s {
	case Free:
		return "free"
	case InUse:
		return "in use"
	case OutOfUse:
		return "out of use"
	}
	return "unknown"
}

// Config places the slots.
type Config struct {
	// RunsDir holds the slots' folders, RunsDir\1 and RunsDir\2; it and
	// its parents are the service's state, administrator-only (see
	// runfolders.OpenSlot).
	RunsDir string
	// RecordsDir holds the durable records, one file per slot.
	RecordsDir string
	// ServiceSID is the service's own SID, named in the folders' lists.
	ServiceSID string
}

// Slots are a pairing's run slots.
type Slots struct {
	mu    sync.Mutex
	recs  *Records
	slots [Count]*slot
}

type slot struct {
	n       int
	folders *runfolders.Slot
	state   State
	reason  error
	// What keeps the slot out of use, retried by Tidy: a started run
	// whose end is not confirmed, a refused start whose cleanup is
	// pending, a record a crash left, or the folders' removal.
	run      *runstart.Run
	refusal  finisher
	recorded bool
}

// finisher is a refused start's pending cleanup (runstart.Error's
// Finish).
type finisher interface{ Finish() error }

// ErrNoFreeSlot: both slots are in use or out of use.
var ErrNoFreeSlot = errors.New("runslots: no free slot")

// Open opens the slots at the service's start. For each slot, before it
// is used: a record a crash left is handled (§3 (e)); key/ is removed in
// any case; and, unless the record is still unresolved, the start pass
// removes every run folder (runfolders.Slot.Clear). A slot where any of
// it fails is out of use, with the reason. Open fails only when a slot's
// folder cannot be opened at all.
func Open(c Config) (*Slots, error) {
	recs, err := NewRecords(c.RecordsDir)
	if err != nil {
		return nil, err
	}
	s := &Slots{recs: recs}
	for i := range s.slots {
		n := i + 1
		fs, err := runfolders.OpenSlot(filepath.Join(c.RunsDir, strconv.Itoa(n)), c.ServiceSID)
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("runslots: slot %d: %w", n, err)
		}
		s.slots[i] = &slot{n: n, folders: fs}
		s.slots[i].recorded = true // read the record first
		s.tidy(s.slots[i])
	}
	return s, nil
}

// Close releases the slots' folders.
func (s *Slots) Close() error {
	var errs []error
	for _, sl := range s.slots {
		if sl != nil {
			errs = append(errs, sl.folders.Close())
		}
	}
	return errors.Join(errs...)
}

// Records is the durable record store, for runstart.Spec.Record.
func (s *Slots) Records() *Records { return s.recs }

// Lease is a slot taken for one run, from Take to Done.
type Lease struct {
	s  *Slots
	sl *slot
	// Folders is the run's folders, for runstart.Spec.Folders.
	Folders *runfolders.Run
	done    bool
}

// Slot is the lease's slot number, for runstart.Spec.Slot and the
// runner account of that slot.
func (l *Lease) Slot() int { return l.sl.n }

// Take takes a free slot and makes its run's folders (key for the
// runner-owned key file). A slot whose folders cannot be made goes out
// of use and the next free slot is tried.
func (s *Slots) Take(key bool) (*Lease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for _, sl := range s.slots {
		if sl.state != Free {
			continue
		}
		r, err := sl.folders.Prepare(key)
		if err != nil {
			s.outOfUse(sl, fmt.Errorf("making the run's folders: %w", err))
			errs = append(errs, err)
			continue
		}
		sl.state, sl.reason = InUse, nil
		return &Lease{s: s, sl: sl, Folders: r}, nil
	}
	return nil, errors.Join(append([]error{ErrNoFreeSlot}, errs...)...)
}

// Done is the lease's end, at every end of the run: run is the started
// run (nil if Start refused), startErr Start's error. A started run is
// ended (runstart.Run.End: the job terminated, confirmed empty and
// closed); a refused start's cleanup is runstart's. If that end is not
// confirmed, key/ is still removed at once, the other folders wait, and
// the slot is out of use until Tidy confirms the end. Otherwise every run
// folder is removed, key/ first, and the slot is free again only if that
// is confirmed. Done returns the run's EndResult (zero without a run) and
// what keeps the slot out of use, if anything.
func (l *Lease) Done(run *runstart.Run, startErr error) (runstart.EndResult, error) {
	s := l.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if l.done {
		return runstart.EndResult{}, errors.New("runslots: the lease is already done")
	}
	l.done = true
	sl := l.sl
	var res runstart.EndResult
	if run != nil {
		var err error
		if res, err = run.End(); err != nil {
			sl.run = run
		}
	}
	var re *runstart.Error
	if errors.As(startErr, &re) && re.Pending {
		sl.refusal = re
	}
	sl.state = OutOfUse // until tidy says otherwise
	s.tidy(sl)
	if sl.state == Free {
		return res, nil
	}
	return res, sl.reason
}

// Tidy retries what keeps each out-of-use slot out of use, and returns
// the slots' status.
func (s *Slots) Tidy() []Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sl := range s.slots {
		if sl.state == OutOfUse {
			s.tidy(sl)
		}
	}
	return s.status()
}

// tidy works through what keeps sl out of use, in order: the record, the
// run's end, the refused start's cleanup, then the folders. key/ is
// removed even while an end or a record is unresolved. sl is free only
// when all of it is confirmed.
func (s *Slots) tidy(sl *slot) {
	var pending []error
	if sl.recorded {
		if err := s.resolveRecord(sl); err != nil {
			pending = append(pending, err)
		}
	}
	if sl.run != nil {
		if _, err := sl.run.End(); err != nil {
			pending = append(pending, fmt.Errorf("the run's end is not confirmed: %w", err))
		} else {
			sl.run = nil
		}
	}
	if sl.refusal != nil {
		if err := sl.refusal.Finish(); err != nil {
			pending = append(pending, fmt.Errorf("the refused run's cleanup is not done: %w", err))
		} else {
			sl.refusal = nil
		}
	}
	if len(pending) > 0 {
		if err := sl.folders.ClearKey(); err != nil {
			pending = append(pending, err)
		}
		s.outOfUse(sl, errors.Join(pending...))
		return
	}
	if err := sl.folders.Clear(); err != nil {
		s.outOfUse(sl, fmt.Errorf("the run folders' removal: %w", err))
		return
	}
	sl.state, sl.reason = Free, nil
}

// resolveRecord handles the slot's record, if there is one.
func (s *Slots) resolveRecord(sl *slot) error {
	rec, err := s.recs.read(sl.n)
	if err != nil {
		return err
	}
	if rec == nil {
		sl.recorded = false
		return nil
	}
	if _, err := recoverRecorded(rec); err != nil {
		return err
	}
	if err := s.recs.Clear(sl.n); err != nil {
		return err
	}
	sl.recorded = false
	return nil
}

func (s *Slots) outOfUse(sl *slot, reason error) {
	sl.state, sl.reason = OutOfUse, reason
	// What keeps it out of use is retried by Tidy; a record not yet read
	// back stays to be read.
}

// Status is a slot's state and, out of use, why, for status and the
// Event Log. The reason names run folders and steps, never paths inside
// a run's folders, values or arguments.
type Status struct {
	Slot   int
	State  State
	Reason string
}

// Status is the slots' status.
func (s *Slots) Status() []Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status()
}

func (s *Slots) status() []Status {
	out := make([]Status, 0, Count)
	for _, sl := range s.slots {
		st := Status{Slot: sl.n, State: sl.state}
		if sl.reason != nil {
			st.Reason = sl.reason.Error()
		}
		out = append(out, st)
	}
	return out
}
