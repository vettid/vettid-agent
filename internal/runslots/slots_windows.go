package runslots

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	// RecordsDir holds the durable records, one file per slot, and the
	// slots' key marks; NewRecords makes or checks it. It may not be, or
	// be inside, RunsDir, nor hold it.
	RecordsDir string
	// ServiceSID is the service's own SID, named in the folders' lists.
	ServiceSID string
}

// Slots are a pairing's run slots.
//
// One mutex guards them, and it is held across the waits of a run's end
// (runstart.Run.End: up to about 15 s for the job and the check's
// worker), a refused start's cleanup, and a recorded launcher's end
// (recoverEndWait, 5 s): Status, Take and the other slot's Done wait
// behind them, about 40 s at most (chosen; the service's wiring moves
// these waits out of the lock when it serves Status).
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
	// keyMark is set when key/ was found a link or replaced while it was
	// removed (runfolders.ErrKeyWasLink, ErrKeyChanged). It keeps the
	// slot out of use until Repaired, and is kept in the records' folder
	// (slotN.keymark) so a restart keeps it too.
	keyMark error
	// gen is the slot's lease generation: each Take makes a new one, and
	// only the lease of the current one may end the run (Done).
	gen uint64
	// lateEnd is what the run's end found when Tidy, not Done, confirmed
	// it; kept for Status until the slot is taken again.
	lateEnd *runstart.EndResult
	// endErr is why Done could not confirm the run's end.
	endErr error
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
	if overlap(c.RecordsDir, c.RunsDir) {
		return nil, errors.New("runslots: the records' folder and the runs' folder overlap")
	}
	recs, err := NewRecords(c.RecordsDir, c.ServiceSID)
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
		if in, err := recs.store.Within(fs); err != nil || in {
			s.Close()
			return nil, fmt.Errorf("runslots: the records' folder and slot %d's folder overlap (%v)", n, err)
		}
	}
	for _, sl := range s.slots {
		sl.keyMark = s.readKeyMark(sl.n)
		sl.recorded = true // read the record first
		s.tidy(sl, true)
	}
	return s, nil
}

// overlap says whether a and b, clean paths, are the same folder or one
// is inside the other, by their names.
func overlap(a, b string) bool {
	a, b = strings.ToUpper(filepath.Clean(a)), strings.ToUpper(filepath.Clean(b))
	return a == b || strings.HasPrefix(a, strings.TrimSuffix(b, `\`)+`\`) || strings.HasPrefix(b, strings.TrimSuffix(a, `\`)+`\`)
}

// Close releases the slots' folders and the records' folder.
func (s *Slots) Close() error {
	var errs []error
	for _, sl := range s.slots {
		if sl != nil {
			errs = append(errs, sl.folders.Close())
		}
	}
	errs = append(errs, s.recs.Close())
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
	gen     uint64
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
		sl.gen++
		sl.state, sl.reason, sl.lateEnd = InUse, nil, nil
		return &Lease{s: s, sl: sl, Folders: r, gen: sl.gen}, nil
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
// what keeps the slot out of use, if anything; an end Done could not
// confirm is retried by Tidy, and what it found is then in Status.
//
// From Done on, the slot owns the run's end and the refused start's
// cleanup (runstart.Error.Finish): the caller does not call them again.
// Only the lease of the slot's current Take may end it, once: a lease
// already done, or a copy of one, is refused and changes nothing.
func (l *Lease) Done(run *runstart.Run, startErr error) (runstart.EndResult, error) {
	s := l.s
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := l.sl
	if sl.state != InUse || sl.gen != l.gen {
		return runstart.EndResult{}, errors.New("runslots: the lease is already done")
	}
	sl.gen++ // this lease, and any copy of it, is done
	var res runstart.EndResult
	if run != nil {
		var err error
		if res, err = run.End(); err != nil {
			sl.run, sl.endErr = run, err // its end is retried by Tidy, not now
		}
	}
	var re *runstart.Error
	if errors.As(startErr, &re) && re.Pending {
		sl.refusal = re
	}
	sl.state = OutOfUse // until tidy says otherwise
	s.tidy(sl, false)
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
			s.tidy(sl, true)
		}
	}
	return s.status()
}

// tidy works through what keeps sl out of use, in order: the record, the
// run's end (only when end is set: Done has just tried it), the refused
// start's cleanup, then the folders. key/ is removed even while an end
// or a record is unresolved. A key/ found a link or replaced marks the
// slot (keyMark). sl is free only when all of it is confirmed and it
// carries no mark.
func (s *Slots) tidy(sl *slot, end bool) {
	var pending []error
	if sl.recorded {
		if err := s.resolveRecord(sl); err != nil {
			pending = append(pending, err)
		}
	}
	if sl.run != nil {
		if !end {
			pending = append(pending, fmt.Errorf("the run's end is not confirmed: %w", sl.endErr))
		} else if res, err := sl.run.End(); err != nil {
			pending = append(pending, fmt.Errorf("the run's end is not confirmed: %w", err))
		} else {
			sl.run, sl.lateEnd = nil, &res
		}
	}
	if sl.refusal != nil {
		if err := sl.refusal.Finish(); err != nil {
			pending = append(pending, fmt.Errorf("the refused run's cleanup is not done: %w", err))
		} else {
			sl.refusal = nil
		}
	}
	if len(pending) > 0 || sl.keyMark != nil {
		// key/ goes at once; the other folders wait for what is pending,
		// or, under a mark, for the repair.
		if err := sl.folders.ClearKey(); err != nil {
			s.markKey(sl, err)
			pending = append(pending, err)
		}
		if sl.keyMark != nil {
			pending = append([]error{sl.keyMark}, pending...)
		}
		s.outOfUse(sl, errors.Join(pending...))
		return
	}
	if err := sl.folders.Clear(); err != nil {
		s.markKey(sl, err)
		s.outOfUse(sl, errors.Join(sl.keyMark, fmt.Errorf("the run folders' removal: %w", err)))
		return
	}
	sl.state, sl.reason = Free, nil
}

// errKeyMarked keeps a slot whose key/ was found a link or replaced out
// of use until the elevated repair, or an administrator, has looked at
// it (Repaired).
var errKeyMarked = errors.New("key was found a link or replaced: the slot stays out of use until it is repaired")

// markKey marks sl when err says key/ was found a link or replaced; the
// mark is kept in the records' folder too. A mark that cannot be kept
// there still holds until the service stops.
func (s *Slots) markKey(sl *slot, err error) {
	if !errors.Is(err, runfolders.ErrKeyWasLink) && !errors.Is(err, runfolders.ErrKeyChanged) {
		return
	}
	if sl.keyMark == nil {
		sl.keyMark = errKeyMarked
	}
	if werr := s.recs.store.Write(keyMarkName(sl.n), []byte(err.Error())); werr != nil {
		sl.keyMark = fmt.Errorf("%w (and it could not be kept for a restart: %v)", errKeyMarked, werr)
	}
}

func keyMarkName(n int) string { return fmt.Sprintf("slot%d.keymark", n) }

// readKeyMark is the slot's kept mark, at Open: none when there is no
// mark file, the mark when there is one, and the mark too when it cannot
// be read.
func (s *Slots) readKeyMark(n int) error {
	_, err := s.recs.store.Read(keyMarkName(n))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w (its mark cannot be read: %v)", errKeyMarked, err)
	}
	return errKeyMarked
}

// Repaired drops slot n's key mark, once the elevated repair, or an
// administrator, has looked at the slot, and tidies it. The mark file is
// removed first; if that fails, the mark stays.
func (s *Slots) Repaired(n int) error {
	if n < 1 || n > Count {
		return ErrBadSlot
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := s.slots[n-1]
	if err := s.recs.store.Remove(keyMarkName(n)); err != nil {
		return fmt.Errorf("runslots: removing slot %d's key mark: %w", n, err)
	}
	sl.keyMark = nil
	if sl.state == OutOfUse {
		s.tidy(sl, true)
	}
	return nil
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
	// LateEnd is what the slot's last run's end found when Tidy, not
	// Done, confirmed it (nil otherwise), until the slot is taken again.
	LateEnd *runstart.EndResult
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
		st := Status{Slot: sl.n, State: sl.state, LateEnd: sl.lateEnd}
		if sl.reason != nil {
			st.Reason = sl.reason.Error()
		}
		out = append(out, st)
	}
	return out
}
