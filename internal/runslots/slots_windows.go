package runslots

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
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
	// Runners, while git transfers are on, is each slot's runner's SID,
	// given a stat entry on its slot's folder (runfolders.OpenSlotFor);
	// "" for none, as when transfers are off: a stat entry left from an
	// earlier start is then removed.
	Runners [Count]string
	// Log, when set, gets each panic contained here once: its type and
	// where it happened, never its value (which could hold anything).
	Log *slog.Logger
}

// Slots are a pairing's run slots.
//
// One mutex guards them, and it is held across the waits of a run's end
// (runstart.Run.End: up to about 15 s for the job and the check's
// worker), a refused start's cleanup, and a recorded launcher's end
// (recoverEndWait, 5 s): Status, Take and the other slot's Done wait
// behind them, about 40 s for those, plus the waits of a refused
// start's cleanup (runstart.Error.Finish), which are its own (chosen;
// the service's wiring moves these waits out of the lock when it serves
// Status).
type Slots struct {
	mu    sync.Mutex
	recs  *Records
	slots [Count]*slot
	// log is Config.Log.
	log *slog.Logger
	// shareHeld: a share command holds the slots (HoldForShare): Take
	// refuses until it ends.
	shareHeld bool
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
	refusal  *runstart.Error
	recorded bool
	// keyMark is set when key/ was found a link or replaced while it was
	// removed (runfolders.ErrKeyWasLink, ErrKeyChanged). It keeps the
	// slot out of use until Repaired, and is kept in the records' folder
	// (slotN.keymark) so a restart keeps it too; it is written there
	// before key/ is deleted (runfolders.Slot.KeyFound). markKept says
	// the mark file is there.
	keyMark  error
	markKept bool
	// unusable is why the slot can take no run while the service runs:
	// its runner's stored password was refused (Unusable). Tidy never
	// clears it.
	unusable error
	// gen is the slot's lease generation: each Take makes a new one, and
	// only the lease of the current one may end the run (Done).
	gen uint64
	// lateEnd is what the run's end found when Tidy, not Done, confirmed
	// it; kept for Status until the slot is taken again.
	lateEnd *runstart.EndResult
	// lateRefusal is what a refused start's held-folder read found once
	// the slot finished its pending cleanup (in Done or a later Tidy);
	// kept for Status until the slot is taken again.
	lateRefusal *LinkResult
	// endErr is why Done could not confirm the run's end.
	endErr error
	// armed is set once the lease's run is being started (Lease.Arm):
	// a share is then refused while the slot is in use. A slot only
	// reserved, its request still waiting for the member, is not.
	armed bool
	// started is set once the lease's start has returned (Lease.Started)
	// and live is its run, if it started one; until then a slot in use
	// is a create in progress (Live).
	started bool
	live    *runstart.Run
	// pendingLink is a copy of the pending refusal's link result, taken
	// under the lock when its Finish has returned (tidyApply): Status
	// reads it, never the refusal itself, which a Tidy may be finishing
	// without the lock.
	pendingLink *LinkResult
	// tidying is set while a Tidy waits on this slot without the lock
	// (Tidy): no other tidy works it meanwhile, and Live answers that the
	// slots' jobs cannot all be read.
	tidying bool
}

// LinkResult is what a refused start's read of its held folder found
// (runstart.Error's BecameLink, Tag and LinkErr).
type LinkResult struct {
	BecameLink bool
	Tag        uint32
	LinkErr    error
	// LinkRead says the read has been made; until then the other fields
	// say nothing.
	LinkRead bool
	// Processes and JobEnded are the refusal's end of the job, as far as
	// its cleanup has gone (runstart.Error's).
	Processes int
	JobEnded  bool
}

// refusalResult copies what a refused start's cleanup found. The caller
// holds the lock, and the refusal's Finish is not running.
func refusalResult(e *runstart.Error) *LinkResult {
	return &LinkResult{BecameLink: e.BecameLink, Tag: e.Tag, LinkErr: e.LinkErr, LinkRead: e.LinkRead,
		Processes: e.Processes, JobEnded: e.JobEnded}
}

// endRun ends a started run (runstart.Run.End); a variable so a test
// can make the end fail, then succeed.
var endRun = (*runstart.Run).End

// endOf is endRun with a panic taken as an end not confirmed: the run is
// kept for Tidy to end again, and the slots' state stays whole.
func (s *Slots) endOf(run *runstart.Run) (res runstart.EndResult, err error) {
	defer func() {
		if p := recover(); p != nil {
			res, err = runstart.EndResult{}, s.panicked("a run's end", p)
		}
	}()
	return endRun(run)
}

// finishOf is a refused start's Finish with a panic taken as its cleanup
// not finished.
func (s *Slots) finishOf(re *runstart.Error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = s.panicked("a refused start's cleanup", p)
		}
	}()
	return re.Finish()
}

// panicked is the error for a panic in what, recovered: it names the
// panic's type only, never its value (which could hold anything, and
// goes into status), and logs it once, with where it happened (the
// functions and lines, without their arguments). Called from the
// recovering function.
func (s *Slots) panicked(what string, p any) error {
	typ := fmt.Sprintf("%T", p)
	if s.log != nil {
		s.log.Error("runslots: "+what+" panicked", "panic", typ, "stack", PanicStack())
	}
	return fmt.Errorf("runslots: %s panicked (%s)", what, typ)
}

// PanicStack is the calls of the goroutine that called it, skipping its
// caller's own frame, as "function file:line" each: no argument's value.
// Called in a recovering deferred function, or in a function that one
// calls, it includes the panic's site.
func PanicStack() string {
	pcs := make([]uintptr, 32)
	n := runtime.Callers(3, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	var b strings.Builder
	for {
		f, more := frames.Next()
		if b.Len() > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "%s %s:%d", f.Function, filepath.Base(f.File), f.Line)
		if !more {
			break
		}
	}
	return b.String()
}

// ErrNoFreeSlot: both slots are in use or out of use.
var ErrNoFreeSlot = errors.New("runslots: no free slot")

// ErrHeldForShare: a share command holds the slots (HoldForShare), so no
// run starts until it ends.
var ErrHeldForShare = errors.New("runslots: a shared folder of this pairing is being changed")

// ShareBusyError: HoldForShare was refused, because a run is live in
// Slot, or the end of the slot's last run is not confirmed.
type ShareBusyError struct {
	Slot int
	Live bool
}

func (e *ShareBusyError) Error() string {
	if e.Live {
		return fmt.Sprintf("runslots: a run is live in slot %d", e.Slot)
	}
	return fmt.Sprintf("runslots: the end of slot %d's last run is not confirmed", e.Slot)
}

// HoldForShare keeps new runs from starting (Take and Arm refuse with
// ErrHeldForShare) until release is called, for a share command: a run
// live through it could keep what the share takes away (a handle opened
// with write keeps that access whatever the list says later). It is
// refused (ShareBusyError), changing nothing, while a run is being
// started or is live (armed), or a slot's last run, a refused start's
// cleanup or a crash's record is not confirmed ended. A slot only
// reserved (taken, not armed) doesn't refuse it: its start does the
// check (Arm), so a request no one has approved can't keep shares
// refused. A slot out of use only for its
// password or its key mark does not refuse it: no run of it lives
// (chosen; not in the spec). release may be called more than once.
func (s *Slots) HoldForShare() (release func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shareHeld {
		return nil, ErrHeldForShare
	}
	for _, sl := range s.slots {
		switch {
		case sl.state == InUse && sl.armed:
			return nil, &ShareBusyError{Slot: sl.n, Live: true}
		case sl.run != nil || sl.refusal != nil || sl.recorded || sl.tidying:
			return nil, &ShareBusyError{Slot: sl.n}
		}
	}
	s.shareHeld = true
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			s.shareHeld = false
			s.mu.Unlock()
		})
	}, nil
}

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
	s := &Slots{recs: recs, log: c.Log}
	for i := range s.slots {
		n := i + 1
		fs, err := runfolders.OpenSlotFor(filepath.Join(c.RunsDir, strconv.Itoa(n)), c.ServiceSID, c.Runners[i])
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("runslots: slot %d: %w", n, err)
		}
		sl := &slot{n: n, folders: fs}
		fs.KeyFound = func(found error) error { return s.keepKeyMark(sl, found) }
		s.slots[i] = sl
		if in, err := recs.store.Within(fs); err != nil || in {
			s.Close()
			return nil, fmt.Errorf("runslots: the records' folder and slot %d's folder overlap (%v)", n, err)
		}
	}
	for _, sl := range s.slots {
		sl.keyMark, sl.markKept = s.readKeyMark(sl.n)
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
	s.mu.Lock()
	defer s.mu.Unlock()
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
	// Folders is the run's folders, for runstart.Spec.Folders. It is
	// not used after Done: the slot removes them, and a later Take makes
	// the next run's.
	Folders *runfolders.Run
	gen     uint64
	// afterEnd is AfterEnd's f.
	afterEnd func(*runfolders.Run)
}

// AfterEnd has Done call f with the run's folders once the started run's
// end is confirmed (runstart.Run.End: the job terminated, confirmed empty
// and closed, so no process of the run is left to change them) and
// before they are removed: the copy-back of the run's outputs (AGENT-PLAN
// A3.10d). f runs under the slots' lock, once; it is not called for a
// refused start or an end Done could not confirm. Set before Done.
func (l *Lease) AfterEnd(f func(*runfolders.Run)) { l.afterEnd = f }

// afterEndOf runs afterEnd; a panic in it is an error, which makes the
// slot unusable until the service restarts (Tidy does not lift it).
func (l *Lease) afterEndOf() (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = l.s.panicked("the work after a run's end", p)
		}
	}()
	l.afterEnd(l.Folders)
	return nil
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
	if s.shareHeld {
		return nil, ErrHeldForShare
	}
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
		sl.state, sl.reason, sl.lateEnd, sl.lateRefusal = InUse, nil, nil, nil
		sl.started, sl.live, sl.armed = false, nil, false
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
// is confirmed. Done returns the run's EndResult and what keeps the slot
// out of use, if anything; an end Done could not confirm is retried by
// Tidy, and what it found is then in Status. Without a run, the EndResult
// carries only a refused start's held-folder read, when it has been made
// (LinkRead: read in Start, or by the cleanup Done finished), and is zero
// otherwise.
//
// From Done on, the slot owns the run's end and the refused start's
// cleanup (runstart.Error.Finish): the caller does not call them again,
// and does not read a pending refusal's BecameLink, Tag, LinkErr or
// LinkRead after Done, since its cleanup, run by Tidy, writes them:
// Status.PendingRefusal has what it has found while the cleanup is
// pending, and Status.LateRefusal what it found once it finished.
// Only the lease of the slot's current Take may end it, once: a lease
// already done, or a copy of one, is refused and changes nothing.
func (l *Lease) Done(run *runstart.Run, startErr error) (runstart.EndResult, error) {
	return l.done(run, startErr, nil)
}

// DoneUnusable is Done, and makes the slot unusable for why (as
// Unusable) in the same step, under the lock: no Take finds it free in
// between. why must not be nil.
func (l *Lease) DoneUnusable(run *runstart.Run, startErr, why error) (runstart.EndResult, error) {
	if why == nil {
		return runstart.EndResult{}, ErrBadSlot
	}
	return l.done(run, startErr, why)
}

func (l *Lease) done(run *runstart.Run, startErr, unusable error) (runstart.EndResult, error) {
	s := l.s
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := l.sl
	if sl.state != InUse || sl.gen != l.gen {
		return runstart.EndResult{}, errors.New("runslots: the lease is already done")
	}
	if unusable != nil {
		sl.unusable = unusable
	}
	if run == nil && sl.live != nil {
		// A run marked started whose end was never asked for (its caller
		// stopped between the start and the end): ended here, as the
		// lease's run.
		run = sl.live
	}
	sl.gen++ // this lease, and any copy of it, is done
	sl.started, sl.live = true, nil
	// Out of use before the end is tried, so nothing below leaves the
	// slot in use under a lease that is done.
	sl.state = OutOfUse
	var res runstart.EndResult
	if run != nil {
		var err error
		if res, err = s.endOf(run); err != nil {
			sl.run, sl.endErr = run, err // its end is retried by Tidy, not now
		} else if l.afterEnd != nil {
			if err := l.afterEndOf(); err != nil {
				sl.unusable = errors.Join(sl.unusable, err)
			}
		}
	}
	var re *runstart.Error
	if errors.As(startErr, &re) && re.Pending {
		sl.refusal = re
	}
	// Out of use until tidy says otherwise.
	s.tidy(sl, false)
	if run == nil && re != nil {
		// A refused start: its held folder's read, as far as it has gone.
		// A refusal whose cleanup was not pending read it in Start; one
		// pending gives what its cleanup has read, finished in this
		// Done's tidy or not.
		// The same for the job's end: the count when it began and whether
		// it is confirmed, read here under the lock (a later Tidy may
		// finish the refusal without it).
		link := refusalResult(re)
		if re.Pending {
			link = sl.pendingLink
			if sl.refusal == nil {
				link = sl.lateRefusal
			}
		}
		if link != nil && link.LinkRead {
			res.BecameLink, res.Tag, res.LinkErr, res.LinkRead = link.BecameLink, link.Tag, link.LinkErr, true
		}
		if link != nil {
			res.Processes, res.JobEnded = link.Processes, link.JobEnded
		}
		// Read here, under the lock: a later Tidy may finish the cleanup
		// and clear it.
		res.RefusalSettled = !re.Pending
	}
	if sl.state == Free {
		return res, nil
	}
	return res, sl.reason
}

// ErrEndNotConfirmed: EndOne could not confirm a run's end, or finish a
// refused start's cleanup. The lease is then done as Done does it (the
// slot out of use until Tidy confirms the end), and no further run
// starts in it.
var ErrEndNotConfirmed = errors.New("runslots: the run's end is not confirmed")

// EndOne ends one run of a lease that runs several, one after another (a
// git transfer: AGENT-PLAN §4.9, each command in a job of its own within
// one lease of the slot). run is the started run (nil if Start refused),
// startErr Start's error. Once run's end is confirmed (runstart.Run.End:
// the job terminated, confirmed empty and closed) and a refused start's
// pending cleanup is finished (runstart.Error.Finish), the lease stays in
// use with its folders, for the next Arm and Start: the slot is never
// free in between, so no other run gets it. Otherwise the lease is done
// as Done does it, with unusable (a logon's word that the slot can't be
// used, kept for Tidy), and the error wraps ErrEndNotConfirmed; so does
// a panic in the end, which never leaves the slots' lock held. The
// lease's last run is ended with Done, as a single run's is; AfterEnd
// runs only there.
func (l *Lease) EndOne(run *runstart.Run, startErr, unusable error) (runstart.EndResult, error) {
	s := l.s
	res, err, ok := func() (res runstart.EndResult, err error, ok bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		sl := l.sl
		if sl.state != InUse || sl.gen != l.gen {
			return res, errors.New("runslots: the lease is already done"), false
		}
		ok = true
		defer func() {
			if p := recover(); p != nil {
				err = s.panicked("a run's end", p)
			}
		}()
		if run != nil {
			res, err = s.endOf(run)
		}
		var re *runstart.Error
		if err == nil && errors.As(startErr, &re) && re.Pending {
			err = s.finishOf(re)
		}
		if err == nil {
			sl.started, sl.live, sl.armed = false, nil, false
		}
		return res, err, ok
	}()
	if !ok || err == nil {
		return res, err
	}
	// Done tries the end once more, then leaves it to Tidy.
	dres, derr := l.done(run, startErr, unusable)
	if run == nil {
		res = dres
	} else if derr == nil {
		res = dres
	}
	return res, errors.Join(ErrEndNotConfirmed, err, derr)
}

// Unusable keeps slot n out of use for as long as these slots are open,
// for reason: its runner's stored password was refused, so no run could
// sign it on. Tidy never clears it. A slot in use is refused.
func (s *Slots) Unusable(n int, reason error) error {
	if n < 1 || n > Count || reason == nil {
		return ErrBadSlot
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := s.slots[n-1]
	if sl.state == InUse {
		return fmt.Errorf("runslots: slot %d is in use", n)
	}
	sl.unusable = reason
	s.outOfUse(sl, reason)
	if !sl.tidying { // a Tidy under way applies it when it ends
		s.tidy(sl, false)
	}
	return nil
}

// Tidy retries what keeps each out-of-use slot out of use, and returns
// the slots' status.
//
// Its waits (a recorded launcher's end, a run's end, a refused start's
// cleanup) are made without the lock: Tidy takes each out-of-use slot no
// other Tidy is working (tidying), waits on it unlocked, then applies
// what it found under the lock. Take, Done, Status and the other slot go
// on meanwhile; an out-of-use slot is changed only by a tidy.
func (s *Slots) Tidy() []Status {
	s.mu.Lock()
	var work []*slot
	for _, sl := range s.slots {
		if sl.state == OutOfUse && !sl.tidying {
			sl.tidying = true
			work = append(work, sl)
		}
	}
	s.mu.Unlock()
	results := make([]tidyResult, len(work))
	for i, sl := range work {
		results[i] = s.tidyWaits(sl, true)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, sl := range work {
		sl.tidying = false
		if sl.state == OutOfUse {
			s.tidyApply(sl, true, results[i])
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
func (s *Slots) tidy(sl *slot, end bool) { s.tidyApply(sl, end, s.tidyWaits(sl, end)) }

// tidyResult is what tidyWaits found.
type tidyResult struct {
	recordGone  bool
	recordErr   error
	runEnded    bool
	runRes      runstart.EndResult
	runErr      error
	refusalDone bool
	refusalErr  error
}

// tidyWaits makes tidy's waits: the record's launcher end, the run's end
// (only when end is set: Done has just tried it) and the refused start's
// cleanup. It changes none of the slot's fields, so Tidy can call it
// without the lock while the slot is held for it (tidying).
func (s *Slots) tidyWaits(sl *slot, end bool) tidyResult {
	var r tidyResult
	if sl.recorded {
		r.recordGone, r.recordErr = s.resolveRecord(sl.n)
	}
	if sl.run != nil && end {
		r.runRes, r.runErr = s.endOf(sl.run)
		r.runEnded = r.runErr == nil
	}
	if sl.refusal != nil {
		r.refusalErr = s.finishOf(sl.refusal)
		r.refusalDone = r.refusalErr == nil
	}
	return r
}

// tidyApply applies what tidyWaits found (under the lock), then works
// through the folders: key/ is removed even while an end or a record is
// unresolved; a key/ found a link or replaced marks the slot (keyMark);
// sl is free only when all of it is confirmed and it carries no mark.
func (s *Slots) tidyApply(sl *slot, end bool, r tidyResult) {
	var pending []error
	if sl.recorded {
		if r.recordGone {
			sl.recorded = false
		} else if r.recordErr != nil {
			pending = append(pending, r.recordErr)
		}
	}
	if sl.run != nil {
		switch {
		case !end:
			pending = append(pending, fmt.Errorf("the run's end is not confirmed: %w", sl.endErr))
		case r.runEnded:
			res := r.runRes
			sl.run, sl.lateEnd = nil, &res
		default:
			pending = append(pending, fmt.Errorf("the run's end is not confirmed: %w", r.runErr))
		}
	}
	if e := sl.refusal; e != nil {
		// Finish has returned: its fields are read here, under the lock.
		if r.refusalDone {
			sl.refusal, sl.pendingLink, sl.lateRefusal = nil, nil, refusalResult(e)
		} else {
			sl.pendingLink = refusalResult(e)
			pending = append(pending, fmt.Errorf("the refused run's cleanup is not done: %w", r.refusalErr))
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
		if sl.unusable != nil {
			pending = append([]error{sl.unusable}, pending...)
		}
		s.outOfUse(sl, errors.Join(pending...))
		return
	}
	// The folders are removed even in an unusable slot: only what keeps
	// a run's leftovers (above) holds them back.
	if err := sl.folders.Clear(); err != nil {
		s.markKey(sl, err)
		s.outOfUse(sl, errors.Join(sl.unusable, sl.keyMark, fmt.Errorf("the run folders' removal: %w", err)))
		return
	}
	if sl.unusable != nil {
		s.outOfUse(sl, sl.unusable)
		return
	}
	sl.state, sl.reason = Free, nil
}

// errKeyMarked keeps a slot whose key/ was found a link or replaced out
// of use until the elevated repair, or an administrator, has looked at
// it (Repaired).
var errKeyMarked = errors.New("key was found a link or replaced: the slot stays out of use until it is repaired")

// markKey marks sl when err says key/ was found a link or replaced; the
// mark is kept in the records' folder too, unless it already is
// (keepKeyMark, before key/ was deleted). A mark that cannot be kept
// there still holds until the service stops.
func (s *Slots) markKey(sl *slot, err error) {
	if !errors.Is(err, runfolders.ErrKeyWasLink) && !errors.Is(err, runfolders.ErrKeyChanged) {
		return
	}
	s.keepKeyMark(sl, err)
}

// keepKeyMark marks sl and writes the mark file; it is
// runfolders.Slot.KeyFound, so the mark is kept before key/ is deleted.
// A mark already kept is not written again. If the write fails, the
// mark still holds in memory and the error is returned: key/ is then not
// deleted.
func (s *Slots) keepKeyMark(sl *slot, found error) error {
	if sl.keyMark != nil && sl.markKept {
		return nil
	}
	if sl.keyMark == nil {
		sl.keyMark = errKeyMarked
	}
	if werr := writeKeyMark(s.recs.store, keyMarkName(sl.n), []byte(found.Error())); werr != nil {
		sl.keyMark = fmt.Errorf("%w (and it could not be kept for a restart: %v)", errKeyMarked, werr)
		return werr
	}
	sl.keyMark, sl.markKept = errKeyMarked, true
	if keyMarkKept != nil {
		keyMarkKept() // tests only
	}
	return nil
}

// writeKeyMark writes a mark file (runfolders.Store.Write); a variable
// so a test can make it fail.
var writeKeyMark = (*runfolders.Store).Write

// keyMarkKept runs once a mark file is written, before key/ is deleted;
// tests only (a crash there).
var keyMarkKept func()

func keyMarkName(n int) string { return fmt.Sprintf("slot%d.keymark", n) }

// readKeyMark is the slot's kept mark, at Open: none when there is no
// mark file, the mark when there is one, and the mark too when it cannot
// be read; kept says the mark file was read.
func (s *Slots) readKeyMark(n int) (mark error, kept bool) {
	_, err := s.recs.store.Read(keyMarkName(n))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		return fmt.Errorf("%w (its mark cannot be read: %v)", errKeyMarked, err), false
	}
	return errKeyMarked, true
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
	sl.keyMark, sl.markKept = nil, false
	if sl.state == OutOfUse && !sl.tidying {
		s.tidy(sl, true)
	}
	return nil
}

// resolveRecord handles slot n's record, if there is one: gone says it
// is resolved (there was none, or its launcher's end is confirmed and the
// record cleared). It changes no slot field.
func (s *Slots) resolveRecord(n int) (gone bool, err error) {
	rec, err := s.recs.read(n)
	if err != nil {
		return false, err
	}
	if rec == nil {
		return true, nil
	}
	if _, err := recoverRecorded(rec); err != nil {
		return false, err
	}
	if err := s.recs.Clear(n); err != nil {
		return false, err
	}
	return true, nil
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
	// It is a copy.
	LateEnd *runstart.EndResult
	// LateRefusal is what the slot's last refused start's held-folder
	// read found once the slot finished its pending cleanup (in Done or a
	// later Tidy; nil otherwise), until the slot is taken again. It is a
	// copy.
	LateRefusal *LinkResult
	// PendingRefusal is what that read has found so far while the
	// refused start's cleanup is still pending (nil otherwise). It is a
	// copy.
	PendingRefusal *LinkResult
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
		if sl.lateEnd != nil {
			e := *sl.lateEnd
			st.LateEnd = &e
		}
		if sl.lateRefusal != nil {
			r := *sl.lateRefusal
			st.LateRefusal = &r
		}
		if sl.pendingLink != nil {
			r := *sl.pendingLink
			st.PendingRefusal = &r
		}
		if sl.reason != nil {
			st.Reason = sl.reason.Error()
		}
		out = append(out, st)
	}
	return out
}

// Arm marks the lease's run as being started, before anything of the
// start is made (a logon, a process, the secret's file). It is refused
// with ErrHeldForShare while a share command holds the slots, and the
// caller then gives the slot back (Done). Arm and HoldForShare take one
// lock, so one of them always sees the other.
func (l *Lease) Arm() error {
	s := l.s
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := l.sl
	if sl.state != InUse || sl.gen != l.gen {
		return errors.New("runslots: the lease is already done")
	}
	if s.shareHeld {
		return ErrHeldForShare
	}
	sl.armed = true
	return nil
}

// Started marks the lease's start as returned, with run the started run
// (nil if Start refused); from then on the slot is no longer a create in
// progress, and run's job is reported live (Live) until Done. Only the
// lease of the slot's current Take, not yet done, may mark it.
func (l *Lease) Started(run *runstart.Run) error {
	s := l.s
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := l.sl
	if sl.state != InUse || sl.gen != l.gen {
		return errors.New("runslots: the lease is already done")
	}
	sl.started, sl.live = true, run
	return nil
}

// HasStarted reports whether the lease has a run marked started (by
// Started) that no end has confirmed yet; false once the lease is done.
func (l *Lease) HasStarted() bool {
	s := l.s
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := l.sl
	return sl.state == InUse && sl.gen == l.gen && sl.live != nil
}

// Live is what the elevated sweep asks the service for
// (AGENT-SEPARATE-ACCOUNT §3, the elevated status and repair sweep):
// the slots with a create in progress, and the processes of every live
// run's job.
type Live struct {
	// Creating is the slots taken whose start has not returned yet: the
	// launcher may be being created (it is in its job from creation).
	Creating []int
	// Jobs is the processes of every job a run of these slots still
	// holds: a started run until Done, and a run whose end Done could not
	// confirm until Tidy does.
	Jobs []runstart.JobProcess
}

// Live reads what is live now. An error means a live job's processes
// could not all be named: the sweep must then end nothing that is in
// some job.
func (s *Slots) Live() (Live, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var lv Live
	for _, sl := range s.slots {
		var runs []*runstart.Run
		switch {
		case sl.state == InUse && !sl.started:
			lv.Creating = append(lv.Creating, sl.n)
		case sl.state == InUse && sl.live != nil:
			runs = append(runs, sl.live)
		}
		if sl.run != nil {
			if sl.tidying {
				// A Tidy is ending it without the lock: its job is not read
				// meanwhile, so the answer cannot be whole.
				return Live{}, fmt.Errorf("runslots: slot %d's run is being ended", sl.n)
			}
			runs = append(runs, sl.run) // its end is not confirmed yet
		}
		for _, r := range runs {
			ps, err := jobProcessesOf(r)
			if err != nil {
				return Live{}, fmt.Errorf("runslots: slot %d's job: %w", sl.n, err)
			}
			lv.Jobs = append(lv.Jobs, ps...)
		}
	}
	return lv, nil
}

// jobProcessesOf is runstart.Run.JobProcesses; a variable so a test can
// stand in for a run's job.
var jobProcessesOf = (*runstart.Run).JobProcesses
