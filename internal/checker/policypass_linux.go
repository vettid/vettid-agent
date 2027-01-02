//go:build linux

package checker

// The policy-check pass over every pairing (AGENT-LINUX-RUNTIME §11.4,
// "How the package records are read", "What an old clear stands for"):
//   - one time budget: the pass has PolicyPassDeadline, the package lock one
//     wait of PassLockWait for the whole pass, every wait the lesser of its
//     own limit and the time left, and the late writes of "not checked"
//     (policycheck:deadline) one absolute end of PolicyNotCheckedWriteTime;
//   - the package check is made once for all pairings (PkgRound), twice for
//     the two agreeing checks, and each pairing's own parts beside it;
//   - the pairings go by order_boottime, oldest first; every result of a run
//     is worked out first, and none is written if what the run read has
//     changed (the run is held, and the pass runs again or settles);
//   - the record of the pass and the pending markers (policystate_linux.go)
//     keep a failed write, or a pass that dies, from hiding behind an old
//     clear: every pairing to be written is marked before the first write,
//     and a marker is taken away only after the last comparison of what the
//     pass read found no change;
//   - a pairing's folder is kept open from the listing to the write, and
//     checked under its lock, so nothing is written into a pairing that was
//     removed, or removed and installed again.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/readlog"
)

// Pairing is one pairing the pass listed, with its folder kept open.
type Pairing struct {
	Name      string
	FD        int // the folder, opened through the checked chain; the pass closes it
	Dev, Ino  uint64
	Owner     uint32 // the owner the chain's folders and the lock must have (root)
	GID       uint32
	Member    uint32 // the member's uid, as service.json said at the listing
	ConfigErr error  // service.json could not be read: the part is policycheck:config
	cur       AdminPolicy
	curFound  bool
}

// PassEnv is everything the pass touches, so tests give it fakes. The
// production values are in cmd/vettid-agent/policycheck_linux.go.
type PassEnv struct {
	State        *PassState
	Root         Chain                                              // /etc/vettid-agent
	PairingChain func(n string) Chain                               // a pairing's configuration folder
	GID          func(n string) (uint32, error)                     // the connector's group
	Member       func(n string) (uint32, error)                     // the member's uid from service.json
	Base         func(p *Pairing) func(context.Context) AdminPolicy // a pairing's own parts of one check
	Round        func(ctx context.Context) *PkgRound                // one reading of the package records
	Build        string                                             // the agent's own build (§11.4), put in the parts that come through Apply (see decideClear)
	Boot         func() (string, error)
	BootNow      func() (int64, error)
	Wall         func() time.Time
	Wait         func(ctx context.Context, d time.Duration) error
	Logf         func(format string, a ...any)

	// Times; zero is the spec's.
	PassTime, LateTime, Gap, LockWait, PkgLockWait time.Duration
	// RerunMin is the time left of the pass's deadline below which no rerun
	// starts; zero is rerunMin.
	RerunMin time.Duration
	// BeforeWrites, when set (tests only; nil in production), is called after
	// every result of a run is worked out and before the run's log is looked at;
	// ctx is the run's, which ends at the pass's deadline.
	BeforeWrites func(ctx context.Context)
	// NewRun, when set, is called at the start of each run of the pass.
	NewRun func()
	// Put writes admin.json (tests); nil is the real write.
	Put func(tmpfd int, tmpName string, dstfd int, dstName string, data []byte, mode uint32, gid int) error
	// Unlink removes admin.json (tests); nil is unlinkat.
	Unlink func(dirfd int, name string) error
	// ListDir lists the pairings' folder (tests); nil is readDirFD.
	ListDir func(fd int) ([]os.DirEntry, error)

	// budget is the pass's one allowance for waiting for the package lock,
	// and lateEnd the one absolute end of every late write (the first use
	// sets it): both are for the whole pass, not for each run, so that the
	// reruns and the settling together stay within TimeoutStartSec (chosen;
	// not in the spec).
	budget  *LockBudget
	lateEnd time.Time
	// hardEnd is the pass's start plus its time and the late time: the late
	// end is never after it (660 seconds of the 720 of the unit), so that the
	// time of the comparisons falls in the margin (chosen; not in the spec).
	hardEnd time.Time
	// lateStart is the clock of the late end's first use (tests); nil is now.
	lateStart func() time.Time
	// lateDeadline makes the context of a late write, which ends at the late
	// end it is given (tests: the end is then the test's to reach, not the
	// computer's speed); nil is context.WithDeadline.
	lateDeadline func(parent context.Context, end time.Time) (context.Context, context.CancelFunc)

	recordGone   bool // last-pass was removed in this run because a marker could not be set
	markerFailed bool // a marker could not be set in this pass: its record gets no end
	// onDisk is, by pairing name, whether its marker is known to be on disk
	// (found there at the start, or set and not removed): a pairing whose
	// write is given up on without one has its admin.json removed (§11.4).
	onDisk map[string]bool
	// skippedFD are the folders of the skipped pairings that could be opened
	// (their group could not be resolved), kept open to the end of the pass,
	// so that an admin.json that can't be marked is removed (§11.4).
	skippedFD map[string]int
}

// base is a pairing's own parts of one check, with the agent's build in them.
func (e *PassEnv) base(p *Pairing) func(context.Context) AdminPolicy {
	b := e.Base(p)
	return func(ctx context.Context) AdminPolicy {
		a := b(ctx)
		a.Build = e.Build
		return a
	}
}

func (e *PassEnv) passTime() time.Duration { return orDur(e.PassTime, PolicyPassDeadline) }
func (e *PassEnv) lateTime() time.Duration { return orDur(e.LateTime, PolicyNotCheckedWriteTime) }
func (e *PassEnv) gap() time.Duration      { return orDur(e.Gap, AgreeGap) }
func (e *PassEnv) lockWait() time.Duration { return orDur(e.LockWait, LockWait) }

func orDur(d, def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return d
}

// PassSummary is what a pass did, by pairing name.
type PassSummary struct {
	Written  []string // a result written (also a deadline part, in the late round)
	Deadline []string // of these, the ones written as policycheck:deadline
	Skipped  []string // not listed: the folder or its group could not be resolved
	Failed   []string // not written: the lock, the folder or the disk
	Gone     []string // removed, or replaced, after the listing: nothing written
	Ended    bool     // the record got its end
	// Held: what the run read changed before any result was written, so the
	// run wrote none (not even a late one) and left its record open; Run
	// treats it as a change and runs again or settles.
	Held bool
	// ListFailed: the pairings' folder could not be opened or listed (it is
	// not simply absent), so the pass did nothing: no marker, no record, no
	// write (§11.4: only a folder that is not there means no pairings).
	ListFailed bool
}

// errConfigRepaired is a service.json that could be read at the write after
// it could not be at the listing (§11.4: a reason that ends by itself): the
// part written would not be for what was checked, so none is, and the next
// pass checks it.
var errConfigRepaired = errors.New("service.json can be read now")

// errMemberChanged is a service.json that now names another member: the
// folder is the same one (device and inode), so the pairing is not gone and
// its trace stays.
var errMemberChanged = errors.New("service.json names another member than the one checked")

// startUnended writes the record of this pass's start, with no end. Where
// that can't be written, or there is no clock or boot id, the record is
// removed: a missing record counts as a marker for every pairing, whatever the
// boot, and no part lifts it; only a pass does (§11.4, "When nothing can be
// written"). It says whether the start was written.
func (e *PassEnv) startUnended(haveClock bool, boot string, startT int64) bool {
	if haveClock {
		err := e.State.WriteRecord(PassRecord{BootID: boot, Start: startT, End: NoEnd})
		if err == nil {
			return true
		}
		e.Logf("the start of the pass can't be written; the record is removed: %v", err)
	} else {
		e.Logf("no clock or boot id; the record is removed")
	}
	e.removeRecord()
	return false
}

// removeRecord removes last-pass: the strictest state, which a full disk
// does not stop, and which no part lifts.
func (e *PassEnv) removeRecord() bool {
	if err := e.State.RemoveRecord(); err != nil {
		e.Logf("the record can't be removed: %v", err)
		return false
	}
	return true
}

// PartCounts is the one reading of the pass's record and the pending marker
// that says whether a policy part stands (§11.4, "What an old clear stands
// for"), for the pass's own tests and for the helper that reads it:
//   - a marker for the pairing, whether it exists or could not be told
//     (marker true), means it does not count;
//   - a record that is not there (ErrNoRecord) counts as a marker for every
//     pairing, whatever the boot, and no part lifts it; only a pass does, by
//     writing a record again. A record that can't be read (any other error)
//     is in doubt the same way;
//   - a record that is not valid (an empty one, say) is in doubt the same
//     way;
//   - a record that has ended has nothing to lift: the part counts;
//   - a record with no end from this boot that is younger than
//     PassRecordFresh is a pass under way: nothing is refused, so the part
//     counts. now is the time in CLOCK_BOOTTIME; a start after now counts as
//     long ago;
//   - any other record with no end (from another boot, or older) counts for
//     the part only if the part lifts it: both are from this boot and the
//     part was written after the record's start, or the record is from
//     another boot and the part is from this one.
//
// It says nothing of what else the helper compares at each run start.
func PartCounts(rec PassRecord, recErr error, marker bool, p AdminPolicy, boot string, now int64) bool {
	switch {
	case marker, recErr != nil, !rec.valid():
		return false
	case rec.Ended():
		return true
	case boot != "" && rec.BootID == boot && now >= rec.Start && now-rec.Start < int64(PassRecordFresh):
		return true
	}
	return rec.Lifts(p, boot)
}

// PassRecordFresh is how long a record with no end, from this boot, stands
// for a pass under way (§11.4): the unit's TimeoutStartSec=720, after which
// systemd has ended the pass whatever it was doing.
const PassRecordFresh = 720 * time.Second

// PassReruns is how many times the pass runs again when what it read changed
// while it ran (RUNTIME §11.4, "Limits of the pass"; the card's "at most
// twice"): up to three runs in all, then the parts stay not checked.
const PassReruns = 2

// rerunMin is the least time left of the pass's deadline for a rerun to start
// (chosen; not in the spec): a rerun that would only be cut short by the
// deadline is not begun, and the parts are left not checked at once.
const rerunMin = 30 * time.Second

func (e *PassEnv) rerunMin() time.Duration {
	if e.RerunMin != 0 {
		return e.RerunMin
	}
	return rerunMin
}

// Run makes the pass. root is the process's context (a signal ends it); the
// pass's own deadline is made here and is one for all the runs. At the end of
// each run every file, link and folder listing it read is looked at again
// (readlog): a change made during the run starts no pass after it, since the
// service is activating, and the run saw only what it read after the change.
// If anything differs the pass runs again, at most PassReruns more times;
// if it still differs then, or no time is left, each pairing's part is
// written "not checked" with policycheck:read_changed and its pending marker
// stays, so that nothing that was read as it changed stands as a clear
// (chosen; not in the spec).
func (e *PassEnv) Run(root context.Context) PassSummary {
	start := time.Now()
	end := start.Add(e.passTime())
	e.hardEnd = end.Add(e.lateTime())
	e.budget = NewLockBudget(orDur(e.PkgLockWait, PassLockWait))
	e.lateEnd = time.Time{}
	for attempt := 0; ; attempt++ {
		lg := readlog.Start()
		sum := e.run(root, end, false, lg)
		changed := lg.Changed()
		lg.Stop()
		if sum.Held && len(changed) == 0 {
			// one decision for the run: a run that held its results back
			// for a change is a changed run, though what changed is back as
			// it was
			changed = []string{"(a read that changed before the writes)"}
		}
		if sum.ListFailed || root.Err() != nil {
			return sum
		}
		if len(changed) == 0 {
			// nothing read changed from the first read to now: the results
			// stand, and the pending markers that stood for them go
			e.clearWritten(&sum)
			return sum
		}
		e.Logf("%d of the %d things the pass read changed while it ran (the first: %q)", len(changed), lg.Len(), SafeDetail(changed[0]))
		if attempt < PassReruns && time.Until(end) >= e.rerunMin() {
			e.Logf("the pass runs again")
			continue
		}
		e.Logf("the pass keeps its parts not checked: policycheck:read_changed")
		return e.run(root, end, true, nil)
	}
}

// clearWritten takes away the pending markers of the results this run wrote:
// they were kept from the first write to the last comparison, so that a pass
// that died in between, or a result made from reads that changed, was never
// standing as a clear.
func (e *PassEnv) clearWritten(sum *PassSummary) {
	for _, n := range sum.Written {
		if err := e.State.ClearMarker(n); err != nil {
			e.Logf("pairing %s: the marker can't be removed: %v", n, err)
		}
	}
}

// lateCtx is the context of every late write of the pass: one absolute end,
// the late time from its first use, for all the runs together.
func (e *PassEnv) lateCtx(root context.Context) (context.Context, context.CancelFunc) {
	if e.lateEnd.IsZero() {
		now := time.Now()
		if e.lateStart != nil {
			now = e.lateStart()
		}
		e.lateEnd = now.Add(e.lateTime())
		if !e.hardEnd.IsZero() && e.lateEnd.After(e.hardEnd) {
			e.lateEnd = e.hardEnd
		}
	}
	if e.lateDeadline != nil {
		return e.lateDeadline(root, e.lateEnd)
	}
	return context.WithDeadline(root, e.lateEnd)
}

// run makes one run of the pass; with settle it checks nothing and writes
// every pairing's part as not checked with CodePolicyReadChanged, its marker kept.
func (e *PassEnv) run(root context.Context, end time.Time, settle bool, lg *readlog.Log) PassSummary {
	var sum PassSummary
	if e.NewRun != nil {
		e.NewRun()
	}
	e.markerFailed = false
	e.recordGone = false
	e.onDisk = map[string]bool{}
	e.skippedFD = map[string]int{}
	pass, cancel := context.WithDeadline(root, end)
	defer cancel()
	ctx := WithLockBudget(pass, e.budget)

	boot, bootErr := e.Boot()
	startT, clkErr := e.BootNow()
	haveClock := bootErr == nil && clkErr == nil

	// The record of the pass before this one, read before the listing or any
	// lookup, and handled in the order of §11.4: an ended record gets this
	// pass's start, with no end, at once (if that can't be written, it is
	// removed); every other one (no end, or one that can't be read) is
	// removed. The markers a record with no end stands for are set after the
	// listing from the copy read here, and then the start is written; a pass
	// killed in between leaves no record, which counts as a marker for every
	// pairing.
	rec, recErr := e.State.ReadRecord()
	missing := errors.Is(recErr, ErrNoRecord)
	started, startHandled := false, false
	switch {
	case recErr == nil && rec.Ended():
		started, startHandled = e.startUnended(haveClock, boot, startT), true
	case !missing:
		if recErr != nil {
			e.Logf("the record of the last pass can't be read; it is removed (%v)", recErr)
		}
		e.removeRecord()
	}

	defer func() {
		for _, fd := range e.skippedFD {
			unix.Close(fd)
		}
	}()
	pairings, present, listFailed := e.list(&sum)
	if listFailed {
		// Not shown to be empty: the markers stay and no result is written.
		// The record is removed, whatever it was (a missing record counts as
		// a marker for every pairing and no part lifts it), so that nothing
		// that was checked before is taken for checked after a pass that
		// could not look; the next pass lists again.
		sum.ListFailed = true
		e.Logf("the record is removed: the pairings could not be listed")
		e.removeRecord()
		return sum
	}
	defer func() {
		for _, p := range pairings {
			unix.Close(p.FD)
		}
	}()
	e.order(pairings, boot)
	if names, err := e.State.Markers(); err == nil {
		for _, n := range names {
			e.onDisk[n] = true
		}
	}

	failed := false      // a marker or a write that failed: the record gets no end
	traceFailed := false // a marker the record's own trace needed could not be set

	// The trace the record left: a record with no end, or none (every
	// folder with a valid name has the trace (§11.4), a skipped one too: its
	// group or folder could not be resolved, so nothing lifts it, but the
	// part of a pairing that lifts a record with no end stands).
	if rec.Ended() && recErr == nil {
		// nothing to leave: this pass's own start is the record now
	} else {
		listed := map[string]*Pairing{}
		for _, p := range pairings {
			listed[p.Name] = p
		}
		for _, n := range slices.Sorted(maps.Keys(present)) {
			if p := listed[n]; p != nil && p.curFound && recErr == nil && rec.Lifts(p.cur, boot) {
				continue
			}
			if err := e.State.SetMarker(n); err != nil {
				e.Logf("the marker of pairing %s can't be set: %v", n, err)
				failed, traceFailed = true, true
			} else {
				e.onDisk[n] = true
			}
		}
	}
	// A pairing that was skipped is not checked in any pass: its own marker is
	// set (durably) before the end, and the pass still ends, so that one bad
	// pairing doesn't make the others "not checked". Only a later pass that
	// writes the pairing's result clears it. Where its marker can't be set and
	// none is on disk, an old clear must not stand: its admin.json is removed
	// where the folder was opened, as the late round does.
	for _, n := range sum.Skipped {
		if err := e.State.SetMarker(n); err != nil {
			e.Logf("the marker of skipped pairing %s can't be set: %v", n, err)
			failed = true
			if !e.onDisk[n] {
				e.dropSkippedAdmin(n)
			}
		} else {
			e.onDisk[n] = true
		}
	}
	e.dropGoneMarkers(present)

	switch {
	case startHandled:
	case traceFailed:
		// A marker that can't be set doesn't get the start written over the
		// record that stands for it: the record is removed instead.
		e.Logf("a marker could not be set; the record is removed")
		e.removeRecord()
	default:
		started = e.startUnended(haveClock, boot, startT)
	}

	var late []*Pairing
	held := false // results worked out from reads that changed: none written
	code := CodePolicyDeadline
	switch {
	case settle:
		late, code = pairings, CodePolicyReadChanged
	case len(pairings) > 0: // no pairing, no package check
		var f bool
		f, held = e.sweep(ctx, root, pairings, &sum, &late, lg)
		failed = f || failed
	}
	sum.Held = held
	if settle {
		// every pairing is marked before the first of the settled writes
		for _, p := range pairings {
			e.mark(p)
		}
	}
	if len(late) > 0 && !held {
		failed = e.lateRound(root, late, &sum, code) || failed
	}

	if started && !failed && !e.markerFailed && !held {
		if end, err := e.BootNow(); err != nil {
			e.Logf("no clock for the end of the pass")
		} else if err := e.State.WriteRecord(PassRecord{BootID: boot, Start: startT, End: max(end, startT)}); err != nil {
			e.Logf("the end of the pass can't be written: %v", err)
		} else {
			sum.Ended = true
		}
	}
	return sum
}

// list opens each pairing's folder through its checked chain and keeps it
// open. A folder that can't be opened, or whose group can't be resolved, is
// skipped and logged (no guessed group). present is every valid name there,
// for the markers of the pairings that are gone.
//
// failed says the folder of the pairings could not be opened or listed; only
// its not being there (ENOENT) means that there are no pairings.
func (e *PassEnv) list(sum *PassSummary) (out []*Pairing, present map[string]bool, failed bool) {
	present = map[string]bool{}
	rfd, err := e.Root.Open()
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, present, false
		}
		e.Logf("the pairings' folder can't be opened; no marker is removed and nothing is written: %v", err)
		return nil, present, true
	}
	ls := readDirFD
	if e.ListDir != nil {
		ls = e.ListDir
	}
	ents, err := ls(rfd)
	unix.Close(rfd)
	if err != nil {
		e.Logf("the pairings can't be listed; no marker is removed and nothing is written: %v", err)
		return nil, present, true
	}
	for _, ent := range ents {
		n := ent.Name()
		if !channel.ValidName(n) || !ent.IsDir() { // .removed-<n>-* is not a name
			continue
		}
		present[n] = true
		ch := e.PairingChain(n)
		fd, err := ch.Open()
		if err != nil {
			e.Logf("pairing %s: the folder can't be resolved, skipped: %v", n, err)
			sum.Skipped = append(sum.Skipped, n)
			continue
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil {
			unix.Close(fd)
			sum.Skipped = append(sum.Skipped, n)
			continue
		}
		gid, err := e.GID(n)
		if err != nil {
			e.Logf("pairing %s: the connector's group can't be resolved, skipped", n)
			e.skippedFD[n] = fd // kept open: its admin.json goes if it can't be marked
			sum.Skipped = append(sum.Skipped, n)
			continue
		}
		p := &Pairing{Name: n, FD: fd, Dev: uint64(st.Dev), Ino: st.Ino, Owner: ch.Owner, GID: gid}
		p.Member, p.ConfigErr = e.Member(n)
		if p.ConfigErr != nil {
			e.Logf("pairing %s: service.json can't be read", n)
		}
		out = append(out, p)
	}
	return out, present, false
}

// order puts the pairings oldest first by the order_boottime of their
// policy part (§11.4): a part from another boot, no part, or no readable
// file counts as the oldest, and ties go by name. A deadline doesn't move a
// pairing's place, since the part carries the order forward.
func (e *PassEnv) order(ps []*Pairing, boot string) {
	key := map[string]int64{}
	for _, p := range ps {
		w := e.writer(p)
		f, found, err := w.readIn(p.FD, p.GID)
		key[p.Name] = -1
		if err == nil && found {
			p.cur, p.curFound = f.Policy, true
			if boot != "" && f.Policy.BootID == boot {
				key[p.Name] = f.Policy.Order
			}
		}
	}
	sort.SliceStable(ps, func(i, j int) bool {
		if key[ps[i].Name] != key[ps[j].Name] {
			return key[ps[i].Name] < key[ps[j].Name]
		}
		return ps[i].Name < ps[j].Name
	})
}

// dropSkippedAdmin removes the admin.json of a skipped pairing whose folder
// was opened, when its marker can't be set and none is on disk: it reads as
// "not checked", so an old clear can't stand (§11.4, "When nothing can be
// written"). A pairing whose folder could not be opened has nothing to remove
// it through.
func (e *PassEnv) dropSkippedAdmin(n string) {
	fd, ok := e.skippedFD[n]
	if !ok {
		e.Logf("pairing %s: its folder is not open, so its admin.json can't be removed", n)
		return
	}
	w := &AdminWriter{Pin: &Pin{FD: fd}, Unlink: e.Unlink}
	if err := w.RemoveFile(); err != nil {
		e.Logf("pairing %s: admin.json could not be removed (%v), so it is not known to be gone", n, err)
		return
	}
	e.Logf("pairing %s: admin.json removed: it can't be marked", n)
}

// dropGoneMarkers removes the markers of pairings that are gone, and any
// other file named like one.
func (e *PassEnv) dropGoneMarkers(present map[string]bool) {
	names, err := e.State.Markers()
	if err != nil {
		e.Logf("the markers can't be listed: %v", err)
		return
	}
	for _, n := range names {
		if !present[n] {
			if err := e.State.remove(PendingPrefix + n); err != nil {
				e.Logf("the marker of a pairing that is gone can't be removed: %v", err)
			}
		}
	}
}

// writer is the pairing's writer: its folder pinned, its lock never made,
// and the checks under the lock.
func (e *PassEnv) writer(p *Pairing) *AdminWriter {
	return &AdminWriter{
		Chain:   e.PairingChain(p.Name),
		GID:     func() (uint32, error) { return p.GID, nil },
		Now:     e.Wall,
		Gap:     e.gap(),
		Wait:    e.Wait,
		Logf:    func(code string) { e.Logf("pairing %s: admin.json: %s", p.Name, code) },
		Boot:    e.Boot,
		BootNow: e.BootNow,
		Put:     e.Put,
		Unlink:  e.Unlink,
		Pin:     &Pin{FD: p.FD, Check: func() error { return e.check(p) }},
	}
}

// check is made under the lock: the path still names the folder that was
// listed (device and inode), and service.json still says the member that
// was checked.
func (e *PassEnv) check(p *Pairing) error {
	// Gone only where it is shown: the path is not there, or names another
	// folder (device and inode). Any other failure is not that, and the
	// pairing's trace stays.
	fd, err := e.PairingChain(p.Name).Open()
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return fmt.Errorf("%w: %v", ErrPairingChanged, err)
		}
		return fmt.Errorf("the pairing's folder can't be opened again: %w", err)
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	unix.Close(fd)
	if err != nil {
		return fmt.Errorf("the pairing's folder can't be looked at again: %w", err)
	}
	if uint64(st.Dev) != p.Dev || st.Ino != p.Ino {
		return ErrPairingChanged
	}
	uid, err := e.Member(p.Name)
	switch {
	case p.ConfigErr != nil && err == nil:
		return errConfigRepaired
	case p.ConfigErr != nil:
		return nil
	case err != nil:
		return fmt.Errorf("service.json can't be read again: %w", err)
	case uid != p.Member:
		return errMemberChanged
	}
	return nil
}

// sweep is the main phase: the first check of every pairing, one wait, the
// second, and each pairing written as soon as its parts are done. The
// pairings the deadline reaches first are for the late round. It says
// whether any write or marker failed.
//
// Every pairing's result is worked out first, with every read that takes,
// and the log of the run is looked at before the first write: if anything
// read has changed, nothing of this run is written (held), so that no result
// made from reads that changed stands as a clear while the pass runs again or
// settles (chosen; not in the spec). The writes' own reads (the lock, the
// marker, admin.json) are not noted: they are the pass's own to change.
func (e *PassEnv) sweep(ctx, root context.Context, ps []*Pairing, sum *PassSummary, late *[]*Pairing, lg *readlog.Log) (failed, held bool) {
	roundA := e.Round(ctx)
	a := map[string]CheckedPolicy{}
	for _, p := range ps {
		if p.ConfigErr != nil {
			continue
		}
		base := e.base(p)
		a[p.Name] = RunCheck(ctx, func(c context.Context) AdminPolicy { return roundA.Apply(c, base(c)) })
	}
	var roundB *PkgRound
	if !roundA.Whole() && ctx.Err() == nil {
		if err := e.Wait(ctx, e.gap()); err == nil && ctx.Err() == nil {
			roundB = e.Round(ctx)
		}
	}
	type result struct {
		p *Pairing
		g AgreedPolicy
	}
	var results []result
	for _, p := range ps {
		if root.Err() != nil {
			return true, false
		}
		var g AgreedPolicy
		switch {
		case ctx.Err() != nil:
			*late = append(*late, p)
			continue
		case p.ConfigErr != nil:
			g = NotCheckedAgreed(CodePolicyConfig)
		case roundA.Whole():
			var ok bool
			if g, ok = SettledPolicy(a[p.Name]); !ok {
				g = NotCheckedAgreed(CodePolicyDeadline)
			}
		case roundB == nil || ctx.Err() != nil:
			*late = append(*late, p)
			continue
		case roundB.Whole():
			// the second look found the package check as a whole not made
			// (the lock held): that is the result, not a change between the two
			base := e.base(p)
			b := RunCheck(ctx, func(c context.Context) AdminPolicy { return roundB.Apply(c, base(c)) })
			var ok bool
			if g, ok = SettledPolicy(b); !ok {
				g = NotCheckedAgreed(CodePolicyDeadline)
			}
		default:
			base := e.base(p)
			b := RunCheck(ctx, func(c context.Context) AdminPolicy { return roundB.Apply(c, base(c)) })
			g, _ = AgreePolicy(a[p.Name], b)
		}
		if ctx.Err() != nil {
			*late = append(*late, p)
			continue
		}
		results = append(results, result{p, g})
	}
	if e.BeforeWrites != nil {
		e.BeforeWrites(ctx)
	}
	if lg != nil && len(lg.Changed()) > 0 {
		e.Logf("what the run read changed before its results were written; none is written")
		return false, true
	}
	// Every pairing this run will write has its pending marker before the
	// first result is written, and keeps it until Run has found, at the end,
	// that nothing read changed: a pass that dies between two writes leaves
	// no result standing as a clear (chosen; not in the spec).
	for _, r := range results {
		e.mark(r.p)
	}
	for _, p := range *late {
		e.mark(p)
	}
	// A result that is finished is written even if the pass's deadline
	// comes first: under the late time's one end, not dropped (chosen; not
	// in the spec). The pairings whose lock is free are written first (a try
	// with no wait), and then the locked ones are tried again round by round,
	// so that a lock that stays held does not use up the time before the
	// others are written.
	var busy []result
	for _, r := range results {
		if root.Err() != nil {
			return true, false
		}
		o := e.write(ctx, r.p, r.g, 0, sum)
		if o == outDeadline {
			lc, lcancel := e.lateCtx(root)
			o = e.write(lc, r.p, r.g, 0, sum)
			lcancel()
		}
		switch o {
		case outBusy:
			busy = append(busy, r)
		case outDeadline:
			*late = append(*late, r.p)
		case outFailed:
			failed = true
		}
	}
	drain := func(c context.Context, busy []result) []result {
		for len(busy) > 0 && c.Err() == nil {
			var left []result
			for _, r := range busy {
				switch e.write(c, r.p, r.g, 0, sum) {
				case outBusy, outDeadline:
					left = append(left, r)
				case outFailed:
					failed = true
				}
			}
			busy = left
			if len(busy) > 0 && e.Wait(c, lockRetry) != nil {
				break
			}
		}
		return busy
	}
	if len(busy) > 0 {
		pc, cancel := context.WithTimeout(ctx, e.lockWait())
		busy = drain(pc, busy)
		cancel()
	}
	if len(busy) > 0 && ctx.Err() != nil {
		lc, cancel := e.lateCtx(root)
		busy = drain(lc, busy)
		cancel()
	}
	for _, r := range busy {
		if ctx.Err() != nil {
			*late = append(*late, r.p) // no time was left for it
			continue
		}
		// the lock stayed held for the whole wait: a failed write, as when
		// the wait is made in one go
		switch e.write(ctx, r.p, r.g, time.Millisecond, sum) {
		case outFailed:
			failed = true
		case outDeadline:
			*late = append(*late, r.p) // the deadline came during this last try
		}
	}
	return failed, false
}

// mark sets the pending marker of p before its result is written. A marker
// that can't be set is told and the record gets no end; the write still
// tries its own.
func (e *PassEnv) mark(p *Pairing) {
	if err := e.State.SetMarker(p.Name); err != nil {
		e.markerCantBeSet(p.Name)
		return
	}
	e.onDisk[p.Name] = true
}

// markerCantBeSet is what the pass does at the first pending marker that can't
// be set, which is before any result of the run is written (a marker is set
// before its write): last-pass is removed, and a missing record counts as a
// marker for every pairing, which a full disk does not stop (RUNTIME §11.4,
// "When nothing can be written"). Without it a clear that is written beside
// the marker that failed would stand until the last comparison, under a record
// with no end that is of this boot and young. The record gets no end.
//
// The record counts as gone only when its removal worked, so the next marker
// that fails tries again. It returns true when last-pass is still there: then
// nothing stands for the pairing (no marker, no missing record), and it gets no
// clear in this run; a result that is not clear is still written (chosen; not
// in the spec).
func (e *PassEnv) markerCantBeSet(name string) (recordStays bool) {
	e.Logf("pairing %s: the marker can't be set; the write is still tried", name)
	e.markerFailed = true
	if !e.recordGone {
		e.recordGone = e.removeRecord()
	}
	return !e.recordGone
}

// errNoClear is a clear result that is not written because its marker can't
// be set and last-pass can't be removed.
var errNoClear = errors.New("a clear result is not written: the marker can't be set and the record can't be removed")

// lateRound writes policycheck:deadline for the pairings the pass's deadline
// reached, with one absolute end for all of them together: the pairings whose
// lock is free first, then it goes round again for the others.
func (e *PassEnv) lateRound(root context.Context, late []*Pairing, sum *PassSummary, code string) (failed bool) {
	ctx, cancel := e.lateCtx(root)
	defer cancel()
	g := NotCheckedAgreed(code)
	for len(late) > 0 && ctx.Err() == nil {
		var left []*Pairing
		for _, p := range late {
			switch e.write(ctx, p, g, 0, sum) {
			case outBusy, outDeadline:
				left = append(left, p)
			case outFailed:
				failed = true
			}
		}
		late = left
		if len(late) > 0 && e.Wait(ctx, lockRetry) != nil {
			break
		}
	}
	for _, p := range late { // the lock never came: its marker stays
		sum.Failed = append(sum.Failed, p.Name)
		failed = true
		if e.onDisk[p.Name] {
			e.Logf("pairing %s: the lock was not free in time; admin.json is as it was, and its marker is on disk", p.Name)
			continue
		}
		// no marker on disk (the disk is full, say) and no write: an old
		// clear must not stand (§11.4, "When nothing can be written")
		if rerr := e.writer(p).RemoveFile(); rerr != nil {
			e.Logf("pairing %s: the lock was not free in time and admin.json could not be removed (%v), so it is not known to be gone", p.Name, rerr)
		} else {
			e.Logf("pairing %s: the lock was not free in time, and it has no marker: admin.json removed", p.Name)
		}
	}
	return failed
}

type outcome int

const (
	outWritten  outcome = iota
	outFailed           // not written (marker stays; the record gets no end)
	outGone             // the pairing is not the one checked: nothing written
	outBusy             // the lock was not free (wait 0)
	outDeadline         // the context ended while waiting
)

// write records g for pairing p: the marker first, then the lock (with the
// marker again once it is taken) and the write. The marker stays after a
// good one: Run takes it away after the last comparison. A result that isn't clear that can be neither marked nor
// written has its admin.json removed (§11.4, "When nothing can be written").
func (e *PassEnv) write(ctx context.Context, p *Pairing, g AgreedPolicy, wait time.Duration, sum *PassSummary) outcome {
	marked := e.State.SetMarker(p.Name) == nil
	if marked {
		e.onDisk[p.Name] = true
	}
	markFailed := !marked
	w := e.writer(p)
	if markFailed && e.markerCantBeSet(p.Name) && g.Policy().Result == ResultClear {
		e.Logf("pairing %s: no clear is written: the marker can't be set and the record can't be removed", p.Name)
		if rerr := w.RemoveFile(); rerr != nil {
			e.Logf("pairing %s: admin.json could not be removed (%v), so it is not known to be gone", p.Name, rerr)
		}
		sum.Failed = append(sum.Failed, p.Name)
		return outFailed
	}
	w.Lock = func(c context.Context) (func(), error) {
		rel, err := e.lockPinned(c, p, wait)
		if err != nil {
			return nil, err
		}
		if err := e.State.SetMarker(p.Name); err != nil {
			e.Logf("pairing %s: the marker can't be set after the lock", p.Name)
			markFailed = true
			if e.markerCantBeSet(p.Name) && g.Policy().Result == ResultClear {
				rel()
				return nil, errNoClear
			}
		} else {
			marked = true
			e.onDisk[p.Name] = true
		}
		return rel, nil
	}
	_, err := w.WritePolicy(ctx, g)
	// A lock file that is missing or was replaced is "gone" only if the folder
	// is shown gone too (the path, device and inode); in the same folder it is
	// a failure, and the marker stays.
	if errors.Is(err, errLockGone) && errors.Is(e.check(p), ErrPairingChanged) {
		err = ErrPairingChanged
	}
	switch {
	case err == nil:
		// the marker stays: Run takes it away after the last comparison
		sum.Written = append(sum.Written, p.Name)
		if slices.Contains(g.Policy().NotChecked, CodePolicyDeadline) {
			sum.Deadline = append(sum.Deadline, p.Name)
		}
		return outWritten
	case errors.Is(err, ErrPairingChanged):
		// removed, or removed and installed again: no write, and the marker
		// of this pass for it goes (the new pairing's install writes its own)
		_ = e.State.ClearMarker(p.Name)
		e.Logf("pairing %s: gone or changed since it was listed; nothing written", p.Name)
		sum.Gone = append(sum.Gone, p.Name)
		return outGone
	case errors.Is(err, errMemberChanged):
		// the same folder with another member: nothing written, and the
		// marker stays for the next pass to check it again
		e.Logf("pairing %s: service.json changed since it was read; nothing written", p.Name)
		if !e.onDisk[p.Name] {
			// no marker on disk to say so: an old clear must not stand
			if rerr := w.RemoveFile(); rerr != nil {
				e.Logf("pairing %s: admin.json could not be removed (%v), so it is not known to be gone", p.Name, rerr)
			} else {
				e.Logf("pairing %s: admin.json removed: it has no marker", p.Name)
			}
		}
		sum.Failed = append(sum.Failed, p.Name)
		return outFailed
	case wait == 0 && errors.Is(err, ErrLockWait):
		return outBusy
	case ctx.Err() != nil && (errors.Is(err, ctx.Err()) || errors.Is(err, ErrLockWait)):
		return outDeadline
	}
	e.Logf("pairing %s: admin.json not written: %v", p.Name, err)
	if g.Policy().Result != ResultClear && !marked && markFailed {
		if rerr := w.RemoveFile(); rerr != nil {
			e.Logf("pairing %s: admin.json could not be removed (%v), so it is not known to be gone", p.Name, rerr)
		} else {
			e.Logf("pairing %s: admin.json removed: it can be neither marked nor written", p.Name)
		}
	}
	sum.Failed = append(sum.Failed, p.Name)
	return outFailed
}

// lockPinned takes the lock of the pairing's kept folder: the file that is
// there, never a new one, so a folder that has gone gives none. After the
// flock the path of lock must still name the file that was locked. A wait of
// 0 tries once.
func (e *PassEnv) lockPinned(ctx context.Context, p *Pairing, wait time.Duration) (func(), error) {
	var waited time.Duration
	for {
		rel, err := takePinnedLock(p.FD, p.Owner)
		if !errors.Is(err, channel.ErrLockBusy) {
			return rel, err
		}
		if waited+lockRetry > wait {
			return nil, ErrLockWait
		}
		if err := e.Wait(ctx, lockRetry); err != nil {
			return nil, err
		}
		waited += lockRetry
	}
}

// errLockGone is a lock file that is not there, or that is no longer the file
// that was locked, in the pinned folder: it says nothing of whether the folder
// is gone (the path decides that), so it is a failure unless the folder is
// shown gone too.
var errLockGone = errors.New("the lock file is missing, or was replaced after it was locked")

// lockRaceHook runs between the flock and the look at the lock's path (tests
// put a new lock file there, as an uninstall and an install would).
var lockRaceHook func()

func takePinnedLock(dirfd int, owner uint32) (func(), error) {
	fd, err := unix.Openat(dirfd, "lock", unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0) // no O_CREAT
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, errLockGone
		}
		return nil, fmt.Errorf("the lock can't be opened: %w", err)
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != owner || st.Nlink != 1 {
		unix.Close(fd)
		return nil, errors.New("the lock is not a file of root's")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, channel.ErrLockBusy
		}
		return nil, fmt.Errorf("the lock can't be taken: %w", err)
	}
	if lockRaceHook != nil {
		lockRaceHook()
	}
	var now unix.Stat_t
	if err := unix.Fstatat(dirfd, "lock", &now, unix.AT_SYMLINK_NOFOLLOW); err != nil || now.Dev != st.Dev || now.Ino != st.Ino {
		unix.Close(fd)
		return nil, errLockGone
	}
	return func() { unix.Close(fd) }, nil
}
