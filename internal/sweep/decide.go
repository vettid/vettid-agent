// Package sweep is the elevated sweep of the separate-account mode on
// Windows (AGENT-SEPARATE-ACCOUNT §3, the elevated status and repair
// sweep; AGENT-PLAN A3.10c): run as an elevated administrator, it ends
// every process of the pairing's runner accounts that is outside every
// live run's job, clears a crash's "launcher being created" record once
// that slot's leftover processes are ended, and reports what it did and
// what keeps a slot out of use. It fails closed: a process it cannot
// identify or cannot end is left alone, and the slots stay out of use.
//
// This file is the decision, apart from Windows, so it is tested on its
// own.
package sweep

// Ident is what a process's owner and token say about whose it is.
type Ident int

// The identities.
const (
	// NotRunner: its owner or its token's user was read, and neither is a
	// runner of this pairing. It is left alone.
	NotRunner Ident = iota
	// Runner: its owner or its token's user is a runner of this pairing.
	Runner
	// Unidentified: neither its owner nor its token's user could be read.
	// It is left alone and keeps the slots out of use.
	Unidentified
)

// Identify is a process's identity from its owner SID and its token's
// user SID ("" for one that could not be read), against runners (each
// runner's SID and its slot). A runner SID in either is a runner's, and
// the owner is taken first: a process can rewrite its token's list, not
// its object's owner.
func Identify(owner, user string, runners map[string]int) (Ident, int) {
	if slot, ok := runners[owner]; ok && owner != "" {
		return Runner, slot
	}
	if slot, ok := runners[user]; ok && user != "" {
		return Runner, slot
	}
	if owner == "" && user == "" {
		return Unidentified, 0
	}
	return NotRunner, 0
}

// JobState is whether a process is in a job.
type JobState int

// The job states.
const (
	InNoJob JobState = iota
	InSomeJob
	JobUnknown // IsProcessInJob failed
)

// Job names a process in a live run's job: its id and creation time.
type Job struct {
	PID     uint32
	Created uint64
}

// Live is the service's answer: the slots with a create in progress,
// the processes of every live run's job, and the slots it holds out of
// use for a record a crash left. Stopped says the service manager
// reports the service stopped: then no job is live, nothing is being
// created, and no record is being written.
type Live struct {
	Creating []int
	Jobs     []Job
	Held     []int
	Stopped  bool
}

func (l Live) creating(slot int) bool {
	for _, s := range l.Creating {
		if s == slot {
			return true
		}
	}
	return false
}

// held says whether slot's record may be cleared: the service is
// stopped, or it holds the slot out of use for that record, so it writes
// no record there until it reads that one gone.
func (l Live) held(slot int) bool {
	if l.Stopped {
		return true
	}
	for _, s := range l.Held {
		if s == slot {
			return true
		}
	}
	return false
}

func (l Live) holds(pid uint32, created uint64) bool {
	for _, j := range l.Jobs {
		if j.PID == pid && j.Created == created {
			return true
		}
	}
	return false
}

// Action is what the sweep does with a process.
type Action int

// The actions.
const (
	// Skip: not a runner's process.
	Skip Action = iota
	// End: a runner's process outside every live job.
	End
	// LeaveLive: in a live run's job.
	LeaveLive
	// LeaveCreating: in some job while its slot's create is in progress
	// (the launcher is in its job from creation, before the service
	// knows the run).
	LeaveCreating
	// ReadAgain: in some job that is not live by the first read; the
	// live jobs are read again before it is ended, since a live run may
	// have made a new child since.
	ReadAgain
	// Keep: it cannot be told whether it is in a live job (its job state,
	// its creation time or the live jobs could not be read), or it cannot
	// be identified: it is left alone and keeps the slots out of use. A
	// failed read of the live jobs ends nothing, in a job or not.
	Keep
)

// Proc is what the sweep read of one process.
type Proc struct {
	PID     uint32
	Created uint64
	Ident   Ident
	Slot    int
	Job     JobState
}

// Decide is the action for p, given the live read and whether it failed
// (liveOK false), and whether this is the second read of the live jobs.
func Decide(p Proc, live Live, liveOK, second bool) Action {
	switch p.Ident {
	case NotRunner:
		return Skip
	case Unidentified:
		return Keep
	}
	if !liveOK {
		return Keep
	}
	switch p.Job {
	case InNoJob:
		return End
	case JobUnknown:
		return Keep
	}
	// In some job: without its creation time it cannot be matched to a
	// live job.
	if p.Created == 0 {
		return Keep
	}
	if live.holds(p.PID, p.Created) {
		return LeaveLive
	}
	if live.creating(p.Slot) {
		return LeaveCreating
	}
	if !second {
		return ReadAgain
	}
	return End
}
