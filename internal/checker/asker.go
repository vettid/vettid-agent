package checker

import "context"

// What the pass asks of its asker (AGENT-LINUX-CHECKER §3.2 step 3).

// Answer is what the asker says for the whole pass (§3.2 step 3): the same
// for every request, since all are for the same member.
type Answer struct {
	Result     string
	Reasons    []string
	NotChecked []string
	Polkit     string
	// Detail names what a code is about, for the member's text: the process
	// of a held-groups code (its pid and program; the scan gives it for
	// groups_differ and groups_proc, written and logged for both) or the
	// rules file and line of rule_reaches_process (ReachDetail). The helper
	// keeps it only for groups_differ and rule_reaches_process. Always made
	// by SafeDetail; empty for every other answer.
	Detail string
	// ManagerPID and ManagerStart are the user manager the scan read, when
	// it read one (see Result).
	ManagerPID   int
	ManagerStart uint64
}

// Asker asks logind and polkitd about the member of the uid (§6); the
// pass reads the uid once. The package busask has the production one.
//
// Ask is given a context whose deadline is the rest of the pass's budget on
// CLOCK_BOOTTIME (as a duration from the call); an asker that takes longer
// is answered not checked by the pass whatever it says.
type Asker interface {
	Ask(ctx context.Context, uid uint32) Answer
}

// KindAsker is an Asker that can ask one polkit question for each kind of
// subject instead of each subject (AGENT-LINUX-RUNTIME §11.4 "One polkit
// question for each kind of subject"). The pass says whether that is
// allowed: only when its scan of polkit's rules found no rule that can
// reach the process (point 3). An asker that is not one is asked by Ask.
type KindAsker interface {
	AskKinds(ctx context.Context, uid uint32, byKind bool) Answer
}

// NoBusAsker answers "not checked" with one fixed code, as part C1 did: no
// bus question is made. It stays for builds and tests with no bus.
type NoBusAsker struct{}

// Ask answers not checked.
func (NoBusAsker) Ask(context.Context, uint32) Answer {
	return Answer{Result: ResultNotChecked, NotChecked: []string{CodeNoBus}}
}

// IdentityState says what a read of polkitd's identity found.
type IdentityState int

const (
	// IdentityNoRoute: there is no polkit route (no service unit, no
	// polkitd program, the name neither on the bus nor activatable): there
	// is no polkitd and so no identity, and it is as good as known (§11.4).
	// It is the zero value, what a PolkitStart with no state gives for
	// "unknown".
	IdentityNoRoute IdentityState = iota
	// IdentityKnown: the pid and start time were read.
	IdentityKnown
	// IdentityUnreadable: polkit has a route, or that can't be told, and
	// the identity could not be read. Two such reads are not "the same
	// polkitd": the pass is not checked (chosen; not in the spec).
	IdentityUnreadable
)

// StatePolkit is what a PolkitStart can also be: one that tells a proven "no polkit route"
// from an identity that could not be read.
type StatePolkit interface {
	IdentityState() (pid int, start int64, st IdentityState)
}

// GroupScan is the scan of the groups the member holds (AGENT-LINUX-RUNTIME
// §11.4 "Groups" and §11.5): every process of the member's, its held groups
// against the group database's. The pass runs it after a clear answer and
// before that answer is written.
//
// Scan gives "" when every process holds what the database gives, and
// otherwise the code that says what could not be confirmed, and, when a
// process is the cause, its pid and program in detail (SafeDetail text).
// ctx ends with the pass's budget.
type GroupScan interface {
	Scan(ctx context.Context, uid uint32) (code, detail string)
}

// Manager is the user manager a scan read: its MainPID over the bus, and the
// start time of the process at that pid when it was read.
type Manager struct {
	PID   int
	Start uint64
}

// ManagerScan is a GroupScan that also says which user manager it read. A
// pass whose scan is one writes it into the result for the helper's own scan
// (see Result.ManagerPID).
type ManagerScan interface {
	GroupScan
	ScanManager(ctx context.Context, uid uint32) (code, detail string, m Manager)
}

// NoGroupScan is the pass with no scan wired in: it confirms nothing, so a
// clear answer is held with CodeGroupsUnchecked. It is the default of Config,
// so that no clear answer is given by a pass that was not given a scan.
type NoGroupScan struct{}

// Scan confirms nothing.
func (NoGroupScan) Scan(context.Context, uint32) (string, string) { return CodeGroupsUnchecked, "" }

// SubsetGroupScan is a GroupScan that can also accept the subset rule
// (ProcGroups.ScanSubset; chosen; not in the spec). The pass runs the scan of polkit's rules
// only for a scan that has it, and passes subset true only on None.
type SubsetGroupScan interface {
	GroupScan
	ScanSubsetManager(ctx context.Context, uid uint32, subset bool) (code, detail string, m Manager)
}
