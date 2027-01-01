//go:build linux

package runhelper

// The helper's own scan of the groups the member holds (AGENT-LINUX-RUNTIME
// §11.3 "the held-groups scan", §11.4 "Groups", §11.5): the same scan the
// checker oneshot makes (checker.ProcGroups, one body of code), made by the
// helper at each run start and each proxy opening, after it has accepted the
// checker's result for that request and before the run or proxy goes ahead.
//
// What the scan needs of the helper's unit (the host's PID namespace, no
// ProtectProc=, ProcSubset=, PrivatePIDs= or PrivateUsers=, root's ids and the
// identity maps) is what the unit already has: install's helper unit sets
// none of them (TestRunHelperUnitOptions checks it), and every file the scan
// reads is readable without CAP_SYS_PTRACE, which the unit does not give.

import (
	"context"
	"log/slog"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

// The scan's time is what is left of admincheck.Overall, the 10 s in all that
// §11.3 ("The cost") gives the helper's own part at a run start and a proxy
// opening, the sudo calls and the held-groups scan together, counted from the
// start of the check; the wait for the checker's result (ResultWait) is
// outside it, as §11.3 says. AdminChecker.check puts what is left in the
// context (withScanLeft); with nothing left the answer is checker:budget.
// That is about 10 s less the sudo calls, against the checker's own 20 s, so
// the helper's scan can answer checker:budget where the checker's was clear;
// a retry may clear it (chosen; not in the spec; there is no floor).
// A context that says nothing gives none (fail closed).
type scanLeftKey struct{}

// withScanLeft is ctx saying the scan has d left.
func withScanLeft(ctx context.Context, d time.Duration) context.Context {
	return context.WithValue(ctx, scanLeftKey{}, d)
}

// scanLeft is what ctx says is left for the scan.
func scanLeft(ctx context.Context) time.Duration {
	if d, ok := ctx.Value(scanLeftKey{}).(time.Duration); ok {
		return d
	}
	return 0 // no value: no time, so checker:budget (fail closed)
}

// noManager is the pid the helper's scan is given when it has no user
// manager it may rely on: above every pid (pid_max is at most 1<<22), so no
// process is its child and no "(sd-pam)" is exempt. A no-groups "(sd-pam)" is
// then a process holding other groups than the database gives, never a
// pass (fail closed).
const noManager = 1 << 30

// groupScan is the scan the helper makes: the member's processes against the
// group database, with the user manager's pid from managerPID.
type groupScan func(ctx context.Context, uid uint32, managerPID func(context.Context, uint32) (int, error), managerStart uint64) (code, detail string)

// groupsRoot is the folder the group sources are read under: "" (the
// system's) in production, a test's own where the system's can't be read.
var groupsRoot string

// scanGroups is the production scan of pairing name's helper: the checker's
// own, unchanged, except that the userdb sockets' folder is the helper's view
// of it (ViewUserdb), because the unit hides /run/systemd (§11.4, "Group
// sources"). The folder given by groupsUserdb replaces it in tests.
func scanGroups(name string) groupScan {
	return func(ctx context.Context, uid uint32, managerPID func(context.Context, uint32) (int, error), managerStart uint64) (string, string) {
		userdb := ViewUserdb(name)
		if groupsUserdb != "" {
			userdb = groupsUserdb
		}
		return (&checker.ProcGroups{GroupsRoot: groupsRoot, GroupsUserdb: userdb, ManagerPID: managerPID, ManagerStart: managerStart}).Scan(ctx, uid)
	}
}

// loggedScan is scan that tells the administrator, in the helper's journal,
// when its view of systemd's userdb folder is the reason it refused (not
// there, not root's 0700, or without io.systemd.DynamicUser): the member's
// text cannot say which, and the cause is the unit's. Nothing of the folder's
// content is logged.
func loggedScan(scan groupScan, log *slog.Logger) groupScan {
	return func(ctx context.Context, uid uint32, managerPID func(context.Context, uint32) (int, error), managerStart uint64) (string, string) {
		code, detail := scan(ctx, uid, managerPID, managerStart)
		if code == checker.CodeGroupsSource && checker.UserdbViewDetail(detail) && log != nil {
			log.Warn("the group sources' view of systemd's userdb folder is not as the unit makes it: runs are refused", "detail", detail)
		}
		return code, detail
	}
}

// groupsUserdb replaces the view's folder in tests ("": the view).
var groupsUserdb string

// managerFrom is the ManagerPID of the helper's scan, built from the user
// manager the checker named in the result accepted for this request: its pid
// stands only while the process at that pid still has the start time the
// checker read, and otherwise there is none (a manager that was restarted, or
// a pid another process holds now).
func managerFrom(pid int, start uint64) func(context.Context, uint32) (int, error) {
	return func(context.Context, uint32) (int, error) {
		if pid <= 1 || start == 0 {
			return noManager, nil
		}
		if got, err := checker.ProcStartTime("/proc", pid); err != nil || got != start {
			return noManager, nil
		}
		return pid, nil
	}
}

// A member who signs in between the checker's scan and this one is refused
// once: the new "(sd-pam)" has no manager named in the result, so it is not
// exempt and the scan says groups_differ. A retry clears it (chosen; not in
// the spec).
//
// withGroupScan makes the helper's own scan the last decision on a clear
// result of ext (the checker's, accepted for this request): the result stays
// clear only if the scan is clean too. Otherwise it is not checked with the
// scan's code (checker:groups_differ, groups_proc, groups_db, groups_source or budget),
// and for groups_differ with the process named, and groups_source with the group
// source named (§11.4, "Group sources"), made safe. An admin or
// not-checked result is not touched, and scans nothing (chosen; not in the
// spec: the scan can only turn clear into not checked).
func withGroupScan(ext admincheck.External, member uint32, scan groupScan) admincheck.External {
	return func(ctx context.Context) admincheck.ExternalResult {
		if ctx == nil {
			ctx = context.Background()
		}
		r := ext(ctx)
		pid, start := r.ManagerPID, r.ManagerStart
		r.ManagerPID, r.ManagerStart = 0, 0
		if len(r.Admin) != 0 || len(r.NotChecked) != 0 {
			return r
		}
		left := scanLeft(ctx)
		if left <= 0 {
			// The sudo calls used the helper's 10 s: no time to scan in, and
			// never clear without the scan.
			r.NotChecked = []string{checker.CodeBudget}
			return r
		}
		// The caller's context ends the scan too (its values are kept).
		sctx, cancel := context.WithTimeout(ctx, left)
		defer cancel()
		if se := stageEndOf(ctx); se != nil {
			// The comparison that follows has what is left of this time.
			se.at, _ = sctx.Deadline()
		}
		code, detail := scan(sctx, member, managerFrom(pid, start), start)
		if code == "" && sctx.Err() != nil {
			// A clean answer that came after the time was up is not clean:
			// the scan may have stopped reading (chosen; not in the spec).
			code = checker.CodeBudget
		}
		if code == "" {
			return r
		}
		r.NotChecked = []string{code}
		if code == checker.CodeGroupsDiffer || code == checker.CodeGroupsSource {
			r.Detail = checker.SafeDetail(detail)
		}
		return r
	}
}

// productionExternal is the helper's check in a release build: the checker's
// result, then the helper's own scan, then the comparison of the policy part
// (withPartCompare), then the hold of the policy-check oneshot's half (so a
// process that differs shows its own code, a part that differs shows its own,
// not the hold's, and a clean member whose part matches is still held until
// the list in AGENT-LINUX-RUNTIME §11.4, "Before `external:policycheck` is
// lifted", is done).
func productionExternal(ext admincheck.External, member uint32, scan groupScan, cmp partCompare) admincheck.External {
	chain := holdPolicyCheck(withPartCompare(withGroupScan(ext, member, scan), cmp))
	return func(ctx context.Context) admincheck.ExternalResult {
		if ctx == nil {
			ctx = context.Background()
		}
		ctx, _ = withStageEnd(ctx)
		return chain(ctx)
	}
}
