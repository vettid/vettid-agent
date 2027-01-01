//go:build linux

package runhelper

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

// scanSeen is what a fake scan was given.
type scanSeen struct {
	calls   int
	uid     uint32
	deadl   time.Duration
	manager int
	start   uint64
}

func fakeScan(seen *scanSeen, code, detail string) groupScan {
	return func(ctx context.Context, uid uint32, mp func(context.Context, uint32) (int, error), start uint64) (string, string) {
		seen.calls++
		seen.start = start
		seen.uid = uid
		if d, ok := ctx.Deadline(); ok {
			seen.deadl = time.Until(d)
		}
		seen.manager, _ = mp(ctx, uid)
		return code, detail
	}
}

// fullScan is a context as AdminChecker.check makes it, with all the 10 s left.
func fullScan() context.Context { return withScanLeft(context.Background(), admincheck.Overall) }

// A context that says nothing of the time left gives the scan none: never a
// silent full budget, and never clear without the scan.
func TestNoScanTimeInTheContextIsBudget(t *testing.T) {
	var seen scanSeen
	r := withGroupScan(extOf(admincheck.ExternalResult{}), 1001, fakeScan(&seen, "", ""))(context.Background())
	if seen.calls != 0 || !slices.Equal(r.NotChecked, []string{checker.CodeBudget}) {
		t.Errorf("%d scans, %+v", seen.calls, r)
	}
}

func extOf(r admincheck.ExternalResult) admincheck.External {
	return func(context.Context) admincheck.ExternalResult { return r }
}

// The helper's own scan decides a clear result: a clean scan keeps it, one
// that differs turns it into not checked with groups_differ and the process
// named, made safe, and the other codes of the scan pass through as they are.
func TestHelperScanDecidesAClearResult(t *testing.T) {
	var seen scanSeen
	r := withGroupScan(extOf(admincheck.ExternalResult{Reported: []string{"r"}}), 1001, fakeScan(&seen, "", ""))(fullScan())
	if seen.calls != 1 || seen.uid != 1001 || len(r.NotChecked) != 0 || len(r.Admin) != 0 || !slices.Equal(r.Reported, []string{"r"}) {
		t.Errorf("clean: %+v %+v", seen, r)
	}
	if seen.deadl <= 0 || seen.deadl > admincheck.Overall {
		t.Errorf("the scan's time: %v", seen.deadl)
	}
	seen = scanSeen{}
	r = withGroupScan(extOf(admincheck.ExternalResult{}), 1001, fakeScan(&seen, checker.CodeGroupsDiffer, "pid 7 (a\nb) gid 4"))(fullScan())
	if !slices.Equal(r.NotChecked, []string{checker.CodeGroupsDiffer}) || r.Detail != "pid 7 (a?b) gid 4" || len(r.Admin) != 0 {
		t.Errorf("differs: %+v", r)
	}
	// groups_source names the group source (§11.4, "Group sources"), made safe.
	r = withGroupScan(extOf(admincheck.ExternalResult{}), 1001, fakeScan(&seen, checker.CodeGroupsSource, "sss:/var/lib/sss/mc/gr\np"))(fullScan())
	if !slices.Equal(r.NotChecked, []string{checker.CodeGroupsSource}) || r.Detail != "sss:/var/lib/sss/mc/gr?p" {
		t.Errorf("groups_source: %+v", r)
	}
	// What the checker's scan says for /proc or the budget is not
	// detailed to the member.
	for _, code := range []string{checker.CodeGroupsProc, checker.CodeGroupsDB, checker.CodeBudget} {
		r = withGroupScan(extOf(admincheck.ExternalResult{}), 1001, fakeScan(&seen, code, "pid 7 (x)"))(fullScan())
		if !slices.Equal(r.NotChecked, []string{code}) || r.Detail != "" {
			t.Errorf("%s: %+v", code, r)
		}
	}
	// Through the administrator check's merge the process reaches the
	// outcome the connector gets.
	r = withGroupScan(extOf(admincheck.ExternalResult{}), 1001, fakeScan(&seen, checker.CodeGroupsDiffer, "pid 7 (sleep)"))(fullScan())
	out := admincheck.Merge(AdminResult{Result: AdminClear}, r)
	if out.Result != AdminNotChecked || out.Detail != "pid 7 (sleep)" || !slices.Equal(out.Reasons, []string{checker.CodeGroupsDiffer}) {
		t.Errorf("%+v", out)
	}
}

// An admin or a not-checked result is not touched, and scans nothing.
func TestHelperScanLeavesAdminAndNotCheckedAlone(t *testing.T) {
	for name, in := range map[string]admincheck.ExternalResult{
		"admin":       {Admin: []string{"polkit_grant:x"}},
		"not checked": {NotChecked: []string{checker.CodeBus}, Detail: "d"},
		"timeout":     {NotChecked: []string{checker.CodeTimeout}},
	} {
		var seen scanSeen
		in.ManagerPID, in.ManagerStart = 5, 6
		got := withGroupScan(extOf(in), 1001, fakeScan(&seen, checker.CodeGroupsDiffer, "pid 7 (x)"))(fullScan())
		in.ManagerPID, in.ManagerStart = 0, 0
		if seen.calls != 0 || !slices.Equal(got.Admin, in.Admin) || !slices.Equal(got.NotChecked, in.NotChecked) || got.Detail != in.Detail ||
			got.ManagerPID != 0 || got.ManagerStart != 0 {
			t.Errorf("%s: %d scans, %+v", name, seen.calls, got)
		}
	}
}

// A scan that runs past its time is the budget's end, never a clear result.
func TestHelperScanOverrunIsBudget(t *testing.T) {
	scan := func(ctx context.Context, uid uint32, mp func(context.Context, uint32) (int, error), _ uint64) (string, string) {
		<-ctx.Done()
		return checker.CodeBudget, ""
	}
	got := make(chan admincheck.ExternalResult, 1)
	go func() {
		got <- withGroupScan(extOf(admincheck.ExternalResult{}), 1001, scan)(withScanLeft(context.Background(), 50*time.Millisecond))
	}()
	select {
	case r := <-got:
		if !slices.Equal(r.NotChecked, []string{checker.CodeBudget}) {
			t.Errorf("%+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the scan was given no time limit")
	}
	// The real scan, with a context that has ended, says the same. It reads
	// the group sources under a root of its own (an ordinary user can't read
	// every folder of a stock install).
	root := t.TempDir()
	os.MkdirAll(root+"/etc", 0o755)
	os.WriteFile(root+"/etc/nsswitch.conf", []byte("passwd: files\ngroup: files\n"), 0o644)
	groupsRoot = root
	defer func() { groupsRoot = "" }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// (The view of the userdb folder is judged first, and there is none here.)
	if code, _ := scanGroups("work")(ctx, uint32(os.Getuid()), managerFrom(0, 0), 0); code != checker.CodeBudget && code != checker.CodeGroupsDB && code != checker.CodeGroupsProc && code != checker.CodeGroupsSource {
		t.Errorf("the real scan with no time: %q", code)
	}
}

// The helper's scan reads its own view, never the real folder: with no view
// the answer is groups_source with the view's detail, whatever nsswitch.conf
// says (here the files only) and whatever the real /run/systemd/userdb holds.
func TestHelperScanIsGivenItsViewNotTheRealFolder(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(root+"/etc", 0o755)
	os.WriteFile(root+"/etc/nsswitch.conf", []byte("passwd: files\ngroup: files\n"), 0o644)
	groupsRoot = root
	defer func() { groupsRoot = "" }()
	code, detail := scanGroups("vtnoview")(withScanLeft(context.Background(), time.Second), uint32(os.Getuid()), managerFrom(0, 0), 0)
	if code != checker.CodeGroupsSource || detail != checker.DetailUserdbViewMissing {
		t.Errorf("a helper with no view: %q %q", code, detail)
	}
}

// The result's manager reaches the scan only from a clear result accepted for
// the request; a malformed one is a bad result.
func TestManagerComesOnlyFromAnAcceptedResult(t *testing.T) {
	e := newCenv(t)
	id := "0123456789abcdef0123456789abcdef"
	mk := func(mod func(*checker.Result)) []byte {
		r := checker.Result{ID: id, UID: 1001, Boot: testBoot, Made: bt(), Result: checker.ResultClear, ManagerPID: 812, ManagerStart: 4444}
		if mod != nil {
			mod(&r)
		}
		b, _ := r.Marshal()
		return b
	}
	out, ok := e.client.accept(id, testBoot, mk(nil))
	if !ok || out.ManagerPID != 812 || out.ManagerStart != 4444 || len(out.NotChecked) != 0 {
		t.Errorf("accepted: %+v %v", out, ok)
	}
	// Neither an admin nor a not-checked result may name one: refused whole,
	// and the same results without one are accepted.
	for name, mod := range map[string]func(*checker.Result){
		"admin":       func(r *checker.Result) { r.Result, r.Reasons = checker.ResultAdmin, []string{"polkit_grant:x"} },
		"not checked": func(r *checker.Result) { r.Result, r.NotChecked = checker.ResultNotChecked, []string{checker.CodeBus} },
	} {
		if _, ok := e.client.accept(id, testBoot, mk(mod)); ok {
			t.Errorf("%s with a manager accepted", name)
		}
		none := func(r *checker.Result) { mod(r); r.ManagerPID, r.ManagerStart = 0, 0 }
		if out, ok := e.client.accept(id, testBoot, mk(none)); !ok || out.ManagerPID != 0 || out.ManagerStart != 0 {
			t.Errorf("%s: %+v %v", name, out, ok)
		}
	}
	// Another request's result, another member's, another boot's, and one with
	// half a manager, are refused whole.
	if _, ok := e.client.accept("ffffffffffffffffffffffffffffffff", testBoot, mk(nil)); ok {
		t.Error("another request's result accepted")
	}
	if _, ok := e.client.accept(id, "other-boot", mk(nil)); ok {
		t.Error("another boot's result accepted")
	}
	base := mk(func(r *checker.Result) { r.ManagerPID, r.ManagerStart = 0, 0 })
	half := append(slices.Clone(base[:len(base)-1]), []byte(`,"manager_pid":812}`)...)
	if _, ok := e.client.accept(id, testBoot, half); ok {
		t.Errorf("half a manager accepted: %s", half)
	}
}

// What the helper does with the manager the checker named: the exemption has
// its pid only while the process at that pid still has the start time the
// checker read; otherwise none is exempt, and the scan is not given an error
// (which would be groups_proc) but a pid nothing has.
func TestManagerPIDNeedsTheStartTime(t *testing.T) {
	self := os.Getpid()
	start, err := checker.ProcStartTime("/proc", self)
	if err != nil || start == 0 {
		t.Fatalf("%d %v", start, err)
	}
	ctx := fullScan()
	if pid, err := managerFrom(self, start)(ctx, 1001); err != nil || pid != self {
		t.Errorf("a matching start time: %d %v", pid, err)
	}
	for name, mp := range map[string]func(context.Context, uint32) (int, error){
		"a changed start time": managerFrom(self, start+1),
		"no start time":        managerFrom(self, 0),
		"no pid":               managerFrom(0, start),
		"pid 1":                managerFrom(1, start),
		"a pid that is gone":   managerFrom(1<<22-1, start),
		"nothing named":        managerFrom(0, 0),
	} {
		if pid, err := mp(ctx, 1001); err != nil || pid != noManager {
			t.Errorf("%s: %d %v", name, pid, err)
		}
	}
	// End to end through withGroupScan: the scan is given the pid when the
	// start time matches and none when it does not.
	for name, c := range map[string]struct {
		start uint64
		want  int
	}{"matching": {start, self}, "changed": {start + 1, noManager}} {
		var seen scanSeen
		withGroupScan(extOf(admincheck.ExternalResult{ManagerPID: self, ManagerStart: c.start}), 1001, fakeScan(&seen, "", ""))(ctx)
		if seen.manager != c.want {
			t.Errorf("%s: the scan was given %d, want %d", name, seen.manager, c.want)
		}
		// The scan is given the checker's start too, so the (sd-pam)
		// exemption is bound to it when the scan judges.
		if seen.start != c.start {
			t.Errorf("%s: the scan was given start %d, want %d", name, seen.start, c.start)
		}
	}
	// A result with no manager gives the scan none.
	var seen scanSeen
	withGroupScan(extOf(admincheck.ExternalResult{}), 1001, fakeScan(&seen, "", ""))(ctx)
	if seen.manager != noManager {
		t.Errorf("no manager named: %d", seen.manager)
	}
}

// The production helper's check: the scan is made after the checker's result
// is accepted, the policy hold still comes after it, and a differing process
// shows its own code, not the hold's.
func TestHelperScanComesBeforeThePolicyHold(t *testing.T) {
	var seen scanSeen
	clear := extOf(admincheck.ExternalResult{})
	r := productionExternal(clear, 1001, fakeScan(&seen, "", ""), passPart)(fullScan())
	if !slices.Equal(r.NotChecked, []string{CodePolicyCheck}) || seen.calls != 1 {
		t.Errorf("clean: %+v", r)
	}
	r = productionExternal(clear, 1001, fakeScan(&seen, checker.CodeGroupsDiffer, "pid 7 (x)"), passPart)(fullScan())
	if !slices.Equal(r.NotChecked, []string{checker.CodeGroupsDiffer}) || r.Detail != "pid 7 (x)" {
		t.Errorf("differs: %+v", r)
	}
}

// A scan that answers clean after its time is up is not clean: it may have
// stopped reading.
func TestHelperScanCleanAfterTheDeadlineIsBudget(t *testing.T) {
	scan := func(ctx context.Context, _ uint32, _ func(context.Context, uint32) (int, error), _ uint64) (string, string) {
		<-ctx.Done()
		return "", "" // clean, though late
	}
	r := withGroupScan(extOf(admincheck.ExternalResult{}), 1001, scan)(withScanLeft(context.Background(), 30*time.Millisecond))
	if !slices.Equal(r.NotChecked, []string{checker.CodeBudget}) {
		t.Errorf("%+v", r)
	}
	// A finding made late stays the finding.
	late := func(ctx context.Context, _ uint32, _ func(context.Context, uint32) (int, error), _ uint64) (string, string) {
		<-ctx.Done()
		return checker.CodeGroupsDiffer, "pid 7 (x)"
	}
	r = withGroupScan(extOf(admincheck.ExternalResult{}), 1001, late)(withScanLeft(context.Background(), 30*time.Millisecond))
	if !slices.Equal(r.NotChecked, []string{checker.CodeGroupsDiffer}) {
		t.Errorf("a late finding: %+v", r)
	}
}

// A clear admin.json does not lift the helper's own hold: with the policy
// part clear (the checker's answer is clear too), every request, start or
// check, is still refused with external:policycheck, until the list in
// AGENT-LINUX-RUNTIME §11.4 "Before `external:policycheck` is lifted" is done.
func TestHelperHoldStaysWhileAdminJSONIsClear(t *testing.T) {
	d := strings.Repeat("a", 64)
	clearPart := checker.AdminPart{Made: 1, Result: checker.ResultClear}
	f := checker.AdminFile{V: 1, Made: 1, Result: checker.ResultClear,
		Policy: checker.AdminPolicy{AdminPart: clearPart, D: d, M: d, Subgid: d, Nsswitch: d, GroupSrc: d, Build: "v/c", BootID: "11111111-1111-1111-1111-111111111111", Written: 1,
			Rules: checker.AdminRules{Verdict: checker.RulesNone}, Scan: checker.AdminScan{Verdict: checker.ScanClean}},
		Parts: checker.AdminParts{Groups: clearPart, Kubernetes: clearPart, Pam: clearPart, Snapd: clearPart, Sudo: clearPart}}
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := checker.ParseAdmin(b)
	if err != nil || got.Result != checker.ResultClear || got.Policy.Result != checker.ResultClear {
		t.Fatalf("the file is meant to be clear: %v %+v", err, got)
	}
	clear := extOf(admincheck.ExternalResult{})
	for name, ctx := range map[string]context.Context{"start": withKind(fullScan(), askStart), "check": withKind(fullScan(), askCheck)} {
		var seen scanSeen
		r := productionExternal(clear, 1001, fakeScan(&seen, "", ""), passPart)(ctx)
		if !slices.Equal(r.NotChecked, []string{CodePolicyCheck}) || len(r.Admin) != 0 || seen.calls != 1 {
			t.Errorf("%s: %+v", name, r)
		}
	}
}
