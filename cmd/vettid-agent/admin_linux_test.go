//go:build linux

package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/mcp"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// adminGen numbers the messages the tests make, in the order they are made,
// as the helper numbers its checks.
var adminGen atomic.Uint64

func adminMsg(result string, reasons ...string) runhelper.Message {
	return runhelper.Message{Type: runhelper.TypeAdmin, Gen: adminGen.Add(1), Result: result, Reasons: reasons}
}

func adminMsgGen(gen uint64, result string, reasons ...string) runhelper.Message {
	return runhelper.Message{Type: runhelper.TypeAdmin, Gen: gen, Result: result, Reasons: reasons}
}

func newAdminRuns() *linuxRuns {
	return newLinuxRuns("work", channel.ServiceConfig{}, newAccountsState("work", nil), nopLog{})
}

// The helper's newest result applies to every tool until a later check is
// clear (AGENT-LINUX-RUNTIME §11.3): admin refuses, clear lifts it, and a
// result that could not be completed changes neither.
func TestAdminResultAppliesUntilClear(t *testing.T) {
	lr := newAdminRuns()
	if err := lr.gate(); err != nil || lr.memberAdmin.Load() {
		t.Fatalf("at the start: %v", err)
	}
	lr.applyAdmin(adminMsg(runhelper.AdminAdmin, "group:docker"))
	if !lr.memberAdmin.Load() {
		t.Error("the channel's flag is not set: new connections would not be refused")
	}
	if err := lr.gate(); err == nil || err.Error() != mcp.TextMemberIsAdmin {
		t.Errorf("gate: %v", err)
	}
	// A check that could not be completed does not lift it, or add to it.
	lr.applyAdmin(adminMsg(runhelper.AdminNotChecked, "timeout"))
	if !lr.memberAdmin.Load() {
		t.Error("not_checked lifted the refusal")
	}
	lr.applyAdmin(adminMsg(runhelper.AdminClear))
	if lr.memberAdmin.Load() {
		t.Error("clear did not lift it")
	}
	if err := lr.gate(); err != nil {
		t.Errorf("after clear: %v", err)
	}
}

func TestServiceAccountReasonsRefuseRunsNotTheMember(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdmin(adminMsg(runhelper.AdminAdmin, "svc_group", "svc_sudo_rule"))
	if lr.memberAdmin.Load() {
		t.Error("the member was made an administrator by the service's accounts")
	}
	if err := lr.gate(); err == nil || err.Error() != textServiceAdmin {
		t.Errorf("gate: %v", err)
	}
	// The member's and the service's together: the member's flag too.
	lr.applyAdmin(adminMsg(runhelper.AdminAdmin, "group:docker", "svc_group"))
	if !lr.memberAdmin.Load() {
		t.Error("the member's reason was not applied")
	}
	if err := lr.gate(); err == nil || err.Error() != mcp.TextMemberIsAdmin {
		t.Errorf("gate: %v", err)
	}
	lr.applyAdmin(adminMsg(runhelper.AdminClear))
	if err := lr.gate(); err != nil {
		t.Errorf("after clear: %v", err)
	}
}

// After a check that could not be completed, runs and proxies are refused
// without a check for a minute, and the text says to try again.
func TestNotCheckedRefusesForAMinute(t *testing.T) {
	lr := newAdminRuns()
	at := time.Unix(5_000_000, 0)
	lr.now = func() time.Time { return at }
	lr.applyAdmin(adminMsg(runhelper.AdminNotChecked, "timeout"))
	reached := false
	lr.connect = func(context.Context, string) (*runhelper.Client, error) { reached = true; return nil, errors.New("x") }
	lr.resolve = func(string, string) (string, error) { return "", errors.New("x") }
	for _, d := range []time.Duration{0, 30 * time.Second, 59 * time.Second} {
		at = time.Unix(5_000_000, 0).Add(d)
		o := lr.startRun(context.Background(), &fakeHolder{}, runRequest{Argv0: "/usr/bin/true"})
		if o.Err == nil || o.Err.Error() != textAdminNotChecked || reached {
			t.Errorf("after %s: %v (reached %v)", d, o.Err, reached)
		}
		if lr.checkAdmin(context.Background()) == nil || reached {
			t.Errorf("a proxy after %s was not refused", d)
		}
	}
	// After the minute the run goes on (to the program, here).
	at = time.Unix(5_000_000, 0).Add(61 * time.Second)
	if o := lr.startRun(context.Background(), &fakeHolder{}, runRequest{Argv0: "/usr/bin/true"}); o.Err == nil || !strings.Contains(o.Err.Error(), "the program") {
		t.Errorf("after the minute: %v", o.Err)
	}
}

// A run is refused before anything is resolved, sealed or sent while the
// member is an administrator.
func TestRunsRefusedWhileTheMemberIsAdmin(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdmin(adminMsg(runhelper.AdminAdmin, "empty_password:member"))
	called := ""
	lr.resolve = func(string, string) (string, error) { called += "resolve "; return "", errors.New("x") }
	lr.prepare = func(string) (*runs.Program, error) { called += "prepare "; return nil, errors.New("x") }
	lr.connect = func(context.Context, string) (*runhelper.Client, error) {
		called += "connect "
		return nil, errors.New("x")
	}
	h := &fakeHolder{}
	o := lr.startRun(context.Background(), h, runRequest{Argv0: "/usr/bin/true"})
	if o.Err == nil || o.Err.Error() != mcp.TextMemberIsAdmin || called != "" || h.held != 0 {
		t.Errorf("%v (reached %q)", o.Err, called)
	}
	if err := lr.checkAdmin(context.Background()); err == nil || err.Error() != mcp.TextMemberIsAdmin || called != "" {
		t.Errorf("a proxy: %v (reached %q)", err, called)
	}
}

// The service's flag is the listener's: the same Bool.
func TestMemberAdminFlagIsTheListenersToo(t *testing.T) {
	lr := newAdminRuns()
	var flag *atomic.Bool = lr.memberAdmin
	lr.applyAdmin(adminMsg(runhelper.AdminAdmin, "uid_zero"))
	if !flag.Load() {
		t.Error("not shared")
	}
}

func TestHelperCodesHaveTexts(t *testing.T) {
	for _, c := range []string{runhelper.CodeMemberIsAdmin, runhelper.CodeServiceAdmin} {
		if textHelperCodes[c] == "" {
			t.Errorf("no text for %s", c)
		}
	}
}

// A result that could not be completed keeps the member's flag and starts
// the minute's wait, and its service reasons are kept; a result that is
// admin only through the service accounts (the member's part complete and
// clear) lifts the member's flag.
func TestMembersNotCheckedPartIsKept(t *testing.T) {
	lr := newAdminRuns()
	at := time.Unix(7_000_000, 0)
	lr.now = func() time.Time { return at }
	lr.applyAdmin(adminMsg(runhelper.AdminAdmin, "group:docker"))
	lr.applyAdmin(adminMsg(runhelper.AdminNotChecked, "unreadable:pam", "svc_group:docker"))
	if !lr.memberAdmin.Load() {
		t.Error("a result that could not be completed lifted the member's refusal")
	}
	lr.mu.Lock()
	svc, nc := lr.svcAdmin, lr.notCheckedAt
	lr.mu.Unlock()
	if len(svc) != 1 || svc[0] != "svc_group:docker" || !nc.Equal(at) {
		t.Errorf("service reasons %v, not checked at %v", svc, nc)
	}
	lr.applyAdmin(adminMsg(runhelper.AdminAdmin, "svc_group:docker"))
	if lr.memberAdmin.Load() {
		t.Error("a complete result with the member clear did not lift the flag")
	}
	lr.mu.Lock()
	nc = lr.notCheckedAt
	lr.mu.Unlock()
	if !nc.IsZero() {
		t.Error("a complete answer left the wait")
	}
	// Without the member's part complete, the wait starts again.
	lr.applyAdmin(adminMsg(runhelper.AdminNotChecked, "unreadable:pam"))
	if err := lr.gate(); err == nil {
		t.Error("no wait after a not checked result")
	}
}

// An answer that says admin ends the member's open sessions at once; one
// that is only about the service's accounts does not.
func TestAdminAnswerEndsOpenSessions(t *testing.T) {
	lr := newAdminRuns()
	n := 0
	lr.onAdmin = func() { n++ }
	lr.applyAdmin(adminMsg(runhelper.AdminAdmin, "svc_group"))
	lr.applyAdmin(adminMsg(runhelper.AdminNotChecked, "timeout"))
	lr.applyAdmin(adminMsg(runhelper.AdminClear))
	if n != 0 {
		t.Errorf("sessions ended %d times", n)
	}
	lr.applyAdmin(adminMsg(runhelper.AdminAdmin, "sudo_nopasswd"))
	if n != 1 {
		t.Errorf("sessions ended %d times, want 1", n)
	}
}

func TestEndMCPEndsTheSession(t *testing.T) {
	h := &serviceHost{}
	ended := 0
	h.endMCP() // none: nothing happens
	h.mcpActive, h.mcpEnd = true, func() { ended++ }
	h.endMCP()
	if ended != 1 {
		t.Errorf("ended %d times", ended)
	}
}

// Until the first answer since the start the member's connections wait:
// any answer closes the signal, and a service with its accounts refused
// has no helper to ask, so the signal stays open (fail closed).
func TestFirstAnswerClosesTheSignal(t *testing.T) {
	lr := newAdminRuns()
	select {
	case <-lr.checked:
		t.Fatal("closed before an answer")
	default:
	}
	// A first answer that could not be completed leaves the member's
	// connections held: the flag is not known.
	lr.applyAdmin(adminMsg(runhelper.AdminNotChecked, "timeout"))
	select {
	case <-lr.checked:
		t.Fatal("closed by an answer that could not be completed")
	default:
	}
	lr.applyAdmin(adminMsg(runhelper.AdminClear))
	select {
	case <-lr.checked:
	default:
		t.Error("not closed by a complete answer")
	}
	lr2 := newLinuxRuns("work", channel.ServiceConfig{}, newAccountsState("work", errors.New("not apart")), nopLog{})
	lr2.startupCheck(context.Background())
	select {
	case <-lr2.checked:
		t.Error("a service whose accounts are refused admitted the member's tools with no check")
	default:
	}
	// With a helper that can't be reached the check is tried again until
	// the service stops, and the signal stays open.
	lr3 := newAdminRuns()
	old := startupRetry
	startupRetry = 10 * time.Millisecond
	defer func() { startupRetry = old }()
	tries := 0
	lr3.connect = func(context.Context, string) (*runhelper.Client, error) { tries++; return nil, errors.New("no helper") }
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	lr3.startupCheck(ctx)
	select {
	case <-lr3.checked:
		t.Error("closed with no answer")
	default:
	}
	if tries < 2 {
		t.Errorf("tried %d times", tries)
	}
}

// A session is claimed only if the helper's newest result, read again then,
// does not make the member an administrator: a result that came after the
// channel admitted the connection is not missed.
func TestSessionIsRefusedWhenTheFlagCameAfterAdmission(t *testing.T) {
	var admin atomic.Bool
	h := &serviceHost{MemberAdmin: admin.Load}
	for _, set := range []bool{true, false} {
		admin.Store(set)
		var refused error
		accepted := false
		c := &hostConn{op: channel.OpMCP,
			accept: func() error { accepted = true; return errors.New("stop here") },
			refuse: func(err error) error { refused = err; return nil },
			close:  func() error { return nil },
		}
		h.handle(context.Background(), c)
		switch {
		case set && (!errors.Is(refused, channel.ErrMemberIsAdmin) || accepted):
			t.Errorf("flag set: refused %v, accepted %v", refused, accepted)
		case !set && (refused != nil || !accepted):
			t.Errorf("flag clear: refused %v, accepted %v", refused, accepted)
		}
	}
}

// A result that makes the member an administrator between the first read and
// the claim is seen by the read after the claim: the connection is refused
// and the stub's place is given back.
func TestSessionIsRefusedWhenTheFlagCameDuringTheClaim(t *testing.T) {
	reads := 0
	h := &serviceHost{MemberAdmin: func() bool { reads++; return reads > 1 }}
	var refused error
	accepted := false
	c := &hostConn{op: channel.OpMCP,
		accept: func() error { accepted = true; return errors.New("stop here") },
		refuse: func(err error) error { refused = err; return nil },
		close:  func() error { return nil },
	}
	h.handle(context.Background(), c)
	if !errors.Is(refused, channel.ErrMemberIsAdmin) || accepted || reads != 2 {
		t.Errorf("refused %v, accepted %v, reads %d", refused, accepted, reads)
	}
	if h.mcpActive {
		t.Error("the stub's place was not given back")
	}
}

// While the build has no policy checker the refusal says so (a minute's
// wait does not change it); any other not-checked result says to try again.
func TestNotCheckedTextWhenThereIsNoChecker(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdmin(adminMsg(runhelper.AdminNotChecked, "external:polkit"))
	if err := lr.gate(); err == nil || err.Error() != textAdminNotAvailable {
		t.Errorf("%v", err)
	}
	lr.applyAdmin(adminMsg(runhelper.AdminNotChecked, "timeout"))
	if err := lr.gate(); err == nil || err.Error() != textAdminNotChecked {
		t.Errorf("%v", err)
	}
	lr.applyAdmin(adminMsg(runhelper.AdminNotChecked, "external:polkit"))
	lr.applyAdmin(adminMsg(runhelper.AdminClear))
	if err := lr.gate(); err != nil {
		t.Errorf("%v", err)
	}
}

// The checker's own failures say what happened and start no minute's wait,
// so one timeout does not refuse every run for a minute; "checker:no_bus"
// (the build has no bus question yet) says the check is not available.
func TestCheckerFailuresTextAndNoWait(t *testing.T) {
	for code, want := range checkerTexts {
		lr := newAdminRuns()
		lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, code))
		if err := lr.gate(); err != nil {
			t.Errorf("%s: the gate refused without a check: %v", code, err)
		}
		lr.mu.Lock()
		got := lr.notCheckedText()
		lr.mu.Unlock()
		if got != want {
			t.Errorf("%s: %q", code, got)
		}
	}
	// Every other checker code says "try again" with no minute, or the
	// administrator for what only one can fix.
	for code, want := range map[string]string{
		checker.CodeNoClock: textCheckerTryAgain, checker.CodeSettling: textCheckerTryAgain, checker.CodeChanged: textCheckerTryAgain,
		checker.CodeSlow + "etc.rules.d": textCheckerTryAgain, checker.CodeNoDigest + "etc.rules.d": textCheckerNoDigest,
		checker.CodeNoRecord: textCheckerNoDigest, checker.CodeNoMember: textCheckerNoMember,
	} {
		lr := newAdminRuns()
		lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, code))
		lr.mu.Lock()
		got := lr.notCheckedText()
		lr.mu.Unlock()
		if got != want || strings.Contains(got, "in a minute") {
			t.Errorf("%s: %q", code, got)
		}
		if err := lr.gate(); err != nil {
			t.Errorf("%s: the gate waited: %v", code, err)
		}
	}
	lr := newAdminRuns()
	lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, checker.CodeNoBus))
	if err := lr.gate(); err == nil || err.Error() != textAdminNotAvailable {
		t.Errorf("%v", err)
	}
	// polkit_identity is a checker failure like the others: try again
	lr = newAdminRuns()
	lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, checker.CodePolkitIdentity))
	lr.mu.Lock()
	got := lr.notCheckedText()
	lr.mu.Unlock()
	if got != textCheckerTryAgain {
		t.Errorf("%q", got)
	}
	// The holds of this build, until the groups scan and the policy-check
	// oneshot land, say the check is not available.
	for _, code := range []string{checker.CodeGroupsUnchecked, "external:policycheck", "external:polkit"} {
		lr = newAdminRuns()
		lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, code))
		if err := lr.gate(); err == nil || err.Error() != textAdminNotAvailable {
			t.Errorf("%s: %v", code, err)
		}
	}
	// The codes of the run helper's comparison of the policy part are holds
	// of this build too while external:policycheck stands: the text says
	// the check is not available.
	for _, code := range []string{runhelper.CodePartMissing, runhelper.CodePartUnread, runhelper.CodePartNotChecked,
		runhelper.CodePartPending, runhelper.CodePartBuild, runhelper.CodePartSubgidNotChecked, runhelper.CodePartSubgidOverlap,
		runhelper.CodePartSubgidUndecided, runhelper.CodePartGroupSources, runhelper.CodePartView} {
		lr = newAdminRuns()
		lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, code))
		if err := lr.gate(); err == nil || err.Error() != textAdminNotAvailable {
			t.Errorf("%s: %v", code, err)
		}
	}
	// A checker failure mixed with another reason waits like any other.
	lr = newAdminRuns()
	lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, "checker:timeout", "timeout"))
	if err := lr.gate(); err == nil || err.Error() != textAdminNotChecked {
		t.Errorf("%v", err)
	}
	// Three timeouts name the elevated status; a later result clears it.
	lr = newAdminRuns()
	lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, checker.CodeTimeouts))
	lr.mu.Lock()
	text := lr.notCheckedText()
	lr.mu.Unlock()
	if !strings.Contains(text, "status") {
		t.Errorf("%q", text)
	}
	lr.applyAdmin(adminMsgGen(2, runhelper.AdminClear))
	lr.mu.Lock()
	text = lr.notCheckedText()
	lr.mu.Unlock()
	if text != textAdminNotChecked {
		t.Errorf("%q", text)
	}
}

// Results are ordered by the helper's count of its checks, not by a time
// stamp: an admin answer is never dropped, a clear lifts an admin only when
// it is later than it, and one whose order is not clear leaves it.
func TestResultsAreOrderedByTheHelpersGeneration(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdmin(adminMsgGen(5, runhelper.AdminAdmin, "group:docker"))
	for _, gen := range []uint64{3, 5, 0} {
		lr.applyAdmin(adminMsgGen(gen, runhelper.AdminClear))
		if !lr.memberAdmin.Load() {
			t.Errorf("a clear numbered %d lifted an admin numbered 5", gen)
		}
	}
	lr.applyAdmin(adminMsgGen(6, runhelper.AdminClear))
	if lr.memberAdmin.Load() {
		t.Error("a later clear did not lift it")
	}
	// A late admin answer is applied, though an earlier check than the clear.
	lr.applyAdmin(adminMsgGen(4, runhelper.AdminAdmin, "group:docker"))
	if !lr.memberAdmin.Load() {
		t.Error("an admin answer was dropped")
	}
	// An older admin that is only the service's does not lift a newer
	// member's.
	lr.applyAdmin(adminMsgGen(9, runhelper.AdminAdmin, "group:docker"))
	lr.applyAdmin(adminMsgGen(8, runhelper.AdminAdmin, "svc_group"))
	if !lr.memberAdmin.Load() {
		t.Error("an older service-only admin lifted the member's")
	}
	if err := lr.gate(); err == nil || err.Error() != mcp.TextMemberIsAdmin {
		t.Errorf("gate: %v", err)
	}
	lr.applyAdmin(adminMsgGen(10, runhelper.AdminClear))
	if lr.memberAdmin.Load() || lr.gate() != nil {
		t.Errorf("a later clear: %v", lr.gate())
	}
}

// The helper's numbers start again with each connection to it: a later
// connection's answers are later, and an answer is ordered by the
// connection it came on, not the one in use when it is applied.
func TestGenerationsStartAgainWithANewConnection(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdminFrom(adminMsgGen(50, runhelper.AdminAdmin, "group:docker"), 1)
	lr.applyAdminFrom(adminMsgGen(1, runhelper.AdminClear), 2)
	if lr.memberAdmin.Load() {
		t.Error("a clear on a later connection did not lift it")
	}
	// The helper started again: its new admin is numbered 1, and a clear
	// numbered 57 from the connection before, applied late, is older.
	lr.applyAdminFrom(adminMsgGen(1, runhelper.AdminAdmin, "group:docker"), 3)
	lr.applyAdminFrom(adminMsgGen(57, runhelper.AdminClear), 2)
	if !lr.memberAdmin.Load() {
		t.Error("a late clear from an earlier connection lifted a later admin")
	}
	// applyAdmin takes the epoch of the connection in use.
	lr.mu.Lock()
	lr.clientEpoch = 3
	lr.mu.Unlock()
	lr.applyAdmin(adminMsgGen(2, runhelper.AdminClear))
	if lr.memberAdmin.Load() {
		t.Error("a later clear on the connection in use did not lift it")
	}
}

// checkAdmin refuses whenever its own answer is not clear, and when a clear
// is not the latest word.
func TestCheckAdminRefusesWhenItsAnswerIsNotClear(t *testing.T) {
	for name, c := range map[string]struct {
		pre  []runhelper.Message
		ans  runhelper.Message
		want bool // refused
	}{
		"clear":                             {nil, adminMsgGen(1, runhelper.AdminClear), false},
		"admin":                             {nil, adminMsgGen(1, runhelper.AdminAdmin, "group:docker"), true},
		"admin, no reasons":                 {nil, adminMsgGen(1, runhelper.AdminAdmin), true},
		"service-only admin":                {nil, adminMsgGen(1, runhelper.AdminAdmin, "svc_group"), true},
		"not checked":                       {nil, adminMsgGen(1, runhelper.AdminNotChecked, "timeout"), true},
		"a clear after a newer not-checked": {[]runhelper.Message{adminMsgGen(9, runhelper.AdminNotChecked, "timeout")}, adminMsgGen(3, runhelper.AdminClear), true},
		"a clear after a newer admin":       {[]runhelper.Message{adminMsgGen(9, runhelper.AdminAdmin, "group:docker")}, adminMsgGen(3, runhelper.AdminClear), true},
	} {
		lr := newAdminRuns()
		for _, m := range c.pre {
			lr.applyAdmin(m)
		}
		lr.applyAdmin(c.ans)
		err := lr.refuseAfter(c.ans, lr.clientEpoch)
		if (err != nil) != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An admin result with no reason is the member's: the flag is set.
func TestAdminWithNoReasonsSetsTheFlag(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdmin(adminMsg(runhelper.AdminAdmin))
	if !lr.memberAdmin.Load() {
		t.Error("an admin result with no reason stored false")
	}
}

// The first check is asked again until an answer that was complete has
// come: one that could not be completed leaves the member's connections
// held, and the next try is made after the retry time.
func TestStartupCheckAsksAgainOnNotChecked(t *testing.T) {
	old := startupRetry
	startupRetry = 5 * time.Millisecond
	defer func() { startupRetry = old }()
	lr := newAdminRuns()
	calls := 0
	lr.ask = func(context.Context) (runhelper.Message, error) {
		calls++
		m := adminMsg(runhelper.AdminNotChecked, "timeout")
		if calls == 3 {
			m = adminMsg(runhelper.AdminClear)
		}
		lr.applyAdmin(m)
		return m, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	lr.startupCheck(ctx)
	if calls != 3 {
		t.Errorf("asked %d times, want 3", calls)
	}
	select {
	case <-lr.checked:
	default:
		t.Error("the signal is still open")
	}
}

// Each connection made to the helper is a new epoch for its numbers.
func TestEachConnectionIsANewEpoch(t *testing.T) {
	lr := newAdminRuns()
	lr.limit = func(string) bool { return false }
	lr.connect = func(context.Context, string) (*runhelper.Client, error) { return &runhelper.Client{}, nil }
	if _, err := lr.helper(context.Background()); err != nil {
		t.Fatal(err)
	}
	lr.applyAdmin(adminMsgGen(50, runhelper.AdminAdmin, "group:docker"))
	lr.mu.Lock()
	lr.client = nil // the connection ended
	lr.mu.Unlock()
	if _, err := lr.helper(context.Background()); err != nil {
		t.Fatal(err)
	}
	lr.applyAdmin(adminMsgGen(1, runhelper.AdminClear))
	if lr.memberAdmin.Load() {
		t.Error("a clear on the next connection did not lift an admin of the one before")
	}
	// A connection that fails is not an epoch.
	lr.connect = func(context.Context, string) (*runhelper.Client, error) { return nil, errors.New("no") }
	lr.mu.Lock()
	lr.client = nil
	before := lr.epoch
	lr.mu.Unlock()
	_, _ = lr.helper(context.Background())
	lr.mu.Lock()
	after := lr.epoch
	lr.mu.Unlock()
	if after != before {
		t.Errorf("a failed connection counted: %d -> %d", before, after)
	}
}

// An older admin answer is never dropped: one that is the member's sets the
// flag though a newer one was only the service's.
func TestAnOlderMemberAdminIsNotDropped(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdminFrom(adminMsgGen(9, runhelper.AdminAdmin, "svc_group"), 1)
	if lr.memberAdmin.Load() {
		t.Fatal("a service-only admin set the member's flag")
	}
	lr.applyAdminFrom(adminMsgGen(8, runhelper.AdminAdmin, "group:docker"), 1)
	if !lr.memberAdmin.Load() {
		t.Error("an older member admin was dropped")
	}
}

// A clear with no number is never later, even on a later connection.
func TestAnUnnumberedClearIsNeverLater(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdminFrom(adminMsgGen(5, runhelper.AdminAdmin, "group:docker"), 1)
	lr.applyAdminFrom(adminMsgGen(0, runhelper.AdminClear), 2)
	if !lr.memberAdmin.Load() {
		t.Error("an unnumbered clear lifted an admin")
	}
}

// A run's `admin` is ordered by the connection the run came on: a late
// clear from an earlier connection does not lift an admin of a later one.
func TestARunsAdminIsOrderedByItsConnection(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdminFrom(adminMsgGen(1, runhelper.AdminAdmin, "group:docker"), 3)
	lr.mu.Lock()
	lr.clientEpoch = 3
	lr.mu.Unlock()
	clean := true
	s := &scriptedRun{msgs: []runhelper.Message{
		adminMsgGen(57, runhelper.AdminClear),
		{Type: runhelper.TypeEnded, Clean: &clean},
	}}
	o := runOutcome{epoch: 2}
	lr.converse(context.Background(), s, "/var/lib/vettid-agent-run/work/1-abc", time.Second, &o)
	if !lr.memberAdmin.Load() {
		t.Error("a run's late clear from an earlier connection lifted a later admin")
	}
}

// An older clear does not wipe a newer answer that could not be completed
// (its wait, its service reasons), and an older not-checked answer does not
// start a wait the newer clear has ended.
func TestOlderAnswersDoNotOverwriteNewerNotChecked(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdmin(adminMsgGen(5, runhelper.AdminNotChecked, "timeout", "svc_group"))
	lr.applyAdmin(adminMsgGen(2, runhelper.AdminClear))
	lr.mu.Lock()
	kept := !lr.notCheckedAt.IsZero() && len(lr.svcAdmin) == 1
	lr.mu.Unlock()
	if !kept {
		t.Error("an older clear wiped a newer not-checked answer")
	}
	if err := lr.gate(); err == nil {
		t.Error("the gate opened on an older clear")
	}
	// An older admin merges into the newer not-checked state.
	lr.applyAdmin(adminMsgGen(3, runhelper.AdminAdmin, "svc_sudo_rule"))
	lr.mu.Lock()
	merged := !lr.notCheckedAt.IsZero() && len(lr.svcAdmin) == 2
	lr.mu.Unlock()
	if !merged {
		t.Errorf("svc reasons %v", lr.svcAdmin)
	}
	// A newer clear lifts it; then an older not-checked changes nothing.
	lr = newAdminRuns()
	lr.applyAdmin(adminMsgGen(7, runhelper.AdminClear))
	lr.applyAdmin(adminMsgGen(4, runhelper.AdminNotChecked, "timeout", "svc_group"))
	lr.mu.Lock()
	idle := lr.notCheckedAt.IsZero() && len(lr.svcAdmin) == 0
	lr.mu.Unlock()
	if !idle {
		t.Error("an older not-checked answer started a wait after a newer clear")
	}
}

type checkScript struct {
	next func() runhelper.Message
}

func (c checkScript) Next(context.Context) (runhelper.Message, error) { return c.next(), nil }
func (checkScript) Done()                                             {}

// askHelper orders the answer by the connection its `check` was sent on,
// not the one in use when the answer arrives.
func TestAskHelperOrdersByItsOwnConnection(t *testing.T) {
	lr := newAdminRuns()
	lr.limit = func(string) bool { return false }
	lr.connect = func(context.Context, string) (*runhelper.Client, error) { return &runhelper.Client{}, nil }
	lr.startCheck = func(*runhelper.Client) (checkConv, error) {
		return checkScript{next: func() runhelper.Message {
			// While the answer is on its way the connection is replaced and
			// the new one reports an admin.
			lr.mu.Lock()
			lr.clientEpoch = 2
			lr.mu.Unlock()
			lr.applyAdminFrom(adminMsgGen(1, runhelper.AdminAdmin, "group:docker"), 2)
			return adminMsgGen(9, runhelper.AdminClear)
		}}, nil
	}
	if _, err := lr.askHelper(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !lr.memberAdmin.Load() {
		t.Error("a late clear of an earlier connection lifted a later admin")
	}
}

// An older admin answer adds its service reasons to the newer one's.
func TestAnOlderAdminsServiceReasonsAreMerged(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdmin(adminMsgGen(9, runhelper.AdminAdmin, "svc_group"))
	lr.applyAdmin(adminMsgGen(8, runhelper.AdminAdmin, "svc_sudo_rule", "svc_group"))
	lr.mu.Lock()
	got := slices.Clone(lr.svcAdmin)
	lr.mu.Unlock()
	slices.Sort(got)
	if !slices.Equal(got, []string{"svc_group", "svc_sudo_rule"}) {
		t.Errorf("%v", got)
	}
	if err := lr.gate(); err == nil {
		t.Error("the gate opened")
	}
}

// checkAdmin's own clear opens nothing when a newer answer could not be
// completed, also once that answer's wait has passed.
func TestCheckAdminNeedsItsClearToBeTheNewest(t *testing.T) {
	lr := newAdminRuns()
	at := time.Now()
	lr.now = func() time.Time { return at }
	lr.applyAdminFrom(adminMsgGen(9, runhelper.AdminNotChecked, "timeout"), 1)
	at = at.Add(2 * time.Minute) // past the not-checked wait
	clear := adminMsgGen(3, runhelper.AdminClear)
	lr.applyAdminFrom(clear, 1)
	if err := lr.refuseAfter(clear, 1); err == nil {
		t.Error("a clear older than a not-checked answer was taken")
	}
	newest := adminMsgGen(10, runhelper.AdminClear)
	lr.applyAdminFrom(newest, 1)
	if err := lr.refuseAfter(newest, 1); err != nil {
		t.Errorf("the newest clear: %v", err)
	}
}

// A clear older than the newest not-checked answer, with no admin to lift,
// is no verdict: the member's connections stay held.
func TestAStaleClearDoesNotOpenTheLatch(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdmin(adminMsgGen(5, runhelper.AdminNotChecked, "timeout"))
	lr.applyAdmin(adminMsgGen(2, runhelper.AdminClear))
	select {
	case <-lr.checked:
		t.Fatal("an older clear opened the latch")
	case <-time.After(50 * time.Millisecond):
	}
	if lr.verdict {
		t.Error("an older clear made a verdict")
	}
	lr.applyAdmin(adminMsgGen(6, runhelper.AdminClear))
	select {
	case <-lr.checked:
	case <-time.After(5 * time.Second):
		t.Fatal("a newer clear did not open the latch")
	}
}

// A clear older than a not-checked answer lifts no admin, though it is newer
// than the admin.
func TestAStaleClearLiftsNoAdmin(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdminFrom(adminMsgGen(1, runhelper.AdminAdmin, "group:docker"), 1)
	lr.applyAdminFrom(adminMsgGen(5, runhelper.AdminNotChecked, "timeout"), 1)
	lr.applyAdminFrom(adminMsgGen(3, runhelper.AdminClear), 1)
	if !lr.memberAdmin.Load() {
		t.Error("a clear older than a not-checked answer lifted the admin")
	}
	lr.applyAdminFrom(adminMsgGen(6, runhelper.AdminClear), 1)
	if lr.memberAdmin.Load() {
		t.Error("the newest clear did not lift it")
	}
}

// An admin answer with only service reasons has a clear member part: older
// than an answer already applied, it sets no verdict and opens no latch,
// and it clears no admin of the member; its reasons are still added.
func TestAStaleServiceOnlyAdminChangesNothingOfTheMembers(t *testing.T) {
	lr := newAdminRuns()
	lr.applyAdmin(adminMsgGen(5, runhelper.AdminNotChecked, "timeout"))
	lr.applyAdmin(adminMsgGen(2, runhelper.AdminAdmin, "svc_group"))
	select {
	case <-lr.checked:
		t.Fatal("a stale service-only admin opened the latch")
	case <-time.After(50 * time.Millisecond):
	}
	if lr.verdict {
		t.Error("a stale service-only admin made a verdict")
	}
	lr.mu.Lock()
	kept := slices.Equal(lr.svcAdmin, []string{"svc_group"})
	lr.mu.Unlock()
	if !kept {
		t.Errorf("its reasons were not added: %v", lr.svcAdmin)
	}

	lr = newAdminRuns()
	lr.applyAdmin(adminMsgGen(1, runhelper.AdminAdmin, "group:docker"))
	lr.applyAdmin(adminMsgGen(5, runhelper.AdminNotChecked, "timeout"))
	lr.applyAdmin(adminMsgGen(3, runhelper.AdminAdmin, "svc_x"))
	if !lr.memberAdmin.Load() {
		t.Error("a stale service-only admin cleared the member's admin")
	}
}

// The hidden-path check's refusals (AGENT-LINUX-CHECKER §8) start no
// minute's wait: a path that showed through says to try again (the next
// helper is fresh), a new socket that would be hidden names the elevated
// upgrade, and a run ended for it says so.
func TestHiddenPathRefusalsTextAndNoWait(t *testing.T) {
	for code, want := range map[string]string{
		runhelper.HiddenShown:   "Try again; if it keeps happening after an interrupted install, have an administrator run `vettid-agent install --upgrade`",
		runhelper.HiddenNewSock: "vettid-agent install --upgrade",
		runhelper.HiddenFile:    "vettid-agent install --upgrade",
		runhelper.HiddenNoFile:  "vettid-agent install --upgrade",
		runhelper.HiddenWatch:   "Try again.",
		runhelper.HiddenBudget:  "Try again.",
		runhelper.HiddenNodes:   "Tell your administrator.",
	} {
		lr := newAdminRuns()
		lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, code))
		if err := lr.gate(); err != nil {
			t.Errorf("%s: the gate waited: %v", code, err)
		}
		lr.mu.Lock()
		got := lr.notCheckedText()
		lr.mu.Unlock()
		if !strings.Contains(got, want) || strings.Contains(got, "in a minute") {
			t.Errorf("%s: %q", code, got)
		}
	}
	// A hidden path's reason among the checker's, a build's hold included,
	// gives its text, with no wait.
	for _, reasons := range [][]string{
		{checker.CodeGroupsUnchecked, runhelper.HiddenNewSock},
		{runhelper.HiddenNewSock, checker.CodeGroupsUnchecked},
		{checker.CodePolkitIdentity, runhelper.HiddenNewSock},
		{checker.CodeTimeouts, runhelper.HiddenNewSock},
		{admincheck.NExternal + ":polkit", runhelper.HiddenNewSock},
	} {
		lr := newAdminRuns()
		lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, reasons...))
		if err := lr.gate(); err != nil {
			t.Errorf("%v: the gate waited: %v", reasons, err)
		}
		lr.mu.Lock()
		got := lr.notCheckedText()
		lr.mu.Unlock()
		if !strings.Contains(got, "vettid-agent install --upgrade") {
			t.Errorf("%v: %q", reasons, got)
		}
	}
	// Without a hidden reason a build's hold still waits and says so.
	lr := newAdminRuns()
	lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, checker.CodePolkitIdentity, checker.CodeGroupsUnchecked))
	if lr.gate() == nil {
		t.Error("a build hold did not wait")
	}
	if got := textHelperCodes[runhelper.CodeHiddenPath]; !strings.Contains(got, "showed through") || !strings.Contains(got, "try again") {
		t.Errorf("%q", got)
	}
}

// A process of the member's that holds other groups is named in the text,
// which says to sign out and in again, and is not the try-again text; no
// minute's wait; a later answer without the process drops the name; the name
// is made safe again here.
func TestGroupsDifferTextNamesTheProcess(t *testing.T) {
	lr := newAdminRuns()
	m := adminMsgGen(1, runhelper.AdminNotChecked, checker.CodeGroupsDiffer)
	m.Detail = "pid 4242 (sleep) gid 27"
	lr.applyAdmin(m)
	err := lr.gate()
	if err != nil {
		t.Fatalf("the gate waited: %v", err)
	}
	lr.mu.Lock()
	got := lr.notCheckedText()
	lr.mu.Unlock()
	if !strings.Contains(got, "pid 4242 (sleep) gid 27") || !strings.Contains(got, "Sign out and in again") || got == textCheckerTryAgain || strings.Contains(got, "in a minute") {
		t.Errorf("%q", got)
	}
	m = adminMsgGen(2, runhelper.AdminNotChecked, checker.CodeGroupsDiffer)
	m.Detail = "pid 1 (a\n\x1b[31mb)"
	lr.applyAdmin(m)
	lr.mu.Lock()
	got = lr.notCheckedText()
	lr.mu.Unlock()
	if strings.ContainsAny(got, "\n\x1b") || !strings.Contains(got, "pid 1 (a???31mb)") {
		t.Errorf("%q", got)
	}
	lr.applyAdmin(adminMsgGen(3, runhelper.AdminNotChecked, checker.CodeGroupsDiffer))
	lr.mu.Lock()
	got = lr.notCheckedText()
	lr.mu.Unlock()
	if strings.Contains(got, "(") || !strings.Contains(got, "Sign out") {
		t.Errorf("no process: %q", got)
	}
	lr.applyAdmin(adminMsgGen(4, runhelper.AdminClear))
	if lr.checkerDetail != "" {
		t.Errorf("kept %q", lr.checkerDetail)
	}
}

// A rule that reaches the process gives its own text with the file and line,
// made safe again, and no detail gives the text without them.
func TestRuleReachesTextNamesTheFileAndLine(t *testing.T) {
	lr := newAdminRuns()
	m := adminMsgGen(1, runhelper.AdminNotChecked, checker.CodeRuleReachesProcess)
	m.Detail = "/usr/share/polkit-1/rules.d/50-a.rules:12"
	lr.applyAdmin(m)
	if err := lr.gate(); err != nil {
		t.Fatalf("the gate waited: %v", err)
	}
	lr.mu.Lock()
	got := lr.notCheckedText()
	lr.mu.Unlock()
	if got != `The administrator check can't be done because of the polkit rules in "/usr/share/polkit-1/rules.d/50-a.rules:12". It couldn't show that they treat all of this account's programs alike, so this run or proxy is refused. This is not your doing. Tell your administrator. If a file there came with this computer's Linux distribution, your administrator can report it to VettID so that it can be listed.` {
		t.Errorf("%q", got)
	}
	m = adminMsgGen(2, runhelper.AdminNotChecked, checker.CodeRuleReachesProcess)
	m.Detail = "/etc/a\n\x1b[31m.rules:1"
	lr.applyAdmin(m)
	lr.mu.Lock()
	got = lr.notCheckedText()
	lr.mu.Unlock()
	if strings.ContainsAny(got, "\n\x1b") || !strings.Contains(got, `rules in "/etc/a???31m.rules:1". It couldn't`) {
		t.Errorf("%q", got)
	}
	lr.applyAdmin(adminMsgGen(3, runhelper.AdminNotChecked, checker.CodeRuleReachesProcess))
	lr.mu.Lock()
	got = lr.notCheckedText()
	lr.mu.Unlock()
	if strings.Contains(got, `"`) || !strings.HasPrefix(got, "The administrator check can't be done because of the polkit rules on this computer. It couldn't show") ||
		!strings.HasSuffix(got, "so that it can be listed.") {
		t.Errorf("no file: %q", got)
	}
	// across the real framing
	sent := adminMsgGen(1, runhelper.AdminNotChecked, checker.CodeRuleReachesProcess)
	sent.Detail = "/etc/polkit-1/rules.d/50-a.rules:3"
	b, err := runhelper.Marshal(sent)
	if err != nil {
		t.Fatal(err)
	}
	if m, err = runhelper.Unmarshal(b[4:]); err != nil || m.Detail != sent.Detail {
		t.Errorf("%+v %v", m, err)
	}
	sent.Detail = "/etc/a\nb.rules:3"
	if b, err = runhelper.Marshal(sent); err == nil {
		if _, err = runhelper.Unmarshal(b[4:]); err == nil {
			t.Error("a detail with a line break crossed the framing")
		}
	}
}

// The message the helper sends crosses the real framing and then gives the
// groups_differ text naming the process.
func TestGroupsDifferTextAfterTheRealFraming(t *testing.T) {
	sent := adminMsgGen(1, runhelper.AdminNotChecked, checker.CodeGroupsDiffer)
	sent.Detail = "pid 4242 (sleep) gid 27"
	b, err := runhelper.Marshal(sent)
	if err != nil {
		t.Fatal(err)
	}
	m, err := runhelper.Unmarshal(b[4:])
	if err != nil {
		t.Fatal(err)
	}
	lr := newAdminRuns()
	lr.applyAdmin(m)
	lr.mu.Lock()
	got := lr.notCheckedText()
	lr.mu.Unlock()
	if !strings.Contains(got, "pid 4242 (sleep) gid 27") || !strings.Contains(got, "Sign out and in again") {
		t.Errorf("%q", got)
	}
}

// The connector always outwaits the helper: the helper's worst case at a run
// start or a proxy opening is its own 10 s (the sudo calls and the held-groups
// scan together, AGENT-LINUX-RUNTIME §11.3) and the wait for the checker, and
// that is inside adminWait and startGuard. It guards the constants only: it
// runs no helper and measures no time.
func TestConnectorOutwaitsTheHelpersWorstCase(t *testing.T) {
	worst := admincheck.Overall + runhelper.ResultWait
	if worst >= adminWait {
		t.Errorf("the helper's worst case %v is not inside adminWait %v", worst, adminWait)
	}
	if adminWait-worst < 5*time.Second {
		t.Errorf("less than the margin of 5 s: %v", adminWait-worst)
	}
	// startGuard covers two administrator checks of the helper (the one at the
	// start and the last one before the program starts, each Overall plus the
	// checker's wait), the hidden-path check's bound between them (Overall),
	// and the helper's waits for the launcher and the connector's go (30 s and
	// 60 s).
	need := 2*worst + admincheck.Overall + 30*time.Second + 60*time.Second
	if need >= startGuard {
		t.Errorf("the helper's worst case before a start, %v, is not inside startGuard %v", need, startGuard)
	}
}

// A group source other than the local group file (AGENT-LINUX-RUNTIME §11.4,
// "Group sources"): the first text names the source from the detail, made
// safe; the second is for a refusal with none to name.
func TestGroupsSourceTexts(t *testing.T) {
	lr := newAdminRuns()
	m := adminMsgGen(1, runhelper.AdminNotChecked, checker.CodeGroupsSource)
	m.Detail = "sss:/var/lib/sss/mc/group"
	lr.applyAdmin(m)
	lr.mu.Lock()
	got := lr.notCheckedText()
	lr.mu.Unlock()
	if got != "The administrator check can't be done because this computer may also take group memberships from \"sss:/var/lib/sss/mc/group\". Only the local group file is supported, so this run or proxy is refused. This is not your doing. Tell your administrator." {
		t.Errorf("%q", got)
	}
	lr.applyAdmin(adminMsgGen(2, runhelper.AdminNotChecked, checker.CodeGroupsSource))
	lr.mu.Lock()
	got = lr.notCheckedText()
	lr.mu.Unlock()
	if got != "The administrator check can't be done because it couldn't be shown that this computer takes group memberships only from the local group file, so this run or proxy is refused. This is not your doing. Try again in a minute. If it stays, tell your administrator." {
		t.Errorf("%q", got)
	}
}

// The run helper's view of the userdb folder missing, or without
// io.systemd.DynamicUser, is not a source to name: the text says to try again.
// A view or folder that is not root's or has the wrong mode needs the
// administrator, and says so (a placeholder text, for approval).
func TestGroupsSourceViewTextsSayTryAgain(t *testing.T) {
	if got := textGroupsSource(checker.DetailUserdbViewUnsafe); got != textGroupsSourceViewUnsafe || strings.Contains(got, "Try again") || !strings.Contains(got, "Tell your administrator") {
		t.Errorf("the unsafe view: %q", got)
	}
	for _, d := range []string{checker.DetailUserdbViewMissing, checker.DetailUserdbNoDynamicUser} {
		lr := newAdminRuns()
		m := adminMsgGen(1, runhelper.AdminNotChecked, checker.CodeGroupsSource)
		m.Detail = d
		lr.applyAdmin(m)
		lr.mu.Lock()
		got := lr.notCheckedText()
		lr.mu.Unlock()
		if got != textGroupsSource("") || !strings.Contains(got, "Try again in a minute") || strings.Contains(got, "userdb") {
			t.Errorf("%s: %q", d, got)
		}
	}
}

// groups_db is back to the account's or root's groups that couldn't be read:
// its own text, and no detail.
func TestGroupsDBTextIsItsOwn(t *testing.T) {
	lr := newAdminRuns()
	m := adminMsgGen(1, runhelper.AdminNotChecked, checker.CodeGroupsDB)
	m.Detail = "sss:/x"
	lr.applyAdmin(m)
	lr.mu.Lock()
	got := lr.notCheckedText()
	lr.mu.Unlock()
	if got != "The administrator check could not read this account's groups from the group database, so this run or proxy is refused. Tell your administrator." {
		t.Errorf("%q", got)
	}
}
