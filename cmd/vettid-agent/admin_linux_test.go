//go:build linux

package main

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/mcp"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

func adminMsg(result string, reasons ...string) runhelper.Message {
	return runhelper.Message{Type: runhelper.TypeAdmin, Result: result, Reasons: reasons}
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
