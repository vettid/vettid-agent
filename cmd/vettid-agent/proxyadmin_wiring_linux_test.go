//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// TestLinuxProxiesAskTheCheck: the Linux service's proxies ask its
// administrator check at each opening, whatever the session's env says:
// a member found an administrator opens nothing, and a clear result opens.
// The Linux proxies are never marked as checked when the channel admits
// the member (that is Windows').
func TestLinuxProxiesAskTheCheck(t *testing.T) {
	for _, c := range []struct {
		name string
		ans  func() runhelper.Message
		code string
	}{
		{"the member", func() runhelper.Message { return adminMsg(runhelper.AdminAdmin, "group:docker") }, mcp.CodeMemberIsAdmin},
		{"clear", func() runhelper.Message { return adminMsg(runhelper.AdminClear) }, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPxFixture(t)
			lr := proxyCheckRuns(c.ans)
			// Count the `check`s sent: the opening must ask the helper, not
			// merely refuse.
			var sent atomic.Int32
			start := lr.startCheck
			lr.startCheck = func(cl *runhelper.Client) (checkConv, error) { sent.Add(1); return start(cl) }
			// The session's env as a Windows host would mark it: the
			// Linux factory must not keep that mark.
			env := f.env.env()
			env.AdminAtAdmission = true
			px := linuxProxies(lr)(env, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
			px.Shut()
			if px.env.CheckAdmin == nil || px.env.AdminAtAdmission {
				t.Fatalf("the Linux proxies: check %v, checked at admission %v", px.env.CheckAdmin != nil, px.env.AdminAtAdmission)
			}
			f.tp.env = px.env
			v := newPxValue(f.now.Add(time.Minute))
			f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
			_, err := f.call(mcp.ProxyCall{})
			if n := sent.Load(); n != 1 {
				t.Errorf("%d checks sent to the helper for one opening, want 1", n)
			}
			if c.code == "" {
				if err != nil || len(f.opened) != 1 {
					t.Errorf("clear: %v, opened %d", err, len(f.opened))
				}
				return
			}
			var re *request.Error
			if !errors.As(err, &re) || re.Code != c.code || !v.zeroed() || len(f.opened) != 0 {
				t.Errorf("%v, zeroed %v, opened %d", err, v.zeroed(), len(f.opened))
			}
		})
	}
}

// TestServeLinuxProxiesWiring: the Linux service offers proxies only
// while linuxProxiesOn, and then only with the administrator check at each
// opening: with no run helper to answer it, an opening is refused before
// anything else is asked.
func TestServeLinuxProxiesWiring(t *testing.T) {
	f := newLinuxFixture(t)
	hosts := make(chan *serviceHost, 1)
	f.parts.onHost = func(h *serviceHost) { hosts <- h }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := f.run(ctx)
	var h *serviceHost
	select {
	case h = <-hosts:
	case <-time.After(10 * time.Second):
		t.Fatal("serveLinux made no host")
	}
	switch {
	case !linuxProxiesOn && h.ToolProxies != nil:
		t.Error("the Linux service offers proxies before A5.6 turns them on")
	case linuxProxiesOn && h.ToolProxies == nil:
		t.Error("linuxProxiesOn, but the host offers no proxies")
	case h.ToolProxies != nil:
		px := h.ToolProxies(proxyEnv{}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		px.Shut()
		if px.env.CheckAdmin == nil || px.env.AdminAtAdmission {
			t.Errorf("the host's proxies: check %v, checked at admission %v", px.env.CheckAdmin != nil, px.env.AdminAtAdmission)
		} else if aerr := px.env.CheckAdmin(context.Background()); aerr == nil {
			t.Error("the host's check came back clear with no run helper")
		}
	}
	cancel()
	f.wait(done)
}

// TestProxyCheckAccountsRefusal: the accounts check's refusal of runs and
// proxies answers service_account_admin, with status's text, when a
// service account is in an administrator's group, and proxy_not_opened for
// any other reason; a member found an administrator answers
// member_is_admin over it (AGENT-LINUX-RUNTIME §11.3, §7).
func TestProxyCheckAccountsRefusal(t *testing.T) {
	for _, c := range []struct {
		reason   channel.Reason
		memberIn bool
		code     string
	}{
		{channel.ReasonConnectorAdmin, false, runhelper.CodeServiceAdmin},
		{channel.ReasonRunnerAdmin, false, runhelper.CodeServiceAdmin},
		{channel.ReasonAccountMissing, false, request.ErrProxyNotOpened.Code},
		{channel.ReasonRunnerIsMember, false, request.ErrProxyNotOpened.Code},
		{channel.ReasonConnectorAdmin, true, mcp.CodeMemberIsAdmin},
		{channel.ReasonAccountMissing, true, mcp.CodeMemberIsAdmin},
	} {
		name := string(c.reason)
		if c.memberIn {
			name += " and the member"
		}
		t.Run(name, func(t *testing.T) {
			lr := proxyCheckRuns(func() runhelper.Message { return adminMsg(runhelper.AdminClear) })
			aerr := &channel.AccountsError{Reason: c.reason}
			lr.acc = newAccountsState("work", aerr)
			lr.memberAdmin.Store(c.memberIn)
			got := lr.proxyCheck(context.Background())
			if got == nil || got.Code != c.code {
				t.Fatalf("got %+v, want %s", got, c.code)
			}
			want := textRunsRefused(aerr)
			if c.memberIn {
				want = mcp.TextMemberIsAdmin
			}
			if got.Text != want {
				t.Errorf("text %q, want %q", got.Text, want)
			}
		})
	}
}

// TestRefuseAfterNewerClear: an admin answer whose state a newer clear
// lifted before the decision still refuses, as its own reasons say: the
// member's (alone or with the service's accounts') member_is_admin, the
// service's accounts' alone service_account_admin.
func TestRefuseAfterNewerClear(t *testing.T) {
	for _, c := range []struct {
		name    string
		reasons []string
		code    string
	}{
		{"the member", []string{"group:docker"}, mcp.CodeMemberIsAdmin},
		{"the service's accounts", []string{"svc_group"}, runhelper.CodeServiceAdmin},
		{"both", []string{"group:docker", "svc_group"}, mcp.CodeMemberIsAdmin},
	} {
		t.Run(c.name, func(t *testing.T) {
			lr := newAdminRuns()
			m := adminMsg(runhelper.AdminAdmin, c.reasons...)
			lr.applyAdminFrom(m, 1)
			lr.applyAdminFrom(adminMsg(runhelper.AdminClear), 1)
			if lr.gate() != nil {
				t.Fatalf("the newer clear left %v", lr.gate())
			}
			err := lr.refuseAfter(m, 1)
			var ae *adminErr
			want := adminMember
			if c.code == runhelper.CodeServiceAdmin {
				want = adminService
			}
			if !errors.As(err, &ae) || ae.kind != want {
				t.Errorf("refuseAfter: %v, want kind %d", err, want)
			}
		})
	}
}

// blockedCheck is a `check` the helper never answers.
type blockedCheck struct{}

func (blockedCheck) Next(ctx context.Context) (runhelper.Message, error) {
	<-ctx.Done()
	return runhelper.Message{}, ctx.Err()
}
func (blockedCheck) Done() {}

// TestProxyCheckTimeout: a check whose time runs out (the call's budget)
// refuses that opening with the text to try again, and starts no minute's
// wait: the next opening asks again. One cancelled is not said to have
// timed out.
func TestProxyCheckTimeout(t *testing.T) {
	lr := proxyCheckRuns(nil)
	lr.connect = func(context.Context, string) (*runhelper.Client, error) { return &runhelper.Client{}, nil }
	lr.startCheck = func(*runhelper.Client) (checkConv, error) { return blockedCheck{}, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	got := lr.proxyCheck(ctx)
	if got == nil || got.Code != request.ErrProxyNotOpened.Code || got.Text != textCheckerTryAgain {
		t.Fatalf("timed out: %+v", got)
	}
	lr.mu.Lock()
	nc := lr.notCheckedAt
	lr.mu.Unlock()
	if !nc.IsZero() || lr.gate() != nil {
		t.Errorf("a timeout on the connector's side started the minute's wait: %v %v", nc, lr.gate())
	}
	cctx, ccancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); ccancel() }()
	if got := lr.proxyCheck(cctx); got == nil || got.Text == textCheckerTryAgain || !strings.Contains(got.Text, "did not answer") {
		t.Errorf("cancelled: %+v", got)
	}
}

// TestProxyCheckTimeoutConnecting: the call's budget running out while the
// helper is still being reached says to try again too, not a Go error:
// whether the connect gives the context's error, or the real client's for a
// helper that never spoke (runhelper.ErrNoAnswer, which reads as before).
func TestProxyCheckTimeoutConnecting(t *testing.T) {
	silent := proxyCheckRuns(nil)
	silent.connect = func(context.Context, string) (*runhelper.Client, error) { return nil, runhelper.ErrNoAnswer }
	if got := silent.proxyCheck(context.Background()); got == nil || got.Code != request.ErrProxyNotOpened.Code || got.Text != textCheckerTryAgain {
		t.Fatalf("a helper that never spoke: %+v", got)
	}
	lr := proxyCheckRuns(nil)
	lr.connect = func(ctx context.Context, _ string) (*runhelper.Client, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if got := lr.proxyCheck(ctx); got == nil || got.Code != request.ErrProxyNotOpened.Code || got.Text != textCheckerTryAgain {
		t.Fatalf("timed out connecting: %+v", got)
	}
}

// TestRefuseAfterOwnAnswerFirst: an admin answer refuses as its own reasons
// say, whatever newer result landed before the decision: one naming the
// member is member_is_admin over a newer service-only admin, and over a
// newer clear then a check not completed; one with no reason, or with a
// result not known, is the member's; a service-only answer is
// member_is_admin only once the member is found an administrator.
func TestRefuseAfterOwnAnswerFirst(t *testing.T) {
	member := adminMsg(runhelper.AdminAdmin, "group:docker")
	for _, c := range []struct {
		name  string
		own   runhelper.Message
		newer []runhelper.Message
		want  adminKind
	}{
		{"the member, then a service-only admin", member, []runhelper.Message{adminMsg(runhelper.AdminAdmin, "svc_group")}, adminMember},
		{"the member, then a clear and a check not completed", member, []runhelper.Message{adminMsg(runhelper.AdminClear), adminMsg(runhelper.AdminNotChecked, "timeout")}, adminMember},
		{"no reason", adminMsg(runhelper.AdminAdmin), []runhelper.Message{adminMsg(runhelper.AdminClear)}, adminMember},
		{"a result not known", adminMsg("maybe"), nil, adminMember},
		{"a result not known, a service reason", adminMsg("maybe", "svc_group"), nil, adminMember},
		{"admin with no reason", adminMsg(runhelper.AdminAdmin), nil, adminMember},
		{"the service's accounts, then the member", adminMsg(runhelper.AdminAdmin, "svc_group"), []runhelper.Message{adminMsg(runhelper.AdminAdmin, "group:docker")}, adminMember},
		{"the service's accounts, then a check not completed", adminMsg(runhelper.AdminAdmin, "svc_group"), []runhelper.Message{adminMsg(runhelper.AdminClear), adminMsg(runhelper.AdminNotChecked, "timeout")}, adminService},
	} {
		t.Run(c.name, func(t *testing.T) {
			lr := newAdminRuns()
			lr.applyAdminFrom(c.own, 1)
			for _, n := range c.newer {
				lr.applyAdminFrom(n, 1)
			}
			var ae *adminErr
			if err := lr.refuseAfter(c.own, 1); !errors.As(err, &ae) || ae.kind != c.want {
				t.Errorf("refuseAfter: %v, want kind %d", err, c.want)
			}
		})
	}
}
