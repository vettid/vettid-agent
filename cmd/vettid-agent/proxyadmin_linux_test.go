//go:build linux

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// proxyCheckRuns is a linuxRuns whose helper answers each `check` with
// ans (nil: no helper can be reached).
func proxyCheckRuns(ans func() runhelper.Message) *linuxRuns {
	lr := newAdminRuns()
	lr.limit = func(string) bool { return false }
	lr.connect = func(context.Context, string) (*runhelper.Client, error) {
		if ans == nil {
			return nil, errors.New("no helper")
		}
		return &runhelper.Client{}, nil
	}
	lr.startCheck = func(*runhelper.Client) (checkConv, error) { return checkScript{next: ans}, nil }
	return lr
}

// TestProxyCheckCodes: a proxy's opening sends `check` and opens only on
// a clear result (AGENT-LINUX-RUNTIME §11.3), with §11.3's codes: the
// member an administrator, member_is_admin (kept for every tool until a
// later check is clear); the service's own accounts,
// service_account_admin; a check not completed or not made,
// proxy_not_opened with the run path's text.
func TestProxyCheckCodes(t *testing.T) {
	for _, c := range []struct {
		name     string
		ans      func() runhelper.Message
		code     string
		text     string
		memberIn bool
	}{
		{"clear", func() runhelper.Message { return adminMsg(runhelper.AdminClear) }, "", "", false},
		{"the member", func() runhelper.Message { return adminMsg(runhelper.AdminAdmin, "group:docker") }, mcp.CodeMemberIsAdmin, mcp.TextMemberIsAdmin, true},
		{"the service's accounts", func() runhelper.Message { return adminMsg(runhelper.AdminAdmin, "svc_group") }, runhelper.CodeServiceAdmin, textServiceAdmin, false},
		{"not checked", func() runhelper.Message { return adminMsg(runhelper.AdminNotChecked, "timeout") }, request.ErrProxyNotOpened.Code, textAdminNotChecked, false},
		{"no helper", nil, request.ErrProxyNotOpened.Code, "the run helper can't be reached: no helper", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			lr := proxyCheckRuns(c.ans)
			got := lr.proxyCheck(context.Background())
			switch {
			case c.code == "" && got != nil:
				t.Errorf("refused: %v", got)
			case c.code != "" && (got == nil || got.Code != c.code || got.Text != c.text):
				t.Errorf("got %+v, want %s %q", got, c.code, c.text)
			}
			if lr.memberAdmin.Load() != c.memberIn {
				t.Errorf("the member's flag %v, want %v", lr.memberAdmin.Load(), c.memberIn)
			}
		})
	}
}

// TestProxyOpeningChecksAdmin: the holder with the service's check opens
// nothing, its value zeroed and no vault check sent, when the check is not
// clear; and opens on a clear one.
func TestProxyOpeningChecksAdmin(t *testing.T) {
	for _, c := range []struct {
		name string
		ans  func() runhelper.Message
		code string
	}{
		{"clear", func() runhelper.Message { return adminMsg(runhelper.AdminClear) }, ""},
		{"the member", func() runhelper.Message { return adminMsg(runhelper.AdminAdmin, "group:docker") }, mcp.CodeMemberIsAdmin},
		{"the service's accounts", func() runhelper.Message { return adminMsg(runhelper.AdminAdmin, "svc_group") }, runhelper.CodeServiceAdmin},
		{"not checked", func() runhelper.Message { return adminMsg(runhelper.AdminNotChecked, "timeout") }, request.ErrProxyNotOpened.Code},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPxFixture(t)
			lr := proxyCheckRuns(c.ans)
			f.tp.env.CheckAdmin = lr.proxyCheck
			v := newPxValue(f.now.Add(time.Minute))
			f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
			_, err := f.call(mcp.ProxyCall{})
			f.env.mu.Lock()
			listed, asked := f.env.listAsked, f.env.statusAsked
			f.env.mu.Unlock()
			if c.code == "" {
				if err != nil || len(f.opened) != 1 || listed != 1 || asked != 1 {
					t.Errorf("%v, opened %d, listed %d, status %d", err, len(f.opened), listed, asked)
				}
				return
			}
			var re *request.Error
			if !errors.As(err, &re) || re.Code != c.code || !v.zeroed() || len(f.opened) != 0 || f.places() != 0 || listed != 0 || asked != 0 {
				t.Errorf("%v, zeroed %v, opened %d, places %d, listed %d, status %d", err, v.zeroed(), len(f.opened), f.places(), listed, asked)
			}
		})
	}
}
