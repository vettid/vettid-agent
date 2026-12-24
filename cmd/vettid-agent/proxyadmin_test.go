package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
)

// TestProxyWithoutAdminCheckOpensNothing: a holder with no administrator
// check at its openings, and not marked as checked when the channel admits
// the member, opens nothing (fail closed): its value is zeroed, its place
// given back, and no vault check is sent.
func TestProxyWithoutAdminCheckOpensNothing(t *testing.T) {
	f := newPxFixture(t)
	f.tp.env.CheckAdmin, f.tp.env.AdminAtAdmission = nil, false
	v := newPxValue(f.now.Add(time.Minute))
	f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
	_, err := f.call(mcp.ProxyCall{})
	f.env.mu.Lock()
	listed, asked := f.env.listAsked, f.env.statusAsked
	f.env.mu.Unlock()
	var re *request.Error
	if !errors.As(err, &re) || re.Code != request.ErrProxyNotOpened.Code || !v.zeroed() || len(f.opened) != 0 || f.places() != 0 || listed != 0 || asked != 0 {
		t.Errorf("%v, zeroed %v, opened %d, places %d, listed %d, status %d", err, v.zeroed(), len(f.opened), f.places(), listed, asked)
	}
}

// TestProxyAdminFoundAsTheHolderShuts: an administrator check that finds
// the member an administrator ends the member's MCP sessions, and so
// shuts the holder before the check returns: the opening still answers
// member_is_admin, not stopped (AGENT-LINUX-RUNTIME §11.3).
func TestProxyAdminFoundAsTheHolderShuts(t *testing.T) {
	f := newPxFixture(t)
	f.tp.env.AdminAtAdmission = false
	f.tp.env.CheckAdmin = func(context.Context) *request.Error {
		go f.tp.Shut()
		for !chanClosed(f.tp.stop) {
			time.Sleep(time.Millisecond)
		}
		return mcp.MemberIsAdmin()
	}
	v := newPxValue(f.now.Add(time.Minute))
	f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
	_, err := f.call(mcp.ProxyCall{})
	var re *request.Error
	if !errors.As(err, &re) || re.Code != mcp.CodeMemberIsAdmin || !v.zeroed() || len(f.opened) != 0 {
		t.Errorf("%v, zeroed %v, opened %d", err, v.zeroed(), len(f.opened))
	}
}
