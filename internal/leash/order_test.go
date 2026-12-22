package leash

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// Messages arrive in no guaranteed order (VAULT-MESSAGING §8.4, §8.3):
// these tests deliver grant sets late and check that grant_seq
// (VAULT-MESSAGING §10.11; AGENT-PLAN §4.5, A3.5) keeps what the
// connector learned since from being undone.

func savedIDs(t *testing.T, e *env) []string {
	t.Helper()
	s, err := ReadSaved(e.m.Snapshot(), testAgent, e.c.Now())
	if err != nil {
		t.Fatal(err)
	}
	if s == nil {
		return nil
	}
	var ids []string
	for _, g := range s.Grants {
		ids = append(ids, g.GrantID)
	}
	return ids
}

func needsList(e *env) bool {
	e.m.mu.Lock()
	defer e.m.mu.Unlock()
	return e.m.needList
}

// ownLate applies the answer, with this grant_seq, to a list this
// process sent with nothing learned outside the sets since, delivered
// after later messages.
func (e *env) ownLate(t *testing.T, seq uint64, suspended bool, grants ...json.RawMessage) {
	const id = "01JB2Z6V9K3M4N5P6Q7R8S9TXX"
	e.m.mu.Lock()
	e.m.lists[id] = e.m.gen
	e.m.mu.Unlock()
	e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "leash.grant.list", Re: id, OK: true, Body: setN(t, seq, suspended, grants...)}})
}

// TestLateListAfterRevoke: a list answered before a revocation and
// delivered after it (a lower number) does not bring the revoked grant
// back, nor is it saved, whether this process sent the list or not; a
// list answered after the revocation holds.
func TestLateListAfterRevoke(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1, g2, g3 := grant(t, now, spec{id: gid(1)}), grant(t, now, spec{id: gid(2)}), grant(t, now, spec{id: gid(3)})
	e.listingN(t, 10, false, g1, g2)
	mustPresent(t, e, gid(1))
	e.updateN(t, 11, false, g2) // gid(1) revoked
	refused(t, e, gid(1), ErrNotGranted)

	e.ownLate(t, 10, false, g1, g2, g3)
	refused(t, e, gid(1), ErrNotGranted)
	refused(t, e, gid(3), ErrNotGranted)
	mustPresent(t, e, gid(2))
	e.otherList(t, 10, false, g1, g2)
	refused(t, e, gid(1), ErrNotGranted)
	if ids := savedIDs(t, e); len(ids) != 1 || ids[0] != gid(2) {
		t.Errorf("saved after the late lists: %v", ids)
	}
	if s := e.heldSeq(); s != 11 {
		t.Errorf("held number %d, want 11", s)
	}

	// A list answered now: what it says holds.
	e.listingN(t, 12, false, g2, g3)
	e.m.mu.Lock()
	e.m.needList = true
	e.m.mu.Unlock()
	e.m.step(ctx)
	mustPresent(t, e, gid(3))
	refused(t, e, gid(1), ErrNotGranted)
}

// TestHigherUpdateAdds: a leash.grant.updated with a higher number
// replaces the set, so it adds a grant, presentable without another list
// (the grants were listed in this session); one with a lower number
// changes nothing, whatever its id's time.
func TestHigherUpdateAdds(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1, g2 := grant(t, now, spec{id: gid(1)}), grant(t, now, spec{id: gid(2)})
	e.listingN(t, 20, false, g1)
	mustPresent(t, e, gid(1))
	lists := e.f.count("leash.grant.list")
	e.updateN(t, 21, false, g1, g2) // gid(2) issued
	mustPresent(t, e, gid(2))
	if n := e.f.count("leash.grant.list"); n != lists {
		t.Errorf("%d more lists after a higher update", n-lists)
	}
	if needsList(e) {
		t.Error("a list wanted after a higher update")
	}
	if ids := savedIDs(t, e); len(ids) != 2 {
		t.Errorf("saved: %v", ids)
	}

	e.updateN(t, 22, false, g2) // gid(1) revoked
	late, err := envelope.NewULID(now.Add(24 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	e.m.Apply([]vaultconn.Message{{ID: late, Type: "leash.grant.updated", Body: setN(t, 21, false, g1, g2)}})
	refused(t, e, gid(1), ErrNotGranted)
	mustPresent(t, e, gid(2))
}

// TestEqualKeepsSet: a set with the number held is the set already held:
// a grant it adds is not taken and one it lacks is not removed; only a
// fresher status statement is taken from it, and only one that binds the
// delegation held.
func TestEqualKeepsSet(t *testing.T) {
	e := newEnv(t)
	start := e.c.Now()
	g1 := grant(t, start, spec{id: gid(1)})
	g2 := grant(t, start, spec{id: gid(2)})
	e.listingN(t, 30, false, g1, g2)
	mustPresent(t, e, gid(1))
	mustPresent(t, e, gid(2))

	e.c.Add(700 * time.Second) // past the refresh time of a 900 s statement
	now := e.c.Now()
	// The same grant id and version with other delegation bytes: its
	// statement binds those, so it is not taken.
	other1 := grant(t, now, spec{id: gid(1)})
	e.updateN(t, 30, false, other1, g2)
	refused(t, e, gid(1), nil) // no status handler: a refresh fails

	fresh1 := grant(t, start, spec{id: gid(1), statusAt: now})
	g3 := grant(t, now, spec{id: gid(3)})
	e.updateN(t, 30, false, fresh1, g3) // gid(2) absent, gid(3) present
	// No status handler: Present must use the statement the set brought.
	mustPresent(t, e, gid(1))
	if n := e.f.count("leash.status.get"); n != 1 { // the refused one above
		t.Errorf("%d statement requests", n)
	}
	refused(t, e, gid(3), ErrNotGranted)
	if ids := savedIDs(t, e); len(ids) != 2 || ids[0] != gid(1) || ids[1] != gid(2) {
		t.Errorf("saved: %v", ids)
	}

	// An older statement, still current, does not replace a newer one.
	older1 := grant(t, start, spec{id: gid(1), statusAt: now.Add(-50 * time.Second)})
	e.updateN(t, 30, false, older1, g2)
	e.m.mu.Lock()
	st := e.m.statements[gid(1)]
	e.m.mu.Unlock()
	if st == nil || !st.issuedAt.Equal(now) {
		t.Error("an older statement replaced a newer one")
	}
}

// TestEqualListedOnlyByOwnList: at session start an equal number counts
// as listed only as the answer to this process's own list, never as an
// event or another's list.
func TestEqualListedOnlyByOwnList(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1 := grant(t, now, spec{id: gid(1)})
	e.listingN(t, 40, false, g1)
	mustPresent(t, e, gid(1))
	e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "device.session.granted", Body: json.RawMessage(`{}`)}})
	e.updateN(t, 40, false, g1)
	e.otherList(t, 40, false, g1)
	if in := e.m.ConnectionInfo(); in.GrantsConfirmed {
		t.Error("confirmed by an event or another's list")
	}
	mustPresent(t, e, gid(1)) // its own list
	if in := e.m.ConnectionInfo(); !in.GrantsConfirmed {
		t.Error("not confirmed by its own list")
	}
}

// TestListOvertaken: an update that arrives while List's own list is on
// its way (with a higher number) makes the answer older; List sends
// another, whose equal number confirms the set.
func TestListOvertaken(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1, g2 := grant(t, now, spec{id: gid(1)}), grant(t, now, spec{id: gid(2)})
	e.listingN(t, 49, false, g1, g2) // a number is held
	mustPresent(t, e, gid(1))
	e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "device.session.granted", Body: json.RawMessage(`{}`)}})
	base := e.f.count("leash.grant.list")
	first := true
	e.f.list = func() *vaultconn.Response {
		if first {
			first = false
			e.updateN(t, 51, false, g2) // the revocation overtakes the answer
			return ok(setN(t, 50, false, g1, g2))
		}
		return ok(setN(t, 51, false, g2))
	}
	refused(t, e, gid(1), ErrNotGranted)
	if n := e.f.count("leash.grant.list") - base; n != 2 {
		t.Errorf("%d lists", n)
	}
	mustPresent(t, e, gid(2))
	if needsList(e) {
		t.Error("still wants a list")
	}
}

// TestNotFoundStaysDead: a grant answered not_found stays dead under an
// equal or higher number, by event or by a list sent before the
// not_found, until the answer to a list this process sent after it.
func TestNotFoundStaysDead(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1, g2 := grant(t, now, spec{id: gid(1)}), grant(t, now, spec{id: gid(2)})
	e.listingN(t, 60, false, g1, g2)
	mustPresent(t, e, gid(1))
	e.c.Add(700 * time.Second)
	e.f.statusGet = func(string) *vaultconn.Response { return fail("not_found") }
	refused(t, e, gid(1), ErrNotGranted)
	now = e.c.Now()
	g1, g2 = grant(t, now, spec{id: gid(1)}), grant(t, now, spec{id: gid(2)})
	e.updateN(t, 60, false, g1, g2)
	refused(t, e, gid(1), ErrNotGranted)
	e.updateN(t, 61, false, g1, g2)
	refused(t, e, gid(1), ErrNotGranted)
	e.staleList(t, 61, false, g1, g2) // equal
	refused(t, e, gid(1), ErrNotGranted)
	e.staleList(t, 62, false, g1, g2) // higher
	refused(t, e, gid(1), ErrNotGranted)
	if !needsList(e) {
		t.Error("no list wanted after a list sent before the not_found")
	}
	mustPresent(t, e, gid(2))
	e.listingN(t, 62, false, g1, g2)
	e.m.step(ctx)
	mustPresent(t, e, gid(1))
}

// TestForbiddenStaysSuspended: a suspension learned from forbidden holds
// under a higher number saying otherwise, by event or by a list sent
// before it, until the answer to a list sent after it.
func TestForbiddenStaysSuspended(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1 := grant(t, now, spec{id: gid(1)})
	e.listingN(t, 70, false, g1)
	mustPresent(t, e, gid(1))
	e.c.Add(700 * time.Second)
	e.f.statusGet = func(string) *vaultconn.Response { return fail("forbidden") }
	refused(t, e, gid(1), ErrSuspended)
	now = e.c.Now()
	g1 = grant(t, now, spec{id: gid(1)})
	e.updateN(t, 71, false, g1)
	refused(t, e, gid(1), ErrSuspended)
	e.staleList(t, 71, false, g1) // equal
	if !e.m.Suspended() {
		t.Error("resumed by a list sent before the forbidden")
	}
	refused(t, e, gid(1), ErrSuspended)
	e.staleList(t, 72, false, g1) // higher
	refused(t, e, gid(1), ErrSuspended)
	if s, _ := ReadSaved(e.m.Snapshot(), testAgent, e.c.Now()); !s.Suspended {
		t.Error("saved as resumed")
	}
	e.listingN(t, 72, false, g1)
	e.m.step(ctx)
	mustPresent(t, e, gid(1))
}

// TestMarkWhileListInFlight: a not_found or forbidden learned while the
// connector's own list is on its way makes that list's answer stale, so
// it does not undo the mark, even with an equal or higher number; the
// next list does.
func TestMarkWhileListInFlight(t *testing.T) {
	for _, code := range []string{"not_found", "forbidden"} {
		e := newEnv(t)
		now := e.c.Now()
		g1 := grant(t, now, spec{id: gid(1), noStatus: true})
		e.listingN(t, 140, false, g1)
		want := map[string]error{"not_found": ErrNotGranted, "forbidden": ErrSuspended}[code]
		e.f.statusGet = func(string) *vaultconn.Response { return fail(code) }
		n := 0
		e.f.list = func() *vaultconn.Response {
			n++
			if n == 1 {
				// Learned while the answer below is on its way.
				if err := e.m.refresh(ctx, gid(1)); err == nil {
					t.Errorf("%s: refresh succeeded", code)
				}
				return ok(setN(t, 141, false, g1))
			}
			return ok(setN(t, 141, false, g1))
		}
		e.m.mu.Lock()
		e.m.needList = true
		e.m.mu.Unlock()
		_ = e.m.List(ctx)
		e.m.mu.Lock()
		marked := e.m.dead[gid(1)] || e.m.forbidden
		e.m.mu.Unlock()
		if n != 2 {
			t.Errorf("%s: %d lists, want 2 (the first answer was stale)", code, n)
		}
		if marked {
			t.Errorf("%s: the second list (sent after the mark) did not clear it", code)
		}

		// Again, with the first answer the only one: the mark holds.
		e2 := newEnv(t)
		e2.listingN(t, 150, false, g1)
		e2.f.statusGet = func(string) *vaultconn.Response { return fail(code) }
		e2.f.list = func() *vaultconn.Response {
			_ = e2.m.refresh(ctx, gid(1))
			// From now on the vault would give a statement: only the
			// mark can keep the grant from being presented.
			e2.f.statusGet = statusAnswer(t, e2.c, map[string]json.RawMessage{gid(1): g1})
			e2.f.list = func() *vaultconn.Response { return &vaultconn.Response{ErrorCode: "internal"} }
			return ok(setN(t, 151, false, g1))
		}
		e2.m.mu.Lock()
		e2.m.needList = true
		e2.m.mu.Unlock()
		_ = e2.m.List(ctx)
		refused(t, e2, gid(1), want)
	}
}

// TestEarlierSessionList: the answer to a list sent in an earlier access
// session does not confirm the grants in this one (the vault sends no
// events between sessions, so it may miss a revocation made then).
func TestEarlierSessionList(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1 := grant(t, now, spec{id: gid(1)})
	e.listingN(t, 160, false, g1)
	mustPresent(t, e, gid(1))
	const id = "01JB2Z6V9K3M4N5P6Q7R8S9TWW"
	e.m.mu.Lock()
	e.m.lists[id] = e.m.gen // sent in this session
	e.m.mu.Unlock()
	e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "device.session.ended", Body: json.RawMessage(`{}`)}})
	e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "device.session.granted", Body: json.RawMessage(`{}`)}})
	e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "leash.grant.list", Re: id, OK: true, Body: setN(t, 161, false, g1)}})
	if in := e.m.ConnectionInfo(); in.GrantsConfirmed {
		t.Error("confirmed by a list sent in an earlier session")
	}

	// Through List: a session starts while its list is on its way; that
	// answer does not confirm, and the next list does.
	n := 0
	e.f.list = func() *vaultconn.Response {
		n++
		if n == 1 {
			e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "device.session.granted", Body: json.RawMessage(`{}`)}})
			e.m.mu.Lock()
			listed := e.m.listed
			e.m.mu.Unlock()
			if listed {
				t.Error("listed right after a session start")
			}
		}
		return ok(setN(t, 161, false, g1))
	}
	if err := e.m.List(ctx); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("%d lists, want 2", n)
	}
	if in := e.m.ConnectionInfo(); !in.GrantsConfirmed {
		t.Error("not confirmed by the list sent in this session")
	}
}

// TestSeqlessUpdateWhileListed: a leash.grant.updated without grant_seq
// may have been a revocation: although it is ignored, nothing is
// presented until a list with a number is applied.
func TestSeqlessUpdateWhileListed(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1 := grant(t, now, spec{id: gid(1)})
	e.listingN(t, 170, false, g1)
	mustPresent(t, e, gid(1))
	e.updateN(t, 0, false) // no number: g1 revoked?
	refused(t, e, gid(1), ErrVaultTooOld)
	e.c.Add(minGap)
	mustPresent(t, e, gid(1)) // the list (number 170) confirms again
}

// TestNotFoundPaced: a grant the vault lists but answers not_found for
// is not asked about in a tight loop.
func TestNotFoundPaced(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1 := grant(t, now, spec{id: gid(1), noStatus: true})
	e.listingN(t, 180, false, g1)
	e.f.statusGet = func(string) *vaultconn.Response { return fail("not_found") }
	refused(t, e, gid(1), ErrNotGranted) // wanted from now on
	for i := 0; i < 200; i++ {           // 10 s in 50 ms steps
		e.c.Add(50 * time.Millisecond)
		e.m.step(ctx)
	}
	if n := e.f.count("leash.status.get"); n > 3 {
		t.Errorf("%d statement requests in 10 s", n)
	}
}

// TestRelist: a forbidden from agent.request (Relist) makes the
// background loop send one list at once, even during the pause after
// failed lists, and marks nothing.
func TestRelist(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1 := grant(t, now, spec{id: gid(1)})
	e.listingN(t, 190, false, g1)
	mustPresent(t, e, gid(1))
	base := e.f.count("leash.grant.list")
	e.m.mu.Lock()
	gen := e.m.gen
	e.m.listFails, e.m.nextList = 5, e.c.Now().Add(retryMax) // lists were failing
	e.m.mu.Unlock()
	e.m.Relist()
	e.m.mu.Lock()
	marked := e.m.gen != gen || e.m.forbidden || e.m.suspended || len(e.m.dead) > 0
	e.m.mu.Unlock()
	if marked {
		t.Error("Relist marked something")
	}
	e.m.step(ctx)
	e.m.step(ctx)
	if n := e.f.count("leash.grant.list") - base; n != 1 {
		t.Errorf("%d lists after Relist, want 1", n)
	}
	mustPresent(t, e, gid(1))

	// A vault too old for numbers keeps its pause.
	e.listingN(t, 0, false, g1)
	e.m.mu.Lock()
	e.m.needList = true
	e.m.mu.Unlock()
	e.m.step(ctx) // answered without a number: paused
	base = e.f.count("leash.grant.list")
	for i := 0; i < 10; i++ {
		e.m.Relist()
		e.m.step(ctx)
	}
	if n := e.f.count("leash.grant.list") - base; n != 0 {
		t.Errorf("%d lists to a too-old vault during its pause", n)
	}
}

// TestSuspendResumeByNumber: suspension and resumption each take a new
// number; a late set from before the suspension does not end it, a
// resumption does.
func TestSuspendResumeByNumber(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1 := grant(t, now, spec{id: gid(1)})
	e.listingN(t, 80, false, g1)
	mustPresent(t, e, gid(1))
	before := e.m.WhenSuspended()
	if isClosed(before) {
		t.Fatal("WhenSuspended closed before any suspension")
	}
	e.updateN(t, 81, true, grant(t, now, spec{id: gid(1), noStatus: true}))
	refused(t, e, gid(1), ErrSuspended)
	if !isClosed(before) || !isClosed(e.m.WhenSuspended()) {
		t.Error("WhenSuspended not closed by a set that suspends")
	}
	e.ownLate(t, 80, false, g1)
	e.updateN(t, 80, false, g1)
	refused(t, e, gid(1), ErrSuspended)
	if !isClosed(e.m.WhenSuspended()) {
		t.Error("WhenSuspended open while still suspended")
	}
	e.updateN(t, 82, false, g1) // resumed
	mustPresent(t, e, gid(1))
	if isClosed(e.m.WhenSuspended()) {
		t.Error("WhenSuspended still closed once resumed")
	}
}

// isClosed reports whether ch is closed.
func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// TestVersionNeverDecreases: a higher set carrying a grant in a lower
// version than held drops it and asks for a list.
func TestVersionNeverDecreases(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	v2 := grant(t, now, spec{id: gid(1), version: 2})
	v1 := grant(t, now, spec{id: gid(1), version: 1})
	e.listingN(t, 90, false, v2)
	p := mustPresent(t, e, gid(1))
	e.updateN(t, 91, false, v1)
	refused(t, e, gid(1), ErrNotGranted)
	if !needsList(e) {
		t.Error("no list wanted")
	}
	e.listingN(t, 92, false, v2)
	e.m.step(ctx)
	if q := mustPresent(t, e, gid(1)); string(q.Delegation) != string(p.Delegation) {
		t.Error("not the version 2 delegation")
	}
}

// TestUnknownNumber: with no number held (a new or re-paired state: the
// pairing batch never reaches this package, so its number is not
// recorded), an event or another's list only narrows and records
// nothing; this process's own list replaces the set and records its
// number, so an equal-numbered list then keeps a non-empty set.
func TestUnknownNumber(t *testing.T) {
	e := newEnv(t)
	if s := e.heldSeq(); s != 0 {
		t.Fatalf("a new state holds number %d", s)
	}
	now := e.c.Now()
	g1, g2 := grant(t, now, spec{id: gid(1)}), grant(t, now, spec{id: gid(2)})
	e.updateN(t, 100, false) // e.g. the pairing's empty set
	e.otherList(t, 101, false, g1)
	if s := e.heldSeq(); s != 0 {
		t.Errorf("an event recorded number %d", s)
	}
	if ids := savedIDs(t, e); len(ids) != 0 {
		t.Errorf("an event added grants: %v", ids)
	}
	// An own list older than an event seen is ignored.
	e.ownLate(t, 100, false, g1, g2)
	if s := e.heldSeq(); s != 0 {
		t.Errorf("an older own list recorded number %d", s)
	}
	e.listingN(t, 101, false, g1, g2)
	mustPresent(t, e, gid(1))
	if s := e.heldSeq(); s != 101 {
		t.Errorf("held number %d, want 101", s)
	}
	e.updateN(t, 101, false)
	mustPresent(t, e, gid(2))
}

// TestUnknownNumberNarrows: with no number held, an event removes grants
// it lacks (whatever its number) and the list it asks for restores the
// set.
func TestUnknownNumberNarrows(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1, g2 := grant(t, now, spec{id: gid(1)}), grant(t, now, spec{id: gid(2)})
	saved, err := encodeSaved([]*Grant{mustGrant(t, g1), mustGrant(t, g2)}, false, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	e = bindSaved(t, e, saved)
	e.updateN(t, 5, false, g2)
	if ids := savedIDs(t, e); len(ids) != 1 || ids[0] != gid(2) {
		t.Errorf("after the event: %v", ids)
	}
	if !needsList(e) {
		t.Error("no list wanted")
	}
	e.listingN(t, 6, false, g1, g2)
	mustPresent(t, e, gid(1))
}

func mustGrant(t *testing.T, raw json.RawMessage) *Grant {
	t.Helper()
	var w wireGrant
	if err := json.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	w.Status, w.StatusSig, w.Rotations = nil, nil, nil
	g, err := parseGrant(&w, testAgent)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// bindSaved returns a new env whose Manager starts from this saved member.
func bindSaved(t *testing.T, e *env, saved json.RawMessage) *env {
	t.Helper()
	m := New(Options{Saved: saved, Now: e.c.Now})
	f := &fakeConn{m: m, ik: pub(agentKey), access: pairing.Access{State: pairing.AccessActive}}
	if err := m.Bind(f); err != nil {
		t.Fatal(err)
	}
	return &env{c: e.c, f: f, m: m}
}

// TestSavedVersions: the `leash` member is saved at "v": 2 with the
// number; a "v": 1 member reads as number unknown, so only this
// process's own list widens its grants; a member of either version in
// the other's form is refused.
func TestSavedVersions(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1, g2 := grant(t, now, spec{id: gid(1)}), grant(t, now, spec{id: gid(2)})
	e.listingN(t, 110, false, g1)
	mustPresent(t, e, gid(1))
	var top map[string]json.RawMessage
	if err := json.Unmarshal(e.m.Snapshot(), &top); err != nil {
		t.Fatal(err)
	}
	if string(top["v"]) != "2" || string(top["grant_seq"]) != "110" {
		t.Errorf("saved v %s, grant_seq %s", top["v"], top["grant_seq"])
	}
	if e2 := bindSaved(t, e, e.m.Snapshot()); e2.heldSeq() != 110 {
		t.Errorf("reloaded number %d", e2.heldSeq())
	}

	v1 := strings.Replace(strings.Replace(string(e.m.Snapshot()), `"v":2`, `"v":1`, 1), `"grant_seq":110,`, "", 1)
	e1 := bindSaved(t, e, json.RawMessage(v1))
	if e1.heldSeq() != 0 {
		t.Fatalf("a v1 member read as number %d", e1.heldSeq())
	}
	if in := e1.m.ConnectionInfo(); len(in.Grants) != 1 {
		t.Fatalf("v1 grants not loaded: %+v", in)
	}
	e1.updateN(t, 999, false, g1, g2)
	if ids := savedIDs(t, e1); len(ids) != 1 {
		t.Errorf("an event widened a v1 state: %v", ids)
	}
	e1.listingN(t, 999, false, g1, g2)
	mustPresent(t, e1, gid(2))

	for _, bad := range []string{
		strings.Replace(string(e.m.Snapshot()), `"grant_seq":110,`, "", 1), // v2 without
		strings.Replace(v1, `"v":1,`, `"v":1,"grant_seq":3,`, 1),           // v1 with
	} {
		if _, err := decodeSaved(json.RawMessage(bad), testAgent); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// TestWithoutSeq: a list or update without grant_seq, with 0, or with
// one that is not an unsigned 64-bit integer is ignored; the list counts
// as failed (paced from 15 s, doubling), tools answer vault_too_old, and
// it is logged once per session.
func TestWithoutSeq(t *testing.T) {
	for _, seq := range []string{"", `0`, `-1`, `1.5`, `"7"`, `null`, `18446744073709551616`, `true`} {
		e := newEnv(t)
		var logs bytes.Buffer
		e.m.log = slog.New(slog.NewTextHandler(&logs, nil))
		now := e.c.Now()
		g1 := grant(t, now, spec{id: gid(1)})
		body := `{"grants":[` + string(g1) + `],"suspended":false`
		if seq != "" {
			body += `,"grant_seq":` + seq
		}
		body += `}`
		e.f.list = func() *vaultconn.Response { return ok(json.RawMessage(body)) }
		refused(t, e, gid(1), ErrVaultTooOld)
		refused(t, e, gid(1), ErrVaultTooOld) // paced: not asked again yet
		if n := e.f.count("leash.grant.list"); n != 1 {
			t.Errorf("seq %s: %d lists before the pause ended", seq, n)
		}
		e.c.Add(minGap)
		refused(t, e, gid(1), ErrVaultTooOld)
		if n := e.f.count("leash.grant.list"); n != 2 {
			t.Errorf("seq %s: %d lists after 15 s", seq, n)
		}
		e.c.Add(minGap) // the second pause is 30 s
		refused(t, e, gid(1), ErrVaultTooOld)
		if n := e.f.count("leash.grant.list"); n != 2 {
			t.Errorf("seq %s: %d lists 15 s into a 30 s pause", seq, n)
		}
		if ids := savedIDs(t, e); len(ids) != 0 {
			t.Errorf("seq %s: saved %v", seq, ids)
		}
		if n := strings.Count(logs.String(), "too old"); n != 1 {
			t.Errorf("seq %s: logged %d times", seq, n)
		}

		// An update without a number removes nothing either.
		e.listingN(t, 120, false, g1)
		e.c.Add(retryMax)
		mustPresent(t, e, gid(1))
		e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "leash.grant.updated", Body: json.RawMessage(strings.Replace(body, string(g1), "", 1))}})
		if ids := savedIDs(t, e); len(ids) != 1 {
			t.Errorf("seq %s: an update without a number changed the grants: %v", seq, ids)
		}
		// Logged again in a new session.
		e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "device.session.granted", Body: json.RawMessage(`{}`)}})
		e.f.list = func() *vaultconn.Response { return ok(json.RawMessage(body)) }
		refused(t, e, gid(1), ErrVaultTooOld)
		if n := strings.Count(logs.String(), "too old"); n != 2 {
			t.Errorf("seq %s: logged %d times over two sessions", seq, n)
		}
	}
}

// TestFailedRefreshNoGrace: the 15 s during which a statement past its
// refresh time may still be presented count from the last successful
// refresh, so a failed one does not extend the old statement.
func TestFailedRefreshNoGrace(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1 := grant(t, now, spec{id: gid(1)})
	e.listing(t, false, g1)
	mustPresent(t, e, gid(1))
	e.c.Add(675e9) // the refresh time of a 900 s statement
	e.f.statusGet = func(string) *vaultconn.Response { return fail("internal") }
	refused(t, e, gid(1), ErrUnconfirmed)
	e.c.Add(1e9)
	refused(t, e, gid(1), ErrUnconfirmed)
}

// TestBackgroundLoad: the background loop refreshes a 60 s statement
// (always due) at most once a minute, and only while the grant was
// asked for within wantedFor; then not at all.
func TestBackgroundLoad(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1 := grant(t, now, spec{id: gid(1), ttl: 60e9})
	e.listing(t, false, g1)
	e.f.statusGet = statusAnswer(t, e.c, map[string]json.RawMessage{gid(1): g1})
	mustPresent(t, e, gid(1)) // wanted; refreshed once on demand
	base := e.f.count("leash.status.get")
	for i := 0; i < 60; i++ { // 5 minutes in 5 s steps
		e.c.Add(5e9)
		e.m.step(ctx)
	}
	if n := e.f.count("leash.status.get") - base; n < 4 || n > 5 {
		t.Errorf("%d background refreshes in 5 minutes", n)
	}
	e.c.Add(wantedFor)
	base = e.f.count("leash.status.get")
	for i := 0; i < 60; i++ {
		e.c.Add(5e9)
		e.m.step(ctx)
	}
	if n := e.f.count("leash.status.get") - base; n != 0 {
		t.Errorf("%d refreshes for a grant no longer wanted", n)
	}
}

// TestBindNeedsDevice: without a device id nothing could be checked as
// this agent's, so Bind fails; and no grant parses without one.
func TestBindNeedsDevice(t *testing.T) {
	m := New(Options{})
	if err := m.Bind(&fakeConn{m: m, noDevice: true}); err == nil {
		t.Fatal("bound without a device id")
	}
	var w wireGrant
	e := newEnv(t)
	if err := json.Unmarshal(grant(t, e.c.Now(), spec{id: gid(1)}), &w); err != nil {
		t.Fatal(err)
	}
	if _, err := parseGrant(&w, ""); err == nil {
		t.Error("a grant parsed without a device id")
	}
}

// TestRestartLiftsUnsetPause: a suspension learned from a forbidden is
// saved under the number held; after a restart the connector's own list
// under that number says the agent is not suspended, and the grants are
// presentable again. The same holds when a higher update arrived after
// the forbidden (saved suspended under the higher number).
func TestRestartLiftsUnsetPause(t *testing.T) {
	for _, higher := range []bool{false, true} {
		e := newEnv(t)
		base := e.c.Now()
		g1 := grant(t, base, spec{id: gid(1)})
		e.listingN(t, 180, false, g1)
		mustPresent(t, e, gid(1))
		e.c.Add(700 * time.Second)
		e.f.statusGet = func(string) *vaultconn.Response { return fail("forbidden") }
		refused(t, e, gid(1), ErrSuspended)
		seq := uint64(180)
		if higher {
			seq = 181
			base = e.c.Now()
			g1 = grant(t, base, spec{id: gid(1)})
			e.updateN(t, seq, false, g1)
			refused(t, e, gid(1), ErrSuspended)
		}
		if s, _ := ReadSaved(e.m.Snapshot(), testAgent, e.c.Now()); !s.Suspended {
			t.Fatalf("higher %v: saved as resumed", higher)
		}

		e2 := bindSaved(t, e, e.m.Snapshot())
		if !e2.m.Suspended() {
			t.Fatalf("higher %v: reloaded as resumed", higher)
		}
		refused(t, e2, gid(1), ErrSuspended) // not listed yet
		e.c.Add(listGrace)
		// The same grant, with a fresh statement.
		e2.listingN(t, seq, false, grant(t, base, spec{id: gid(1), statusAt: e.c.Now()}))
		e2.m.step(ctx) // the background loop lists at start
		mustPresent(t, e2, gid(1))
		if s, _ := ReadSaved(e2.m.Snapshot(), testAgent, e.c.Now()); s.Suspended {
			t.Errorf("higher %v: saved as suspended after the list", higher)
		}

		// The same list saying suspended suspends.
		e2.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "device.session.granted", Body: json.RawMessage(`{}`)}})
		e2.listingN(t, seq, true, grant(t, e.c.Now(), spec{id: gid(1), noStatus: true}))
		e2.m.step(ctx)
		refused(t, e2, gid(1), ErrSuspended)
	}
}

// TestEqualOwnListDiffers: the answer to the connector's own list under
// the number held must list only grants held, in their versions. One
// that does not confirms nothing and adds nothing (a suspension in it is
// taken), and the grants are listed again, paced as a failed list.
func TestEqualOwnListDiffers(t *testing.T) {
	now := time.Unix(1790856000, 0).UTC()
	g1 := grant(t, now, spec{id: gid(1)})
	g2 := grant(t, now, spec{id: gid(2)})
	g1v2 := grant(t, now, spec{id: gid(1), version: 2})
	for name, c := range map[string]struct {
		suspended bool
		grants    []json.RawMessage
		want      error
	}{
		"one more":           {false, []json.RawMessage{g1, g2}, ErrUnconfirmed},
		"one more suspended": {true, []json.RawMessage{g1, g2}, ErrUnconfirmed},
		"other grant":        {false, []json.RawMessage{g2}, ErrUnconfirmed},
		"other version":      {false, []json.RawMessage{g1v2}, ErrUnconfirmed},
	} {
		e := newEnv(t)
		e.listingN(t, 190, false, g1)
		mustPresent(t, e, gid(1))
		e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "device.session.granted", Body: json.RawMessage(`{}`)}})
		lists := e.f.count("leash.grant.list")
		e.listingN(t, 190, c.suspended, c.grants...)
		refused(t, e, gid(1), c.want)
		if n := e.f.count("leash.grant.list") - lists; n != 1 {
			t.Errorf("%s: %d lists, want 1", name, n)
		}
		refused(t, e, gid(2), nil)
		lists = e.f.count("leash.grant.list")
		if in := e.m.ConnectionInfo(); in.GrantsConfirmed {
			t.Errorf("%s: confirmed", name)
		}
		if ids := savedIDs(t, e); len(ids) != 1 || ids[0] != gid(1) {
			t.Errorf("%s: saved %v", name, ids)
		}
		if e.m.Suspended() != c.suspended {
			t.Errorf("%s: suspended %v", name, e.m.Suspended())
		}
		// Listed again after the pause, by the background loop.
		e.m.mu.Lock()
		next := e.m.nextList
		e.m.mu.Unlock()
		if !next.After(e.c.Now()) {
			t.Errorf("%s: not paced", name)
		}
		e.listingN(t, 190, false, g1)
		e.c.Add(listGrace + time.Second)
		e.m.step(ctx)
		if n := e.f.count("leash.grant.list") - lists; n != 1 {
			t.Errorf("%s: %d lists after the pause, want 1", name, n)
		}
		mustPresent(t, e, gid(1)) // that list matches and says not suspended
	}
}

// TestEqualOwnListDiffersMidSession: grants confirmed in this session
// stop being presented when the connector's own list under the same
// number lists a grant not held.
func TestEqualOwnListDiffersMidSession(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1, g2 := grant(t, now, spec{id: gid(1)}), grant(t, now, spec{id: gid(2)})
	e.listingN(t, 310, false, g1)
	mustPresent(t, e, gid(1))
	e.listingN(t, 310, false, g1, g2)
	e.m.Relist()
	e.m.step(ctx)
	if in := e.m.ConnectionInfo(); in.GrantsConfirmed {
		t.Error("still confirmed")
	}
	refused(t, e, gid(1), ErrUnconfirmed)
	refused(t, e, gid(2), nil)
}

// TestEqualOwnListNarrows: an expiry takes no number, so the connector's
// own list under the number held may omit grants held. Those go (and
// are saved gone); the rest are confirmed. A list omitting all of them
// and saying suspended suspends.
func TestEqualOwnListNarrows(t *testing.T) {
	e := newEnv(t)
	start := e.c.Now()
	g1 := grant(t, start, spec{id: gid(1), exp: start.Add(10 * time.Minute)})
	g2 := grant(t, start, spec{id: gid(2)})
	e.listingN(t, 320, false, g1, g2)
	mustPresent(t, e, gid(1))
	mustPresent(t, e, gid(2))
	e.c.Add(11 * time.Minute) // gid(1) expires; the vault drops it
	e.f.statusGet = statusAnswer(t, e.c, map[string]json.RawMessage{gid(2): g2})
	e.listingN(t, 320, false, g2)
	e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "device.session.granted", Body: json.RawMessage(`{}`)}})
	mustPresent(t, e, gid(2))
	refused(t, e, gid(1), ErrNotGranted)
	if ids := savedIDs(t, e); len(ids) != 1 || ids[0] != gid(2) {
		t.Errorf("saved %v", ids)
	}
	if s := e.heldSeq(); s != 320 {
		t.Errorf("held number %d", s)
	}

	// The vault's clock ahead: it omits a grant still current here.
	e.listingN(t, 320, true)
	e.m.Relist()
	e.m.step(ctx)
	if !e.m.Suspended() {
		t.Error("not suspended")
	}
	if ids := savedIDs(t, e); len(ids) != 0 {
		t.Errorf("saved %v", ids)
	}
	refused(t, e, gid(2), ErrSuspended)
}

// TestSessionEndedForgetsLists: the answer to a list sent before
// device.session.ended does not confirm the grants, even when no
// device.session.granted reaches Apply before it.
func TestSessionEndedForgetsLists(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1 := grant(t, now, spec{id: gid(1)})
	e.listingN(t, 200, false, g1)
	mustPresent(t, e, gid(1))
	const id = "01JB2Z6V9K3M4N5P6Q7R8S9TVV"
	e.m.mu.Lock()
	e.m.lists[id] = e.m.gen
	e.m.mu.Unlock()
	e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "device.session.ended", Body: json.RawMessage(`{}`)}})
	e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "leash.grant.list", Re: id, OK: true, Body: setN(t, 200, false, g1)}})
	if in := e.m.ConnectionInfo(); in.GrantsConfirmed {
		t.Error("confirmed by a list sent before the session ended")
	}
}

// TestSessionMsgReapplied: device.session.granted and .ended applied
// again under the same inner id (a retried save) change nothing: the
// lists' pacing and the lists sent since are kept. Another id applies.
func TestSessionMsgReapplied(t *testing.T) {
	e := newEnv(t)
	granted := vaultconn.Message{ID: nextULID(), Type: "device.session.granted", Body: json.RawMessage(`{}`)}
	e.m.Apply([]vaultconn.Message{granted})
	next := e.c.Now().Add(time.Minute)
	const sent = "01JB2Z6V9K3M4N5P6Q7R8S9TWW"
	set := func() {
		e.m.mu.Lock()
		e.m.listFails, e.m.nextList = 3, next
		e.m.lists[sent] = e.m.gen
		e.m.mu.Unlock()
	}
	kept := func() bool {
		e.m.mu.Lock()
		defer e.m.mu.Unlock()
		_, ok := e.m.lists[sent]
		return e.m.listFails == 3 && e.m.nextList.Equal(next) && ok
	}
	set()
	e.m.Apply([]vaultconn.Message{granted})
	if !kept() {
		t.Error("granted applied again reset the pacing")
	}
	e.m.Apply([]vaultconn.Message{{ID: nextULID(), Type: "device.session.granted", Body: json.RawMessage(`{}`)}})
	if kept() {
		t.Error("a new granted did not reset the pacing")
	}
	ended := vaultconn.Message{ID: nextULID(), Type: "device.session.ended", Body: json.RawMessage(`{}`)}
	e.m.Apply([]vaultconn.Message{ended})
	set()
	e.m.Apply([]vaultconn.Message{granted, ended})
	if !kept() {
		t.Error("granted and ended applied again forgot the lists")
	}
}

// TestEqualSkipsDeadAndSuspended: an equal-numbered set brings no
// statement for a grant answered not_found, nor any while suspended.
func TestEqualSkipsDeadAndSuspended(t *testing.T) {
	e := newEnv(t)
	start := e.c.Now()
	g1, g2 := grant(t, start, spec{id: gid(1)}), grant(t, start, spec{id: gid(2)})
	e.listingN(t, 210, false, g1, g2)
	mustPresent(t, e, gid(1))
	mustPresent(t, e, gid(2))
	e.c.Add(700 * time.Second)
	e.f.statusGet = func(string) *vaultconn.Response { return fail("not_found") }
	refused(t, e, gid(1), ErrNotGranted)
	stmt := func(id string) *statement {
		e.m.mu.Lock()
		defer e.m.mu.Unlock()
		return e.m.statements[id]
	}
	before2 := stmt(gid(2))
	fresh := func() []json.RawMessage {
		now := e.c.Now()
		return []json.RawMessage{grant(t, start, spec{id: gid(1), statusAt: now}), grant(t, start, spec{id: gid(2), statusAt: now})}
	}
	e.updateN(t, 210, false, fresh()...)
	if stmt(gid(1)) != nil {
		t.Error("a statement taken for a grant answered not_found")
	}
	if st := stmt(gid(2)); st == nil || st == before2 {
		t.Error("no fresh statement taken for the grant in force")
	}

	e.c.Add(time.Second)
	e.f.statusGet = func(string) *vaultconn.Response { return fail("forbidden") }
	e.m.mu.Lock()
	e.m.fetched, e.m.refreshed = map[string]time.Time{}, map[string]time.Time{}
	e.m.mu.Unlock()
	if err := e.m.refresh(ctx, gid(2)); !errors.Is(err, ErrSuspended) {
		t.Fatalf("refresh: %v", err)
	}
	e.updateN(t, 210, false, fresh()...)
	if stmt(gid(1)) != nil || stmt(gid(2)) != nil {
		t.Error("a statement taken while suspended")
	}
}

// TestStaleEqualListSuspends: the answer to a list sent before a mark,
// under the number held and listing the grants held, still suspends if
// it says so (it may only narrow).
func TestStaleEqualListSuspends(t *testing.T) {
	e := newEnv(t)
	now := e.c.Now()
	g1, g2 := grant(t, now, spec{id: gid(1)}), grant(t, now, spec{id: gid(2)})
	e.listingN(t, 220, false, g1, g2)
	mustPresent(t, e, gid(1))
	e.c.Add(700 * time.Second)
	e.f.statusGet = func(string) *vaultconn.Response { return fail("not_found") }
	refused(t, e, gid(2), ErrNotGranted) // a mark: the next list is stale
	e.staleList(t, 220, true, g1, g2)
	if !e.m.Suspended() {
		t.Error("not suspended by a stale equal list saying so")
	}
	if s, _ := ReadSaved(e.m.Snapshot(), testAgent, e.c.Now()); !s.Suspended {
		t.Error("saved as resumed")
	}
}

// TestStaleEqualListNarrows: the answer to a list sent before a mark,
// under the number held, removes the grants it omits (an expiry) and
// keeps the mark; after a restart, the own list under that number
// confirms what it lists.
func TestStaleEqualListNarrows(t *testing.T) {
	e := newEnv(t)
	start := e.c.Now()
	g1 := grant(t, start, spec{id: gid(1), exp: start.Add(10 * time.Minute)})
	g2 := grant(t, start, spec{id: gid(2)})
	e.listingN(t, 330, false, g1, g2)
	mustPresent(t, e, gid(1))
	mustPresent(t, e, gid(2))
	e.c.Add(700 * time.Second) // gid(1) expires; the vault drops it
	e.f.statusGet = func(string) *vaultconn.Response { return fail("not_found") }
	refused(t, e, gid(2), ErrNotGranted) // a mark: the next list is stale
	e.staleList(t, 330, false, g2)
	// Checked on the saved member itself: ReadSaved leaves out expired
	// grants.
	s, err := decodeSaved(e.m.Snapshot(), testAgent)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.grants) != 1 || s.grants[0].ID != gid(2) {
		t.Errorf("saved %d grants", len(s.grants))
	}
	refused(t, e, gid(2), ErrNotGranted)

	e2 := bindSaved(t, e, e.m.Snapshot())
	e.c.Add(listGrace)
	e2.listingN(t, 330, false, grant(t, start, spec{id: gid(2), statusAt: e.c.Now()}))
	e2.m.step(ctx)
	mustPresent(t, e2, gid(2))
}

// TestMissedSuspension: a suspension whose set arrives after the set
// that resumed the agent (out of order) was never in force here: its
// grant_seq is kept (MissedSuspension), the latest. A suspension seen in
// force, a set delivered again, or a higher number alone (the vault's
// one counter serves all its agents) is not. Both with the grants'
// number known (a list applied) and while it is not (sets applied only
// as narrowings).
func TestMissedSuspension(t *testing.T) {
	for _, known := range []bool{true, false} {
		t.Run(map[bool]string{true: "number known", false: "number not known"}[known], func(t *testing.T) {
			e := newEnv(t)
			now := e.c.Now()
			g1 := grant(t, now, spec{id: gid(1)})
			susp := grant(t, now, spec{id: gid(1), noStatus: true})
			if known {
				e.listingN(t, 80, false, g1)
				mustPresent(t, e, gid(1))
			}
			e.updateN(t, 85, false, g1) // a jump: other agents' changes
			if got := e.m.GrantSeq(); got != 85 {
				t.Fatalf("GrantSeq %d, want 85", got)
			}
			if n := e.m.MissedSuspension(); n != 0 {
				t.Fatalf("a jump counted: %d", n)
			}
			e.updateN(t, 87, false, g1) // resumed, its suspension (86) not seen
			e.updateN(t, 86, true, susp)
			if n := e.m.MissedSuspension(); n != 86 {
				t.Fatalf("missed suspension: %d, want 86", n)
			}
			if e.m.Suspended() || e.m.GrantSeq() != 87 {
				t.Errorf("the older set was applied: suspended %v, seq %d", e.m.Suspended(), e.m.GrantSeq())
			}
			e.updateN(t, 86, true, susp) // again
			e.updateN(t, 84, true, susp) // older than one seen suspended
			if n := e.m.MissedSuspension(); n != 86 {
				t.Errorf("delivered again, or an older one: %d", n)
			}
			e.updateN(t, 88, true, susp) // seen in force
			e.updateN(t, 90, false, g1)
			e.updateN(t, 88, true, susp) // its copy, late
			if n := e.m.MissedSuspension(); n != 86 {
				t.Errorf("a suspension seen in force, delivered again late: %d", n)
			}
			e.updateN(t, 89, true, susp) // a later one, missed
			if n := e.m.MissedSuspension(); n != 89 {
				t.Errorf("the latest missed: %d, want 89", n)
			}
		})
	}
}

// TestListNow: ListNow sends a list of its own even while another is in
// flight and while failed lists are paced, applies its answer as any
// list's, and opens only on suspended false.
func TestListNow(t *testing.T) {
	t.Run("answers", func(t *testing.T) {
		for _, c := range []struct {
			name string
			resp func(t *testing.T, e *env) *vaultconn.Response
			want error
			susp bool
		}{
			{"not suspended", func(t *testing.T, e *env) *vaultconn.Response {
				return ok(setN(t, 90, false, grant(t, e.c.Now(), spec{id: gid(1), version: 2})))
			}, nil, false},
			{"suspended", func(t *testing.T, e *env) *vaultconn.Response {
				return ok(setN(t, 90, true, grant(t, e.c.Now(), spec{id: gid(1), version: 2, noStatus: true})))
			}, ErrSuspended, true},
			{"forbidden", func(*testing.T, *env) *vaultconn.Response { return fail("forbidden") }, ErrSuspended, true},
			{"held", func(*testing.T, *env) *vaultconn.Response { return fail("owner_check_required") }, access.ErrOwnerCheck, false},
			{"session_required", func(*testing.T, *env) *vaultconn.Response { return fail("session_required") }, ErrNoSession, false},
			{"other error", func(*testing.T, *env) *vaultconn.Response { return fail("internal_error") }, ErrUnconfirmed, false},
			{"no grant_seq", func(*testing.T, *env) *vaultconn.Response {
				return ok(json.RawMessage(`{"grants":[],"suspended":false}`))
			}, ErrVaultTooOld, false},
			{"no suspended member", func(*testing.T, *env) *vaultconn.Response {
				return ok(json.RawMessage(`{"grants":[],"grant_seq":90}`))
			}, ErrUnconfirmed, false},
			// OK and suspended false, but not what is held: Apply did not
			// take it.
			{"older than the set held", func(t *testing.T, e *env) *vaultconn.Response {
				return ok(setN(t, 70, false, grant(t, e.c.Now(), spec{id: gid(1)})))
			}, ErrUnconfirmed, false},
			{"a grant in an older version", func(t *testing.T, e *env) *vaultconn.Response {
				return ok(setN(t, 90, false, grant(t, e.c.Now(), spec{id: gid(1), version: 1})))
			}, ErrUnconfirmed, false},
		} {
			t.Run(c.name, func(t *testing.T) {
				e := newEnv(t)
				e.listingN(t, 80, false, grant(t, e.c.Now(), spec{id: gid(1), version: 2}))
				mustPresent(t, e, gid(1))
				r := c.resp(t, e)
				e.f.mu.Lock()
				e.f.list = func() *vaultconn.Response { return r }
				e.f.mu.Unlock()
				err := e.m.ListNow(context.Background())
				if !errors.Is(err, c.want) || c.want == nil && err != nil {
					t.Errorf("got %v, want %v", err, c.want)
				}
				if e.m.Suspended() != c.susp {
					t.Errorf("suspended %v, want %v (applied as any list)", e.m.Suspended(), c.susp)
				}
				if c.name == "forbidden" {
					// The list that follows is paced, as after a failed one.
					e.m.mu.Lock()
					paced := e.m.listFails > 0 && e.m.nextList.After(e.c.Now())
					e.m.mu.Unlock()
					if !paced {
						t.Error("the next list is not paced")
					}
				}
			})
		}
	})
	// Another list of the process's, applied between ListNow's answer
	// and its reading, changes the shared flags; ListNow reads its own
	// list's outcome.
	t.Run("another list between", func(t *testing.T) {
		for _, c := range []struct {
			name        string
			mine, other uint64 // the two answers' grant_seq (80 held; 0: none)
			// first: the other is applied before its own, not after.
			first bool
			want  error
			// mineVer: the version of grant 1 in its own answer (0: 1,
			// as held).
			mineVer uint64
		}{
			// Its own is taken; the other's, older, asks for a list.
			{"its own taken, the other refused", 90, 70, false, nil, 0},
			// The other, sent after it but applied first, is refused (and
			// asks for a list): its own, applied next, is still taken.
			{"the other refused first, its own taken", 90, 70, true, nil, 0},
			// Its own, older, is refused; the other, sent after it, is
			// taken (and clears the shared request for a list).
			{"its own refused, the other taken", 70, 95, false, ErrUnconfirmed, 0},
			// The other, without grant_seq, is applied after its own and
			// before it is read: its own is still taken.
			{"its own taken, the other too old", 90, 0, false, nil, 0},
			// The other, without grant_seq, is applied first: its own,
			// applied next, is still taken.
			{"the other too old first, its own taken", 90, 0, true, nil, 0},
			// Its own, without grant_seq, is too old, whatever the other
			// did since.
			{"its own too old, the other taken", 0, 95, false, ErrVaultTooOld, 0},
			// Its own, under the number held, lists grant 1 in another
			// version (not trusted, nor asking for a list itself); the
			// other is taken.
			{"its own differs under the same number, the other taken", 80, 95, false, ErrUnconfirmed, 2},
		} {
			t.Run(c.name, func(t *testing.T) {
				e := newEnv(t)
				e.listingN(t, 80, false, grant(t, e.c.Now(), spec{id: gid(1)}))
				mustPresent(t, e, gid(1))
				before := e.f.count("leash.grant.list")
				var n int
				e.f.mu.Lock()
				e.f.list = func() *vaultconn.Response {
					e.f.mu.Lock()
					n++
					seq, ver := c.mine, c.mineVer
					if n > 1 {
						seq, ver = c.other, 0
					}
					e.f.mu.Unlock()
					return ok(setN(t, seq, false, grant(t, e.c.Now(), spec{id: gid(1), version: ver})))
				}
				other := func() {
					e.m.mu.Lock()
					conn := e.m.conn
					e.m.mu.Unlock()
					_, _ = e.m.listOnce(context.Background(), conn)
				}
				if c.first {
					e.f.beforeList = other
				} else {
					e.f.afterList = other
				}
				e.f.mu.Unlock()
				err := e.m.ListNow(context.Background())
				if !errors.Is(err, c.want) || c.want == nil && err != nil {
					t.Errorf("got %v, want %v", err, c.want)
				}
				if got := e.f.count("leash.grant.list") - before; got != 2 {
					t.Errorf("%d lists answered, want 2", got)
				}
			})
		}
	})
	t.Run("not the one in flight", func(t *testing.T) {
		e := newEnv(t)
		release := make(chan struct{})
		var n int
		e.f.mu.Lock()
		e.f.list = func() *vaultconn.Response {
			e.f.mu.Lock()
			n++
			first := n == 1
			e.f.mu.Unlock()
			if first {
				<-release
			}
			return ok(setN(t, 95, false))
		}
		e.f.mu.Unlock()
		go func() { _ = e.m.List(context.Background()) }()
		for e.f.count("leash.grant.list") < 1 {
			time.Sleep(time.Millisecond)
		}
		if err := e.m.ListNow(context.Background()); err != nil {
			t.Errorf("ListNow: %v", err)
		}
		if got := e.f.count("leash.grant.list"); got != 2 {
			t.Errorf("%d lists sent, want ListNow's own", got)
		}
		close(release)
	})
	t.Run("not paced", func(t *testing.T) {
		e := newEnv(t)
		e.f.mu.Lock()
		e.f.list = func() *vaultconn.Response { return fail("internal_error") }
		e.f.mu.Unlock()
		for range 3 {
			_ = e.m.ListNow(context.Background())
		}
		if got := e.f.count("leash.grant.list"); got != 3 {
			t.Errorf("%d lists sent while paced, want 3", got)
		}
	})
}
