package access

import (
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/pairing"
)

// Unanswered (AGENT-PLAN §4.4, a locked vault): a request the vault left
// unanswered, with nothing at all from it since, makes the session
// suspect, as after a resume; the next Ensure checks it with
// vault.status, and the session the vault names is live again. Nothing
// is sent to the phone for it.
func TestUnansweredMakesSuspect(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)}
	f, _, m := setup(live)
	sent := time.Now()
	m.Unanswered(sent)
	if !m.Suspected() {
		t.Fatal("not suspect after a request in silence")
	}
	if f.count("vault.status")+f.count("device.session.request") != 0 {
		t.Fatal("sent something at the deadline")
	}
	// The vault answers again (unlocked): its vault.status names the
	// session, which is used without asking the phone.
	f.answer("vault.status", ok(`{"owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"`+t0.Add(time.Hour).Format(time.RFC3339)+`"}}`))
	if err := ensure(t, m); err != nil {
		t.Fatal(err)
	}
	if m.Suspected() || f.count("vault.status") != 1 || f.count("device.session.request") != 0 {
		t.Fatalf("suspect %v, vault.status %d, device.session.request %d", m.Suspected(), f.count("vault.status"), f.count("device.session.request"))
	}
}

// Contact from the vault after the request was sent shows it is
// unlocked: the request was only slow, and nothing changes. Contact
// from before it counts for nothing.
func TestUnansweredAfterContact(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)}
	f, _, m := setup(live)
	// Start's suspicion is not part of this test.
	m.mu.Lock()
	m.suspect = false
	m.mu.Unlock()
	sent := time.Now()
	f.setContact(sent.Add(time.Millisecond))
	m.Unanswered(sent)
	if m.Suspected() {
		t.Fatal("suspect although the vault sent something after the request")
	}
	f.setContact(sent.Add(-time.Second))
	m.Unanswered(sent)
	if !m.Suspected() {
		t.Fatal("not suspect after contact from before the request only")
	}
}

// A held vault answers: the hold is what it said (owner_check_required
// through OnAnswer), and its answers are contact, so even an Unanswered
// for a request sent before them changes nothing: the session stays as
// it was, live and held.
func TestHeldVaultStaysLive(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)}
	f, _, m := setup(live)
	m.mu.Lock()
	m.suspect = false
	m.mu.Unlock()
	sent := time.Now()
	f.setContact(sent.Add(time.Millisecond))
	m.OnAnswer("owner_check_required", live)
	m.Unanswered(sent)
	if m.Suspected() || !m.Held() || f.Access() != live {
		t.Fatalf("suspect %v held %v access %+v", m.Suspected(), m.Held(), f.Access())
	}
}

// Contact at the moment the request was sent counts as contact (a tie on
// a coarse clock is not silence); a moment before it does not.
func TestUnansweredTie(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)}
	f, _, m := setup(live)
	m.mu.Lock()
	m.suspect = false
	m.mu.Unlock()
	sent := time.Now()
	f.setContact(sent)
	m.Unanswered(sent)
	if m.Suspected() {
		t.Fatal("suspect on contact equal to the send")
	}
	f.setContact(sent.Add(-time.Nanosecond))
	m.Unanswered(sent)
	if !m.Suspected() {
		t.Fatal("not suspect on contact just before the send")
	}
}
