package access

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// A session live on this computer's clock is not used after Suspect until
// a vault.status answers; the session it names decides, with the vault's
// own expiry; nothing is sent to the phone for it.
func TestSuspectVerifiedByStatus(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)}
	f, _, m := setup(live)
	f.answer("vault.status", ok(`{"vault_id":"v","owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"`+t0.Add(30*time.Minute).Format(time.RFC3339)+`"}}`))
	m.Suspect()
	if !m.Suspected() {
		t.Fatal("not suspect after Suspect")
	}
	if err := ensure(t, m); err != nil {
		t.Fatal(err)
	}
	if f.count("vault.status") != 1 || f.count("device.session.request") != 0 || f.count("leash.grant.list") != 0 {
		t.Fatalf("sent %v", f.sent)
	}
	if got := f.Access(); got.SessionID != "s1" || !got.ExpiresAt.Equal(t0.Add(30*time.Minute)) {
		t.Fatalf("session %+v, want the vault's", got)
	}
	if m.Suspected() {
		t.Fatal("still suspect after the vault answered")
	}
	// Then it is used as usual: no more vault.status.
	if err := ensure(t, m); err != nil || f.count("vault.status") != 1 {
		t.Fatalf("%v, %v", err, f.sent)
	}
}

// The vault says the session ended (null) while the computer slept: it is
// none, and only then does the usual request go out.
func TestSuspectSessionEnded(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)}
	f, _, m := setup(live)
	f.answer("vault.status", ok(`{"owner_check":{"state":"ok"},"session":null}`))
	m.Suspect()
	if err := ensure(t, m); !errors.Is(err, ErrAccessRequested) {
		t.Fatalf("Ensure = %v, want access_requested", err)
	}
	if f.Access().State != pairing.AccessNone {
		t.Fatalf("session %+v, want none", f.Access())
	}
	if f.count("vault.status") != 1 || f.count("device.session.request") != 1 {
		t.Fatalf("sent %v", f.sent)
	}
}

// While the vault doesn't answer, the session stays suspect and is not
// used: each Ensure says the vault did not answer and tries again.
func TestSuspectUnreachable(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)}
	f, _, m := setup(live)
	m.Suspect()
	for i := 0; i < 2; i++ {
		if err := ensure(t, m); !errors.Is(err, ErrUnreachable) {
			t.Fatalf("Ensure %d = %v, want vault_unreachable", i, err)
		}
	}
	if !m.Suspected() || f.count("vault.status") != 2 || f.count("device.session.request") != 0 {
		t.Fatalf("suspect %v, sent %v", m.Suspected(), f.sent)
	}
	// A status that names no session (a vault before VAULT-MESSAGING
	// 0.41.0) teaches nothing: still suspect.
	f.answer("vault.status", ok(`{"owner_check":{"state":"ok"}}`))
	if err := ensure(t, m); !errors.Is(err, errStatusNoSession) || err.Error() != errStatusNoSession.Text || !m.Suspected() {
		t.Fatalf("a status without session: %v, suspect %v", err, m.Suspected())
	}
}

// Tool calls that arrive during the check wait for it and take its
// outcome: one vault.status for all of them.
func TestCallersDuringVerify(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)}
	f, _, m := setup(live)
	f.answer("vault.status", ok(`{"owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"`+t0.Add(time.Hour).Format(time.RFC3339)+`"}}`))
	block := make(chan struct{})
	f.mu.Lock()
	f.block = block
	f.mu.Unlock()
	m.Suspect()
	var wg sync.WaitGroup
	errs := make([]error, 5)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = m.Ensure(context.Background())
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(block)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	if n := f.count("vault.status"); n != 1 {
		t.Fatalf("%d vault.status for 5 callers", n)
	}
}

// A suspicion that comes while a check is on its way is not cleared by
// that check's answer: the caller checks again, after it.
func TestSuspectAgainDuringVerify(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)}
	f, _, m := setup(live)
	block := make(chan struct{})
	f.answer("vault.status", func() (*vaultconn.Response, error) {
		<-block
		return ok(`{"owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"` + t0.Add(time.Hour).Format(time.RFC3339) + `"}}`)()
	})
	m.Suspect()
	done := make(chan error, 1)
	go func() { done <- m.Ensure(context.Background()) }()
	for end := time.Now().Add(5 * time.Second); f.count("vault.status") == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			close(block)
			t.Fatal("no vault.status was sent")
		}
	}
	m.Suspect() // a second resume while the first check waits
	close(block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := f.count("vault.status"); n != 2 {
		t.Fatalf("%d vault.status: the later suspicion was cleared by the check sent before it", n)
	}
	if m.Suspected() {
		t.Fatal("still suspect after a check sent after the last suspicion")
	}
}

// The vault's owner check in the same answer is taken too, with the
// status hook (the grants' hold).
func TestVerifyTakesOwnerCheck(t *testing.T) {
	f, _, m := setup(none)
	f.answer("vault.status", ok(`{"owner_check":{"state":"held"},"session":null}`))
	var hooked string
	m.SetStatusHook(func(s string) { hooked = s })
	m.Suspect()
	if err := ensure(t, m); !errors.Is(err, ErrOwnerCheck) {
		t.Fatalf("Ensure = %v, want owner_check_required", err)
	}
	if !m.Held() || hooked != "held" {
		t.Fatalf("held %v, hook %q", m.Held(), hooked)
	}
}

func TestJumped(t *testing.T) {
	for _, c := range []struct {
		wall, mono time.Duration
		want       bool
	}{
		{15 * time.Second, 15 * time.Second, false},
		{15*time.Second + ClockJump, 15 * time.Second, false},
		{15*time.Second + ClockJump + time.Millisecond, 15 * time.Second, true}, // set forward, or slept
		{15*time.Second - ClockJump - time.Millisecond, 15 * time.Second, true}, // set back
		{2 * time.Hour, 15 * time.Second, true},                                 // slept two hours
	} {
		if got := jumped(c.wall, c.mono); got != c.want {
			t.Errorf("jumped(%v, %v) = %v", c.wall, c.mono, got)
		}
	}
}

// fakeClocks is a wall and a monotonic clock the test moves.
type fakeClocks struct {
	mu   sync.Mutex
	wall time.Time
	mono time.Duration
}

func (c *fakeClocks) read() (time.Time, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall, c.mono
}

func (c *fakeClocks) step(w, mo time.Duration) {
	c.mu.Lock()
	c.wall, c.mono = c.wall.Add(w), c.mono+mo
	c.mu.Unlock()
}

// Ensure itself looks at the clocks before it uses the session: a call
// that arrives at the jump, before WatchClock's next look, checks with
// the vault first.
func TestEnsureSeesJump(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)}
	for _, c := range []struct {
		name       string
		wall, mono time.Duration
	}{
		{"set forward", 2 * time.Minute, time.Second},
		{"set back", -2 * time.Minute, time.Second},
		{"slept", 3 * time.Hour, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, _, m := setup(live)
			f.answer("vault.status", ok(`{"owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"`+t0.Add(time.Hour).Format(time.RFC3339)+`"}}`))
			clocks := &fakeClocks{wall: t0}
			m.setClock(clocks.read)
			if err := ensure(t, m); err != nil || f.count("vault.status") != 0 {
				t.Fatalf("before the jump: %v, sent %v", err, f.sent)
			}
			clocks.step(c.wall, c.mono)
			if err := ensure(t, m); err != nil {
				t.Fatal(err)
			}
			if f.count("vault.status") != 1 || f.count("device.session.request") != 0 {
				t.Fatalf("after the jump: sent %v", f.sent)
			}
			// The jump is taken as the new base: no second check for it.
			if err := ensure(t, m); err != nil || f.count("vault.status") != 1 {
				t.Fatalf("again: %v, sent %v", err, f.sent)
			}
		})
	}
}

// The vault names a current session whose end this computer's clock,
// set forward, puts in the past: it is used, and nothing is asked of the
// phone.
func TestVaultLiveSessionOverLocalClock(t *testing.T) {
	f, c, m := setup(pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)})
	f.answer("vault.status", ok(`{"owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"`+t0.Add(time.Hour).Format(time.RFC3339)+`"}}`))
	c.add(2 * time.Hour) // the clock was set two hours forward
	m.Suspect()
	if err := ensure(t, m); err != nil {
		t.Fatalf("Ensure = %v, want the vault's session used", err)
	}
	if f.count("device.session.request") != 0 {
		t.Fatalf("asked the phone: %v", f.sent)
	}
}

// Verify checks with the vault while suspect and never asks for a
// session; when not suspect it sends nothing.
func TestVerify(t *testing.T) {
	f, _, m := setup(none)
	f.answer("vault.status", ok(`{"owner_check":{"state":"ok"},"session":null}`))
	if err := m.Verify(context.Background()); err != nil || len(f.sent) != 0 {
		t.Fatalf("not suspect: %v, sent %v", err, f.sent)
	}
	m.Suspect()
	if err := m.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.count("vault.status") != 1 || f.count("device.session.request") != 0 || m.Suspected() {
		t.Fatalf("sent %v, suspect %v", f.sent, m.Suspected())
	}
	m.Suspect()
	f.answer("vault.status", nil)
	if err := m.Verify(context.Background()); !errors.Is(err, ErrUnreachable) || !m.Suspected() {
		t.Fatalf("unreachable: %v, suspect %v", err, m.Suspected())
	}
}

// WatchClock marks the session suspect when the wall clock moves apart
// from the monotonic one, and not otherwise.
func TestWatchClock(t *testing.T) {
	_, _, m := setup(none)
	var mu sync.Mutex
	wall, mono := t0, time.Duration(0)
	m.setClock(func() (time.Time, time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		return wall, mono
	})
	m.clockEvery = 10 * time.Millisecond
	step := func(w, mo time.Duration) {
		mu.Lock()
		wall, mono = wall.Add(w), mono+mo
		mu.Unlock()
		time.Sleep(50 * time.Millisecond)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); m.WatchClock(ctx) }()
	defer func() { cancel(); <-done }()
	time.Sleep(20 * time.Millisecond)
	if !m.Watching() {
		t.Fatal("Watching false while WatchClock runs")
	}
	// The field is read, not Suspected, which looks at the clocks itself:
	// this tests WatchClock's own look.
	suspect := func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.suspect
	}
	step(time.Second, time.Second)
	if suspect() {
		t.Fatal("suspect with the clocks together")
	}
	step(3*time.Hour, time.Second) // a sleep, or the clock set forward
	if !suspect() {
		t.Fatal("WatchClock did not mark the session suspect after the wall clock jumped")
	}
}

// An end that lands while the check is on its way wins: the session the
// vault named is not used, though the vault called it live.
func TestVerifyLosesToEndEvent(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)}
	f, _, m := setup(live)
	block := make(chan struct{})
	f.answer("vault.status", func() (*vaultconn.Response, error) {
		<-block
		return ok(`{"owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"` + t0.Add(time.Hour).Format(time.RFC3339) + `"}}`)()
	})
	m.Suspect()
	done := make(chan error, 1)
	go func() { done <- m.Ensure(context.Background()) }()
	for end := time.Now().Add(5 * time.Second); f.count("vault.status") == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			close(block)
			t.Fatal("no vault.status was sent")
		}
	}
	// device.session.ended, saved by vaultconn while the check waits.
	f.SetAccess(pairing.Access{State: pairing.AccessNone})
	m.OnEvent(vaultconn.Event{Type: "device.session.ended", Body: []byte(`{"reason":"ended"}`)})
	close(block)
	if err := <-done; err == nil {
		t.Fatal("Ensure used the session an end event had ended")
	}
	if f.Access().State != pairing.AccessNone {
		t.Fatalf("session %+v, want none", f.Access())
	}
}

// With the clock set forward, the session the vault named live is used
// on every call, not only the first, without asking the phone; until the
// vault answers session_required.
func TestVaultNamedSessionKept(t *testing.T) {
	f, c, m := setup(pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)})
	f.answer("vault.status", ok(`{"owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"`+t0.Add(time.Hour).Format(time.RFC3339)+`"}}`))
	c.add(2 * time.Hour)
	m.Suspect()
	for i := 0; i < 3; i++ {
		if err := ensure(t, m); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if f.count("device.session.request") != 0 || f.count("vault.status") != 1 {
		t.Fatalf("sent %v", f.sent)
	}
	// The vault says the session ended: then the usual request.
	m.OnAnswer("session_required", m.Snapshot())
	if err := ensure(t, m); !errors.Is(err, ErrAccessRequested) {
		t.Fatalf("after session_required: %v", err)
	}
	if f.count("device.session.request") != 1 {
		t.Fatalf("sent %v", f.sent)
	}
}

// Start checks a suspect session with vault.status at once (not the
// grant-list probe), so nothing waits for a tool call.
func TestStartVerifiesSuspect(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)}
	f, _, m := setup(live)
	f.answer("vault.status", ok(`{"owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"`+t0.Add(time.Hour).Format(time.RFC3339)+`"}}`))
	m.Suspect()
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.count("vault.status") != 1 || f.count("leash.grant.list") != 0 || m.Suspected() {
		t.Fatalf("sent %v, suspect %v", f.sent, m.Suspected())
	}
}

// With a correct clock (the vault's expires_at still ahead of it when
// the vault named the session), the session ends at its expires_at as
// usual: past it, the usual request goes out; it is not held on the
// vault's word.
func TestVaultNamedEndsAtExpiryWithGoodClock(t *testing.T) {
	f, c, m := setup(pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)})
	f.answer("vault.status", ok(`{"owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"`+t0.Add(30*time.Minute).Format(time.RFC3339)+`"}}`))
	m.Suspect()
	if err := ensure(t, m); err != nil {
		t.Fatal(err)
	}
	if m.VaultNamed(f.Access()) {
		t.Fatal("held on the vault's word though the clock agreed")
	}
	c.add(31 * time.Minute) // past the session's end, the clock still right
	if err := ensure(t, m); !errors.Is(err, ErrAccessRequested) {
		t.Fatalf("past its end: %v, want the usual request", err)
	}
	if f.count("device.session.request") != 1 {
		t.Fatalf("sent %v", f.sent)
	}
}

// clockAhead: the saved session s1 ends at t0+1h, the vault names it live
// with that end, and this computer's clock is two hours ahead; the
// monotonic clock is the test's. It returns after the first check, with
// the session held on the vault's word.
func clockAhead(t *testing.T) (*fakeConn, *Manager, *fakeClocks) {
	t.Helper()
	f, c, m := setup(pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)})
	f.answer("vault.status", ok(`{"owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"`+t0.Add(time.Hour).Format(time.RFC3339)+`"}}`))
	c.add(2 * time.Hour)
	clocks := &fakeClocks{wall: t0}
	m.setClock(clocks.read)
	m.Suspect()
	if err := ensure(t, m); err != nil {
		t.Fatal(err)
	}
	if !m.VaultNamed(f.Access()) {
		t.Fatal("not held on the vault's word with the clock two hours ahead")
	}
	return f, m, clocks
}

// The vault's word holds for VaultWord on the monotonic clock only: a
// session that then ended by expiry sends no event, so past it the session
// is suspect again, and its next use checks it with vault.status (no
// request to the phone).
func TestVaultWordLapses(t *testing.T) {
	f, m, clocks := clockAhead(t)
	clocks.step(VaultWord-time.Second, VaultWord-time.Second)
	if !m.VaultNamed(f.Access()) {
		t.Fatal("the vault's word lapsed before VaultWord")
	}
	d := m.DoubtCount()
	clocks.step(2*time.Second, 2*time.Second) // past VaultWord; the clocks together
	if m.VaultNamed(f.Access()) {
		t.Fatal("the vault's word still holds past VaultWord")
	}
	if !m.Suspected() {
		t.Fatal("not suspect once the vault's word lapsed")
	}
	if m.DoubtCount() != d {
		t.Fatal("the lapse counted a doubt: it is no evidence of a sleep")
	}
	if err := ensure(t, m); err != nil {
		t.Fatal(err)
	}
	if f.count("vault.status") != 2 || f.count("device.session.request") != 0 {
		t.Fatalf("sent %v, want a second vault.status and no request", f.sent)
	}
}

// A later status resets the vault's word: one naming the session with an
// end this clock agrees with leaves nothing held past it.
func TestNextStatusResetsVaultWord(t *testing.T) {
	f, m, _ := clockAhead(t)
	f.answer("vault.status", ok(`{"owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"`+t0.Add(5*time.Hour).Format(time.RFC3339)+`"}}`))
	m.Suspect()
	if err := ensure(t, m); err != nil {
		t.Fatal(err)
	}
	if m.VaultNamed(pairing.Access{State: pairing.AccessActive, SessionID: "s1"}) {
		t.Fatal("the earlier status's word outlived a new status")
	}
}

// An end event clears the vault's word.
func TestEndClearsVaultWord(t *testing.T) {
	_, m, _ := clockAhead(t)
	m.OnEvent(vaultconn.Event{Type: "device.session.ended", Body: []byte(`{"reason":"ended"}`)})
	if m.VaultNamed(pairing.Access{State: pairing.AccessActive, SessionID: "s1"}) {
		t.Fatal("the vault's word outlived device.session.ended")
	}
}

// The first to see the vault's word lapse may be Ensure itself: it checks
// the session with vault.status, and never asks the phone for one the
// vault still holds.
func TestEnsureAtVaultWordLapse(t *testing.T) {
	f, m, clocks := clockAhead(t)
	clocks.step(VaultWord+time.Second, VaultWord+time.Second) // the clocks together
	if err := ensure(t, m); err != nil {
		t.Fatal(err)
	}
	if f.count("vault.status") != 2 || f.count("device.session.request") != 0 {
		t.Fatalf("sent %v, want a second vault.status and no request", f.sent)
	}
	if !m.VaultNamed(f.Access()) {
		t.Fatal("the vault's word was not taken again")
	}
}

// The vault's word counts from when vault.status was sent, not from its
// answer: a slow answer does not stretch it.
func TestVaultWordFromQuestion(t *testing.T) {
	f, c, m := setup(pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: t0.Add(time.Hour)})
	clocks := &fakeClocks{wall: t0}
	m.setClock(clocks.read)
	f.answer("vault.status", func() (*vaultconn.Response, error) {
		clocks.step(40*time.Second, 40*time.Second) // the answer takes 40 s
		return ok(`{"owner_check":{"state":"ok"},"session":{"session_id":"s1","expires_at":"` + t0.Add(time.Hour).Format(time.RFC3339) + `"}}`)()
	})
	c.add(2 * time.Hour)
	m.Suspect()
	if err := ensure(t, m); err != nil {
		t.Fatal(err)
	}
	clocks.step(VaultWord-30*time.Second, VaultWord-30*time.Second) // 90 s after the question, 50 s after the answer
	if m.VaultNamed(f.Access()) {
		t.Fatal("the vault's word was counted from the answer, not the question")
	}
}

// TestHoldAndDoubtCounts: HoldCount moves at each hold where it is seen
// (an owner_check_required answer to any request, the manager's own
// probe and session request included; a vault.status held or due;
// NoteHold), and not on ok; DoubtCount moves at a resume or a silence
// (Suspect) and at a clock jump, looked for when it is read.
func TestHoldAndDoubtCounts(t *testing.T) {
	f, _, m := setup(none)
	n := m.HoldCount()
	step := func(what string, do func(), moves bool) {
		t.Helper()
		do()
		got := m.HoldCount()
		if moves && got != n+1 || !moves && got != n {
			t.Errorf("%s: HoldCount %d after %d", what, got, n)
		}
		n = got
	}
	step("answer", func() { m.OnAnswer("owner_check_required", m.Snapshot()) }, true)
	step("answer, again while held", func() { m.OnAnswer("owner_check_required", m.Snapshot()) }, true)
	step("status ok", func() { m.OnStatus("ok") }, false)
	step("status held", func() { m.OnStatus("held") }, true)
	step("status due", func() { m.OnStatus("due") }, true)
	step("other answer", func() { m.OnAnswer("forbidden", m.Snapshot()) }, false)
	step("NoteHold", m.NoteHold, true)
	m.OnStatus("ok")
	f.answer("device.session.request", fail("owner_check_required", `{}`))
	step("session request", func() { _ = ensure(t, m) }, true)

	f2, _, m2 := setup(pairing.Access{})
	f2.answer("leash.grant.list", fail("owner_check_required", `{}`))
	h := m2.HoldCount()
	if err := ensure(t, m2); !errors.Is(err, ErrOwnerCheck) || m2.HoldCount() != h+1 {
		t.Errorf("probe: %v, HoldCount %d after %d", err, m2.HoldCount(), h)
	}

	_, _, m3 := setup(none)
	clocks := &fakeClocks{wall: t0}
	m3.setClock(clocks.read)
	d := m3.DoubtCount()
	if m3.DoubtCount() != d {
		t.Error("moved with nothing")
	}
	m3.Suspect() // no evidence: a session's start, the display's state
	if m3.DoubtCount() != d || !m3.Suspected() {
		t.Error("Suspect counted a doubt, or did not suspect")
	}
	m3.Doubt()
	if m3.DoubtCount() != d+1 {
		t.Error("Doubt")
	}
	clocks.step(3*time.Hour, 0) // slept
	if m3.DoubtCount() != d+2 {
		t.Error("a jump")
	}
	if m3.DoubtCount() != d+2 {
		t.Error("the same jump counted twice")
	}
	m3.Unanswered(time.Now()) // nothing from the vault since: a silence
	if m3.DoubtCount() != d+3 {
		t.Error("a silence")
	}
}

// TestStatusNow: StatusNow sends vault.status even while one sent in the
// background waits, and returns its owner check state once OnStatus and
// the hook have it; an error answer or no state is an error.
func TestStatusNow(t *testing.T) {
	f, _, m := setup(none)
	var mu sync.Mutex
	var hooked []string
	m.SetStatusHook(func(s string) { mu.Lock(); hooked = append(hooked, s); mu.Unlock() })
	f.answer("vault.status", ok(`{"owner_check":{"state":"held"}}`))
	h := m.HoldCount()
	st, err := m.StatusNow(context.Background())
	if err != nil || st != "held" || !m.Held() || m.HoldCount() != h+1 {
		t.Fatalf("held: %q %v, held %v", st, err, m.Held())
	}
	mu.Lock()
	if len(hooked) != 1 || hooked[0] != "held" {
		t.Errorf("hook got %v", hooked)
	}
	mu.Unlock()
	f.answer("vault.status", ok(`{"owner_check":{"state":"ok"}}`))
	if st, err := m.StatusNow(context.Background()); err != nil || st != "ok" || m.Held() {
		t.Errorf("ok: %q %v", st, err)
	}
	// A background one waiting does not stop it.
	release := make(chan struct{})
	f.mu.Lock()
	f.block = release
	f.mu.Unlock()
	m.CheckStatus()
	done := make(chan struct{})
	go func() { _, _ = m.StatusNow(context.Background()); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for f.count("vault.status") < 4 {
		if time.Now().After(deadline) {
			t.Fatal("StatusNow sent nothing while another waited")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(release)
	<-done
	f.answer("vault.status", fail("internal_error", `{}`))
	if _, err := m.StatusNow(context.Background()); err == nil {
		t.Error("error answer: no error")
	}
	f.answer("vault.status", ok(`{}`))
	if _, err := m.StatusNow(context.Background()); err == nil {
		t.Error("no state: no error")
	}
}

// TestHoldHook: the hold hook is told of a hold the manager's own
// requests are answered with (the probe, device.session.request).
func TestHoldHook(t *testing.T) {
	for _, own := range []string{"leash.grant.list", "device.session.request"} {
		a := none
		if own == "leash.grant.list" {
			a = pairing.Access{}
		}
		f, _, m := setup(a)
		told := make(chan struct{}, 4)
		m.SetHoldHook(func() { told <- struct{}{} })
		f.answer(own, fail("owner_check_required", `{}`))
		if err := ensure(t, m); !errors.Is(err, ErrOwnerCheck) {
			t.Fatalf("%s: %v", own, err)
		}
		select {
		case <-told:
		case <-time.After(5 * time.Second):
			t.Errorf("%s: hook not told", own)
		}
	}
}

// TestStatusEnum: an owner check state other than ok, due and held is
// not used, by any of the manager's vault.status nor by OnStatus: held,
// the hold count and the hook are left as they were. StatusNow and
// verify answer an error.
func TestStatusEnum(t *testing.T) {
	// "" and "(none)": the state, or the whole owner_check, missing.
	for _, st := range []string{"HELD", "locked", "ok ", "", "(none)"} {
		f, _, m := setup(none)
		var mu sync.Mutex
		hooked := 0
		m.SetStatusHook(func(string) { mu.Lock(); hooked++; mu.Unlock() })
		m.OnStatus("held")
		h := m.HoldCount()
		body := `{"owner_check":{"state":"` + st + `"},"session":null}`
		if st == "(none)" {
			body = `{"session":null}`
		}
		f.answer("vault.status", ok(body))
		if _, err := m.StatusNow(context.Background()); err == nil {
			t.Errorf("%q: StatusNow took it", st)
		}
		m.CheckStatus()
		m.Wait()
		if _, err := m.verify(context.Background()); !errors.Is(err, errStatusMalformed) {
			t.Errorf("%q: verify: %v", st, err)
		}
		m.OnStatus(st)
		mu.Lock()
		n := hooked
		mu.Unlock()
		if !m.Held() || m.HoldCount() != h || n != 0 {
			t.Errorf("%q: held %v, holds %d (want %d), hooked %d", st, m.Held(), m.HoldCount(), h, n)
		}
		if f.count("vault.status") != 3 {
			t.Errorf("%q: %d sent", st, f.count("vault.status"))
		}
	}
}

// TestStatusOrder: an answer to a vault.status sent before another, that
// arrives after the other's was applied, does not set the held flag nor
// reach the status hook, but held or due in it still counts as a hold
// and tells the hold hook. Numbers are given before the send: the
// connection's own vault.status (NumberStatus, TakeStatus) is ordered
// with the manager's.
func TestStatusOrder(t *testing.T) {
	// The older is sent by each of the manager's senders in turn.
	senders := map[string]func(m *Manager) string{
		"StatusNow": func(m *Manager) string { st, _ := m.StatusNow(context.Background()); return st },
		"verify":    func(m *Manager) string { _, _ = m.verify(context.Background()); return "" },
		"CheckStatus": func(m *Manager) string {
			m.CheckStatus()
			m.Wait()
			return ""
		},
	}
	for sender, send := range senders {
		t.Run("an older answer after a newer one, "+sender, func(t *testing.T) {
			testOlderStatus(t, send)
		})
		// Its own answer, the newest, is applied: the flag and the hook.
		t.Run("its own answer, "+sender, func(t *testing.T) {
			f, _, m := setup(none)
			var mu sync.Mutex
			var hooked []string
			m.SetStatusHook(func(s string) { mu.Lock(); hooked = append(hooked, s); mu.Unlock() })
			m.OnStatus("ok")
			f.answer("vault.status", ok(`{"owner_check":{"state":"held"},"session":null}`))
			send(m)
			m.Wait()
			mu.Lock()
			defer mu.Unlock()
			if !m.Held() || len(hooked) != 1 || hooked[0] != "held" {
				t.Errorf("held %v, hooked %v", m.Held(), hooked)
			}
		})
	}
	t.Run("numbered before the send", func(t *testing.T) {
		f, _, m := setup(none)
		var hooked []string
		m.SetStatusHook(func(s string) { hooked = append(hooked, s) })
		f.answer("vault.status", ok(`{"owner_check":{"state":"held"},"session":null}`))
		// The connection numbers its own before sending it; the
		// manager's, sent after, is answered first.
		n := m.NumberStatus()
		if st, err := m.StatusNow(context.Background()); err != nil || st != "held" {
			t.Fatalf("StatusNow: %q %v", st, err)
		}
		h := m.HoldCount()
		m.TakeStatus(n, "ok")
		if !m.Held() || m.HoldCount() != h || len(hooked) != 1 {
			t.Errorf("the older ok was applied: held %v, holds %d (want %d), hooked %v", m.Held(), m.HoldCount(), h, hooked)
		}
		// One numbered after the manager's is newer.
		m.TakeStatus(m.NumberStatus(), "ok")
		if m.Held() || len(hooked) != 2 || hooked[1] != "ok" {
			t.Errorf("the newer ok was not applied: held %v, hooked %v", m.Held(), hooked)
		}
		// An older held after it is counted, the flag left alone.
		m.TakeStatus(n, "held")
		if m.Held() || m.HoldCount() != h+1 || len(hooked) != 2 {
			t.Errorf("the older held: held %v, holds %d (want %d), hooked %v", m.Held(), m.HoldCount(), h+1, hooked)
		}
		// An unknown state is not used at all.
		m.TakeStatus(m.NumberStatus(), "paused")
		if m.HoldCount() != h+1 || len(hooked) != 2 {
			t.Errorf("an unknown state was used: holds %d, hooked %v", m.HoldCount(), hooked)
		}
	})
}

// testOlderStatus: send sends a vault.status answered (after a newer
// StatusNow's ok was applied) with held, due or ok; it returns the state
// it got, or "" if it does not return one.
func testOlderStatus(t *testing.T, send func(m *Manager) string) {
	for _, older := range []string{"held", "due", "ok"} {
		t.Run(older, func(t *testing.T) {
			f, _, m := setup(none)
			var mu sync.Mutex
			var hooked []string
			m.SetStatusHook(func(s string) { mu.Lock(); hooked = append(hooked, s); mu.Unlock() })
			holdHooked := make(chan struct{}, 4)
			m.SetHoldHook(func() { holdHooked <- struct{}{} })
			release := make(chan struct{})
			var calls int
			f.answer("vault.status", func() (*vaultconn.Response, error) {
				f.mu.Lock()
				calls++
				first := calls == 1
				f.mu.Unlock()
				if first {
					<-release
					return ok(`{"owner_check":{"state":"` + older + `"},"session":null}`)()
				}
				return ok(`{"owner_check":{"state":"ok"},"session":null}`)()
			})
			done := make(chan string)
			go func() { done <- send(m) }()
			deadline := time.Now().Add(5 * time.Second)
			for f.count("vault.status") < 1 {
				if time.Now().After(deadline) {
					t.Fatal("not sent")
				}
				time.Sleep(5 * time.Millisecond)
			}
			h := m.HoldCount()
			if st, err := m.StatusNow(context.Background()); err != nil || st != "ok" {
				t.Fatalf("second: %q %v", st, err)
			}
			close(release)
			if st := <-done; st != "" && st != older {
				t.Errorf("first returned %q, want its own answer", st)
			}
			m.Wait()
			want := h
			if older != "ok" {
				want++
			}
			mu.Lock()
			defer mu.Unlock()
			if m.Held() || m.HoldCount() != want || len(hooked) != 1 || hooked[0] != "ok" {
				t.Errorf("held %v, holds %d (want %d), hooked %v", m.Held(), m.HoldCount(), want, hooked)
			}
			if got := len(holdHooked); (got == 1) != (older != "ok") || got > 1 {
				t.Errorf("hold hook told %d times", got)
			}
		})
	}
}
