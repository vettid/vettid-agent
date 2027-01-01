// Package access is the connector's side of access sessions
// (AGENT-PLAN §2 AG8, §4.4, §6 A2.3; VAULT-MESSAGING §6.8): it knows
// whether the connector has an access session, asks for one when a
// tool call needs it, within AG8's bounds and the vault's own
// (`too_soon`), and turns the vault's session_required and
// owner_check_required answers into the connector's state.
//
// The session itself is kept by internal/vaultconn, which saves
// device.session.granted and .ended with the batch that carried them;
// this package reads it there (Conn.Access) and writes what it learns
// from probes and answers back (Conn.CompareAndSetAccess, against the
// session as it was when the request was sent).
package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// AG8's bounds, and the request's default length.
const (
	// QuietAfterRefusal: no automatic request for 10 minutes after a
	// denial, a request that expired unanswered, or a session the
	// member ended in the app.
	QuietAfterRefusal = 10 * time.Minute
	// MaxPerHour automatic requests in any hour.
	MaxPerHour = 6
	// DefaultSeconds is the access asked for when the operator set none
	// (1 hour; the vault allows 60 s to 24 h).
	DefaultSeconds = 3600
	// RequestTimeout bounds one request to the vault: a request can wait
	// for Run's goroutine up to a save-failure pause (30 s) plus the
	// vault's answer (§8.1: 30 s).
	RequestTimeout = 90 * time.Second
)

// Operator texts (AGENT-PLAN §11), with the stable codes of AGENT-PLAN
// §4.1.
var (
	ErrAccessRequested = &Error{Code: "access_requested", Text: "This agent needs access to your vault. Allow it on your phone, then try again."}
	ErrAccessDenied    = &Error{Code: "access_denied", Text: "Access was declined on your phone."}
	ErrOwnerCheck      = &Error{Code: "owner_check_required", Text: "Your vault is waiting for your daily check. Open VettID on your phone."}
	ErrUnreachable     = &Error{Code: "vault_unreachable", Text: "Your vault did not answer. It may be locked; unlock it on your phone."}
	// ErrRenewing is ErrUnreachable's code for a request not sent because
	// a round is open (vaultconn.ErrRoundOpen, VAULT-MESSAGING §8.6).
	ErrRenewing = &Error{Code: "vault_unreachable", Text: vaultconn.TextRenewing}
	// ErrClockWrong is ErrUnreachable while the relay refuses this
	// computer's timestamps (owner decision, Ground Control 22094).
	ErrClockWrong = &Error{Code: "clock_wrong", Text: "Couldn't reach your vault: this computer's clock may be wrong. Check its date and time, then try again."}
	// errStatusNoSession: after a resume or a clock jump, the vault's
	// status did not say whether this agent has an access session, so the
	// session stays unknown (chosen text; the code is vault_unreachable's).
	errStatusNoSession = &Error{Code: "vault_unreachable", Text: "Your vault's answer did not say whether this agent has an access session. Try again in a moment."}
	// errStatusMalformed: a vault.status whose owner check state is not
	// one of ok, due and held (VAULT-MESSAGING §16); nothing of it is
	// used (chosen text; the code is vault_unreachable's).
	errStatusMalformed = &Error{Code: "vault_unreachable", Text: "Your vault's answer could not be read. Try again in a moment."}
	// ErrStatusRefused: the vault answered vault.status with an error.
	ErrStatusRefused = errors.New("vault.status refused")
)

// ValidOwnerCheck reports whether s is an owner check state a
// vault.status may carry: ok, due or held (VAULT-MESSAGING §16). Any
// other is not used.
func ValidOwnerCheck(s string) bool { return s == "ok" || s == "due" || s == "held" }

// sendStatusLocked numbers a vault.status about to be sent (m.mu held).
func (m *Manager) sendStatusLocked() uint64 {
	m.statusSent++
	return m.statusSent
}

// NumberStatus numbers a vault.status the connection is about to send
// itself (vaultconn.Options.NumberStatus): its answer goes to TakeStatus
// with the number, in the same order as the manager's own.
func (m *Manager) NumberStatus() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sendStatusLocked()
}

// TakeStatus takes the owner check state of the connection's own
// vault.status numbered n (vaultconn.Options.OnStatus), as the manager's
// own are taken: OnStatus, then the status hook. A state other than ok,
// due and held is not used.
func (m *Manager) TakeStatus(n uint64, ownerCheck string) {
	if !ValidOwnerCheck(ownerCheck) {
		return
	}
	m.mu.Lock()
	hook := m.statusHook
	m.mu.Unlock()
	m.applyStatus(n, ownerCheck, hook)
}

// applyStatus takes the owner check state state (valid) that the
// vault.status numbered gen was answered with. Held or due counts as a
// hold whatever its number (a hold was seen: an approval given before it
// is void, and the hold hook closes the proxies). The held flag, and
// hook, follow it only unless the answer to a vault.status sent after it
// was applied already; it reports whether they did. Each number is given
// before its vault.status is sent.
func (m *Manager) applyStatus(gen uint64, state string, hook func(string)) bool {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	m.mu.Lock()
	if state == "held" || state == "due" {
		m.countHoldLocked()
	}
	if gen <= m.statusApplied {
		m.mu.Unlock()
		return false
	}
	m.statusApplied = gen
	m.held = state == "held"
	m.mu.Unlock()
	if hook != nil {
		hook(state)
	}
	return true
}

// Error is an access outcome with a stable code (AGENT-PLAN §4.1).
type Error struct {
	Code string
	Text string
	// Until, if set, is when a new automatic request may be sent.
	Until time.Time
}

func (e *Error) Error() string { return e.Text }

// Is matches by code, so that an Error with Until matches its sentinel.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

// quiet returns an Error for a request that may not be sent before
// until (chosen texts; AGENT-PLAN §11 drafts none for these).
func quiet(base *Error, until time.Time, why string) *Error {
	return &Error{Code: base.Code, Until: until,
		Text: fmt.Sprintf("%s No new request is sent before %s (%s).", base.Text, until.Local().Format("15:04"), why)}
}

// endedQuiet is the answer during the quiet period after the member
// ended the session in the app (chosen; AGENT-PLAN §11 drafts none):
// access_denied, as the member chose to stop the agent's access.
func endedQuiet(until time.Time) *Error {
	return &Error{Code: ErrAccessDenied.Code, Until: until,
		Text: fmt.Sprintf("Access was ended on your phone. No new request is sent before %s.", until.Local().Format("15:04"))}
}

// Conn is what this package uses of vaultconn.Conn.
type Conn interface {
	Request(ctx context.Context, typ string, body json.RawMessage) (*vaultconn.Response, error)
	Access() pairing.Access
	CompareAndSetAccess(old, a pairing.Access) bool
	// LastContact is when a message from the vault was last received
	// (zero: none yet).
	LastContact() time.Time
	// ClockSuspect reports whether the relay last refused this agent's
	// timestamps, with nothing succeeding since.
	ClockSuspect() bool
}

// Manager applies AG8 for one connector. It is safe for concurrent use.
type Manager struct {
	conn    Conn
	now     func() time.Time
	seconds int

	mu sync.Mutex
	// outstanding: a device.session.request the vault accepted, waiting
	// for a decision until outExp; sending: one is being sent.
	outstanding bool
	outID       string
	outExp      time.Time
	sending     bool
	// quietUntil: after a denial, an unanswered request or a session
	// ended in the app; denied or ended says which (neither: unanswered).
	quietUntil time.Time
	denied     bool
	ended      bool
	// allowedAfter: the vault's too_soon.
	allowedAfter time.Time
	// relayUntil: the relay asked this computer to wait before sending
	// (a device.session.request answered with a vaultconn.RelayWait);
	// none is sent before.
	relayUntil time.Time
	// sent: times of automatic requests in the last hour.
	sent []time.Time
	// held: the vault answered owner_check_required, or vault.status
	// says held; only a vault.status that is not held ends it.
	held bool
	// probing is set while an unknown session is being checked.
	probing *flight
	// statusAt: when CheckHold last sent vault.status; checking: one is
	// in flight; statusHook also receives its answer.
	statusAt   time.Time
	checking   bool
	statusHook func(ownerCheck string)
	// statusSent numbers each vault.status the manager sends (verify,
	// checkStatus, StatusNow); statusApplied is the number of the newest
	// one whose answer was applied. An answer to an older one, arriving
	// after it, sets neither the held flag nor the hook, though held or due
	// is still counted (applyStatus). applyMu keeps an answer's flag and
	// its hook together, in order.
	statusSent, statusApplied uint64
	applyMu                   sync.Mutex
	// bg counts the requests running in goroutines of their own (Wait).
	bg sync.WaitGroup

	// suspect: since a resume or a clock jump (Suspect), the session is
	// not used on this computer's clock until a vault.status answers;
	// suspectGen counts the suspicions, so that an answer to a check sent
	// before a later one does not clear it. verifying is that check.
	suspect    bool
	suspectGen uint64
	verifying  *flight
	// holds counts the holds seen (an owner_check_required answer, a
	// vault.status held or due); doubts counts the resumes, clock jumps
	// and unanswered requests (Suspect, a jump). See HoldCount and
	// DoubtCount.
	holds  uint64
	doubts uint64
	// holdHook, if set, is told (in a goroutine of its own) of each hold
	// the manager's own requests are answered with (SetHoldHook).
	holdHook func()
	// vaultLive is the session id the vault last named current in a
	// vault.status at a moment when this computer's clock already put its
	// end in the past: the clock is then known to be wrong, and that
	// session is used without asking the phone until session_required, an
	// end, or the next status. When the clock agreed with the vault, it is
	// not set: the session ends at its expires_at, as usual.
	vaultLive string
	// vaultLiveMono is when (on the monotonic clock) the vault named it:
	// its word holds for VaultWord only, then the session is checked again.
	vaultLiveMono time.Duration

	// clock reads the wall clock and a monotonic clock that stops while
	// the computer sleeps (monoNow); baseWall and baseMono are the reading
	// the next is compared with, taken at New and again at each jump.
	// clockEvery is WatchClock's period, and watching is set while it
	// runs. Tests replace clock with setClock.
	clock      func() (wall time.Time, mono time.Duration)
	baseWall   time.Time
	baseMono   time.Duration
	clockEvery time.Duration
	watching   bool
}

// Wait waits for the requests this Manager runs in the background (an
// Ensure whose caller stopped waiting, CheckHold). Each ends with its
// answer, with RequestTimeout, or at once when the connection's Run has
// ended (vaultconn answers ErrStopped); the caller calls Wait after Run
// returns, so that nothing of the Manager runs after it.
func (m *Manager) Wait() { m.bg.Wait() }

// flight is a request to the vault that runs in a goroutine of its own,
// so that a caller can stop waiting for it (its context ended) without
// cancelling it: done is closed when it ends, and err is then its
// outcome.
type flight struct {
	done chan struct{}
	err  error
	// live: (a vault.status check) the vault named a current session.
	live bool
}

// notReached is the error for a session check that err ended: ErrRenewing
// when a round kept it back (§8.6) and the vault can't have it, else
// unreachable.
func (m *Manager) notReached(err error) *Error {
	if errors.Is(err, vaultconn.ErrRoundOpen) && !vaultconn.VaultMayHave(err) {
		return ErrRenewing
	}
	return m.unreachable()
}

// unreachable is the answer when the vault did not answer: ErrClockWrong
// while the relay refuses this computer's timestamps, else ErrUnreachable.
func (m *Manager) unreachable() *Error {
	if m.conn.ClockSuspect() {
		return ErrClockWrong
	}
	return ErrUnreachable
}

func newFlight() *flight { return &flight{done: make(chan struct{})} }

// wait returns f's outcome, or unreachable() if ctx ends first (the
// request goes on; what it learns is recorded when it ends).
func (f *flight) wait(ctx context.Context, unreachable func() *Error) error {
	select {
	case <-f.done:
		return f.err
	case <-ctx.Done():
		return unreachable()
	}
}

// New returns a Manager. seconds is the operator's default access
// length (0: DefaultSeconds); now may be nil.
func New(conn Conn, seconds int, now func() time.Time) *Manager {
	if now == nil {
		now = time.Now
	}
	if seconds == 0 {
		seconds = DefaultSeconds
	}
	m := &Manager{conn: conn, now: now, seconds: seconds, clockEvery: clockEvery,
		clock: func() (time.Time, time.Duration) { return time.Now().Round(0), monoNow() }}
	m.baseWall, m.baseMono = m.clock()
	return m
}

// setClock replaces the clocks and takes a new base reading (tests).
func (m *Manager) setClock(f func() (time.Time, time.Duration)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clock = f
	m.baseWall, m.baseMono = f()
}

// After a resume from sleep or a jump in the system clock, the connector
// treats its access session as unknown until a vault.status answers
// (AGENT-SEPARATE-ACCOUNT §5 "Sleep and resume, and a wrong clock";
// AGENT-PLAN §4.4; VAULT-MESSAGING §6.8): it never uses the session as
// live on its own clock alone. The answer's `session` (§10.2, to
// desktops and agents: the device's own current session or null) then
// decides, with the vault's own expiry.

// ClockJump is how far the wall clock may move apart from the monotonic
// clock, since the last base reading, before the session is suspect
// (chosen; not in the spec). The monotonic clock is not disciplined by
// NTP (on Windows, the unbiased interrupt time), so over days of uptime
// the two can drift apart by a minute with no jump: at worst that is one
// extra vault.status, after which the base is taken again. clockEvery is how often WatchClock looks
// between tool calls; each Ensure looks too, before it uses the session.
const (
	ClockJump  = time.Minute
	clockEvery = 15 * time.Second
)

// Suspect marks the access session as not to be trusted on this
// computer's clock (a resume, a clock jump): the next Ensure first sends
// vault.status and takes the session it names. Nothing is sent to the
// member's phone for it.
func (m *Manager) Suspect() {
	m.mu.Lock()
	m.suspect = true
	m.suspectGen++
	m.mu.Unlock()
}

// Doubt is Suspect on evidence that this computer slept or lost the
// vault for a while (a resume, a silence): it also counts a doubt
// (DoubtCount). A suspicion with no evidence (a session's start, a
// change of the display's state, the periodic suspicion while the
// display can't be followed) is Suspect alone: counting it would void
// every approval slower than its period.
func (m *Manager) Doubt() {
	m.mu.Lock()
	m.suspect = true
	m.suspectGen++
	m.doubts++
	m.mu.Unlock()
}

// jumped reports whether the wall clock moved apart from the monotonic
// clock by more than ClockJump: the clock was set, or the computer slept
// (monoNow stops while it sleeps).
func jumped(wall, mono time.Duration) bool {
	d := wall - mono
	return d > ClockJump || d < -ClockJump
}

// checkClockLocked looks at the clocks (m.mu held) and makes the session
// suspect if they moved apart since the base reading, which it then
// takes again.
func (m *Manager) checkClockLocked() {
	wall, mono := m.clock()
	if jumped(wall.Sub(m.baseWall), mono-m.baseMono) {
		m.suspect = true
		m.suspectGen++
		m.doubts++
		m.baseWall, m.baseMono = wall, mono
	}
	// The vault's word on a session the local clock puts past its end
	// holds for VaultWord only: then the session is suspect, so whoever
	// looks first (Ensure, Verify, Suspected, VaultNamed) checks it with
	// vault.status rather than taking it as ended. It is no doubt
	// (DoubtCount): only the word's age, not any sign that the computer
	// slept or a hold went by, makes it lapse, every VaultWord while the
	// clocks disagree.
	if m.vaultLive != "" && mono-m.vaultLiveMono > VaultWord {
		m.vaultLive = ""
		m.suspect = true
		m.suspectGen++
	}
}

// WatchClock looks at the clocks every clockEvery until ctx ends, so that
// a jump is noticed between tool calls too (for the grants' work and
// leash.connection_info).
func (m *Manager) WatchClock(ctx context.Context) {
	m.mu.Lock()
	m.watching = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.watching = false
		m.mu.Unlock()
	}()
	t := time.NewTicker(m.clockEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.mu.Lock()
		m.checkClockLocked()
		m.mu.Unlock()
	}
}

// Watching reports whether WatchClock runs (tests of its callers).
func (m *Manager) Watching() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.watching
}

// Suspected reports whether the session waits for a vault.status, after
// looking at the clocks.
func (m *Manager) Suspected() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.checkClockLocked()
	return m.suspect
}

// Verify, while the session is suspect, sends the vault.status check (or
// waits for the one on its way) and returns its outcome; otherwise nil at
// once. Unlike Ensure it never asks for a session: a request sent again
// after it (internal/leash/request) is answered session_required by the
// vault if there is none, and nothing reaches the member's phone.
func (m *Manager) Verify(ctx context.Context) error {
	m.mu.Lock()
	m.checkClockLocked()
	if !m.suspect {
		m.mu.Unlock()
		return nil
	}
	f := m.verifyFlightLocked(ctx)
	m.mu.Unlock()
	return f.wait(ctx, m.unreachable)
}

// verifyFlightLocked returns the vault.status check on its way, or starts
// one (m.mu held).
func (m *Manager) verifyFlightLocked(ctx context.Context) *flight {
	if f := m.verifying; f != nil {
		return f
	}
	f := newFlight()
	m.verifying = f
	m.bg.Add(1)
	go func() {
		defer m.bg.Done()
		live, err := m.verify(context.WithoutCancel(ctx))
		m.mu.Lock()
		f.err, f.live, m.verifying = err, live, nil
		m.mu.Unlock()
		close(f.done)
	}()
	return f
}

// verify sends vault.status and takes the session it names and its
// owner check. It clears the suspicion only if no new one came while it
// was on its way.
func (m *Manager) verify(ctx context.Context) (bool, error) {
	m.mu.Lock()
	gen := m.suspectGen
	hook := m.statusHook
	sent := m.sendStatusLocked()
	// The vault's word counts from when the question was sent.
	_, sentMono := m.clock()
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	before := m.conn.Access()
	r, err := m.conn.Request(ctx, "vault.status", json.RawMessage(`{}`))
	if err != nil {
		if errors.Is(err, vaultconn.ErrRefused) {
			return false, err
		}
		return false, m.notReached(err)
	}
	if !r.OK {
		return false, fmt.Errorf("the vault refused vault.status: %s", r.ErrorCode)
	}
	var s struct {
		Session    json.RawMessage `json:"session"`
		OwnerCheck struct {
			State string `json:"state"`
		} `json:"owner_check"`
	}
	if json.Unmarshal(r.Body, &s) != nil || len(s.Session) == 0 {
		// The vault's status must name the session (VAULT-MESSAGING
		// 0.41.0); without it nothing is learned, and the session stays
		// suspect.
		return false, errStatusNoSession
	}
	if !ValidOwnerCheck(s.OwnerCheck.State) {
		// Missing or not one of ok, due and held (VAULT-MESSAGING §16):
		// nothing of it is used, the session included; it stays suspect.
		return false, errStatusMalformed
	}
	a := pairing.Access{State: pairing.AccessNone}
	if string(s.Session) != "null" {
		var sess struct {
			SessionID string `json:"session_id"`
			ExpiresAt string `json:"expires_at"`
		}
		if json.Unmarshal(s.Session, &sess) != nil || sess.SessionID == "" {
			return false, errStatusNoSession
		}
		exp, err := time.Parse(time.RFC3339, sess.ExpiresAt)
		if err != nil {
			return false, errStatusNoSession
		}
		a = pairing.Access{State: pairing.AccessActive, SessionID: sess.SessionID, ExpiresAt: exp}
	}
	// An event that changed the session meanwhile is newer: it stays, and
	// the session counts as live only if it is still the one the vault
	// named.
	m.conn.CompareAndSetAccess(before, a)
	// The saved session is read under m.mu: an end event (OnEvent, which
	// clears vaultLive under it) then comes either before the read or
	// after vaultLive is set, never between. vaultconn takes its own lock
	// only inside Access and never calls in here holding it.
	m.mu.Lock()
	cur := m.conn.Access()
	live := a.State == pairing.AccessActive && cur.State == pairing.AccessActive && cur.SessionID == a.SessionID
	m.vaultLive = ""
	if live && !m.now().Before(a.ExpiresAt) {
		m.vaultLive = a.SessionID
		m.vaultLiveMono = sentMono
	}
	if m.suspectGen == gen {
		m.suspect = false
	}
	m.mu.Unlock()
	// The owner check, and the status hook, after the suspicion is cleared:
	// the hook's taker (internal/leash) may resume work it held off for it.
	m.applyStatus(sent, s.OwnerCheck.State, hook)
	return live, nil
}

// VaultWord is how long the vault's word that a session is current holds,
// on the monotonic clock, when this computer's clock disagrees (chosen;
// not in the spec): a session that then ends by expiry sends no event, so
// after it the session is suspect again and the next use checks it with
// vault.status (which names it again if it still runs; no request to the
// phone).
const VaultWord = HoldRecheck

// vaultNamedLocked reports whether a is the session the vault named
// current while this computer's clock disagreed (m.mu held; the caller
// ran checkClockLocked, which ends that word after VaultWord).
func (m *Manager) vaultNamedLocked(a pairing.Access) bool {
	return m.vaultLive != "" && a.State == pairing.AccessActive && a.SessionID == m.vaultLive
}

// VaultNamed reports whether a is the session the vault last named
// current while this computer's clock put its end in the past: it is
// live by the vault's word whatever the local clock says (for
// internal/leash, which shows and uses the session as access does).
func (m *Manager) VaultNamed(a pairing.Access) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.checkClockLocked()
	return m.vaultNamedLocked(a)
}

// active reports whether a is a session usable at now.
func active(a pairing.Access, now time.Time) bool {
	return a.State == pairing.AccessActive && (a.ExpiresAt.IsZero() || now.Before(a.ExpiresAt))
}

// Start checks a saved session at start (AGENT-PLAN §4.4; A2.3): the
// vault offers no message that tells an agent its current session, so a
// saved session that has not expired is checked with one
// leash.grant.list, which needs a session (session_required means it
// was ended while the connector was not running). The owner check comes
// from vaultconn's vault.status at start (OnStatus). An unknown session
// (after pairing) is checked on the first Ensure instead.
func (m *Manager) Start(ctx context.Context) error {
	// A suspect session (every session starts so, and after a resume) is
	// checked with vault.status at once, not on the first tool call, so
	// that leash.connection_info and the grants' work need not wait for
	// one.
	if m.Suspected() {
		return m.Verify(ctx)
	}
	if !active(m.conn.Access(), m.now()) {
		return nil
	}
	return m.probe(ctx)
}

// probe sends leash.grant.list and records what its answer says about
// the session. leash.grant.list is the request AGENT-PLAN §4.5 sends at
// every session start; it sends nothing to the member's phone.
func (m *Manager) probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	before := m.conn.Access()
	r, err := m.conn.Request(ctx, "leash.grant.list", json.RawMessage(`{}`))
	if err != nil {
		if errors.Is(err, vaultconn.ErrRefused) {
			return err
		}
		return m.notReached(err)
	}
	switch {
	case r.OK:
		if before.State != pairing.AccessActive {
			// A session exists, its expiry unknown (it was granted at
			// pairing or while the connector did not run): usable until
			// the vault answers session_required.
			m.setIfUnchanged(before, pairing.Access{State: pairing.AccessActive})
		}
		return nil
	case r.ErrorCode == "session_required":
		m.setIfUnchanged(before, pairing.Access{State: pairing.AccessNone})
		return nil
	case r.ErrorCode == "owner_check_required":
		m.mu.Lock()
		m.held = true
		m.countHoldLocked()
		m.mu.Unlock()
		return ErrOwnerCheck
	default:
		return fmt.Errorf("the vault answered %s", r.ErrorCode)
	}
}

// setIfUnchanged sets a unless a device.session event changed the
// session while the probe was in flight (one atomic compare-and-set on
// Conn).
func (m *Manager) setIfUnchanged(before, a pairing.Access) {
	m.conn.CompareAndSetAccess(before, a)
}

// Ensure is called by a tool call that needs an access session. It
// returns nil when there is one; otherwise an *Error: the request it
// sent or that is outstanding (ErrAccessRequested), a quiet period
// (ErrAccessRequested or ErrAccessDenied with Until), the vault held
// (ErrOwnerCheck), or the vault not answering (ErrUnreachable).
//
// AG8: at most one request outstanding; no automatic request for
// QuietAfterRefusal after a denial or a request that expired
// unanswered; at most MaxPerHour an hour; never before the vault's
// too_soon allowed_after.
//
// Ensure returns when ctx ends even if a request to the vault is still
// on its way (a tool call's budget, AGENT-PLAN §2 AG9): it then answers
// ErrUnreachable, and the request goes on in the background, bounded by
// RequestTimeout, with what it learns recorded when it ends (while a
// device.session.request is on its way, Ensure answers
// ErrAccessRequested and sends no other). A ctx that has already ended
// sends nothing and waits for nothing: a session already live is used
// (it needs neither), the vault held is ErrOwnerCheck, and anything
// else is the vault not answering. That is a call whose budget an
// earlier request of the same call spent (AGENT-PLAN §4.9, step 2).
func (m *Manager) Ensure(ctx context.Context) error {
	if ctx.Err() != nil {
		m.mu.Lock()
		m.checkClockLocked()
		suspect, held, a, now := m.suspect, m.held, m.conn.Access(), m.now()
		live := !suspect && !held && (active(a, now) || m.vaultNamedLocked(a))
		m.mu.Unlock()
		switch {
		case live:
			return nil
		case held && !suspect:
			return ErrOwnerCheck
		}
		return m.unreachable()
	}
	m.mu.Lock()
	m.checkClockLocked()
	if m.suspect {
		// After a resume or a clock jump: one vault.status at a time;
		// callers that arrive meanwhile wait for it and take its outcome.
		f := m.verifyFlightLocked(ctx)
		m.mu.Unlock()
		if err := f.wait(ctx, m.unreachable); err != nil {
			var ae *Error
			if errors.As(err, &ae) || errors.Is(err, vaultconn.ErrRefused) {
				return err
			}
			return m.unreachable()
		}
		m.mu.Lock()
		again, held := m.suspect, m.held
		m.mu.Unlock()
		if f.live && !again {
			// The vault has just named a current session, and nothing was
			// suspected since: it is used, even if this computer's clock
			// (which may be the wrong one) puts its end in the past. No
			// request is sent to the phone for it.
			if held {
				return ErrOwnerCheck
			}
			return nil
		}
		return m.Ensure(ctx)
	}
	now := m.now()
	if m.held {
		m.mu.Unlock()
		return ErrOwnerCheck
	}
	a := m.conn.Access()
	if active(a, now) || m.vaultNamedLocked(a) {
		m.mu.Unlock()
		return nil
	}
	if a.State == pairing.AccessUnknown {
		// Check the session first (one probe at a time; callers that
		// arrive meanwhile wait for it and take its outcome: nothing was
		// sent to the phone for them).
		f := m.probing
		if f == nil {
			f = newFlight()
			m.probing = f
			m.bg.Add(1)
			go func() {
				defer m.bg.Done()
				err := m.probe(context.WithoutCancel(ctx))
				m.mu.Lock()
				f.err, m.probing = err, nil
				m.mu.Unlock()
				close(f.done)
			}()
		}
		m.mu.Unlock()
		if err := f.wait(ctx, m.unreachable); err != nil {
			return err
		}
		return m.Ensure(ctx)
	}
	if m.outstanding && !now.Before(m.outExp) {
		// Expired unanswered (VAULT-MESSAGING §6.8: dropped after 10
		// minutes).
		m.outstanding = false
		m.quietUntil, m.denied, m.ended = m.outExp.Add(QuietAfterRefusal), false, false
	}
	switch {
	case m.outstanding || m.sending:
		m.mu.Unlock()
		return ErrAccessRequested
	case now.Before(m.quietUntil) && m.denied:
		e := quiet(ErrAccessDenied, m.quietUntil, "the last request was declined")
		m.mu.Unlock()
		return e
	case now.Before(m.quietUntil) && m.ended:
		e := endedQuiet(m.quietUntil)
		m.mu.Unlock()
		return e
	case now.Before(m.quietUntil):
		e := quiet(ErrAccessRequested, m.quietUntil, "the last request was not answered")
		m.mu.Unlock()
		return e
	case now.Before(m.allowedAfter):
		e := quiet(ErrAccessRequested, m.allowedAfter, "your vault allows one request every 10 minutes")
		m.mu.Unlock()
		return e
	case now.Before(m.relayUntil):
		e := quiet(m.unreachable(), m.relayUntil, "the relay asked this computer to wait")
		m.mu.Unlock()
		return e
	}
	m.pruneSent(now)
	if len(m.sent) >= MaxPerHour {
		e := quiet(ErrAccessRequested, m.sent[0].Add(time.Hour), "at most 6 requests an hour")
		m.mu.Unlock()
		return e
	}
	m.sending = true
	m.sent = append(m.sent, now)
	m.mu.Unlock()
	f := newFlight()
	m.bg.Add(1)
	go func() {
		defer m.bg.Done()
		f.err = m.request(context.WithoutCancel(ctx), now)
		close(f.done)
	}()
	return f.wait(ctx, m.unreachable)
}

// unsend takes back the request counted at sentAt (m.mu held).
func (m *Manager) unsend(sentAt time.Time) {
	for i, t := range m.sent {
		if t.Equal(sentAt) {
			m.sent = append(m.sent[:i], m.sent[i+1:]...)
			return
		}
	}
}

func (m *Manager) pruneSent(now time.Time) {
	i := 0
	for i < len(m.sent) && !now.Before(m.sent[i].Add(time.Hour)) {
		i++
	}
	m.sent = m.sent[i:]
}

// request sends device.session.request (Ensure set m.sending and
// counted it in m.sent at sentAt).
func (m *Manager) request(ctx context.Context, sentAt time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	body, _ := json.Marshal(map[string]int{"seconds": m.seconds})
	r, err := m.conn.Request(ctx, "device.session.request", body)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sending = false
	if err != nil {
		if errors.Is(err, vaultconn.ErrRefused) {
			return err
		}
		var rw *vaultconn.RelayWait
		if errors.As(err, &rw) {
			// Not sent: it reached neither the vault nor the phone, so
			// it does not count against the six an hour (unless an
			// earlier deposit of it may have been taken), and none is
			// sent before the relay's wait ends.
			if !vaultconn.VaultMayHave(err) {
				m.unsend(sentAt)
			}
			if until := m.now().Add(rw.Wait); until.After(m.relayUntil) {
				m.relayUntil = until
			}
			return quiet(m.unreachable(), m.relayUntil, "the relay asked this computer to wait")
		}
		if errors.Is(err, vaultconn.ErrRoundOpen) && !vaultconn.VaultMayHave(err) {
			// Not sent either (VAULT-MESSAGING §8.6: a refused token,
			// and a newer one may still come): it doesn't count, and the
			// agent is told why. One an earlier deposit of which may have
			// been taken counts, and ends as not reachable.
			m.unsend(sentAt)
			return ErrRenewing
		}
		return m.unreachable()
	}
	now := m.now()
	switch {
	case r.OK:
		var b struct {
			RequestID string `json:"request_id"`
			Exp       string `json:"exp"`
		}
		exp := now.Add(QuietAfterRefusal) // the vault drops it after 10 minutes
		if json.Unmarshal(r.Body, &b) == nil {
			if t, err := time.Parse(time.RFC3339, b.Exp); err == nil && t.After(now) {
				exp = t
			}
		}
		m.outstanding, m.outID, m.outExp = true, b.RequestID, exp
		return ErrAccessRequested
	case r.ErrorCode == "too_soon":
		// The vault's bound (VAULT-MESSAGING 0.40.0 §6.8): wait until
		// allowed_after, never retry sooner. Without a readable time,
		// wait the whole 10 minutes.
		after := now.Add(QuietAfterRefusal)
		var b struct {
			AllowedAfter string `json:"allowed_after"`
		}
		if json.Unmarshal(r.Body, &b) == nil {
			if t, err := time.Parse(time.RFC3339, b.AllowedAfter); err == nil {
				after = t
			}
		}
		if after.After(m.allowedAfter) {
			m.allowedAfter = after
		}
		return quiet(ErrAccessRequested, m.allowedAfter, "your vault allows one request every 10 minutes")
	case r.ErrorCode == "owner_check_required":
		m.held = true
		m.countHoldLocked()
		return ErrOwnerCheck
	default:
		return fmt.Errorf("the vault refused the access request: %s", r.ErrorCode)
	}
}

// OnEvent takes the vault's events (vaultconn.Options.OnEvent). The
// session itself was already applied by vaultconn in the batch's save;
// this updates the request policy. Idempotent: an event delivered again
// changes nothing more.
func (m *Manager) OnEvent(ev vaultconn.Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch ev.Type {
	case "device.session.granted":
		m.outstanding = false
	case "device.session.ended":
		m.vaultLive = ""
		var b struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(ev.Body, &b)
		if b.Reason == "denied" {
			// Also after a restart that forgot the request. Delivered
			// again after a crash, it restarts the quiet period: the
			// cautious direction.
			m.outstanding = false
			m.quietUntil, m.denied, m.ended = m.now().Add(QuietAfterRefusal), true, false
		} else if b.Reason == "ended" {
			// The member ended the session in the app (owner decision,
			// 2026-10-18): a quiet period as after a denial, so that the
			// connector does not ask again at once. The vault dropped any
			// pending request (VAULT-MESSAGING §6.8). A session that
			// expires sends no event and starts none.
			m.outstanding = false
			m.quietUntil, m.denied, m.ended = m.now().Add(QuietAfterRefusal), false, true
		}
	}
	// No event ends a hold, neither leash.grant.updated nor
	// device.session.granted: events arrive out of order and are
	// delivered again after a crash (VAULT-MESSAGING §8.4), so one sent
	// before the hold can come after it, and nothing in it says the hold
	// ended. Only a vault.status that is not held ends it (OnStatus;
	// CheckHold asks at most once per HoldRecheck), as in internal/leash.
}

// OnStatus takes the owner check state of a vault.status answered just
// now, as the newest: numbered at its arrival, without the status hook.
// A state other than ok, due and held is not used. The connector's own
// connection uses NumberStatus and TakeStatus instead.
func (m *Manager) OnStatus(ownerCheck string) {
	if !ValidOwnerCheck(ownerCheck) {
		return
	}
	m.applyStatus(m.NumberStatus(), ownerCheck, nil)
}

// HoldCount is the number of holds seen: each owner_check_required
// answer (to any request, the access manager's own included) and each
// vault.status held or due, counted where it is seen. An approval given
// before the count moved is not used (AGENT-PLAN §4.9, owner decision
// 2026-12-21: a hold voids the approvals not yet used).
func (m *Manager) HoldCount() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.holds
}

// countHoldLocked counts a hold: one of the manager's own requests was
// answered with owner_check_required, or a vault.status showed held or
// due. It tells the hold hook. m.mu is held.
func (m *Manager) countHoldLocked() {
	m.holds++
	if h := m.holdHook; h != nil {
		m.bg.Add(1)
		go func() { defer m.bg.Done(); h() }()
	}
}

// SetHoldHook makes f be told, in a goroutine of its own, of each hold
// counted here (countHoldLocked): the connector's proxies close at once
// on it, even on a vault.status held whose answer came after a newer one.
func (m *Manager) SetHoldHook(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.holdHook = f
}

// StatusNow sends vault.status now, whatever was sent before, and
// returns the owner check state it shows, once OnStatus and the status
// hook have it. It is not a tool call's (§4.4's limit is CheckHold's):
// a proxy's opening asks it once its approval is in, so that a hold the
// connector has not been told of opens nothing.
func (m *Manager) StatusNow(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	m.mu.Lock()
	hook := m.statusHook
	sent := m.sendStatusLocked()
	m.mu.Unlock()
	r, err := m.conn.Request(ctx, "vault.status", json.RawMessage(`{}`))
	if err != nil {
		return "", err
	}
	if !r.OK {
		return "", ErrStatusRefused
	}
	var s struct {
		OwnerCheck struct {
			State string `json:"state"`
		} `json:"owner_check"`
	}
	if json.Unmarshal(r.Body, &s) != nil || !ValidOwnerCheck(s.OwnerCheck.State) {
		return "", errStatusMalformed
	}
	// Its own answer is returned even if a newer one was applied first:
	// that one shows in HoldCount and Held, which the caller checks
	// after.
	m.applyStatus(sent, s.OwnerCheck.State, hook)
	return s.OwnerCheck.State, nil
}

// NoteHold counts a hold seen elsewhere: a refusal that finds the vault
// held (the proxies' admission, AGENT-PLAN §4.9).
func (m *Manager) NoteHold() {
	m.mu.Lock()
	m.holds++
	m.mu.Unlock()
}

// DoubtCount is the number of times this computer's word on time became
// doubtful on evidence: a resume or a request left unanswered by a
// silent vault (Doubt), or a clock jump (looked for now). An approval given before the
// count moved is not used: the computer may have slept through a hold
// that has ended since (chosen; not in the spec).
func (m *Manager) DoubtCount() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.checkClockLocked()
	return m.doubts
}

// HoldRecheck is how often, at most, CheckHold asks the vault whether
// it is still held (chosen; not in the spec).
const HoldRecheck = time.Minute

// Held reports whether the vault was last seen held (AGENT-PLAN §4.4).
func (m *Manager) Held() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.held
}

// SetStatusHook makes f receive the owner check state of each
// vault.status that CheckHold sends, after OnStatus (for internal/leash,
// which keeps its own hold). Call it before CheckHold is first used.
func (m *Manager) SetStatusHook(f func(ownerCheck string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statusHook = f
}

// CheckHold sends vault.status in the background, at most once per
// HoldRecheck and one at a time, so that a hold ends promptly once the
// member has done the daily check (AGENT-PLAN §4.4: vault.status passes
// while the vault is held, and a successful one shows the hold ended).
// A tool call calls it while the vault is held; the vault's own
// vault.status at start and every 6 hours (internal/vaultconn) is not
// enough for that. The answer goes to OnStatus and the status hook.
func (m *Manager) CheckHold() { m.checkStatus(true) }

// CheckStatus is CheckHold without its limit of once per HoldRecheck:
// it sends vault.status unless one it sent is still waiting for its
// answer. The connector's proxies call it once a minute while one is
// open (AGENT-PLAN §4.9 "The end"): with the limit, a tick that came a
// little early would be skipped, leaving two minutes between checks.
func (m *Manager) CheckStatus() { m.checkStatus(false) }

// checkStatus is CheckHold, with its limit when limited.
func (m *Manager) checkStatus(limited bool) {
	now := m.now()
	m.mu.Lock()
	if m.checking || (limited && !m.statusAt.IsZero() && now.Before(m.statusAt.Add(HoldRecheck))) {
		m.mu.Unlock()
		return
	}
	m.checking, m.statusAt = true, now
	hook := m.statusHook
	sent := m.sendStatusLocked()
	m.bg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.bg.Done()
		defer func() {
			m.mu.Lock()
			m.checking = false
			m.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), RequestTimeout)
		defer cancel()
		r, err := m.conn.Request(ctx, "vault.status", json.RawMessage(`{}`))
		if err != nil || !r.OK {
			return
		}
		var s struct {
			OwnerCheck struct {
				State string `json:"state"`
			} `json:"owner_check"`
		}
		if json.Unmarshal(r.Body, &s) != nil || !ValidOwnerCheck(s.OwnerCheck.State) {
			return
		}
		m.applyStatus(sent, s.OwnerCheck.State, hook)
	}()
}

// Unanswered is told of a request sent to the vault at sent that had
// neither an answer nor any other sign (approval.waiting) by its
// deadline (internal/leash/request). If nothing at all has come from the
// vault since sent, it may be locked (VAULT-MESSAGING §12.1: a locked
// vault neither collects nor acks, and neither it nor the relay says
// so), and the session is suspect, as after a resume: it is shown as
// unknown, and the next Ensure or Verify checks it with vault.status
// before using it. Anything from the vault since sent shows it is
// answering; then nothing changes.
func (m *Manager) Unanswered(sent time.Time) {
	if !m.conn.LastContact().Before(sent) {
		return
	}
	m.Doubt()
}

// Snapshot returns the access session; a caller takes it before
// sending a request and gives it to OnAnswer with the answer.
func (m *Manager) Snapshot() pairing.Access { return m.conn.Access() }

// OnAnswer takes the error code of any other request's answer, with the
// session as it was when that request was sent (Snapshot):
// session_required means that session has ended (expired or ended while
// the connector did not see it) and sets none, unless a grant or an end
// changed the session since; owner_check_required means the vault is
// held.
func (m *Manager) OnAnswer(code string, sentWith pairing.Access) {
	switch code {
	case "session_required":
		m.mu.Lock()
		if sentWith.SessionID != "" && sentWith.SessionID == m.vaultLive {
			m.vaultLive = ""
		}
		m.mu.Unlock()
		m.conn.CompareAndSetAccess(sentWith, pairing.Access{State: pairing.AccessNone})
	case "owner_check_required":
		m.mu.Lock()
		m.held = true
		m.holds++
		m.mu.Unlock()
	}
}

// Describe says in plain words what a saved access session is at now
// (for `vettid-agent status`).
func Describe(a pairing.Access, now time.Time) string {
	switch {
	case a.State == pairing.AccessNone:
		return "none"
	case a.State == pairing.AccessActive && a.ExpiresAt.IsZero():
		return "active (its end is not known)"
	case a.State == pairing.AccessActive && now.Before(a.ExpiresAt):
		return "active until " + a.ExpiresAt.Local().Format("2006-01-02 15:04")
	case a.State == pairing.AccessActive:
		return "ended at " + a.ExpiresAt.Local().Format("2006-01-02 15:04")
	default:
		return "not known yet (checked with your vault on first use)"
	}
}
