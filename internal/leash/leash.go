// Package leash keeps the connector's LEASH grants (AGENT-PLAN §4.5, §6
// A3.1; VAULT-MESSAGING §10.11): the grants and `suspended` from
// leash.grant.updated and leash.grant.list, the status statements that
// keep each delegation presentable, and what leash.connection_info
// returns.
//
// Rules (AGENT-PLAN §4.5):
//
//   - Grants are re-read with leash.grant.list at every access session
//     start: the vault sends leash.grant.updated only within a session,
//     so saved grants and events alone are never trusted for
//     presentation.
//   - A delegation is presented only if it is among the current grants,
//     unexpired, while the connector has an access session, after the
//     grants were listed in that session, and never while the vault says
//     the agent is suspended.
//   - A status statement is refreshed when less than a quarter of its
//     lifetime (at least a minute) remains.
//
// Messages arrive in no guaranteed order (VAULT-MESSAGING §8.4; a failed
// deposit is sent again in a later flush, §8.3), so each grant set
// carries the vault's grant_seq (§10.11, AGENT-PLAN §4.5) and the
// connector keeps the highest it has seen: a set with a higher number
// replaces the grants, whether it is a list answer or an event; a lower
// one is ignored; an equal one describes the set already held and gives
// only fresher status statements. A set without a number is ignored
// (the vault is too old). While the number is unknown (a state saved
// before numbers were kept), only the answer to a list this process sent
// widens the grants; anything else may only narrow them. What the
// connector learns outside the sets (not_found, forbidden) is undone
// only by the answer to a list sent after it was learned.
//
// The grants and their number are saved in the record's `leash` member
// with the batch that carried them (vaultconn.Part), before the batch is
// acknowledged; status statements are kept in memory only (the list at
// the next session start brings fresh ones).
//
// Logs carry grant ids, types and error codes, never delegations or
// statements.
package leash

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/leashwire"
	"github.com/vettid/vettid-vault/vms/suite"

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// Timing (chosen; not in the spec).
const (
	// RequestTimeout bounds one request to the vault (as internal/access).
	RequestTimeout = access.RequestTimeout
	// listGrace: at process start the background loop waits this long
	// before listing on its own, unless something asked for a list.
	listGrace = 30 * time.Second
	// minGap: Present uses a statement past its refresh time (but still
	// current) if it was successfully refreshed less than minGap ago: a
	// statement of the shortest lifetime (60 s) is always within a minute
	// of its end, so the quarter rule alone would refresh it on every
	// presentation.
	minGap = 15 * time.Second
	// bgMinGap: the background loop refreshes one grant's statement at
	// most once per bgMinGap after a successful refresh.
	bgMinGap = time.Minute
	// wantedFor: the background loop refreshes only the statements of
	// grants Present was asked for within this time; the others are
	// refreshed on demand.
	wantedFor = 15 * time.Minute
	// retryMax bounds the pause after failed requests.
	retryMax = 5 * time.Minute
	// idle is how long the background loop sleeps with nothing due.
	idle = time.Minute
	// listTries bounds the lists one List sends when answers keep being
	// overtaken by newer events.
	listTries = 3
)

// Error is an outcome with a stable code (AGENT-PLAN §4.1).
type Error struct {
	Code string
	Text string
}

func (e *Error) Error() string { return e.Text }

// Is matches by code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

var (
	// ErrSuspended: the vault paused this agent (AGENT-PLAN §11).
	ErrSuspended = &Error{Code: "suspended", Text: "Your vault paused this agent after repeated refused requests. You can resume it on your phone."}
	// ErrNotGranted: no such current grant (chosen text).
	ErrNotGranted = &Error{Code: "not_granted", Text: "Your vault has given this agent no such grant. You can change its permissions on your phone."}
	// ErrNotPresentable: the grant carries no delegation the vault serves
	// (chosen text).
	ErrNotPresentable = &Error{Code: "not_presentable", Text: "This grant has no signed delegation. Issue it again on your phone."}
	// ErrNoSession: no access session, so the grants cannot be confirmed
	// (chosen text; the tool asks for one through internal/access).
	ErrNoSession = &Error{Code: "session_required", Text: "This agent has no access session with your vault, so its grants cannot be confirmed."}
	// ErrUnconfirmed: the grants have not been listed in this session
	// and could not be (chosen text).
	ErrUnconfirmed = &Error{Code: "vault_unreachable", Text: "This agent's grants could not be confirmed with your vault. Try again."}
	// ErrVaultTooOld: the vault sends grant sets without grant_seq
	// (AGENT-PLAN §4.5; owner decision of 2026-11-05).
	ErrVaultTooOld = &Error{Code: "vault_too_old", Text: "Your vault is too old for this connector. Update your vault, then try again."}
	// ErrNoDevice: the connection has no device id, so no grant could be
	// checked as this agent's.
	ErrNoDevice = errors.New("the saved pairing has no device id: run `vettid-agent pair --restart`")
)

// Conn is what this package uses of vaultconn.Conn.
type Conn interface {
	RequestWithID(ctx context.Context, id, typ string, body json.RawMessage) (*vaultconn.Response, error)
	Access() pairing.Access
	DeviceID() string
	IdentityKey() ed25519.PublicKey
	LastContact() time.Time
	ClockSuspect() bool
}

// Options configure New.
type Options struct {
	// Saved is the record's `leash` member (nil: none), loaded by Bind.
	Saved json.RawMessage
	// VaultID and Name are shown by ConnectionInfo.
	VaultID, Name string
	// OnAnswer, if set, receives session_required and
	// owner_check_required answers to this package's requests, with the
	// access session as it was when the request was sent
	// (access.Manager.OnAnswer). It is called without locks held.
	OnAnswer func(code string, sentWith pairing.Access)
	Now      func() time.Time
	Log      *slog.Logger
}

// Manager keeps one connector's grants. It is safe for concurrent use;
// Apply and Snapshot are called by vaultconn in Run's goroutine.
type Manager struct {
	// suspected, if set, reports whether the access session waits for a
	// vault.status after a resume or a clock jump (internal/access): it is
	// then neither used nor shown as live on this computer's clock.
	suspected func() bool
	// vaultNamed, if set, reports whether a session is live by the vault's
	// last word although this computer's clock puts its end in the past
	// (internal/access VaultNamed).
	vaultNamed func(pairing.Access) bool
	// waitedSuspect: step held the grants' work off for the suspicion;
	// the next status (OnStatus) wakes it.
	waitedSuspect bool
	o             Options
	now           func() time.Time
	log           *slog.Logger
	wake          chan struct{}

	mu       sync.Mutex
	conn     Conn
	deviceID string
	ik       ed25519.PublicKey
	// The grants as last applied, sorted by id; asOf: when they last
	// changed, or when this process's own list last found them unchanged.
	grants    []*Grant
	suspended bool
	// suspendedCh is closed while suspended is true, and replaced by an
	// open one when it turns false (WhenSuspended; syncSuspendedLocked).
	suspendedCh chan struct{}
	asOf        time.Time
	saved       bool // grants, suspended, asOf and seq hold something to save
	// seq is the grant_seq of the grants held (saved with them); 0: not
	// known (none applied yet, or a state saved before numbers were
	// kept). While it is 0, floor is the highest number of a set applied
	// only as a narrowing: a list answer below it is older than what was
	// learned from that set.
	seq   uint64
	floor uint64
	// suspSeq is the highest grant_seq of a set seen saying suspended
	// (applied or not); missed is the highest of a suspension learned
	// only from a set ignored as older than the one held
	// (MissedSuspension).
	suspSeq uint64
	missed  uint64
	// gen counts what the connector learned outside the sets: not_found
	// and forbidden (forbidden: the suspension it taught). lists maps the
	// id of each list this process sent to gen at the time it was sent;
	// only the answer to a list sent after a mark clears it.
	gen       uint64
	lists     map[string]uint64
	forbidden bool
	// tooOld: the last grant set had no grant_seq (ignored; tools answer
	// vault_too_old); tooOldLogged: said so in the log in this session.
	tooOld       bool
	tooOldLogged bool
	// listed: a grant set was applied in full from a list sent in this
	// access session (in this process). Nothing is presented without it.
	listed   bool
	needList bool
	listing  chan struct{} // closed when the list in flight ends
	// listFails and nextList pace the background loop's lists.
	listFails int
	nextList  time.Time
	// sessionMsgs: the inner ids of the last device.session.granted and
	// .ended applied (at most maxSessionMsgs). After a failed save the
	// same messages are applied again (vaultconn.Part); one already
	// applied in this process changes nothing, so retried saves don't
	// reset the lists' pacing.
	sessionMsgs []string
	// held: the vault answered owner_check_required; the background loop
	// lists and refreshes nothing until a vault.status that is not held
	// (OnStatus) shows the hold ended, and then resumes at once (OnStatus
	// wakes it). Neither a leash.grant.updated nor the answer to a list
	// ends it: either can have been sent before the hold and arrive after
	// it (VAULT-MESSAGING §8.4), and nothing in it says the hold ended.
	// While held, a tool call has internal/access send vault.status
	// at most once a minute (access.CheckHold), whose answer reaches
	// OnStatus.
	held bool
	// Statements by grant id (memory only), and per grant: when one was
	// last asked for, last refreshed successfully, last wanted by
	// Present, consecutive failures, and grants the vault said are not in
	// force (not_found), until a list sent after that says otherwise.
	statements map[string]*statement
	fetched    map[string]time.Time
	refreshed  map[string]time.Time
	wanted     map[string]time.Time
	fails      map[string]int
	dead       map[string]bool
	started    time.Time

	// listTaken: for each answer to a list of this process's that Apply
	// applied, by its request id, what its own set did (set by applySet
	// through setConfirmed, setAsked and setTooOld); taken by listOnceSaw.
	listTaken                         map[string]listOutcome
	setConfirmed, setAsked, setTooOld bool
}

// listOutcome is what one list's own answer did when Apply applied it,
// whatever other lists did to the shared flags since.
type listOutcome int

const (
	// listNotTaken: not applied, or its set did not confirm the grants
	// (older than the set held, refused, malformed, or asking for
	// another list).
	listNotTaken listOutcome = iota
	// listConfirmed: its set confirmed the grants without asking for
	// another list.
	listConfirmed
	// listTooOld: its set had no grant_seq.
	listTooOld
)

// New returns a Manager; Bind loads the saved grants (for display only
// until they are listed again).
func New(o Options) *Manager {
	if o.Now == nil {
		o.Now = time.Now
	}
	m := &Manager{o: o, now: o.Now, log: o.Log, wake: make(chan struct{}, 1), lists: map[string]uint64{}, listTaken: map[string]listOutcome{},
		statements: map[string]*statement{}, fetched: map[string]time.Time{}, refreshed: map[string]time.Time{},
		wanted: map[string]time.Time{}, fails: map[string]int{}, dead: map[string]bool{}, suspendedCh: make(chan struct{})}
	if m.log == nil {
		m.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	m.started = m.now()
	return m
}

// Bind gives the Manager its connection, whose device id and identity
// key every grant must name, and loads the saved grants. It fails when
// the connection has no device id (nothing could be checked as this
// agent's). A saved member that does not parse is ignored (logged):
// nothing in it would be presented anyway.
func (m *Manager) Bind(conn Conn) error {
	id := conn.DeviceID()
	if id == "" {
		return ErrNoDevice
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.conn, m.deviceID, m.ik = conn, id, conn.IdentityKey()
	if m.o.Saved != nil {
		s, err := decodeSaved(m.o.Saved, id)
		if err != nil {
			m.log.Warn("saved grants ignored", "err", err)
		} else {
			m.grants, m.suspended, m.asOf, m.seq, m.saved = m.forMe(s.grants), s.suspended, s.asOf, s.seq, true
			m.syncSuspendedLocked()
		}
	}
	return nil
}

// forMe drops grants whose delegation names another agent key.
func (m *Manager) forMe(gs []*Grant) []*Grant {
	return slices.DeleteFunc(slices.Clone(gs), func(g *Grant) bool {
		if g.del != nil && !suite.EqualPublic(g.del.Sub, m.ik) {
			m.log.Warn("grant dropped: its delegation names another agent", "grant", g.ID)
			return true
		}
		return false
	})
}

func (m *Manager) signal() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Where a grant set came from.
type source int

const (
	// fromEvent: a leash.grant.updated, or the answer to a list this
	// process did not send (internal/access's check).
	fromEvent source = iota
	// fromOwnStale: the answer to a list this process sent before
	// something was learned outside the sets (not_found, forbidden).
	fromOwnStale
	// fromOwn: the answer to a list this process sent, with nothing
	// learned outside the sets since.
	fromOwn
)

// Apply takes a batch of messages inside its save (vaultconn.Part):
// leash.grant.updated and answers to leash.grant.list (see applySet);
// device.session.granted starts a session, whose grants are listed
// again before anything is presented; device.session.ended ends it.
// Applying the same batch again gives the same result or a narrower one.
func (m *Manager) Apply(batch []vaultconn.Message) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, msg := range batch {
		switch {
		case msg.Re == "" && msg.Type == "leash.grant.updated":
			m.applySet(msg.Body, fromEvent)
		case msg.Re != "" && msg.Type == "leash.grant.list" && msg.OK:
			src := fromEvent
			if g, mine := m.lists[msg.Re]; mine {
				src = fromOwnStale
				if g == m.gen {
					src = fromOwn
				}
			}
			delete(m.lists, msg.Re)
			m.setConfirmed, m.setAsked, m.setTooOld = false, false, false
			m.applySet(msg.Body, src)
			if src != fromEvent {
				// This list's own outcome, whatever other lists do to the
				// shared flags meanwhile (ListNow reads it).
				switch {
				case m.setTooOld:
					m.listTaken[msg.Re] = listTooOld
				case m.setConfirmed && !m.setAsked:
					m.listTaken[msg.Re] = listConfirmed
				default:
					m.listTaken[msg.Re] = listNotTaken
				}
			}
		case msg.Re == "" && msg.Type == "device.session.granted":
			if m.sessionMsgSeen(msg.ID) {
				continue
			}
			// A list sent in an earlier session describes the grants as
			// they were then (the vault sends no events between
			// sessions): its answer counts as another's list. (A list
			// the new session sent before this message was applied is
			// forgotten too; that costs one more list.)
			m.lists = map[string]uint64{}
			m.listed, m.needList = false, true
			m.listFails, m.nextList = 0, time.Time{}
			m.tooOldLogged = false
			m.signal()
		case msg.Re == "" && msg.Type == "device.session.ended":
			if m.sessionMsgSeen(msg.ID) {
				continue
			}
			// As for granted: a session can start without a granted
			// reaching Apply (internal/access's probe), and a list sent in
			// the ended one must not confirm the grants in the next.
			m.lists = map[string]uint64{}
			m.listed = false
		}
	}
}

// maxSessionMsgs bounds sessionMsgs.
const maxSessionMsgs = 64

// sessionMsgSeen reports whether the session message id was applied
// already, and notes it if not. m.mu is held.
func (m *Manager) sessionMsgSeen(id string) bool {
	if id == "" {
		return false
	}
	if slices.Contains(m.sessionMsgs, id) {
		return true
	}
	if len(m.sessionMsgs) >= maxSessionMsgs {
		m.sessionMsgs = append(m.sessionMsgs[:0], m.sessionMsgs[1:]...)
	}
	m.sessionMsgs = append(m.sessionMsgs, id)
	return false
}

// grantSet is the body of leash.grant.updated and of an agent's
// leash.grant.list answer: all of its grants, whether it is suspended,
// and the set's number.
type grantSet struct {
	Grants    *[]json.RawMessage `json:"grants"`
	Suspended *bool              `json:"suspended"`
	GrantSeq  json.RawMessage    `json:"grant_seq"`
}

// parseSeq reads grant_seq: an unsigned 64-bit integer, written as
// digits; 0, absent, null or anything else counts as absent (0)
// (VAULT-MESSAGING §10.11, 0.85.3), including forms such as 1e3 or
// 42.0 (chosen; not in the spec: the vault writes plain digits).
func parseSeq(raw json.RawMessage) uint64 {
	n, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// applySet applies a grant set (m.mu held). A set that does not parse
// presents nothing until a list is applied; a set without grant_seq is
// ignored and paced as a failed list; a grant that does not parse, is
// for another agent or appears twice is dropped. Then, by its number
// against the one held (AGENT-PLAN §4.5):
//
//   - lower: ignored (an answer to this process's own list asks for
//     another);
//   - equal: the set already held; only fresher statements are taken; as
//     the answer to this process's own list it must list only grants
//     held, in their versions (else it confirms nothing and the grants
//     are listed again); it removes the grants it omits (an expiry takes
//     no number), confirms the rest and says whether the agent is
//     suspended;
//   - higher: it replaces the grants, adding as well as removing;
//   - while the number held is unknown, only the answer to this
//     process's own list replaces the grants; anything else only removes
//     (grants absent from it or present in another version) and may
//     suspend, and a list is asked for.
//
// What was learned outside the sets (a grant answered not_found, a
// suspension answered forbidden) holds whatever the number, until the
// answer to a list sent after it was learned.
func (m *Manager) applySet(body json.RawMessage, src source) {
	// Whatever path the set takes (narrow and clearMarks included), the
	// channel follows the flag once it is applied.
	defer m.syncSuspendedLocked()
	now := m.now()
	own := src != fromEvent
	var set grantSet
	if json.Unmarshal(body, &set) != nil || set.Grants == nil || set.Suspended == nil || len(*set.Grants) > MaxGrants {
		m.log.Warn("malformed grant set; nothing is presented until the grants are listed again")
		m.listed = false
		m.askListLocked()
		m.signal()
		return
	}
	seq := parseSeq(set.GrantSeq)
	if seq == 0 {
		if !m.tooOldLogged {
			m.log.Warn("grant set without grant_seq ignored: the vault is too old for this connector")
			m.tooOldLogged = true
		}
		// It may have been a revocation: nothing is presented until a
		// list with a number is applied.
		m.tooOld, m.listed, m.setTooOld = true, false, true
		m.askListLocked()
		m.listFailed()
		m.signal()
		return
	}
	m.tooOld = false
	var in []*Grant
	seen := map[string]int{}
	raw := map[string]*wireGrant{}
	for _, r := range *set.Grants {
		var w wireGrant
		if json.Unmarshal(r, &w) != nil {
			m.log.Warn("malformed grant dropped")
			continue
		}
		g, err := parseGrant(&w, m.deviceID)
		if err != nil {
			m.log.Warn("invalid grant dropped", "grant", logID(w.GrantID))
			continue
		}
		seen[g.ID]++
		raw[g.ID] = &w
		in = append(in, g)
	}
	in = slices.DeleteFunc(in, func(g *Grant) bool {
		if seen[g.ID] > 1 {
			m.log.Warn("grant listed twice dropped", "grant", g.ID)
			return true
		}
		return false
	})
	in = m.forMe(in)
	byID := map[string]*Grant{}
	for _, g := range in {
		byID[g.ID] = g
	}

	if *set.Suspended && seq > m.suspSeq {
		if m.seq != 0 && seq < m.seq || m.seq == 0 && seq < m.floor {
			// A suspension numbered after any seen, in a set older than
			// the one held: the agent was suspended and resumed, and the
			// sets came out of order (§8.4), so it was never seen as
			// suspended.
			m.missed = seq
			m.log.Warn("a suspension arrived after the set that ended it")
		}
		m.suspSeq = seq
	}
	switch {
	case m.seq != 0 && seq < m.seq, m.seq == 0 && seq < m.floor:
		// Older than what is held.
		if own {
			m.askListLocked()
			m.signal()
		}
		return
	case m.seq != 0 && seq == m.seq:
		if own {
			if !heldGrants(m.grants, byID) {
				// The vault numbers every change but an expiry, so the
				// answer to this process's own list under the number
				// held lists the grants held, less any expired since.
				// One listing a grant not held, or in another version, is
				// never trusted to widen or confirm anything; only a
				// suspension in it is taken. The grants are listed again
				// (paced as a failed list, by listOnce or the background
				// loop).
				m.log.Warn("grant list differs from the grants held under the same grant_seq; listing again")
				if *set.Suspended && !m.suspended {
					m.suspended, m.saved = true, true
					m.statements = map[string]*statement{}
				}
				m.listed = false
				m.signal()
				return
			}
			// Grants it omits (expired at the vault, or by the vault's
			// clock) go.
			m.narrow(byID, false, now)
			if src == fromOwn {
				// It says whether the agent is suspended now, including
				// a suspension saved before a restart that the vault has
				// since lifted (or never set) under the same number.
				m.clearMarks(*set.Suspended)
				if m.suspended != *set.Suspended {
					m.suspended, m.saved = *set.Suspended, true
					if m.suspended {
						m.statements = map[string]*statement{}
					}
				}
			} else if *set.Suspended && !m.suspended {
				// Sent before a mark: it may only narrow.
				m.suspended, m.saved = true, true
				m.statements = map[string]*statement{}
			}
		}
		if !m.suspended {
			for _, g := range m.grants {
				n := byID[g.ID]
				if n == nil || n.Version != g.Version || m.dead[g.ID] {
					continue
				}
				// Checked against the grant held: its statement must bind
				// the delegation that is presented.
				if st := m.statementFrom(g, raw[g.ID], now); st != nil {
					if cur := m.statements[g.ID]; cur == nil || st.issuedAt.After(cur.issuedAt) {
						m.statements[g.ID] = st
					}
				}
			}
		}
		if own {
			// The vault listed the grants held, unchanged: they are as of
			// now (grants_as_of). Not for a list sent before a not_found
			// or forbidden was learned: it says nothing of that.
			if src == fromOwn {
				m.asOf = now
			}
			m.confirmed(src)
		}
		return
	case m.seq == 0 && !own:
		m.narrow(byID, *set.Suspended, now)
		m.floor = max(m.floor, seq)
		m.askListLocked()
		m.signal()
		return
	}

	// A higher number (or, while it is unknown, this process's own list)
	// replaces the grants.
	if src == fromOwn {
		m.clearMarks(*set.Suspended)
	}
	var gs []*Grant
	for _, g := range in {
		if old := m.find(g.ID); old != nil && g.Version < old.Version {
			m.log.Warn("grant in an older version dropped", "grant", g.ID)
			m.askListLocked()
			continue
		}
		gs = append(gs, g)
	}
	slices.SortFunc(gs, func(a, b *Grant) int { return strings.Compare(a.ID, b.ID) })
	suspended := *set.Suspended || m.forbidden
	// Each grant's statement is the one sent with it, if any (the vault
	// sends none for a grant not in force, while suspended or while held):
	// statements of grants no longer present, or sent without one, go.
	stmts := map[string]*statement{}
	if !suspended {
		for _, g := range gs {
			if st := m.statementFrom(g, raw[g.ID], now); st != nil {
				stmts[g.ID] = st
			}
		}
	}
	m.grants, m.suspended, m.asOf, m.seq, m.floor, m.saved = gs, suspended, now, seq, 0, true
	m.statements = stmts
	if own {
		m.confirmed(src)
	}
	m.signal()
}

// statementFrom checks the statement sent with g, if any (m.mu held).
func (m *Manager) statementFrom(g *Grant, w *wireGrant, now time.Time) *statement {
	if w == nil || w.Status == nil && w.StatusSig == nil {
		return nil
	}
	st, err := checkStatement(g, w.Status, w.StatusSig, w.Rotations, now)
	if err != nil {
		m.log.Warn("status statement refused", "grant", g.ID)
		return nil
	}
	return st
}

// heldGrants reports whether every grant in in (by id) is held, in the
// same version.
func heldGrants(held []*Grant, in map[string]*Grant) bool {
	for id, n := range in {
		i := slices.IndexFunc(held, func(g *Grant) bool { return g.ID == id })
		if i < 0 || held[i].Version != n.Version {
			return false
		}
	}
	return true
}

// clearMarks undoes what was learned outside the sets (m.mu held): the
// answer to a list sent after it was learned says what holds now.
func (m *Manager) clearMarks(suspended bool) {
	if m.forbidden {
		m.forbidden, m.suspended, m.saved = false, suspended, true
	}
	m.dead = map[string]bool{}
	// fails is kept: it paces refreshes of a grant the vault lists but
	// answers not_found for, and a successful refresh resets it.
}

// askListLocked asks for another list (m.mu held), and notes that the
// set being applied asked for it (setAsked).
func (m *Manager) askListLocked() {
	m.needList = true
	m.setAsked = true
}

// confirmed records that the answer to this process's own list was
// applied (m.mu held): the grants count as listed in this session; one
// sent before a mark asks for another, which can clear it.
func (m *Manager) confirmed(src source) {
	m.listed, m.setConfirmed = true, true
	if src == fromOwnStale && (m.forbidden || len(m.dead) > 0) {
		m.askListLocked()
	}
	if !m.needList {
		m.listFails, m.nextList = 0, time.Time{}
	}
	m.signal()
}

// narrow removes the grants absent from byID or present in it in another
// version, and suspends if it says so (m.mu held); it adds nothing and
// resumes nothing.
func (m *Manager) narrow(byID map[string]*Grant, suspended bool, now time.Time) {
	changed := false
	var kept []*Grant
	for _, g := range m.grants {
		if n := byID[g.ID]; n != nil && n.Version == g.Version {
			kept = append(kept, g)
			continue
		}
		delete(m.statements, g.ID)
		changed = true
	}
	if suspended && !m.suspended {
		m.suspended = true
		m.statements = map[string]*statement{}
		changed = true
	}
	if changed {
		m.grants, m.asOf, m.saved = kept, now, true
	}
}

// Snapshot returns the record's `leash` member (vaultconn.Part).
func (m *Manager) Snapshot() json.RawMessage {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.saved {
		return m.o.Saved
	}
	b, err := encodeSaved(m.grants, m.suspended, m.asOf, m.seq)
	if err != nil {
		return m.o.Saved
	}
	return b
}

// OnStatus takes the owner check state of each vault.status
// (vaultconn.Options.OnStatus): anything but "held" ends a hold.
func (m *Manager) OnStatus(ownerCheck string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ownerCheck != "held" && m.held {
		m.held = false
		m.signal()
	}
	// A status ends the suspicion of internal/access (it calls this after
	// clearing it): work held off for it starts now, not after idle.
	if m.waitedSuspect && !m.suspectedLocked() {
		m.waitedSuspect = false
		m.signal()
	}
}

// Relist asks the background loop for a fresh list of the grants at once
// (not waiting out the pause after failed lists: the refusal may mean a
// suspension, and refused requests are themselves rate-limited) and
// marks nothing: for a `forbidden` answer to an agent.request, which
// names no grant (AGENT-PLAN §4.5). The numbered list says whether the
// agent was suspended or a grant revoked. A vault known to be too old
// keeps its pause: its lists carry no number, so they could not say.
func (m *Manager) Relist() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.needList = true
	if !m.tooOld {
		m.nextList = time.Time{}
	}
	m.signal()
}

// Held reports whether the vault answered owner_check_required and no
// vault.status has shown the hold ended since.
func (m *Manager) Held() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.held
}

// Suspended reports whether the vault suspended this agent (§10.11), as
// last learned.
func (m *Manager) Suspended() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.suspended
}

// MissedSuspension is the grant_seq of the latest suspension this
// process never saw in force (0: none): a grant set saying suspended,
// numbered above any such set seen, that arrived after a set numbered
// above it had been applied (the vault suspended and resumed the agent,
// and the two sets came out of order). The connector's proxies void the
// calls admitted under a lower GrantSeq, and close the proxies they
// opened (AGENT-PLAN §4.9).
func (m *Manager) MissedSuspension() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.missed
}

// GrantSeq is the grant_seq of the grants held, or, while that is not
// known, of the highest set applied as a narrowing (0: neither): what a
// later set is judged older or newer by.
func (m *Manager) GrantSeq() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seq != 0 {
		return m.seq
	}
	return m.floor
}

// WhenSuspended returns a channel that is closed while the agent is
// suspended: at once if it is now, else when the vault suspends it. Once
// it is no longer suspended, a later call returns a new channel. Proxies
// close on it (AGENT-PLAN §4.9 "The end").
func (m *Manager) WhenSuspended() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.suspendedCh
}

// syncSuspendedLocked makes suspendedCh follow suspended; m.mu is held.
// Every write of suspended is followed by it (Bind, applySet, refresh).
func (m *Manager) syncSuspendedLocked() {
	select {
	case <-m.suspendedCh:
		if !m.suspended {
			m.suspendedCh = make(chan struct{})
		}
	default:
		if m.suspended {
			close(m.suspendedCh)
		}
	}
}

// activeAt reports whether a is a session usable at now.
func activeAt(a pairing.Access, now time.Time) bool {
	return a.State == pairing.AccessActive && (a.ExpiresAt.IsZero() || now.Before(a.ExpiresAt))
}

func (m *Manager) answer(code string, sentWith pairing.Access) {
	if m.o.OnAnswer != nil {
		m.o.OnAnswer(code, sentWith)
	}
}

// List asks the vault for the grants (leash.grant.list) unless a list is
// in flight, in which case it waits for that one. The answer itself is
// applied by Apply, inside the save of its batch; it confirms the grants
// only if nothing was learned while it was on its way, otherwise List
// sends another (at most listTries in all).
func (m *Manager) List(ctx context.Context) error {
	m.mu.Lock()
	if m.conn == nil {
		m.mu.Unlock()
		return ErrUnconfirmed
	}
	if ch := m.listing; ch != nil {
		m.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.tooOld {
			return ErrVaultTooOld
		}
		if !m.listed || m.needList {
			return ErrUnconfirmed
		}
		return nil
	}
	ch := make(chan struct{})
	m.listing = ch
	conn := m.conn
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.listing = nil
		close(ch)
		m.mu.Unlock()
	}()
	for try := 0; try < listTries; try++ {
		done, err := m.listOnce(ctx, conn)
		if done || err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.listFailed()
	m.mu.Unlock()
	return ErrUnconfirmed
}

// ListNow sends a leash.grant.list of its own, now: never one in flight
// or one sent before it, never the set held, and whatever the failed
// lists' pacing says. Its answer is applied as any list's (Apply, by
// grant_seq), so a suspension it shows is recorded. It returns nil only
// if the vault answered it with suspended false; ErrSuspended if
// suspended or forbidden; access.ErrOwnerCheck if the vault is held;
// any other error otherwise. The connector asks it before a proxy opens
// (AGENT-PLAN §4.9 "Checks before opening").
func (m *Manager) ListNow(ctx context.Context) error {
	m.mu.Lock()
	conn := m.conn
	m.mu.Unlock()
	if conn == nil {
		return ErrUnconfirmed
	}
	var resp *vaultconn.Response
	var own listOutcome
	_, err := m.listOnceSaw(ctx, conn, func(r *vaultconn.Response, o listOutcome) { resp, own = r, o })
	switch {
	case resp == nil:
		if err == nil {
			err = ErrUnconfirmed
		}
		return err
	case !resp.OK && resp.ErrorCode == "owner_check_required":
		return access.ErrOwnerCheck
	case !resp.OK && err != nil:
		// listOnce's: ErrSuspended for forbidden, ErrNoSession, or
		// ErrUnconfirmed with the code.
		return err
	case !resp.OK:
		return ErrUnconfirmed
	case own == listTooOld:
		// Its own set had no grant_seq.
		return ErrVaultTooOld
	case own != listConfirmed:
		// An OK answer not applied, or whose own set did not confirm the
		// grants (older than the set held, refused, or asking for
		// another list), as Apply recorded it for this list: what it
		// says is not what is held.
		return ErrUnconfirmed
	}
	// From here on only this list's own outcome is read: listOnceSaw's
	// error for an OK answer comes from the shared flags (m.tooOld,
	// m.listed, m.needList), which another list answered meanwhile may
	// have set.
	var b struct {
		Suspended *bool `json:"suspended"`
	}
	switch {
	case json.Unmarshal(resp.Body, &b) != nil || b.Suspended == nil:
		return ErrUnconfirmed
	case *b.Suspended:
		return ErrSuspended
	}
	return nil
}

// listOnce sends one list; done is false when its answer was overtaken
// (older than what was learned meanwhile, or sent before a mark).
func (m *Manager) listOnce(ctx context.Context, conn Conn) (done bool, err error) {
	return m.listOnceSaw(ctx, conn, nil)
}

// listOnceSaw is listOnce; saw, if set, is given the vault's answer,
// once its effects are recorded (m.mu not held), and whether Apply
// recorded for this list's own set (listTaken).
func (m *Manager) listOnceSaw(ctx context.Context, conn Conn, saw func(*vaultconn.Response, listOutcome)) (done bool, err error) {
	now := m.now()
	id, err := envelope.NewULID(now)
	if err != nil {
		return false, ErrUnconfirmed
	}
	sentWith := conn.Access()
	m.mu.Lock()
	m.lists[id] = m.gen
	m.needList = false
	m.mu.Unlock()
	rctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	r, err := conn.RequestWithID(rctx, id, "leash.grant.list", json.RawMessage(`{}`))
	var own listOutcome
	if saw != nil && err == nil {
		// Deferred before m.mu is taken: it runs after every return
		// below has let go of it.
		defer func() { saw(r, own) }()
	}
	m.mu.Lock()
	own = m.listTaken[id]
	delete(m.listTaken, id)
	if err != nil || !r.OK {
		delete(m.lists, id)
		m.needList = true
	}
	if err != nil {
		m.listFailed()
		m.mu.Unlock()
		if errors.Is(err, vaultconn.ErrRefused) {
			return true, err
		}
		return true, ErrUnconfirmed
	}
	if !r.OK {
		code := r.ErrorCode
		var out error
		switch code {
		case "session_required":
			m.listed = false
			out = ErrNoSession
		case "owner_check_required":
			m.held = true
			out = access.ErrOwnerCheck
		case "forbidden":
			// Not an answer the spec lists for an agent's own list (a
			// suspension comes as suspended: true); taken as leash.status.get's
			// is, failing secure. The list that follows is paced as after
			// a failed one.
			m.forbiddenLocked()
			m.listFailed()
			out = ErrSuspended
		default:
			m.listFailed()
			out = fmt.Errorf("%w (the vault answered %s)", ErrUnconfirmed, logID(code))
		}
		m.mu.Unlock()
		m.answer(code, sentWith)
		if code == "forbidden" {
			m.signal()
		}
		return true, out
	}
	defer m.mu.Unlock()
	if _, pending := m.lists[id]; pending {
		// Answered but never applied (no Apply saw it).
		delete(m.lists, id)
		m.needList = true
		m.listFailed()
		return true, ErrUnconfirmed
	}
	if m.tooOld {
		// No grant_seq: ignored, and already paced as a failed list.
		return true, ErrVaultTooOld
	}
	if m.needList {
		// Overtaken by something learned meanwhile, or the set did not
		// parse: list again.
		return false, nil
	}
	if !m.listed {
		m.listFailed()
		return true, ErrUnconfirmed
	}
	return true, nil
}

// forbiddenLocked records a forbidden answer: the agent is suspended
// (§10.11), and nothing is presented until a list sent after this says
// otherwise. m.mu is held.
func (m *Manager) forbiddenLocked() {
	m.suspended, m.forbidden, m.saved = true, true, true
	m.syncSuspendedLocked()
	m.statements = map[string]*statement{}
	m.gen++
	m.needList = true
}

func (m *Manager) listFailed() {
	m.listFails++
	m.nextList = m.now().Add(backoff(minGap, retryMax, m.listFails))
}

// backoff returns base doubled n-1 times, at most max.
func backoff(base, limit time.Duration, n int) time.Duration {
	d := base
	for i := 1; i < n && d < limit; i++ {
		d *= 2
	}
	return min(d, limit)
}

// refresh asks the vault for a fresh status statement of one grant
// (leash.status.get).
func (m *Manager) refresh(ctx context.Context, id string) error {
	m.mu.Lock()
	conn := m.conn
	m.fetched[id] = m.now()
	m.mu.Unlock()
	if conn == nil {
		return ErrUnconfirmed
	}
	sentWith := conn.Access()
	body, _ := json.Marshal(map[string]string{"grant_id": id})
	rctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	r, err := conn.RequestWithID(rctx, "", "leash.status.get", body)
	m.mu.Lock()
	if err != nil {
		m.fails[id]++
		m.mu.Unlock()
		if errors.Is(err, vaultconn.ErrRefused) {
			return err
		}
		if conn.ClockSuspect() {
			return access.ErrClockWrong
		}
		return access.ErrUnreachable
	}
	if !r.OK {
		code := r.ErrorCode
		var out error
		switch code {
		case "not_found":
			// Not this agent's grant or not in force (revoked or
			// expired): never presented again until a list sent after
			// this says otherwise.
			delete(m.statements, id)
			m.dead[id] = true
			m.fails[id]++ // paces the background loop's next try
			m.gen++
			m.needList = true
			out = ErrNotGranted
		case "forbidden":
			m.forbiddenLocked()
			out = ErrSuspended
		case "owner_check_required":
			m.held = true
			out = access.ErrOwnerCheck
		case "session_required":
			m.listed = false
			out = ErrNoSession
		default:
			m.fails[id]++
			out = fmt.Errorf("%w (the vault answered %s)", ErrUnconfirmed, logID(code))
		}
		m.mu.Unlock()
		m.answer(code, sentWith)
		m.signal()
		return out
	}
	defer m.mu.Unlock()
	var b struct {
		GrantID   string            `json:"grant_id"`
		Status    []byte            `json:"status"`
		StatusSig []byte            `json:"status_sig"`
		Rotations []json.RawMessage `json:"rotations"`
	}
	g := m.find(id)
	if g == nil || m.dead[id] {
		// Revoked while the answer was on its way.
		return ErrNotGranted
	}
	if m.suspended {
		return ErrSuspended
	}
	if json.Unmarshal(r.Body, &b) != nil || b.GrantID != id {
		m.fails[id]++
		return ErrUnconfirmed
	}
	st, err := checkStatement(g, b.Status, b.StatusSig, b.Rotations, m.now())
	if err != nil {
		m.fails[id]++
		m.log.Warn("status statement refused", "grant", id)
		return ErrUnconfirmed
	}
	m.statements[id] = st
	m.refreshed[id] = m.now()
	m.fails[id] = 0
	return nil
}

// find returns the current grant id (m.mu held).
func (m *Manager) find(id string) *Grant {
	for _, g := range m.grants {
		if g.ID == id {
			return g
		}
	}
	return nil
}

// presentable returns the grant id if it may be presented at now
// (m.mu held): the grants were listed in this access session, the agent
// is not suspended, and the grant is current, unexpired, not refused by
// the vault, and carries a delegation for this agent.
func (m *Manager) presentable(id string, now time.Time) (*Grant, error) {
	if m.suspended {
		return nil, ErrSuspended
	}
	if m.conn == nil || !m.sessionLiveLocked(m.conn.Access(), now) || m.suspectedLocked() {
		return nil, ErrNoSession
	}
	if !m.listed {
		if m.tooOld {
			return nil, ErrVaultTooOld
		}
		return nil, ErrUnconfirmed
	}
	g := m.find(id)
	if g == nil || g.expired(now) || m.dead[id] {
		return nil, ErrNotGranted
	}
	if g.del == nil || m.ik == nil || !suite.EqualPublic(g.del.Sub, m.ik) {
		return nil, ErrNotPresentable
	}
	return g, nil
}

// usable reports whether st may be presented at now without a refresh:
// current, and before its refresh time or successfully refreshed less
// than minGap ago.
func (m *Manager) usable(id string, st *statement, now time.Time) bool {
	if st == nil || now.Before(st.issuedAt.Add(-leashwire.StatusSkew)) || !now.Before(st.notAfter) {
		return false
	}
	if now.Before(st.refreshAt()) {
		return true
	}
	r, ok := m.refreshed[id]
	return ok && now.Before(r.Add(minGap))
}

// Present returns what this agent shows a relying party for one of its
// grants (VAULT-MESSAGING §10.11 "Status statements"): the delegation,
// the member's signature, a current status statement and the vault's
// rotation chain, the statement refreshed first if less than a quarter
// of its lifetime (at least a minute) remains. It lists the grants first
// if they were not listed in this access session. It never presents a
// grant that is not among the current grants, expired or refused by the
// vault, nor anything while the agent is suspended or has no access
// session.
func (m *Manager) Present(ctx context.Context, id string) (*leashwire.Presented, error) {
	m.mu.Lock()
	m.wanted[id] = m.now()
	_, err := m.presentable(id, m.now())
	// An old vault is asked again only when the pacing allows.
	retry := errors.Is(err, ErrUnconfirmed) || errors.Is(err, ErrVaultTooOld) && !m.now().Before(m.nextList)
	m.mu.Unlock()
	if retry {
		if err := m.List(ctx); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	m.mu.Lock()
	now := m.now()
	g, err := m.presentable(id, now)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if st := m.statements[id]; m.usable(id, st, now) {
		defer m.mu.Unlock()
		return presented(g, st), nil
	}
	m.mu.Unlock()
	if err := m.refresh(ctx, id); err != nil {
		return nil, err
	}
	// Checked again: a grant set or a refusal may have arrived meanwhile.
	m.mu.Lock()
	defer m.mu.Unlock()
	now = m.now()
	g, err = m.presentable(id, now)
	if err != nil {
		return nil, err
	}
	st := m.statements[id]
	if !m.usable(id, st, now) {
		return nil, ErrUnconfirmed
	}
	return presented(g, st), nil
}

// Run keeps the grants and statements current until ctx ends (AGENT-PLAN
// §3.3), while the connector has an access session and the vault is not
// held: it lists the grants when a list is wanted (a session started, a
// set could only narrow, not_found, forbidden, a resume to confirm; also
// while suspended), or if none was listed within listGrace of start; and
// it refreshes a statement that is due only for a grant Present was
// asked for within wantedFor, at most once per bgMinGap after a
// successful refresh. Other statements are refreshed by Present when it
// needs them. Bind must be called first.
func (m *Manager) Run(ctx context.Context) {
	for {
		next := m.step(ctx)
		d := max(next.Sub(m.now()), 50*time.Millisecond)
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-m.wake:
		case <-t.C:
		}
		t.Stop()
	}
}

// step does what is due and returns when to look again.
func (m *Manager) step(ctx context.Context) time.Time {
	now := m.now()
	m.mu.Lock()
	if m.suspectedLocked() {
		m.waitedSuspect = true
		m.mu.Unlock()
		return now.Add(idle)
	}
	if m.conn == nil || m.held || !m.sessionLiveLocked(m.conn.Access(), now) {
		m.mu.Unlock()
		return now.Add(idle)
	}
	if m.needList || !m.listed {
		at := m.nextList
		if !m.needList {
			at = latest(at, m.started.Add(listGrace))
		}
		m.mu.Unlock()
		if now.Before(at) {
			return earliest(at, now.Add(idle))
		}
		if err := m.List(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, ErrVaultTooOld) {
			m.log.Warn("grants not listed", "err", errText(err))
		}
		m.mu.Lock()
		if !m.listed || m.needList {
			next := m.nextList
			m.mu.Unlock()
			return earliest(next, now.Add(idle))
		}
	}
	if m.suspended {
		m.mu.Unlock()
		return now.Add(idle)
	}
	var due []string
	next := now.Add(idle)
	for _, g := range m.grants {
		w, ok := m.wanted[g.ID]
		if g.del == nil || g.expired(now) || m.dead[g.ID] || !ok || !now.Before(w.Add(wantedFor)) {
			continue
		}
		at := now // no statement: as soon as allowed
		if st := m.statements[g.ID]; st != nil {
			at = st.refreshAt()
		}
		if r, ok := m.refreshed[g.ID]; ok {
			at = latest(at, r.Add(bgMinGap))
		}
		if f, ok := m.fetched[g.ID]; ok && m.fails[g.ID] > 0 {
			at = latest(at, f.Add(backoff(minGap, retryMax, m.fails[g.ID])))
		}
		if !now.Before(at) {
			due = append(due, g.ID)
		} else {
			next = earliest(next, at)
		}
	}
	m.mu.Unlock()
	for _, id := range due {
		if ctx.Err() != nil {
			break
		}
		if err := m.refresh(ctx, id); err != nil {
			m.log.Warn("status statement not refreshed", "grant", id, "err", errText(err))
		}
	}
	if len(due) > 0 {
		return now // look again at once: refresh times moved
	}
	return next
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// errText is an error for the log: a code, never a body.
func errText(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	var a *access.Error
	if errors.As(err, &a) {
		return a.Code
	}
	if errors.Is(err, vaultconn.ErrRefused) {
		return "refused"
	}
	return "error"
}

// logID keeps an id or code from the vault printable and short for logs
// and texts.
func logID(s string) string {
	b := make([]byte, 0, 64)
	for i := 0; i < len(s) && len(b) < 64; i++ {
		ch := s[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-' || ch == '.' {
			b = append(b, ch)
		}
	}
	if len(b) == 0 {
		return "-"
	}
	return string(b)
}

// SetSuspected gives the access manager's Suspected (internal/access):
// while it is true, the session is not used for the grants' work or
// presentations, and leash.connection_info shows it as unknown. Call it
// before Run.
func (m *Manager) SetSuspected(f func() bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.suspected = f
}

// suspectedLocked reports SetSuspected's answer (m.mu held; the access
// manager takes its own lock, never this one).
func (m *Manager) suspectedLocked() bool { return m.suspected != nil && m.suspected() }

// SetVaultNamed gives the access manager's VaultNamed (internal/access):
// a session the vault has named live while this computer's clock put its
// end in the past is used and shown as live, as tool calls use it. Call
// it before Run.
func (m *Manager) SetVaultNamed(f func(pairing.Access) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vaultNamed = f
}

// sessionLiveLocked reports whether a is a live session at now (m.mu
// held): by the local clock, or by the vault's last word when the local
// clock disagrees.
func (m *Manager) sessionLiveLocked(a pairing.Access, now time.Time) bool {
	return activeAt(a, now) || (m.vaultNamed != nil && m.vaultNamed(a))
}
