// Package vaultconn is the connector's use of the vault client
// (AGENT-PLAN §3.1, §3.3, §6 A2.2): it owns the client.Device in one
// goroutine (Run), collects the device's mailbox by long poll, saves the
// state, with what the batch's events change, before a collected batch
// is acknowledged (the client's Config.PersistBatch, AGENT-PLAN §7.1
// AV1), dispatches responses to waiting
// requests by `re`, and handles device.unlinked and a refused relay key
// (AG12). Token upkeep, rekeys and identity rotation are done by the
// client while it handles messages, and saved with the batch.
//
// Only Run's goroutine calls the client (AGENT-PLAN §3.2: until the
// client has one collecting loop of its own, AV2). Other goroutines
// reach the vault through Request.
//
// Logs carry message types, ids and error codes, never bodies or keys.
package vaultconn

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/client"
	"github.com/vettid/vettid-vault/vms/envelope"

	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/state"
)

// Operator texts (AGENT-PLAN §11).
const (
	// TextUnlinked is shown after the state was wiped on device.unlinked.
	TextUnlinked = "This agent was removed from your vault. Its keys have been deleted from this computer."
	// TextRefused is shown when the relay refuses this agent's key
	// (token_revoked) and no device.unlinked arrived.
	TextRefused = "Your vault's relay refused this agent. If you removed it on your phone, run `vettid-agent forget`."
	// TextRenewing is what an agent is told for a request not sent
	// because a round is open (ErrRoundOpen, VAULT-MESSAGING §8.6), when
	// no earlier copy of it may have been taken.
	TextRenewing = "The connector is renewing its access to your vault, so this request was not sent. Try again in a few minutes."
)

// ErrRefusedAfterSend is ErrRefused for a call whose request the relay
// had already taken: it may have reached the vault and been carried out.
var ErrRefusedAfterSend = fmt.Errorf("%w (the request had been sent)", ErrRefused)

// ErrUnanswered marks a failed send whose deposit got no answer from the
// relay (a timeout, a connection that broke): it may have been taken.
var ErrUnanswered = errors.New("vaultconn: the relay did not answer the deposit")

// ErrDeposited marks the error of a call the vault may have a copy of:
// an attempt of a deposit of it was written and not refused with a 4xx
// (the relay client and net/http may send one deposit more than once;
// tallyTransport), before the call ended another way (its caller's
// context, Run's end, an open round).
var ErrDeposited = errors.New("vaultconn: the request may have been deposited")

// VaultMayHave reports whether err, a Request's error, says that the
// vault may have a copy of the request: ErrDeposited, ErrUnanswered or
// ErrRefusedAfterSend.
func VaultMayHave(err error) bool {
	return errors.Is(err, ErrDeposited) || errors.Is(err, ErrUnanswered) || errors.Is(err, ErrRefusedAfterSend)
}

var (
	// ErrUnlinked: device.unlinked arrived; the state was wiped (unless
	// the error also says the wipe failed).
	ErrUnlinked = errors.New(TextUnlinked)
	// ErrRefused: the relay refused a deposit to the vault's mailbox with
	// token_revoked; nothing was wiped (VAULT-MESSAGING §8.6).
	ErrRefused = errors.New(TextRefused)
	// ErrStopped: Request after Run ended.
	ErrStopped = errors.New("the connection to the vault has stopped")
	// ErrNotPaired: the record is not a completed pairing.
	ErrNotPaired = errors.New("this connector is not paired: run `vettid-agent pair`")
	// ErrSuperseded: a RequestWithID with the same inner id was sent
	// while this one still waited; that one takes the response.
	ErrSuperseded = errors.New("a retransmission of this request replaced it")
	// ErrRoundOpen: the request was not sent. The relay refused the token
	// this agent held for its vault's mailbox, and the agent is still
	// reading its own for a newer one (VAULT-MESSAGING §8.6): to the
	// caller the vault could not be reached. Nothing was deposited, so
	// sending the same request again later is safe, unless the error also
	// says ErrDeposited (VaultMayHave): an earlier deposit of it may have
	// been taken.
	ErrRoundOpen = errors.New("the vault could not be reached: its relay refused this agent's token, and a newer one may still come")
)

// RelayWait: a request was not sent because the relay asked this
// computer to wait: a collect refused with a retry_after, while Run
// waits it out, or a deposit of this request refused with one. Wait is
// how long from when the error was made (at most an hour), Until when
// that is by the connector's clock. Nothing was deposited: sending the
// same request again after the wait is safe.
type RelayWait struct {
	Type  string
	Until time.Time
	Wait  time.Duration
	Code  string // the relay's status and code (errCode)
}

func (e *RelayWait) Error() string {
	return fmt.Sprintf("could not send %s to the vault: the relay asked this computer to wait until %s (%s)",
		e.Type, e.Until.UTC().Format(time.RFC3339), e.Code)
}

// Store is what vaultconn uses of *state.Store (opened, locked and
// loaded by the caller, so that Save writes under the loaded data key).
type Store interface {
	Save([]byte) error
	Wipe(state.Resolver) error
}

// Options configure New.
type Options struct {
	Store   Store
	Resolve state.Resolver
	// Record is the loaded state file's record; it must be paired.
	Record *pairing.Record
	// Out is the operator's terminal (standard error): the AG12 texts.
	Out io.Writer
	// Log is for diagnostics (types, ids, codes); nil discards.
	Log *slog.Logger
	// OnEvent, if set, receives the events (messages without `re`) of a
	// batch after Poll returns, in Run's goroutine; it must not block or
	// call back into Conn synchronously. An event is delivered only once
	// its batch is saved: after a failed save, when a later save of it
	// succeeds; after a crash once its batch is saved, not at all (the
	// record saved with it holds what Part.Apply and the access session
	// made of it). The vault may also send an event again. Handlers must
	// therefore be idempotent and must not rely on seeing every event: the
	// state they depend on is read again from the vault at start.
	// device.unlinked is not passed on (vaultconn acts on it itself).
	OnEvent func(Event)
	// OnStatus, if set, receives the owner check state ("ok", "due",
	// "held") of every vault.status response, in Run's goroutine, with
	// the number NumberStatus gave that vault.status before it was sent
	// (0 without NumberStatus).
	OnStatus func(n uint64, ownerCheck string)
	// NumberStatus, if set, numbers each vault.status Run is about to
	// send, in Run's goroutine (access.Manager.NumberStatus), so that its
	// answer is ordered with the vault.status sent elsewhere.
	NumberStatus func() uint64
	// StatusEvery is how often Run sends vault.status after the one at
	// start; default 6 hours.
	StatusEvery time.Duration
	// Grants, if set, keeps the record's `leash` member (internal/leash):
	// it sees each batch inside its save and gives the member saved with
	// it. Without it the member loaded from Record is kept as it was.
	Grants Part

	// HTTP, Now and PollWait go to the client (HTTP nil: a client
	// limited to httpTimeout; Now and PollWait nil and zero: the client's
	// defaults; PollWait bounds how long a Request waits before it is
	// sent).
	HTTP     *http.Client
	Now      func() time.Time
	PollWait time.Duration
}

// Part is a member of the record kept by another package
// (internal/leash's grants), saved with each batch like the access
// session.
type Part interface {
	// Apply is called inside the save of a batch (in Run's goroutine,
	// before the record is written and the batch acknowledged) with the
	// messages handled and not yet saved, responses included, oldest
	// first: the batch's, after those of earlier batches whose save
	// failed, which are given again (VAULT-MESSAGING §8.4 guarantees no
	// order between them; a Part must not rely on one). It must not block
	// or call Conn. Idempotent handling is required: after a failed save
	// the same messages are applied again, and a message may be sent again
	// by the vault.
	Apply(batch []Message)
	// Snapshot returns the member's JSON for the record (nil: absent).
	Snapshot() json.RawMessage
}

// Message is a collected vault message as Part.Apply sees it: an event
// (Re empty) or a response.
type Message struct {
	ID        string
	Type      string
	Re        string
	OK        bool
	ErrorCode string
	Body      json.RawMessage
}

// Event is a vault message that is not a response.
type Event struct {
	ID   string
	Type string
	Body json.RawMessage
}

// Response is the vault's response to a Request.
type Response struct {
	Type      string
	OK        bool
	ErrorCode string
	Body      json.RawMessage
}

type result struct {
	resp *Response
	err  error
}

type call struct {
	id   string // the inner id (a ULID): the caller's, or chosen in request before the first send
	typ  string
	body json.RawMessage
	done chan result // buffered, 1
	ctx  context.Context

	mu   sync.Mutex
	gone bool // the caller stopped waiting: a response for it is dropped
	// unsure: an attempt of a deposit of it was written and got no
	// answer that refuses it (tallyTransport), so the relay may have taken
	// it; it stays set. sending: a deposit of it is under way, and
	// sendDone is closed when it ends. Set during Run's sends, read by the
	// caller's goroutine when it stops waiting.
	unsure, sending bool
	sendDone        chan struct{}

	// Run's goroutine only. retried: its send met an open round (§8.6)
	// and it goes once more after the next Poll (sendCall). ended: its
	// caller was answered; nothing more is sent to it or for it.
	retried, ended bool
	// failed (under mu: the caller reads it when it stops waiting): its
	// deposit failed after an attempt that may have been taken, with this
	// error. The call waits in pending for the vault's answer to that
	// copy until a Poll goes through once failedHold has passed (endHeld).
	// Run's goroutine only: failedAt, when it failed.
	failed   error
	failedAt time.Time
}

// setFailed sets or clears cl.failed.
func (cl *call) setFailed(err error) {
	cl.mu.Lock()
	cl.failed = err
	cl.mu.Unlock()
}

// failedNow is cl.failed as of now: a relay's wait counts from its
// absolute end (RelayWait.Until), so Wait is what is left of it.
func (cl *call) failedNow(now time.Time) error {
	cl.mu.Lock()
	err := cl.failed
	cl.mu.Unlock()
	var rw *RelayWait
	if errors.As(err, &rw) {
		w := *rw
		w.Wait = max(w.Until.Sub(now), 0)
		return &w
	}
	return err
}

// startSend and endSend bracket a deposit of cl.
func (cl *call) startSend() {
	cl.mu.Lock()
	cl.sending, cl.sendDone = true, make(chan struct{})
	cl.mu.Unlock()
}

func (cl *call) endSend() {
	cl.mu.Lock()
	cl.sending = false
	close(cl.sendDone)
	cl.mu.Unlock()
}

// noteAttempt records one attempt of a deposit of cl (tallyTransport).
func (cl *call) noteAttempt(unsure bool) {
	if unsure {
		cl.mu.Lock()
		cl.unsure = true
		cl.mu.Unlock()
	}
}

// waitSend waits until a deposit of cl under way has ended, so that its
// attempts are all judged. The deposit's context is the call's, so it
// ends soon once the caller's context has.
func (cl *call) waitSend() {
	cl.mu.Lock()
	sending, done := cl.sending, cl.sendDone
	cl.mu.Unlock()
	if sending {
		<-done
	}
}

// vaultMayHave reports whether the vault may have a copy of cl: a
// deposit of it was taken, or may have been.
func (cl *call) vaultMayHave() bool {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	return cl.unsure
}

// marked is err for cl's caller: when the vault may have a copy of cl,
// ErrRefused becomes ErrRefusedAfterSend and any other error is marked
// ErrDeposited (VaultMayHave), so that the caller doesn't take it as
// never sent.
func (cl *call) marked(err error) error {
	if !cl.vaultMayHave() || VaultMayHave(err) {
		return err
	}
	if errors.Is(err, ErrRefused) {
		return ErrRefusedAfterSend
	}
	return fmt.Errorf("%w (%w)", err, ErrDeposited)
}

// end answers cl's caller with r, once; Run's goroutine only.
func (cl *call) end(r result) {
	if cl.ended {
		return
	}
	cl.ended = true
	cl.done <- r
}

// fail ends cl with err, marked.
func (cl *call) fail(err error) { cl.end(result{err: cl.marked(err)}) }

// deliver hands resp to the waiting caller and reports true, or reports
// false if the caller already stopped waiting (the response is then the
// dispatcher's to drop).
func (cl *call) deliver(resp *Response) bool {
	if cl.ended {
		// Ended already (a call held for its once more, failed while it
		// still waited for an earlier copy's answer): one result only.
		return false
	}
	cl.mu.Lock()
	defer cl.mu.Unlock()
	if cl.gone {
		return false
	}
	cl.ended = true
	cl.done <- result{resp: resp}
	return true
}

// tallyKey is the context key of the call a deposit is made for.
type tallyKey struct{}

// tallyTransport judges each attempt of a deposit made for a call (the
// call rides in its context, tallyKey). The relay client tries one
// deposit up to three times, and net/http may write one again, but only
// the last answer reaches the connector. An attempt whose POST was
// written (its headers at least) and that got no 4xx answer (none, a
// broken connection, a timeout, a 5xx, a 2xx) may have been taken, and
// leaves the call unsure.
// A 4xx is the relay's refusal of that attempt: not taken. An attempt
// with nothing written (a dial that failed or hung) was not taken.
type tallyTransport struct{ base http.RoundTripper }

func (t *tallyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	cl, _ := req.Context().Value(tallyKey{}).(*call)
	if cl == nil {
		return t.base.RoundTrip(req)
	}
	var wrote atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		// Over HTTP/2, WroteRequest comes only after the body is sent, and
		// a cancel in between would hide a written request; the headers
		// written already count.
		WroteHeaders: func() { wrote.Store(true) },
		WroteRequest: func(httptrace.WroteRequestInfo) { wrote.Store(true) },
	}))
	resp, err := t.base.RoundTrip(req)
	cl.noteAttempt(attemptUnsure(wrote.Load(), resp, err))
	return resp, err
}

// attemptUnsure reports whether one attempt may have been taken: its POST
// was written, and no 4xx answered it.
func attemptUnsure(wrote bool, resp *http.Response, err error) bool {
	if !wrote {
		return false
	}
	return err != nil || resp.StatusCode < 400 || resp.StatusCode >= 500
}

// giveUp marks the caller gone and zeroes the body of a response that
// reached it meanwhile, which nobody will read.
func (cl *call) giveUp() {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	cl.gone = true
	select {
	case r := <-cl.done:
		if r.resp != nil {
			dropResponse(r.resp.Body)
		}
	default:
	}
}

// Conn is a running connection to the vault.
type Conn struct {
	o   Options
	dev *client.Device
	log *slog.Logger

	calls   chan *call
	stopped chan struct{}
	runErr  error
	// roundOpen and refusedNow: the vault client's RoundOpen and whether
	// this agent is refused, as Run's goroutine last saw them (after each
	// send and Poll), so that request answers at once without the
	// client's lock, which a deposit holds.
	roundOpen, refusedNow atomic.Bool

	// Run's goroutine only:
	pending    map[string]*call
	unlinked   bool
	wipeErr    error
	persistErr error
	// lastPollOK: the last Poll went through without an error (takeCalls).
	lastPollOK bool
	refused    bool
	// retry: calls whose send met an open round (§8.6), sent once more
	// after the next Poll (they join held then).
	retry []*call
	// unanswered: calls whose failed deposit may have been taken, waiting
	// for the vault's answer (call.failed); they wait in pending too,
	// which Run's end ends.
	unanswered []*call
	// saveFails counts consecutive failed saves (an episode); retry is
	// the pause after the next failure.
	saveFails     int
	statusBackoff time.Duration
	// collectFails counts consecutive failed collects (an episode);
	// collectLogged is when one was last logged and collectCodes the codes
	// already warned about in the episode (at most maxCollectCodes);
	// longWaitLogged: a wait longer than longWait was logged in it.
	collectFails   int
	collectLogged  time.Time
	collectCodes   map[string]bool
	longWaitLogged bool
	refreshAt      time.Time
	// relayWait: the relay's refusal of the last collect while Run waits
	// it out (waitCollect); nil otherwise.
	relayWait *RelayWait
	// held: calls waitCollect took within the wait's last callHold, sent
	// first by the next takeCalls.
	held       []*call
	statusID   string
	statusN    uint64 // NumberStatus's number for statusID
	ownerCheck string

	// The access session (VAULT-MESSAGING §6.8) as saved with each
	// batch. accMu guards it: Access and CompareAndSetAccess are called from other
	// goroutines.
	accMu  sync.Mutex
	access pairing.Access

	ik ed25519.PublicKey
	// lastContact: when messages from the vault were last handed over
	// (after their batch was saved).
	contactMu   sync.Mutex
	lastContact time.Time
	// clockStale: the relay's last answer to a collect or a send was
	// timestamp_stale, and none has succeeded since (contactMu).
	clockStale bool
}

// New restores the device from the record, with PersistBatch writing
// the state through Store.
func New(o Options) (*Conn, error) {
	if o.Record == nil || o.Record.Phase != pairing.PhasePaired {
		return nil, ErrNotPaired
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.StatusEvery == 0 {
		o.StatusEvery = 6 * time.Hour
	}
	if o.Out == nil {
		o.Out = io.Discard
	}
	c := &Conn{o: o, log: o.Log, calls: make(chan *call), stopped: make(chan struct{}), pending: map[string]*call{}}
	if c.log == nil {
		c.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	var st client.State
	if err := json.Unmarshal(o.Record.Device, &st); err != nil || st.Role != "agent" || st.DeviceID == "" || st.Vault == nil {
		return nil, ErrNotPaired
	}
	d, err := client.Load(client.Config{HTTP: tallied(o.HTTP), Now: o.Now, PollWait: o.PollWait, PersistBatch: c.persist}, o.Record.Device)
	if err != nil {
		return nil, fmt.Errorf("the saved state could not be restored: %w", err)
	}
	c.dev = d
	c.access = o.Record.Access
	c.ik = d.IdentityKey()
	c.refusedNow.Store(deviceRefused(d) != nil)
	return c, nil
}

// httpTimeout is the connector's limit on one exchange with the relay
// (one attempt of a deposit or a collect), when Options.HTTP doesn't set
// the client: room for the longest long poll the relay allows (25 s,
// RELAY-PROTOCOL §6.3; the connector asks for PollWait, 2 s by default)
// and a slow link.
// Without a limit, one hung connection would hold Run for good.
const httpTimeout = 60 * time.Second

// tallied is hc (nil: a client with httpTimeout) with its transport
// wrapped in tallyTransport.
func tallied(hc *http.Client) *http.Client {
	c := &http.Client{Timeout: httpTimeout}
	if hc != nil {
		cp := *hc
		c = &cp
	}
	rt := c.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	c.Transport = &tallyTransport{base: rt}
	return c
}

// DeviceID returns this agent's device id (from the client's state).
func (c *Conn) DeviceID() string { return c.dev.DeviceID() }

// IdentityKey returns this agent's identity public key (its `ik`, the
// `sub` of its LEASH delegations).
func (c *Conn) IdentityKey() ed25519.PublicKey { return bytes.Clone(c.ik) }

// LastContact returns when messages from the vault were last handed
// over in this process, once their batch was saved (zero: none yet).
// While saves fail it stays where it was.
func (c *Conn) LastContact() time.Time {
	c.contactMu.Lock()
	defer c.contactMu.Unlock()
	return c.lastContact
}

// ClockSuspect reports whether the relay last refused this agent's
// collect or send as timestamp_stale, with none succeeding since: this
// computer's clock is probably wrong (RELAY-PROTOCOL §4.1 and §7: a
// timestamp_stale is a wrong local clock).
func (c *Conn) ClockSuspect() bool {
	c.contactMu.Lock()
	defer c.contactMu.Unlock()
	return c.clockStale
}

// noteRelay records the outcome of a collect or a send for ClockSuspect:
// a timestamp_stale sets it and a success clears it; any other failure
// leaves it as it was. A collect the relay accepted whose batch then
// failed to save makes Poll return an error too, so the flag can outlast
// a fixed clock until a send succeeds; it errs toward the clock text and
// allows nothing.
func (c *Conn) noteRelay(err error) {
	stale := relayclient.IsCode(err, "timestamp_stale")
	if err != nil && !stale {
		return
	}
	c.contactMu.Lock()
	c.clockStale = stale
	c.contactMu.Unlock()
}

// Access returns the access session as last known: from the record at
// start, then from device.session.granted and .ended (applied in the
// save of the batch that carried them), and CompareAndSetAccess.
func (c *Conn) Access() pairing.Access {
	c.accMu.Lock()
	defer c.accMu.Unlock()
	return c.access
}

// CompareAndSetAccess replaces the access session with a only if it is
// still old, atomically, and reports whether it did. old must be a value
// returned by Access (or access.Manager.Snapshot), taken before the
// request whose answer a reflects; a value built otherwise compares
// unequal to anything but an identical session. internal/access
// uses it for what it learns from a probe or a session_required answer,
// with old the session as it was when the request was sent: a batch
// that changed the session in between (a grant or an end) is never
// overwritten. The result is saved with the next batch. An invalid a is
// refused.
func (c *Conn) CompareAndSetAccess(old, a pairing.Access) bool {
	if !a.Valid() {
		return false
	}
	c.accMu.Lock()
	defer c.accMu.Unlock()
	if c.access != old {
		return false
	}
	c.access = a
	return true
}

// applyAccess applies a batch's device.session.granted and .ended to the
// access session, in order. Idempotent: applying the same events again
// gives the same result. A granted whose body is malformed is ignored
// (logged).
func (c *Conn) applyAccess(evs []*envelope.Inner) {
	c.accMu.Lock()
	defer c.accMu.Unlock()
	for _, ev := range evs {
		if ev.Re != "" {
			continue
		}
		switch ev.Type {
		case "device.session.granted":
			a, ok := ParseGranted(ev.Body)
			if !ok {
				c.log.Warn("malformed event", "type", ev.Type, "id", ev.ID)
				continue
			}
			c.access = a
		case "device.session.ended":
			c.access = pairing.Access{State: pairing.AccessNone}
		}
	}
}

// ParseGranted reads device.session.granted{session_id, expires_at}
// (VAULT-MESSAGING §10.3).
func ParseGranted(body json.RawMessage) (pairing.Access, bool) {
	var g struct {
		SessionID string `json:"session_id"`
		ExpiresAt string `json:"expires_at"`
	}
	if json.Unmarshal(body, &g) != nil || g.SessionID == "" {
		return pairing.Access{}, false
	}
	exp, err := time.Parse(time.RFC3339, g.ExpiresAt)
	if err != nil {
		return pairing.Access{}, false
	}
	a := pairing.Access{State: pairing.AccessActive, SessionID: g.SessionID, ExpiresAt: exp}
	return a, a.Valid()
}

// persist is the client's Config.PersistBatch: called inside Poll after
// a batch was handled and before it is acknowledged, with the responses
// and events not yet saved (evs; the client hands them over after a
// successful save, and dispatch takes them after Poll returns). On
// device.unlinked it wipes the state instead of saving it; otherwise it
// writes the record durably. An error leaves the batch unacknowledged
// and its messages held; the next Poll calls persist with them again
// before it collects.
func (c *Conn) persist(st []byte, evs []*envelope.Inner) error {
	for _, ev := range evs {
		if ev.Re == "" && ev.Type == "device.unlinked" {
			c.unlinked = true
		}
	}
	if c.unlinked {
		// AG12: wipe first; the operator is told after Run sees it.
		if err := c.o.Store.Wipe(c.o.Resolve); err != nil && !errors.Is(err, state.ErrNothingToWipe) {
			c.wipeErr = err
			return err
		}
		c.wipeErr = nil
		return nil
	}
	// The batch's access events are applied before the save, so they are
	// in the state file before the relay drops them.
	c.applyAccess(evs)
	leash := c.o.Record.Leash
	if c.o.Grants != nil {
		msgs := make([]Message, 0, len(evs))
		for _, in := range evs {
			m := Message{ID: in.ID, Type: in.Type, Re: in.Re, OK: in.Status == envelope.StatusOK, Body: in.Body}
			if in.Error != nil {
				m.ErrorCode = in.Error.Code
			}
			msgs = append(msgs, m)
		}
		c.o.Grants.Apply(msgs)
		leash = c.o.Grants.Snapshot()
	}
	rec := pairing.Record{Phase: pairing.PhasePaired, Device: bytes.Clone(st), Access: c.Access(), Leash: leash}
	b, err := rec.Encode()
	clear(rec.Device)
	if err != nil {
		c.persistErr = err
		return err
	}
	err = c.o.Store.Save(b)
	clear(b)
	if err != nil {
		// Also ErrNotDurable: the batch is collected again and saved
		// again.
		c.persistErr = err
		return err
	}
	if c.saveFails > 0 {
		c.log.Warn("state saved again", "after_failures", c.saveFails)
		c.saveFails = 0
	}
	return nil
}

// deviceRefused is (*client.Device).Refused; tests replace it.
var deviceRefused = (*client.Device).Refused

// dropResponse zeroes the body of a response nobody waits for; tests
// wrap it.
var dropResponse = func(body []byte) { clear(body) }

// pollBackoff is the wait after n consecutive failed polls, err the
// last one's (client.PollBackoff); tests shorten it.
var pollBackoff = client.PollBackoff

// Pauses after failures; tests shorten them.
var (
	retryBase      = time.Second
	retryMax       = 30 * time.Second
	statusRetryMax = 5 * time.Minute
	// drainAfter bounds the drain of a refusal kept from an earlier run
	// (VAULT-MESSAGING §8.6, client.DrainAfter).
	drainAfter = client.DrainAfter
	// refusedPoll bounds the Poll after a send was refused, which saves
	// the refusal before Run stops.
	refusedPoll = 2 * time.Second
	// failedHold is how long a call whose failed deposit may have been
	// taken waits at least for the vault's answer to that copy (endHeld).
	// A few Polls at the client's 2 s PollWait, a slow collect and the
	// vault's own handling fit in it; it stays short next to a request's
	// own wait, so that the agent isn't kept long when the copy was lost.
	failedHold = 10 * time.Second
	// sendTurn: after a failed Poll, while a call waits for the vault's
	// answer, no queued send starts once this has passed in the turn
	// (takeCalls). As long as failedHold: the Poll the held call waits for
	// is put off by at most that, and by the one send in progress.
	sendTurn = 10 * time.Second
	// collectLogEvery: while collects keep failing, a reminder is logged
	// at most this often.
	collectLogEvery = time.Minute
)

// Run owns the device until ctx ends, device.unlinked arrives
// (ErrUnlinked, after the wipe) or the relay refuses this agent
// (ErrRefused, nothing wiped; AGENT-PLAN AG12). The refusal is the vault
// client's (VAULT-MESSAGING §8.6): a token_revoked opens a round in which
// the client reads this agent's mailbox for a newer token, and it is
// refused only once none can be waiting; Run then stops at once. Started
// with a refusal kept from an earlier run, it sends nothing and collects
// for client.DrainAfter: a later token clears the refusal and Run goes
// on, device.unlinked ends the pairing, and otherwise it stops; the Poll
// and every pause are bounded by what is left of the drain. It sends
// vault.status at start (retried
// with a growing pause until it is sent) and every StatusEvery, so that
// what the vault holds is read again at start rather than inferred from
// events a crash may have lost (an event is acknowledged once saved, and
// handed over only after). A save that fails is retried with a pause
// growing from retryBase to retryMax; only the first failure of an
// episode and the recovery are logged. While the last save failed,
// nothing is sent: the client may hold a token that isn't saved yet.
func (c *Conn) Run(ctx context.Context) (err error) {
	defer func() {
		c.runErr = err
		for id, cl := range c.pending {
			cl.fail(ErrStopped)
			delete(c.pending, id)
		}
		for _, cl := range append(c.held, c.retry...) {
			cl.fail(ErrStopped)
		}
		c.held, c.retry = nil, nil
		close(c.stopped)
	}()
	start := c.o.Now()
	c.refreshAt = start
	// startedRefused: refused in an earlier run; the drain is bounded
	// from this run's start.
	startedRefused := deviceRefused(c.dev) != nil
	c.setRefused(startedRefused)
	drainLeft := func() time.Duration { return drainAfter - c.o.Now().Sub(start) }
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if c.saveFails == 0 {
			// After a failed save, the next Poll saves again first; until
			// then nothing goes out under a token that may not be saved.
			if !c.refused && !c.o.Now().Before(c.refreshAt) {
				c.sendStatus(ctx)
			}
			c.takeCalls(ctx)
		}
		pctx, pcancel := ctx, context.CancelFunc(func() {})
		switch {
		case startedRefused:
			// The drain's end bounds the Poll too (its long poll).
			pctx, pcancel = context.WithTimeout(ctx, max(drainLeft(), 0))
		case c.refused:
			// Refused by a send just now: this Poll is to save the
			// refusal, which the client does also when its collect is cut
			// short; it needn't wait out a long poll.
			pctx, pcancel = context.WithTimeout(ctx, refusedPoll)
		}
		perr := c.dev.Poll(pctx)
		drainCut := startedRefused && ctx.Err() == nil && pctx.Err() != nil
		pcancel()
		c.lastPollOK = perr == nil
		c.noteRelay(perr)
		c.noteRound()
		c.dispatch()
		// The client's own state, asked after every Poll: a round that
		// settled in it (Poll reports that once, possibly joined to a
		// failed save), or a later token that cleared the refusal.
		rerr := deviceRefused(c.dev)
		if c.roundOpen.Load() {
			// Still open after the Poll: a once more now would only meet
			// it again, so the calls held for it end now, rather than
			// after a wait that may follow (§8.6 step 3).
			for _, cl := range c.retry {
				if !cl.ended {
					c.log.Info("not sent: the round is still open", "type", cl.typ)
					cl.fail(ErrRoundOpen)
				}
			}
			c.retry = nil
		}
		// The calls a round held go once more at the next takeCalls.
		c.held, c.retry = append(c.held, c.retry...), nil
		if c.unlinked {
			if c.wipeErr != nil {
				// The batch stays unacknowledged, so device.unlinked is
				// collected again by the next run. The protectors in
				// this build keep no key outside the state file (the
				// TPM's sealed object and the DPAPI blob live in it; a
				// passphrase has none), so deleting the directory
				// removes everything.
				return &wipeFailed{c.wipeErr}
			}
			fmt.Fprintln(c.o.Out, TextUnlinked)
			return ErrUnlinked
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if rerr != nil && !startedRefused {
			// Settled in this run: the client proved this agent's mailbox
			// read to its end, so nothing more can come; stop now, before
			// any wait (AG12).
			return c.stopRefused(rerr)
		}
		if rerr == nil && c.refused {
			// A later token from the vault cleared the refusal (§8.6):
			// requests go again from now, not only after a wait below.
			// vault.status goes at the next turn: refreshAt is still this
			// run's start, since none went while refused.
			c.log.Info("the refusal was cleared by a later token")
			c.setRefused(false)
			startedRefused = false
		}
		// After the Poll's answers and the reasons to stop above, so that a
		// held call ends with ErrRefusedAfterSend or ErrStopped when that
		// is why.
		c.endHeld(perr == nil && c.persistErr == nil, false)
		drainOver := drainCut
		switch {
		case c.persistErr != nil:
			// No vault.status here: it would add a response to the
			// unacknowledged mailbox on every retry; the one at start
			// covers a crash.
			if c.saveFails == 0 {
				c.log.Warn("state not saved; the batch stays unacknowledged and is retried", "err", c.persistErr)
			}
			c.saveFails++
			c.persistErr = nil
			d := backoff(retryBase, retryMax, c.saveFails)
			if rerr != nil && startedRefused {
				d = min(d, max(drainLeft(), 0))
			}
			if d > callHold {
				// Longer than a relay's wait the connector still waits out
				// with a request held; the client's own back-off stays
				// shorter.
				c.endHeld(false, true)
			}
			pause(ctx, d)
		case perr != nil && !drainCut:
			// The vault client's wait after a failed poll: its backoff,
			// or the relay's retry_after (at most an hour) when the
			// collect was refused with one, whichever is longer. The
			// relay client waits out only a short retry_after itself.
			// Refused from the start, a wait that would reach the end of
			// the drain ends it now instead.
			c.collectFailed(perr)
			d := pollBackoff(c.collectFails, perr)
			c.noteLongWait(d)
			if rerr != nil && startedRefused {
				if drainOver = drainEnds(d, drainLeft()); drainOver {
					break
				}
			}
			if d > callHold {
				// As before a pause.
				c.endHeld(false, true)
			}
			c.waitCollect(ctx, d, perr)
		}
		if perr == nil {
			c.collectOK()
		}
		switch {
		case rerr != nil && (drainOver || drainLeft() <= 0):
			// Refused from the start, and the drain is over (the time
			// left is looked at again after the waits above).
			return c.stopRefused(rerr)
		case rerr != nil:
			c.noteRefused(rerr)
		}
	}
}

// maxCollectCodes bounds the distinct codes warned about at once in one
// episode of failed collects.
const maxCollectCodes = 8

// collectFailed logs a failed collect: at once the first time its code
// appears in the episode (up to maxCollectCodes codes), and otherwise at
// most one reminder every collectLogEvery, with the count and the latest
// code. A timestamp_stale carries the reason clock_wrong.
func (c *Conn) collectFailed(err error) {
	c.collectFails++
	code, now := errCode(err), c.o.Now()
	if c.collectCodes == nil {
		c.collectCodes = map[string]bool{}
	}
	switch {
	case !c.collectCodes[code] && len(c.collectCodes) < maxCollectCodes:
		c.collectCodes[code] = true
		c.log.Warn("collect failed", logReason(err, "err", code)...)
	case now.Sub(c.collectLogged) >= collectLogEvery:
		c.log.Warn("collect still failing", logReason(err, "err", code, "failures", c.collectFails)...)
	default:
		return
	}
	c.collectLogged = now
}

// collectOK ends an episode of failed collects, saying after how many.
func (c *Conn) collectOK() {
	if c.collectFails == 0 {
		return
	}
	c.log.Info("collect works again", "after_failures", c.collectFails)
	c.collectFails, c.collectCodes, c.longWaitLogged = 0, nil, false
}

// callHold: within this much of the end of a relay's wait, a request is
// held and sent after it rather than refused (waitCollect); tests
// shorten it.
var callHold = longWait

// longWait is the wait after a failed collect from which it is logged
// (once an episode): longer than the vault client's own backoff ever is,
// so only a relay's retry_after.
const longWait = 30 * time.Second

// noteLongWait logs, once an episode of failed collects, a wait after a
// failed collect longer than longWait, with its length.
func (c *Conn) noteLongWait(d time.Duration) {
	if d <= longWait || c.longWaitLogged {
		return
	}
	c.longWaitLogged = true
	c.log.Info("the relay asked to wait before collecting again", "wait", d.Round(time.Second).String())
}

// drainEnds reports whether a wait d after a failed collect, during the
// drain of a refusal kept from an earlier run, with left of its
// client.DrainAfter to go, ends the drain at once: the wait would reach
// the drain's end anyway.
func drainEnds(d, left time.Duration) bool { return d >= left }

// maxRelayWait caps a relay's retry_after (VAULT-MESSAGING: an hour), as
// the vault client caps it in PollBackoff.
const maxRelayWait = time.Hour

// relayRetryAfter is the retry_after of a relay's 429 or 5xx in err, at
// most maxRelayWait; 0 without one.
//
// A joined error (a poll's collect and a failed save, or several
// mailboxes') is looked through whole: the longest wait any relay error
// in it asks for, not only the first one errors.As would find.
func relayRetryAfter(err error) time.Duration {
	var longest time.Duration
	walkErrors(err, func(e error) {
		re, ok := e.(*relayclient.Error)
		if !ok || re.RetryAfter <= 0 || re.Status != http.StatusTooManyRequests && re.Status < 500 {
			return
		}
		d := maxRelayWait
		if re.RetryAfter < int(maxRelayWait/time.Second) { // before multiplying: no overflow
			d = time.Duration(re.RetryAfter) * time.Second
		}
		longest = max(longest, d)
	})
	return longest
}

// walkErrors calls f on err and on every error it wraps, through
// Unwrap() error and Unwrap() []error alike.
func walkErrors(err error, f func(error)) {
	if err == nil {
		return
	}
	f(err)
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			walkErrors(e, f)
		}
	case interface{ Unwrap() error }:
		walkErrors(u.Unwrap(), f)
	}
}

// logReason adds the reason clock_wrong to a log line's attributes when
// the relay refused the request's timestamp (relay timestamp_stale).
func logReason(err error, args ...any) []any {
	if relayclient.IsCode(err, "timestamp_stale") {
		args = append(args, "reason", "clock_wrong")
	}
	return args
}

// wipeFailed: device.unlinked arrived but the wipe failed.
type wipeFailed struct{ err error }

func (e *wipeFailed) Error() string {
	return fmt.Sprintf("This agent was removed from your vault, but its keys could not be deleted from this computer (%v). Run `vettid-agent mcp` again to retry, or delete the state directory (the protectors of this version keep no key outside it).", e.err)
}
func (e *wipeFailed) Unwrap() error { return e.err }

// backoff returns base doubled n-1 times, at most max.
func backoff(base, max time.Duration, n int) time.Duration {
	d := base
	for i := 1; i < n && d < max; i++ {
		d *= 2
	}
	return min(d, max)
}

// pause waits d or until ctx ends.
func pause(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// waitCollect waits d after a failed collect, or until ctx ends. While
// more than callHold of a wait the relay asked for (a retry_after) is
// left, a request that arrives is answered at once with a *RelayWait
// instead of waiting for the pause to end: the relay counts this
// computer's deposits under the same address and key as its collects,
// and the answer could not be collected before the wait ends anyway, so
// a request sent now would only have the vault run it (and perhaps ask
// the phone) for a caller that may have given up by then. Within the
// last callHold, and during a wait of the vault client's own backoff (no
// retry_after), calls are held and sent after the wait, as before: a
// caller can sit through that much.
func (c *Conn) waitCollect(ctx context.Context, d time.Duration, perr error) {
	if relayRetryAfter(perr) <= 0 || d <= callHold {
		pause(ctx, d)
		return
	}
	c.relayWait = &RelayWait{Until: c.o.Now().Add(d), Code: errCode(perr)}
	defer func() { c.relayWait = nil }()
	end := time.Now().Add(d)
	t := time.NewTimer(d - callHold)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// The rest of the wait, to its own end; calls wait in the
			// queue meanwhile.
			pause(ctx, time.Until(end))
			return
		case cl := <-c.calls:
			if time.Until(end) <= callHold {
				// Taken as the refusing part ended: held, and sent
				// after the wait (takeCalls) like the ones still queued.
				c.held = append(c.held, cl)
				continue
			}
			c.refuseCall(cl)
		}
	}
}

// refuseCall answers a call taken during waitCollect without sending
// it.
func (c *Conn) refuseCall(cl *call) {
	switch {
	case cl.ctx.Err() != nil:
		cl.end(result{err: cl.ctx.Err()})
	case c.refused:
		cl.end(result{err: ErrRefused})
	default:
		w := *c.relayWait
		w.Type, w.Wait = cl.typ, max(0, w.Until.Sub(c.o.Now()))
		c.log.Info("not sent: the relay asked to wait", "type", cl.typ, "wait", w.Wait.Round(time.Second).String())
		cl.end(result{err: &w})
	}
}

// sendStatus sends vault.status; its response is read in dispatch.
// A failed send is retried after a pause growing from retryBase to
// statusRetryMax; only a sent request schedules the next one at
// StatusEvery.
func (c *Conn) sendStatus(ctx context.Context) {
	var n uint64
	if c.o.NumberStatus != nil {
		n = c.o.NumberStatus()
	}
	id, err := c.dev.Send(ctx, "vault.status", json.RawMessage(`{}`))
	c.noteRound()
	if err != nil {
		c.sendFailed(ctx, err)
		if c.statusBackoff == 0 {
			c.statusBackoff = retryBase
		} else {
			c.statusBackoff = min(2*c.statusBackoff, statusRetryMax)
		}
		// The later of the backoff and the relay's retry_after.
		c.refreshAt = c.o.Now().Add(max(c.statusBackoff, relayRetryAfter(err)))
		return
	}
	c.noteRelay(nil)
	c.statusBackoff = 0
	c.refreshAt = c.o.Now().Add(c.o.StatusEvery)
	c.statusID, c.statusN = id, n
	c.log.Info("sent", "type", "vault.status", "id", id)
}

// sendFailed records a failed deposit to the vault's mailbox. A send cut
// short because Run's context ended (the session is closing, as when its
// stub exits) is not a failure worth a warning.
func (c *Conn) sendFailed(ctx context.Context, err error) {
	if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		c.log.Debug("send not finished: the session is ending")
		return
	}
	c.noteRelay(err)
	c.log.Warn("send failed", logReason(err, "err", errCode(err))...)
	c.noteRefused(err)
}

// noteRefused: the vault client is refused (client.ErrRefused: a
// token_revoked, and no newer token, §8.6), on a send or inside Poll:
// this agent is refused, and the requests waiting for an answer end.
func (c *Conn) noteRefused(err error) {
	if errors.Is(err, client.ErrRefused) && !c.refused {
		c.setRefused(true)
		// Sent and waiting: the vault may have it, so each ends refused
		// after send (fail marks it).
		c.failPending(ErrRefused)
		// And the calls held for their once more (§8.6), or for a relay's
		// wait: refused, and "may have been carried out" for one whose
		// earlier deposit may have been taken.
		for _, cl := range append(c.held, c.retry...) {
			cl.fail(ErrRefused)
		}
		c.held, c.retry = nil, nil
	}
}

// stopRefused ends Run refused (AG12): the calls waiting end, and the
// operator is told. A refusal whose save failed is not in the state
// file: the log says so, and the next start finds it again (one more
// refused deposit, then a round).
func (c *Conn) stopRefused(err error) error {
	c.noteRefused(err)
	if c.persistErr != nil {
		c.log.Warn("refused; the refusal could not be saved, so the next start reads the mailbox for a newer token again", "err", c.persistErr)
	}
	fmt.Fprintln(c.o.Out, TextRefused)
	return ErrRefused
}

// setRefused sets c.refused, and refusedNow for request.
func (c *Conn) setRefused(b bool) {
	c.refused = b
	c.refusedNow.Store(b)
}

// noteRound keeps the client's RoundOpen for request; Run's goroutine
// only, after each send and Poll.
func (c *Conn) noteRound() {
	if c.dev != nil {
		c.roundOpen.Store(c.dev.RoundOpen())
	}
}

func (c *Conn) failPending(err error) {
	for id, cl := range c.pending {
		cl.fail(err)
		delete(c.pending, id)
	}
}

// takeCalls sends the requests waiting for Run's goroutine: the ones
// waitCollect held first, then the queue.
//
// While a call held after a failed deposit waits for the vault's answer
// (unanswered), the queue (not the ones waitCollect held, which go in
// full once the relay's wait ends) is limited, so that sends don't put off the
// Poll that may bring it: after a Poll that went through, one queued call
// goes per turn; after a failed one (the next Poll waits out the client's
// back-off anyway), the queue goes, but no send starts once sendTurn has
// passed in the turn, so that sends that hang (a relay that doesn't
// answer) don't put the Poll off by minutes.
func (c *Conn) takeCalls(ctx context.Context) {
	for len(c.held) > 0 {
		cl := c.held[0]
		c.held = c.held[1:]
		c.sendCall(ctx, cl)
		c.noteRound()
	}
	start := time.Now()
	for {
		held := len(c.unanswered) > 0
		select {
		case cl := <-c.calls:
			c.sendCall(ctx, cl)
			c.noteRound()
		default:
			return
		}
		held = held || len(c.unanswered) > 0
		if held && (c.lastPollOK || time.Since(start) >= sendTurn) {
			return
		}
	}
}

// sendCall sends one call's request, or answers why not.
func (c *Conn) sendCall(ctx context.Context, cl *call) {
	if cl.ended {
		// Answered while it waited for its once more (a reply to an
		// earlier copy came in the Poll).
		return
	}
	if cl.ctx.Err() != nil {
		cl.fail(cl.ctx.Err())
		return
	}
	if ctx.Err() != nil {
		// Run has ended: nothing more is deposited (its end reaches the
		// deposit's context below only through a goroutine).
		cl.fail(ErrStopped)
		return
	}
	if c.refused {
		cl.fail(ErrRefused)
		return
	}
	// The deposit stops when the call's context ends too, not only Run's:
	// a refused deposit is tried again after the relay's retry_after, and a
	// caller gone meanwhile (a request abandoned, or past its deadline) must
	// not have its copy land later. Only a POST already on the wire is out
	// of reach.
	// The deposit's context is the call's own, so no retry starts once the
	// caller is gone; Run's end cancels it too.
	sctx, cancel := context.WithCancel(cl.ctx)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()
	// Each attempt is judged by its own answer (tallyTransport).
	sctx = context.WithValue(sctx, tallyKey{}, cl)
	cl.startSend()
	id, err := c.dev.SendWithID(sctx, cl.id, cl.typ, cl.body)
	cl.endSend()
	if err != nil && ctx.Err() != nil {
		// Run ended during the deposit: stopped, as a call it didn't take.
		cl.fail(ErrStopped)
		return
	}
	if err != nil && cl.ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		// Withdrawn by its caller (gone, or past its deadline): no failed
		// send to warn of.
		cl.fail(cl.ctx.Err())
		return
	}
	if errors.Is(err, client.ErrRoundOpen) {
		// This deposit opened a round, or met one (§8.6): this copy was
		// not taken. It goes once more, with the same inner id, after
		// Run's next Poll (wait=0), which mostly finds the newer token;
		// if the round is still open then, it fails as if the vault
		// could not be reached, with no id to check (marked ErrDeposited
		// if an earlier write of it may have been taken).
		if !cl.retried {
			cl.retried = true
			if cl.vaultMayHave() {
				// An earlier attempt may have been taken: the vault's answer
				// to it may come in the next Poll, and it then ends the call.
				c.addPending(cl)
			}
			c.retry = append(c.retry, cl)
			c.log.Info("not sent: a refused token, reading for a newer one", "type", cl.typ)
			return
		}
		c.log.Info("not sent: the round is still open", "type", cl.typ)
		cl.fail(ErrRoundOpen)
		return
	}
	if err != nil {
		c.sendFailed(ctx, err)
		var ferr error
		switch w := relayRetryAfter(err); {
		case c.refused:
			cl.fail(ErrRefused)
			return
		case w > 0:
			ferr = &RelayWait{Type: cl.typ, Until: c.o.Now().Add(w), Wait: w, Code: errCode(err)}
		case cl.vaultMayHave():
			ferr = fmt.Errorf("could not send %s to the vault: %s: %w", cl.typ, errCode(err), ErrUnanswered)
		default:
			ferr = fmt.Errorf("could not send %s to the vault: %s", cl.typ, errCode(err))
		}
		if !cl.vaultMayHave() {
			cl.fail(ferr)
			return
		}
		// An earlier attempt may have been taken, its answer lost: the
		// vault's answer to that copy may come soon. The call waits for it
		// under its inner id, so that the request isn't made again under a
		// new one (a second use, perhaps a second approval), and ends with
		// this error only if none came (endHeld).
		cl.setFailed(ferr)
		cl.failedAt = time.Now()
		c.addPending(cl)
		c.unanswered = append(c.unanswered, cl)
		return
	}
	c.noteRelay(nil)
	c.log.Info("sent", "type", cl.typ, "id", id)
	c.addPending(cl)
}

// endHeld ends the calls whose failed deposit may have been taken and
// that no answer ended: after a Poll that went through without an error
// (clean) once failedHold has passed since the failure, or at once (now:
// a wait longer than callHold lies ahead, or the caller left). A failed
// Poll never ends them by time: the answer may come in the next one. They
// end marked, and a relay's wait in their error counts from its end.
func (c *Conn) endHeld(clean, now bool) {
	keep := c.unanswered[:0]
	for _, cl := range c.unanswered {
		if cl.ended {
			continue
		}
		if now || cl.ctx.Err() != nil || (clean && time.Since(cl.failedAt) >= failedHold) {
			cl.fail(cl.failedNow(c.o.Now()))
			if c.pending[cl.id] == cl {
				delete(c.pending, cl.id)
			}
			continue
		}
		keep = append(keep, cl)
	}
	clear(c.unanswered[len(keep):])
	c.unanswered = keep
}

// approvalWaiting takes an approval.waiting event: one for the inner id
// of a call held after a failed deposit proves that the vault has it, so
// the call waits on as one sent (VAULT-MESSAGING §6.8).
func (c *Conn) approvalWaiting(body []byte) {
	var b struct {
		RequestID string `json:"request_id"`
	}
	if json.Unmarshal(body, &b) != nil || b.RequestID == "" {
		return
	}
	for i, cl := range c.unanswered {
		if cl.id == b.RequestID && !cl.ended {
			// Its failed error stays for a caller that stops waiting: a
			// relay's wait in it still holds for any copy after.
			c.unanswered = slices.Delete(c.unanswered, i, i+1)
			c.log.Info("a failed send is waiting for approval: the vault has it", "type", cl.typ)
			return
		}
	}
}

// addPending makes cl wait for the response to its inner id; a call
// that still waited under the same id ends with ErrSuperseded.
func (c *Conn) addPending(cl *call) {
	if old, ok := c.pending[cl.id]; ok && old != cl {
		old.fail(ErrSuperseded)
	}
	c.pending[cl.id] = cl
}

// dispatch hands the batch's responses to their requests by `re` and
// its events to OnEvent.
func (c *Conn) dispatch() {
	evs := c.dev.Events()
	if c.unlinked {
		// device.unlinked in the batch: this agent was removed, and Run
		// ends now; nothing of the batch goes to callers or OnEvent.
		for _, in := range evs {
			dropResponse(in.Body)
		}
		return
	}
	if len(evs) > 0 {
		// Set here, not in persist: a save retried after a failure is
		// given the same messages again, which is no new contact.
		c.contactMu.Lock()
		c.lastContact = c.o.Now()
		c.contactMu.Unlock()
	}
	for id, cl := range c.pending {
		if cl.ctx.Err() != nil || cl.ended {
			delete(c.pending, id)
		}
	}
	for _, in := range evs {
		if in.Re != "" {
			c.handResponse(in)
			continue
		}
		c.log.Info("event", "type", in.Type, "id", in.ID)
		if in.Type == "device.unlinked" {
			continue // acted on in persist
		}
		if in.Type == "approval.waiting" {
			c.approvalWaiting(in.Body)
		}
		if c.o.OnEvent != nil {
			c.o.OnEvent(Event{ID: in.ID, Type: in.Type, Body: in.Body})
		}
	}
}

// handResponse hands a response to the call waiting for it; Run's
// goroutine only. Every response is either handed over (the caller owns
// its body from then on) or zeroed here: it may carry a secret value. The
// zeroing clears the connector's copy, the body the vault client
// decrypted; it cannot reach copies made before it.
func (c *Conn) handResponse(in *envelope.Inner) {
	resp := &Response{Type: in.Type, OK: in.Status == envelope.StatusOK, Body: in.Body}
	if in.Error != nil {
		resp.ErrorCode = in.Error.Code
	}
	c.log.Info("response", "type", in.Type, "re", in.Re, "ok", resp.OK, "code", resp.ErrorCode)
	if in.Re == c.statusID {
		c.statusID = ""
		c.readStatus(resp, c.statusN)
		dropResponse(in.Body)
		return
	}
	if cl, ok := c.pending[in.Re]; ok {
		delete(c.pending, in.Re)
		if cl.deliver(resp) {
			return
		}
	}
	// Nobody waits for it: its caller gave up, or it answers an inner id
	// that a request replaced.
	c.log.Info("response dropped: nobody waits for it", "type", in.Type, "re", in.Re)
	dropResponse(in.Body)
}

// readStatus keeps what vault.status says about the owner check.
func (c *Conn) readStatus(r *Response, n uint64) {
	if !r.OK {
		return
	}
	var s struct {
		OwnerCheck struct {
			State string `json:"state"`
		} `json:"owner_check"`
	}
	if json.Unmarshal(r.Body, &s) == nil {
		c.ownerCheck = s.OwnerCheck.State
		if c.o.OnStatus != nil && s.OwnerCheck.State != "" {
			c.o.OnStatus(n, s.OwnerCheck.State)
		}
	}
}

// Request sends a request to the vault through Run's goroutine and
// waits for its response, ctx's end or Run's end.
func (c *Conn) Request(ctx context.Context, typ string, body json.RawMessage) (*Response, error) {
	return c.RequestWithID(ctx, "", typ, body)
}

// RequestWithID is Request with a caller-chosen inner id (a ULID, see
// NewID; "": a new one chosen by the client). An application retry
// passes the id of the request it repeats, so that the vault answers it
// from its dedupe (VAULT-MESSAGING §8.2, §8.6) instead of executing it
// again, and a request the vault holds for approval (§6.8) is not held
// twice; a Part recognises the response to its own request by its `re`.
// A call still waiting under the same id ends with ErrSuperseded: only
// the latest one is answered.
func (c *Conn) RequestWithID(ctx context.Context, id, typ string, body json.RawMessage) (*Response, error) {
	if id != "" && !envelope.ValidULID(id) {
		return nil, errors.New("vaultconn: the inner id is not a ULID")
	}
	return c.request(ctx, id, typ, body)
}

// NewID returns a fresh inner id (a ULID) for RequestWithID.
func (c *Conn) NewID() (string, error) { return envelope.NewULID(c.now()) }

// now is Options.Now, or time.Now in a Conn not made by New.
func (c *Conn) now() time.Time {
	if c.o.Now == nil {
		return time.Now()
	}
	return c.o.Now()
}

func (c *Conn) request(ctx context.Context, id, typ string, body json.RawMessage) (*Response, error) {
	// Answered at once from what Run's goroutine last saw, without the
	// client's lock (a deposit in progress holds it): Run has ended, this
	// agent is refused, or a round is open (§8.6).
	select {
	case <-c.stopped:
		return nil, c.stoppedErr()
	default:
	}
	if c.refusedNow.Load() {
		return nil, ErrRefused
	}
	if c.roundOpen.Load() {
		return nil, ErrRoundOpen
	}
	if id == "" {
		// Chosen here, before the first send, so that a copy sent once
		// more (§8.6 step 3) goes under the same inner id (§8.2): the
		// vault then answers it from its dedupe if it had the first.
		var err error
		if id, err = c.NewID(); err != nil {
			return nil, err
		}
	}
	cl := &call{id: id, typ: typ, body: body, done: make(chan result, 1), ctx: ctx}
	select {
	case c.calls <- cl:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.stopped:
		return nil, c.stoppedErr()
	}
	select {
	case r := <-cl.done:
		return r.resp, r.err
	case <-ctx.Done():
		cl.giveUp()
		cl.waitSend()
		err := ctx.Err()
		var rw *RelayWait
		if f := cl.failedNow(c.now()); errors.As(f, &rw) {
			// Held after a failed deposit the relay asked to wait for: the
			// wait goes with the caller's error, so that no copy goes out
			// before it ends.
			err = fmt.Errorf("%w (%w)", err, rw)
		}
		return nil, cl.marked(err)
	case <-c.stopped:
		select {
		case r := <-cl.done:
			return r.resp, r.err
		default:
			return nil, cl.marked(c.stoppedErr())
		}
	}
}

// stoppedErr is the error of a Request after Run ended: ErrRefused when
// it ended refused, else ErrStopped. c.stopped is closed.
func (c *Conn) stoppedErr() error {
	if errors.Is(c.runErr, ErrRefused) {
		return ErrRefused
	}
	return ErrStopped
}

// errCode returns a relay error's status and code, or a fixed text:
// never a body.
func errCode(err error) string {
	var re *relayclient.Error
	if errors.As(err, &re) {
		return fmt.Sprintf("relay HTTP %d %s", re.Status, sanitizeCode(re.Code))
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "canceled"
	}
	if errors.Is(err, client.ErrNotPaired) {
		return "not paired"
	}
	if errors.Is(err, client.ErrRoundOpen) {
		return "round open"
	}
	return "transport error"
}

// sanitizeCode keeps a relay error code printable and short.
func sanitizeCode(s string) string {
	b := make([]byte, 0, 64)
	for i := 0; i < len(s) && len(b) < 64; i++ {
		ch := s[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-' {
			b = append(b, ch)
		}
	}
	if len(b) == 0 {
		return "-"
	}
	return string(b)
}
