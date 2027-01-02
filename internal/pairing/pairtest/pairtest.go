// Package pairtest is a test double for pairing: an in-process relay
// (the parts of RELAY-PROTOCOL a pairing device uses: register, claim,
// deposit, collect, ack) with the vault's side of a pairing behind it
// (VAULT-MESSAGING §6.7): it answers hs.init with hs.resp, checks hs.fin,
// and then sends device.paired or device.pair.rejected, sealed under the
// handshake's epoch, or nothing (an expiry). The messages are real
// envelopes built with vettid-vault's wire packages, so the connector's
// client handles them as it handles a vault's.
//
// Test use only: it keeps fresh random keys in memory, checks no relay
// signatures, and serves HTTPS on the loopback interface with
// httptest's certificate, which only HTTPClient trusts.
package pairtest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/invite"
	"github.com/vettid/vettid-vault/vms/paircode"
	"github.com/vettid/vettid-vault/vms/suite"
)

// RelayError is a relay error answer, with the relay's retry_after
// (seconds) when RetryAfter is set.
type RelayError struct {
	Status     int
	Code       string
	RetryAfter int
}

// Decision is what the simulated owner does once hs.fin checks out.
type Decision int

const (
	// Approve sends device.paired.
	Approve Decision = iota
	// Reject sends device.pair.rejected.
	Reject
	// Hold sends nothing until Approve or Reject is called (or never:
	// an expiry).
	Hold
)

// DeviceID and VaultID are what device.paired carries.
const (
	DeviceID = "01JB2Z6V9K3M4N5P6Q7R8S9DEV"
	VaultID  = "01JB2Z6V9K3M4N5P6Q7R8S9VLT"
)

// Vault is the relay and the vault's pairing side.
type Vault struct {
	// depositsRefused counts the device's deposits DepositError refused
	// (mu).
	depositsRefused int
	srv             *httptest.Server
	alt             *httptest.Server
	ik              ed25519.PrivateKey
	kem             *suite.PrivateKey
	relayKey        ed25519.PrivateKey

	mu sync.Mutex
	// RegisterError, if set, makes register answer with this status
	// and error code.
	RegisterError *RelayError
	// Decide is called (without the lock held) when hs.fin checks out,
	// with the vault's SAS. Default: Approve.
	Decide   func(sas string) Decision
	claims   map[string][]byte
	queue    []relayclient.Message // the device's mailbox
	nextID   int
	pending  *handshake.Responder
	devPK    ed25519.PublicKey
	devURL   string
	epoch    *handshake.Epoch
	sas      string
	name     string
	inits    int
	acks     int
	requests []string // method and path of every request
	notify   chan struct{}

	// The paired session (after Approve).
	session   *handshake.Keyring
	devIK     ed25519.PublicKey
	rekey     *handshake.Initiator
	rekeyRsp  int       // hs.resp received for the vault's rekeys
	doneRekey suite.Kid // the ephemeral kid of the last finished rekey
	received  []string  // inner types received from the device in session
	failAcks  bool      // see SetFailAcks
	// locked: see SetLocked; held keeps the deposits made meanwhile.
	locked bool
	held   [][]byte
	// ownerCheck: see SetOwnerCheck.
	ownerCheck string
	// holdStatus, heldStatus: see HoldStatus (the inner ids held; "" once
	// released).
	holdStatus bool
	heldStatus []string
	// suspended: see SetSuspended.
	suspended bool
	// SessionSeconds, if positive, makes the approval grant a first
	// access session of that length (device.paired session_expires_at).
	SessionSeconds int
	// GrantSeq is the grant_seq of the (empty) set leash.grant.list
	// answers with (VAULT-MESSAGING §10.11); 0: 1. NoGrantSeq leaves it
	// out, as a vault older than 0.41.0 does.
	GrantSeq   uint64
	NoGrantSeq bool
	// GrantListError, if set, answers leash.grant.list with this error
	// code (for example session_required) instead of an empty list.
	GrantListError string
	// DepositError, if set, answers the device's deposits to the vault's
	// mailbox after pairing with this error (for example 403
	// token_revoked).
	DepositError *RelayError
	// CollectError, if set, answers the device's collects with this
	// error (for example 401 timestamp_stale).
	CollectError *RelayError
	// minted are the standing tokens given to the device (device.paired,
	// IssueToken); revoked those RevokeTokens made the relay refuse with
	// 403 token_revoked (the vault's cap or denylist, VAULT-MESSAGING
	// §7.2), counted in depositsRefused.
	minted  []string
	revoked map[string]bool
	// OnRevoked, if set, runs (without the lock) when a deposit under a
	// revoked token is refused, before the refusal is answered.
	OnRevoked func()
	// DropDeposits closes the connection of each deposit to the vault's
	// mailbox in session without an answer (nothing is taken).
	DropDeposits bool
	// DepositDelay, if positive, holds each deposit to the vault's mailbox
	// in session that long before it is handled, as a relay that is slow
	// to answer (or doesn't, within the client's time) does.
	DepositDelay time.Duration
	// receivedIDs are the inner ids of received, in the same order.
	receivedIDs []string
	// LoseAnswers: the next this many deposits to the vault's mailbox in
	// session that the relay takes reach the vault, and their connection
	// is then closed without an answer, as when the answer is lost on
	// the way. OnLostAnswer, if set, runs (without the lock) after each
	// is taken, before the connection is closed. LoseType, if set, limits
	// them to deposits of that inner type (the device's own, such as
	// device.features, are then answered).
	LoseAnswers  int
	LoseType     string
	OnLostAnswer func()
	// sessionJSON is the device's current access session as vault.status
	// names it to an agent (VAULT-MESSAGING 0.41.0 §10.2): the first
	// session of the approval, or the last device.session.granted sent.
	// Without either, a session is assumed, as leash.grant.list answers
	// as if one exists, unless GrantListError is session_required or a
	// device.session.ended was sent (sessionEnded): then null.
	sessionJSON  string
	sessionEnded bool
	// StatusSession, if set, is the raw JSON vault.status names as the
	// device's session, whatever else this Vault knows (tests of a clock
	// that disagrees with the vault's).
	StatusSession string
	// OnRequest, if set, is called (without the lock held) for every
	// message the device sends in session other than leash.grant.list
	// and vault.status, with its inner id, type and body; it may answer
	// with SendResponse or SendEvent.
	OnRequest func(id, typ string, body []byte)

	// codeSalt is the relay's one lookup salt (made at the first
	// ShortCode); codeClaims are the short codes' claims; redeems counts
	// the redeems.
	codeSalt   *paircode.Salt
	codeClaims []codeClaim
	redeems    int

	// InitError, if set, answers the device's deposits to the vault's
	// mailbox before a session (its hs.init) with this error.
	InitError *RelayError
	// OnRedeem, if set, is called (without the lock held) after a redeem
	// was answered with its claim.
	OnRedeem func()
	// OnInit, if set, is called (without the lock held) when the device
	// deposits to the vault's mailbox before a session (its hs.init),
	// before the deposit is handled.
	OnInit func()
}

// New starts a Vault; Close stops it.
func New() (*Vault, error) {
	v := &Vault{claims: map[string][]byte{}, notify: make(chan struct{}, 1)}
	var err error
	if _, v.ik, err = ed25519.GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	if _, v.relayKey, err = ed25519.GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	if v.kem, err = suite.GeneratePrivateKey(); err != nil {
		return nil, err
	}
	v.srv = httptest.NewTLSServer(http.HandlerFunc(v.serve))
	v.alt = httptest.NewTLSServer(http.HandlerFunc(v.serve))
	return v, nil
}

// SetLocked locks the paired vault, or unlocks it (VAULT-MESSAGING
// §12.1): while locked, the device's deposits succeed but wait in the
// vault's mailbox, unread and unanswered (what a test itself sends, such
// as SendResponse, still goes out). At the unlock it reads them in the
// order they came; a deposit arriving meanwhile may be read before
// them.
func (v *Vault) SetLocked(locked bool) {
	v.mu.Lock()
	v.locked = locked
	var held [][]byte
	if !locked {
		held, v.held = v.held, nil
	}
	v.mu.Unlock()
	for _, p := range held {
		v.toVault(p)
	}
}

// SetFailAcks makes every ack fail (the message stays in the mailbox),
// as if the device stopped between saving and acknowledging, or stops
// that. It takes the lock, so a test may call it while a device runs
// or an earlier ack is still being served.
func (v *Vault) SetFailAcks(fail bool) {
	v.mu.Lock()
	v.failAcks = fail
	v.mu.Unlock()
}

// SetOwnerCheck makes vault.status answer the owner check state given
// ("ok", "due" or "held"); "" goes back to the default (held when
// GrantListError is owner_check_required, else ok). It takes the lock, so
// a test may call it while a device runs.
func (v *Vault) SetOwnerCheck(state string) {
	v.mu.Lock()
	v.ownerCheck = state
	v.mu.Unlock()
}

// SetGrantListError is GrantListError, set under the lock, so a test may
// call it while a device runs.
func (v *Vault) SetGrantListError(code string) {
	v.mu.Lock()
	v.GrantListError = code
	v.mu.Unlock()
}

// SetSuspended makes leash.grant.list answer that the agent is
// suspended (under the same grant_seq), or no longer.
func (v *Vault) SetSuspended(suspended bool) {
	v.mu.Lock()
	v.suspended = suspended
	v.mu.Unlock()
}

// HoldStatus makes the vault leave each vault.status that arrives from
// now on unanswered, until ReleaseStatus answers it (or, with false,
// answers those that arrive after).
func (v *Vault) HoldStatus(hold bool) {
	v.mu.Lock()
	v.holdStatus = hold
	v.mu.Unlock()
}

// HeldStatus is how many vault.status wait for ReleaseStatus.
func (v *Vault) HeldStatus() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.heldStatus)
}

// ReleaseStatus answers the i-th vault.status held (in the order they
// arrived) with the owner check state given, now.
func (v *Vault) ReleaseStatus(i int, state string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if i < 0 || i >= len(v.heldStatus) || v.heldStatus[i] == "" {
		return errors.New("pairtest: no such vault.status held")
	}
	id := v.heldStatus[i]
	v.heldStatus[i] = ""
	return v.answerStatusLocked(id, state)
}

// answerStatusLocked answers the vault.status with inner id re with the
// owner check state oc and the session as set (v.mu held).
func (v *Vault) answerStatusLocked(re, oc string) error {
	sess := v.sessionJSON
	switch {
	case v.StatusSession != "":
		sess = v.StatusSession
	case sess != "":
	case v.sessionEnded || v.GrantListError == "session_required":
		sess = "null"
	default:
		sess = `{"session_id":"s-test","expires_at":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"}`
	}
	_, err := v.sealLocked(&envelope.Inner{Type: "vault.status", Re: re, Status: envelope.StatusOK,
		Body: []byte(`{"vault_id":"` + VaultID + `","state_seq":1,"header_seq":1,"provisional":false,"devices":[],"connections":[],"owner_check":{"state":"` + oc + `"},"session":` + sess + `}`)})
	return err
}

// SetOnRequest is OnRequest, set under the lock, so a test may call it while a
// device runs.
func (v *Vault) SetOnRequest(f func(id, typ string, body []byte)) {
	v.mu.Lock()
	v.OnRequest = f
	v.mu.Unlock()
}

// SetDropDeposits is DropDeposits, set under the lock, so a test may call it while a
// device runs.
func (v *Vault) SetDropDeposits(drop bool) {
	v.mu.Lock()
	v.DropDeposits = drop
	v.mu.Unlock()
}

// SetStatusSession is StatusSession, set under the lock, so a test may call it while a
// device runs.
func (v *Vault) SetStatusSession(raw string) {
	v.mu.Lock()
	v.StatusSession = raw
	v.mu.Unlock()
}

// SetDecide is Decide, set under the lock, so a test may call it while a
// device runs.
func (v *Vault) SetDecide(f func(sas string) Decision) {
	v.mu.Lock()
	v.Decide = f
	v.mu.Unlock()
}

// SetRegisterError is RegisterError, set under the lock, so a test may call it while a
// device runs.
func (v *Vault) SetRegisterError(e *RelayError) {
	v.mu.Lock()
	v.RegisterError = e
	v.mu.Unlock()
}

// SetSessionSeconds is SessionSeconds, set under the lock, so a test may call it while a
// device runs.
func (v *Vault) SetSessionSeconds(n int) {
	v.mu.Lock()
	v.SessionSeconds = n
	v.mu.Unlock()
}

// SetInitError is InitError, set under the lock, so a test may call it while a
// device runs.
func (v *Vault) SetInitError(e *RelayError) {
	v.mu.Lock()
	v.InitError = e
	v.mu.Unlock()
}

// SetOnRedeem is OnRedeem, set under the lock, so a test may call it while a
// device runs.
func (v *Vault) SetOnRedeem(f func()) {
	v.mu.Lock()
	v.OnRedeem = f
	v.mu.Unlock()
}

// SetOnInit is OnInit, set under the lock, so a test may call it while a
// device runs.
func (v *Vault) SetOnInit(f func()) {
	v.mu.Lock()
	v.OnInit = f
	v.mu.Unlock()
}

// SetDepositDelay is DepositDelay, set under the lock, so a test may
// call it while a device runs.
func (v *Vault) SetDepositDelay(d time.Duration) {
	v.mu.Lock()
	v.DepositDelay = d
	v.mu.Unlock()
}

// SetGrantSeq sets the grant_seq the agent's leash.grant.list answer
// carries, under the vault's lock (GrantSeq, for a vault in use).
func (v *Vault) SetGrantSeq(seq uint64) {
	v.mu.Lock()
	v.GrantSeq = seq
	v.mu.Unlock()
}

// Close stops the servers.
func (v *Vault) Close() { v.srv.Close(); v.alt.Close() }

// HTTPClient trusts the servers' certificate.
func (v *Vault) HTTPClient() *http.Client { return v.srv.Client() }

// AltURL is a second relay URL served by the same relay (a relay that
// forwards everything: what an altered code's `r` could name).
func (v *Vault) AltURL() string { return v.alt.URL }

// URL is the relay's base URL.
func (v *Vault) URL() string { return v.srv.URL }

func (v *Vault) relayPK() ed25519.PublicKey { return v.relayKey.Public().(ed25519.PublicKey) }

func (v *Vault) mailbox() string { return handshake.MailboxID(v.relayPK()) }

// Mailbox is the vault's mailbox id, the path the device deposits to.
func (v *Vault) Mailbox() string { return v.mailbox() }

func (v *Vault) relayClient() *relayclient.Client { return relayclient.New(v.srv.URL, v.relayKey) }

// Code creates a pairing invitation of kind k that expires after ttl
// and returns its bare payload (the code the phone shows).
func (v *Vault) Code(k invite.Kind, ttl time.Duration) (string, error) {
	return v.CodeWithRelay(k, ttl, v.srv.URL)
}

// CodeWithRelay is Code with relay as the QR's `r`; the bundle keeps the
// vault's own relay (an altered code when relay differs).
func (v *Vault) CodeWithRelay(k invite.Kind, ttl time.Duration, relay string) (string, error) {
	now := time.Now().UTC()
	exp := now.Add(ttl).Truncate(time.Second)
	kind, ok := k.BundleKind()
	if !ok {
		return "", errors.New("unknown kind")
	}
	id, err := envelope.NewULID(now)
	if err != nil {
		return "", err
	}
	open, err := v.relayClient().MintOpenToken(v.srv.URL, 10*time.Minute, "")
	if err != nil {
		return "", err
	}
	b := &invite.Bundle{Kind: kind, InviteID: id, Token: open, Exp: exp,
		Vault: handshake.Principal{IK: v.ik.Public().(ed25519.PublicKey), KEM: v.kem.Public(),
			Relay: handshake.RelayAddr{URL: v.srv.URL, Mailbox: v.mailbox(), PK: v.relayPK()}}}
	bj, err := b.Marshal()
	if err != nil {
		return "", err
	}
	blob, kb, h, err := invite.SealBundle(bj)
	if err != nil {
		return "", err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	claim := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))[:invite.ClaimIDLen]
	v.mu.Lock()
	v.claims[claim] = blob
	v.mu.Unlock()
	q := &invite.QR{Kind: k, Relay: relay, ClaimID: claim, Hash: h, Key: kb, Exp: exp.Unix()}
	return q.Link()
}

// ShortCodeRelay is the canonical relay base URL (VAULT-MESSAGING
// §6.7.2) of ShortCode's pairings: a host name the servers' certificate
// holds, which HostClient reaches.
const ShortCodeRelay = "https://example.com"

// HostClient trusts the servers' certificate and reaches the relay
// whatever host is asked for, ShortCodeRelay among them.
func (v *Vault) HostClient() *http.Client {
	tr := v.srv.Client().Transport.(*http.Transport).Clone()
	addr := v.srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	tr.TLSClientConfig.ServerName = "example.com"
	return &http.Client{Transport: tr}
}

// codeClaim is a short code's claim at the relay (RELAY-PROTOCOL
// §6.9.1).
type codeClaim struct {
	saltID  string
	tag     []byte
	claimID string
	sc      []byte
	blob    []byte
	exp     time.Time
}

// ShortCode makes an agent pairing with a short code (VAULT-MESSAGING
// §6.7.2), as a vault does on device.pair.create{form: "code"}, and
// returns the code as the phone shows it (XXXX-XXXX). The bundle names
// ShortCodeRelay as the vault's relay; vaultURL, if not empty, is put
// there instead (the vault's URL as provisioned).
func (v *Vault) ShortCode(ttl time.Duration, vaultURL string) (string, error) {
	now := time.Now().UTC()
	v.mu.Lock()
	if v.codeSalt == nil {
		nonce := make([]byte, paircode.NonceSize)
		if _, err := rand.Read(nonce); err != nil {
			v.mu.Unlock()
			return "", err
		}
		e := paircode.Epoch(now)
		sr := paircode.SaltR(ShortCodeRelay, e, nonce)
		v.codeSalt = &paircode.Salt{SaltID: paircode.SaltID(sr), Epoch: e, Nonce: nonce, SR: sr}
	}
	salt := *v.codeSalt
	v.mu.Unlock()
	if vaultURL == "" {
		vaultURL = ShortCodeRelay
	}
	id, err := envelope.NewULID(now)
	if err != nil {
		return "", err
	}
	open, err := v.relayClient().MintOpenToken(v.srv.URL, 10*time.Minute, "")
	if err != nil {
		return "", err
	}
	b := &invite.Bundle{Kind: "agent", InviteID: id, Token: open, Exp: now.Add(ttl).Truncate(time.Second),
		Vault: handshake.Principal{IK: v.ik.Public().(ed25519.PublicKey), KEM: v.kem.Public(),
			Relay: handshake.RelayAddr{URL: vaultURL, Mailbox: v.mailbox(), PK: v.relayPK()}}}
	bj, err := b.Marshal()
	if err != nil {
		return "", err
	}
	code, err := paircode.NewCode()
	if err != nil {
		return "", err
	}
	tag, err := Tag(paircode.PurposeAgent, ShortCodeRelay, code, salt.SR)
	if err != nil {
		return "", err
	}
	sc := make([]byte, paircode.SaltSize)
	if _, err := rand.Read(sc); err != nil {
		return "", err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	claimID := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))[:invite.ClaimIDLen]
	x, err := X(paircode.PurposeAgent, ShortCodeRelay, code, sc)
	if err != nil {
		return "", err
	}
	kw, err := paircode.KW(x)
	if err != nil {
		return "", err
	}
	blob, err := paircode.Seal(kw, paircode.PurposeAgent, ShortCodeRelay, claimID, sc, bj)
	if err != nil {
		return "", err
	}
	v.mu.Lock()
	v.codeClaims = append(v.codeClaims, codeClaim{saltID: salt.SaltID, tag: tag, claimID: claimID, sc: sc, blob: blob, exp: now.Add(paircode.TTL)})
	v.mu.Unlock()
	return paircode.Display(code), nil
}

// redeemCode answers POST /v1/pair-code/redeem: the claim whose tag a
// tag of the body matches, once, or 404 code_unknown.
func (v *Vault) redeemCode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Tags []struct {
			SaltID string `json:"salt_id"`
			Tag    []byte `json:"tag"`
		} `json:"tags"`
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		relayError(w, http.StatusBadRequest, "bad_request")
		return
	}
	v.mu.Lock()
	v.redeems++
	for i, c := range v.codeClaims {
		for _, t := range in.Tags {
			if t.SaltID == c.saltID && bytes.Equal(t.Tag, c.tag) {
				v.codeClaims = append(v.codeClaims[:i], v.codeClaims[i+1:]...)
				hook := v.OnRedeem
				v.mu.Unlock()
				writeJSON(w, http.StatusOK, map[string]any{"claim_id": c.claimID, "salt": c.sc, "blob": c.blob,
					"expires_at": c.exp.Format(time.RFC3339)})
				if hook != nil {
					hook()
				}
				return
			}
		}
	}
	v.mu.Unlock()
	relayError(w, http.StatusNotFound, "code_unknown")
}

// Redeems returns how many code redeems the relay was sent.
func (v *Vault) Redeems() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.redeems
}

// SAS returns the vault's SAS of the last handshake ("" before hs.fin).
func (v *Vault) SAS() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.sas
}

// Name returns the name the device's hs.init profile carried.
func (v *Vault) Name() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.name
}

// Inits returns how many hs.init the vault answered.
func (v *Vault) Inits() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.inits
}

// Requests returns the method and path of every request so far.
func (v *Vault) Requests() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.requests...)
}

// Approve sends device.paired for the completed handshake.
func (v *Vault) Approve() error { return v.decide(Approve) }

// Reject sends device.pair.rejected for the completed handshake.
func (v *Vault) Reject() error { return v.decide(Reject) }

func (v *Vault) decide(d Decision) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.epoch == nil {
		return errors.New("pairtest: no completed handshake")
	}
	now := time.Now()
	var typ string
	var body []byte
	switch d {
	case Approve:
		v.epoch.MarkActivated(now)
		// An hour short of the 30 days a standing token may last, so that
		// one from IssueToken ends later (§7.2).
		tok, err := v.relayClient().MintToken(relayauth.EncodeKey(v.devPK), v.devURL, relayclient.TokenOptions{TTL: 30*24*time.Hour - time.Hour})
		if err != nil {
			return err
		}
		v.minted = append(v.minted, tok)
		typ = "device.paired"
		m := map[string]string{"device_id": DeviceID, "role": "agent", "vault_id": VaultID, "token": tok}
		if v.SessionSeconds > 0 {
			exp := now.Add(time.Duration(v.SessionSeconds) * time.Second)
			m["session_expires_at"] = envelope.FormatTS(exp)
			b, _ := json.Marshal(map[string]string{"session_id": "s-paired", "expires_at": exp.UTC().Format(time.RFC3339)})
			v.sessionJSON = string(b)
		}
		body, _ = json.Marshal(m)
	case Reject:
		typ, body = "device.pair.rejected", []byte(`{}`)
	default:
		return nil
	}
	id, err := envelope.NewULID(now)
	if err != nil {
		return err
	}
	raw, err := v.epoch.Seal(&envelope.Inner{ID: id, Type: typ, TS: now.UTC().Truncate(time.Millisecond), Body: body})
	if err != nil {
		return err
	}
	if d == Approve {
		v.session = &handshake.Keyring{}
		v.session.Activate(v.epoch, now)
	}
	v.epoch = nil
	v.enqueueLocked(raw)
	return nil
}

// SendInEpoch sends the device an event in the completed handshake's
// epoch, before Approve or Reject (as a vault message that precedes
// device.paired). It may be called from Decide.
func (v *Vault) SendInEpoch(typ string, body []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.epoch == nil {
		return errors.New("pairtest: no completed handshake")
	}
	id, now, err := ulidNow()
	if err != nil {
		return err
	}
	raw, err := v.epoch.Seal(&envelope.Inner{ID: id, Type: typ, TS: now, Body: body})
	if err != nil {
		return err
	}
	v.enqueueLocked(raw)
	return nil
}

func ulidNow() (string, time.Time, error) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	id, err := envelope.NewULID(now)
	return id, now, err
}

// RevokeTokens makes the relay refuse every standing token given to the
// device so far (403 token_revoked), as the vault's cap does once it has
// issued a newer one (VAULT-MESSAGING §7.2).
func (v *Vault) RevokeTokens() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.revoked == nil {
		v.revoked = map[string]bool{}
	}
	for _, t := range v.minted {
		v.revoked[t] = true
	}
}

// IssueToken sends the device relay.token.issued with a new standing
// token for the vault's mailbox (§7.2), not revoked. It lasts the
// longest a standing token may (30 days), longer than the one
// device.paired gave, so that §7.2's rule (only a later exp) takes it
// also when it is minted in the same second.
func (v *Vault) IssueToken() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	tok, err := v.relayClient().MintToken(relayauth.EncodeKey(v.devPK), v.devURL,
		relayclient.TokenOptions{TTL: 30 * 24 * time.Hour})
	if err != nil {
		return err
	}
	v.minted = append(v.minted, tok)
	body, _ := json.Marshal(map[string]string{"token": tok})
	_, err = v.sealLocked(&envelope.Inner{Type: "relay.token.issued", Body: body})
	return err
}

// SendEvent sends the paired device an event in the current session
// epoch and returns its inner id.
func (v *Vault) SendEvent(typ string, body []byte) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch typ {
	case "device.session.granted":
		var s struct {
			SessionID string `json:"session_id"`
			ExpiresAt string `json:"expires_at"`
		}
		if json.Unmarshal(body, &s) == nil && s.SessionID != "" {
			b, _ := json.Marshal(s)
			v.sessionJSON, v.sessionEnded = string(b), false
		}
	case "device.session.ended":
		v.sessionJSON, v.sessionEnded = "", true
	}
	return v.sealLocked(&envelope.Inner{Type: typ, Body: body})
}

// SendResponse sends the paired device a response to its request re:
// ok with body, or the error code.
func (v *Vault) SendResponse(re, typ string, body []byte, code string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	in := &envelope.Inner{Type: typ, Re: re, Status: envelope.StatusOK, Body: body}
	if code != "" {
		in.Status, in.Body, in.Error = envelope.StatusError, nil, &envelope.Error{Code: code}
	}
	return v.sealLocked(in)
}

func (v *Vault) sealLocked(in *envelope.Inner) (string, error) {
	if v.session == nil || v.session.Current() == nil {
		return "", errors.New("pairtest: not paired")
	}
	id, now, err := ulidNow()
	if err != nil {
		return "", err
	}
	in.ID, in.TS = id, now
	raw, err := v.session.Current().Seal(in)
	if err != nil {
		return "", err
	}
	v.enqueueLocked(raw)
	return id, nil
}

// Rekey starts a vault-initiated rekey of the session (VAULT-MESSAGING
// §6.5): hs.init in the current epoch; the device's hs.resp is answered
// with hs.fin and the new epoch becomes current.
func (v *Vault) Rekey() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.session == nil || v.session.Current() == nil {
		return errors.New("pairtest: not paired")
	}
	ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
		Purpose: handshake.PurposeRekey, Identity: v.ik, StaticKEM: v.kem.Public(),
		Relay:       handshake.RelayAddr{URL: v.srv.URL, Mailbox: v.mailbox(), PK: v.relayPK()},
		ResponderIK: v.devIK, ResponderRelayKey: v.devPK, Current: v.session.Current(),
		PinnedSuite: 2, Policy: handshake.PolicyVaultToDevice, Now: time.Now(),
	})
	if err != nil {
		return err
	}
	v.rekey = ini
	v.enqueueLocked(ini.Envelope())
	return nil
}

// Rotate rotates the vault's identity key and sends identity.rotate
// (VAULT-MESSAGING §6.6). It returns the new ik.
func (v *Vault) Rotate() (ed25519.PublicKey, error) {
	_, nk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	nkem, err := suite.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	r, err := handshake.NewRotation(v.ik, nk, nkem.Public())
	if err != nil {
		return nil, err
	}
	body := append(append([]byte(`{"rotation":`), r.Marshal()...), '}')
	if _, err := v.sealLocked(&envelope.Inner{Type: "identity.rotate", Body: body}); err != nil {
		return nil, err
	}
	v.ik, v.kem = nk, nkem
	return nk.Public().(ed25519.PublicKey), nil
}

// SetDepositError sets DepositError while the vault runs.
func (v *Vault) SetDepositError(e *RelayError) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.DepositError = e
}

// DepositsRefused is how many of the device's deposits DepositError has
// refused.
func (v *Vault) DepositsRefused() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.depositsRefused
}

// SetCollectError sets CollectError while the vault runs.
func (v *Vault) SetCollectError(e *RelayError) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.CollectError = e
}

// RekeyResps returns how many hs.resp the vault's rekeys received
// (a repeated one is counted and ignored).
func (v *Vault) RekeyResps() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.rekeyRsp
}

// RekeyDone reports whether the last rekey completed.
func (v *Vault) RekeyDone() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.rekey == nil && v.rekeyRsp > 0
}

// Received returns the inner types the device sent in session, in
// order.
func (v *Vault) Received() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.received...)
}

// ReceivedIDs returns the inner ids of the messages Received lists, in
// the same order.
func (v *Vault) ReceivedIDs() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.receivedIDs...)
}

// SetOnRevoked sets OnRevoked while the vault runs.
func (v *Vault) SetOnRevoked(f func()) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.OnRevoked = f
}

// SetLoseAnswers sets LoseAnswers, LoseType and OnLostAnswer while the
// vault runs.
func (v *Vault) SetLoseAnswers(n int, typ string, onLost func()) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.LoseAnswers, v.LoseType, v.OnLostAnswer = n, typ, onLost
}

// Pending returns how many messages wait unacknowledged in the device's
// mailbox.
func (v *Vault) Pending() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.queue)
}

func (v *Vault) enqueueLocked(payload []byte) {
	v.nextID++
	v.queue = append(v.queue, relayclient.Message{MsgID: "m" + strconv.Itoa(v.nextID),
		DepositedAt: time.Now().UTC().Format(time.RFC3339), Sender: relayauth.EncodeKey(v.relayPK()), Payload: payload})
	select {
	case v.notify <- struct{}{}:
	default:
	}
}

func writeJSON(w http.ResponseWriter, status int, x any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(x)
}

func relayError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"code": code, "message": code})
}

// writeRelayError answers with e, its retry_after included when set.
func writeRelayError(w http.ResponseWriter, e *RelayError) {
	if e.RetryAfter == 0 {
		relayError(w, e.Status, e.Code)
		return
	}
	writeJSON(w, e.Status, map[string]any{"code": e.Code, "message": e.Code, "retry_after": e.RetryAfter})
}

func (v *Vault) serve(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	v.requests = append(v.requests, r.Method+" "+r.URL.Path)
	v.mu.Unlock()
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/v1/register":
		v.mu.Lock()
		fail := v.RegisterError
		v.mu.Unlock()
		if fail != nil {
			writeRelayError(w, fail)
			return
		}
		var in struct {
			Pubkey string `json:"pubkey"`
		}
		pk, ok := []byte(nil), false
		if json.NewDecoder(r.Body).Decode(&in) == nil {
			pk, ok = relayauth.DecodeKey(in.Pubkey)
		}
		if !ok {
			relayError(w, http.StatusBadRequest, "bad_request")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"mailbox_id": relayauth.MailboxID(pk), "limits": map[string]any{}})
	case r.Method == http.MethodGet && p == "/v1/pair-code/salts":
		v.mu.Lock()
		var list []any
		if v.codeSalt != nil {
			list = append(list, map[string]any{"salt_id": v.codeSalt.SaltID, "epoch": v.codeSalt.Epoch, "nonce": v.codeSalt.Nonce})
		}
		v.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"salts": list})
	case r.Method == http.MethodPost && p == "/v1/pair-code/redeem":
		v.redeemCode(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/v1/claim/"):
		id := strings.TrimPrefix(p, "/v1/claim/")
		v.mu.Lock()
		blob, ok := v.claims[id]
		delete(v.claims, id)
		v.mu.Unlock()
		if !ok {
			relayError(w, http.StatusNotFound, "not_found")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(blob)
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/v1/mailbox/"):
		var in struct {
			Payload []byte `json:"payload"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			relayError(w, http.StatusBadRequest, "bad_request")
			return
		}
		if strings.TrimPrefix(p, "/v1/mailbox/") == v.mailbox() {
			v.mu.Lock()
			if d := v.DepositDelay; d > 0 && v.session != nil {
				v.mu.Unlock()
				select {
				case <-time.After(d):
				case <-r.Context().Done():
					return
				}
				v.mu.Lock()
			}
			fail := v.DepositError
			if v.DropDeposits && v.session != nil {
				v.mu.Unlock()
				if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
					_ = c.Close()
				}
				return
			}
			var onRevoked func()
			if v.revoked[strings.TrimPrefix(r.Header.Get("Authorization"), "VettID-Deposit ")] {
				fail = &RelayError{Status: http.StatusForbidden, Code: "token_revoked"}
				onRevoked = v.OnRevoked
			}
			var onInit func()
			if v.session == nil {
				fail, onInit = v.InitError, v.OnInit
			} else if fail != nil {
				v.depositsRefused++
			}
			v.mu.Unlock()
			if onInit != nil {
				onInit()
			}
			if onRevoked != nil {
				onRevoked()
			}
			if fail != nil {
				writeRelayError(w, fail)
				return
			}
			v.mu.Lock()
			locked := v.locked && v.session != nil
			if locked {
				v.held = append(v.held, append([]byte(nil), in.Payload...))
			}
			n0 := len(v.received)
			v.mu.Unlock()
			if !locked {
				v.toVault(in.Payload)
			}
			v.mu.Lock()
			lose := v.LoseAnswers > 0 && v.session != nil &&
				(v.LoseType == "" || slices.Contains(v.received[min(n0, len(v.received)):], v.LoseType))
			var onLost func()
			if lose {
				v.LoseAnswers--
				onLost = v.OnLostAnswer
			}
			v.mu.Unlock()
			if lose {
				if onLost != nil {
					onLost()
				}
				if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
					_ = c.Close()
				}
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]string{"msg_id": "d" + strconv.FormatInt(time.Now().UnixNano(), 10)})
	case r.Method == http.MethodGet && p == "/v1/mailbox":
		v.mu.Lock()
		fail := v.CollectError
		v.mu.Unlock()
		if fail != nil {
			writeRelayError(w, fail)
			return
		}
		v.collect(w, r)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/v1/mailbox/"):
		id := strings.TrimPrefix(p, "/v1/mailbox/")
		v.mu.Lock()
		if v.failAcks {
			v.mu.Unlock()
			relayError(w, http.StatusBadRequest, "test_ack_refused")
			return
		}
		for i, m := range v.queue {
			if m.MsgID == id {
				v.queue = append(v.queue[:i:i], v.queue[i+1:]...)
				v.acks++
				break
			}
		}
		v.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		relayError(w, http.StatusNotFound, "not_found")
	}
}

// collect returns the device's unacknowledged messages, waiting up to
// 100 ms for one.
func (v *Vault) collect(w http.ResponseWriter, r *http.Request) {
	deadline := time.After(100 * time.Millisecond)
	for {
		v.mu.Lock()
		msgs := append([]relayclient.Message(nil), v.queue...)
		v.mu.Unlock()
		if len(msgs) > 0 {
			writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
			return
		}
		select {
		case <-v.notify:
		case <-deadline:
			writeJSON(w, http.StatusOK, map[string]any{"messages": []relayclient.Message{}})
			return
		case <-r.Context().Done():
			return
		}
	}
}

// toVault handles a deposit to the vault's mailbox: hs.init or hs.fin.
func (v *Vault) toVault(payload []byte) {
	env, err := envelope.Parse(payload)
	if err != nil {
		return
	}
	now := time.Now()
	var decide func(string) Decision
	var sas string
	var hook func()
	v.mu.Lock()
	switch env.Mode() {
	case envelope.ModeSealed:
		if v.rekey != nil && env.RecipientKid().Equal(v.rekey.EphKid()) {
			v.rekeyRsp++
			res, err := v.rekey.HandleResp(payload, v.devPK, now)
			if err != nil {
				break
			}
			v.session.Activate(res.Epoch, now)
			v.doneRekey, v.rekey = v.rekey.EphKid(), nil
			v.enqueueLocked(res.Fin)
			break
		}
		if v.rekeyRsp > 0 && env.RecipientKid().Equal(v.doneRekey) {
			// A repeated hs.resp of a finished rekey: counted, dropped.
			v.rekeyRsp++
			break
		}
		pi, err := handshake.OpenInit(payload, func(k suite.Kid) *suite.PrivateKey {
			if k.Equal(v.kem.Public().Kid()) {
				return v.kem
			}
			return nil
		}, now)
		if err != nil || pi.Init().Purpose != handshake.PurposeAgent {
			break
		}
		in := pi.Init()
		var prof struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(in.Profile, &prof)
		tok, err := v.relayClient().MintToken(relayauth.EncodeKey(in.From.Relay.PK), in.From.Relay.URL, relayclient.TokenOptions{TTL: 10 * time.Minute})
		if err != nil {
			break
		}
		resp, out, err := pi.Respond(handshake.ResponderConfig{Identity: v.ik, Token: tok, Policy: handshake.PolicyVaultToDevice,
			CollectSender: in.From.Relay.PK, Now: now})
		if err != nil {
			break
		}
		v.pending, v.devPK, v.devURL, v.name, v.epoch, v.sas = resp, in.From.Relay.PK, in.From.Relay.URL, prof.Name, nil, ""
		v.devIK = in.From.IK
		v.inits++
		v.enqueueLocked(out)
	case envelope.ModeSession:
		if v.session != nil {
			if in, _, err := v.session.Open(env, now); err == nil {
				v.received = append(v.received, in.Type)
				v.receivedIDs = append(v.receivedIDs, in.ID)
				if f := v.OnRequest; f != nil && in.Type != "leash.grant.list" && in.Type != "vault.status" {
					id, typ, body := in.ID, in.Type, append([]byte(nil), in.Body...)
					hook = func() { f(id, typ, body) }
				}
				if in.Type == "leash.grant.list" && in.Re == "" {
					susp := strconv.FormatBool(v.suspended)
					body := `{"grants":[],"suspended":` + susp + `}`
					if !v.NoGrantSeq {
						body = `{"grants":[],"suspended":` + susp + `,"grant_seq":` + strconv.FormatUint(max(v.GrantSeq, 1), 10) + `}`
					}
					resp := &envelope.Inner{Type: in.Type, Re: in.ID, Status: envelope.StatusOK, Body: []byte(body)}
					if v.GrantListError != "" {
						resp.Status, resp.Body = envelope.StatusError, nil
						resp.Error = &envelope.Error{Code: v.GrantListError}
					}
					_, _ = v.sealLocked(resp)
				}
				if in.Type == "vault.status" && in.Re == "" {
					if v.holdStatus {
						v.heldStatus = append(v.heldStatus, in.ID)
						break
					}
					// A vault set to answer leash.grant.list owner_check_required
					// is held, and says so here too.
					oc := "ok"
					if v.GrantListError == "owner_check_required" {
						oc = "held"
					}
					if v.ownerCheck != "" {
						oc = v.ownerCheck
					}
					_ = v.answerStatusLocked(in.ID, oc)
				}
				break
			}
		}
		if v.pending == nil {
			break
		}
		fr, err := v.pending.HandleFin(payload, v.devPK, now)
		if err != nil {
			break
		}
		v.pending, v.epoch, v.sas = nil, fr.Epoch, fr.SAS
		decide, sas = v.Decide, fr.SAS
		if decide == nil {
			decide = func(string) Decision { return Approve }
		}
	}
	v.mu.Unlock()
	if hook != nil {
		hook()
	}
	if decide != nil {
		_ = v.decide(decide(sas))
	}
}
