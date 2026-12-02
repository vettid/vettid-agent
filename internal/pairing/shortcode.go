package pairing

// The 8-character pairing code (AGENT-PLAN §4.3 step 2 (0.1.22), §6 A2.5;
// VAULT-MESSAGING §6.7.2; RELAY-PROTOCOL §6.9.1): the code typed on this
// computer is normalized, the relay's lookup salts are read and checked,
// a lookup tag is derived for each salt, the code claim is redeemed once,
// and its blob is opened into the pairing bundle.
//
// The code, the tags, the derived keys and the blob are never logged,
// saved or put in an error: every failure is one of the fixed texts
// below.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/invite"
	"github.com/vettid/vettid-vault/vms/paircode"
)

// The texts of a short code (AGENT-PLAN §11, 0.1.22; approved by the
// owner, Ground Control 17983), word for word.
const (
	// TextStartCode is shown before the code is asked for.
	TextStartCode = "Type the pairing code from Devices & agents on your phone, or paste its link. The code expires 10 minutes after the phone showed it."
	// TextCodeSymbols: an 8-character input with a character outside
	// the alphabet, refused before anything is derived or sent (the
	// enrollment text, ENROLLMENT-CODES §3.1).
	TextCodeSymbols = "codes never contain 0, 1, I, L or O"
	// TextCodeDidntWork: every failure of a short code that is not one
	// of the three below.
	TextCodeDidntWork = "That code didn't work. Check it, or choose Show a link instead on your phone and paste the link here."
	// TextCodeClock: the relay's salt list failed the clock check.
	TextCodeClock = "Couldn't check the code: this computer's clock may be wrong. Check it, or choose Show a link instead on your phone and paste the link here."
	// TextCodeRelay: a 429, a 5xx or a network error.
	TextCodeRelay = "Couldn't reach the relay. Try again, or get a new code on your phone."
	// TextCodeMemory: no room for the 256 MiB derivation.
	TextCodeMemory = "This computer doesn't have the 256 MB of free memory needed to check the code. Close something and try again."
)

// The outcomes of a short code. Their texts are those above; the caller
// shows them as they are.
var (
	ErrCodeSymbols   = errors.New(TextCodeSymbols)
	ErrCodeDidntWork = errors.New(TextCodeDidntWork)
	ErrCodeClock     = errors.New(TextCodeClock)
	ErrCodeRelay     = errors.New(TextCodeRelay)
	ErrCodeMemory    = errors.New(TextCodeMemory)
	// ErrNotShortCode: the input is not an 8-character code, so it is
	// read as a link (VAULT-MESSAGING §6.7.2 step 3).
	ErrNotShortCode = errors.New("not a short pairing code")
	// ErrRelayFlag: --relay is not a relay base URL a code can use.
	ErrRelayFlag = errors.New("--relay must be the relay your phone shows under the code: a host name, with its port if the phone shows one (for example relay.example.org or relay.example.org:8443); an IP address, a path or a scheme other than https is refused")
)

// DefaultRelay is the relay a code is redeemed at without --relay: the
// app's built-in relay, which staging and production share (chosen; not
// in the spec, which says "its environment's relay").
const DefaultRelay = "https://relay.vettid.org"

// ShortCode is a normalized 8-character code: 8 ASCII bytes of the
// alphabet. It is held as bytes so that it can be wiped.
type ShortCode struct{ b []byte }

// Wipe zeroes the code.
func (c *ShortCode) Wipe() {
	if c == nil {
		return
	}
	clear(c.b)
	c.b = nil
}

// ParseShortCode applies VAULT-MESSAGING §6.7.2's input order to text:
// the removed characters taken out; 8 code points left is a code, refused
// with ErrCodeSymbols if any of them is not ASCII or not in the alphabet
// (upper-cased first), and nothing is sent; anything else is
// ErrNotShortCode, and the caller parses text as a link.
func ParseShortCode(text string) (*ShortCode, error) {
	if len(text) > MaxCodeInput {
		return nil, ErrNotShortCode
	}
	b, err := paircode.Normalize(text)
	switch {
	case errors.Is(err, paircode.ErrSymbol):
		return nil, ErrCodeSymbols
	case err != nil:
		return nil, ErrNotShortCode
	}
	return &ShortCode{b: b}, nil
}

// CanonicalRelay normalizes a --relay value to the canonical base URL
// `r` (VAULT-MESSAGING §6.7.2): https://, a lower-case DNS name (an
// internationalized one only in punycode), :port only when not 443, no
// path. A bare host or host:port, as the phone shows it, gets https://.
func CanonicalRelay(s string) (string, error) {
	r, err := paircode.CanonicalRelay(strings.TrimSpace(s))
	if err != nil {
		return "", ErrRelayFlag
	}
	return r, nil
}

// codeMemory is what one derivation needs (Argon2id, m = 256 MiB).
const codeMemory = uint64(paircode.ArgonMemoryKiB) * 1024

// maxRedeemAnswer bounds the redeem's 200 answer: the blob is at most
// the relay's max_claim_bytes (64 KiB), base64, plus the other members.
const maxRedeemAnswer = 128 << 10

// redeemTimeout bounds the salts read and the redeem each.
const redeemTimeout = 30 * time.Second

// redeemer redeems one short code at one relay.
type redeemer struct {
	// relay is the canonical r.
	relay string
	http  *http.Client
	now   func() time.Time
	// freeMemory reports the memory free for a derivation, and whether
	// it could tell (freeMemory, in freemem_*.go, outside tests).
	freeMemory func() (uint64, bool)
}

// redeemed is an opened code claim: the bundle and its JSON.
type redeemed struct {
	Bundle *invite.Bundle
	JSON   []byte
}

// redeem runs VAULT-MESSAGING §6.7.2 "Redeeming it", steps 2 to 6, for
// an agent: salts, the memory check, a tag per salt, one redeem, the blob
// opened and the bundle checked. It never retries, and leaves the code
// to the caller to wipe. Every error is one of
// ErrCodeDidntWork, ErrCodeClock, ErrCodeRelay or ErrCodeMemory, or the
// context's error.
func (r *redeemer) redeem(ctx context.Context, code *ShortCode) (*redeemed, error) {
	if code == nil || !paircode.ValidCode(code.b) {
		return nil, ErrCodeDidntWork
	}
	salts, err := r.salts(ctx)
	if err != nil {
		return nil, err
	}
	// The memory check, as far as the platform allows, before the first
	// derivation: without room the code is not spent.
	if free, known := r.freeMemory(); known && free < codeMemory {
		return nil, ErrCodeMemory
	}
	tags := make([]redeemTag, 0, len(salts))
	defer func() {
		for _, t := range tags {
			clear(t.Tag)
		}
	}()
	for _, s := range salts {
		tag, err := paircode.Tag(paircode.PurposeAgent, r.relay, code.b, s.SR)
		if err != nil {
			return nil, ErrCodeDidntWork
		}
		tags = append(tags, redeemTag{SaltID: s.SaltID, Tag: tag})
	}
	claim, err := r.post(ctx, tags)
	if err != nil {
		return nil, err
	}
	defer clear(claim.Blob)
	return r.open(code, claim)
}

// salts reads the relay's lookup salts and checks them (§6.7.2). A list
// refused for the clock check is ErrCodeClock, any other refusal
// ErrCodeDidntWork; a read that fails with a 429, a 5xx or a network
// error is ErrCodeRelay.
func (r *redeemer) salts(parent context.Context) ([]paircode.Salt, error) {
	ctx, cancel := context.WithTimeout(parent, redeemTimeout)
	defer cancel()
	rc := relayclient.New(r.relay, nil)
	rc.HTTP = r.client()
	rc.MaxAttempts = 1 // PairCodeSalts makes one request anyway
	listed, err := rc.PairCodeSalts(ctx)
	if err != nil {
		if parent.Err() != nil {
			return nil, parent.Err() // the operator interrupted
		}
		return nil, relayFailure(err)
	}
	list := make([]paircode.Salt, len(listed))
	for i, s := range listed {
		list[i] = paircode.Salt{SaltID: s.SaltID, Epoch: s.Epoch, Nonce: s.Nonce}
	}
	checked, err := paircode.CheckSalts(r.relay, list, r.now(), nil)
	var refused *paircode.RefusedError
	switch {
	case errors.As(err, &refused) && refused.Reason == paircode.ReasonClock:
		return nil, ErrCodeClock
	case err != nil:
		return nil, ErrCodeDidntWork
	}
	return checked, nil
}

// relayFailure maps a failed salts read: a 429, a 5xx or a network error
// is the relay text; any other answer (a relay that does not offer
// codes answers 404, and an answer that does not read) is "didn't
// work", which points to the link.
func relayFailure(err error) error {
	var re *relayclient.Error
	if errors.As(err, &re) {
		if re.Status == http.StatusTooManyRequests || re.Status >= 500 {
			return ErrCodeRelay
		}
		return ErrCodeDidntWork
	}
	// A body cut off by the network or the timeout is the relay's
	// failure, not an answer.
	var ne net.Error
	if errors.As(err, &ne) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded) {
		return ErrCodeRelay
	}
	if errors.Is(err, relayclient.ErrPairCodeSalts) {
		return ErrCodeDidntWork
	}
	return ErrCodeRelay
}

// client is r.http without redirects: a redirected redeem would go out
// again, possibly elsewhere, so the redirect is the answer.
func (r *redeemer) client() *http.Client {
	c := *r.http
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// redeemTag is one entry of the redeem's body.
type redeemTag struct {
	SaltID string `json:"salt_id"`
	Tag    []byte `json:"tag"`
}

// codeClaim is the redeem's 200 answer.
type codeClaim struct {
	ClaimID   string    `json:"claim_id"`
	Salt      []byte    `json:"salt"`
	Blob      []byte    `json:"blob"`
	ExpiresAt time.Time `json:"expires_at"`
}

// post sends POST /v1/pair-code/redeem once (RELAY-PROTOCOL §6.9.1) and
// never retries: a lost 200 has already spent the code.
func (r *redeemer) post(parent context.Context, tags []redeemTag) (*codeClaim, error) {
	body, err := json.Marshal(struct {
		Tags []redeemTag `json:"tags"`
	}{tags})
	if err != nil {
		return nil, ErrCodeDidntWork
	}
	defer clear(body)
	ctx, cancel := context.WithTimeout(parent, redeemTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.relay+"/v1/pair-code/redeem", bytes.NewReader(body))
	if err != nil {
		return nil, ErrCodeDidntWork
	}
	req.Header.Set("Content-Type", "application/json")
	// The request is not replayed by the transport on a dropped
	// connection either: a POST without GetBody is never retried.
	req.GetBody = nil
	resp, err := r.client().Do(req)
	if err != nil {
		if parent.Err() != nil {
			// The operator interrupted; the code may have been spent.
			return nil, parent.Err()
		}
		return nil, ErrCodeRelay
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return nil, ErrCodeRelay
	default:
		// 404 code_unknown, and any other answer (chosen; not in the
		// spec, which names only these).
		return nil, ErrCodeDidntWork
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRedeemAnswer+1))
	if err != nil {
		// The relay answered 200 and has spent the code; the rest did
		// not arrive.
		return nil, ErrCodeDidntWork
	}
	defer clear(raw)
	if len(raw) > maxRedeemAnswer {
		return nil, ErrCodeDidntWork
	}
	var c codeClaim
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&c); err != nil {
		clear(c.Blob)
		return nil, ErrCodeDidntWork
	}
	if _, err := dec.Token(); err != io.EOF {
		clear(c.Blob)
		return nil, ErrCodeDidntWork
	}
	if !paircode.ValidClaimID(c.ClaimID) || len(c.Salt) != paircode.SaltSize || len(c.Blob) == 0 {
		clear(c.Blob)
		return nil, ErrCodeDidntWork
	}
	return &c, nil
}

// open derives x and k_w with the claim's salt, opens the blob with the
// claim's associated data and checks the bundle as for a link (§6.4):
// kind agent, remote false, exp not passed. The bundle must also name
// this relay as the vault's, as a link's must (the AEAD already binds r).
func (r *redeemer) open(code *ShortCode, c *codeClaim) (*redeemed, error) {
	x, err := paircode.X(paircode.PurposeAgent, r.relay, code.b, c.Salt)
	if err != nil {
		return nil, ErrCodeDidntWork
	}
	kw, err := paircode.KW(x)
	clear(x)
	if err != nil {
		return nil, ErrCodeDidntWork
	}
	pt, err := paircode.Open(kw, paircode.PurposeAgent, r.relay, c.ClaimID, c.Salt, c.Blob)
	clear(kw)
	if err != nil {
		return nil, ErrCodeDidntWork
	}
	b, err := invite.ParseBundle(pt)
	if err != nil || b.Kind != "agent" || b.Remote || !r.now().Before(b.Exp) || !sameRelay(b.Vault.Relay.URL, r.relay) {
		clear(pt)
		return nil, ErrCodeDidntWork
	}
	return &redeemed{Bundle: b, JSON: pt}, nil
}

// sameRelay reports whether the vault's relay URL, as the bundle carries
// it, is the canonical r: the vault keeps its URL as provisioned and
// makes r canonical from it, so the two are compared in canonical form
// (chosen; the client's PairBundle checks the same).
func sameRelay(vaultURL, r string) bool {
	c, err := paircode.CanonicalRelay(vaultURL)
	return err == nil && c == r
}
