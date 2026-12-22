package request

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/vettid/vettid-agent/internal/awake"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// OpProxy is agent.request's item.proxy (VAULT-MESSAGING §10.11 "Ways to
// use a secret"): the value of one field, for the connector's proxy to
// send to the item's bound host in the item's header (AGENT-PLAN §4.9
// "Proxy"). The vault always refers it to the member.
const OpProxy = "item.proxy"

// Bounds of item.proxy and of a proxy binding (VAULT-MESSAGING §10.11).
const (
	MinProxySeconds     = 60
	MaxProxySeconds     = 3600
	DefaultProxySeconds = 900
	// proxySkew is the clock skew allowed on an answer's expires_at: the
	// window §5.3 allows an inner ts (chosen; not in the spec for
	// expires_at). A grant refused for it was approved and counted, so
	// the window is wide.
	proxySkew = 5 * time.Minute
	// MaxProxyHeader and MaxProxyPrefix bound the binding's header name
	// and prefix.
	MaxProxyHeader = 64
	MaxProxyPrefix = 32
	maxDNSName     = 253
)

// ProxyRequest is what item.proxy sends.
type ProxyRequest struct {
	ItemID, FieldID string
	// Host is the host to send to: a lower-case DNS name of two labels or
	// more, with an optional :port (ProxyHostProblem).
	Host string
	// Seconds is the asked lifetime, 60 to 3,600; 0 leaves it out (the
	// vault's default, 900).
	Seconds int
	// Late is RunRequest.Late's counterpart: the proxy's final outcome
	// when it comes after Proxy returned (pending, or an error with the
	// request's id), with the request's id. It may come before Proxy's
	// caller has read Proxy's answer: the id is given here too. It is
	// called once, on the request's goroutine, after the client's lock is
	// released, and must not block for long; it must not call
	// Client.Close, which waits for that goroutine (a deadlock). A proxy
	// whose expires_at has passed by then comes as ErrProxyExpired.
	//
	// The client checks that it is not closing before it calls Late, but
	// the access session may end between that check and the call: Late
	// must check its own session (and that its proxy is still wanted)
	// before it opens anything, and wipe res if it does not. Once Late
	// returns, res is Late's to wipe; if Late panics, res is wiped on the
	// way out. Without Late a late value is zeroed on arrival
	// (ErrProxyNotOpened, ErrProxyLate).
	Late func(id string, res *Result, err *Error)
}

// check refuses a request the vault would refuse as bad_request for its
// shape (VAULT-MESSAGING §10.11), before anything is sent.
func (r *ProxyRequest) check() *Error {
	switch {
	case !envelope.ValidULID(r.ItemID):
		return badInput("item_id is not an item id")
	case !fieldIDRE.MatchString(r.FieldID):
		return badInput("field_id is not a field id")
	case r.Seconds != 0 && (r.Seconds < MinProxySeconds || r.Seconds > MaxProxySeconds):
		return badInput(fmt.Sprintf("seconds must be %d to %d", MinProxySeconds, MaxProxySeconds))
	}
	if what := ProxyHostProblem(r.Host); what != "" {
		return badInput("host " + what)
	}
	return nil
}

// ProxyHostProblem says what is wrong with h as a proxy's host, or "": a
// lower-case DNS name of at least two labels, at most 253 bytes, with an
// optional :port (1 to 65,535, no leading zero); no IP literal (an
// all-digit last label, or one that starts with "0x", is one in another
// notation: 1.2.3, 0x7f.1), not localhost or under it, no wildcard
// (VAULT-MESSAGING §10.11, the binding's rule, as the vault has it).
func ProxyHostProblem(h string) string {
	name := h
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		name = h[:i]
		port := h[i+1:]
		n, err := strconv.Atoi(port)
		if port == "" || len(port) > 5 || err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "has a port that is not a number from 1 to 65535"
		}
	}
	switch {
	case name == "":
		return "is empty"
	case len(name) > maxDNSName:
		return fmt.Sprintf("must be at most %d characters", maxDNSName)
	case net.ParseIP(name) != nil:
		return "is an IP address, not a name"
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 || labels[len(labels)-1] == "localhost" {
		return "names this computer or its local network"
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "is not a host name"
		}
		for i := 0; i < len(l); i++ {
			if c := l[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "is not a lower-case host name"
			}
		}
	}
	if last := labels[len(labels)-1]; strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") {
		return "is an IP address, not a name"
	}
	return ""
}

// ProxyHostKey is h with its port made explicit (443 when absent): two
// hosts are the same host when their keys are equal (§10.11).
func ProxyHostKey(h string) string {
	if strings.LastIndexByte(h, ':') < 0 {
		return h + ":443"
	}
	return h
}

// refusedProxyHeaders are the header names a binding may not use:
// hop-by-hop fields, Host, Content-Length and Cookie (§10.11), in lower
// case.
var refusedProxyHeaders = []string{
	"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
	"proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
	"host", "content-length", "cookie",
}

// asciiFold reports whether b equals lower, a lower-case ASCII string,
// with ASCII letters compared without case. It makes no copy of b.
func asciiFold(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// ValidProxyHeader reports whether h is a binding's header name (the
// local proxy checks it again when it opens).
func ValidProxyHeader(h []byte) bool { return validProxyHeader(h) }

// validProxyHeader reports whether h is a binding's header name: an HTTP
// token of 1 to MaxProxyHeader characters, not one of
// refusedProxyHeaders.
func validProxyHeader(h []byte) bool {
	if len(h) == 0 || len(h) > MaxProxyHeader {
		return false
	}
	for _, c := range h {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	for _, r := range refusedProxyHeaders {
		if asciiFold(h, r) {
			return false
		}
	}
	return true
}

// headerSafe reports whether b can go in an HTTP header's value: visible
// ASCII and spaces only, so it can neither end the field nor start
// another (§10.11).
func headerSafe(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// Proxy asks the vault for the value of one field, for a proxy to the
// host r names (agent.request{op: "item.proxy"}). The vault always refers
// it, so it normally returns pending; the value then comes to r.Late, or
// through Status. The value comes in the Result's Proxy, which the caller
// owns: it zeroes it with Result.Wipe once the proxy has closed. An answer
// that carries no value (the vault's cached copy) is asked again as a new
// request, as for item.run.
func (c *Client) Proxy(ctx context.Context, r ProxyRequest) (*Outcome, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	m := map[string]any{"op": OpProxy, "item_id": r.ItemID, "field_id": r.FieldID, "host": r.Host}
	if r.Seconds != 0 {
		m["seconds"] = r.Seconds
	}
	body, err := json.Marshal(m)
	if err != nil {
		return nil, badInput("the request could not be encoded")
	}
	e := &entry{op: OpProxy, itemID: r.ItemID, fieldID: r.FieldID, host: r.Host, seconds: r.Seconds, body: body, late: r.Late}
	out, err := c.do(ctx, e)
	if out != nil && out.Result != nil {
		// As for a run: a proxy opened with it is kept under its
		// request's id (chosen; not in the spec).
		out.RequestID = e.id
	}
	return out, err
}

// ProxyValue is item.proxy's answer: the field's value, and the header,
// prefix and host the vault's binding holds, each in bytes of its own
// that Result.Wipe zeroes.
type ProxyValue struct {
	ItemID  string
	FieldID string
	// Host is the bound host as the binding holds it: the same host as
	// the request's (ProxyHostKey).
	Host string
	// Header is the header's name; the proxy sends Header: Prefix+Value.
	Header, Prefix, Value []byte
	// ExpiresAt is when the proxy ends (the vault's choice, within the
	// access session).
	ExpiresAt time.Time
	// SentIn is the access session the request was sent in (its last
	// sending): a proxy opens only in that session, never in one that
	// replaced it before the answer came (chosen; not in the spec).
	SentIn string
	// SentAt is when the request answered was made, just before its
	// first sending (retransmissions keep it; a new request asked after a
	// withheld value has its own), with Go's monotonic reading: the
	// connector opens a proxy only within ApprovalTTL, the seconds asked
	// and a minute of it (AGENT-PLAN §4.9).
	SentAt time.Time
	// SentAwake is the reading of a clock that counts sleep
	// (awake.Now) at SentAt, which the bound is judged on; SentAwakeOK
	// is false if it could not be read, and then no proxy opens.
	SentAwake   time.Duration
	SentAwakeOK bool
}

// awakeNow reads awake.Now, reporting whether it could; a seam for
// tests.
var awakeNow = func() (time.Duration, bool) {
	d, err := awake.Now()
	return d, err == nil
}

// proxyAnswerMembers are the members item.proxy's answer has (§10.11);
// "withheld" is parse's.
var proxyAnswerMembers = map[string]bool{"item_id": true, "field_id": true, "value": true, "header": true,
	"prefix": true, "host": true, "expires_at": true}

// proxyNow is the clock a proxy's expires_at is judged by (a test sets
// it).
var proxyNow = time.Now

// errProxyExpired: the answer's expires_at had passed when it arrived;
// errProxyTooFar: it is further ahead than the request asked.
var (
	errProxyExpired = errors.New("request: the proxy's time had run out")
	errProxyTooFar  = errors.New("request: the proxy's expires_at is further ahead than asked")
)

// parseProxy reads item.proxy's answer {item_id, field_id, value, header,
// prefix, host, expires_at}, in VAULT-MESSAGING 0.100.23 §10.11's order:
// "withheld" was read by parse (true: the cached copy; any other value:
// not an answer); then an answer with no member spelled exactly `value`
// is the vault's cached copy (errWithheld), whatever else it carries;
// then the seven members, spelled exactly so, each once. An expires_at
// already past is errProxyExpired: nothing of the answer is
// decoded. Anything else wrong is not an answer (errParse), and what was
// decoded of it is zeroed:
//   - any other member, a member given twice, or one spelled in another
//     case;
//   - an answer about another item or field, or for another host;
//   - a missing header, prefix, host or expires_at;
//   - a value that is not a string, over MaxRunValue bytes, or not safe
//     in a header (visible ASCII and spaces only; an empty value passes,
//     and the prefix is sent alone);
//   - a header that is not a binding's header name, a prefix over
//     MaxProxyPrefix bytes or not visible ASCII;
//   - an expires_at that is not a §10.1 time (UTC, milliseconds).
//
// An expires_at further ahead than the seconds asked (900 when not
// given) and 5 minutes of clock skew is errProxyTooFar.
//
// The value, header and prefix are decoded straight from the body into
// buffers of their own: no other copy of them is made.
func parseProxy(e *entry, body json.RawMessage) (*Result, error) {
	got := map[string][]byte{}
	bad, value := false, false
	if !eachMember(body, func(key, raw []byte) {
		name := string(key) // a name, not secret
		value = value || name == "value"
		if !proxyAnswerMembers[name] || got[name] != nil {
			bad = true
			return
		}
		got[name] = raw
	}) {
		return nil, errParse
	}
	if !value {
		return nil, errWithheld
	}
	if bad {
		return nil, errParse
	}
	// str reads a member that must be a JSON string (not a value).
	str := func(name string) (string, bool) {
		raw := got[name]
		var v string
		if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &v) != nil {
			return "", false
		}
		return v, true
	}
	itemID, iok := str("item_id")
	fieldID, fok := str("field_id")
	if !iok || !fok || itemID != e.itemID || fieldID != e.fieldID {
		return nil, errParse
	}
	host, hok := str("host")
	expText, eok := str("expires_at")
	if !hok || !eok || got["header"] == nil || got["prefix"] == nil ||
		ProxyHostProblem(host) != "" || ProxyHostKey(host) != ProxyHostKey(e.host) {
		return nil, errParse
	}
	exp, err := envelope.ParseTS(expText)
	if err != nil {
		return nil, errParse
	}
	asked := e.seconds
	if asked == 0 {
		asked = DefaultProxySeconds
	}
	now := proxyNow()
	switch {
	case exp.After(now.Add(time.Duration(asked)*time.Second + proxySkew)):
		return nil, errProxyTooFar
	case !exp.After(now):
		return nil, errProxyExpired
	}
	p := &ProxyValue{ItemID: itemID, FieldID: fieldID, Host: host, ExpiresAt: exp, SentIn: e.sentWith.SessionID, SentAt: e.created,
		SentAwake: e.createdAwake, SentAwakeOK: e.createdAwakeOK}
	res := &Result{Op: OpProxy, Proxy: p}
	var vok, hdok, pok bool
	p.Value, vok = decodeValue(got["value"])
	p.Header, hdok = decodeShort(got["header"], MaxProxyHeader)
	p.Prefix, pok = decodeShort(got["prefix"], MaxProxyPrefix)
	if !vok || !hdok || !pok || !headerSafe(p.Value) || !validProxyHeader(p.Header) || !headerSafe(p.Prefix) {
		res.Wipe()
		return nil, errParse
	}
	return res, nil
}

// decodeShort decodes the JSON string raw (a header name or a prefix)
// into a buffer of its own of at most max bytes, zeroed on any failure.
// A string too long to decode to max bytes or fewer (each decoded byte
// takes at most 6 bytes of JSON) is refused before anything is decoded;
// the buffer holds all that the rest can decode to (at most 3 bytes per
// byte of JSON), so it is never moved.
func decodeShort(raw []byte, max int) ([]byte, bool) {
	s := trimSpace(raw)
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' || len(s)-2 > 6*max {
		return nil, false
	}
	out, ok := appendJSONString(valueBuf(3*len(s)), s)
	if !ok || len(out) > max {
		clear(out[:cap(out)])
		return nil, false
	}
	return out, true
}

// Texts of a proxy's pending and late answers (chosen; not in the spec).
const (
	// TextProxyPending is a pending proxy's text, in its tool's answer and
	// in leash.check_status's.
	TextProxyPending   = "Your vault has not answered this proxy yet; it is asking your phone. Once it is approved, the proxy opens on its own: get its address with leash.check_status. If the connector's service stops first, or the connection to your vault ends, the proxy does not open."
	TextProxyNotOpened = "Your phone approved the proxy, but the connector could not open it then, so no proxy was opened. Try again."
	TextProxyLate      = "Your vault's answer came after this call ended, so no proxy was opened. Try again."
	TextProxyExpired   = "The proxy's time ran out before it could open, so no proxy was opened. Try again."
)

// ErrProxyNotOpened and ErrProxyLate are ErrRunNotStarted and ErrRunLate
// for a proxy (chosen; not in the spec); ErrProxyHandedOn is
// ErrRunHandedOn's.
var (
	ErrProxyNotOpened = &Error{Code: "proxy_not_opened", Text: TextProxyNotOpened}
	ErrProxyLate      = &Error{Code: "proxy_not_opened", Text: TextProxyLate}
	ErrProxyHandedOn  = &Error{Code: "internal_error", Text: "This proxy's address is kept by the proxy itself. Check again with leash.check_status."}
	// ErrProxyExpired is a proxy whose expires_at passed after its answer
	// arrived, before it was handed over (chosen; not in the spec). One
	// already past on arrival is ErrProtocol (AGENT-PLAN §4.9 "The end").
	ErrProxyExpired = &Error{Code: "proxy_not_opened", Text: TextProxyExpired}
	// errProxyExpiredClock is ErrProxyExpired when this computer's clock
	// is suspect: the clock's text (chosen; not in the spec).
	errProxyExpiredClock = &Error{Code: ErrProxyExpired.Code, Text: ErrClockWrong.Text}
)

// handsOn reports whether op's value goes to something the connector
// starts (a run, a proxy) rather than to the tool's answer: its late
// value goes to its Late, and Status leaves it to its owner (RunsApart).
func handsOn(op string) bool { return op == OpRun || op == OpProxy }

// lateErrors are op's errors for a value that came after its call ended:
// referred (approved on the phone) or not.
func lateErrors(op string) (referred, late, handedOn *Error) {
	if op == OpProxy {
		return ErrProxyNotOpened, ErrProxyLate, ErrProxyHandedOn
	}
	return ErrRunNotStarted, ErrRunLate, ErrRunHandedOn
}
