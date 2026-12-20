package request

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// OpProxy is agent.request's item.proxy (VAULT-MESSAGING §10.11 "Ways to
// use a secret"): the value of one field, for the connector's proxy to
// send to the item's bound host in the item's header (AGENT-PLAN §4.9
// "Proxy"). The vault always refers it to the member.
const OpProxy = "item.proxy"

// Bounds of item.proxy and of a proxy binding (VAULT-MESSAGING §10.11).
const (
	MinProxySeconds = 60
	MaxProxySeconds = 3600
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
	// request's id), with the request's id. The value it hands on is
	// Late's to wipe.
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
// optional :port (1 to 65,535, no leading zero); no IP literal (a
// numeric last label included), not localhost or under it, no wildcard
// (VAULT-MESSAGING §10.11, the binding's rule).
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
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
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
// hop-by-hop fields, Host, Content-Length and Cookie (§10.11).
var refusedProxyHeaders = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true, "proxy-authorization": true,
	"proxy-connection": true, "te": true, "trailer": true, "transfer-encoding": true, "upgrade": true,
	"host": true, "content-length": true, "cookie": true,
}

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
	return !refusedProxyHeaders[strings.ToLower(string(h))]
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
	e := &entry{op: OpProxy, itemID: r.ItemID, fieldID: r.FieldID, host: r.Host, body: body, late: r.Late}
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
}

// parseProxy reads item.proxy's answer {item_id, field_id, value, header,
// prefix, host, expires_at}. A missing `value` is the vault's cached copy
// (errWithheld). Anything else wrong is not an answer (errParse), and
// what was decoded of it is zeroed:
//   - an answer about another item or field, or for another host;
//   - a member given twice (in any case, as encoding/json would match it)
//     among value, header and prefix;
//   - a value that is not a string, over MaxRunValue bytes, empty, or
//     not safe in a header (visible ASCII and spaces only);
//   - a header that is not a binding's header name, a prefix over
//     MaxProxyPrefix bytes or not visible ASCII;
//   - an expires_at that is not an RFC 3339 time.
//
// The value, header and prefix are decoded straight from the body into
// buffers of their own: no other copy of them is made.
func parseProxy(e *entry, body json.RawMessage) (*Result, error) {
	rawValue, nValue, ok := member(body, "value")
	if !ok {
		return nil, errParse
	}
	rawHeader, nHeader, _ := member(body, "header")
	rawPrefix, nPrefix, _ := member(body, "prefix")
	if nValue > 1 || nHeader > 1 || nPrefix > 1 {
		return nil, errParse
	}
	// encoding/json skips value, header and prefix here.
	var b struct {
		ItemID    string `json:"item_id"`
		FieldID   string `json:"field_id"`
		Host      string `json:"host"`
		ExpiresAt string `json:"expires_at"`
	}
	switch {
	case json.Unmarshal(body, &b) != nil || b.ItemID != e.itemID || b.FieldID != e.fieldID:
		return nil, errParse
	case nValue == 0:
		return nil, errWithheld
	case ProxyHostProblem(b.Host) != "" || ProxyHostKey(b.Host) != ProxyHostKey(e.host):
		return nil, errParse
	}
	exp, err := time.Parse(time.RFC3339Nano, b.ExpiresAt)
	if err != nil {
		return nil, errParse
	}
	p := &ProxyValue{ItemID: b.ItemID, FieldID: b.FieldID, Host: b.Host, ExpiresAt: exp}
	res := &Result{Op: OpProxy, Proxy: p}
	var vok, hok, pok bool
	p.Value, vok = decodeValue(rawValue)
	p.Header, hok = decodeShort(rawHeader, MaxProxyHeader)
	p.Prefix, pok = decodeShort(rawPrefix, MaxProxyPrefix)
	if nPrefix == 0 {
		p.Prefix, pok = []byte{}, true
	}
	if !vok || !hok || !pok || nHeader == 0 || len(p.Value) == 0 || !headerSafe(p.Value) ||
		!validProxyHeader(p.Header) || !headerSafe(p.Prefix) {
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
)

// ErrProxyNotOpened and ErrProxyLate are ErrRunNotStarted and ErrRunLate
// for a proxy (chosen; not in the spec); ErrProxyHandedOn is
// ErrRunHandedOn's.
var (
	ErrProxyNotOpened = &Error{Code: "proxy_not_opened", Text: TextProxyNotOpened}
	ErrProxyLate      = &Error{Code: "proxy_not_opened", Text: TextProxyLate}
	ErrProxyHandedOn  = &Error{Code: "internal_error", Text: "This proxy's address is kept by the proxy itself. Check again with leash.check_status."}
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
