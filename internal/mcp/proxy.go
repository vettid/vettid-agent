package mcp

import (
	"context"
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/leash/request"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// The proxy tools' own codes (AGENT-PLAN §4.1, §11).
const (
	CodeProxyLimit    = "proxy_limit"
	CodeProxyNotFound = "proxy_not_found"
	TextProxyLimit    = "Too many proxies are open. Close one with leash.close_proxy and try again."
	TextProxyNotFound = "No proxy with that address is open. It may have ended; open a new one with leash.open_proxy."
)

// The bounds of seconds (AGENT-PLAN §4.9 "The end").
const (
	MinProxySeconds     = request.MinProxySeconds
	MaxProxySeconds     = request.MaxProxySeconds
	DefaultProxySeconds = 900
)

// maxBaseURL bounds close_proxy's base_url: a base URL is far shorter
// (chosen; not in the spec).
const maxBaseURL = 256

// openProxyDef is leash.open_proxy (AGENT-PLAN §4.1, §4.9 "Proxy").
var openProxyDef = toolDef{
	Name:  ToolOpenProxy,
	Title: "Open a local proxy that adds a field's value to an API's requests",
	Description: "Opens a proxy on this computer for one host: requests sent to its base_url (http://127.0.0.1:<port>/<token>/) " +
		"go to https://<host>/ with the path, query and body as given, and with one field's value from the member's " +
		"VettID vault added in the header the item's binding names. The value never enters this conversation: use " +
		"leash.execute_action where it suffices, then leash.run_with_secret, then this, and leash.request_secret only as " +
		"the last resort. Point your HTTP client or SDK at base_url in place of the API's https URL; the binding's host " +
		"is the only host it reaches, and the value and its common encodings are replaced with [REDACTED] in what comes " +
		"back. The member's phone is asked first, and shows the host, the header's name and the value's length. Result: " +
		"{\"status\":\"ok\",\"base_url\",\"host\",\"expires_at\"}; or {\"status\":\"pending\",\"request_id\"," +
		"\"waiting_for_approval\",\"message\"} until the member approves: the proxy then opens on its own, and " +
		"leash.check_status on its request_id gives its base_url. It lasts seconds (60 to 3600, default 900), never past " +
		"the access session, and closes earlier on leash.close_proxy, when this session ends, or when access is held or " +
		"suspended. At most 4 are open at once (proxy_limit). Only for an item whose ways (leash.list_available) include " +
		"proxy. Proxies need the connector installed in its own account; otherwise the error is separate_account_required.",
	InputSchema: json.RawMessage(`{"type":"object","properties":{` +
		`"item_id":` + ulidSchema + `,` +
		`"field_id":` + fieldIDSchema + `,` +
		`"host":{"type":"string","maxLength":259,"description":"The host the item's binding names: a lower-case DNS name, with :port if not 443."},` +
		`"seconds":{"type":"integer","minimum":60,"maximum":3600,"default":900,"description":"How long the proxy lasts."}` +
		`},"required":["item_id","field_id","host"],"additionalProperties":false}`),
	Annotations: annotations{Title: "Open a local proxy that adds a field's value to an API's requests", OpenWorldHint: true},
}

// closeProxyDef is leash.close_proxy (AGENT-PLAN §4.1).
var closeProxyDef = toolDef{
	Name:  ToolCloseProxy,
	Title: "Close a proxy",
	Description: "Closes a proxy leash.open_proxy opened, given its base_url: it stops taking requests, the ones in flight " +
		"end, and its copy of the value is erased. Result: {\"status\":\"ok\"}, or the error proxy_not_found when no " +
		"open proxy has that base_url (it may have ended already).",
	InputSchema: json.RawMessage(`{"type":"object","properties":{` +
		`"base_url":{"type":"string","maxLength":256,"description":"The proxy's base_url, as leash.open_proxy or leash.check_status gave it."}` +
		`},"required":["base_url"],"additionalProperties":false}`),
	Annotations: annotations{Title: "Close a proxy", IdempotentHint: true},
}

// Proxies opens and closes the proxies of one MCP session: the service's
// (AGENT-PLAN §4.9 "Proxy", AG14). Open checks the call, asks the vault
// (item.proxy) and, once the member approves, opens the proxy; the value
// never reaches this package.
type Proxies interface {
	// Open answers leash.open_proxy: the open proxy, or pending (the
	// vault referred it: it opens on its own once approved), or an error
	// (*request.Error: the vault's or the connector's own code and §11's
	// text).
	Open(ctx context.Context, c ProxyCall) (*ProxyOutcome, error)
	// Close answers leash.close_proxy: nil once the proxy with that base
	// URL has closed and its value is zeroed, or proxy_not_found.
	Close(baseURL string) error
	// Status answers leash.check_status for a proxy Open returned
	// pending for, when Proxies keeps it (known). Unknown ids go to the
	// request client.
	Status(ctx context.Context, requestID string) (o *ProxyOutcome, known bool, err error)
}

// ProxyCall is a leash.open_proxy call, checked against the schema.
// Seconds is 0 when absent (the vault's default, 900).
type ProxyCall struct {
	ItemID, FieldID, Host string
	Seconds               int
}

// ProxyOutcome is Pending (the vault referred it) or Open.
type ProxyOutcome struct {
	Pending *RunPending
	Open    *ProxyOpen
}

// ProxyOpen is an open proxy as the agent sees it. BaseURL holds the
// proxy's token: it goes into the tool's answer and nowhere else.
type ProxyOpen struct {
	BaseURL, Host string
	ExpiresAt     time.Time
}

// proxiesHere says whether this server opens proxies: only in the
// service (InService) and only with Proxies, as runsHere.
func (s *Server) proxiesHere() bool { return s.o.InService && s.o.Proxies != nil }

// checkOpenProxy is open_proxy's check before BeforeCall and Proxies
// (tool.check), as checkRun.
func checkOpenProxy(args json.RawMessage) *toolOut {
	if _, ok := parseProxyArgs(args); !ok {
		return badArguments()
	}
	return nil
}

// openProxy answers leash.open_proxy. Where this server opens no proxies
// (proxiesHere) every call answers separate_account_required and nothing
// is sent to the vault.
func (s *Server) openProxy(ctx context.Context, args json.RawMessage) *toolOut {
	if !s.proxiesHere() {
		return errorOut(SeparateAccountRequired(), time.Time{})
	}
	c, ok := parseProxyArgs(args)
	if !ok {
		return badArguments()
	}
	return s.proxyOutcomeOut(s.o.Proxies.Open(ctx, c))
}

// closeProxy answers leash.close_proxy. It asks the vault nothing.
func (s *Server) closeProxy(_ context.Context, args json.RawMessage) *toolOut {
	if !s.proxiesHere() {
		return errorOut(SeparateAccountRequired(), time.Time{})
	}
	var a struct {
		BaseURL *string `json:"base_url"`
	}
	if !utf8.Valid(args) || loneSurrogate(args) || !decodeArgs(args, &a, "base_url") || a.BaseURL == nil ||
		len(*a.BaseURL) > maxBaseURL {
		return badArguments()
	}
	if err := s.o.Proxies.Close(*a.BaseURL); err != nil {
		return errorOut(err, s.o.Now())
	}
	return &toolOut{body: json.RawMessage(`{"status":"ok"}`), logCode: "ok"}
}

// parseProxyArgs reads open_proxy's arguments as the schema and
// item.proxy have them (VAULT-MESSAGING §10.11): one object of the
// schema's members, each once and never null, item_id, field_id and host
// present; valid UTF-8 with no lone surrogate escape; item_id a ULID,
// field_id a field id, host one request.ProxyHostProblem accepts; seconds
// an integer from 60 to 3,600 when present.
func parseProxyArgs(args json.RawMessage) (ProxyCall, bool) {
	if !utf8.Valid(args) || loneSurrogate(args) {
		return ProxyCall{}, false
	}
	var a struct {
		ItemID  *string `json:"item_id"`
		FieldID *string `json:"field_id"`
		Host    *string `json:"host"`
		Seconds *int    `json:"seconds"`
	}
	if !decodeArgs(args, &a, "item_id", "field_id", "host", "seconds") || a.ItemID == nil || a.FieldID == nil || a.Host == nil {
		return ProxyCall{}, false
	}
	c := ProxyCall{ItemID: *a.ItemID, FieldID: *a.FieldID, Host: *a.Host}
	if !envelope.ValidULID(c.ItemID) || !fieldIDRE.MatchString(c.FieldID) || request.ProxyHostProblem(c.Host) != "" {
		return ProxyCall{}, false
	}
	if a.Seconds != nil {
		if *a.Seconds < MinProxySeconds || *a.Seconds > MaxProxySeconds {
			return ProxyCall{}, false
		}
		c.Seconds = *a.Seconds
	}
	return c, true
}

// proxyOutcomeOut is a proxy's outcome as the tool's (or check_status's)
// result: pending with request.TextProxyPending, whatever text came with
// it, or the open proxy.
func (s *Server) proxyOutcomeOut(o *ProxyOutcome, err error) *toolOut {
	switch {
	case err != nil:
		return errorOut(err, s.o.Now())
	case o == nil || (o.Pending == nil) == (o.Open == nil):
		return errorOut(nil, s.o.Now())
	case o.Pending != nil:
		return pendingOut(&request.Outcome{Pending: true, RequestID: o.Pending.RequestID, Waiting: o.Pending.Waiting, Text: request.TextProxyPending})
	}
	return proxyOpenOut(o.Open)
}

// proxyOpenOut is an open proxy as the tool's result: {status: "ok",
// base_url, host, expires_at} (the spec's three, and status as a run's
// answer has it: chosen; not in the spec); expires_at as VAULT-MESSAGING
// §10.1 writes times.
func proxyOpenOut(p *ProxyOpen) *toolOut {
	body, err := json.Marshal(struct {
		Status    string `json:"status"`
		BaseURL   string `json:"base_url"`
		Host      string `json:"host"`
		ExpiresAt string `json:"expires_at"`
	}{"ok", p.BaseURL, p.Host, p.ExpiresAt.UTC().Format("2006-01-02T15:04:05.000Z")})
	if err != nil {
		return errorOut(nil, time.Time{})
	}
	return &toolOut{body: body, logCode: "ok"}
}
