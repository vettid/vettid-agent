//go:build devstack

package devstack

// A3.9's dev-stack check (AGENT-PLAN §6 A3.9, "Dev stack: opening is
// referred and the approval shows host, header name and length"). Proxies
// live only in the separate-account service, which is not on the dev
// stack's platform yet, so the test is the request client and
// internal/proxy, run in the test process on the paired connector's
// state: item.proxy referred to vaultctl as the member's app, approved,
// and the value it brings sent by a local proxy to a TLS test host. The
// MCP tool and the service around them are not covered here, nor are the
// checks the connector makes before it opens a proxy, which this test's
// direct proxy.Open skips: the administrator check, the fresh grant list
// and vault.status (hold, owner check due, suspension), the access
// session the request was sent in, the approval's time bound on the
// sleep-counting clock, and the tool call's deadline (AGENT-PLAN §4.9
// "Proxy"; unit tests in cmd/vettid-agent). They come with A5.6, which
// runs the MCP path on the Linux service.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/leash"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/proxy"
	"github.com/vettid/vettid-agent/internal/redact"
	"github.com/vettid/vettid-agent/internal/state"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// TEST-ONLY proxy binding: the item's value, the header and prefix the
// member sets, and the bound host (served by a local TLS test host).
const (
	proxyValue  = "devstack-proxy-value-7Qx"
	proxyHeader = "X-Api-Key"
	proxyPrefix = "Key "
	proxyHost   = "api.proxytest.example"
	proxyOther  = "other.proxytest.example"
	proxySecs   = 600
	// otherValue is the value of a binding made up for another host
	// (TEST-ONLY, never the vault's).
	otherValue = "devstack-other-binding-value"
	// proxyWait is the wait before a referred item.proxy's call answers
	// pending (the link's short client): short, so that the call is seen
	// pending before the member decides. Other calls keep the request
	// client's default wait.
	proxyWait = 10 * time.Second
	// holdBeforeDecision is how long the member waits before deciding,
	// with no value allowed to arrive meanwhile.
	holdBeforeDecision = 45 * time.Second
	// holdBeforeDenial is the same wait, shorter, before the denial.
	holdBeforeDenial = 10 * time.Second
)

// link is the paired connector's vault link, opened in the test
// process as `vettid-agent mcp` opens its own (cmd/vettid-agent
// session.open), without an MCP session.
type link struct {
	// reqs has the request client's default wait; short has proxyWait,
	// for the referred item.proxy calls. Both send on the one connection.
	reqs, short *request.Client
	cancel      context.CancelFunc
	done        sync.WaitGroup
	store       *state.Store
}

// openLink opens a's state with its passphrase and connects to the dev
// stack's vault through the stack's relay mapping. The connector's own
// process must not run on the same state meanwhile.
func openLink(ctx context.Context, t *testing.T, s *Stack, a *Agent) *link {
	t.Helper()
	r, err := FetchRelay(ctx, s.Ctl)
	if err != nil {
		fatal(t, err)
	}
	hc := r.HTTPClient()
	pass, err := os.ReadFile(a.passFile)
	if err != nil {
		fatal(t, err)
	}
	prot := &pairing.Protectors{NoPrompt: true, Dir: a.Dir, Pass: bytes.TrimRight(pass, "\n")}
	t.Cleanup(prot.Clear)
	store, err := state.Open(a.Dir)
	if err != nil {
		fatal(t, err)
	}
	resolve := state.Resolver(prot.Resolve)
	raw, err := store.Load(resolve)
	if err != nil {
		store.Close()
		fatalf(t, "the state file cannot be opened: %v", err)
	}
	rec, err := pairing.DecodeRecord(raw)
	clear(raw)
	if err != nil {
		store.Close()
		fatalf(t, "the pairing record: %v", err)
	}
	if rec.Phase != pairing.PhasePaired {
		store.Close()
		fatalf(t, "the pairing record's phase: %v", rec.Phase)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var dev struct {
		Name    string `json:"name"`
		VaultID string `json:"vault_id"`
	}
	_ = json.Unmarshal(rec.Device, &dev)
	var mgr *access.Manager
	var reqs, short *request.Client
	grants := leash.New(leash.Options{Saved: rec.Leash, VaultID: dev.VaultID, Name: dev.Name,
		OnAnswer: func(code string, sentWith pairing.Access) { mgr.OnAnswer(code, sentWith) }, Log: logger})
	conn, err := vaultconn.New(vaultconn.Options{
		Store: store, Resolve: resolve, Record: rec, Log: logger, HTTP: hc,
		OnEvent: func(ev vaultconn.Event) {
			mgr.OnEvent(ev)
			reqs.OnEvent(ev)
			short.OnEvent(ev)
		},
		NumberStatus: func() uint64 { return mgr.NumberStatus() },
		OnStatus:     func(n uint64, oc string) { mgr.TakeStatus(n, oc) },
		Grants:       grants,
	})
	if err != nil {
		store.Close()
		fatal(t, err)
	}
	mgr = access.New(conn, 3600, nil)
	mgr.Suspect()
	grants.SetSuspected(mgr.Suspected)
	grants.SetVaultNamed(mgr.VaultNamed)
	mgr.SetStatusHook(grants.OnStatus)
	if err := grants.Bind(conn); err != nil {
		store.Close()
		fatal(t, err)
	}
	ro := request.Options{Log: logger, Suspended: grants.Suspended, OnForbidden: grants.Relist, OnUnanswered: mgr.Unanswered}
	reqs = request.New(conn, mgr, ro)
	ro.Wait = proxyWait
	short = request.New(conn, mgr, ro)
	l := &link{reqs: reqs, short: short, store: store}
	lctx, cancel := context.WithCancel(ctx)
	l.cancel = cancel
	l.done.Add(3)
	go func() {
		defer l.done.Done()
		if err := mgr.Start(lctx); err != nil && lctx.Err() == nil {
			logf(t, "access session check at start: %s", errKind(err))
		}
	}()
	go func() { defer l.done.Done(); grants.Run(lctx) }()
	go func() { defer l.done.Done(); _ = conn.Run(lctx) }()
	t.Cleanup(l.close)
	return l
}

func (l *link) close() {
	l.cancel()
	l.done.Wait()
	l.reqs.Close()
	l.short.Close()
	l.store.Close()
}

// proxyHostServer is the bound host: a TLS test server with a leaf for
// proxyHost under a test root of its own. It records the header each
// request brought and answers with it, in its body and in a header of
// its own.
type proxyHostServer struct {
	srv   *httptest.Server
	roots *x509.CertPool
	mu    sync.Mutex
	got   [][]string // the proxyHeader values of each request
	hosts []string
}

func newProxyHost(t *testing.T) *proxyHostServer {
	t.Helper()
	ca := newTestCA(t, proxyHost, true)
	h := &proxyHostServer{roots: x509.NewCertPool()}
	cert, err := x509.ParseCertificate(ca.der)
	if err != nil {
		fatal(t, err)
	}
	h.roots.AddCert(cert)
	h.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vals := r.Header.Values(proxyHeader)
		h.mu.Lock()
		h.got = append(h.got, vals)
		h.hosts = append(h.hosts, r.Host)
		h.mu.Unlock()
		w.Header().Set("X-Echo", strings.Join(vals, ","))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "the host got: "+strings.Join(vals, ",")+"\n")
	}))
	h.srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.leaf}}
	h.srv.StartTLS()
	t.Cleanup(h.srv.Close)
	return h
}

// TestProxyA39 is A3.9's dev-stack check. Under an auto rule that is
// live (item.use answers at once), item.proxy is refused for a host the
// item does not bind; for the bound one it is referred: the call answers
// pending, and nothing more comes in the 45 s before the member decides;
// the approval shows the host, the header name, the prefix and the
// length asked, never the value. Once approved, the value comes with the
// binding, within 30 s of the decision, its expires_at the length asked
// from the decision. A proxy opened with it sends the header
// to the bound host, drops the agent's own copy, and redacts the value in
// the answer's body and headers; a binding for another host pointed at
// the same server is refused for its certificate; once closed, the
// proxy's copy of the value is zeroed. A second request, denied, ends
// denied with no value.
func TestProxyA39(t *testing.T) {
	s := devStack(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	m := newMember(ctx, t, s)
	a, dev := pairAgent(ctx, t, s, m, 3600)

	item := m.putItem(ctx, "secret", "agent-proxy", itemContent("proxy item", proxyValue))
	fid := m.fieldID(ctx, item, "Key")
	m.unlock(ctx)
	m.obj(ctx, "share", "set", "-agent", dev, "-tags", "agent-proxy", "-mode", "auto")
	logln(t, "the member binds the item to one host, with its header and prefix (leash.item.set, §10.11)")
	set, _ := json.Marshal(map[string]any{"agent_id": dev, "item_id": item, "ways": []string{"use", "proxy"},
		"proxy": map[string]any{"hosts": []string{proxyHost}, "header": proxyHeader, "prefix": proxyPrefix}})
	if r := m.request(ctx, "leash.item.set", string(set)); r.Error != "" {
		fatalf(t, "leash.item.set: %s", safeCode(r.Error))
	}

	l := openLink(ctx, t, s, a)
	forms := redact.NewSet([]byte(proxyValue)) // the test constant's forms, not the vault's copy

	logln(t, "the auto rule is live: item.use answers at once, with no approval")
	data := "devstack proxy data"
	out, err := l.reqs.Use(ctx, item, fid, []byte(data))
	if k := outcomeKind(out, err); k != "a result" || out.Result.Use == nil {
		fatalf(t, "item.use under the auto rule: %s", k)
	}
	mac := base64.StdEncoding.EncodeToString(out.Result.Use.Result)
	out.Result.Wipe()
	if mac != hmacOf(proxyValue, data) {
		fatal(t, "item.use: not the HMAC of the item's value")
	}

	type late struct {
		res *request.Result
		err *request.Error
		at  time.Time // when the connector got it
	}
	ask := func(c *request.Client, host string, ch chan late) (*request.Outcome, error) {
		return c.Proxy(ctx, request.ProxyRequest{ItemID: item, FieldID: fid, Host: host, Seconds: proxySecs,
			Late: func(_ string, res *request.Result, err *request.Error) { ch <- late{res, err, time.Now()} }})
	}

	logln(t, "a host the item does not bind is refused")
	out, err = ask(l.reqs, proxyOther, make(chan late, 1))
	if out != nil && out.Result != nil {
		out.Result.Wipe()
	}
	if k := outcomeKind(out, err); k != "error bad_request" {
		fatalf(t, "item.proxy for another host: %s", k)
	}
	pastCooldown()

	logln(t, "the bound host: referred under the auto rule; the approval shows host, header, prefix and length")
	type asked struct {
		out *request.Outcome
		err error
	}
	// askReferred sends a bound-host item.proxy on the short client and
	// returns the approval it raised, once the call has answered pending.
	askReferred := func(lateCh chan late) Event {
		t.Helper()
		first := make(chan asked, 1)
		go func() {
			out, err := ask(l.short, proxyHost, lateCh)
			first <- asked{out, err}
		}()
		ap := m.waitEvent(ctx, "approval.pending", has("device_id", dev), 2*time.Minute)
		if holdsForm(ap.Body, forms) {
			fatal(t, "the approval carries a form of the value")
		}
		var got asked
		select {
		case got = <-first:
		case <-time.After(proxyWait + time.Minute):
			fatalf(t, "item.proxy: the call has not answered %v after the approval was shown", proxyWait+time.Minute)
		}
		if got.out != nil && got.out.Result != nil {
			got.out.Result.Wipe()
		}
		if k := outcomeKind(got.out, got.err); k != "pending" {
			fatalf(t, "item.proxy before the decision: %s, want pending", k)
		}
		return ap
	}
	lateCh := make(chan late, 1)
	ap := askReferred(lateCh)
	var shown struct {
		Type string `json:"type"`
		Body struct {
			Op      string `json:"op"`
			Host    string `json:"host"`
			Seconds int    `json:"seconds"`
		} `json:"body"`
		Proxy *struct {
			Host   string `json:"host"`
			Header string `json:"header"`
			Prefix string `json:"prefix"`
		} `json:"proxy"`
	}
	if err := json.Unmarshal(ap.Body, &shown); err != nil {
		fatalf(t, "approval.pending: %v", err)
	}
	if shown.Type != "agent.request" || shown.Body.Op != request.OpProxy || shown.Body.Host != proxyHost ||
		shown.Body.Seconds != proxySecs || shown.Proxy == nil || shown.Proxy.Host != proxyHost ||
		shown.Proxy.Header != proxyHeader || shown.Proxy.Prefix != proxyPrefix {
		fatalf(t, "approval.pending: type as expected %v, op %v, host %v, seconds %v, proxy shown %v, its host %v, header %v, prefix %v",
			shown.Type == "agent.request", shown.Body.Op == request.OpProxy, shown.Body.Host == proxyHost,
			shown.Body.Seconds == proxySecs, shown.Proxy != nil, shown.Proxy != nil && shown.Proxy.Host == proxyHost,
			shown.Proxy != nil && shown.Proxy.Header == proxyHeader, shown.Proxy != nil && shown.Proxy.Prefix == proxyPrefix)
	}

	logf(t, "the call answered pending, with no value; nothing more comes in the %v before the member decides", holdBeforeDecision)
	select {
	case lt := <-lateCh:
		lt.res.Wipe()
		fatal(t, "item.proxy: an outcome came before the decision")
	case <-time.After(holdBeforeDecision):
	}
	decided := time.Now()
	m.obj(ctx, "approval", "decide", "-id", field(t, ap.Body, "approval_id"), "-approve=true")

	var res *request.Result
	var received time.Time
	select {
	case lt := <-lateCh:
		if lt.err != nil {
			lt.res.Wipe()
			fatalf(t, "item.proxy, approved: error %s", safeCode(lt.err.Code))
		}
		res, received = lt.res, lt.at
	case <-time.After(6 * time.Minute):
		fatal(t, "item.proxy: no answer 6 minutes after the approval")
	}
	defer res.Wipe()
	if res == nil || res.Proxy == nil {
		fatal(t, "item.proxy's answer carries no proxy value")
	}
	pv := res.Proxy
	if pv.Host != proxyHost || string(pv.Header) != proxyHeader || string(pv.Prefix) != proxyPrefix ||
		string(pv.Value) != proxyValue {
		fatalf(t, "item.proxy's answer as expected: host %v, header %v, prefix %v, value %v", pv.Host == proxyHost,
			string(pv.Header) == proxyHeader, string(pv.Prefix) == proxyPrefix, string(pv.Value) == proxyValue)
	}
	// The access session lasts an hour, so the proxy lasts the seconds
	// asked from the decision (VAULT-MESSAGING §10.11), within the
	// stack's and this machine's clock difference: the answer must come
	// within the slack after the decision, and the request was made at
	// least holdBeforeDecision before it, so an expiry counted from the
	// request falls below the window. That margin is at least
	// holdBeforeDecision less the slack, 15 s, and about 25 s typically
	// (the pending answer's wait comes before the hold): the check tells
	// the two apart only while the clocks differ by less than that.
	const slack = 30 * time.Second
	if d := received.Sub(decided); d < 0 || d > slack {
		fatalf(t, "item.proxy's answer came %v after the decision, want between 0 and %v", d.Round(time.Second), slack)
	}
	if lo, hi := decided.Add(proxySecs*time.Second-slack), received.Add(proxySecs*time.Second+slack); pv.ExpiresAt.Before(lo) || pv.ExpiresAt.After(hi) {
		fatalf(t, "item.proxy's expires_at is %v after the decision, want %v (±%v)",
			pv.ExpiresAt.Sub(decided).Round(time.Second), proxySecs*time.Second, slack)
	}

	logln(t, "a proxy opened with it: the header reaches the bound host, the agent's copy is dropped, the value is redacted back")
	host := newProxyHost(t)
	addr := host.srv.Listener.Addr().String()
	value := pv.Value
	p, err := proxy.Open(proxy.Binding{Host: pv.Host, Header: pv.Header, Prefix: pv.Prefix, Value: pv.Value,
		ExpiresAt: pv.ExpiresAt, Seconds: proxySecs}, proxy.DevstackHost(proxy.Options{}, host.roots, addr))
	if err != nil {
		fatalf(t, "proxy.Open: %v", err)
	}
	defer p.Close()
	status, body := proxyGet(ctx, t, p.BaseURL(), func(h http.Header) {
		h.Set(proxyHeader, "the agent's own copy")
	})
	if gotHdr, gotHosts := host.seen(); len(gotHdr) != 1 || len(gotHdr[0]) != 1 || gotHdr[0][0] != proxyPrefix+proxyValue || gotHosts[0] != proxyHost {
		fatalf(t, "the bound host got %d requests; the header as expected: %v; Host as expected: %v", len(gotHdr),
			len(gotHdr) == 1 && len(gotHdr[0]) == 1 && gotHdr[0][0] == proxyPrefix+proxyValue,
			len(gotHosts) == 1 && gotHosts[0] == proxyHost)
	}
	if status.code != http.StatusOK {
		fatalf(t, "the answer through the proxy: status %d", status.code)
	}
	if want := "the host got: [REDACTED]\n"; string(body) != want {
		fatalf(t, "the answer's body: %d bytes, not %q; holds a form of the value: %v", len(body), want, holdsForm(body, forms))
	}
	if e := status.header.Values("X-Echo"); len(e) != 1 || e[0] != "[REDACTED]" {
		fatalf(t, "the answer's X-Echo: %d values, the one [REDACTED]: %v", len(e), len(e) == 1 && e[0] == "[REDACTED]")
	}
	i := 0
	for name, vals := range status.header {
		for _, v := range vals {
			if holdsForm([]byte(name+": "+v), forms) || forms.ContainsFold([]byte(name)) {
				fatalf(t, "the answer's header field %d (a name of %d bytes) holds a form of the value", i, len(name))
			}
			i++
		}
	}

	logln(t, "a binding for another host, dialled to the same server, is refused: the certificate is not valid for it")
	other, err := proxy.Open(proxy.Binding{Host: proxyOther, Header: []byte(proxyHeader), Value: []byte(otherValue),
		ExpiresAt: time.Now().Add(5 * time.Minute), Seconds: 300}, proxy.DevstackHost(proxy.Options{}, host.roots, addr))
	if err != nil {
		fatalf(t, "proxy.Open (another host): %v", err)
	}
	status, body = proxyGet(ctx, t, other.BaseURL(), nil)
	other.Close()
	if want := `{"code":"certificate_invalid"}`; status.code != http.StatusBadGateway || string(body) != want {
		fatalf(t, "another host's binding: status %d, body of %d bytes, the expected one: %v", status.code, len(body), string(body) == want)
	}
	if gotHdr, _ := host.seen(); len(gotHdr) != 1 {
		fatalf(t, "the server got %d requests, want still 1", len(gotHdr))
	}

	logln(t, "closed: no request gets through, and its copy of the value is zeroed")
	p.Close()
	<-p.Done()
	if rs, err := http.Get(p.BaseURL() + "v1/check"); err == nil {
		rs.Body.Close()
		fatalf(t, "a request after the close: status %d", rs.StatusCode)
	}
	if !bytes.Equal(value, make([]byte, len(value))) {
		fatal(t, "the value is not zeroed after the close")
	}
	if gotHdr, _ := host.seen(); len(gotHdr) != 1 {
		fatalf(t, "the bound host got %d requests", len(gotHdr))
	}

	logln(t, "denied: a second item.proxy for the bound host, pending, then denied, ends denied with no value")
	pastCooldown()
	deniedCh := make(chan late, 1)
	ap = askReferred(deniedCh)
	select {
	case lt := <-deniedCh:
		lt.res.Wipe()
		fatal(t, "item.proxy: an outcome came before the denial")
	case <-time.After(holdBeforeDenial):
	}
	denyAt := time.Now()
	m.obj(ctx, "approval", "decide", "-id", field(t, ap.Body, "approval_id"), "-approve=false")
	select {
	case lt := <-deniedCh:
		if lt.at.Before(denyAt) {
			lt.res.Wipe()
			fatal(t, "item.proxy: an outcome came before the denial")
		}
		gotValue := lt.res != nil
		lt.res.Wipe()
		if gotValue || lt.err == nil || lt.err.Code != request.ErrDenied.Code {
			code := ""
			if lt.err != nil {
				code = lt.err.Code
			}
			fatalf(t, "item.proxy, denied: a value %v, error %q", gotValue, safeCode(code))
		}
	case <-time.After(6 * time.Minute):
		fatal(t, "item.proxy: no outcome 6 minutes after the denial")
	}
}

// seen returns the header values and Host of each request the host got.
func (h *proxyHostServer) seen() ([][]string, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.got), slices.Clone(h.hosts)
}

type answer struct {
	code   int
	header http.Header
}

// proxyGet sends GET base+"v1/check" through a proxy and reads the whole
// answer. A failure says only the kind of error: the proxy's URL holds
// its token.
func proxyGet(ctx context.Context, t *testing.T, base string, set func(http.Header)) (answer, []byte) {
	t.Helper()
	rq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"v1/check", nil)
	if err != nil {
		fatalf(t, "the request: %s", errKind(err))
	}
	if set != nil {
		set(rq.Header)
	}
	rs, err := http.DefaultClient.Do(rq)
	if err != nil {
		fatalf(t, "a request through the proxy: %s", errKind(err))
	}
	defer rs.Body.Close()
	body, err := io.ReadAll(rs.Body)
	if err != nil {
		fatalf(t, "reading the answer: %s", errKind(err))
	}
	return answer{rs.StatusCode, rs.Header}, body
}

// errKind describes err without its text: a *url.Error's text holds the
// URL, and with it the proxy's token.
func errKind(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Sprintf("%s: %T", ue.Op, ue.Err)
	}
	return fmt.Sprintf("%T", err)
}

// outcomeKind describes what a request client call gave, without values.
func outcomeKind(out *request.Outcome, err error) string {
	var re *request.Error
	switch {
	case errors.As(err, &re):
		return "error " + safeCode(re.Code)
	case err != nil:
		return fmt.Sprintf("error %T", err)
	case out == nil:
		return "no outcome"
	case out.Result != nil:
		return "a result"
	case out.Pending:
		return "pending"
	}
	return "an empty outcome"
}

// knownCodes are the error codes this test may print as they are: the
// request client's own and the vault's.
var knownCodes = map[string]bool{}

func init() {
	for _, e := range []*request.Error{request.ErrDenied, request.ErrForbidden, request.ErrSuspended,
		request.ErrTimeout, request.ErrExpired, request.ErrOwnerCheck, request.ErrUnreachable,
		request.ErrClockWrong, request.ErrSession, request.ErrNotFound, request.ErrLimit, request.ErrTooMany,
		request.ErrProtocol, request.ErrStopped, request.ErrRefused, request.ErrSuperseded, request.ErrWithheld,
		request.ErrProxyNotOpened, request.ErrProxyHandedOn} {
		knownCodes[e.Code] = true
	}
	for _, c := range []string{"error", "bad_request", "unauthorized", "not_found", "conflict", "rate_limited",
		"internal_error", "unavailable", "locked", "held", "timeout", "access_requested", "access_denied",
		"access_error", "way_not_allowed", "credential_locked", "vault_too_old"} {
		knownCodes[c] = true
	}
}

// safeCode returns an error code for a failure message if it is a known
// one, and otherwise only its length: the client keeps an unknown code's
// letters, digits and _.- as they came, up to 64 of them, so it could
// carry part of a value.
func safeCode(c string) string {
	if knownCodes[c] {
		return c
	}
	return fmt.Sprintf("(an unknown code of %d bytes)", len(c))
}

// holdsForm reports whether b holds any of forms, matched as the proxy's
// redaction matches them (a percent escape's hex digits in either case).
func holdsForm(b []byte, forms redact.Set) bool {
	_, found := forms.Redact(b)
	return found
}
