//go:build devstack

package devstack

// A3.9's dev-stack check (AGENT-PLAN §6 A3.9, "Dev stack: opening is
// referred and the approval shows host, header name and length"). Proxies
// live only in the separate-account service, which is not on the dev
// stack's platform yet, so the test is the request client and
// internal/proxy, run in the test process on the paired connector's
// state: item.proxy referred to vaultctl as the member's app, approved,
// and the value it brings sent by a local proxy to a TLS test host. The
// MCP tool and the service around them are not covered here.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/leash"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/proxy"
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
)

// link is the paired connector's vault link, opened in the test
// process as `vettid-agent mcp` opens its own (cmd/vettid-agent
// session.open), without an MCP session.
type link struct {
	reqs   *request.Client
	cancel context.CancelFunc
	done   sync.WaitGroup
	store  *state.Store
}

// openLink opens a's state with its passphrase and connects to the dev
// stack's vault through the stack's relay mapping. The connector's own
// process must not run on the same state meanwhile.
func openLink(ctx context.Context, t *testing.T, s *Stack, a *Agent) *link {
	t.Helper()
	r, err := FetchRelay(ctx, s.Ctl)
	if err != nil {
		t.Fatal(err)
	}
	hc := r.HTTPClient()
	pass, err := os.ReadFile(a.passFile)
	if err != nil {
		t.Fatal(err)
	}
	prot := &pairing.Protectors{NoPrompt: true, Dir: a.Dir, Pass: bytes.TrimRight(pass, "\n")}
	t.Cleanup(prot.Clear)
	store, err := state.Open(a.Dir)
	if err != nil {
		t.Fatal(err)
	}
	resolve := state.Resolver(prot.Resolve)
	raw, err := store.Load(resolve)
	if err != nil {
		store.Close()
		t.Fatalf("the state file cannot be opened: %v", err)
	}
	rec, err := pairing.DecodeRecord(raw)
	clear(raw)
	if err != nil || rec.Phase != pairing.PhasePaired {
		store.Close()
		t.Fatalf("the pairing record: %v (phase %v)", err, rec.Phase)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var dev struct {
		Name    string `json:"name"`
		VaultID string `json:"vault_id"`
	}
	_ = json.Unmarshal(rec.Device, &dev)
	var mgr *access.Manager
	var reqs *request.Client
	grants := leash.New(leash.Options{Saved: rec.Leash, VaultID: dev.VaultID, Name: dev.Name,
		OnAnswer: func(code string, sentWith pairing.Access) { mgr.OnAnswer(code, sentWith) }, Log: logger})
	conn, err := vaultconn.New(vaultconn.Options{
		Store: store, Resolve: resolve, Record: rec, Log: logger, HTTP: hc,
		OnEvent: func(ev vaultconn.Event) {
			mgr.OnEvent(ev)
			reqs.OnEvent(ev)
		},
		NumberStatus: func() uint64 { return mgr.NumberStatus() },
		OnStatus:     func(n uint64, oc string) { mgr.TakeStatus(n, oc) },
		Grants:       grants,
	})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	mgr = access.New(conn, 3600, nil)
	mgr.Suspect()
	grants.SetSuspected(mgr.Suspected)
	grants.SetVaultNamed(mgr.VaultNamed)
	mgr.SetStatusHook(grants.OnStatus)
	if err := grants.Bind(conn); err != nil {
		store.Close()
		t.Fatal(err)
	}
	reqs = request.New(conn, mgr, request.Options{Log: logger, Suspended: grants.Suspended,
		OnForbidden: grants.Relist, OnUnanswered: mgr.Unanswered})
	l := &link{reqs: reqs, store: store}
	lctx, cancel := context.WithCancel(ctx)
	l.cancel = cancel
	l.done.Add(3)
	go func() {
		defer l.done.Done()
		if err := mgr.Start(lctx); err != nil && lctx.Err() == nil {
			t.Logf("access session check at start: %v", err)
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
		t.Fatal(err)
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

// TestProxyA39 is A3.9's dev-stack check: item.proxy is refused for a
// host the item does not bind; for the bound one it is referred even
// under an auto rule, and the approval shows the host, the header name,
// the prefix and the length asked, never the value; once approved, the
// value comes with the binding, and a proxy opened with it sends the
// header to the bound host only, drops the agent's own copy, and redacts
// the value in what comes back; once closed, its copy of the value is
// zeroed.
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
	t.Log("the member binds the item to one host, with its header and prefix (leash.item.set, §10.11)")
	set, _ := json.Marshal(map[string]any{"agent_id": dev, "item_id": item, "ways": []string{"use", "proxy"},
		"proxy": map[string]any{"hosts": []string{proxyHost}, "header": proxyHeader, "prefix": proxyPrefix}})
	if r := m.request(ctx, "leash.item.set", string(set)); r.Error != "" {
		t.Fatalf("leash.item.set: %s", r.Error)
	}

	l := openLink(ctx, t, s, a)
	type late struct {
		res *request.Result
		err *request.Error
	}
	ask := func(host string) (*request.Outcome, error, chan late) {
		ch := make(chan late, 1)
		out, err := l.reqs.Proxy(ctx, request.ProxyRequest{ItemID: item, FieldID: fid, Host: host, Seconds: proxySecs,
			Late: func(_ string, res *request.Result, err *request.Error) { ch <- late{res, err} }})
		return out, err, ch
	}

	t.Log("a host the item does not bind is refused")
	if out, err, _ := ask(proxyOther); err == nil || out != nil && out.Result != nil {
		if out != nil && out.Result != nil {
			out.Result.Wipe()
		}
		t.Fatalf("item.proxy for another host: %+v %v", out, err)
	} else if e, ok := err.(*request.Error); !ok || e.Code != "bad_request" {
		t.Fatalf("item.proxy for another host: %v", err)
	}
	pastCooldown()

	t.Log("the bound host: referred under an auto rule; the approval shows host, header, prefix and length")
	type asked struct {
		out *request.Outcome
		err error
		ch  chan late
	}
	first := make(chan asked, 1)
	go func() {
		out, err, ch := ask(proxyHost)
		first <- asked{out, err, ch}
	}()
	ap := m.waitEvent(ctx, "approval.pending", has("device_id", dev), 2*time.Minute)
	if bytes.Contains(ap.Body, []byte(proxyValue)) {
		t.Fatal("the approval carries the value")
	}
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
		t.Fatalf("approval.pending: %v", err)
	}
	if shown.Type != "agent.request" || shown.Body.Op != request.OpProxy || shown.Body.Host != proxyHost ||
		shown.Body.Seconds != proxySecs || shown.Proxy == nil || shown.Proxy.Host != proxyHost ||
		shown.Proxy.Header != proxyHeader || shown.Proxy.Prefix != proxyPrefix {
		t.Fatalf("approval.pending: %s", ap.Body)
	}
	m.obj(ctx, "approval", "decide", "-id", field(t, ap.Body, "approval_id"), "-approve=true")

	var res *request.Result
	var got asked
	select {
	case got = <-first:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	switch {
	case got.err != nil:
		t.Fatalf("item.proxy: %v", got.err)
	case got.out.Result != nil:
		res = got.out.Result
	case got.out.Pending:
		select {
		case lt := <-got.ch:
			if lt.err != nil {
				t.Fatalf("item.proxy, approved: %v", lt.err)
			}
			res = lt.res
		case <-time.After(6 * time.Minute):
			t.Fatal("item.proxy: no answer 6 minutes after the approval")
		}
	default:
		t.Fatalf("item.proxy: %+v", got.out)
	}
	defer res.Wipe()
	pv := res.Proxy
	if pv == nil || string(pv.Value) != proxyValue || string(pv.Header) != proxyHeader ||
		string(pv.Prefix) != proxyPrefix || pv.Host != proxyHost {
		t.Fatalf("item.proxy's answer: host %q header %q (value and prefix as expected: %v)", pvHost(pv), pvHeader(pv),
			pv != nil && string(pv.Value) == proxyValue && string(pv.Prefix) == proxyPrefix)
	}
	if left := time.Until(pv.ExpiresAt); left <= 0 || left > proxySecs*time.Second+5*time.Minute {
		t.Fatalf("item.proxy's expires_at is %v away", left)
	}

	t.Log("a proxy opened with it: the header reaches the bound host, the agent's copy is dropped, the value is redacted back")
	host := newProxyHost(t)
	value := pv.Value
	p, err := proxy.Open(proxy.Binding{Host: pv.Host, Header: pv.Header, Prefix: pv.Prefix, Value: pv.Value,
		ExpiresAt: pv.ExpiresAt, Seconds: proxySecs}, proxy.DevstackHost(proxy.Options{}, host.roots, host.srv.Listener.Addr().String()))
	if err != nil {
		t.Fatalf("proxy.Open: %v", err)
	}
	defer p.Close()
	rq, _ := http.NewRequestWithContext(ctx, http.MethodGet, p.BaseURL()+"v1/check", nil)
	rq.Header.Set(proxyHeader, "the agent's own copy")
	rs, err := http.DefaultClient.Do(rq)
	if err != nil {
		t.Fatalf("a request through the proxy: %v", err)
	}
	body, _ := io.ReadAll(rs.Body)
	rs.Body.Close()
	host.mu.Lock()
	gotHdr, gotHosts := host.got, host.hosts
	host.mu.Unlock()
	if len(gotHdr) != 1 || len(gotHdr[0]) != 1 || gotHdr[0][0] != proxyPrefix+proxyValue {
		t.Fatalf("the bound host got %d requests; the header as expected: %v", len(gotHdr),
			len(gotHdr) == 1 && len(gotHdr[0]) == 1 && gotHdr[0][0] == proxyPrefix+proxyValue)
	}
	if gotHosts[0] != proxyHost {
		t.Fatalf("the bound host was sent Host %q", gotHosts[0])
	}
	if rs.StatusCode != http.StatusOK || bytes.Contains(body, []byte(proxyValue)) ||
		strings.Contains(strings.Join(rs.Header.Values("X-Echo"), ","), proxyValue) ||
		!bytes.Contains(body, []byte("[REDACTED]")) {
		t.Fatalf("the answer through the proxy: status %d, value hidden in body %v and header %v, body redacted %v",
			rs.StatusCode, !bytes.Contains(body, []byte(proxyValue)),
			!strings.Contains(strings.Join(rs.Header.Values("X-Echo"), ","), proxyValue), bytes.Contains(body, []byte("[REDACTED]")))
	}

	t.Log("closed: no request gets through, and its copy of the value is zeroed")
	p.Close()
	<-p.Done()
	if rs, err := http.Get(p.BaseURL() + "v1/check"); err == nil {
		rs.Body.Close()
		t.Fatalf("a request after the close: status %d", rs.StatusCode)
	}
	if !bytes.Equal(value, make([]byte, len(value))) {
		t.Fatal("the value is not zeroed after the close")
	}
	host.mu.Lock()
	n := len(host.got)
	host.mu.Unlock()
	if n != 1 {
		t.Fatalf("the bound host got %d requests", n)
	}
}

func pvHost(pv *request.ProxyValue) string {
	if pv == nil {
		return ""
	}
	return pv.Host
}

func pvHeader(pv *request.ProxyValue) string {
	if pv == nil {
		return ""
	}
	return string(pv.Header)
}
