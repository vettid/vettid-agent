package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
	"github.com/vettid/vettid-agent/internal/proxy"
	"github.com/vettid/vettid-agent/internal/state"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// fixedProxyEnv is env with a live access session that never changes,
// no hold and no suspension: in it only the MCP session's end closes a
// proxy.
func fixedProxyEnv(env proxyEnv) proxyEnv {
	env.Access = func() pairing.Access { return pairing.Access{State: pairing.AccessActive, SessionID: "fixed"} }
	env.Held = func() bool { return false }
	env.Suspended = func() bool { return false }
	env.WhenSuspended = func() <-chan struct{} { return nil }
	return env
}

// injectOpen puts an open (fake) proxy into tp, as an approval in the
// access session session would.
func injectOpen(tp *toolProxies, session string) *pxOpened {
	p := &pxOpened{url: "http://127.0.0.1:1/x/", b: proxy.Binding{Value: []byte("v")}, done: make(chan struct{})}
	a := &proxyAsk{settled: true, place: true, open: &mcp.ProxyOpen{BaseURL: p.url}}
	tp.mu.Lock()
	defer tp.mu.Unlock()
	tp.places++
	h := &heldProxy{p: p, session: session, ask: a}
	tp.byURL[p.url] = h
	tp.wg.Add(1)
	go tp.untilClosed(p.url, h)
	return p
}

// TestServeShutsProxies: the service's MCP session lists the proxy tools
// once the host gives it proxies, and its proxies close when the session
// ends: the stub leaving, the member found an administrator
// (memberFoundAdmin), and the service stopping.
func TestServeShutsProxies(t *testing.T) {
	for _, c := range []struct {
		name string
		end  func(th *testHost, fc *fakeClient, cancel context.CancelFunc)
	}{
		{"stub left", func(_ *testHost, fc *fakeClient, _ context.CancelFunc) { fc.Close() }},
		{"member found an administrator", func(th *testHost, _ *fakeClient, _ context.CancelFunc) { th.h.memberFoundAdmin() }},
		{"service stopped", func(_ *testHost, _ *fakeClient, cancel context.CancelFunc) { cancel() }},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := newVault(t)
			dir := pairedDir(t, v)
			withTestMCP(t, v, nil)
			pairOptions = nil
			var mu sync.Mutex
			var made []*toolProxies
			h := &serviceHost{Dir: dir, IdleStop: time.Minute, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
				Protectors: serviceProtectors(dir),
				resolve:    func(string) state.Protector { return cmdTestProtector{} },
				ToolProxies: func(env proxyEnv, reqs *request.Client, log *slog.Logger) *toolProxies {
					tp := newToolProxies(fixedProxyEnv(env), reqs, log)
					mu.Lock()
					made = append(made, tp)
					mu.Unlock()
					return tp
				}}
			th := &testHost{h: h, clients: make(chan *hostConn), done: make(chan error, 1)}
			ctx, cancel := context.WithCancel(context.Background())
			th.cancel = cancel
			go func() {
				th.done <- h.Serve(ctx, func(ctx context.Context) (*hostConn, error) {
					select {
					case c := <-th.clients:
						return c, nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				})
			}()
			t.Cleanup(func() { cancel(); <-th.done })
			fc := th.connect(t, channel.OpMCP)
			fc.waitAnswer(t)
			_ = fc.SetDeadline(time.Now().Add(20 * time.Second))
			go func() { _, _ = io.WriteString(fc, msgInit+"\n"+msgList+"\n") }()
			if names := toolNames(t, fc); !slices.Contains(names, mcp.ToolOpenProxy) || !slices.Contains(names, mcp.ToolCloseProxy) {
				t.Fatalf("tools %v", names)
			}
			go func() { _, _ = io.Copy(io.Discard, fc) }()
			mu.Lock()
			if len(made) != 1 {
				mu.Unlock()
				t.Fatalf("%d holders made", len(made))
			}
			tp := made[0]
			mu.Unlock()
			p := injectOpen(tp, "fixed")
			time.Sleep(20 * time.Millisecond)
			if p.isClosed() {
				t.Fatal("closed before the session ended")
			}
			c.end(th, fc, cancel)
			pxWaitFor(t, "the proxy to close", p.isClosed)
			pxWaitFor(t, "the holder to be shut", func() bool { tp.mu.Lock(); defer tp.mu.Unlock(); return tp.closed })
		})
	}
}

// proxyHost is a service host on v whose MCP sessions get real proxies
// on the real link (mod, if set, changes each as it is made), with an
// MCP session started: made gives the holders made so far.
type proxyHost struct {
	th   *testHost
	mu   sync.Mutex
	made []*toolProxies
}

func startProxyHost(t *testing.T, v *pairtest.Vault, statusEvery time.Duration, mod func(*toolProxies)) *proxyHost {
	t.Helper()
	dir := pairedDir(t, v)
	withTestMCP(t, v, nil)
	if statusEvery != 0 {
		base := mcpOptions
		mcpOptions = func(o *vaultconn.Options) { base(o); o.StatusEvery = statusEvery }
	}
	pairOptions = nil
	ph := &proxyHost{}
	h := &serviceHost{Dir: dir, IdleStop: time.Minute, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Protectors: serviceProtectors(dir),
		resolve:    func(string) state.Protector { return cmdTestProtector{} },
		ToolProxies: func(env proxyEnv, reqs *request.Client, log *slog.Logger) *toolProxies {
			tp := newToolProxies(env, reqs, log)
			if mod != nil {
				mod(tp)
			}
			ph.mu.Lock()
			ph.made = append(ph.made, tp)
			ph.mu.Unlock()
			return tp
		}}
	th := &testHost{h: h, clients: make(chan *hostConn), done: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	th.cancel = cancel
	go func() {
		th.done <- h.Serve(ctx, func(ctx context.Context) (*hostConn, error) {
			select {
			case c := <-th.clients:
				return c, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
	}()
	t.Cleanup(func() { cancel(); <-th.done })
	ph.th = th
	ph.connect(t)
	return ph
}

// connect starts an MCP session and returns its holder once made.
func (ph *proxyHost) connect(t *testing.T) (*fakeClient, *toolProxies) {
	t.Helper()
	ph.mu.Lock()
	n := len(ph.made)
	ph.mu.Unlock()
	fc := ph.th.connect(t, channel.OpMCP)
	fc.waitAnswer(t)
	_ = fc.SetDeadline(time.Now().Add(20 * time.Second))
	go func() { _, _ = io.WriteString(fc, msgInit+"\n"+msgList+"\n") }()
	_ = toolNames(t, fc)
	go func() { _, _ = io.Copy(io.Discard, fc) }()
	ph.mu.Lock()
	defer ph.mu.Unlock()
	if len(ph.made) != n+1 {
		t.Fatalf("%d holders made, want %d", len(ph.made), n+1)
	}
	return fc, ph.made[n]
}

func (ph *proxyHost) last() *toolProxies {
	ph.mu.Lock()
	defer ph.mu.Unlock()
	return ph.made[len(ph.made)-1]
}

// liveSession waits for the link to know an active access session and
// returns its id.
func liveSession(t *testing.T, tp *toolProxies) string {
	t.Helper()
	var id string
	pxWaitFor(t, "an active access session", func() bool {
		a := tp.env.Access()
		id = a.SessionID
		return a.State == pairing.AccessActive && id != ""
	})
	return id
}

func countStatus(v *pairtest.Vault) int {
	n := 0
	for _, typ := range v.Received() {
		if typ == "vault.status" {
			n++
		}
	}
	return n
}

// TestProxyLinkWiring: the link reaches the MCP session's proxies, each
// way closing an open one: a vault event ending the access session; the
// vault's own vault.status showing the daily check due; a vault.status
// the proxies asked for (CheckStatus, through the access manager's status
// hook) showing the vault held; an owner_check_required answer to a
// request.
func TestProxyLinkWiring(t *testing.T) {
	t.Run("event ends the session", func(t *testing.T) {
		v := newVault(t)
		ph := startProxyHost(t, v, 0, nil)
		tp := ph.last()
		p := injectOpen(tp, liveSession(t, tp))
		if _, err := v.SendEvent("device.session.ended", []byte(`{"reason":"expired"}`)); err != nil {
			t.Fatal(err)
		}
		pxWaitFor(t, "the proxy to close", p.isClosed)
	})
	t.Run("vault's own status due", func(t *testing.T) {
		v := newVault(t)
		ph := startProxyHost(t, v, 30*time.Millisecond, nil)
		tp := ph.last()
		p := injectOpen(tp, liveSession(t, tp))
		v.SetOwnerCheck("due")
		pxWaitFor(t, "the proxy to close", p.isClosed)
	})
	t.Run("asked status held", func(t *testing.T) {
		v := newVault(t)
		ph := startProxyHost(t, v, 0, nil)
		tp := ph.last()
		p := injectOpen(tp, liveSession(t, tp))
		v.SetOwnerCheck("held")
		tp.env.CheckStatus()
		pxWaitFor(t, "the proxy to close", p.isClosed)
		if !tp.env.Held() {
			t.Error("the link does not report the hold")
		}
	})
	t.Run("owner_check_required answer", func(t *testing.T) {
		v := newVault(t)
		v.OnRequest = func(id, typ string, _ []byte) {
			if typ == "agent.request" {
				_, _ = v.SendResponse(id, typ, nil, "owner_check_required")
			}
		}
		ph := startProxyHost(t, v, 0, nil)
		tp := ph.last()
		p := injectOpen(tp, liveSession(t, tp))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"})
		if !errors.Is(err, request.ErrOwnerCheck) {
			t.Errorf("open_proxy: %v; received %v", err, v.Received())
		}
		pxWaitFor(t, "the proxy to close", p.isClosed)
		if !tp.env.Held() {
			t.Error("the link does not report the hold")
		}
	})
}

// TestProxyLinkNextSession: the proxies of an MCP session served on a
// link that was kept (its runs keep something) start with the owner
// check state the link last saw, and become the link's: held or due,
// they open nothing until a vault.status shows neither.
func TestProxyLinkNextSession(t *testing.T) {
	for _, c := range []struct {
		seen string // "": no vault.status yet
		due  bool
	}{{"", false}, {"ok", false}, {"due", true}, {"held", true}} {
		t.Run("seen "+c.seen, func(t *testing.T) {
			l := &sessionLink{s: session{Proxies: func(env proxyEnv, _ *request.Client, log *slog.Logger) *toolProxies {
				return newToolProxies(env, &pxAsker{answer: pxPendingAnswer}, log)
			}}}
			if c.seen != "" {
				l.proxyStatus(c.seen)
			}
			px := l.startProxies(slog.New(slog.NewTextHandler(io.Discard, nil)))
			if l.proxies.Load() != px {
				t.Error("not the link's")
			}
			px.mu.Lock()
			due := px.due
			px.mu.Unlock()
			if due != c.due {
				t.Errorf("due %v, want %v", due, c.due)
			}
			px.Shut()
		})
	}
}

// TestProxyLinkWatchEveryMinute: while a proxy is open, the watch sends
// vault.status at each tick through the real access manager, not at
// most once per HoldRecheck (here ticks of 20 ms).
func TestProxyLinkWatchEveryMinute(t *testing.T) {
	v := newVault(t)
	ph := startProxyHost(t, v, 0, func(tp *toolProxies) { tp.every = 20 * time.Millisecond })
	tp := ph.last()
	injectOpen(tp, liveSession(t, tp))
	start := countStatus(v)
	tp.mu.Lock()
	tp.startWatchLocked()
	tp.mu.Unlock()
	pxWaitFor(t, "four vault.status from the watch", func() bool { return countStatus(v) >= start+4 })
}
