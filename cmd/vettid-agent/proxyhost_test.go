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

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
	"github.com/vettid/vettid-agent/internal/proxy"
	"github.com/vettid/vettid-agent/internal/state"
	"github.com/vettid/vettid-agent/internal/vaultconn"
	"github.com/vettid/vettid-vault/vms/envelope"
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
// access session session would, admitted now.
func injectOpen(tp *toolProxies, session string) *pxOpened {
	p := &pxOpened{url: "http://127.0.0.1:1/x/", b: proxy.Binding{Value: []byte("v")}, done: make(chan struct{})}
	a := &proxyAsk{settled: true, place: true, open: &mcp.ProxyOpen{BaseURL: p.url}, susp: tp.env.WhenSuspended(),
		holds: tp.env.HoldCount(), doubts: tp.env.DoubtCount(), seq: tp.env.GrantSeq()}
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
					env.AdminAtAdmission = true // as the Windows service's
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
			env.AdminAtAdmission = true // as the Windows service's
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

// missedOutOfOrder sends the set that resumed the agent, then the one
// that suspended it (numbered below), and waits for the grants to count
// the suspension they never saw.
func missedOutOfOrder(t *testing.T, v *pairtest.Vault, ph *proxyHost) {
	t.Helper()
	g := ph.link(t).grants
	n := g.MissedSuspension()
	for _, b := range []string{`{"grants":[],"suspended":false,"grant_seq":50}`, `{"grants":[],"suspended":true,"grant_seq":49}`} {
		if _, err := v.SendEvent("leash.grant.updated", []byte(b)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond) // in this order
	}
	pxWaitFor(t, "the missed suspension to be counted", func() bool { return g.MissedSuspension() != n })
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
		v.SetOnRequest(func(id, typ string, _ []byte) {
			if typ == "agent.request" {
				_, _ = v.SendResponse(id, typ, nil, "owner_check_required")
			}
		})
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
				env.AdminAtAdmission = true // as the Windows service's
				return newToolProxies(env, &pxAsker{answer: pxPendingAnswer}, log)
			}}}
			if c.seen != "" {
				l.proxyStatus(c.seen)
			}
			px := l.startProxies(slog.New(slog.NewTextHandler(io.Discard, nil)))
			l.pxMu.Lock()
			mine := l.proxies == px
			l.pxMu.Unlock()
			if !mine {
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

// link is the host's vault link (the MCP session's).
func (ph *proxyHost) link(t *testing.T) *sessionLink {
	t.Helper()
	ph.th.h.mu.Lock()
	defer ph.th.h.mu.Unlock()
	if ph.th.h.link == nil {
		t.Fatal("no link")
	}
	return ph.th.h.link.l
}

// TestProxyLinkMore: more ways the real link reaches the proxies. A
// leash.grant.list answered owner_check_required (the grants' answer
// hook) and a request answered session_required each close an open
// proxy. A suspension the grants learn from their own list closes it
// through WhenSuspended (the watch), with no event; once suspended, a
// check (as on any event) closes one through Suspended.
func TestProxyLinkMore(t *testing.T) {
	t.Run("grant list owner_check_required", func(t *testing.T) {
		v := newVault(t)
		ph := startProxyHost(t, v, 0, nil)
		tp := ph.last()
		p := injectOpen(tp, liveSession(t, tp))
		v.SetGrantListError("owner_check_required")
		ph.link(t).grants.Relist()
		pxWaitFor(t, "the proxy to close", p.isClosed)
	})
	t.Run("session_required answer", func(t *testing.T) {
		v := newVault(t)
		v.SetOnRequest(func(id, typ string, _ []byte) {
			if typ == "agent.request" {
				_, _ = v.SendResponse(id, typ, nil, "session_required")
			}
		})
		ph := startProxyHost(t, v, 0, nil)
		tp := ph.last()
		p := injectOpen(tp, liveSession(t, tp))
		// The request client asks again for a session after the answer;
		// the call is left to its context.
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"})
		}()
		pxWaitFor(t, "the proxy to close", p.isClosed)
		cancel()
		<-done
	})
	t.Run("suspended by the grants' own list (watch)", func(t *testing.T) {
		v := newVault(t)
		ph := startProxyHost(t, v, 0, nil)
		tp := ph.last()
		p := injectOpen(tp, liveSession(t, tp))
		tp.mu.Lock()
		tp.startWatchLocked()
		tp.mu.Unlock()
		v.SetSuspended(true)
		ph.link(t).grants.Relist()
		pxWaitFor(t, "the proxy to close", p.isClosed)
	})
	t.Run("a suspension missed closes at the next event", func(t *testing.T) {
		v := newVault(t)
		ph := startProxyHost(t, v, 0, nil)
		tp := ph.last()
		p := injectOpen(tp, liveSession(t, tp))
		missedOutOfOrder(t, v, ph)
		pxWaitFor(t, "the proxy to close", p.isClosed)
	})
	t.Run("an older vault.status held after a newer ok", func(t *testing.T) {
		// The link's own vault.status, numbered before the access
		// manager's, is answered held after the manager's ok: the held
		// flag stays as the newer said, but the hold is counted and the
		// proxy closes.
		v := newVault(t)
		ph := startProxyHost(t, v, 0, nil)
		tp := ph.last()
		l := ph.link(t)
		older := l.mgr.NumberStatus()
		l.mgr.TakeStatus(l.mgr.NumberStatus(), "ok")
		p := injectOpen(tp, liveSession(t, tp))
		l.mgr.TakeStatus(older, "held")
		pxWaitFor(t, "the proxy to close", p.isClosed)
		if l.mgr.Held() {
			t.Error("the older held set the flag")
		}
	})
	t.Run("the link's own vault.status is ordered with the manager's", func(t *testing.T) {
		// The link's periodic vault.status is held unanswered; the
		// manager's, sent after it, is answered ok first; the link's then
		// answers held. Numbered before its send, the link's is the older:
		// the hold is counted, the flag stays as the newer said.
		v := newVault(t)
		ph := startProxyHost(t, v, 2*time.Second, nil)
		tp := ph.last()
		liveSession(t, tp)
		l := ph.link(t)
		v.HoldStatus(true)
		pxWaitFor(t, "the link's own vault.status", func() bool { return v.HeldStatus() == 1 })
		h := l.mgr.HoldCount()
		got := make(chan string, 1)
		go func() { st, _ := l.mgr.StatusNow(context.Background()); got <- st }()
		pxWaitFor(t, "the manager's vault.status", func() bool { return v.HeldStatus() == 2 })
		v.HoldStatus(false)
		if err := v.ReleaseStatus(1, "ok"); err != nil {
			t.Fatal(err)
		}
		if st := <-got; st != "ok" {
			t.Fatalf("StatusNow: %q", st)
		}
		if err := v.ReleaseStatus(0, "held"); err != nil {
			t.Fatal(err)
		}
		pxWaitFor(t, "the older held to be counted", func() bool { return l.mgr.HoldCount() == h+1 })
		if l.mgr.Held() {
			t.Error("the older held set the flag")
		}
	})
	t.Run("the access manager's own hold", func(t *testing.T) {
		// Its device.session.request is answered owner_check_required:
		// the proxies are checked at once (nothing else would check them
		// before the watch's tick).
		v := newVault(t)
		v.SetOnRequest(func(id, typ string, _ []byte) {
			if typ == "device.session.request" {
				_, _ = v.SendResponse(id, typ, nil, "owner_check_required")
			}
		})
		ph := startProxyHost(t, v, 0, nil)
		tp := ph.last()
		liveSession(t, tp)
		if _, err := v.SendEvent("device.session.ended", []byte(`{"reason":"expired"}`)); err != nil {
			t.Fatal(err)
		}
		l := ph.link(t)
		pxWaitFor(t, "the session to end", func() bool { return tp.env.Access().State != pairing.AccessActive })
		time.Sleep(50 * time.Millisecond) // the event's own check has run
		p := injectOpen(tp, "s-old")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := l.mgr.Ensure(ctx); !errors.Is(err, access.ErrOwnerCheck) {
			t.Fatalf("Ensure: %v", err)
		}
		pxWaitFor(t, "the proxy to close", p.isClosed)
	})
	t.Run("suspended, then a check", func(t *testing.T) {
		v := newVault(t)
		ph := startProxyHost(t, v, 0, nil)
		tp := ph.last()
		p := injectOpen(tp, liveSession(t, tp))
		v.SetSuspended(true)
		l := ph.link(t)
		l.grants.Relist()
		pxWaitFor(t, "the grants to see the suspension", l.grants.Suspended)
		time.Sleep(20 * time.Millisecond)
		if p.isClosed() {
			t.Fatal("closed before any check")
		}
		tp.Check()
		pxWaitFor(t, "the proxy to close", p.isClosed)
	})
}

// TestProxyLinkRefusalLimit: refusals while the vault is held ask
// vault.status at most once a minute (AGENT-PLAN §4.4), through the real
// access manager.
func TestProxyLinkRefusalLimit(t *testing.T) {
	v := newVault(t)
	ph := startProxyHost(t, v, 0, nil)
	tp := ph.last()
	liveSession(t, tp)
	time.Sleep(50 * time.Millisecond) // the link's own statuses at start
	start := countStatus(v)
	v.SetOwnerCheck("held")
	tp.OnStatus("held")
	for range 5 {
		if _, err := tp.Open(context.Background(), mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"}); !errors.Is(err, request.ErrOwnerCheck) {
			t.Fatalf("open_proxy: %v", err)
		}
	}
	pxWaitFor(t, "one vault.status", func() bool { return countStatus(v) == start+1 })
	// Its answer has come: a vault.status without the limit would be
	// sent again now.
	time.Sleep(200 * time.Millisecond)
	for range 5 {
		if _, err := tp.Open(context.Background(), mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"}); !errors.Is(err, request.ErrOwnerCheck) {
			t.Fatalf("open_proxy after the status: %v", err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if n := countStatus(v); n != start+1 {
		t.Errorf("%d vault.status for 10 refusals within a minute, want 1", n-start)
	}
}

// TestProxyLinkVoids: on the real link, a call admitted before a change
// opens nothing when its approval comes after the change has ended: a
// vault.status held the access manager saw (HoldCount), a refusal that
// found the vault held (NoteHold), the access session becoming unknown
// (DoubtCount). The approval's value is the test vault's answer to the
// request, held for approval meanwhile.
func TestProxyLinkVoids(t *testing.T) {
	for _, c := range []struct {
		name string
		// before, if set, runs before the call is admitted.
		before func(t *testing.T, v *pairtest.Vault, ph *proxyHost)
		change func(t *testing.T, v *pairtest.Vault, ph *proxyHost, tp *toolProxies)
		want   *request.Error
	}{
		{"a status held, then ok", nil, func(t *testing.T, v *pairtest.Vault, _ *proxyHost, tp *toolProxies) {
			n := tp.env.HoldCount()
			v.SetOwnerCheck("held")
			tp.env.CheckStatus()
			pxWaitFor(t, "the hold to be counted", func() bool { return tp.env.HoldCount() != n })
			v.SetOwnerCheck("ok")
			pxWaitFor(t, "the hold to end", func() bool { tp.env.CheckStatus(); time.Sleep(5 * time.Millisecond); return !tp.env.Held() })
		}, request.ErrOwnerCheck},
		{"a refusal found a hold, then ok", nil, func(t *testing.T, _ *pairtest.Vault, _ *proxyHost, tp *toolProxies) {
			tp.OnStatus("held") // the holder's own: the access manager has not counted it
			if _, err := tp.Open(context.Background(), mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"}); !errors.Is(err, request.ErrOwnerCheck) {
				t.Fatalf("refusal: %v", err)
			}
			tp.OnStatus("ok")
		}, request.ErrOwnerCheck},
		{"a resume", nil, func(t *testing.T, _ *pairtest.Vault, ph *proxyHost, _ *toolProxies) {
			if !ph.th.h.Resumed() {
				t.Fatal("no session told")
			}
		}, request.ErrProxyNotOpened},
		// The vault is held, and the connector has not been told: the
		// vault.status asked before opening finds it.
		{"a hold not told", nil, func(_ *testing.T, v *pairtest.Vault, _ *proxyHost, _ *toolProxies) {
			v.SetOwnerCheck("held")
		}, request.ErrOwnerCheck},
		// The agent is suspended and the connector has not been told: the
		// fresh leash.grant.list asked before opening finds it, whatever
		// comes of the suspended set itself (here: never sent).
		{"a suspension not told", nil, func(_ *testing.T, v *pairtest.Vault, _ *proxyHost, _ *toolProxies) {
			v.SetSuspended(true)
		}, request.ErrSuspended},
		// The agent was suspended and resumed, and the two sets came out
		// of order: the suspension was never seen in force.
		{"a suspension missed", nil, func(t *testing.T, v *pairtest.Vault, ph *proxyHost, _ *toolProxies) {
			missedOutOfOrder(t, v, ph)
		}, request.ErrSuspended},
		// The same late set, but the call was admitted after the set that
		// resumed the agent: it is not voided.
		{"a suspension missed before the admission", func(t *testing.T, v *pairtest.Vault, ph *proxyHost) {
			v.SetGrantSeq(50) // the fresh list before opening: the resumed set
			if _, err := v.SendEvent("leash.grant.updated", []byte(`{"grants":[],"suspended":false,"grant_seq":50}`)); err != nil {
				t.Fatal(err)
			}
			g := ph.link(t).grants
			pxWaitFor(t, "the resumed set", func() bool { return g.GrantSeq() == 50 })
		}, func(t *testing.T, v *pairtest.Vault, ph *proxyHost, _ *toolProxies) {
			if _, err := v.SendEvent("leash.grant.updated", []byte(`{"grants":[],"suspended":true,"grant_seq":49}`)); err != nil {
				t.Fatal(err)
			}
			g := ph.link(t).grants
			pxWaitFor(t, "the missed suspension", func() bool { return g.MissedSuspension() == 49 })
		}, nil},
		// A change of the display's state may or may not have been a
		// sleep: the session is checked, and the approval still opens.
		{"a display change", nil, func(t *testing.T, _ *pairtest.Vault, ph *proxyHost, _ *toolProxies) {
			if !ph.th.h.MaySleep() {
				t.Fatal("no session told")
			}
		}, nil},
		// Control: with no change, the same approval opens.
		{"no change", nil, func(*testing.T, *pairtest.Vault, *proxyHost, *toolProxies) {}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			// The call returns pending only if the vault's approval.waiting
			// came within the wait (else "your vault did not answer"), and
			// the wait always runs its length: 2 s, as the other tests
			// here, so a loaded machine still gets it in time.
			old := mcpRequestOptions
			mcpRequestOptions = func(o *request.Options) { o.Wait = 2 * time.Second }
			t.Cleanup(func() { mcpRequestOptions = old })
			v := newVault(t)
			ids := make(chan string, 4)
			v.SetOnRequest(func(id, typ string, _ []byte) {
				if typ != "agent.request" {
					return
				}
				ids <- id
				exp := time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339Nano)
				_, _ = v.SendEvent("approval.waiting", []byte(`{"approval_id":"ap1","request_id":"`+id+`","exp":"`+exp+`"}`))
			})
			ph := startProxyHost(t, v, 0, nil)
			tp := ph.last()
			liveSession(t, tp)
			if c.before != nil {
				c.before(t, v, ph)
			}
			o, err := tp.Open(context.Background(), mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"})
			if err != nil || o.Pending == nil {
				t.Fatalf("not pending: %+v %v", o, err)
			}
			id := <-ids
			c.change(t, v, ph, tp)
			// Within the default seconds asked.
			exp := time.Now().Add(2 * time.Minute).UTC().Format(envelope.TSLayout)
			body := `{"item_id":"` + pxItem + `","field_id":"k","host":"api.example.com","header":"Authorization","prefix":"Bearer ","value":"link-test-value","expires_at":"` + exp + `"}`
			if _, err := v.SendResponse(id, "agent.request", []byte(body), ""); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				so, known, err := tp.Status(context.Background(), o.Pending.RequestID)
				if c.want == nil && err == nil && so != nil && so.Open != nil {
					return
				}
				if c.want != nil && errors.Is(err, c.want) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("check_status: %+v %v %v, want %v", so, known, err, c.want)
				}
				time.Sleep(5 * time.Millisecond)
			}
			tp.mu.Lock()
			n, places := len(tp.byURL), tp.places
			tp.mu.Unlock()
			if n != 0 || places != 0 {
				t.Errorf("open %d, places %d", n, places)
			}
		})
	}
}

// TestProxyLinkUnknownState: the vault's own vault.status carrying an
// owner check state other than ok, due and held changes nothing: the
// daily check due stays due for the proxies.
func TestProxyLinkUnknownState(t *testing.T) {
	v := newVault(t)
	ph := startProxyHost(t, v, 20*time.Millisecond, nil)
	tp := ph.last()
	liveSession(t, tp)
	v.SetOwnerCheck("due")
	pxWaitFor(t, "due", func() bool { tp.mu.Lock(); defer tp.mu.Unlock(); return tp.due })
	v.SetOwnerCheck("unknown")
	n := countStatus(v)
	pxWaitFor(t, "two more statuses", func() bool { return countStatus(v) >= n+2 })
	time.Sleep(20 * time.Millisecond)
	tp.mu.Lock()
	due := tp.due
	tp.mu.Unlock()
	if !due {
		t.Fatal("an unknown state cleared due")
	}
}
