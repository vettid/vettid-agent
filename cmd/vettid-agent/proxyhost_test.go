package main

import (
	"context"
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
	"github.com/vettid/vettid-agent/internal/proxy"
	"github.com/vettid/vettid-agent/internal/state"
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

// injectOpen puts an open (fake) proxy into tp, as an approval would.
func injectOpen(tp *toolProxies) *pxOpened {
	p := &pxOpened{url: "http://127.0.0.1:1/x/", b: proxy.Binding{Value: []byte("v")}, done: make(chan struct{})}
	a := &proxyAsk{settled: true, place: true, open: &mcp.ProxyOpen{BaseURL: p.url}}
	tp.mu.Lock()
	defer tp.mu.Unlock()
	tp.places++
	tp.byURL[p.url] = &heldProxy{p: p, session: "fixed", ask: a}
	tp.wg.Add(1)
	go tp.untilClosed(p.url, p, a)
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
			p := injectOpen(tp)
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
