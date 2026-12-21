package main

// The service's proxies (AGENT-PLAN §4.9 "Proxy", §6 A3.9): mcp.Proxies
// for one MCP session. A proxy opens only once the vault has answered
// item.proxy with the value (the member approved it), and only while the
// access session it was asked in lasts, the vault is neither held nor
// waiting for the daily check, and the agent is not suspended. Every
// proxy closes, and its value is zeroed, at its expires_at, on
// leash.close_proxy, and as soon as any of those stops being so, or the
// MCP session ends (the stub leaves, the member is found an
// administrator, the vault link closes or the service stops).

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/proxy"
)

// maxProxies is the limit on open proxies (§4.9 "The listener"). A
// proxy the vault has not answered yet holds a place too, so an approval
// never goes past it (chosen; not in the spec).
const maxProxies = 4

// proxyWatchEvery is how often the holder asks vault.status while a
// proxy is open (§4.9 "The end": once a minute), and checks the access
// session and the agent's suspension again.
const proxyWatchEvery = time.Minute

// proxyKeptFor is how long a proxy's outcome stays for
// leash.check_status once it is settled and the proxy (if any) has
// closed, as a run's answer (chosen; not in the spec).
const proxyKeptFor = 10 * time.Minute

// proxyAsker is the request client's item.proxy (request.Client.Proxy).
type proxyAsker interface {
	Proxy(ctx context.Context, r request.ProxyRequest) (*request.Outcome, error)
}

// openProxy is an open proxy (*proxy.Proxy); a seam for tests.
type openProxy interface {
	BaseURL() string
	ExpiresAt() time.Time
	Done() <-chan struct{}
	Close()
}

// proxyEnv is what the holder reads of its vault link.
type proxyEnv struct {
	// Access is the access session as the connector knows it
	// (access.Manager.Snapshot).
	Access func() pairing.Access
	// Held reports a hold (the access manager's or the grants').
	Held func() bool
	// Suspended and WhenSuspended are internal/leash's.
	Suspended     func() bool
	WhenSuspended func() <-chan struct{}
	// CheckHold sends vault.status in the background, at most once a
	// minute (access.Manager.CheckHold); its answer comes to OnStatus.
	CheckHold func()
}

// toolProxies is the service's mcp.Proxies for one MCP session.
type toolProxies struct {
	env   proxyEnv
	reqs  proxyAsker
	log   *slog.Logger
	open  func(proxy.Binding) (openProxy, error)
	now   func() time.Time
	every time.Duration

	mu     sync.Mutex
	closed bool
	stop   chan struct{}
	wg     sync.WaitGroup
	// places counts the proxies open and the requests that may still
	// open one (maxProxies).
	places int
	// due: the last vault.status showed the vault held or its daily
	// check due (OnStatus).
	due      bool
	byURL    map[string]*heldProxy // by base URL
	kept     map[string]*proxyAsk  // by request id
	watching bool
}

// heldProxy is an open proxy and the access session it opened in.
type heldProxy struct {
	p       openProxy
	session string
	ask     *proxyAsk
}

// proxyAsk is one leash.open_proxy call, from the place it holds: its
// request's id once known, and its outcome once settled (an open proxy,
// or an error). The holder's lock guards it.
type proxyAsk struct {
	call    mcp.ProxyCall
	id      string
	waiting bool
	// place: the ask holds a place (until it is settled without a proxy,
	// or its proxy closes).
	place   bool
	settled bool
	open    *mcp.ProxyOpen // while its proxy is open
	err     error          // settled without a proxy, or its proxy closed
	endedAt time.Time      // when it settled without a proxy, or its proxy closed
}

func newToolProxies(env proxyEnv, reqs proxyAsker, log *slog.Logger) *toolProxies {
	return &toolProxies{
		env: env, reqs: reqs, log: log,
		open:  func(b proxy.Binding) (openProxy, error) { return proxy.Open(b, proxy.Options{Log: log}) },
		now:   time.Now,
		every: proxyWatchEvery,
		stop:  make(chan struct{}),
		byURL: map[string]*heldProxy{},
		kept:  map[string]*proxyAsk{},
	}
}

// Errors of the holder's own (chosen; not in the spec, beyond §11's
// proxy_limit and proxy_not_found texts).
var (
	errProxyLimit    = &request.Error{Code: mcp.CodeProxyLimit, Text: mcp.TextProxyLimit}
	errProxyNotFound = &request.Error{Code: mcp.CodeProxyNotFound, Text: mcp.TextProxyNotFound}
)

// refusalLocked is why no proxy may open now, or nil: the vault held or
// its daily check due (the vault.status also asked again, so the
// refusal ends soon after the member's check), the agent suspended.
// t.mu is held.
func (t *toolProxies) refusalLocked() *request.Error {
	switch {
	case t.closed:
		return request.ErrStopped
	case t.due || t.env.Held():
		t.env.CheckHold()
		return request.ErrOwnerCheck
	case t.env.Suspended():
		return request.ErrSuspended
	}
	return nil
}

// Open is mcp.Proxies' Open.
func (t *toolProxies) Open(ctx context.Context, c mcp.ProxyCall) (*mcp.ProxyOutcome, error) {
	a := &proxyAsk{call: c}
	t.mu.Lock()
	t.purgeLocked()
	if err := t.refusalLocked(); err != nil {
		t.mu.Unlock()
		return nil, err
	}
	if t.places >= maxProxies {
		t.mu.Unlock()
		return nil, errProxyLimit
	}
	t.places++
	a.place = true
	t.mu.Unlock()

	out, err := t.reqs.Proxy(ctx, request.ProxyRequest{ItemID: c.ItemID, FieldID: c.FieldID, Host: c.Host, Seconds: c.Seconds,
		Late: func(id string, res *request.Result, rerr *request.Error) { t.late(a, id, res, rerr) }})
	var rerr *request.Error
	switch {
	case err == nil && out != nil && out.Result != nil:
		return t.settleOpen(a, out.RequestID, out.Result)
	case err == nil && out != nil && out.Pending:
		return t.keepPending(a, out.RequestID, out.Waiting)
	case errors.As(err, &rerr) && rerr.RequestID != "":
		// The request goes on (vault_unreachable with its id): its
		// outcome comes to late, and the place stays held until then.
		if _, err2 := t.keepPending(a, rerr.RequestID, false); err2 != nil {
			return nil, err2
		}
		return nil, err
	case err == nil:
		err = errors.New("item.proxy: no outcome")
	}
	t.mu.Lock()
	t.settleLocked(a, err)
	t.mu.Unlock()
	return nil, err
}

// keepPending keeps a for leash.check_status under id; if late came
// first, its outcome is the call's.
func (t *toolProxies) keepPending(a *proxyAsk, id string, waiting bool) (*mcp.ProxyOutcome, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a.id = id
	t.kept[id] = a
	if a.settled {
		return a.outcomeLocked()
	}
	a.waiting = waiting
	return &mcp.ProxyOutcome{Pending: &mcp.RunPending{RequestID: id, Waiting: waiting, Text: request.TextProxyPending}}, nil
}

// late takes the vault's outcome of a request that answered pending (or
// unreachable with its id), on the request client's goroutine: a value
// opens the proxy now, as a call's would; an error settles the ask.
func (t *toolProxies) late(a *proxyAsk, id string, res *request.Result, rerr *request.Error) {
	if res != nil {
		_, _ = t.settleOpen(a, id, res)
		return
	}
	var err error = request.ErrProxyNotOpened
	if rerr != nil {
		err = rerr
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	a.id = id
	t.kept[id] = a
	t.settleLocked(a, err)
}

// settleOpen opens the proxy for res, which it owns: on any refusal the
// value is zeroed. The checks of the moment come first (closed, held or
// due, suspended, the access session), then the binding's (proxy.Open).
// expires_at is cut to the access session's end when the vault gave a
// later one (chosen; not in the spec, which says the vault never does).
func (t *toolProxies) settleOpen(a *proxyAsk, id string, res *request.Result) (o *mcp.ProxyOutcome, err error) {
	owned := false
	defer func() {
		if !owned {
			res.Wipe()
		}
	}()
	t.mu.Lock()
	a.id = id
	if id != "" {
		t.kept[id] = a
	}
	pv := res.Proxy
	acc := t.env.Access()
	refuse := t.refusalLocked()
	switch {
	case refuse != nil:
	case pv == nil:
		refuse = request.ErrProtocol
	case acc.State != pairing.AccessActive || acc.SessionID == "" || !acc.ExpiresAt.IsZero() && !t.now().Before(acc.ExpiresAt):
		refuse = request.ErrSession
	}
	if refuse != nil {
		t.settleLocked(a, refuse)
		t.mu.Unlock()
		return nil, refuse
	}
	// Counted while it opens, so Shut waits for it to close.
	t.wg.Add(1)
	defer t.wg.Done()
	t.mu.Unlock()

	expires := pv.ExpiresAt
	if !acc.ExpiresAt.IsZero() && expires.After(acc.ExpiresAt) {
		expires = acc.ExpiresAt
	}
	p, oerr := t.open(proxy.Binding{Host: pv.Host, Header: pv.Header, Prefix: pv.Prefix, Value: pv.Value,
		ExpiresAt: expires, Seconds: a.call.Seconds})
	if oerr != nil {
		// Not opened: res still owns the value, zeroed on return.
		err = request.ErrProxyNotOpened
		if errors.Is(oerr, proxy.ErrBinding) {
			// The binding can't be used (a header the proxy refuses, a
			// form too long, an expires_at out of bounds): the vault's
			// answer is not one a proxy can be opened with (§4.9).
			err = request.ErrProtocol
		}
		t.log.Warn("proxy not opened", "request_id", id, "binding", errors.Is(oerr, proxy.ErrBinding))
		t.mu.Lock()
		t.settleLocked(a, err)
		t.mu.Unlock()
		return nil, err
	}
	// The proxy owns the header, prefix and value now.
	owned = true
	t.mu.Lock()
	if refuse := t.refusalLocked(); refuse != nil || t.env.Access().SessionID != acc.SessionID {
		// Something closed while it opened.
		if refuse == nil {
			refuse = request.ErrSession
		}
		t.settleLocked(a, refuse)
		t.mu.Unlock()
		p.Close()
		return nil, refuse
	}
	po := &mcp.ProxyOpen{BaseURL: p.BaseURL(), Host: pv.Host, ExpiresAt: p.ExpiresAt()}
	a.settled, a.open = true, po
	t.byURL[po.BaseURL] = &heldProxy{p: p, session: acc.SessionID, ask: a}
	t.wg.Add(1)
	go t.untilClosed(po.BaseURL, p, a)
	t.startWatchLocked()
	t.mu.Unlock()
	return &mcp.ProxyOutcome{Open: po}, nil
}

// settleLocked settles a without a proxy: its place is given back and
// err kept for leash.check_status. t.mu is held.
func (t *toolProxies) settleLocked(a *proxyAsk, err error) {
	if a.settled {
		return
	}
	a.settled, a.err, a.endedAt = true, err, t.now()
	t.releaseLocked(a)
}

// releaseLocked gives a's place back. t.mu is held.
func (t *toolProxies) releaseLocked(a *proxyAsk) {
	if a.place {
		a.place = false
		t.places--
	}
}

// untilClosed waits for p to close, for whatever reason, and then gives
// its place back; check_status then answers proxy_not_found for it.
func (t *toolProxies) untilClosed(url string, p openProxy, a *proxyAsk) {
	defer t.wg.Done()
	<-p.Done()
	t.mu.Lock()
	defer t.mu.Unlock()
	if h := t.byURL[url]; h != nil && h.p == p {
		delete(t.byURL, url)
	}
	a.open, a.err, a.endedAt = nil, errProxyNotFound, t.now()
	t.releaseLocked(a)
}

// outcomeLocked is a settled ask's outcome. t.mu is held.
func (a *proxyAsk) outcomeLocked() (*mcp.ProxyOutcome, error) {
	if a.open != nil {
		o := *a.open
		return &mcp.ProxyOutcome{Open: &o}, nil
	}
	return nil, a.err
}

// Status is mcp.Proxies' Status.
func (t *toolProxies) Status(_ context.Context, id string) (*mcp.ProxyOutcome, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.purgeLocked()
	a := t.kept[id]
	if a == nil {
		return nil, false, nil
	}
	if !a.settled {
		return &mcp.ProxyOutcome{Pending: &mcp.RunPending{RequestID: id, Waiting: a.waiting, Text: request.TextProxyPending}}, true, nil
	}
	o, err := a.outcomeLocked()
	return o, true, err
}

// purgeLocked drops the outcomes settled more than proxyKeptFor ago.
// t.mu is held.
func (t *toolProxies) purgeLocked() {
	now := t.now()
	for id, a := range t.kept {
		if a.settled && a.open == nil && now.Sub(a.endedAt) > proxyKeptFor {
			delete(t.kept, id)
		}
	}
}

// Close is mcp.Proxies' Close: leash.close_proxy. It returns once the
// proxy has closed and its value is zeroed.
func (t *toolProxies) Close(url string) error {
	t.mu.Lock()
	h := t.byURL[url]
	t.mu.Unlock()
	if h == nil {
		return errProxyNotFound
	}
	h.p.Close()
	return nil
}

// closeAll closes every open proxy, logging why, and returns once each
// has closed and its value is zeroed.
func (t *toolProxies) closeAll(why string) {
	t.mu.Lock()
	ps := make([]openProxy, 0, len(t.byURL))
	for _, h := range t.byURL {
		ps = append(ps, h.p)
	}
	t.mu.Unlock()
	if len(ps) == 0 {
		return
	}
	t.log.Info("proxies closed", "why", why, "count", len(ps))
	for _, p := range ps {
		p.Close()
	}
}

// OnStatus takes the owner check state of each vault.status: held or
// due closes every proxy, and no proxy opens until a later one shows
// neither (chosen; not in the spec for due).
func (t *toolProxies) OnStatus(ownerCheck string) {
	t.mu.Lock()
	t.due = ownerCheck == "held" || ownerCheck == "due"
	due := t.due
	t.mu.Unlock()
	if due {
		t.closeAll("vault_" + ownerCheck)
	}
}

// Check closes every proxy if the access session it opened in has ended
// or been replaced, the vault is held, or the agent suspended. It runs on
// each vault event and each tick of the watch.
func (t *toolProxies) Check() {
	t.mu.Lock()
	acc := t.env.Access()
	why := ""
	switch {
	case t.due || t.env.Held():
		why = "vault_held"
	case t.env.Suspended():
		why = "suspended"
	default:
		for _, h := range t.byURL {
			if acc.State != pairing.AccessActive || acc.SessionID != h.session {
				why = "session_ended"
				break
			}
		}
	}
	t.mu.Unlock()
	if why != "" {
		t.closeAll(why)
	}
}

// startWatchLocked starts the watch, if it does not run, once a proxy is
// open: every t.every it asks vault.status (CheckHold) and checks again;
// a suspension closes every proxy at once. It ends when no proxy is open
// or the holder closes. t.mu is held.
func (t *toolProxies) startWatchLocked() {
	if t.watching || t.closed {
		return
	}
	t.watching = true
	t.wg.Add(1)
	go t.watch()
}

func (t *toolProxies) watch() {
	defer t.wg.Done()
	t.mu.Lock()
	every := t.every
	t.mu.Unlock()
	tick := time.NewTicker(every)
	defer tick.Stop()
	susp := t.env.WhenSuspended()
	for {
		select {
		case <-t.stop:
			return
		case <-susp:
			t.closeAll("suspended")
			// Wait for the channel to open again (a resume) before
			// watching it: until then the ticks check the flag.
			susp = nil
		case <-tick.C:
			t.env.CheckHold()
			t.Check()
			if susp == nil && !t.env.Suspended() {
				susp = t.env.WhenSuspended()
			}
		}
		t.mu.Lock()
		if len(t.byURL) == 0 {
			t.watching = false
			t.mu.Unlock()
			return
		}
		t.mu.Unlock()
	}
}

// Shut ends the holder with its MCP session: every open proxy closes, no
// proxy opens after it (a later approval's value is zeroed), and it
// returns once every proxy has closed and its value is zeroed. It may be
// called more than once.
func (t *toolProxies) Shut() {
	t.mu.Lock()
	if !t.closed {
		t.closed = true
		close(t.stop)
	}
	t.mu.Unlock()
	t.closeAll("session_ended")
	t.wg.Wait()
}
