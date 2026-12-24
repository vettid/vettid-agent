package main

// The service's proxies (AGENT-PLAN §4.9 "Proxy", §6 A3.9): mcp.Proxies
// for one MCP session. A proxy opens only once the vault has answered
// item.proxy with the value (the member approved it), only in the
// access session its request was sent in and while that session lasts,
// while the vault is neither held nor waiting for the daily check, the
// agent is not suspended, and the call that asked (if it is still
// waiting) has not ended. Every proxy closes, and its value is zeroed,
// at its expires_at, on leash.close_proxy, and as soon as any of those
// stops being so, or the MCP session ends (the stub leaves, the member
// is found an administrator, the vault link closes or the service
// stops). A hold, the daily check due, a suspension or the access session
// becoming unknown also voids every approval not yet used: a call
// admitted before it opens nothing, even once it has ended (AGENT-PLAN
// §4.9 "A hold voids approvals not yet used").

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/awake"
	"github.com/vettid/vettid-agent/internal/leash"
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
// session, the hold and the agent's suspension again.
const proxyWatchEvery = time.Minute

// proxyKeptFor is how long a proxy's outcome stays for
// leash.check_status once it is settled and the proxy (if any) has
// closed, as a run's answer (chosen; not in the spec).
const proxyKeptFor = 10 * time.Minute

// proxyAsker is what the holder uses of the request client: item.proxy
// (request.Client.Proxy), and the state of one still in flight
// (request.Client.Pending).
type proxyAsker interface {
	Proxy(ctx context.Context, r request.ProxyRequest) (*request.Outcome, error)
	Pending(requestID string) (*request.Outcome, error)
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
	// minute (access.Manager.CheckHold): for a refusal, which comes from
	// a tool call (AGENT-PLAN §4.4). CheckStatus sends it without that
	// limit (access.Manager.CheckStatus): for the watch's tick, once a
	// minute. Their answers come to OnStatus.
	CheckHold   func()
	CheckStatus func()
	// HoldCount and DoubtCount count the holds (and daily checks due)
	// and the times the access session became unknown, where they are
	// seen (access.Manager); NoteHold counts a hold a refusal found.
	HoldCount  func() uint64
	DoubtCount func() uint64
	NoteHold   func()
	// GrantSeq is the grant_seq of the grants held; MissedSuspension, that
	// of the latest suspension learned only from a set that arrived after
	// the set that ended it (internal/leash).
	GrantSeq         func() uint64
	MissedSuspension func() uint64
	// StatusNow sends vault.status now and returns the owner check state
	// it shows (access.Manager.StatusNow): asked once an approval is in,
	// before its proxy opens.
	StatusNow func(ctx context.Context) (string, error)
	// ListNow sends a fresh leash.grant.list now (leash.Manager.ListNow):
	// nil only if the vault answered it with suspended false. Asked before
	// StatusNow, which is sent once it has answered.
	ListNow func(ctx context.Context) error
	// CheckAdmin, if set, is the service's administrator check at each
	// opening (AGENT-LINUX-RUNTIME §11.3: a proxy opens only on a clear
	// result): nil only if the check came back clear. It is the first of
	// the checks before opening, under the same budget. Nil where the
	// service checks the member only when its channel admits it
	// (AdminAtAdmission).
	CheckAdmin func(ctx context.Context) *request.Error
	// AdminAtAdmission says that the service checks the member when its
	// channel admits it, and that a member found an administrator ends
	// the MCP sessions and their proxies with them (Windows), so no
	// check is made at each opening. With neither it nor CheckAdmin, no
	// proxy opens (fail closed).
	AdminAtAdmission bool
}

// toolProxies is the service's mcp.Proxies for one MCP session.
type toolProxies struct {
	env  proxyEnv
	reqs proxyAsker
	log  *slog.Logger
	open func(proxy.Binding) (openProxy, error)
	now  func() time.Time
	// awake reads the clock that counts sleep (awake.Now), which an
	// approval's bound is judged on; a seam for tests.
	awake func() (time.Duration, error)
	every time.Duration
	// rearm wakes the watch to watch the suspension again (buffered 1).
	rearm chan struct{}
	// wipe zeroes a value no proxy took (request.Result.Wipe); a seam
	// for tests.
	wipe func(*request.Result)

	mu     sync.Mutex
	closed bool
	stop   chan struct{}
	// wg counts what Shut waits for: each proxy until its place is given
	// back, each closing, each opening, and the watch.
	wg sync.WaitGroup
	// places counts the proxies open and the requests that may still
	// open one (maxProxies).
	places int
	// due: the last vault.status showed the vault held or its daily
	// check due (OnStatus).
	due      bool
	byURL    map[string]*heldProxy // by base URL
	kept     map[string]*proxyAsk  // by request id
	watching bool
	// looks counts the watch's looks at the suspension (tests).
	looks int
}

// heldProxy is an open proxy and the access session it opened in.
type heldProxy struct {
	p       openProxy
	session string
	ask     *proxyAsk
	closing bool // closeAll has started closing it
}

// proxyAsk is one leash.open_proxy call, from the place it holds: its
// request's id once known, and its outcome once settled (an open proxy,
// or an error). The holder's lock guards it.
type proxyAsk struct {
	call mcp.ProxyCall
	id   string
	// holds, doubts and susp are the counts and the agent's suspension
	// channel at the ask's admission: a hold, a doubt or a suspension
	// since voids its approval.
	holds, doubts, seq uint64
	susp               <-chan struct{}
	// place: the ask holds a place (until it is settled without a proxy,
	// or its proxy closes). opening: a proxy is opening for it; its
	// place is then given back by the opening, once that has closed
	// whatever it opened.
	place   bool
	opening bool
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
		awake: awake.Now,
		every: proxyWatchEvery,
		rearm: make(chan struct{}, 1),
		wipe:  (*request.Result).Wipe,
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

// voidedLocked is why a's approval can no longer open a proxy, or nil:
// since a was admitted, a suspension (owner decision, 2026-12-21), a
// hold or a daily check due, or the access session became unknown (a
// resume, a clock jump, a silence: the computer may have slept through a
// hold; chosen; not in the spec which answer that gives). t.mu is held.
func (t *toolProxies) voidedLocked(a *proxyAsk) *request.Error {
	switch {
	case chanClosed(a.susp), t.env.MissedSuspension() > a.seq:
		return request.ErrSuspended
	case t.env.HoldCount() != a.holds:
		return request.ErrOwnerCheck
	case t.env.DoubtCount() != a.doubts:
		return request.ErrProxyNotOpened
	}
	return nil
}

// refusalLocked is why no proxy may open now, or nil: the holder shut;
// the vault held or its daily check due (vault.status is then asked
// again, so the refusal ends soon after the member's check); the agent
// suspended. t.mu is held.
func (t *toolProxies) refusalLocked() *request.Error {
	switch {
	case t.closed:
		return request.ErrStopped
	case t.due || t.env.Held():
		// Recorded as a hold where it is found, too.
		t.env.NoteHold()
		t.env.CheckHold()
		return request.ErrOwnerCheck
	case t.env.Suspended():
		return request.ErrSuspended
	}
	return nil
}

// sessionRefusal is why a proxy whose request was sent in session sent
// may not be open now, by the access session acc, or nil: none is
// active, or another replaced it, or its end has passed.
func (t *toolProxies) sessionRefusal(acc pairing.Access, sent string) *request.Error {
	if acc.State != pairing.AccessActive || acc.SessionID == "" || acc.SessionID != sent ||
		!acc.ExpiresAt.IsZero() && !t.now().Before(acc.ExpiresAt) {
		return request.ErrSession
	}
	return nil
}

// Open is mcp.Proxies' Open.
func (t *toolProxies) Open(ctx context.Context, c mcp.ProxyCall) (*mcp.ProxyOutcome, error) {
	a := &proxyAsk{call: c}
	t.mu.Lock()
	t.purgeLocked()
	// Read before the checks: a change that comes after them is seen as
	// one since the admission. The suspension is judged by the channel
	// read here, so the two never disagree.
	a.susp = t.env.WhenSuspended()
	a.holds, a.doubts, a.seq = t.env.HoldCount(), t.env.DoubtCount(), t.env.GrantSeq()
	if chanClosed(a.susp) {
		t.mu.Unlock()
		return nil, request.ErrSuspended
	}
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
		return t.settleOpen(ctx, a, out.RequestID, out.Result, out.Deadline)
	case err == nil && out != nil && out.Pending:
		if o, err2, settled := t.keep(ctx, a, out.RequestID); settled {
			return o, err2
		}
		return &mcp.ProxyOutcome{Pending: &mcp.RunPending{RequestID: out.RequestID, Waiting: out.Waiting, Text: request.TextProxyPending}}, nil
	case errors.As(err, &rerr) && rerr.RequestID != "":
		// The request goes on (vault_unreachable with its id): its
		// outcome comes to late, and the place stays held until then.
		// If it came already, it is the call's.
		if o, err2, settled := t.keep(ctx, a, rerr.RequestID); settled {
			return o, err2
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

// keep keeps a for leash.check_status under id, and says whether late
// has settled it already, with its outcome. If the call has ended
// (ctx), nobody will be given id: the ask ends with ErrProxyLate (or the
// refusal it was settled with), and a proxy a late approval opened
// meanwhile closes; one still opening closes at its second check.
func (t *toolProxies) keep(ctx context.Context, a *proxyAsk, id string) (*mcp.ProxyOutcome, error, bool) {
	t.mu.Lock()
	a.id = id
	t.kept[id] = a
	if ctx.Err() != nil {
		var h *heldProxy
		url := ""
		if a.open != nil {
			url = a.open.BaseURL
			h = t.byURL[url]
		}
		var err error = request.ErrProxyLate
		if a.settled && a.open == nil && a.err != nil {
			err = a.err
		}
		t.settleLocked(a, request.ErrProxyLate)
		t.mu.Unlock()
		if h != nil {
			h.p.Close()
			t.finish(url, h)
		}
		return nil, err, true
	}
	defer t.mu.Unlock()
	if !a.settled {
		return nil, nil, false
	}
	o, err := a.outcomeLocked()
	return o, err, true
}

// late takes the vault's outcome of a request that answered pending (or
// unreachable with its id), on the request client's goroutine: a value
// opens the proxy now, as a call's would (there is no call to end it
// then); an error settles the ask.
func (t *toolProxies) late(a *proxyAsk, id string, res *request.Result, rerr *request.Error) {
	if res != nil {
		_, _ = t.settleOpen(nil, a, id, res, time.Time{})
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
// value is zeroed. The checks of the moment come first: the holder, the
// hold, the suspension, the call (ctx, nil for a late approval: a call
// that ended has nobody to give the proxy's address to), and the access
// session, which must be the one the request was sent in (SentIn), not
// one that replaced it. Then the binding's (proxy.Open). Once open, the
// same checks are made again: what changed meanwhile closes it.
// expires_at is cut to the access session's end when the vault gave a
// later one (chosen; not in the spec, which says the vault never does).
//
// deadline, if set, is when the call's budget ends (AG9): the checks
// before opening give up then, and nothing opens, nor if they answered
// after it.
func (t *toolProxies) settleOpen(ctx context.Context, a *proxyAsk, id string, res *request.Result, deadline time.Time) (o *mcp.ProxyOutcome, err error) {
	// handled: the value was zeroed here, or a proxy took it.
	handled, counted := false, false
	defer func() {
		// The value is zeroed before Shut can see this opening end.
		if !handled {
			t.wipe(res)
		}
		if counted {
			t.wg.Done()
		}
	}()
	t.mu.Lock()
	a.id = id
	if id != "" {
		t.kept[id] = a
	}
	pv := res.Proxy
	refuse := t.openRefusalLocked(ctx, a, pv)
	if refuse != nil {
		t.settleLocked(a, refuse)
		// Zeroed before anything else can see the ask settled.
		t.wipe(res)
		handled = true
		t.mu.Unlock()
		return nil, refuse
	}
	// Counted while it opens, so Shut waits for it to close; its place
	// is the opening's to give back.
	t.wg.Add(1)
	counted = true
	a.opening = true
	t.mu.Unlock()

	// The answer may have been sent before a hold or a suspension the
	// connector has not been told of: one vault.status and one fresh
	// leash.grant.list, now, decide (AGENT-PLAN §4.9 "Checks before
	// opening"). Unless the vault is ok and the agent not suspended, or if
	// either can't be had, nothing opens. Then everything is checked
	// again: what arrived before their answers (a suspension, a hold, the
	// session's end, the call's end) is seen.
	refuse = t.checksBeforeOpen(ctx, deadline)
	t.mu.Lock()
	acc := t.env.Access()
	if refuse == nil {
		refuse = t.openRefusalLocked(ctx, a, pv)
	}
	if refuse == nil && !deadline.IsZero() && !time.Now().Before(deadline) {
		// Both checks answered, but after the call's budget ended: the
		// call is answered as if they had not.
		refuse = request.ErrProxyNotOpened
	}
	if refuse != nil {
		a.opening = false
		t.settleLocked(a, refuse)
		t.releaseLocked(a)
		t.wipe(res)
		handled = true
		t.mu.Unlock()
		return nil, refuse
	}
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
		a.opening = false
		t.settleLocked(a, err)
		t.releaseLocked(a)
		t.mu.Unlock()
		return nil, err
	}
	// The proxy owns the header, prefix and value now.
	handled = true
	t.mu.Lock()
	// A hold or a suspension that came and went while it opened shows in
	// voidedLocked.
	if refuse = t.openRefusalLocked(ctx, a, pv); refuse != nil {
		// Something changed while it opened: it closes, and only then is
		// its place given back (the ask stays opening through the close,
		// so an ended call does not give it back first).
		t.mu.Unlock()
		p.Close()
		t.mu.Lock()
		a.opening = false
		t.settleLocked(a, refuse)
		t.releaseLocked(a)
		t.mu.Unlock()
		return nil, refuse
	}
	a.opening = false
	po := &mcp.ProxyOpen{BaseURL: p.BaseURL(), Host: pv.Host, ExpiresAt: p.ExpiresAt()}
	a.settled, a.open = true, po
	h := &heldProxy{p: p, session: pv.SentIn, ask: a}
	t.byURL[po.BaseURL] = h
	t.wg.Add(1)
	go t.untilClosed(po.BaseURL, h)
	t.startWatchLocked()
	t.mu.Unlock()
	return &mcp.ProxyOutcome{Open: po}, nil
}

// openRefusalLocked returns why a's approval, carrying pv, may not open
// (or keep) a proxy now, or nil: the holder's refusal, the ask settled or
// its call ended (ErrProxyLate: nobody has its id), no binding
// (ErrProtocol), a change since its admission (voidedLocked), or its
// access session. t.mu is held.
func (t *toolProxies) openRefusalLocked(ctx context.Context, a *proxyAsk, pv *request.ProxyValue) *request.Error {
	if refuse := t.refusalLocked(); refuse != nil {
		return refuse
	}
	switch {
	case a.settled, ctx != nil && ctx.Err() != nil:
		return request.ErrProxyLate
	case pv == nil:
		return request.ErrProtocol
	}
	if refuse := t.boundRefusal(a, pv); refuse != nil {
		return refuse
	}
	if refuse := t.voidedLocked(a); refuse != nil {
		return refuse
	}
	return t.sessionRefusal(t.env.Access(), pv.SentIn)
}

// boundRefusal is ErrProxyExpired once approvalBound has passed since
// a's request was made, judged on the clock that counts sleep
// (awake.Now: CLOCK_BOOTTIME on Linux, CLOCK_MONOTONIC on macOS, Go's
// monotonic clock on Windows), or ErrProxyNotOpened if that clock has no
// reading, then or now; else nil.
func (t *toolProxies) boundRefusal(a *proxyAsk, pv *request.ProxyValue) *request.Error {
	if !pv.SentAwakeOK {
		return request.ErrProxyNotOpened
	}
	now, err := t.awake()
	switch {
	case err != nil:
		return request.ErrProxyNotOpened
	case now-pv.SentAwake > approvalBound(a.call.Seconds):
		return request.ErrProxyExpired
	}
	return nil
}

// approvalBound is how long after its request was made an approval may
// still open a proxy, whatever the clocks say (owner decision
// 2026-12-21; AGENT-PLAN §4.9): the vault's ApprovalTTL, the seconds
// asked (DefaultProxySeconds if none) and a minute, at most 66 minutes.
func approvalBound(seconds int) time.Duration {
	if seconds <= 0 {
		seconds = request.DefaultProxySeconds
	}
	return request.ApprovalTTL + time.Duration(seconds)*time.Second + time.Minute
}

// statusWait bounds the checks before a proxy opens: the administrator
// check (where the service makes one), the leash.grant.list and the
// vault.status asked once it has answered.
const statusWait = 30 * time.Second

// checksBeforeOpen first asks the service's administrator check
// (CheckAdmin, where set; its refusal is answered as adminRefusal maps
// it, and nothing more is asked), then a fresh leash.grant.list (ListNow) and, once it
// has answered, vault.status (StatusNow): the status is the later of the
// two, so a hold that starts while the list is asked is seen (the owner's
// decision, GC #32319, narrowing the window between the checks and the
// opening). It returns nil only if the list shows the agent not
// suspended and the status the vault ok; else why the proxy may not
// open: suspended (ErrSuspended); held or its daily check due
// (ErrOwnerCheck); no usable answer (ErrProxyNotOpened, or ErrProxyLate if
// the call ended meanwhile). A list that refuses sends no status. Both
// are given up when the holder shuts (ErrStopped), and at deadline if set
// (the call's budget).
func (t *toolProxies) checksBeforeOpen(ctx context.Context, deadline time.Time) *request.Error {
	base := ctx
	if base == nil {
		base = context.Background()
	}
	sctx, cancel := context.WithTimeout(base, statusWait)
	defer cancel()
	if !deadline.IsZero() {
		var cancelAt context.CancelFunc
		sctx, cancelAt = context.WithDeadline(sctx, deadline)
		defer cancelAt()
	}
	go func() {
		select {
		case <-t.stop:
			cancel()
		case <-sctx.Done():
		}
	}()
	switch {
	case t.env.CheckAdmin != nil:
		aerr := t.env.CheckAdmin(sctx)
		// A member found an administrator is said even when the holder
		// shut meanwhile: finding it ends the member's MCP sessions, and
		// with them this holder (AGENT-LINUX-RUNTIME §11.3: every tool
		// answers member_is_admin).
		if aerr != nil && aerr.Code == mcp.CodeMemberIsAdmin {
			return aerr
		}
		if chanClosed(t.stop) {
			return request.ErrStopped
		}
		if refuse := t.adminRefusal(ctx, aerr); refuse != nil {
			return refuse
		}
	case !t.env.AdminAtAdmission:
		// No administrator check at all: a wiring fault, never opened.
		t.log.Error("proxy not opened: the service makes no administrator check for it")
		return request.ErrProxyNotOpened
	}
	lerr := t.env.ListNow(sctx)
	if chanClosed(t.stop) {
		// The holder shut: the checks were given up, and nothing opens.
		return request.ErrStopped
	}
	if refuse := t.listRefusal(ctx, lerr); refuse != nil {
		return refuse
	}
	st, err := t.env.StatusNow(sctx)
	if chanClosed(t.stop) {
		return request.ErrStopped
	}
	return t.statusRefusal(ctx, st, err)
}

// adminRefusal maps CheckAdmin's outcome: nil only for a clear result.
// A member found an administrator is said whatever else happened; any
// other refusal after the call ended is ErrProxyLate.
func (t *toolProxies) adminRefusal(ctx context.Context, aerr *request.Error) *request.Error {
	switch {
	case aerr == nil:
		return nil
	case aerr.Code == mcp.CodeMemberIsAdmin:
		return aerr
	case ctx != nil && ctx.Err() != nil:
		return request.ErrProxyLate
	}
	t.log.Warn("proxy not opened: the administrator check before it was not clear", "code", aerr.Code)
	return aerr
}

// listRefusal maps ListNow's outcome: nil only for suspended false.
func (t *toolProxies) listRefusal(ctx context.Context, lerr error) *request.Error {
	switch {
	case lerr == nil:
		return nil
	case errors.Is(lerr, access.ErrOwnerCheck):
		return request.ErrOwnerCheck
	case errors.Is(lerr, leash.ErrSuspended):
		return request.ErrSuspended
	case ctx != nil && ctx.Err() != nil:
		return request.ErrProxyLate
	}
	t.log.Warn("proxy not opened: leash.grant.list before it failed", "why", listFailure(lerr))
	return request.ErrProxyNotOpened
}

// statusRefusal maps StatusNow's outcome: nil only for ok.
func (t *toolProxies) statusRefusal(ctx context.Context, st string, err error) *request.Error {
	switch {
	case err != nil && ctx != nil && ctx.Err() != nil:
		return request.ErrProxyLate
	case err != nil:
		t.log.Warn("proxy not opened: vault.status before it failed", "why", statusFailure(err))
		return request.ErrProxyNotOpened
	case st == "held" || st == "due":
		return request.ErrOwnerCheck
	case st != "ok":
		return request.ErrProxyNotOpened
	}
	return nil
}

// listFailure names, from a fixed set, why ListNow failed, for the log.
func listFailure(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "no_answer"
	case errors.Is(err, leash.ErrNoSession):
		return "session_required"
	case errors.Is(err, leash.ErrVaultTooOld):
		return "vault_too_old"
	}
	return "unconfirmed"
}

// statusFailure names, from a fixed set, why StatusNow failed, for the
// log: nothing the vault wrote is logged.
func statusFailure(err error) string {
	var ae *access.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "no_answer"
	case errors.Is(err, access.ErrStatusRefused):
		return "refused"
	case errors.As(err, &ae):
		return "unreadable"
	}
	return "unreachable"
}

// settleLocked settles a without a proxy: err is kept for
// leash.check_status, and its place given back, unless a proxy is
// opening for it (the opening gives it back once that has closed).
// t.mu is held.
func (t *toolProxies) settleLocked(a *proxyAsk, err error) {
	if a.settled {
		return
	}
	a.settled, a.err, a.endedAt = true, err, t.now()
	if !a.opening {
		t.releaseLocked(a)
	}
}

// releaseLocked gives a's place back. t.mu is held.
func (t *toolProxies) releaseLocked(a *proxyAsk) {
	if a.place {
		a.place = false
		t.places--
	}
}

// untilClosed waits for h's proxy to close, for whatever reason, and
// then finishes it.
func (t *toolProxies) untilClosed(url string, h *heldProxy) {
	defer t.wg.Done()
	<-h.p.Done()
	t.finish(url, h)
}

// finish forgets h, whose proxy has closed (its value zeroed), and gives
// its place back; check_status then answers proxy_not_found for it. It
// may be called more than once.
func (t *toolProxies) finish(url string, h *heldProxy) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byURL[url] != h {
		return
	}
	delete(t.byURL, url)
	a := h.ask
	a.open, a.err, a.endedAt = nil, errProxyNotFound, t.now()
	t.releaseLocked(a)
	if len(t.byURL) == 0 && t.watching {
		// The last one closed: the watch ends now.
		select {
		case t.rearm <- struct{}{}:
		default:
		}
	}
}

// outcomeLocked is a settled ask's outcome. t.mu is held.
func (a *proxyAsk) outcomeLocked() (*mcp.ProxyOutcome, error) {
	if a.open != nil {
		o := *a.open
		return &mcp.ProxyOutcome{Open: &o}, nil
	}
	return nil, a.err
}

// Status is mcp.Proxies' Status. A request still in flight is as the
// request client has it (pending, waiting for approval, or unreachable
// while the vault is silent).
func (t *toolProxies) Status(_ context.Context, id string) (*mcp.ProxyOutcome, bool, error) {
	t.mu.Lock()
	t.purgeLocked()
	a := t.kept[id]
	if a == nil {
		t.mu.Unlock()
		return nil, false, nil
	}
	if a.settled {
		o, err := a.outcomeLocked()
		t.mu.Unlock()
		return o, true, err
	}
	t.mu.Unlock()
	out, err := t.reqs.Pending(id)
	switch {
	case err == nil && out != nil && out.Pending:
		return &mcp.ProxyOutcome{Pending: &mcp.RunPending{RequestID: id, Waiting: out.Waiting, Text: request.TextProxyPending}}, true, nil
	case err != nil && !errors.Is(err, request.ErrExpired):
		return nil, true, err
	}
	// Done between the two looks: its outcome is on its way to late.
	t.mu.Lock()
	defer t.mu.Unlock()
	if a.settled {
		o, err := a.outcomeLocked()
		return o, true, err
	}
	return &mcp.ProxyOutcome{Pending: &mcp.RunPending{RequestID: id, Text: request.TextProxyPending}}, true, nil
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
// proxy has closed, its value is zeroed and its place given back.
func (t *toolProxies) Close(url string) error {
	t.mu.Lock()
	h := t.byURL[url]
	t.mu.Unlock()
	if h == nil {
		return errProxyNotFound
	}
	h.p.Close()
	t.finish(url, h)
	return nil
}

// closeAll starts closing every open proxy, logging why: each in a
// goroutine of its own, so they close at once and the caller (a vault
// event or status, on the vault connection's goroutine) is not held up.
// Each place is given back once its proxy has closed; Shut waits for
// that.
func (t *toolProxies) closeAll(why string) { t.closeWhere(why, nil) }

// closeSuspended starts closing every open proxy admitted before a
// suspension (its admission's suspension channel closed): not one
// admitted after the suspension ended.
func (t *toolProxies) closeSuspended() {
	t.closeWhere("suspended", func(h *heldProxy) bool { return chanClosed(h.ask.susp) })
}

// closeWhere is closeAll for only the proxies pick picks (all if pick is
// nil); pick is called with t.mu held.
func (t *toolProxies) closeWhere(why string, pick func(*heldProxy) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closeLocked(why, pick)
}

// closeLocked is closeWhere with t.mu held: the proxies are chosen under
// the same lock as the reason to close them.
func (t *toolProxies) closeLocked(why string, pick func(*heldProxy) bool) {
	n := 0
	for url, h := range t.byURL {
		if h.closing || pick != nil && !pick(h) {
			continue
		}
		h.closing = true
		n++
		// While h is in byURL its untilClosed has not returned: wg is
		// above 0, so this Add never races Shut's Wait.
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			h.p.Close()
			t.finish(url, h)
		}()
	}
	if n != 0 {
		t.log.Info("proxies closing", "why", why, "count", n)
	}
}

// OnStatus takes the owner check state of each vault.status: held or
// due closes every proxy, and no proxy opens until a later one shows
// neither (chosen; not in the spec for due).
func (t *toolProxies) OnStatus(ownerCheck string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.due = ownerCheck == "held" || ownerCheck == "due"
	if t.due {
		t.closeLocked("vault_"+ownerCheck, nil)
	}
}

// Check closes every proxy if the vault is held or the agent suspended,
// and each admitted before a hold counted since (a vault.status held or
// due whose answer came after a newer one's still counts), each whose
// access session has ended or been replaced, and each admitted before a
// suspension it never saw. It runs on each vault event, each
// session_required or owner_check_required answer, each hold the access
// manager counts, and each tick of the watch.
func (t *toolProxies) Check() {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.due || t.env.Held():
		t.closeLocked("vault_held", nil)
	case t.env.Suspended():
		t.closeLocked("suspended", nil)
	default:
		// Each proxy whose access session has ended or been replaced,
		// and each admitted before a suspension it never saw.
		acc, missed, holds := t.env.Access(), t.env.MissedSuspension(), t.env.HoldCount()
		t.closeLocked("vault_held", func(h *heldProxy) bool { return h.ask.holds != holds })
		t.closeLocked("session_ended", func(h *heldProxy) bool { return t.sessionRefusal(acc, h.session) != nil })
		t.closeLocked("suspension_missed", func(h *heldProxy) bool { return missed > h.ask.seq })
	}
}

// startWatchLocked starts the watch once a proxy is open, if it does not
// run; if it does, it wakes it to look at the suspension again. t.mu is
// held.
func (t *toolProxies) startWatchLocked() {
	if t.closed {
		return
	}
	if t.watching {
		select {
		case t.rearm <- struct{}{}:
		default:
		}
		return
	}
	t.watching = true
	t.wg.Add(1)
	go t.watch()
}

// watch runs while a proxy is open: every t.every it asks vault.status
// (CheckStatus, whose answer comes to OnStatus) and checks again; a
// suspension closes every proxy at once. It ends when no proxy is open
// or the holder shuts.
func (t *toolProxies) watch() {
	defer t.wg.Done()
	t.mu.Lock()
	every := t.every
	t.mu.Unlock()
	tick := time.NewTicker(every)
	defer tick.Stop()
	var susp <-chan struct{}
	for {
		if susp == nil {
			// The channel is taken first, then the proxies are scanned: a
			// suspension that lands between the two is in the scan, or
			// closes the channel watched. While the agent stays suspended
			// it stays closed, and the watch waits for an opening's rearm
			// or a tick to look again.
			ch := t.env.WhenSuspended()
			t.mu.Lock()
			t.looks++
			t.mu.Unlock()
			if !chanClosed(ch) {
				susp = ch
			}
		}
		// The proxies admitted before a suspension close, however it was
		// seen (here, or not at all if it came and went between looks);
		// one admitted after it does not.
		t.closeSuspended()
		select {
		case <-t.stop:
			return
		case <-susp:
			susp = nil
		case <-t.rearm:
		case <-tick.C:
			t.env.CheckStatus()
			t.Check()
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

// chanClosed reports whether ch is closed (a nil channel is not).
func chanClosed(ch <-chan struct{}) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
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
