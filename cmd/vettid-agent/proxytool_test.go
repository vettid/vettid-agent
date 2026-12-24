package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/awake"
	"github.com/vettid/vettid-agent/internal/leash"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/proxy"
)

const pxItem = "01JB2Z6V9K3M4N5P6Q7R8S9XYZ"

// pxEnv is a link as the holder sees it, changed by the test.
type pxEnv struct {
	mu     sync.Mutex
	acc    pairing.Access
	held   bool
	susp   bool
	suspCh chan struct{}
	checks int // CheckStatus calls
	holds  int // CheckHold calls
	// holdCount, doubtCount: HoldCount and DoubtCount (NoteHold adds to
	// holdCount, as the access manager does).
	holdCount, doubtCount uint64
	// grantSeq, missedSeq: GrantSeq and MissedSuspension.
	grantSeq, missedSeq uint64
	watched             int // WhenSuspended calls
	// status is what StatusNow answers ("": "ok"); statusErr, if set,
	// fails it; statusAsked counts its calls.
	status      string
	statusErr   error
	statusAsked int
	// statusIn, if set, is closed as StatusNow begins; StatusNow then
	// waits for statusGo. statusCtx makes it wait for its context's end
	// and fail with it. statusDo, if set, runs (with e.mu held) as it
	// answers.
	statusIn, statusGo chan struct{}
	statusCtx          bool
	statusDo           func(e *pxEnv)
	// listErr is what ListNow answers; listAsked counts its calls.
	// listCtx makes it wait for its context's end and fail with it.
	// listDo, if set, runs (with e.mu held) as it answers. order records
	// "list" as ListNow answers and "status" as StatusNow is asked.
	listErr   error
	listAsked int
	listCtx   bool
	listDo    func(e *pxEnv)
	order     []string
	// suspendAt, if positive, suspends the agent inside the WhenSuspended
	// call of that number, before it returns. onHeld, if set, runs (with
	// e.mu held) inside each Held call.
	suspendAt int
	onHeld    func(e *pxEnv)
	// adminOn makes CheckAdmin check (else it answers nil, recording
	// nothing); adminErr is its answer, adminAsked counts its checks, and
	// adminCtx makes it wait for its context's end and answer
	// ErrProxyNotOpened. adminDo, if set, runs (without e.mu) as it checks.
	// It records "admin" in order.
	adminOn    bool
	adminErr   *request.Error
	adminAsked int
	adminCtx   bool
	adminDo    func(ctx context.Context)
	// waitErr is the context error a check that waited for its context's
	// end (listCtx, statusCtx, adminCtx) ended with.
	waitErr error
}

func newPxEnv(end time.Time) *pxEnv {
	return &pxEnv{acc: pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: end}, suspCh: make(chan struct{})}
}

func (e *pxEnv) env() proxyEnv {
	return proxyEnv{
		// The member checked at admission, as on Windows; the Linux
		// check is set by its tests.
		AdminAtAdmission: true,
		Access:           func() pairing.Access { e.mu.Lock(); defer e.mu.Unlock(); return e.acc },
		Held: func() bool {
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.onHeld != nil {
				e.onHeld(e)
			}
			return e.held
		},
		Suspended: func() bool { e.mu.Lock(); defer e.mu.Unlock(); return e.susp },
		WhenSuspended: func() <-chan struct{} {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.watched++
			if e.watched == e.suspendAt && !e.susp {
				e.susp = true
				close(e.suspCh)
			}
			return e.suspCh
		},
		CheckHold:        func() { e.mu.Lock(); e.holds++; e.mu.Unlock() },
		CheckStatus:      func() { e.mu.Lock(); e.checks++; e.mu.Unlock() },
		HoldCount:        func() uint64 { e.mu.Lock(); defer e.mu.Unlock(); return e.holdCount },
		DoubtCount:       func() uint64 { e.mu.Lock(); defer e.mu.Unlock(); return e.doubtCount },
		NoteHold:         func() { e.mu.Lock(); e.holdCount++; e.mu.Unlock() },
		GrantSeq:         func() uint64 { e.mu.Lock(); defer e.mu.Unlock(); return e.grantSeq },
		MissedSuspension: func() uint64 { e.mu.Lock(); defer e.mu.Unlock(); return e.missedSeq },
		CheckAdmin: func(ctx context.Context) *request.Error {
			e.mu.Lock()
			if !e.adminOn {
				e.mu.Unlock()
				return nil
			}
			e.adminAsked++
			e.order = append(e.order, "admin")
			wait, do, ans := e.adminCtx, e.adminDo, e.adminErr
			e.mu.Unlock()
			if do != nil {
				do(ctx)
			}
			if wait {
				<-ctx.Done()
				e.set(func(e *pxEnv) { e.waitErr = ctx.Err() })
				return request.ErrProxyNotOpened
			}
			return ans
		},
		ListNow: func(ctx context.Context) error {
			e.mu.Lock()
			e.listAsked++
			if e.listCtx {
				e.mu.Unlock()
				<-ctx.Done()
				e.set(func(e *pxEnv) { e.waitErr = ctx.Err() })
				return ctx.Err()
			}
			defer e.mu.Unlock()
			if e.listDo != nil {
				e.listDo(e)
			}
			e.order = append(e.order, "list")
			return e.listErr
		},
		StatusNow: func(ctx context.Context) (string, error) {
			e.mu.Lock()
			e.order = append(e.order, "status")
			if e.statusCtx {
				e.statusAsked++
				e.mu.Unlock()
				<-ctx.Done()
				e.set(func(e *pxEnv) { e.waitErr = ctx.Err() })
				return "", ctx.Err()
			}
			if e.statusDo != nil {
				e.statusDo(e)
			}
			if e.statusIn != nil {
				in, gate := e.statusIn, e.statusGo
				e.statusIn = nil
				close(in)
				e.mu.Unlock()
				<-gate
				e.mu.Lock()
			}
			defer e.mu.Unlock()
			e.statusAsked++
			if e.statusErr != nil {
				return "", e.statusErr
			}
			if e.status == "" {
				return "ok", nil
			}
			return e.status, nil
		},
	}
}

func (e *pxEnv) set(f func(*pxEnv)) { e.mu.Lock(); f(e); e.mu.Unlock() }

func (e *pxEnv) checked() int { e.mu.Lock(); defer e.mu.Unlock(); return e.checks }

func (e *pxEnv) holdsAsked() int { e.mu.Lock(); defer e.mu.Unlock(); return e.holds }

// resume ends a suspension: a new channel, open, as internal/leash
// makes.
func (e *pxEnv) resume() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.susp {
		e.susp = false
		e.suspCh = make(chan struct{})
	}
}

// suspend marks the agent suspended and closes the channel, as
// internal/leash does.
func (e *pxEnv) suspend() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.susp {
		e.susp = true
		close(e.suspCh)
	}
}

// pxAsker answers item.proxy with answer; it keeps each request's Late.
// pending, if set, answers Pending.
type pxAsker struct {
	mu      sync.Mutex
	asked   []request.ProxyRequest
	answer  func(n int) (*request.Outcome, error)
	pending func(id string) (*request.Outcome, error)
}

func (a *pxAsker) Proxy(_ context.Context, r request.ProxyRequest) (*request.Outcome, error) {
	a.mu.Lock()
	a.asked = append(a.asked, r)
	n := len(a.asked)
	f := a.answer
	a.mu.Unlock()
	return f(n)
}

// Pending: by default every request the fake was asked is in flight,
// waiting.
func (a *pxAsker) Pending(id string) (*request.Outcome, error) {
	a.mu.Lock()
	f := a.pending
	a.mu.Unlock()
	if f != nil {
		return f(id)
	}
	return &request.Outcome{Pending: true, RequestID: id, Waiting: true}, nil
}

func (a *pxAsker) late(i int) func(string, *request.Result, *request.Error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asked[i].Late
}

func (a *pxAsker) count() int { a.mu.Lock(); defer a.mu.Unlock(); return len(a.asked) }

func pxPendingAnswer(n int) (*request.Outcome, error) {
	return &request.Outcome{Pending: true, RequestID: fmt.Sprintf("req%d", n), Waiting: true, Text: "x"}, nil
}

// pxValue is an approval's value: its buffers, to check they are zeroed.
type pxValue struct {
	res   *request.Result
	parts [][]byte
}

func newPxValue(exp time.Time) pxValue {
	h, p, v := []byte("Authorization"), []byte("Bearer "), []byte("secret-value-1")
	return pxValue{res: &request.Result{Op: request.OpProxy, Proxy: &request.ProxyValue{ItemID: pxItem, FieldID: "k",
		Host: "api.example.com", Header: h, Prefix: p, Value: v, ExpiresAt: exp, SentIn: "s1", SentAt: time.Now(), SentAwakeOK: true}}, parts: [][]byte{h, p, v}}
}

func (v pxValue) zeroed() bool {
	for _, b := range v.parts {
		for _, c := range b {
			if c != 0 {
				return false
			}
		}
	}
	return true
}

// pxOpened is a proxy the fake opener made: it zeroes the binding's
// buffers when it closes, as a proxy does.
type pxOpened struct {
	url  string
	b    proxy.Binding
	done chan struct{}
	once sync.Once
	// onClose, if set, runs at the start of Close; afterClose, if set,
	// at its end, once the proxy is closed.
	onClose    func()
	afterClose func()
}

func (p *pxOpened) BaseURL() string       { return p.url }
func (p *pxOpened) ExpiresAt() time.Time  { return p.b.ExpiresAt }
func (p *pxOpened) Done() <-chan struct{} { return p.done }
func (p *pxOpened) Close() {
	if p.onClose != nil {
		p.onClose()
	}
	p.once.Do(func() {
		clear(p.b.Header)
		clear(p.b.Prefix)
		clear(p.b.Value)
		close(p.done)
	})
	if p.afterClose != nil {
		p.afterClose()
	}
}

func (p *pxOpened) isClosed() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// pxFixture is a holder with fakes around it.
type pxFixture struct {
	t      *testing.T
	env    *pxEnv
	asker  *pxAsker
	tp     *toolProxies
	mu     sync.Mutex
	opened []*pxOpened
	now    time.Time
}

func newPxFixture(t *testing.T) *pxFixture {
	f := &pxFixture{t: t, now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	f.env = newPxEnv(f.now.Add(time.Hour))
	f.asker = &pxAsker{answer: pxPendingAnswer}
	f.tp = newToolProxies(f.env.env(), f.asker, slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.tp.now = func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }
	f.tp.every = time.Hour // ticks only where a test asks
	// The clock that counts sleep stands still at the values' reading (0).
	f.tp.awake = func() (time.Duration, error) { return 0, nil }
	f.tp.open = func(b proxy.Binding) (openProxy, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		p := &pxOpened{url: fmt.Sprintf("http://127.0.0.1:%d/tok/", 5000+len(f.opened)), b: b, done: make(chan struct{})}
		f.opened = append(f.opened, p)
		return p, nil
	}
	t.Cleanup(f.tp.Shut)
	return f
}

func (f *pxFixture) call(c mcp.ProxyCall) (*mcp.ProxyOutcome, error) {
	if c.ItemID == "" {
		c = mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"}
	}
	return f.tp.Open(context.Background(), c)
}

// pending asks once and returns the request's index.
func (f *pxFixture) pending() int {
	f.t.Helper()
	o, err := f.call(mcp.ProxyCall{})
	if err != nil || o == nil || o.Pending == nil {
		f.t.Fatalf("not pending: %+v %v", o, err)
	}
	return f.asker.count() - 1
}

// approve sends request i's approval, with a value expiring at exp.
func (f *pxFixture) approve(i int, exp time.Time) pxValue {
	v := newPxValue(exp)
	f.asker.late(i)(fmt.Sprintf("req%d", i+1), v.res, nil)
	return v
}

// openOne opens a proxy through a pending call and its approval.
func (f *pxFixture) openOne() (*pxOpened, pxValue) {
	f.t.Helper()
	i := f.pending()
	v := f.approve(i, f.now.Add(10*time.Minute))
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.opened) == 0 || f.opened[len(f.opened)-1].b.Value == nil {
		f.t.Fatal("no proxy opened")
	}
	return f.opened[len(f.opened)-1], v
}

func (f *pxFixture) places() int { f.tp.mu.Lock(); defer f.tp.mu.Unlock(); return f.tp.places }

func pxWaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestProxyCloseTriggers names each way an open proxy closes (AGENT-PLAN
// §4.9 "The end"; A3.9): each closes it, its value is zeroed, its place
// is given back, and check_status then answers proxy_not_found.
func TestProxyCloseTriggers(t *testing.T) {
	for _, c := range []struct {
		name    string
		setup   func(f *pxFixture)
		trigger func(f *pxFixture, p *pxOpened)
	}{
		// The proxy's own end (its timer, or the time of day reaching
		// expires_at: internal/proxy) is seen through Done.
		{"expires_at", nil, func(_ *pxFixture, p *pxOpened) { p.Close() }},
		{"close_proxy", nil, func(f *pxFixture, p *pxOpened) {
			if err := f.tp.Close(p.url); err != nil {
				t.Errorf("close_proxy: %v", err)
			}
		}},
		{"access session ended (event)", nil, func(f *pxFixture, _ *pxOpened) {
			f.env.set(func(e *pxEnv) { e.acc = pairing.Access{State: pairing.AccessNone} })
			f.tp.Check()
		}},
		{"access session replaced (event)", nil, func(f *pxFixture, _ *pxOpened) {
			f.env.set(func(e *pxEnv) { e.acc.SessionID = "s2" })
			f.tp.Check()
		}},
		{"vault.status held", nil, func(f *pxFixture, _ *pxOpened) { f.tp.OnStatus("held") }},
		{"vault.status daily check due", nil, func(f *pxFixture, _ *pxOpened) { f.tp.OnStatus("due") }},
		{"hold from an owner_check_required answer", nil, func(f *pxFixture, _ *pxOpened) {
			f.env.set(func(e *pxEnv) { e.held = true })
			f.tp.Check()
		}},
		{"suspended", nil, func(f *pxFixture, _ *pxOpened) { f.env.suspend() }},
		// The flag alone (its channel not seen closed), checked again on
		// an event or a tick.
		{"suspended (flag, on a check)", nil, func(f *pxFixture, _ *pxOpened) {
			f.env.set(func(e *pxEnv) { e.susp = true })
			f.tp.Check()
		}},
		{"minute watch: session ended with no event", func(f *pxFixture) { f.tp.every = 5 * time.Millisecond },
			func(f *pxFixture, _ *pxOpened) {
				f.env.set(func(e *pxEnv) { e.acc = pairing.Access{State: pairing.AccessNone} })
			}},
		// The MCP session's end: the stub leaving, the member found an
		// administrator (its session ended first), the vault link
		// closing and the service stopping all end serve, which shuts
		// the holder (TestServeShutsProxies).
		{"MCP session ended (stub left, admin stop, link down, service exit)", nil, func(f *pxFixture, _ *pxOpened) { f.tp.Shut() }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPxFixture(t)
			if c.setup != nil {
				c.setup(f)
			}
			p, v := f.openOne()
			if p.isClosed() || f.places() != 1 {
				t.Fatalf("not open: closed %v, places %d", p.isClosed(), f.places())
			}
			var atClose sync.Once
			placesAtClose := -1
			var pmu sync.Mutex
			p.onClose = func() {
				atClose.Do(func() { n := f.places(); pmu.Lock(); placesAtClose = n; pmu.Unlock() })
			}
			c.trigger(f, p)
			pxWaitFor(t, "the proxy to close", p.isClosed)
			pmu.Lock()
			if placesAtClose != 1 {
				t.Errorf("places when it began to close: %d, want 1 (given back only once closed)", placesAtClose)
			}
			pmu.Unlock()
			if !v.zeroed() {
				t.Error("the value was not zeroed")
			}
			pxWaitFor(t, "its place to be given back", func() bool { return f.places() == 0 })
			if _, known, err := f.tp.Status(context.Background(), "req1"); !known || !errors.Is(err, errProxyNotFound) {
				t.Errorf("check_status after close: known %v, %v", known, err)
			}
			if err := f.tp.Close(p.url); !errors.Is(err, errProxyNotFound) {
				t.Errorf("close_proxy after close: %v", err)
			}
		})
	}
}

// TestProxyWatchAsksStatus: while a proxy is open the watch asks
// vault.status every period (CheckStatus), and stops once none is open.
func TestProxyWatchAsksStatus(t *testing.T) {
	f := newPxFixture(t)
	f.tp.every = 5 * time.Millisecond
	p, _ := f.openOne()
	pxWaitFor(t, "two status checks", func() bool { return f.env.checked() >= 2 })
	p.Close()
	pxWaitFor(t, "the watch to stop", func() bool { f.tp.mu.Lock(); defer f.tp.mu.Unlock(); return !f.tp.watching })
	n := f.env.checked()
	time.Sleep(30 * time.Millisecond)
	if m := f.env.checked(); m != n {
		t.Errorf("status checks went on with no proxy open: %d then %d", n, m)
	}
}

// TestProxyPlaces: at most 4 proxies, a pending one holding a place; a
// place is given back when the request is refused, denied, expires, or
// its value can't be used, and when an open proxy closes.
func TestProxyPlaces(t *testing.T) {
	f := newPxFixture(t)
	for range 4 {
		f.pending()
	}
	if _, err := f.call(mcp.ProxyCall{}); !errors.Is(err, errProxyLimit) || err.(*request.Error).Text != mcp.TextProxyLimit {
		t.Fatalf("fifth: %v", err)
	}
	if n := f.asker.count(); n != 4 {
		t.Errorf("the fifth was sent to the vault: %d asked", n)
	}
	for i, end := range []struct {
		name string
		err  *request.Error
	}{
		{"denied", request.ErrDenied},
		{"approval timed out", request.ErrTimeout},
		{"expired before it opened", request.ErrProxyExpired},
	} {
		f.asker.late(i)(fmt.Sprintf("req%d", i+1), nil, end.err)
		if got := f.places(); got != 3 {
			t.Errorf("%s: places %d, want 3", end.name, got)
		}
		if _, known, err := f.tp.Status(context.Background(), fmt.Sprintf("req%d", i+1)); !known || !errors.Is(err, end.err) {
			t.Errorf("%s: check_status %v %v", end.name, known, err)
		}
		f.pending() // the place is usable again
	}
	// Refused at the call (no request id): the place comes back at once.
	f.asker.answer = func(int) (*request.Outcome, error) { return nil, request.ErrForbidden }
	f.asker.late(3)("req4", nil, request.ErrDenied)
	if _, err := f.call(mcp.ProxyCall{}); !errors.Is(err, request.ErrForbidden) {
		t.Fatalf("refused: %v", err)
	}
	if got := f.places(); got != 3 {
		t.Errorf("refused: places %d, want 3", got)
	}
	// Unreachable with its id: the request goes on, and holds its place.
	f.asker.answer = func(n int) (*request.Outcome, error) {
		return nil, &request.Error{Code: request.ErrUnreachable.Code, Text: request.ErrUnreachable.Text, RequestID: fmt.Sprintf("req%d", n)}
	}
	if _, err := f.call(mcp.ProxyCall{}); !errors.Is(err, request.ErrUnreachable) {
		t.Fatalf("unreachable: %v", err)
	}
	if got := f.places(); got != 4 {
		t.Errorf("unreachable: places %d, want 4", got)
	}
	n := f.asker.count()
	if o, known, err := f.tp.Status(context.Background(), fmt.Sprintf("req%d", n)); !known || err != nil || o.Pending == nil {
		t.Errorf("unreachable: check_status %+v %v %v", o, known, err)
	}
	// Its value can't be used (a header the proxy refuses): protocol_error,
	// the value zeroed, the place given back.
	f.tp.open = func(b proxy.Binding) (openProxy, error) { return proxy.Open(b, proxy.Options{}) }
	v := newPxValue(f.now.Add(5 * time.Minute))
	v.res.Proxy.Header = []byte("Accept-Encoding")
	v.parts[0] = v.res.Proxy.Header
	f.asker.late(n-1)(fmt.Sprintf("req%d", n), v.res, nil)
	if !v.zeroed() || f.places() != 3 {
		t.Errorf("Accept-Encoding: zeroed %v, places %d", v.zeroed(), f.places())
	}
	if _, _, err := f.tp.Status(context.Background(), fmt.Sprintf("req%d", n)); !errors.Is(err, request.ErrProtocol) {
		t.Errorf("Accept-Encoding: %v", err)
	}
}

// TestProxyRefusals: no proxy opens while the vault is held or its daily
// check due, or the agent suspended: at the call, nothing is sent; at a
// late approval, the value is zeroed and the place given back. A held
// or due refusal asks vault.status again, so it ends after the check.
func TestProxyRefusals(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(*pxFixture)
		want *request.Error
	}{
		{"held (status)", func(f *pxFixture) { f.tp.OnStatus("held") }, request.ErrOwnerCheck},
		{"due (status)", func(f *pxFixture) { f.tp.OnStatus("due") }, request.ErrOwnerCheck},
		{"held (answer)", func(f *pxFixture) { f.env.set(func(e *pxEnv) { e.held = true }) }, request.ErrOwnerCheck},
		{"suspended", func(f *pxFixture) { f.env.suspend() }, request.ErrSuspended},
	} {
		t.Run(c.name+" at the call", func(t *testing.T) {
			f := newPxFixture(t)
			c.set(f)
			checks, holds := f.env.checked(), f.env.holdsAsked()
			if _, err := f.call(mcp.ProxyCall{}); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if f.asker.count() != 0 || f.places() != 0 {
				t.Errorf("asked %d, places %d", f.asker.count(), f.places())
			}
			if c.want == request.ErrOwnerCheck && f.env.holdsAsked() == holds {
				t.Error("no vault.status asked")
			}
			if f.env.checked() != checks {
				t.Error("a refusal asked vault.status without the minute's limit")
			}
		})
		t.Run(c.name+" at a late approval", func(t *testing.T) {
			f := newPxFixture(t)
			i := f.pending()
			c.set(f)
			v := f.approve(i, f.now.Add(5*time.Minute))
			if !v.zeroed() || f.places() != 0 || len(f.opened) != 0 {
				t.Errorf("zeroed %v, places %d, opened %d", v.zeroed(), f.places(), len(f.opened))
			}
			if _, _, err := f.tp.Status(context.Background(), "req1"); !errors.Is(err, c.want) {
				t.Errorf("check_status: %v", err)
			}
		})
	}
	// A status that shows neither lets proxies open again.
	f := newPxFixture(t)
	f.tp.OnStatus("due")
	f.tp.OnStatus("ok")
	f.openOne()
}

// TestProxySessionAtApproval: an approval that comes once the access
// session has ended, or after the MCP session ended, opens nothing and
// its value is zeroed.
func TestProxySessionAtApproval(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(*pxFixture)
		want *request.Error
	}{
		{"no session", func(f *pxFixture) { f.env.set(func(e *pxEnv) { e.acc = pairing.Access{State: pairing.AccessNone} }) }, request.ErrSession},
		{"session past its end", func(f *pxFixture) { f.env.set(func(e *pxEnv) { e.acc.ExpiresAt = f.now }) }, request.ErrSession},
		{"MCP session ended", func(f *pxFixture) { f.tp.Shut() }, request.ErrStopped},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPxFixture(t)
			i := f.pending()
			c.set(f)
			v := f.approve(i, f.now.Add(5*time.Minute))
			if !v.zeroed() || len(f.opened) != 0 || f.places() != 0 {
				t.Errorf("zeroed %v, opened %d, places %d", v.zeroed(), len(f.opened), f.places())
			}
			if _, _, err := f.tp.Status(context.Background(), "req1"); !errors.Is(err, c.want) {
				t.Errorf("check_status: %v, want %v", err, c.want)
			}
		})
	}
}

// TestProxyOpensAtApproval: a referred proxy opens when its approval
// comes, with the seconds asked; check_status gives its base_url, host
// and expires_at; an expires_at past the access session's end is cut to
// it; an answer within the call opens at once.
func TestProxyOpensAtApproval(t *testing.T) {
	f := newPxFixture(t)
	if _, err := f.call(mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com", Seconds: 120}); err != nil {
		t.Fatal(err)
	}
	if r := f.asker.asked[0]; r.ItemID != pxItem || r.FieldID != "k" || r.Host != "api.example.com" || r.Seconds != 120 {
		t.Errorf("asked %+v", r)
	}
	if o, known, err := f.tp.Status(context.Background(), "req1"); !known || err != nil || o.Pending == nil || !o.Pending.Waiting {
		t.Errorf("before approval: %+v %v %v", o, known, err)
	}
	exp := f.now.Add(2 * time.Minute)
	f.approve(0, exp)
	p := f.opened[0]
	if p.b.Seconds != 120 || !p.b.ExpiresAt.Equal(exp) || p.b.Host != "api.example.com" || string(p.b.Value) != "secret-value-1" {
		t.Errorf("binding %+v", p.b)
	}
	o, known, err := f.tp.Status(context.Background(), "req1")
	if !known || err != nil || o.Open == nil || o.Open.BaseURL != p.url || o.Open.Host != "api.example.com" || !o.Open.ExpiresAt.Equal(exp) {
		t.Errorf("after approval: %+v %v %v", o, known, err)
	}

	// The session ends before the vault's expires_at: cut to it.
	end := f.now.Add(3 * time.Minute)
	f.env.set(func(e *pxEnv) { e.acc.ExpiresAt = end })
	i := f.pending()
	f.approve(i, f.now.Add(10*time.Minute))
	if q := f.opened[1]; !q.b.ExpiresAt.Equal(end) {
		t.Errorf("not cut to the session's end: %v", q.b.ExpiresAt)
	}

	// Answered within the call.
	v := newPxValue(f.now.Add(time.Minute))
	f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
	o, err = f.call(mcp.ProxyCall{})
	if err != nil || o.Open == nil || o.Open.BaseURL != f.opened[2].url {
		t.Fatalf("within the call: %+v %v", o, err)
	}
	if f.places() != 3 {
		t.Errorf("places %d", f.places())
	}
}

// TestProxyLateBeforeCallReturns: an approval that reaches the holder
// before the call has returned pending settles it; the call then gives
// the open proxy.
func TestProxyLateBeforeCallReturns(t *testing.T) {
	f := newPxFixture(t)
	var v pxValue
	f.asker.answer = func(n int) (*request.Outcome, error) {
		v = newPxValue(f.now.Add(time.Minute))
		f.asker.late(n-1)("req1", v.res, nil)
		return &request.Outcome{Pending: true, RequestID: "req1"}, nil
	}
	o, err := f.call(mcp.ProxyCall{})
	if err != nil || o.Open == nil || len(f.opened) != 1 || o.Open.BaseURL != f.opened[0].url {
		t.Fatalf("%+v %v", o, err)
	}
}

// TestProxyShutWaits: Shut returns only once every proxy has closed, and
// no proxy opens after it.
func TestProxyShutWaits(t *testing.T) {
	f := newPxFixture(t)
	p1, v1 := f.openOne()
	p2, v2 := f.openOne()
	f.tp.Shut()
	if !p1.isClosed() || !p2.isClosed() || !v1.zeroed() || !v2.zeroed() {
		t.Error("Shut returned with a proxy open")
	}
	if _, err := f.call(mcp.ProxyCall{}); !errors.Is(err, request.ErrStopped) {
		t.Errorf("after Shut: %v", err)
	}
	f.tp.Shut() // again: nothing
}

// TestProxySessionSentIn: a proxy opens only in the access session its
// request was sent in: an approval that comes once another session
// replaced it (in one batch, or later) opens nothing and its value is
// zeroed; one sent in the session now open does open, and is closed when
// that session is replaced.
func TestProxySessionSentIn(t *testing.T) {
	for _, c := range []struct {
		name   string
		sentIn string
		now    string
		opens  bool
	}{
		{"sent in s1, s2 now", "s1", "s2", false},
		{"sent in none", "", "s1", false},
		{"sent in s2 (asked again), s2 now", "s2", "s2", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPxFixture(t)
			i := f.pending()
			f.env.set(func(e *pxEnv) { e.acc.SessionID = c.now })
			v := newPxValue(f.now.Add(5 * time.Minute))
			v.res.Proxy.SentIn = c.sentIn
			f.asker.late(i)("req1", v.res, nil)
			o, _, err := f.tp.Status(context.Background(), "req1")
			if !c.opens {
				if !v.zeroed() || len(f.opened) != 0 || f.places() != 0 || !errors.Is(err, request.ErrSession) {
					t.Errorf("zeroed %v, opened %d, places %d, %v", v.zeroed(), len(f.opened), f.places(), err)
				}
				return
			}
			if err != nil || o.Open == nil || len(f.opened) != 1 {
				t.Fatalf("not open: %+v %v", o, err)
			}
			f.env.set(func(e *pxEnv) { e.acc.SessionID = "s3" })
			f.tp.Check()
			pxWaitFor(t, "the proxy to close", f.opened[0].isClosed)
		})
	}
}

// TestProxyCallCancelled: a value that comes within a call whose context
// has ended opens nothing (nobody would get its address): the value is
// zeroed, the place given back, and check_status says so.
func TestProxyCallCancelled(t *testing.T) {
	f := newPxFixture(t)
	v := newPxValue(f.now.Add(time.Minute))
	f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"}); !errors.Is(err, request.ErrProxyLate) {
		t.Fatalf("got %v", err)
	}
	if !v.zeroed() || len(f.opened) != 0 || f.places() != 0 {
		t.Errorf("zeroed %v, opened %d, places %d", v.zeroed(), len(f.opened), f.places())
	}
	if _, _, err := f.tp.Status(context.Background(), "now1"); !errors.Is(err, request.ErrProxyLate) {
		t.Errorf("check_status: %v", err)
	}
	// Four of them leave every place free.
	for range 4 {
		v = newPxValue(f.now.Add(time.Minute))
		_, _ = f.tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"})
	}
	f.asker.answer = pxPendingAnswer
	f.pending()
}

// TestProxyChangeWhileOpening: what changes while proxy.Open runs (a
// hold, the daily check due, a suspension, the session replaced or
// ended, the MCP session's end, the call cancelled) closes the proxy as
// soon as it is open, before its place is given back; the call gets the
// refusal and the value is zeroed.
func TestProxyChangeWhileOpening(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(f *pxFixture, cancel context.CancelFunc)
		want   *request.Error
	}{
		{"held", func(f *pxFixture, _ context.CancelFunc) { f.env.set(func(e *pxEnv) { e.held = true }) }, request.ErrOwnerCheck},
		{"due", func(f *pxFixture, _ context.CancelFunc) { f.tp.OnStatus("due") }, request.ErrOwnerCheck},
		{"suspended", func(f *pxFixture, _ context.CancelFunc) { f.env.suspend() }, request.ErrSuspended},
		{"session replaced", func(f *pxFixture, _ context.CancelFunc) { f.env.set(func(e *pxEnv) { e.acc.SessionID = "s2" }) }, request.ErrSession},
		{"session ended", func(f *pxFixture, _ context.CancelFunc) {
			f.env.set(func(e *pxEnv) { e.acc = pairing.Access{State: pairing.AccessNone} })
		}, request.ErrSession},
		{"call cancelled", func(_ *pxFixture, cancel context.CancelFunc) { cancel() }, request.ErrProxyLate},
		{"MCP session ended", func(f *pxFixture, _ context.CancelFunc) {
			go f.tp.Shut()
			pxWaitFor(f.t, "Shut to start", func() bool { f.tp.mu.Lock(); defer f.tp.mu.Unlock(); return f.tp.closed })
		}, request.ErrStopped},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPxFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			v := newPxValue(f.now.Add(time.Minute))
			f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
			open := f.tp.open
			placesAtClose := -1
			f.tp.open = func(b proxy.Binding) (openProxy, error) {
				p, err := open(b)
				p.(*pxOpened).onClose = func() {
					if placesAtClose < 0 {
						placesAtClose = f.places()
					}
				}
				c.change(f, cancel)
				return p, err
			}
			_, err := f.tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"})
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if !f.opened[0].isClosed() || !v.zeroed() || f.places() != 0 {
				t.Errorf("closed %v, zeroed %v, places %d", f.opened[0].isClosed(), v.zeroed(), f.places())
			}
			if placesAtClose != 1 {
				t.Errorf("places when it closed: %d, want 1", placesAtClose)
			}
			f.tp.mu.Lock()
			n := len(f.tp.byURL)
			f.tp.mu.Unlock()
			if n != 0 {
				t.Errorf("%d proxies kept", n)
			}
		})
	}
}

// TestProxyCloseFreesAtOnce: once close_proxy has returned, its place is
// free: a fifth call right after is not refused with proxy_limit.
func TestProxyCloseFreesAtOnce(t *testing.T) {
	f := newPxFixture(t)
	var ps []*pxOpened
	for range 4 {
		p, _ := f.openOne()
		ps = append(ps, p)
	}
	if _, err := f.call(mcp.ProxyCall{}); !errors.Is(err, errProxyLimit) {
		t.Fatalf("fifth: %v", err)
	}
	if err := f.tp.Close(ps[0].url); err != nil {
		t.Fatal(err)
	}
	if _, err := f.call(mcp.ProxyCall{}); err != nil {
		t.Errorf("after close_proxy: %v", err)
	}
}

// TestProxyCloseAllAtOnce: a vault.status that closes every proxy
// returns without waiting for them, and they close side by side; Shut
// waits for every one.
func TestProxyCloseAllAtOnce(t *testing.T) {
	f := newPxFixture(t)
	release := make(chan struct{})
	// On a failure the proxies are let go, so the test ends cleanly.
	releaseNow := sync.OnceFunc(func() { close(release) })
	defer releaseNow()
	var mu sync.Mutex
	closing := 0
	var ps []*pxOpened
	for range 3 {
		p, _ := f.openOne()
		p.onClose = func() {
			mu.Lock()
			closing++
			mu.Unlock()
			<-release
		}
		ps = append(ps, p)
	}
	returned := make(chan struct{})
	go func() { f.tp.OnStatus("held"); close(returned) }()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("OnStatus waited for the proxies to close")
	}
	pxWaitFor(t, "all three closing at once", func() bool { mu.Lock(); defer mu.Unlock(); return closing == 3 })
	shut := make(chan struct{})
	go func() { f.tp.Shut(); close(shut) }()
	select {
	case <-shut:
		t.Fatal("Shut returned before the proxies closed")
	case <-time.After(20 * time.Millisecond):
	}
	releaseNow()
	select {
	case <-shut:
	case <-time.After(5 * time.Second):
		t.Fatal("Shut did not return once the proxies closed")
	}
	for _, p := range ps {
		if !p.isClosed() || p.b.Value[0] != 0 {
			t.Error("a proxy left open")
		}
	}
	if f.places() != 0 {
		t.Errorf("places %d", f.places())
	}
}

// TestProxySuspendedAgain: after a suspension and its end, a proxy that
// opens is closed by the next suspension at once, with no tick of the
// watch (its period an hour here).
func TestProxySuspendedAgain(t *testing.T) {
	f := newPxFixture(t)
	p1, _ := f.openOne()
	q1, _ := f.openOne()
	f.env.suspend()
	pxWaitFor(t, "the first suspension to close them", func() bool { return p1.isClosed() && q1.isClosed() })
	f.env.resume()
	p2, _ := f.openOne()
	f.env.suspend()
	pxWaitFor(t, "the second suspension to close it", p2.isClosed)
}

// TestProxyStatusInFlight: check_status on a request still in flight is
// as the request client has it: vault_unreachable with its id while the
// vault is silent, then pending again.
func TestProxyStatusInFlight(t *testing.T) {
	f := newPxFixture(t)
	f.pending()
	unreachable := &request.Error{Code: request.ErrUnreachable.Code, Text: request.ErrUnreachable.Text, RequestID: "req1"}
	f.asker.mu.Lock()
	f.asker.pending = func(string) (*request.Outcome, error) { return nil, unreachable }
	f.asker.mu.Unlock()
	if _, known, err := f.tp.Status(context.Background(), "req1"); !known || !errors.Is(err, request.ErrUnreachable) {
		t.Errorf("silent: %v %v", known, err)
	}
	f.asker.mu.Lock()
	f.asker.pending = func(id string) (*request.Outcome, error) { return &request.Outcome{Pending: true, RequestID: id}, nil }
	f.asker.mu.Unlock()
	if o, known, err := f.tp.Status(context.Background(), "req1"); !known || err != nil || o.Pending == nil || o.Pending.Waiting {
		t.Errorf("heard again: %+v %v %v", o, known, err)
	}
	// Done between the two looks (its outcome on its way): still pending.
	f.asker.mu.Lock()
	f.asker.pending = func(string) (*request.Outcome, error) { return nil, request.ErrExpired }
	f.asker.mu.Unlock()
	if o, known, err := f.tp.Status(context.Background(), "req1"); !known || err != nil || o.Pending == nil {
		t.Errorf("done, not settled: %+v %v %v", o, known, err)
	}
}

// TestProxyUnreachableLateFirst: an approval that comes before a call
// answered vault_unreachable has returned makes the call give the open
// proxy, not the error.
func TestProxyUnreachableLateFirst(t *testing.T) {
	f := newPxFixture(t)
	f.asker.answer = func(n int) (*request.Outcome, error) {
		v := newPxValue(f.now.Add(time.Minute))
		f.asker.late(n-1)("req1", v.res, nil)
		return nil, &request.Error{Code: request.ErrUnreachable.Code, Text: request.ErrUnreachable.Text, RequestID: "req1"}
	}
	o, err := f.call(mcp.ProxyCall{})
	if err != nil || o == nil || o.Open == nil || o.Open.BaseURL != f.opened[0].url {
		t.Fatalf("%+v %v", o, err)
	}
}

// TestProxySuspendedWhileClosing: a suspension and its end while a proxy
// is still closing (the watch still runs): a proxy opened after the end
// stays open, and the next suspension closes it at once, with no tick of
// the watch (its period an hour here).
func TestProxySuspendedWhileClosing(t *testing.T) {
	f := newPxFixture(t)
	release := make(chan struct{})
	releaseNow := sync.OnceFunc(func() { close(release) })
	defer releaseNow()
	looks := func() int { f.tp.mu.Lock(); defer f.tp.mu.Unlock(); return f.tp.looks }
	p1, _ := f.openOne()
	// The watch has armed on the suspension's channel (its own look, not
	// Open's), so the suspension reaches it there.
	pxWaitFor(t, "the watch to look at the suspension", func() bool { return looks() >= 1 })
	time.Sleep(10 * time.Millisecond)
	if n := looks(); n != 1 {
		t.Fatalf("%d looks before the suspension, want 1", n)
	}
	var closing sync.WaitGroup
	closing.Add(1)
	p1.onClose = sync.OnceFunc(func() { closing.Done(); <-release })
	f.env.suspend()
	closing.Wait()
	// The watch has looked again since it fired (finding the channel
	// closed), so the resume below is seen as new.
	pxWaitFor(t, "the watch to look again", func() bool { return looks() >= 2 })
	f.env.resume()
	p2, _ := f.openOne()
	time.Sleep(30 * time.Millisecond)
	if p2.isClosed() {
		t.Fatal("a proxy opened after the resume was closed")
	}
	f.env.suspend()
	pxWaitFor(t, "the second suspension to close it", p2.isClosed)
	releaseNow()
	pxWaitFor(t, "the first to close", p1.isClosed)
}

// TestProxyVoided: a hold, the daily check due, a suspension, or the
// access session becoming unknown voids every approval not yet used
// (AGENT-PLAN §4.9 "A hold voids approvals not yet used"). One that
// comes after any of them, even once it has ended, opens nothing: the
// value is zeroed and the place given back. The same holds for one that
// came and went while proxy.Open ran: the proxy is closed. An ask made
// after it has ended opens.
func TestProxyVoided(t *testing.T) {
	rows := []struct {
		name   string
		change func(f *pxFixture)
		want   *request.Error
	}{
		// The access manager counted a hold where it saw it (a status held
		// or due, an owner_check_required answer; TestHoldAndDoubtCounts),
		// and it has ended.
		{"a hold counted, ended", func(f *pxFixture) { f.env.set(func(e *pxEnv) { e.holdCount++ }) }, request.ErrOwnerCheck},
		// A refusal found the vault held (and recorded it); the hold ended.
		{"a refusal found a hold, ended", func(f *pxFixture) {
			f.env.set(func(e *pxEnv) { e.held = true })
			if _, err := f.tp.Open(context.Background(), mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"}); !errors.Is(err, request.ErrOwnerCheck) {
				f.t.Errorf("refusal: %v", err)
			}
			f.env.set(func(e *pxEnv) { e.held = false })
		}, request.ErrOwnerCheck},
		// The access session became unknown (a resume, a clock jump, a
		// silence), and is known again.
		{"the session became unknown", func(f *pxFixture) { f.env.set(func(e *pxEnv) { e.doubtCount++ }) }, request.ErrProxyNotOpened},
		{"suspended and resumed", func(f *pxFixture) { f.env.suspend(); f.env.resume() }, request.ErrSuspended},
	}
	for _, c := range rows {
		t.Run(c.name+", at a late approval", func(t *testing.T) {
			f := newPxFixture(t)
			i := f.pending()
			c.change(f)
			v := f.approve(i, f.now.Add(5*time.Minute))
			if !v.zeroed() || len(f.opened) != 0 || f.places() != 0 {
				t.Errorf("zeroed %v, opened %d, places %d", v.zeroed(), len(f.opened), f.places())
			}
			if _, _, err := f.tp.Status(context.Background(), "req1"); !errors.Is(err, c.want) {
				t.Errorf("check_status: %v, want %v", err, c.want)
			}
			// A new ask, made after it, opens.
			f.openOne()
		})
		t.Run(c.name+", while it opens", func(t *testing.T) {
			f := newPxFixture(t)
			v := newPxValue(f.now.Add(time.Minute))
			f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
			open := f.tp.open
			f.tp.open = func(b proxy.Binding) (openProxy, error) {
				p, err := open(b)
				c.change(f)
				return p, err
			}
			_, err := f.call(mcp.ProxyCall{})
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if !f.opened[0].isClosed() || !v.zeroed() || f.places() != 0 {
				t.Errorf("closed %v, zeroed %v, places %d", f.opened[0].isClosed(), v.zeroed(), f.places())
			}
		})
	}
}

// TestProxyShutWaitsForOpening: Shut waits for an opening under way,
// and for a value no proxy took to be zeroed, before it returns.
func TestProxyShutWaitsForOpening(t *testing.T) {
	f := newPxFixture(t)
	v := newPxValue(f.now.Add(time.Minute))
	f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
	entered, release := make(chan struct{}), make(chan struct{})
	releaseNow := sync.OnceFunc(func() { close(release) })
	defer releaseNow()
	f.tp.open = func(proxy.Binding) (openProxy, error) {
		close(entered)
		<-release
		return nil, errors.New("listen: refused")
	}
	wipe := f.tp.wipe
	f.tp.wipe = func(r *request.Result) {
		time.Sleep(30 * time.Millisecond) // a slow wipe: Shut must wait for it
		wipe(r)
	}
	called := make(chan error, 1)
	go func() { _, err := f.call(mcp.ProxyCall{}); called <- err }()
	<-entered
	shut := make(chan struct{})
	go func() { f.tp.Shut(); close(shut) }()
	select {
	case <-shut:
		t.Fatal("Shut returned while a proxy was opening")
	case <-time.After(30 * time.Millisecond):
	}
	releaseNow()
	select {
	case <-shut:
	case <-time.After(5 * time.Second):
		t.Fatal("Shut did not return")
	}
	if !v.zeroed() {
		t.Error("Shut returned before the value was zeroed")
	}
	if err := <-called; !errors.Is(err, request.ErrProxyNotOpened) {
		t.Errorf("call: %v", err)
	}
}

// TestProxyCallEndsAtPending: a call that ends as its request goes
// pending gives nobody the request id: the ask ends (proxy_not_opened),
// its place is given back, and a proxy an approval opened meanwhile
// closes; a later approval opens nothing.
func TestProxyCallEndsAtPending(t *testing.T) {
	t.Run("approved meanwhile", func(t *testing.T) {
		f := newPxFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		var v pxValue
		f.asker.answer = func(n int) (*request.Outcome, error) {
			v = f.approve(n-1, f.now.Add(time.Minute))
			// Its Close returns only once the proxy's own end has been
			// taken (untilClosed): the call must not read the proxy's
			// address from the ask after it.
			p := f.opened[0]
			p.afterClose = func() {
				pxWaitFor(t, "untilClosed to finish it", func() bool {
					f.tp.mu.Lock()
					defer f.tp.mu.Unlock()
					return len(f.tp.byURL) == 0
				})
			}
			cancel()
			return &request.Outcome{Pending: true, RequestID: "req1"}, nil
		}
		if _, err := f.tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"}); !errors.Is(err, request.ErrProxyLate) {
			t.Fatalf("got %v", err)
		}
		if len(f.opened) != 1 || !f.opened[0].isClosed() || !v.zeroed() || f.places() != 0 {
			t.Errorf("opened %d, zeroed %v, places %d", len(f.opened), v.zeroed(), f.places())
		}
	})
	t.Run("refused meanwhile", func(t *testing.T) {
		f := newPxFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		f.asker.answer = func(n int) (*request.Outcome, error) {
			f.asker.late(n-1)("req1", nil, request.ErrDenied)
			cancel()
			return &request.Outcome{Pending: true, RequestID: "req1"}, nil
		}
		if _, err := f.tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"}); !errors.Is(err, request.ErrDenied) {
			t.Fatalf("got %v, want the refusal it was settled with", err)
		}
	})
	t.Run("approved after", func(t *testing.T) {
		f := newPxFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		f.asker.answer = func(n int) (*request.Outcome, error) {
			cancel()
			return pxPendingAnswer(n)
		}
		if _, err := f.tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"}); !errors.Is(err, request.ErrProxyLate) {
			t.Fatalf("got %v", err)
		}
		if f.places() != 0 {
			t.Errorf("places %d", f.places())
		}
		v := f.approve(0, f.now.Add(time.Minute))
		if !v.zeroed() || len(f.opened) != 0 {
			t.Errorf("zeroed %v, opened %d", v.zeroed(), len(f.opened))
		}
	})
}

// TestProxyRefusalWipesUnderLock: a value refused at its first check is
// zeroed before the holder's lock is let go, so nothing sees the ask
// settled while the value is whole.
func TestProxyRefusalWipesUnderLock(t *testing.T) {
	f := newPxFixture(t)
	i := f.pending()
	f.tp.OnStatus("held")
	wipe := f.tp.wipe
	locked := false
	f.tp.wipe = func(r *request.Result) {
		if f.tp.mu.TryLock() {
			f.tp.mu.Unlock()
		} else {
			locked = true
		}
		wipe(r)
	}
	v := f.approve(i, f.now.Add(time.Minute))
	if !v.zeroed() || !locked {
		t.Errorf("zeroed %v, under the lock %v", v.zeroed(), locked)
	}
}

// TestProxyEndedCallMidOpen: a call that ends while its approval is
// inside proxy.Open does not give its place back early (no fifth
// listener): the opening gives it back once it has closed the proxy at
// its second check.
func TestProxyEndedCallMidOpen(t *testing.T) {
	f := newPxFixture(t)
	for range 3 {
		f.pending()
	}
	ctx, cancel := context.WithCancel(context.Background())
	entered, release := make(chan struct{}), make(chan struct{})
	releaseNow := sync.OnceFunc(func() { close(release) })
	defer releaseNow()
	open := f.tp.open
	f.tp.open = func(b proxy.Binding) (openProxy, error) {
		close(entered)
		<-release
		return open(b)
	}
	var v pxValue
	approved := make(chan struct{})
	f.asker.answer = func(n int) (*request.Outcome, error) {
		go func() { defer close(approved); v = f.approve(n-1, f.now.Add(time.Minute)) }()
		<-entered
		cancel()
		return &request.Outcome{Pending: true, RequestID: fmt.Sprintf("req%d", n)}, nil
	}
	if _, err := f.tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"}); !errors.Is(err, request.ErrProxyLate) {
		t.Fatalf("got %v", err)
	}
	if n := f.places(); n != 4 {
		t.Errorf("places %d while it opens, want 4", n)
	}
	f.asker.answer = pxPendingAnswer
	if _, err := f.call(mcp.ProxyCall{}); !errors.Is(err, errProxyLimit) {
		t.Errorf("a fifth while it opens: %v", err)
	}
	releaseNow()
	<-approved
	if !f.opened[0].isClosed() || !v.zeroed() || f.places() != 3 {
		t.Errorf("closed %v, zeroed %v, places %d", f.opened[0].isClosed(), v.zeroed(), f.places())
	}
}

// TestProxySuspensionScoped: a suspension's close reaches only the
// proxies admitted before it. One admitted after the suspension ended,
// before the watch acted on it, stays open.
func TestProxySuspensionScoped(t *testing.T) {
	f := newPxFixture(t)
	p1, _ := f.openOne()
	pxWaitFor(t, "the watch to arm", func() bool { f.tp.mu.Lock(); defer f.tp.mu.Unlock(); return f.tp.looks >= 1 })
	time.Sleep(10 * time.Millisecond)
	// The watch is held at the lock while the agent is suspended and
	// resumed and a fresh proxy is admitted and opens.
	f.tp.mu.Lock()
	f.env.suspend()
	f.env.resume()
	p2 := &pxOpened{url: "http://127.0.0.1:1/fresh/", b: proxy.Binding{Value: []byte("v")}, done: make(chan struct{})}
	a := &proxyAsk{settled: true, place: true, open: &mcp.ProxyOpen{BaseURL: p2.url}, susp: f.env.env().WhenSuspended()}
	h := &heldProxy{p: p2, session: "s1", ask: a}
	f.tp.places++
	f.tp.byURL[p2.url] = h
	f.tp.wg.Add(1)
	go f.tp.untilClosed(p2.url, h)
	time.Sleep(20 * time.Millisecond) // the watch reaches the lock
	f.tp.mu.Unlock()
	pxWaitFor(t, "the first to close", p1.isClosed)
	time.Sleep(30 * time.Millisecond)
	if p2.isClosed() {
		t.Error("the proxy admitted after the suspension was closed")
	}
}

// TestProxyLinkStateRace: a vault.status that arrives while an MCP
// session's proxies are made reaches them, whichever comes first.
func TestProxyLinkStateRace(t *testing.T) {
	for range 200 {
		l := &sessionLink{s: session{Proxies: func(env proxyEnv, _ *request.Client, log *slog.Logger) *toolProxies {
			env.AdminAtAdmission = true // as the Windows service's
			return newToolProxies(env, &pxAsker{answer: pxPendingAnswer}, log)
		}}}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); l.proxyStatus("due") }()
		var px *toolProxies
		go func() { defer wg.Done(); px = l.startProxies(slog.New(slog.NewTextHandler(io.Discard, nil))) }()
		wg.Wait()
		px.mu.Lock()
		due := px.due
		px.mu.Unlock()
		if !due {
			t.Fatal("a status at the holder's making was lost")
		}
		px.Shut()
	}
}

// TestProxySuspendedAtFirstLook: a suspension that lands as the watch
// first looks at it (inside WhenSuspended) closes the proxy at once, not
// at the next tick (an hour here).
func TestProxySuspendedAtFirstLook(t *testing.T) {
	f := newPxFixture(t)
	// Call 1 is the admission's; call 2 the watch's first look.
	f.env.set(func(e *pxEnv) { e.suspendAt = 2 })
	p, _ := f.openOne()
	pxWaitFor(t, "the proxy to close", p.isClosed)
}

// TestProxyStatusBeforeOpen: once an approval is in, one fresh list and,
// only after it has answered, one vault.status decide: a list that
// refuses sends no status; held or due (a hold the connector was not
// told of) opens nothing, nor does a status that can't be had; the value
// is zeroed and the place given back. Ok opens. The same holds for a
// value answered within the call.
func TestProxyStatusBeforeOpen(t *testing.T) {
	for _, c := range []struct {
		name    string
		status  string
		err     error
		listErr error
		want    *request.Error
	}{
		{"list suspended", "ok", nil, leash.ErrSuspended, request.ErrSuspended},
		{"list held", "ok", nil, access.ErrOwnerCheck, request.ErrOwnerCheck},
		{"list no answer", "ok", nil, leash.ErrUnconfirmed, request.ErrProxyNotOpened},
		{"list no session", "ok", nil, leash.ErrNoSession, request.ErrProxyNotOpened},
		{"held", "held", nil, nil, request.ErrOwnerCheck},
		{"due", "due", nil, nil, request.ErrOwnerCheck},
		{"no answer", "", errors.New("vault_unreachable"), nil, request.ErrProxyNotOpened},
		{"not ok", "unknown", nil, nil, request.ErrProxyNotOpened},
		{"ok", "ok", nil, nil, nil},
	} {
		for _, late := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, late %v", c.name, late), func(t *testing.T) {
				f := newPxFixture(t)
				f.env.set(func(e *pxEnv) { e.status, e.statusErr, e.listErr = c.status, c.err, c.listErr })
				var v pxValue
				var err error
				if late {
					i := f.pending()
					v = f.approve(i, f.now.Add(time.Minute))
					_, _, err = f.tp.Status(context.Background(), "req1")
				} else {
					v = newPxValue(f.now.Add(time.Minute))
					f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
					_, err = f.call(mcp.ProxyCall{})
				}
				f.env.mu.Lock()
				asked, listed, order := f.env.statusAsked, f.env.listAsked, strings.Join(f.env.order, ",")
				f.env.mu.Unlock()
				wantAsked, wantOrder := 1, "list,status"
				if c.listErr != nil {
					wantAsked, wantOrder = 0, "list"
				}
				if asked != wantAsked || listed != 1 || order != wantOrder {
					t.Errorf("vault.status asked %d times, leash.grant.list %d, in the order %s (want %s)", asked, listed, order, wantOrder)
				}
				if c.want == nil {
					if err != nil || len(f.opened) != 1 {
						t.Errorf("not opened: %v", err)
					}
					return
				}
				if !errors.Is(err, c.want) || !v.zeroed() || len(f.opened) != 0 || f.places() != 0 {
					t.Errorf("%v (want %v), zeroed %v, opened %d, places %d", err, c.want, v.zeroed(), len(f.opened), f.places())
				}
			})
		}
	}
}

// TestProxyMissedSuspension: a suspension the grants learned only out of
// order (86, after the resume at 87) voids the calls admitted under a
// lower grant_seq and closes the proxies they opened (on a check); calls
// admitted under the resume's grant_seq open and stay.
func TestProxyMissedSuspension(t *testing.T) {
	f := newPxFixture(t)
	f.env.set(func(e *pxEnv) { e.grantSeq = 80 })
	p1, _ := f.openOne()
	before := f.pending()
	f.env.set(func(e *pxEnv) { e.grantSeq = 87 }) // the resume, applied
	after := f.pending()
	f.env.set(func(e *pxEnv) { e.missedSeq = 86 }) // then the suspension, late
	v := f.approve(before, f.now.Add(time.Minute))
	if !v.zeroed() || len(f.opened) != 1 {
		t.Errorf("admitted at 80: zeroed %v, opened %d", v.zeroed(), len(f.opened))
	}
	if _, _, err := f.tp.Status(context.Background(), fmt.Sprintf("req%d", before+1)); !errors.Is(err, request.ErrSuspended) {
		t.Errorf("check_status: %v", err)
	}
	if v := f.approve(after, f.now.Add(time.Minute)); v.zeroed() || len(f.opened) != 2 {
		t.Errorf("admitted at 87: zeroed %v, opened %d", v.zeroed(), len(f.opened))
	}
	p2 := f.opened[1]
	p3, _ := f.openOne()
	f.tp.Check()
	pxWaitFor(t, "the one admitted at 80 to close", p1.isClosed)
	time.Sleep(20 * time.Millisecond)
	if p2.isClosed() || p3.isClosed() {
		t.Error("one admitted at 87 was closed")
	}
}

// TestProxyCountsReadBeforeChecks: a hold that lands while the admission
// checks run (inside Held) is one since the admission: the call's
// approval is voided.
func TestProxyCountsReadBeforeChecks(t *testing.T) {
	f := newPxFixture(t)
	f.env.set(func(e *pxEnv) {
		e.onHeld = func(e *pxEnv) { e.holdCount++; e.onHeld = nil }
	})
	i := f.pending()
	v := f.approve(i, f.now.Add(time.Minute))
	if !v.zeroed() || len(f.opened) != 0 {
		t.Errorf("zeroed %v, opened %d", v.zeroed(), len(f.opened))
	}
}

// TestProxyEndedCallFailedOpen: a call that ends while its approval's
// proxy.Open fails gives its place back once, after the failure.
func TestProxyEndedCallFailedOpen(t *testing.T) {
	f := newPxFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	entered, release := make(chan struct{}), make(chan struct{})
	releaseNow := sync.OnceFunc(func() { close(release) })
	defer releaseNow()
	f.tp.open = func(proxy.Binding) (openProxy, error) {
		close(entered)
		<-release
		return nil, errors.New("listen: refused")
	}
	approved := make(chan struct{})
	f.asker.answer = func(n int) (*request.Outcome, error) {
		go func() { defer close(approved); f.approve(n-1, f.now.Add(time.Minute)) }()
		<-entered
		cancel()
		return &request.Outcome{Pending: true, RequestID: fmt.Sprintf("req%d", n)}, nil
	}
	if _, err := f.tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"}); !errors.Is(err, request.ErrProxyLate) {
		t.Fatalf("got %v", err)
	}
	if n := f.places(); n != 1 {
		t.Errorf("places %d while it opens, want 1", n)
	}
	releaseNow()
	<-approved
	if n := f.places(); n != 0 {
		t.Errorf("places %d after the failure, want 0", n)
	}
}

// TestProxyEndedCallDuringClose: a call that ends while its proxy is
// closed at the second check does not give the place back during the
// close: the opening does, after it.
func TestProxyEndedCallDuringClose(t *testing.T) {
	f := newPxFixture(t)
	for range 3 {
		f.pending()
	}
	ctx, cancel := context.WithCancel(context.Background())
	open := f.tp.open
	closing, returned := make(chan struct{}), make(chan struct{})
	placesInClose := -1
	f.tp.open = func(b proxy.Binding) (openProxy, error) {
		p, err := open(b)
		p.(*pxOpened).onClose = func() {
			close(closing)
			<-returned // the call has ended meanwhile
			placesInClose = f.places()
		}
		f.env.set(func(e *pxEnv) { e.held = true }) // refused at the second check
		return p, err
	}
	approved := make(chan struct{})
	f.asker.answer = func(n int) (*request.Outcome, error) {
		go func() { defer close(approved); f.approve(n-1, f.now.Add(time.Minute)) }()
		<-closing
		cancel()
		return &request.Outcome{Pending: true, RequestID: fmt.Sprintf("req%d", n)}, nil
	}
	_, _ = f.tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"})
	close(returned)
	<-approved
	if placesInClose != 4 {
		t.Errorf("places during the close: %d, want 4", placesInClose)
	}
	if n := f.places(); n != 3 {
		t.Errorf("places after: %d, want 3", n)
	}
}

// TestProxyStatusOrdered: a vault.status is applied to the proxies under
// the link's lock, so a later one waits for it.
func TestProxyStatusOrdered(t *testing.T) {
	l := &sessionLink{s: session{Proxies: func(env proxyEnv, _ *request.Client, log *slog.Logger) *toolProxies {
		env.AdminAtAdmission = true // as the Windows service's
		return newToolProxies(env, &pxAsker{answer: pxPendingAnswer}, log)
	}}}
	px := l.startProxies(slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer px.Shut()
	px.mu.Lock() // the holder is busy: OnStatus waits
	done := make(chan struct{})
	go func() { l.proxyStatus("due"); close(done) }()
	time.Sleep(20 * time.Millisecond)
	free := l.pxMu.TryLock()
	if free {
		l.pxMu.Unlock()
	}
	px.mu.Unlock()
	<-done
	if free {
		t.Error("the link's lock was free while a status was applied")
	}
}

// TestProxyEndedCallStatusRefused: a call that ends while the vault.status
// before its opening is asked, which then refuses, gives the place back.
func TestProxyEndedCallStatusRefused(t *testing.T) {
	f := newPxFixture(t)
	in, gate := make(chan struct{}), make(chan struct{})
	f.env.set(func(e *pxEnv) { e.status, e.statusIn, e.statusGo = "held", in, gate })
	ctx, cancel := context.WithCancel(context.Background())
	approved := make(chan struct{})
	var v pxValue
	f.asker.answer = func(n int) (*request.Outcome, error) {
		go func() { defer close(approved); v = f.approve(n-1, f.now.Add(time.Minute)) }()
		<-in
		cancel()
		return &request.Outcome{Pending: true, RequestID: fmt.Sprintf("req%d", n)}, nil
	}
	if _, err := f.tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"}); !errors.Is(err, request.ErrProxyLate) {
		t.Fatalf("got %v", err)
	}
	if n := f.places(); n != 1 {
		t.Errorf("places %d while the status is asked, want 1", n)
	}
	close(gate)
	<-approved
	if n := f.places(); n != 0 || !v.zeroed() || len(f.opened) != 0 {
		t.Errorf("places %d, zeroed %v, opened %d", n, v.zeroed(), len(f.opened))
	}
}

// TestProxyLinkStateInWindow: a vault.status that arrives while the
// holder being made is given the last state (held at its own lock there)
// waits, and reaches it.
func TestProxyLinkStateInWindow(t *testing.T) {
	made := make(chan *toolProxies, 1)
	l := &sessionLink{ownerCheck: "ok", s: session{Proxies: func(env proxyEnv, _ *request.Client, log *slog.Logger) *toolProxies {
		env.AdminAtAdmission = true // as the Windows service's
		px := newToolProxies(env, &pxAsker{answer: pxPendingAnswer}, log)
		px.mu.Lock() // startProxies stops in its OnStatus("ok")
		made <- px
		return px
	}}}
	started := make(chan *toolProxies)
	go func() { started <- l.startProxies(slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	px := <-made
	status := make(chan struct{})
	go func() { l.proxyStatus("due"); close(status) }()
	time.Sleep(50 * time.Millisecond) // it waits, or it has been lost
	px.mu.Unlock()
	<-started
	<-status
	defer px.Shut()
	px.mu.Lock()
	due := px.due
	px.mu.Unlock()
	if !due {
		t.Fatal("a status at the holder's making was lost")
	}
}

// TestProxyStatusBarrier: what arrives before the status's answer is
// seen: a suspension, then the answer ok, opens nothing.
func TestProxyStatusBarrier(t *testing.T) {
	f := newPxFixture(t)
	f.env.set(func(e *pxEnv) {
		e.statusDo = func(e *pxEnv) {
			if !e.susp {
				e.susp = true
				close(e.suspCh)
			}
		}
	})
	i := f.pending()
	v := f.approve(i, f.now.Add(time.Minute))
	if !v.zeroed() || len(f.opened) != 0 || f.places() != 0 {
		t.Errorf("zeroed %v, opened %d, places %d", v.zeroed(), len(f.opened), f.places())
	}
	if _, _, err := f.tp.Status(context.Background(), fmt.Sprintf("req%d", i+1)); !errors.Is(err, request.ErrSuspended) {
		t.Errorf("check_status: %v", err)
	}
}

// TestProxyHoldBetweenChecks: a hold that starts after the fresh list
// has answered, before the vault.status is sent, opens nothing: the
// status, sent after the list's answer, shows it (GC #32319).
func TestProxyHoldBetweenChecks(t *testing.T) {
	for _, late := range []bool{true, false} {
		t.Run(fmt.Sprintf("late %v", late), func(t *testing.T) {
			f := newPxFixture(t)
			f.env.set(func(e *pxEnv) {
				e.listDo = func(e *pxEnv) { e.status = "held" }
			})
			var v pxValue
			var err error
			if late {
				i := f.pending()
				v = f.approve(i, f.now.Add(time.Minute))
				_, _, err = f.tp.Status(context.Background(), "req1")
			} else {
				v = newPxValue(f.now.Add(time.Minute))
				f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
				_, err = f.call(mcp.ProxyCall{})
			}
			if !errors.Is(err, request.ErrOwnerCheck) || !v.zeroed() || len(f.opened) != 0 || f.places() != 0 {
				t.Errorf("%v, zeroed %v, opened %d, places %d", err, v.zeroed(), len(f.opened), f.places())
			}
		})
	}
}

// TestProxyStatusShut: Shut does not wait for the checks before an
// opening, whichever is under way (the list, or the status after it):
// they are given up, nothing opens, and the call answers ErrStopped.
func TestProxyStatusShut(t *testing.T) {
	for _, c := range []struct {
		name  string
		set   func(e *pxEnv)
		asked func(e *pxEnv) bool
	}{
		{"the administrator check waits", func(e *pxEnv) { e.adminOn, e.adminCtx = true, true }, func(e *pxEnv) bool { return e.adminAsked == 1 }},
		{"the list waits", func(e *pxEnv) { e.listCtx = true }, func(e *pxEnv) bool { return e.listAsked == 1 }},
		{"the status waits", func(e *pxEnv) { e.statusCtx = true }, func(e *pxEnv) bool { return e.statusAsked == 1 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPxFixture(t)
			f.env.set(c.set)
			v := newPxValue(f.now.Add(time.Minute))
			f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
			got := make(chan error, 1)
			go func() { _, err := f.call(mcp.ProxyCall{}); got <- err }()
			pxWaitFor(t, "the check to be asked", func() bool { f.env.mu.Lock(); defer f.env.mu.Unlock(); return c.asked(f.env) })
			shut := make(chan struct{})
			go func() { f.tp.Shut(); close(shut) }()
			select {
			case <-shut:
			case <-time.After(5 * time.Second):
				t.Fatal("Shut waited for the checks")
			}
			if err := <-got; err != request.ErrStopped || len(f.opened) != 0 || !v.zeroed() {
				t.Errorf("%v, opened %d, zeroed %v", err, len(f.opened), v.zeroed())
			}
		})
	}
}

// TestProxyStatusCallEnded: a call that ends while the status before its
// opening is asked answers proxy_late, not proxy_not_opened.
func TestProxyStatusCallEnded(t *testing.T) {
	f := newPxFixture(t)
	f.env.set(func(e *pxEnv) { e.statusCtx = true })
	v := newPxValue(f.now.Add(time.Minute))
	f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan error, 1)
	go func() {
		_, err := f.tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"})
		got <- err
	}()
	pxWaitFor(t, "the status to be asked", func() bool { f.env.mu.Lock(); defer f.env.mu.Unlock(); return f.env.statusAsked == 1 })
	cancel()
	// proxy_not_opened either way; the text says the call had ended.
	if err := <-got; err != request.ErrProxyLate {
		t.Errorf("got %v, want ErrProxyLate's text", err)
	}
	if len(f.opened) != 0 || !v.zeroed() || f.places() != 0 {
		t.Errorf("opened %d, zeroed %v, places %d", len(f.opened), v.zeroed(), f.places())
	}
}

// TestProxyAdminBeforeOpen: the service's administrator check is the
// first of the checks before opening, for a late approval and one within
// the call: nothing else is asked unless it is clear, and its refusal is
// answered as it is, the value zeroed.
func TestProxyAdminBeforeOpen(t *testing.T) {
	for _, c := range []struct {
		name string
		ans  *request.Error
	}{
		{"clear", nil},
		{"the member", mcp.MemberIsAdmin()},
		{"the service's accounts", &request.Error{Code: "service_account_admin", Text: "service"}},
		{"not checked", &request.Error{Code: request.ErrProxyNotOpened.Code, Text: "not checked"}},
	} {
		for _, late := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, late %v", c.name, late), func(t *testing.T) {
				f := newPxFixture(t)
				f.env.set(func(e *pxEnv) { e.adminOn, e.adminErr = true, c.ans })
				var v pxValue
				var err error
				if late {
					i := f.pending()
					v = f.approve(i, f.now.Add(time.Minute))
					_, _, err = f.tp.Status(context.Background(), "req1")
				} else {
					v = newPxValue(f.now.Add(time.Minute))
					f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
					_, err = f.call(mcp.ProxyCall{})
				}
				f.env.mu.Lock()
				admin, order := f.env.adminAsked, strings.Join(f.env.order, ",")
				f.env.mu.Unlock()
				if c.ans == nil {
					if err != nil || len(f.opened) != 1 || admin != 1 || order != "admin,list,status" {
						t.Errorf("%v, opened %d, admin %d, order %q", err, len(f.opened), admin, order)
					}
					return
				}
				var re *request.Error
				if !errors.As(err, &re) || re.Code != c.ans.Code || re.Text != c.ans.Text || admin != 1 || order != "admin" ||
					!v.zeroed() || len(f.opened) != 0 || f.places() != 0 {
					t.Errorf("%v, admin %d, order %q, zeroed %v, opened %d, places %d", err, admin, order, v.zeroed(), len(f.opened), f.places())
				}
			})
		}
	}
}

// TestProxyAdminCallEnded: a call that ends while the administrator check
// is made answers proxy_late, unless the check found the member an
// administrator, which is said whatever else happened.
func TestProxyAdminCallEnded(t *testing.T) {
	for _, c := range []struct {
		name string
		ans  *request.Error
		want *request.Error
	}{
		{"not checked", &request.Error{Code: request.ErrProxyNotOpened.Code, Text: "not checked"}, request.ErrProxyLate},
		{"the member", mcp.MemberIsAdmin(), mcp.MemberIsAdmin()},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPxFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f.env.set(func(e *pxEnv) {
				e.adminOn, e.adminErr = true, c.ans
				e.adminDo = func(context.Context) { cancel() }
			})
			v := newPxValue(f.now.Add(time.Minute))
			f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
			_, err := f.tp.Open(ctx, mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"})
			var re *request.Error
			if !errors.As(err, &re) || re.Code != c.want.Code || re.Text != c.want.Text {
				t.Errorf("got %v, want %v", err, c.want)
			}
			if len(f.opened) != 0 || !v.zeroed() || f.places() != 0 {
				t.Errorf("opened %d, zeroed %v, places %d", len(f.opened), v.zeroed(), f.places())
			}
		})
	}
}

// TestProxyAdmissionChannel: admission judges a suspension by the channel
// it reads (closed here while Suspended still says no): refused.
func TestProxyAdmissionChannel(t *testing.T) {
	f := newPxFixture(t)
	f.env.set(func(e *pxEnv) { close(e.suspCh) })
	if _, err := f.call(mcp.ProxyCall{}); !errors.Is(err, request.ErrSuspended) {
		t.Errorf("got %v, want suspended", err)
	}
	if n := f.asker.count(); n != 0 {
		t.Errorf("%d requests sent", n)
	}
}

// TestStatusFailureLogged: the log names why the status failed from a
// fixed set, never the error's text.
func TestStatusFailureLogged(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "no_answer"},
		{fmt.Errorf("wrapped: %w", context.Canceled), "no_answer"},
		{access.ErrStatusRefused, "refused"},
		{&access.Error{Code: "vault_unreachable", Text: "from the vault"}, "unreadable"},
		{errors.New("anything else"), "unreachable"},
	} {
		if got := statusFailure(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}

// TestProxyApprovalBound: an approval opens a proxy only within
// ApprovalTTL, the seconds asked (900 if none) and a minute of its
// request's making, on the clock that counts sleep, at each of the three
// checks (before the vault is asked, after its answers, once open): at
// the bound it opens, past it nothing opens or what opened closes
// (proxy_not_opened), the value zeroed and the place given back. With no
// reading of that clock, at the making or now, nothing opens.
func TestProxyApprovalBound(t *testing.T) {
	for _, c := range []struct {
		seconds int
		bound   time.Duration
	}{
		{0, 5*time.Minute + 900*time.Second + time.Minute},
		{60, 5*time.Minute + 60*time.Second + time.Minute},
		{3600, 5*time.Minute + 3600*time.Second + time.Minute},
	} {
		// past: the check (1, 2 or 3) at which the bound has passed, 0
		// for none.
		for past := 0; past <= 3; past++ {
			t.Run(fmt.Sprintf("seconds %d, past at check %d", c.seconds, past), func(t *testing.T) {
				f := newPxFixture(t)
				const sent = 7 * time.Hour
				var reads int
				f.tp.awake = func() (time.Duration, error) {
					reads++ // under the holder's lock
					if reads == past {
						return sent + c.bound + time.Nanosecond, nil
					}
					return sent + c.bound, nil
				}
				v := newPxValue(f.now.Add(time.Minute))
				v.res.Proxy.SentAwake = sent
				f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
				_, err := f.call(mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com", Seconds: c.seconds})
				if past == 0 {
					if err != nil || len(f.opened) != 1 || reads != 3 {
						t.Errorf("at the bound: %v, opened %d, read %d times", err, len(f.opened), reads)
					}
					return
				}
				closed := past < 3 || len(f.opened) == 1 && chanClosed(f.opened[0].done)
				if !errors.Is(err, request.ErrProxyExpired) || !v.zeroed() || !closed || f.places() != 0 || reads != past {
					t.Errorf("past it: %v, zeroed %v, opened %d (closed %v), places %d, read %d times", err, v.zeroed(), len(f.opened), closed, f.places(), reads)
				}
			})
		}
	}
	for _, c := range []struct {
		name   string
		sentOK bool
		nowErr error
	}{
		{"no reading at the making", false, nil},
		{"no reading now", true, awake.ErrNoClock},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPxFixture(t)
			f.tp.awake = func() (time.Duration, error) { return 0, c.nowErr }
			v := newPxValue(f.now.Add(time.Minute))
			v.res.Proxy.SentAwakeOK = c.sentOK
			f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
			_, err := f.call(mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"})
			if err != request.ErrProxyNotOpened || !v.zeroed() || len(f.opened) != 0 || f.places() != 0 {
				t.Errorf("%v, zeroed %v, opened %d, places %d", err, v.zeroed(), len(f.opened), f.places())
			}
		})
	}
}

// TestProxyAwakeClock: the holder judges the bound on awake.Now, the
// clock that counts sleep.
func TestProxyAwakeClock(t *testing.T) {
	tp := newToolProxies(proxyEnv{}, &pxAsker{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	got, err := tp.awake()
	want, werr := awake.Now()
	if err != nil || werr != nil || got > want || want-got > time.Second {
		t.Errorf("the holder's clock read %v (%v), awake.Now %v (%v)", got, err, want, werr)
	}
}

// TestProxyChecksCallDeadline: the checks before opening an approval
// given within the call end with the call's budget (Outcome.Deadline,
// AG9), not a fresh statusWait after it, whichever of the two waits:
// nothing opens, the value is zeroed and the place given back.
func TestProxyChecksCallDeadline(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(e *pxEnv)
	}{
		{"the status waits", func(e *pxEnv) { e.statusCtx = true }},
		{"the list waits", func(e *pxEnv) { e.listCtx = true }},
		{"the administrator check waits", func(e *pxEnv) { e.adminOn, e.adminCtx = true, true }},
		// Both answer ok, but only once the budget has ended.
		{"both answer after it", func(e *pxEnv) {
			e.statusDo = func(*pxEnv) { time.Sleep(200 * time.Millisecond) }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPxFixture(t)
			f.env.set(c.set)
			v := newPxValue(f.now.Add(time.Minute))
			deadline := time.Now().Add(100 * time.Millisecond)
			f.asker.answer = func(int) (*request.Outcome, error) {
				return &request.Outcome{Result: v.res, RequestID: "now1", Deadline: deadline}, nil
			}
			done := make(chan error, 1)
			go func() {
				_, err := f.call(mcp.ProxyCall{ItemID: pxItem, FieldID: "k", Host: "api.example.com"})
				done <- err
			}()
			var err error
			select {
			case err = <-done:
			case <-time.After(time.Until(deadline) + 5*time.Second):
				// Well short of statusWait: the checks did not stop at
				// the call's deadline.
				t.Fatal("the call had not returned 5 s after its deadline")
			}
			if err != request.ErrProxyNotOpened || !v.zeroed() || len(f.opened) != 0 || f.places() != 0 {
				t.Errorf("%v, zeroed %v, opened %d, places %d", err, v.zeroed(), len(f.opened), f.places())
			}
			// A check that waited ended at the call's deadline, not
			// otherwise (the statusWait bound, or a cancel).
			f.env.mu.Lock()
			waited, werr := f.env.listCtx || f.env.statusCtx || f.env.adminCtx, f.env.waitErr
			f.env.mu.Unlock()
			if waited && !errors.Is(werr, context.DeadlineExceeded) {
				t.Errorf("the waiting check's context ended with %v, want its deadline", werr)
			}
		})
	}
}

// TestProxyStatusFailureLog: a vault.status that fails before an opening
// is logged once, with why from the fixed set and nothing of the error.
func TestProxyStatusFailureLog(t *testing.T) {
	f := newPxFixture(t)
	var buf bytes.Buffer
	var mu sync.Mutex
	f.tp.log = slog.New(slog.NewTextHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	f.env.set(func(e *pxEnv) { e.statusErr = errors.New("text from the vault") })
	v := newPxValue(f.now.Add(time.Minute))
	f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
	if _, err := f.call(mcp.ProxyCall{}); err != request.ErrProxyNotOpened {
		t.Errorf("got %v", err)
	}
	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if strings.Count(out, "vault.status before it failed") != 1 || !strings.Contains(out, "why=unreachable") || strings.Contains(out, "text from the vault") {
		t.Errorf("log: %q", out)
	}
}

// TestProxyListFailureLog: a leash.grant.list that fails before an
// opening is logged once, with why from the fixed set and nothing of the
// error (the vault's code included).
func TestProxyListFailureLog(t *testing.T) {
	f := newPxFixture(t)
	var buf bytes.Buffer
	var mu sync.Mutex
	f.tp.log = slog.New(slog.NewTextHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	f.env.set(func(e *pxEnv) {
		e.listErr = fmt.Errorf("%w (the vault answered %s)", leash.ErrUnconfirmed, "code_from_the_vault")
	})
	v := newPxValue(f.now.Add(time.Minute))
	f.asker.answer = func(int) (*request.Outcome, error) { return &request.Outcome{Result: v.res, RequestID: "now1"}, nil }
	if _, err := f.call(mcp.ProxyCall{}); err != request.ErrProxyNotOpened {
		t.Errorf("got %v", err)
	}
	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if strings.Count(out, "leash.grant.list before it failed") != 1 || !strings.Contains(out, "why=unconfirmed") || strings.Contains(out, "code_from_the_vault") {
		t.Errorf("log: %q", out)
	}
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}
