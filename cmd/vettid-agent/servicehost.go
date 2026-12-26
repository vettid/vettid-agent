package main

// The connector service's host (AGENT-PLAN §6 A3.10b; AGENT-SEPARATE-ACCOUNT
// §2, §5): it holds the pairing's state directory, takes the channel's
// admitted clients and runs each one's operation: an MCP session for a
// stub (one at a time), the status, and the elevated pair and forget. It
// stops a while after the last client leaves, unless something holds it
// (runs, A3.10c). The platform's service glue (service_windows.go) gives
// it the clients and stops it.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/filexfer"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/protect"
	"github.com/vettid/vettid-agent/internal/state"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// The service's answer to tools while it holds no finished pairing
// (chosen; not in the spec).
const (
	codeNotPaired = "not_paired"
	textNotPaired = "This connector is not paired with your vault yet. Ask your administrator to run `vettid-agent pair --name <name>` as administrator, as the README says."
)

// defaultIdleStop is how long the service runs once nothing holds it
// (chosen; not in the spec: "a while", AGENT-SEPARATE-ACCOUNT §5).
const defaultIdleStop = 5 * time.Minute

var (
	// requestWait bounds status, forget and pair until their request
	// line is read (status and forget for their whole exchange), so that
	// a client that says nothing holds neither a place nor the stop
	// (chosen; not in the spec).
	requestWait = 10 * time.Second
	// preemptWait bounds how long an administrator's pair or forget waits
	// for the stub's session it ended (chosen; not in the spec; the
	// session's own stop is bounded by 2 × mcpStopWait).
	preemptWait = 10 * time.Second
)

// hostConn is one admitted client of the channel.
type hostConn struct {
	rw          io.ReadWriter
	op          channel.Op
	accept      func() error          // the operation may start
	refuse      func(err error) error // refused, and closed
	close       func() error          // may be called more than once
	setDeadline func(time.Time) error
	// admin says the client is an elevated administrator, by the proof
	// pair takes (channel.Admit): User Account Control in force and the
	// member not the built-in Administrator.
	admin bool
	// user is the client's token user, as the channel read it (a SID on
	// Windows; empty where the channel does not give it): the caller a
	// kept run is bound to (callerOf).
	user string
}

// fileConn is a client's connection as the file store reads it: its one
// deadline serves for reads and writes.
type fileConn struct{ c *hostConn }

func (f fileConn) Read(p []byte) (int, error)         { return f.c.rw.Read(p) }
func (f fileConn) Write(p []byte) (int, error)        { return f.c.rw.Write(p) }
func (f fileConn) SetReadDeadline(t time.Time) error  { return f.c.setDeadline(t) }
func (f fileConn) SetWriteDeadline(t time.Time) error { return f.c.setDeadline(t) }

// callerKey is the context key of the caller a stub's MCP session serves.
type callerKey struct{}

// withCaller is ctx serving the stub whose token user is user.
func withCaller(ctx context.Context, user string) context.Context {
	return context.WithValue(ctx, callerKey{}, user)
}

// callerOf is the token user of the stub a tool call came from; empty if
// none is known (then no kept run is read).
func callerOf(ctx context.Context) string {
	s, _ := ctx.Value(callerKey{}).(string)
	return s
}

// hostLink is the vault link (sessionLink) the host serves its stubs on,
// for the one paired record, from the first stub's arrival. It is kept
// while a stub is attached or its runs keep something (a run waiting
// for the vault, starting, running, or answered within answerKept), so
// a run the member approves after the stub has left still starts, and
// its answer is there for the next stub (AGENT-SEPARATE-ACCOUNT §5,
// "When the stub leaves"). It is closed, and everything it kept zeroed,
// once neither holds, when its vault connection stops, before a pair or
// forget runs, and when the host stops.
type hostLink struct {
	l   *sessionLink
	rec *pairing.Record
	// attached, closing: under the host's mu.
	attached bool
	closing  bool
	closed   chan struct{} // closed once the link is closed and dropped
}

// keeps says whether the link's runs keep something.
func (hl *hostLink) keeps() bool {
	k, ok := hl.l.runs.(interface{ Kept() int })
	return ok && k.Kept() > 0
}

// serviceProtectors is the service's protector choice for its state in
// dir: the platform protector, never a terminal prompt, and no passphrase
// source. The source must be marked unset (FD -1) here, as the command-line
// flags do: its zero value names descriptor 0, which pairing would take
// for a --passphrase-fd given, and refuse the platform protector.
func serviceProtectors(dir string) *pairing.Protectors {
	return &pairing.Protectors{NoPrompt: true, Dir: dir, Source: protect.PassphraseSource{FD: -1}}
}

// serviceHost runs one pairing's connector service.
type serviceHost struct {
	// Dir is the state directory, private to the service's account.
	Dir string
	// Files keeps the files the channel's file operation carries (a git
	// transfer's bundle); set only when transfers are on (AGENT-PLAN
	// A3.10e), in a folder of the service's own that no runner reads.
	// Nil: the operation is refused.
	Files *filexfer.Store
	// AccessMinutes is the access session asked for (mcp's
	// --access-minutes; the service's configuration).
	AccessMinutes int
	// IdleStop is how long the host keeps running with nothing holding
	// it; 0 means defaultIdleStop.
	IdleStop time.Duration
	Log      *slog.Logger
	// Protectors gives the state's protector (DPAPI of the service's
	// account on Windows). It never prompts.
	Protectors *pairing.Protectors
	// NewProtector, if set, picks the protector for a new pairing in
	// place of Protectors.New (on Linux, the key's seam: the data key
	// comes with a later part of A5.6).
	NewProtector func() (state.Protector, string, error)
	// Slots is the service's run slots, which the live query reads
	// (*runslots.Slots on Windows). With none, the live query answers an
	// error, so the elevated sweep ends nothing.
	Slots liveSlots
	// SetRunners stores the runners op's passwords (slot 1, then slot 2;
	// it does not keep or clear them) on Windows; nil where runs are not
	// built, and the op is refused.
	SetRunners func(pws [][]byte) error
	// RunnersStored reports whether a generation of runner passwords is in
	// the store (the runners op with no passwords); nil where runs are not
	// built.
	RunnersStored func() (bool, error)
	// ClearTaskHold ends a hold on runs kept because a run account was
	// not denied scheduled tasks, once the service's own check of the
	// entries passes; it says whether there was one. Nil where runs in
	// separate accounts are not built.
	ClearTaskHold func() (bool, error)
	// MemberAdmin, if set, says whether the run helper's newest result
	// makes the member an administrator (Linux): read again when a session
	// is claimed, so a result that came between the channel's admission
	// and the session is not missed (§11.3).
	MemberAdmin func() bool
	// MemberAdminSeen, if set, is told each time the channel refuses the
	// member because its token holds Administrators (Windows:
	// adminRefusals): Serve then runs memberFoundAdmin.
	MemberAdminSeen <-chan struct{}
	// AbortRuns, if set, ends every run of the member's in flight, its
	// process tree ended and its slot cleaned up (Windows:
	// serviceSlots.abortMemberRuns). The func it returns is called once
	// the member's link is closed.
	AbortRuns func() (linkClosed func())
	// runnersMu serializes the runners op (handle).
	runnersMu sync.Mutex
	// ShareAccounts gives the share op's plan: the pairing's two runner
	// accounts' SIDs and the member's (Windows); nil where shares are not
	// built, and the op is refused.
	ShareAccounts func() (channel.SharePlan, error)
	// ShareHoldRuns keeps new runs from starting for the length of a share
	// op, and is refused while a run is live or a run's end is not
	// confirmed (runslots.Slots.HoldForShare); nil where there are no run
	// slots.
	ShareHoldRuns func() (release func(), err error)
	// ShareOwn are the connector's own folders, which a share may not be,
	// hold, or be inside (AGENT-PLAN A5.5a).
	ShareOwn []string
	// shareMu serializes the share op (handle).
	shareMu sync.Mutex
	// KeyLine is what status says of the keys where the protector's name
	// is not enough (Linux: the systemd credential, sealed to a TPM 2.0 or
	// to the host key only); "" says nothing more.
	KeyLine string
	// KeyNotPaired is what status adds when there is no pairing: the sealed
	// key stays until an elevated forget (AGENT-PLAN §4.2, "Wipe in the
	// separate-account mode").
	KeyNotPaired string
	// SlotLines is what status says of the run slots (Windows) and of a
	// refusal of runs and proxies (Linux); nil says nothing.
	SlotLines func() []string
	// RunLine is what status tells an elevated administrator of the run
	// configuration (Windows); nil says nothing.
	RunLine func() string
	// runs is the platform's run starter (Windows: *serviceSlots), for
	// the runtest build's test operation; nil where runs are not built.
	runs any
	// ToolRuns gives an MCP session's runs (session.Runs); nil where
	// runs are not built.
	ToolRuns func(*request.Client) mcp.Runs
	// ToolProxies gives an MCP session's proxies (session.Proxies), with
	// the service's administrator check at each opening where it makes
	// one (proxyEnv.CheckAdmin); nil where proxies are not offered.
	ToolProxies func(proxyEnv, *request.Client, *slog.Logger) *toolProxies
	// pairOptions adjusts a pairing's options (tests).
	pairOptions func(*pairing.Options)
	// resolve replaces Protectors.Resolve, and runSessionFn session.run
	// (tests).
	resolve      state.Resolver
	runSessionFn func(context.Context, session) error
	// dropLinkHook, when set, is called by dropLink before it takes the
	// host's lock, and linkDownHook by a link's watcher once its vault
	// connection has stopped, before it closes the link, and
	// linkDroppedHook once that close has returned (tests).
	dropLinkHook    func(*hostLink)
	linkDownHook    func(*hostLink)
	linkDroppedHook func(*hostLink)

	store *state.Store

	mu sync.Mutex
	// The stub's session, if one runs: end ends it, and done is closed
	// once it has.
	mcpActive bool
	mcpEnd    context.CancelFunc
	mcpDone   chan struct{}
	exclusive bool // pair or forget runs, or waits for the stub's session to end
	holds     int  // clients being served, and what else holds the host
	conns     map[*hostConn]struct{}
	closing   bool            // closeAll ran: a client handed over later is closed at once
	mgr       *access.Manager // the stub's session's access manager, while it runs
	idle      chan struct{}

	// link is the vault link stubs are served on, while it is kept;
	// linkCtx is the host's context, which it runs under.
	link    *hostLink
	linkCtx context.Context
}

func (h *serviceHost) resolver() state.Resolver {
	if h.resolve != nil {
		return h.resolve
	}
	return h.Protectors.Resolve
}

// newProtector picks the protector for a new pairing.
func (h *serviceHost) newProtector() (state.Protector, string, error) {
	if h.NewProtector != nil {
		return h.NewProtector()
	}
	return h.Protectors.New()
}

// Hold keeps the host from stopping until the matching Release: each
// client, and (A3.10c) each run in flight and each run answer still kept.
func (h *serviceHost) Hold() {
	h.mu.Lock()
	h.holds++
	h.mu.Unlock()
}

// Release ends one Hold. When nothing holds the host any more, its idle
// time starts.
func (h *serviceHost) Release() {
	h.mu.Lock()
	h.holds--
	if h.holds < 0 {
		h.mu.Unlock()
		panic("serviceHost: Release without Hold")
	}
	zero := h.holds == 0
	h.mu.Unlock()
	if zero {
		select {
		case h.idle <- struct{}{}:
		default:
		}
	}
}

// Held reports how many holds the host has (status, tests).
func (h *serviceHost) Held() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.holds
}

// hostDecoded, set only by tests, sees each record loadRecord decodes.
var hostDecoded func(*pairing.Record)

// Resumed tells the stub's session, if one runs, that the computer
// resumed from sleep (a power event, or the clocks' gap): its access
// session is unknown until a vault.status answers (AGENT-SEPARATE-ACCOUNT
// §5), and, on that evidence, the proxy calls not yet approved are void
// (access.Manager.Doubt; AGENT-PLAN §4.9). It reports whether a session
// ran. A session started later checks its saved session at start anyway.
func (h *serviceHost) Resumed() bool { return h.suspect(true) }

// MaySleep is Resumed for a change that may, or may not, have been a
// sleep (on Windows, a change of the display's state, or the periodic
// suspicion while it can't be followed): the access session is checked,
// but no doubt is counted, so approvals are not voided by it.
func (h *serviceHost) MaySleep() bool { return h.suspect(false) }

func (h *serviceHost) suspect(evidence bool) bool {
	h.mu.Lock()
	m := h.mgr
	h.mu.Unlock()
	switch {
	case m == nil:
	case evidence:
		m.Doubt()
	default:
		m.Suspect()
	}
	return m != nil
}

// errIdle: the host stopped because nothing held it for IdleStop.
var errIdle = errors.New("idle")

// track records a client being served; once closeAll has run it refuses
// (the caller closes the client).
func (h *serviceHost) track(c *hostConn) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closing {
		return false
	}
	if h.conns == nil {
		h.conns = map[*hostConn]struct{}{}
	}
	h.conns[c] = struct{}{}
	return true
}

func (h *serviceHost) untrack(c *hostConn) {
	h.mu.Lock()
	delete(h.conns, c)
	h.mu.Unlock()
}

// closeAll closes every client still being served: on stop, nothing a
// client does or fails to do (read its answers, send its request) keeps
// its handler, and so the stop, waiting.
func (h *serviceHost) closeAll() {
	h.mu.Lock()
	h.closing = true
	cs := make([]*hostConn, 0, len(h.conns))
	for c := range h.conns {
		cs = append(cs, c)
	}
	h.mu.Unlock()
	for _, c := range cs {
		_ = c.close()
	}
}

// Serve opens the state directory and serves the clients accept returns
// until ctx ends (it then returns ctx's error), accept fails (its error),
// or nothing has held the host for IdleStop (errIdle). When it returns,
// every client has been closed, every operation has ended, and the state
// directory is closed.
//
// The idle stop stops taking clients first; a client accept had already
// handed over is served, and the host stops once it and every other hold
// have ended. A client the channel admitted but accept had not handed
// over is closed with the channel, unanswered; the stub then starts the
// service again (startService).
func (h *serviceHost) Serve(ctx context.Context, accept func(context.Context) (*hostConn, error)) error {
	store, err := state.Open(h.Dir)
	if err != nil {
		return err
	}
	h.store = store
	defer store.Close()
	if h.idle == nil {
		h.idle = make(chan struct{}, 1)
	}
	idleStop := h.IdleStop
	if idleStop <= 0 {
		idleStop = defaultIdleStop
	}
	ctx, cancel := context.WithCancelCause(ctx)
	h.mu.Lock()
	h.linkCtx = ctx
	h.mu.Unlock()
	var wg sync.WaitGroup
	// startAccept takes clients until its context ends; it returns that
	// context's cancel and a channel closed once it has stopped.
	startAccept := func() (context.CancelFunc, <-chan struct{}) {
		actx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer close(done)
			for {
				c, err := accept(actx)
				if err != nil {
					if actx.Err() == nil {
						cancel(err)
					}
					return
				}
				if !h.track(c) {
					_ = c.close()
					continue
				}
				h.Hold()
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer h.Release()
					defer h.untrack(c)
					h.handle(ctx, c)
				}()
			}
		}()
		return stop, done
	}
	stopAccept, acceptDone := startAccept()
	defer func() {
		cancel(nil)
		stopAccept()
		h.closeAll()
		wg.Wait()
		// The vault link, with every run it kept, closes before the state
		// directory does.
		h.dropCurrentLink()
	}()
	t := time.NewTimer(idleStop)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-h.MemberAdminSeen:
			h.memberFoundAdmin()
		case <-h.idle:
			if h.Held() == 0 {
				t.Reset(idleStop)
			}
		case <-t.C:
			if h.Held() != 0 {
				continue
			}
			// Stop taking clients. If one was handed over meanwhile, it is
			// served and the host goes back to taking clients, its idle time
			// counting again from the last release.
			stopAccept()
			<-acceptDone
			if h.Held() == 0 {
				return errIdle
			}
			stopAccept, acceptDone = startAccept()
		}
	}
}

// handle runs one client's operation and closes it.
func (h *serviceHost) handle(ctx context.Context, c *hostConn) {
	switch c.op {
	case channel.OpMCP:
		sessCtx, end := context.WithCancel(ctx)
		defer end()
		done := make(chan struct{})
		if h.MemberAdmin != nil && h.MemberAdmin() {
			h.memberFoundAdmin()
			_ = c.refuse(channel.ErrMemberIsAdmin)
			return
		}
		if !h.claimSession(end, done) {
			_ = c.refuse(channel.ErrInUse)
			return
		}
		// Read again once the place is held: the flag is set before the
		// open session is ended, so a result that came between the first
		// read and the claim is seen here, or its end reaches this session.
		if h.MemberAdmin != nil && h.MemberAdmin() {
			h.releaseSession(done)
			h.memberFoundAdmin()
			_ = c.refuse(channel.ErrMemberIsAdmin)
			return
		}
		// The stub's connection is closed before its place is given back:
		// a pair or forget that ended it then runs with the stub gone.
		defer h.releaseSession(done)
		defer c.close()
		if c.accept() != nil {
			return
		}
		h.runSession(sessCtx, c.rw, c.user)
	case channel.OpFile:
		defer c.close()
		// As tools: the member only, never one found an administrator, and
		// bound to its token user.
		if h.Files == nil || c.user == "" {
			_ = c.refuse(channel.ErrNotAllowed)
			return
		}
		// Bound to the pairing it is admitted in: the store's generation
		// is read first, then pair or forget is looked for. One that
		// starts after the look clears the store, which refuses this
		// channel's request (filexfer.Store.ServeFor); none is admitted
		// while one runs or waits.
		gen := h.Files.Gen()
		h.mu.Lock()
		excl := h.exclusive
		h.mu.Unlock()
		if excl {
			_ = c.refuse(channel.ErrInUse)
			return
		}
		if h.MemberAdmin != nil && h.MemberAdmin() {
			h.memberFoundAdmin()
			_ = c.refuse(channel.ErrMemberIsAdmin)
			return
		}
		if c.accept() != nil {
			return
		}
		_ = h.Files.ServeFor(fileConn{c}, c.user, gen)
	case channel.OpStatus:
		defer c.close()
		_ = c.setDeadline(time.Now().Add(requestWait))
		if c.accept() != nil {
			return
		}
		h.status(c.rw, c.admin)
	case channel.OpLive:
		defer c.close()
		_ = c.setDeadline(time.Now().Add(requestWait))
		if c.accept() != nil {
			return
		}
		h.live(c.rw)
	case channel.OpRunners:
		defer c.close()
		// One runners op at a time, taken before the client is accepted:
		// a client whose dial completed holds its place, so a query made
		// after a write's answer was lost is answered only once that write
		// has finished, never from before it (AGENT-PLAN A5.5, 0.1.32).
		h.runnersMu.Lock()
		defer h.runnersMu.Unlock()
		_ = c.setDeadline(time.Now().Add(requestWait))
		if c.accept() != nil {
			return
		}
		h.runners(c.rw)
	case channel.OpShare:
		defer c.close()
		// One share at a time: each reads the record and writes it again.
		h.shareMu.Lock()
		defer h.shareMu.Unlock()
		_ = c.setDeadline(time.Now().Add(requestWait))
		if c.accept() != nil {
			return
		}
		h.share(c.rw, func(d time.Duration) { _ = c.setDeadline(time.Now().Add(d)) })
	case channel.OpPair, channel.OpForget:
		if !h.claimExclusive(ctx, c.op) {
			_ = c.refuse(channel.ErrInUse)
			return
		}
		// The place is given back before the client is closed, so that a
		// stub that connects once it sees the close is served.
		defer c.close()
		defer h.releaseExclusive()
		_ = c.setDeadline(time.Now().Add(requestWait))
		if c.accept() != nil {
			return
		}
		lift := func() { _ = c.setDeadline(time.Time{}) }
		if c.op == channel.OpPair {
			h.pair(ctx, c.rw, lift)
		} else {
			h.forget(c.rw, lift)
		}
	default:
		// The runtest build's test operations; none in any other build,
		// where the channel refuses them before they reach here.
		if f := testOpHandlers[c.op]; f != nil {
			defer c.close()
			_ = c.setDeadline(time.Now().Add(requestWait))
			if c.accept() != nil {
				return
			}
			f(ctx, h, c.rw, func() { _ = c.setDeadline(time.Time{}) })
			return
		}
		_ = c.refuse(channel.ErrNotAllowed)
	}
}

// claimSession takes the stub's place: one stub at a time, and none while
// pair or forget runs or waits.
func (h *serviceHost) claimSession(end context.CancelFunc, done chan struct{}) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.mcpActive || h.exclusive {
		return false
	}
	h.mcpActive, h.mcpEnd, h.mcpDone = true, end, done
	return true
}

func (h *serviceHost) releaseSession(done chan struct{}) {
	h.mu.Lock()
	h.mcpActive, h.mcpEnd, h.mcpDone = false, nil, nil
	h.mu.Unlock()
	close(done)
}

// claimExclusive takes pair's or forget's place. An administrator's pair
// or forget comes before the member's agent: a stub's session that runs
// is ended first, and no new stub is taken meanwhile. It fails only if
// another pair or forget runs, or the session did not end within
// preemptWait.
func (h *serviceHost) claimExclusive(ctx context.Context, op channel.Op) bool {
	h.mu.Lock()
	if h.exclusive {
		h.mu.Unlock()
		return false
	}
	h.exclusive = true
	end, done := h.mcpEnd, h.mcpDone
	h.mu.Unlock()
	if done != nil {
		h.Log.Info("an administrator's command ends the stub's session", "op", string(op))
		end()
		t := time.NewTimer(preemptWait)
		defer t.Stop()
		select {
		case <-done:
		case <-t.C:
			h.releaseExclusive()
			return false
		case <-ctx.Done():
			h.releaseExclusive()
			return false
		}
	}
	// The pairing's vault link closes before pair or forget runs: its
	// waiting runs are given back and its kept answers zeroed (chosen; not
	// in the spec).
	h.dropCurrentLink()
	return true
}

func (h *serviceHost) releaseExclusive() {
	h.mu.Lock()
	h.exclusive = false
	h.mu.Unlock()
}

// runSession serves one stub, whose token user is user: an MCP session
// over rw on the paired record's vault link (attachLink), or, with no
// finished pairing, every tool answered not_paired. It ends when ctx
// does, or the link's vault connection stops, within stopSession's
// bounds; the link is then kept only if its runs keep something.
func (h *serviceHost) runSession(ctx context.Context, rw io.ReadWriter, user string) {
	logger := h.Log
	if h.runSessionFn != nil {
		h.runSessionOnce(ctx, rw)
		return
	}
	hl, err := h.attachLink()
	if errors.Is(err, errNoRecord) {
		logger.Warn("no MCP session", "code", codeNotPaired)
		h.serveNotPaired(ctx, rw)
		return
	}
	if err != nil {
		logger.Warn("the MCP session ended", "err", err)
		return
	}
	hl.l.serve(withCaller(ctx, user), rw, rw, false)
	h.mu.Lock()
	hl.attached = false
	h.mu.Unlock()
	h.dropLink(hl, false)
}

// serveNotPaired answers every tool over rw not_paired, until the client
// ends or ctx does.
func (h *serviceHost) serveNotPaired(ctx context.Context, rw io.ReadWriter) {
	srv := mcp.New(mcp.Options{Unavailable: &request.Error{Code: codeNotPaired, Text: textNotPaired}, Version: readVersion().Version, Log: h.Log,
		InService: true})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, rw, rw)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		stopSession(done, rw, h.Log)
	}
}

// runSessionOnce is runSession with runSessionFn (tests): the record
// loaded for this stub alone, and cleared once it has been served.
func (h *serviceHost) runSessionOnce(ctx context.Context, rw io.ReadWriter) {
	rec, err := h.loadRecord()
	if err != nil {
		h.serveNotPaired(ctx, rw)
		return
	}
	defer func() {
		clear(rec.Device)
		clear(rec.Leash)
	}()
	s := h.linkSession(rec)
	s.In, s.Out = rw, rw
	if err := h.runSessionFn(ctx, s); err != nil && !errors.Is(err, context.Canceled) {
		h.Log.Warn("the MCP session ended", "err", err)
	}
}

// errNoRecord: there is no finished pairing to serve.
var errNoRecord = errors.New("no finished pairing")

// linkSession is the service's session for rec, without its MCP streams.
func (h *serviceHost) linkSession(rec *pairing.Record) session {
	return session{
		Store:         h.store,
		Resolve:       h.resolver(),
		Record:        rec,
		AccessMinutes: h.AccessMinutes,
		Log:           h.Log,
		// The vault connection's notices are for a terminal, and a
		// service has none; its log carries ids and codes only.
		Notices: io.Discard,
		OnManager: func(m *access.Manager) {
			h.mu.Lock()
			h.mgr = m
			h.mu.Unlock()
		},
		InService: true,
		Runs:      h.ToolRuns,
		Proxies:   h.ToolProxies,
	}
}

// attachLink attaches the stub to the vault link, opened for the paired
// record if none is kept (errNoRecord if there is no finished pairing).
// Only one stub is served at a time (claimSession), so only one opens a
// link; a link that is closing is waited for first.
func (h *serviceHost) attachLink() (*hostLink, error) {
	for {
		h.mu.Lock()
		hl := h.link
		if hl == nil {
			h.mu.Unlock()
			break
		}
		if !hl.closing {
			hl.attached = true
			h.mu.Unlock()
			return hl, nil
		}
		h.mu.Unlock()
		<-hl.closed
	}
	rec, err := h.loadRecord()
	if err != nil {
		return nil, errNoRecord
	}
	h.mu.Lock()
	ctx := h.linkCtx
	h.mu.Unlock()
	l, err := h.linkSession(rec).open(ctx)
	if err != nil {
		clear(rec.Device)
		clear(rec.Leash)
		return nil, err
	}
	hl := &hostLink{l: l, rec: rec, attached: true, closed: make(chan struct{})}
	// The link holds the host up while it is kept.
	h.Hold()
	h.mu.Lock()
	h.link = hl
	h.mu.Unlock()
	if e, ok := l.runs.(interface{ SetOnEmpty(func()) }); ok {
		// Called from an expiry's timer: the close waits for nothing of
		// the runs' own.
		e.SetOnEmpty(func() { go h.dropLink(hl, false) })
	}
	// A vault connection that stops closes the link (a stub attached is
	// ended by its serve).
	go func() {
		select {
		case <-l.down:
			if err := l.err; err != nil && !errors.Is(err, context.Canceled) {
				h.Log.Warn("the vault link ended", "err", err)
			}
			if h.linkDownHook != nil {
				h.linkDownHook(hl)
			}
			h.dropLink(hl, true)
			if h.linkDroppedHook != nil {
				h.linkDroppedHook(hl)
			}
		case <-hl.closed:
		}
	}()
	return hl, nil
}

// memberFoundAdmin is what the host does once the member is found to be
// an administrator (chosen; not in the spec): the stub's open session
// ends, every run of the member's in flight is ended (its process tree
// ended, its slot cleaned up, its output not shown), and the kept link
// closes, its waiting runs given back and its kept answers zeroed. A
// stub that only leaves lets its runs go on.
func (h *serviceHost) memberFoundAdmin() {
	h.endMCP()
	if h.AbortRuns != nil {
		// Called once dropCurrentLink has returned, or panicked.
		defer h.AbortRuns()()
	}
	h.dropCurrentLink()
}

// dropCurrentLink closes the vault link the host keeps, if any, whatever
// it keeps, and clears the file store: the pairing goes.
func (h *serviceHost) dropCurrentLink() {
	h.mu.Lock()
	hl := h.link
	h.mu.Unlock()
	if hl != nil {
		h.dropLink(hl, true)
	}
	// The pairing goes (pair, forget, a member found an administrator):
	// its files go with it, those under way ended, and none of them is
	// handed out after.
	if h.Files != nil {
		h.Files.Clear()
	}
}

// dropLink closes the vault link hl, and only that one: a link that has
// already closed, or been replaced, is left as it is. With force it
// closes whatever hl keeps; else only if no stub is attached and its
// runs keep nothing, both read under the host's lock, so a stub that
// attaches, or a run kept, before the decision keeps the link. It
// returns once hl, if it is closed or closing, has closed and its record
// is cleared.
func (h *serviceHost) dropLink(hl *hostLink, force bool) {
	if h.dropLinkHook != nil {
		h.dropLinkHook(hl)
	}
	h.mu.Lock()
	if hl.closing || h.link != hl {
		closing := hl.closing
		h.mu.Unlock()
		if closing {
			<-hl.closed
		}
		return
	}
	// The runs' own lock is taken under the host's: the runs never call
	// the host while they hold theirs (onEmpty is called without it).
	if !force && (hl.attached || hl.keeps()) {
		h.mu.Unlock()
		return
	}
	hl.closing = true
	h.mu.Unlock()
	if err := hl.l.close(); err != nil && !errors.Is(err, context.Canceled) {
		h.Log.Info("the vault link closed", "err", err)
	}
	clear(hl.rec.Device)
	clear(hl.rec.Leash)
	h.mu.Lock()
	h.link = nil
	h.mu.Unlock()
	close(hl.closed)
	h.Release()
}

// loadRecord reads the finished pairing. The caller clears its Device
// and Leash when done; a record that is not paired is cleared here.
func (h *serviceHost) loadRecord() (*pairing.Record, error) {
	ok, err := h.store.Exists()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, vaultconn.ErrNotPaired
	}
	raw, err := h.store.Load(h.resolver())
	if err != nil {
		return nil, fmt.Errorf("the state file cannot be opened: %w", err)
	}
	rec, err := pairing.DecodeRecord(raw)
	clear(raw)
	if err != nil {
		return nil, err
	}
	if hostDecoded != nil {
		hostDecoded(rec)
	}
	if rec.Phase != pairing.PhasePaired {
		clear(rec.Device)
		clear(rec.Leash)
		return nil, vaultconn.ErrNotPaired
	}
	return rec, nil
}

// status answers `status --name`: what status shows for a state
// directory, read without the vault.
func (h *serviceHost) status(rw io.ReadWriter, admin bool) {
	out := &consoleWriter{w: rw}
	// The client sends its request line before it reads the answer: read
	// it first, so the answer and the close never race its write.
	if _, err := channel.ReadRequest(rw); err != nil {
		fmt.Fprintln(out, "The request could not be read.")
		out.exit(1)
		return
	}
	v, err := state.ReadOnly(h.Dir, h.resolver())
	switch {
	case errors.Is(err, state.ErrNotFound):
		fmt.Fprintln(out, "Not paired. An administrator pairs it with `vettid-agent pair --name <name>`, as the README says.")
		if h.KeyLine != "" {
			fmt.Fprintln(out, h.KeyLine)
		}
		if h.KeyNotPaired != "" {
			fmt.Fprintln(out, h.KeyNotPaired)
		}
		h.writeSlots(out, admin)
		out.exit(0)
		return
	case err != nil:
		fmt.Fprintf(out, "The state file cannot be read: %v\n", err)
		if h.KeyLine != "" && (errors.Is(err, state.ErrUnknownProtector) || errors.Is(err, state.ErrUnwrap) || errors.Is(err, state.ErrDecrypt)) {
			fmt.Fprintln(out, textStateKeyMismatch)
		}
		h.writeSlots(out, admin)
		out.exit(1)
		return
	}
	rec, err := pairing.DecodeRecord(v.State)
	clear(v.State)
	if err != nil {
		fmt.Fprintln(out, err)
		h.writeSlots(out, admin)
		out.exit(1)
		return
	}
	writeStatusView(out, h.Dir, v, rec, time.Now(), h.KeyLine, false)
	clear(rec.Device)
	clear(rec.Leash)
	h.writeSlots(out, admin)
	out.exit(0)
}

// testOpHandlers answers the runtest build's test operations; empty in
// every other build. A handler gets the host's context (ended by the
// service's stop, before Serve waits for its handlers), the host, the
// client and a function that lifts the request's deadline once the
// request is read.
var testOpHandlers = map[channel.Op]func(ctx context.Context, h *serviceHost, rw io.ReadWriter, requestRead func()){}

// writeSlots adds what the run slots say to status (SlotLines), and for
// an elevated administrator the run configuration (RunLine): the member's
// agent is not shown the run path's folders or the variables' names.
func (h *serviceHost) writeSlots(w io.Writer, admin bool) {
	if h.SlotLines != nil {
		for _, l := range h.SlotLines() {
			fmt.Fprintln(w, l)
		}
	}
	if admin && h.RunLine != nil {
		fmt.Fprintln(w, h.RunLine())
	}
	for _, l := range h.shareLines() {
		fmt.Fprintln(w, l)
	}
}

// runnerSlots is how many runner passwords the runners op carries, one
// per run slot (runner.Slots, runslots.Count).
const runnerSlots = 2

// maxRunnerPassword bounds each password the runners op carries.
const maxRunnerPassword = 256

// runnersAbsent is the runners op's exit status when a query finds no
// runner passwords stored, runnersMaybe when a write's outcome is not
// known: they may be stored, and runnersHeld when they are stored but a
// hold the request asked to end is kept (chosen; not in the spec).
const (
	runnersAbsent = 3
	runnersMaybe  = 4
	runnersHeld   = 5
)

// errRunnersMaybeStored: SetRunners may have stored the passwords (they
// were written, but not durably, as far as is known). The runners op
// answers runnersMaybe, and the installer asks again.
var errRunnersMaybeStored = errors.New("the runner passwords may be stored")

// runners answers the runners op (an elevated administrator only,
// Admit): it stores the two runner passwords the request carries
// (SetRunners) and clears them. Nothing it says holds a password. The
// passwords take effect when the service next starts (chosen; not in the
// spec). A request with no passwords asks whether a generation is stored
// (AGENT-PLAN A5.5, 0.1.32: a hand-over whose answer was lost is checked
// against the store): exit 0 stored, runnersAbsent none, 1 unknown.
func (h *serviceHost) runners(rw io.ReadWriter) {
	out := &consoleWriter{w: rw}
	req, err := channel.ReadRunners(rw)
	defer func() {
		for _, pw := range req.Runners {
			clear(pw)
		}
	}()
	if err != nil {
		fmt.Fprintln(out, "The request could not be read.")
		out.exit(1)
		return
	}
	if h.SetRunners == nil || h.RunnersStored == nil {
		fmt.Fprintln(out, "Runs in separate accounts are not built for this system.")
		out.exit(1)
		return
	}
	if len(req.Runners) == 0 && req.TasksRestored {
		fmt.Fprintln(out, "A hold on runs is ended only with a new pair of runner passwords.")
		out.exit(1)
		return
	}
	if len(req.Runners) == 0 {
		stored, err := h.RunnersStored()
		switch {
		case err != nil:
			fmt.Fprintln(out, "Whether runner passwords are stored could not be read:", err)
			out.exit(1)
		case stored:
			fmt.Fprintln(out, "Runner passwords are stored.")
			out.exit(0)
		default:
			fmt.Fprintln(out, "No runner passwords are stored.")
			out.exit(runnersAbsent)
		}
		return
	}
	if len(req.Runners) != runnerSlots {
		fmt.Fprintf(out, "The request must carry %d runner passwords.\n", runnerSlots)
		out.exit(1)
		return
	}
	for i, pw := range req.Runners {
		if len(pw) == 0 || len(pw) > maxRunnerPassword {
			fmt.Fprintf(out, "Slot %d's runner password must be 1 to %d bytes.\n", i+1, maxRunnerPassword)
			out.exit(1)
			return
		}
		for _, c := range pw {
			if c < 0x21 || c > 0x7e {
				fmt.Fprintf(out, "Slot %d's runner password must be printable ASCII, without spaces.\n", i+1)
				out.exit(1)
				return
			}
		}
	}
	if err := h.SetRunners(req.Runners); errors.Is(err, errRunnersMaybeStored) {
		fmt.Fprintln(out, "Whether the runner passwords are stored is not known:", err)
		out.exit(runnersMaybe)
		return
	} else if err != nil {
		fmt.Fprintln(out, "The runner passwords could not be stored:", err)
		out.exit(1)
		return
	}
	fmt.Fprintln(out, "The runner passwords are stored. They take effect when the service next starts.")
	if req.TasksRestored {
		// Ended only on the service's own check of the entries, not on
		// the request's word (AGENT-SEPARATE-ACCOUNT §3).
		var was bool
		err := errors.New("this service can't end it")
		if h.ClearTaskHold != nil {
			was, err = h.ClearTaskHold()
		}
		if err != nil {
			fmt.Fprintln(out, "Runs stay held:", err)
			out.exit(runnersHeld)
			return
		}
		if was {
			fmt.Fprintln(out, "The hold on runs is ended from the service's next start.")
		}
	}
	out.exit(0)
}

// pair answers `pair --name`: the request carries the code once.
// requestRead lifts the request's deadline once it is read: a pairing
// waits for the member's phone.
func (h *serviceHost) pair(ctx context.Context, rw io.ReadWriter, requestRead func()) {
	out := &consoleWriter{w: rw}
	req, err := channel.ReadRequest(rw)
	if err != nil {
		fmt.Fprintln(out, "The pairing request could not be read.")
		out.exit(1)
		return
	}
	requestRead()
	code := req.Code
	req.Code = ""
	o := pairing.Options{
		Store:         h.store,
		Resolve:       h.resolver(),
		ResolveErr:    h.Protectors.ResolveErr,
		AllProtectors: protect.All(h.Dir),
		Protector:     h.newProtector,
		Code: func() (string, error) {
			c := code
			code = ""
			if c == "" {
				return "", errors.New("no pairing code was given")
			}
			return c, nil
		},
		CodeGiven: true,
		Restart:   req.Restart,
		Name:      req.Label,
		Relay:     req.Relay,
		Out:       out,
	}
	if h.pairOptions != nil {
		h.pairOptions(&o)
	}
	err = pairing.Pair(ctx, o)
	code = ""
	if err != nil {
		fmt.Fprintln(out, err)
		out.exit(1)
		return
	}
	out.exit(0)
}

// textStateKeyMismatch is status's line when the state file does not open
// with the service's key (the key was replaced, or the state is another
// protector's). NEW; chosen; not in the spec.
const textStateKeyMismatch = "This state file was not sealed under this connector's data key, so it can't be opened. An administrator makes a new key and a new pairing with `vettid-agent pair --name <name> --restart`."

// textNothingToForget is forget's answer when the connector holds no
// pairing (uninstall tells it apart).
const textNothingToForget = "Nothing to forget: this connector holds no pairing."

// forget answers `forget --name`: the state's keys and files are
// deleted, through every protector that could hold its key. requestRead
// lifts the request's deadline once it is read, so that a slow wipe
// still answers.
func (h *serviceHost) forget(rw io.ReadWriter, requestRead func()) {
	out := &consoleWriter{w: rw}
	if _, err := channel.ReadRequest(rw); err != nil {
		fmt.Fprintln(out, "The request could not be read.")
		out.exit(1)
		return
	}
	requestRead()
	err := h.store.Wipe(h.resolver())
	switch {
	case errors.Is(err, state.ErrNothingToWipe):
		fmt.Fprintln(out, textNothingToForget)
		out.exit(0)
	case errors.Is(err, state.ErrProtectorUnknown):
		// Wipe removed the files but knew no protector: ask every one.
		if err := h.store.WipeAll(protect.All(h.Dir)); err != nil {
			fmt.Fprintf(out, "The pairing's files are removed, but a key may remain: %v\n", err)
			out.exit(1)
			return
		}
		fmt.Fprintln(out, "Forgotten: this connector's keys and state are deleted. Remove the agent on your phone too.")
		out.exit(0)
	case err != nil:
		fmt.Fprintf(out, "The pairing could not be forgotten, and is kept so that forget can be tried again: %v\n", err)
		out.exit(1)
	default:
		fmt.Fprintln(out, "Forgotten: this connector's keys and state are deleted. Remove the agent on your phone too.")
		out.exit(0)
	}
}

// consoleWriter sends what is written to it as the console exchange's
// text lines (channel.WriteText), one per line; exit flushes a last
// partial line and sends the exit code.
// liveSlots is the service's run slots as the live query reads them.
type liveSlots interface {
	LiveJobs() (liveAnswer, error)
}

// liveAnswer is the live query's answer (AGENT-SEPARATE-ACCOUNT §3, the
// elevated status and repair sweep): the slots with a create in
// progress and the processes of every live run's job by id and
// creation time (a FILETIME as one number). Its form is chosen here;
// every field is always there.
type liveAnswer struct {
	Creating []int     `json:"creating"`
	Jobs     []liveJob `json:"jobs"`
}

type liveJob struct {
	PID     uint32 `json:"pid"`
	Created uint64 `json:"created"`
}

// live answers the elevated sweep's live query with one line of JSON
// (liveAnswer) and exit 0, or the reason and exit 1: with no run slots
// (the answer would be a guess) or when the slots' jobs cannot all be
// read. The sweep then ends nothing.
func (h *serviceHost) live(rw io.ReadWriter) {
	out := &consoleWriter{w: rw}
	if _, err := channel.ReadRequest(rw); err != nil {
		fmt.Fprintln(out, "The request could not be read.")
		out.exit(1)
		return
	}
	if h.Slots == nil {
		fmt.Fprintln(out, "The service holds no run slots, so which runs are live cannot be said.")
		out.exit(1)
		return
	}
	a, err := h.Slots.LiveJobs()
	if err != nil {
		fmt.Fprintln(out, "The live runs cannot all be read:", err)
		out.exit(1)
		return
	}
	ans := liveAnswer{Creating: []int{}, Jobs: []liveJob{}}
	if a.Creating != nil {
		ans.Creating = a.Creating
	}
	if a.Jobs != nil {
		ans.Jobs = a.Jobs
	}
	b, err := json.Marshal(ans)
	if err != nil {
		fmt.Fprintln(out, "The answer could not be written.")
		out.exit(1)
		return
	}
	fmt.Fprintln(out, string(b))
	out.exit(0)
}

type consoleWriter struct {
	w   io.Writer
	buf []byte
	err error
}

func (c *consoleWriter) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	c.buf = append(c.buf, p...)
	for {
		i := bytes.IndexByte(c.buf, '\n')
		if i < 0 {
			break
		}
		if c.err = channel.WriteText(c.w, string(c.buf[:i])); c.err != nil {
			return 0, c.err
		}
		c.buf = c.buf[i+1:]
	}
	return len(p), nil
}

func (c *consoleWriter) exit(code int) {
	if len(c.buf) > 0 && c.err == nil {
		c.err = channel.WriteText(c.w, string(c.buf))
		c.buf = nil
	}
	if c.err == nil {
		_ = channel.WriteExit(c.w, code)
	}
}

// endMCP ends the stub's session, if one runs: its client loses its tools
// at once, as a check that found the member an administrator says
// (AGENT-LINUX-RUNTIME §11.3).
func (h *serviceHost) endMCP() {
	h.mu.Lock()
	end := h.mcpEnd
	active := h.mcpActive
	h.mu.Unlock()
	if active && end != nil {
		end()
	}
}
