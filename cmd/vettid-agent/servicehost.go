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
	// runnersMu serializes the runners op (handle).
	runnersMu sync.Mutex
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
	// pairOptions adjusts a pairing's options (tests).
	pairOptions func(*pairing.Options)
	// resolve replaces Protectors.Resolve, and runSessionFn session.run
	// (tests).
	resolve      state.Resolver
	runSessionFn func(context.Context, session) error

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
// resumed from sleep or may have (on Windows, also a change of the
// display's state): its access session is unknown until a vault.status
// answers (AGENT-SEPARATE-ACCOUNT §5). It reports whether a session ran.
// A session started later checks its saved session at start anyway.
func (h *serviceHost) Resumed() bool {
	h.mu.Lock()
	m := h.mgr
	h.mu.Unlock()
	if m != nil {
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
	}()
	t := time.NewTimer(idleStop)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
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
		h.runSession(sessCtx, c.rw)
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
	if done == nil {
		return true
	}
	h.Log.Info("an administrator's command ends the stub's session", "op", string(op))
	end()
	t := time.NewTimer(preemptWait)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	h.releaseExclusive()
	return false
}

func (h *serviceHost) releaseExclusive() {
	h.mu.Lock()
	h.exclusive = false
	h.mu.Unlock()
}

// runSession serves one stub: the paired record's MCP session over rw,
// or, with no finished pairing, every tool answered not_paired. It ends
// when ctx does, within stopSession's bounds.
func (h *serviceHost) runSession(ctx context.Context, rw io.ReadWriter) {
	logger := h.Log
	rec, err := h.loadRecord()
	if err != nil {
		logger.Warn("no MCP session", "code", codeNotPaired)
		srv := mcp.New(mcp.Options{Unavailable: &request.Error{Code: codeNotPaired, Text: textNotPaired}, Version: readVersion().Version, Log: logger,
			InService: true})
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.Serve(ctx, rw, rw)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			stopSession(done, rw, logger)
		}
		return
	}
	defer func() {
		clear(rec.Device)
		clear(rec.Leash)
	}()
	run := func(ctx context.Context, s session) error { return s.run(ctx) }
	if h.runSessionFn != nil {
		run = h.runSessionFn
	}
	err = run(ctx, session{
		Store:         h.store,
		Resolve:       h.resolver(),
		Record:        rec,
		AccessMinutes: h.AccessMinutes,
		Log:           logger,
		// The vault connection's notices are for a terminal, and a
		// service has none; its log carries ids and codes only.
		Notices: io.Discard,
		In:      rw,
		Out:     rw,
		OnManager: func(m *access.Manager) {
			h.mu.Lock()
			h.mgr = m
			h.mu.Unlock()
		},
		InService: true,
		Runs:      h.ToolRuns,
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		logger.Warn("the MCP session ended", "err", err)
	}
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
	writeStatusKeys(out, h.Dir, v, rec, time.Now(), h.KeyLine)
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
