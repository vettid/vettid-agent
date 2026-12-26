package main

import (
	"context"
	"io"
	"log/slog"
	"sync"

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/leash"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/state"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// session is the connector's MCP session for one paired record: its
// vault connection, access policy, grants and requests, and the MCP
// server reading In and writing Out. `vettid-agent mcp` runs one over its
// standard input and output; the connector service (AGENT-PLAN §6
// A3.10b) runs one per stub, over the channel.
type session struct {
	Store         *state.Store
	Resolve       state.Resolver
	Record        *pairing.Record
	AccessMinutes int
	// Log is for diagnostics; Notices is where the vault connection tells
	// the operator what it did (standard error for `mcp`).
	Log     *slog.Logger
	Notices io.Writer
	// In and Out carry the MCP messages and nothing else.
	In  io.Reader
	Out io.Writer
	// OnManager, if set, is given the session's access manager once it
	// exists, and nil when the session ends (the service, which tells it
	// of a resume from sleep).
	OnManager func(*access.Manager)
	// InService: the session is the service's (the separate-account
	// mode), not the connector's in the agent's own account.
	InService bool
	// Runs, if set, gives the session's runs for leash.run_with_secret
	// (mcp.Options.Runs), with the session's request client: the
	// service's, where runs are built. Nil: the tool refuses every run.
	Runs func(*request.Client) mcp.Runs
	// Proxies, if set, gives each MCP session served its proxies for
	// leash.open_proxy and leash.close_proxy (mcp.Options.Proxies): the
	// Windows service's (Linux's once A5.6 serves runs and proxies, with
	// its administrator check at each opening). Nil: the tools are not
	// offered in the service.
	Proxies func(env proxyEnv, reqs *request.Client, log *slog.Logger) *toolProxies
}

// run runs the session until In ends or ctx ends (it then returns
// context.Canceled) or the vault connection stops (its error). When it
// returns, nothing of the session writes to Out or Notices any more,
// except that a write to Out that its reader does not take is abandoned
// after a bounded wait (stopSession). The results it kept are zeroed.
func (s session) run(ctx context.Context) error {
	l, err := s.open(ctx)
	if err != nil {
		return err
	}
	// No run starts once the session stops serving: its runs end as soon
	// as the MCP session does (and again, doing nothing, at close).
	l.serve(ctx, s.In, s.Out, true)
	return l.close()
}

// sessionLink is a session's vault link: its vault connection, access
// policy, grants, requests and runs, without the MCP session that uses
// them (serve). `vettid-agent mcp` serves one MCP session on it and
// closes it; the service keeps it while a stub is attached or its runs
// keep something, and the next stub is served on it (AGENT-SEPARATE-
// ACCOUNT §5, "When the stub leaves").
type sessionLink struct {
	s      session
	logger *slog.Logger
	mgr    *access.Manager
	grants *leash.Manager
	reqs   *request.Client
	runs   mcp.Runs
	held   func() bool
	cancel context.CancelFunc
	// down is closed once the vault connection has stopped (its Run
	// returned), with its error in err.
	down chan struct{}
	err  error
	// The link's own goroutines, waited for by close.
	startDone, clockDone, grantsDone chan struct{}
	closeOnce                        sync.Once
	closeErr                         error

	// pxMu guards proxies and ownerCheck, so that a vault.status's state
	// is applied in order and reaches a holder made at the same time.
	pxMu sync.Mutex
	// proxies is the proxies of the MCP session being served, if any:
	// the link's vault events and statuses reach them.
	proxies *toolProxies
	// ownerCheck is the owner check state of the last vault.status ("":
	// none yet), for the proxies of the next MCP session served.
	ownerCheck string
}

// open starts the session's vault link under ctx.
func (s session) open(ctx context.Context) (*sessionLink, error) {
	logger := s.Log
	// The access policy (AG8) and the agent's requests see each event,
	// and the access policy each vault.status; they are created once the
	// connection exists (the callbacks run only in Run).
	var mgr *access.Manager
	var reqs *request.Client
	var l *sessionLink
	grants := newGrants(s.Record, logger, func(code string, sentWith pairing.Access) {
		mgr.OnAnswer(code, sentWith)
		l.proxyAnswer(code)
	})
	o := vaultconn.Options{
		Store:   s.Store,
		Resolve: s.Resolve,
		Record:  s.Record,
		Out:     s.Notices,
		Log:     logger,
		OnEvent: func(ev vaultconn.Event) {
			mgr.OnEvent(ev)
			reqs.OnEvent(ev)
			// An event may end the access session (or start another).
			l.proxyCheck()
		},
		// The connection's own vault.status (at start and every 6 hours)
		// is numbered before it is sent and taken as the access manager's
		// own are: held or due counted whatever its order, the rest (the
		// held flag, the grants' hold, the proxies) only if no newer
		// answer came first. Only ok, due and held are used
		// (VAULT-MESSAGING §16).
		NumberStatus: func() uint64 { return mgr.NumberStatus() },
		OnStatus:     func(n uint64, oc string) { mgr.TakeStatus(n, oc) },
		Grants:       grants,
	}
	if mcpOptions != nil {
		mcpOptions(&o)
	}
	conn, err := vaultconn.New(o)
	if err != nil {
		return nil, err
	}
	mgr = access.New(conn, s.AccessMinutes*60, nil)
	// A session starts as after a resume: the saved session is not used on
	// this computer's clock until a vault.status answers. The computer may
	// have slept, or its clock moved, since it was saved, and a power event
	// may have been missed (a service restarted across a sleep).
	mgr.Suspect()
	grants.SetSuspected(mgr.Suspected)
	grants.SetVaultNamed(mgr.VaultNamed)
	if s.OnManager != nil {
		s.OnManager(mgr)
	}
	// A vault.status sent while the vault is held (CheckHold) also ends
	// the grants' hold; while a proxy is open it is sent once a minute,
	// and a hold or a daily check due closes every proxy.
	mgr.SetStatusHook(func(oc string) {
		grants.OnStatus(oc)
		l.proxyStatus(oc)
	})
	// A hold the access manager's own requests are answered with closes
	// the proxies at once, as one answered to the agent's does.
	mgr.SetHoldHook(func() { l.proxyCheck() })
	// Every grant must name this device (the client's device id); without
	// one nothing could be checked, so the connector does not run.
	if err := grants.Bind(conn); err != nil {
		if s.OnManager != nil {
			s.OnManager(nil)
		}
		return nil, err
	}
	// A request the vault leaves unanswered, with nothing else from it
	// since, makes the session unknown until a vault.status answers.
	// A run's status is its runs' to give (they know who asked): the
	// request client gives none.
	ro := request.Options{Log: logger, Suspended: grants.Suspended, OnForbidden: grants.Relist,
		OnUnanswered: mgr.Unanswered, RunsApart: s.Runs != nil}
	if mcpRequestOptions != nil {
		mcpRequestOptions(&ro)
	}
	reqs = request.New(conn, answerHook{Manager: mgr, after: func(code string) { l.proxyAnswer(code) }}, ro)
	l = &sessionLink{s: s, logger: logger, mgr: mgr, grants: grants, reqs: reqs,
		held: func() bool { return mgr.Held() || grants.Held() },
		down: make(chan struct{}), startDone: make(chan struct{}), clockDone: make(chan struct{}), grantsDone: make(chan struct{})}
	if s.Runs != nil {
		l.runs = s.Runs(reqs)
	}
	ctx, l.cancel = context.WithCancel(ctx)
	// A saved session that has not expired is checked once at start
	// (internal/access Start), through Run's goroutine.
	go func() {
		defer close(l.startDone)
		if err := mgr.Start(ctx); err != nil && ctx.Err() == nil {
			logger.Warn("access session check at start failed", "err", err)
		}
	}()
	// A resume from sleep or a jump of the clock makes the access session
	// unknown until a vault.status answers (internal/access WatchClock).
	go func() {
		defer close(l.clockDone)
		mgr.WatchClock(ctx)
	}()
	// The grants' status statements are kept fresh (internal/leash Run).
	go func() {
		defer close(l.grantsDone)
		grants.Run(ctx)
	}()
	go func() {
		l.err = conn.Run(ctx)
		close(l.down)
	}()
	return l, nil
}

// closeRuns ends the link's runs: no run starts after it, every run
// still waiting is given back, the kept answers are zeroed. It may be
// called more than once.
func (l *sessionLink) closeRuns() {
	if c, ok := l.runs.(interface{ Close() }); ok {
		c.Close()
	}
}

// proxyCheck has the MCP session's proxies, if any, check the access
// session, the hold and the suspension again. l may be nil (an event
// before the link exists).
func (l *sessionLink) proxyCheck() {
	if l == nil {
		return
	}
	// Check reads the access manager and the grants, which may call the
	// link: it runs without pxMu. It reads the state of the moment, so
	// order does not matter.
	l.pxMu.Lock()
	px := l.proxies
	l.pxMu.Unlock()
	if px != nil {
		px.Check()
	}
}

// proxyStatus gives a vault.status's owner check state to the MCP
// session's proxies, if any.
func (l *sessionLink) proxyStatus(oc string) {
	if l == nil {
		return
	}
	// OnStatus takes only the holder's own lock.
	l.pxMu.Lock()
	defer l.pxMu.Unlock()
	l.ownerCheck = oc
	if l.proxies != nil {
		l.proxies.OnStatus(oc)
	}
}

// proxyAnswer has the MCP session's proxies, if any, check again after an
// answer that ends the access session or shows the vault held.
func (l *sessionLink) proxyAnswer(code string) {
	if code == "session_required" || code == "owner_check_required" {
		l.proxyCheck()
	}
}

// answerHook is the access manager as the request client uses it, with
// after told of each answer's code once the manager has it.
type answerHook struct {
	*access.Manager
	after func(code string)
}

func (a answerHook) OnAnswer(code string, sentWith pairing.Access) {
	a.Manager.OnAnswer(code, sentWith)
	a.after(code)
}

// proxyEnv is what an MCP session's proxies read of the link.
func (l *sessionLink) proxyEnv() proxyEnv {
	return proxyEnv{Access: l.mgr.Snapshot, Held: l.held, Suspended: l.grants.Suspended,
		WhenSuspended: l.grants.WhenSuspended, CheckHold: l.mgr.CheckHold, CheckStatus: l.mgr.CheckStatus,
		HoldCount: l.mgr.HoldCount, DoubtCount: l.mgr.DoubtCount, NoteHold: l.mgr.NoteHold,
		GrantSeq: l.grants.GrantSeq, MissedSuspension: l.grants.MissedSuspension, StatusNow: l.mgr.StatusNow, ListNow: l.grants.ListNow}
}

// startProxies makes the proxies of an MCP session about to be served,
// and makes them the link's: they start with the last owner check state
// the link saw, so a vault held or due before the session began keeps
// them from opening.
func (l *sessionLink) startProxies(logger *slog.Logger) *toolProxies {
	px := l.s.Proxies(l.proxyEnv(), l.reqs, logger)
	l.pxMu.Lock()
	defer l.pxMu.Unlock()
	if l.ownerCheck != "" {
		px.OnStatus(l.ownerCheck)
	}
	l.proxies = px
	return px
}

// serve serves one MCP session over in and out on the link, until in
// ends, ctx ends or the link's vault connection stops. With endRuns, the
// link's runs end as soon as the MCP session stops serving. When it
// returns, nothing of this MCP session writes to out any more, except
// that a write its reader does not take is abandoned after a bounded
// wait (stopSession).
func (l *sessionLink) serve(ctx context.Context, in io.Reader, out io.Writer, endRuns bool) {
	logger := l.logger
	held := l.held
	// The session's proxies live only as long as it does (AGENT-PLAN
	// §4.9 "The end"; A3.9: they close when the stub leaves).
	var proxies mcp.Proxies
	var px *toolProxies
	if l.s.Proxies != nil {
		px = l.startProxies(logger)
		proxies = px
	}
	shutProxies := func() {
		if px != nil {
			l.pxMu.Lock()
			if l.proxies == px {
				l.proxies = nil
			}
			l.pxMu.Unlock()
			px.Shut()
		}
	}
	srv := mcp.New(mcp.Options{
		Requests: l.reqs,
		Info:     l.grants.ConnectionInfo,
		Held:     held,
		// While the vault is held, a tool call asks it again whether it
		// still is, at most once a minute (AGENT-PLAN §4.4).
		BeforeCall: func() {
			if held() {
				l.mgr.CheckHold()
			}
		},
		Version:      readVersion().Version,
		Log:          logger,
		InService:    l.s.InService,
		Runs:         l.runs,
		Proxies:      proxies,
		GitTransfers: gitsOf(l.runs),
	})
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The MCP session: in and out carry its messages and nothing else.
	// The MCP client ends it by closing in.
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		if err := srv.Serve(ctx, in, out); err != nil && ctx.Err() == nil {
			logger.Warn("MCP input failed", "err", "read error")
		}
		if endRuns {
			l.closeRuns()
		}
		shutProxies()
		cancel()
	}()
	select {
	case <-ctx.Done():
	case <-l.down:
	}
	// Its tool calls end with ctx; a write to out that the MCP client
	// does not read is abandoned after a bounded wait. The proxies close
	// first, whether or not that write is taken.
	cancel()
	shutProxies()
	stopSession(serveDone, out, logger)
}

// close stops the link and returns its vault connection's error
// (context.Canceled once close stopped it). The runs end, every result
// still kept is zeroed, and nothing of the link writes to Notices once
// it returns. It may be called more than once; each call returns the
// same error.
func (l *sessionLink) close() error {
	l.closeOnce.Do(func() {
		l.cancel()
		<-l.down
		// The check ends with Run (its request fails once Run stops).
		<-l.startDone
		<-l.grantsDone
		<-l.clockDone
		// Requests the access manager still runs in the background end at
		// once now that Run has (vaultconn answers ErrStopped).
		l.mgr.Wait()
		// Closed after the connection: the request client zeroes every
		// result still kept, then the runs end.
		l.reqs.Close()
		l.closeRuns()
		if l.s.OnManager != nil {
			l.s.OnManager(nil)
		}
		l.closeErr = l.err
	})
	return l.closeErr
}

// gitsOf is the link's git transfers (the Windows service's toolRuns),
// or nil where there are none.
func gitsOf(r mcp.Runs) mcp.GitTransfers {
	if g, ok := r.(interface{ Gits() mcp.GitTransfers }); ok {
		if gt := g.Gits(); gt != nil {
			return gt
		}
	}
	return nil
}
