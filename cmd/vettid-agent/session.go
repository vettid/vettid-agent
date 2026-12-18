package main

import (
	"context"
	"io"
	"log/slog"

	"github.com/vettid/vettid-agent/internal/access"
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
}

// run runs the session until In ends or ctx ends (it then returns
// context.Canceled) or the vault connection stops (its error). When it
// returns, nothing of the session writes to Out or Notices any more,
// except that a write to Out that its reader does not take is abandoned
// after a bounded wait (stopSession). The results it kept are zeroed.
func (s session) run(ctx context.Context) error {
	logger := s.Log
	// The access policy (AG8) and the agent's requests see each event,
	// and the access policy each vault.status; they are created once the
	// connection exists (the callbacks run only in Run).
	var mgr *access.Manager
	var reqs *request.Client
	grants := newGrants(s.Record, logger, func(code string, sentWith pairing.Access) { mgr.OnAnswer(code, sentWith) })
	o := vaultconn.Options{
		Store:   s.Store,
		Resolve: s.Resolve,
		Record:  s.Record,
		Out:     s.Notices,
		Log:     logger,
		OnEvent: func(ev vaultconn.Event) {
			mgr.OnEvent(ev)
			reqs.OnEvent(ev)
		},
		OnStatus: func(oc string) {
			mgr.OnStatus(oc)
			grants.OnStatus(oc)
		},
		Grants: grants,
	}
	if mcpOptions != nil {
		mcpOptions(&o)
	}
	conn, err := vaultconn.New(o)
	if err != nil {
		return err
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
		defer s.OnManager(nil)
	}
	// A vault.status sent while the vault is held (CheckHold) also ends
	// the grants' hold.
	mgr.SetStatusHook(grants.OnStatus)
	// Every grant must name this device (the client's device id); without
	// one nothing could be checked, so the connector does not run.
	if err := grants.Bind(conn); err != nil {
		return err
	}
	// A request the vault leaves unanswered, with nothing else from it
	// since, makes the session unknown until a vault.status answers.
	ro := request.Options{Log: logger, Suspended: grants.Suspended, OnForbidden: grants.Relist,
		OnUnanswered: mgr.Unanswered}
	if mcpRequestOptions != nil {
		mcpRequestOptions(&ro)
	}
	var runs mcp.Runs
	// The session's runs end as soon as it stops serving (closeRuns, in
	// the serving goroutine), and again, doing nothing, after the request
	// client has closed (deferred before it): no run starts after the
	// first, every run still waiting is given back, the kept answers are
	// zeroed.
	closeRuns := func() {
		if c, ok := runs.(interface{ Close() }); ok {
			c.Close()
		}
	}
	defer closeRuns()
	reqs = request.New(conn, mgr, ro)
	// Closed last: it zeroes every result still kept.
	defer reqs.Close()
	held := func() bool { return mgr.Held() || grants.Held() }
	if s.Runs != nil {
		runs = s.Runs(reqs)
	}
	srv := mcp.New(mcp.Options{
		Requests: reqs,
		Info:     grants.ConnectionInfo,
		Held:     held,
		// While the vault is held, a tool call asks it again whether it
		// still is, at most once a minute (AGENT-PLAN §4.4).
		BeforeCall: func() {
			if held() {
				mgr.CheckHold()
			}
		},
		Version:   readVersion().Version,
		Log:       logger,
		InService: s.InService,
		Runs:      runs,
	})

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The MCP session: In and Out carry its messages and nothing else.
	// The MCP client ends it by closing In.
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		if err := srv.Serve(ctx, s.In, s.Out); err != nil && ctx.Err() == nil {
			logger.Warn("MCP input failed", "err", "read error")
		}
		// No run starts once the session stops serving: its runs end now
		// (and again, doing nothing, as the session returns).
		closeRuns()
		cancel()
	}()
	// A saved session that has not expired is checked once at start
	// (internal/access Start), through Run's goroutine.
	startDone := make(chan struct{})
	go func() {
		defer close(startDone)
		if err := mgr.Start(ctx); err != nil && ctx.Err() == nil {
			logger.Warn("access session check at start failed", "err", err)
		}
	}()
	// A resume from sleep or a jump of the clock makes the access session
	// unknown until a vault.status answers (internal/access WatchClock).
	clockDone := make(chan struct{})
	go func() {
		defer close(clockDone)
		mgr.WatchClock(ctx)
	}()
	// The grants' status statements are kept fresh (internal/leash Run).
	grantsDone := make(chan struct{})
	go func() {
		defer close(grantsDone)
		grants.Run(ctx)
	}()
	err = conn.Run(ctx)
	// The check ends with Run (its request fails once Run stops); wait
	// for it, and for the MCP session (whose tool calls end with ctx),
	// so that nothing writes to Out or Notices after return; except that
	// a write to Out that the MCP client does not read is abandoned after
	// a bounded wait (stopSession).
	cancel()
	<-startDone
	stopSession(serveDone, s.Out, logger)
	<-grantsDone
	<-clockDone
	// Requests the access manager still runs in the background end at
	// once now that Run has (vaultconn answers ErrStopped).
	mgr.Wait()
	return err
}
