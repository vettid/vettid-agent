package main

// leash.git_transfer in the service (mcp.GitTransfers; AGENT-PLAN §4.9
// "Git transfers"): git found and its installation checked, the agent's
// bundle taken from the file store and a run slot reserved, all before
// item.run with git is sent; the transfer is then a kept entry of the
// link's runs (keptJob), started once its value comes, within the call
// or after it, and answered within the call or by leash.check_status.

import (
	"context"
	"errors"
	"time"

	"github.com/vettid/vettid-agent/internal/filexfer"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	runs "github.com/vettid/vettid-agent/internal/run"
)

// gitTransfersOn says the service offers leash.git_transfer. It stays
// false until a whole push with https to a real server and the
// runner-environment test in CI's elevated job pass, and the owner
// decides (AGENT-PLAN A3.10e).
const gitTransfersOn = false

// The texts of a kept transfer (AGENT-PLAN §4.9; for the agent).
const (
	TextGitPending     = "Your vault has not answered this transfer yet; it may be asking your phone. Once it is approved, the transfer starts on its own, even if this session has ended: check its result with leash.check_status. If the connector's service stops first, or a pair or forget is made, or the connection to your vault ends, the transfer does not start and nothing is sent."
	TextGitStarting    = "Your vault answered, and the transfer is being started. Check again with leash.check_status."
	TextGitRunning     = "The transfer has started and has not finished yet. Check again with leash.check_status. Don't push again before it has finished: the server may already have this push."
	TextGitInterrupted = "The transfer was stopped by an internal error in the connector. For a push, the server may have received it: check the branch before trying again."
	TextGitNotSent     = "The bundle did not reach the connector's service, or it was already used, so nothing was sent. Push again."
)

// toolGits is the link's mcp.GitTransfers: its transfers are kept with
// its runs (toolRuns), under the same rules.
type toolGits struct{ t *toolRuns }

// Gits is the link's mcp.GitTransfers, or nil while transfers are not
// offered (gitTransfersOn) or the service has no file store or slots.
func (t *toolRuns) Gits() mcp.GitTransfers {
	if !gitTransfersOn || t.files == nil || t.reserveGit == nil {
		return nil
	}
	return toolGits{t}
}

// Transfer is mcp.GitTransfers' Transfer.
func (g toolGits) Transfer(ctx context.Context, c mcp.GitCall) (*mcp.GitOutcome, error) {
	t := g.t
	ctx = request.WithCallStart(ctx, time.Now())
	caller := callerOf(ctx)
	if caller == "" {
		return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextGitNotRun}
	}
	// A push refused before it takes its bundle drops the bundle at once
	// (it was uploaded for this call only).
	discard := func() {
		if c.Op == request.GitPush && c.BundleRef != "" {
			t.files.Discard(c.BundleRef, caller)
		}
	}
	// git as a run's git is found (the operator's run path), and only
	// <root>\cmd\git.exe, with its whole installation, before the vault
	// is asked: no member approves a transfer that can't run.
	git, err := t.resolve("git", t.runPath, "")
	if err != nil {
		discard()
		return nil, t.refusal(err)
	}
	if err := checkInstallation(ctx, git); err != nil {
		discard()
		if ctx.Err() != nil {
			return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextRunStopped}
		}
		t.log.Warn("a git transfer was refused before the vault was asked: git's installation", "err", err)
		return &mcp.GitOutcome{Answer: &mcp.GitAnswer{Op: c.Op, Error: "git_not_protected", Reason: TextGitNotProtected}}, nil
	}
	var bundle *filexfer.Taken
	if c.Op == request.GitPush {
		if bundle, err = t.files.Take(c.BundleRef, caller); err != nil {
			return &mcp.GitOutcome{Answer: &mcp.GitAnswer{Op: c.Op, Error: codeNotSent, Reason: TextGitNotSent}}, nil
		}
	}
	lease, o, ok := t.reserveGit(ctx, t.h, git)
	if !ok {
		if bundle != nil {
			bundle.Release()
		}
		return nil, t.refusal(o.Err)
	}
	job := &gitKeptJob{j: &gitJob{g: lease, c: c, bundle: bundle, store: t.files, user: caller}, link: t.linkContext()}
	r := &referred{t: t, job: job, caller: caller}
	out, err := t.reqs.Run(ctx, request.RunRequest{ItemID: c.ItemID, FieldID: c.FieldID, Program: lease.rr.path, SHA256: lease.rr.sha,
		Argv: []string{lease.rr.path}, How: request.HowEnv, Git: &request.RunGit{Op: c.Op, URL: c.URL, Branch: c.Branch}, Late: r.late})
	var ue *request.Error
	switch {
	case err == nil && out != nil && out.Pending:
		// A link already closed keeps nothing: the transfer will not
		// start.
		if !t.keep(out.RequestID, r, out.Waiting) {
			return nil, request.ErrStopped
		}
		return &mcp.GitOutcome{Pending: &mcp.RunPending{RequestID: out.RequestID, Waiting: out.Waiting, Text: TextGitPending}}, nil
	case errors.As(err, &ue) && ue.RequestID != "":
		// The vault was silent: its answer may still come, under this id.
		t.keep(ue.RequestID, r, false)
		return nil, err
	case err != nil:
		r.release()
		return nil, err
	case out == nil || out.Result == nil:
		r.release()
		if out == nil {
			return nil, errors.New("no outcome")
		}
		return nil, request.ErrStopped
	case ctx.Err() != nil:
		// The value came after the call ended: never used.
		out.Result.Wipe()
		r.release()
		return nil, request.ErrRunLate
	case out.RequestID == "":
		// The request client gives every run's value an id; without one
		// nothing can be kept, so nothing starts.
		out.Result.Wipe()
		r.release()
		return nil, request.ErrStopped
	}
	return gitOutcome(t.startKeptJob(ctx, out.RequestID, r, out.Result))
}

// Status is mcp.GitTransfers' Status: a transfer kept for this caller,
// only as a transfer.
func (g toolGits) Status(ctx context.Context, id string) (*mcp.GitOutcome, bool, error) {
	r := g.t.lookup(ctx, id, keptGitTransfer)
	if r == nil {
		return nil, false, nil
	}
	o, err := gitOutcome(r.jobOutcome(id))
	return o, true, err
}

// gitOutcome is a kept transfer's state as the tool's outcome.
func gitOutcome(p *mcp.RunPending, a keptAnswer, err error) (*mcp.GitOutcome, error) {
	switch {
	case err != nil:
		return nil, err
	case p != nil:
		return &mcp.GitOutcome{Pending: p}, nil
	}
	ka, ok := a.(*gitKeptAnswer)
	if !ok || ka == nil {
		return nil, request.ErrStopped
	}
	c := ka.a
	return &mcp.GitOutcome{Answer: &c}, nil
}

// gitKeptJob is a transfer as a kept entry (keptJob). link is cancelled
// when the link closes (a lost pairing among others): the transfer then
// ends, its command ended and no further one started.
type gitKeptJob struct {
	j    *gitJob
	link context.Context
}

func (k *gitKeptJob) kind() keptKind { return keptGitTransfer }

func (k *gitKeptJob) texts() keptTexts {
	return keptTexts{pending: TextGitPending, starting: TextGitStarting, running: TextGitRunning, interrupted: TextGitInterrupted}
}

func (k *gitKeptJob) begin(ctx context.Context, res *request.Result) (keptAnswer, error) {
	if k.link != nil {
		c, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(k.link, cancel)
		defer stop()
		ctx = c
	}
	a, err := k.j.transferWith(ctx, res)
	if err != nil {
		return nil, err
	}
	return &gitKeptAnswer{a: *a, store: k.j.store}, nil
}

// release gives back the lease (once begin has run, it is closed
// already; Close does nothing again) and deletes the agent's bundle.
func (k *gitKeptJob) release(bool) {
	if err := k.j.g.Close(); err != nil {
		k.j.g.ss.log.Warn("a git transfer's run slot was not freed", "err", err)
	}
	if k.j.bundle != nil {
		k.j.bundle.Release()
	}
}

// gitKeptAnswer is a transfer's answer (keptAnswer); store is set only on
// the kept one, so a copy names a fetched bundle and holds nothing.
type gitKeptAnswer struct {
	a     mcp.GitAnswer
	store *filexfer.Store
}

func (a *gitKeptAnswer) copy() keptAnswer { return &gitKeptAnswer{a: a.a} }

func (a *gitKeptAnswer) holds() bool { return a.store != nil && a.a.BundleRef != "" }

// forget deletes the fetched bundle the answer names (filexfer: a
// download that has begun keeps it until its reader closes; the refs
// are the store's own, never another pairing's).
func (a *gitKeptAnswer) forget() {
	if a.store != nil && a.a.BundleRef != "" {
		a.store.Forget(a.a.BundleRef)
	}
	a.a = mcp.GitAnswer{}
}
