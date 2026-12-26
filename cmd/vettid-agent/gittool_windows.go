package main

// A git transfer once the vault's value is there (AGENT-PLAN §4.9 "Git
// transfers"; VAULT-MESSAGING 0.101.0 §10.11): the vault's answer
// compared with the request, git's installation checked again, the
// agent's bundle copied into work\in with its hash checked again, the
// transfer run in the slot's one lease, and a fetched bundle read on a
// checked handle into the file store, all before the lease's end
// removes work\.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/vettid/vettid-agent/internal/filexfer"
	"github.com/vettid/vettid-agent/internal/gittransfer"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runfolders"
)

// The texts of a transfer refused in the service (chosen; not in the
// spec).
const (
	TextGitAnswer        = "Your vault's answer did not confirm this transfer's operation, URL and branch, so nothing was sent. Try again; if it happens again, update your vault."
	TextGitNotProtected  = "Git's installation on this computer can be changed by an account other than an administrator's, so nothing was sent. Ask your administrator to run `vettid-agent status`."
	TextGitBundleChanged = "The bundle the connector received for this push could not be read back unchanged, so nothing was sent. Make the bundle again and push again."
	TextGitNotRun        = "The transfer could not be run on this computer, so nothing was sent."
	TextGitUnconfirmed   = "VettID could not confirm that the transfer's programs ended on this computer. Tell your administrator; `vettid-agent status` says more."
)

// The names a transfer's files have in its run's folders (chosen; not
// in the spec).
const (
	gitPushName  = "push.bundle"
	gitFetchName = "fetch.bundle"
)

// gitJob is what one transfer needs once its value is there: its lease,
// the call, the agent's bundle (a push's, taken from the store), the
// store and the caller (a fetch's bundle is offered to it).
type gitJob struct {
	g      *gitLease
	c      mcp.GitCall
	bundle *filexfer.Taken
	store  *filexfer.Store
	user   string
}

// checkInstallation is gittransfer.CheckInstallation; a variable so a
// test can stand in for the installation.
var checkInstallation = gittransfer.CheckInstallation

// transferWith runs j's transfer with res's value under ctx: res is
// wiped and the lease closed on every path; the agent's bundle is the
// keeper's to release (gitKeptJob.release), once.
// A transfer refused before git started answers an error (*request.Error)
// and sent nothing.
func (j *gitJob) transferWith(ctx context.Context, res *request.Result) (*mcp.GitAnswer, error) {
	defer res.Wipe()
	closed := false
	closeLease := func() error {
		closed = true
		return j.g.Close()
	}
	defer func() {
		if !closed {
			_ = j.g.Close()
		}
	}()
	req := &request.RunGit{Op: j.c.Op, URL: j.c.URL, Branch: j.c.Branch}
	if res.Run == nil || !res.Run.GitMatches(req) {
		j.g.ss.log.Warn("a git transfer was refused: the vault's answer does not confirm it", "git", res.Run != nil && res.Run.Git != nil)
		return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextGitAnswer}
	}
	seconds := j.c.Seconds
	if seconds <= 0 || seconds > 600 {
		seconds = 600
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
	defer cancel()
	if err := checkInstallation(ctx, j.g.Git()); err != nil {
		if ctx.Err() != nil {
			return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextRunStopped}
		}
		j.g.ss.log.Warn("a git transfer was refused: git's installation", "err", err)
		return &mcp.GitAnswer{Op: j.c.Op, Error: "git_not_protected", Reason: TextGitNotProtected}, nil
	}
	tr := &gittransfer.Transfer{Git: j.g.Git(), Work: j.g.Work(), URL: j.c.URL, Branch: j.c.Branch,
		User: res.Run.Git.User, Secret: res.Run.Value, Start: gitStarter(j.g)}
	tweakTransfer(tr)
	var r gittransfer.Result
	var err error
	switch j.c.Op {
	case request.GitPush:
		var in string
		if in, err = j.copyBundle(ctx); err != nil {
			j.g.ss.log.Warn("a git transfer was refused: the bundle", "err", err)
			// Only bytes that differ are "the bundle changed"; a write that
			// failed (a full disk) or the deadline is a transfer not run.
			if errors.Is(err, errBundleDiffers) {
				return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextGitBundleChanged}
			}
			if ctx.Err() != nil {
				return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextRunStopped}
			}
			return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextGitNotRun}
		}
		r, err = tr.Push(ctx, in, j.c.ID)
	case request.GitFetch:
		r, err = tr.Fetch(ctx, filepath.Join(j.g.rr.lease.Folders.Path(runfolders.Out), gitFetchName), j.c.Have)
	default:
		return nil, &request.Error{Code: runs.CodeBadRequest, Text: "The request is not valid."}
	}
	a := &mcp.GitAnswer{Op: j.c.Op, OK: r.OK, Pushed: r.Pushed, UpToDate: r.UpToDate, Tip: r.Tip, Error: r.Code, Reason: r.Reason}
	textMissing := "The server was reached and nothing was changed there, but the fetched bundle could not be handed over on this computer: fetch again."
	if a.Error == gittransfer.CodeBundleMissing {
		a.Reason = textMissing
	}
	var le *gittransfer.LocalError
	switch {
	case errors.As(err, &le):
		j.g.ss.log.Warn("a git transfer's step was not started", "why", le.Reason, "unconfirmed", r.Unconfirmed != "")
		if j.c.Op != request.GitFetch || r.Tip == "" {
			if r.Unconfirmed != "" {
				return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextGitUnconfirmed}
			}
			return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextGitNotRun}
		}
		// A fetch reached the server and read the tip, and a later step
		// never started: bundle_missing, with the tip.
		a.OK, a.Error, a.Reason = false, "bundle_missing", textMissing
		r.Bundle = ""
	case err != nil:
		j.g.ss.log.Warn("a git transfer was not run", "err", err)
		return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextGitNotRun}
	}
	if r.Unconfirmed != "" {
		// Something of the run may be left: what happened on the server
		// is still answered, and a fetched bundle is not read.
		j.g.ss.log.Warn("a git transfer's command did not confirm its end", "why", r.Unconfirmed)
		switch {
		case j.c.Op == request.GitFetch && a.OK && r.Bundle != "":
			a.OK, a.Error, a.Reason = false, "bundle_missing", textMissing
		case !a.OK && a.Error == "":
			return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextGitUnconfirmed}
		}
		r.Bundle = ""
	}
	if j.c.Op == request.GitFetch && a.OK && r.Bundle != "" {
		ref, err := j.offer(ctx)
		switch {
		case errors.Is(err, errFetchedTooLarge):
			a.OK, a.Error, a.Reason = false, gittransfer.CodeTooLarge, "The fetched bundle is over 256 MiB. The server was reached and nothing was changed there."
		case err != nil:
			j.g.ss.log.Warn("a fetched bundle could not be kept for the stub", "err", err)
			a.OK, a.Error, a.Reason = false, "bundle_missing", textMissing
		default:
			a.BundleRef = ref
		}
	}
	if err := closeLease(); err != nil {
		j.g.ss.log.Warn("a git transfer's run slot was not freed", "err", err)
	}
	return a, nil
}

// errBundleDiffers: the bundle read back is not the bytes received.
var errBundleDiffers = errors.New("the bundle read back differs from the one received")

// errFetchedTooLarge: the fetched bundle is over maxFetched.
var errFetchedTooLarge = errors.New("the fetched bundle is too large")

// maxFetched is a fetched bundle's largest size (filexfer.MaxBundle); a
// variable for the tests.
var maxFetched int64 = filexfer.MaxBundle

// copyBundle copies the agent's bundle into work\in as a new file,
// checking that exactly the bytes received, with their SHA-256, are
// written (errBundleDiffers otherwise); it stops with ctx. It returns
// the copy's path.
func (j *gitJob) copyBundle(ctx context.Context) (string, error) {
	if j.bundle == nil {
		return "", errors.New("no bundle")
	}
	src, err := os.Open(j.bundle.Path)
	if err != nil {
		return "", err
	}
	defer src.Close()
	in := filepath.Join(j.g.rr.lease.Folders.Path(runfolders.In), gitPushName)
	dst, err := os.OpenFile(in, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, cerr := io.Copy(io.MultiWriter(dst, h), ctxReader{ctx, io.LimitReader(src, j.bundle.Size+1)})
	if werr := dst.Close(); cerr == nil {
		cerr = werr
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	switch {
	case cerr != nil:
		return "", cerr
	case n != j.bundle.Size || !bytes.Equal(sum[:], j.bundle.Sum[:]):
		return "", fmt.Errorf("%w: %d bytes, not the %d received, or its SHA-256 differs", errBundleDiffers, n, j.bundle.Size)
	}
	return in, nil
}

// ctxReader is r, stopped with ctx between reads.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// offer reads the fetched bundle on a checked handle (a regular file of
// the runner's, link count 1) into the store, for the caller, within
// ctx. Its size is the handle's; over maxFetched it is
// errFetchedTooLarge. The file itself is left to the run's cleanup. The
// store's room (no_room) is known only here, after git has downloaded
// the bundle from the server: the answer is then bundle_missing, whose
// text says to fetch again.
func (j *gitJob) offer(ctx context.Context) (string, error) {
	f, size, err := j.g.rr.lease.Folders.OpenOutput(gitFetchName, j.g.runnerSID())
	if err != nil {
		return "", err
	}
	defer f.Close()
	if size > maxFetched {
		return "", errFetchedTooLarge
	}
	return j.store.OfferFile(ctx, j.user, f, size)
}

// gitStarter is a lease's Start as the transfer's starter; a variable
// so a test can run its commands as itself.
var gitStarter = func(g *gitLease) gittransfer.Starter { return g.Start }
