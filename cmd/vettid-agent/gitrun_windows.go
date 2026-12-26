package main

// A git transfer's commands as the slot's runner (AGENT-PLAN §4.9 "Git
// transfers", "The run"; the lead's choice of one runstart run per
// command): one lease of a slot from the first command to the cleanup,
// each command in a run and a job of its own, the next started only once
// the previous job is confirmed empty and closed (runslots.Lease.EndOne).
// The transfer counts as one run: one lease, one hold of the service,
// one count of ss.runs, git's file held once for all of them.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vettid/vettid-agent/internal/gittransfer"
	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// leaseEndOne is runslots.Lease.EndOne; a variable so a test can stand in
// for a run's end.
var leaseEndOne = (*runslots.Lease).EndOne

// gitSecretVar is the variable gittransfer gives the header in, for the
// commands that name the server's URL; it reaches the runner only
// through runstart's WayEnv.
const gitSecretVar = "GIT_CONFIG_VALUE_0"

// maxGitStdin bounds what a command is given on its standard input (the
// object ids of the size step: 1,000,000 of 65 bytes at most).
const maxGitStdin = 70 << 20

// errGitLeaseOver: a command after the lease ended (a run's end not
// confirmed, or the transfer closed): nothing starts.
var errGitLeaseOver = errors.New("git transfer: the run slot's lease has ended")

// errGitLinkClosed: the vault link closed; no further command starts.
var errGitLinkClosed = errors.New("git transfer: the connection to the vault has ended")

// setLink makes the link's context stop further commands (Start).
func (g *gitLease) setLink(link context.Context) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.link = link
}

// gitLease is one transfer's lease of a slot.
type gitLease struct {
	ss *serviceSlots
	h  holder
	rr reservedRun

	mu sync.Mutex
	// unusable is why the slot is unusable after the transfer (a logon's
	// lasting refusal), given to the lease's Done.
	unusable error
	// over: the lease is done, by an end EndOne could not confirm
	// (unconfirmed says why) or by Close.
	over        bool
	unconfirmed error
	closed      bool
	// held: a command was refused because a run account is not denied
	// scheduled tasks; runs are held and no further command starts, but
	// the lease ends with Close as usual (its slot is not kept taken).
	held bool
	// link, once set (setLink), is the vault link's context: no command
	// starts once it is done, checked as each command starts, so none
	// starts after the link's close however its cancel reaches the
	// transfer's context.
	link context.Context
	// runner is the slot's runner SID, as the last command's spec gave
	// it: the owner a fetched bundle must have.
	runner string
	// inFlight: a command's start began (the lease armed), and no end of
	// it is confirmed yet: a job of it may exist. pendingErr is its
	// refusal when the start was refused with something left (started or
	// its cleanup pending). Close frees the slot only once that end is
	// confirmed; one it can't tell (a panic during the start) leaves the
	// lease taken until the service's next start.
	inFlight   bool
	pendingErr error
}

// errGitStartNotEnded: a git command's start did not end cleanly (a
// panic during it), so a process of it may be left in a job nobody
// holds; its slot stays taken until the service's next start.
var errGitStartNotEnded = errors.New("a git command's start did not end cleanly; its slot stays taken until the service's next start")

// runnerSID is the slot's runner SID ("" before any command started).
func (g *gitLease) runnerSID() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.runner
}

// reserveGit takes a slot for a transfer, before the vault is asked:
// git (the pinned launcher, an absolute path) held and hashed, a free
// slot taken, the service held, one count of ss.runs. ok false: o says
// why, and nothing is left taken.
func (ss *serviceSlots) reserveGit(ctx context.Context, h holder, git string) (*gitLease, runOutcome, bool) {
	ss.mu.RLock()
	why := ss.gitWhy
	ss.mu.RUnlock()
	if why != "" {
		return nil, runOutcome{Err: errGitStat(why)}, false
	}
	rr, o, ok := ss.reserveRun(ctx, h, git)
	if !ok {
		return nil, o, false
	}
	// work\git and work\tmp are run folders: each command's grant gives
	// them, and what earlier commands left in them, to that command's
	// logon SID only (runfolders.Run.ForGit).
	if err := rr.lease.Folders.ForGit(); err != nil {
		if rerr := ss.releaseRun(h, rr); rerr != nil {
			err = errors.Join(err, rerr)
		}
		return nil, runOutcome{Slot: o.Slot, Err: fmt.Errorf("the transfer's folders: %w", err)}, false
	}
	return &gitLease{ss: ss, h: h, rr: rr}, o, true
}

// Git is git's path as held, for Transfer.Git.
func (g *gitLease) Git() string { return g.rr.prog.Path }

// Work is the run's work/ folder, for Transfer.Work: the slot's, removed
// by the lease's Done only once every run's end is confirmed.
func (g *gitLease) Work() string { return g.rr.lease.Folders.Path(runfolders.Work) }

// splitSecret takes gitSecretVar out of env: what stays is the command's
// environment, the value goes through WayEnv. Twice is refused.
func splitSecret(env []string) (rest []string, secret []byte, err error) {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, gitSecretVar+"="); ok {
			if secret != nil {
				return nil, nil, errors.New("git transfer: the secret's variable is given twice")
			}
			secret = []byte(v)
			continue
		}
		rest = append(rest, kv)
	}
	return rest, secret, nil
}

// Start starts one command (gittransfer.Starter): a run of its own in
// the lease, as the slot's runner, with the command's whole environment,
// the secret only through WayEnv, its standard input through WayStdin,
// and the time left of ctx's deadline. It returns an error only when no
// program was started: a runstart refusal after the program's resume
// (Started), or with its cleanup pending (Pending), is a Process whose
// Wait gives the refusal and whose End finishes the cleanup.
func (g *gitLease) Start(ctx context.Context, c gittransfer.Command) (gittransfer.Process, error) {
	g.mu.Lock()
	over := g.over || g.closed || g.held
	link := g.link
	g.mu.Unlock()
	if over {
		return nil, errGitLeaseOver
	}
	if link != nil && link.Err() != nil {
		return nil, errGitLinkClosed
	}
	if c.Path != g.rr.prog.Path || len(c.Args) == 0 || c.Args[0] != c.Path {
		return nil, errors.New("git transfer: a command not of the git held for the run")
	}
	env, secret, err := splitSecret(c.Env)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	var stdin []byte
	if c.Stdin != nil {
		if secret != nil {
			return nil, errors.New("git transfer: standard input and the secret on one command")
		}
		if stdin, err = io.ReadAll(io.LimitReader(c.Stdin, maxGitStdin+1)); err != nil || len(stdin) > maxGitStdin {
			return nil, errors.New("git transfer: a command's standard input is too long")
		}
	}
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || !time.Now().Before(deadline) {
		return nil, errors.New("git transfer: no time left")
	}
	ss := g.ss
	lease, slot := g.rr.lease, g.rr.lease.Slot()
	// The hold is read before every command, as before every run: one
	// that began during the transfer (another slot's run found a run
	// account not denied scheduled tasks) stops it here.
	if why, held := ss.taskHeld(); held {
		g.mu.Lock()
		g.held = true
		g.mu.Unlock()
		return nil, errors.New(why)
	}

	// The arming and the spec under the service's read lock, released
	// however they end (a panic there would otherwise keep stopRuns
	// waiting for good).
	marked, starting := false, false
	defer func() {
		// Unwound (a panic) after runSpec began this command's logon
		// attempt mark and before the starter: no logon was tried, so
		// the mark goes, as an interrupted run's arming clears its own.
		// Only that mark: an older one may be a logon's.
		if marked && !starting {
			marked = false
			if err := ss.endChecked(g.rr.gen, slot, ""); err != nil {
				ss.log.Warn("an interrupted git command's logon attempt mark could not be cleared", "slot", slot, "err", err)
			}
		}
	}()
	spec, slotBad, err := func() (runstart.Spec, bool, error) {
		ss.mu.RLock()
		defer ss.mu.RUnlock()
		if err := lease.Arm(); err != nil {
			if errors.Is(err, runslots.ErrHeldForShare) {
				err = errors.Join(errShareInProgress, err)
			}
			return runstart.Spec{}, false, err
		}
		return ss.runSpec(lease, g.rr.launcher, g.rr.prog.Path, c.Args[1:], g.rr.vol, g.rr.idx, g.rr.gen, &marked)
	}()
	if err != nil {
		if slotBad {
			g.mu.Lock()
			g.unusable = errors.Join(g.unusable, err)
			g.mu.Unlock()
		}
		return nil, err
	}
	defer clear(spec.Password)
	g.mu.Lock()
	g.runner = spec.RunnerSID
	g.mu.Unlock()
	spec.Env, spec.Cwd = env, c.Dir
	switch {
	case secret != nil:
		spec.Way, spec.SecretName, spec.Value = runstart.WayEnv, gitSecretVar, secret
	case stdin != nil:
		spec.Way, spec.Value = runstart.WayStdin, stdin
	}
	spec.Limit = time.Until(deadline)
	// The set-up stops with the transfer's context and with the
	// service's own end, as a run's start does.
	stopCtx, stopSetup := context.WithCancel(ctx)
	defer stopSetup()
	defer context.AfterFunc(ss.runCtx, stopSetup)()
	spec.Stop = stopCtx.Done()

	logonSeen := false
	spec.AfterLogon = func(code uint32, err error) {
		logonSeen = true
		if why := ss.logonOutcome(g.rr.gen, slot, spec.RunnerName, code, err); why != nil {
			g.mu.Lock()
			g.unusable = errors.Join(g.unusable, why)
			g.mu.Unlock()
		}
	}
	out := &gitOutput{}
	spec.Output = func(stdout, stderr *os.File) { out.start(stdout, stderr, c.Stdout, c.Stderr) }
	if armHook != nil {
		armHook(&spec)
	}
	// From here a job of this command may exist until its end is
	// confirmed (endOne): Close frees nothing before. Set right before
	// the starter, so a panic before it costs no slot.
	g.mu.Lock()
	g.inFlight, g.pendingErr = true, nil
	g.mu.Unlock()
	starting = true // from here the logon's outcome or endChecked below ends the mark
	r, err := startProgram(spec)
	// What the starter returned is recorded before anything else is
	// done: the run, marked started (from here the lease's Done ends it
	// even if nothing else of this command does); a refusal with
	// something left, which Close hands to Done if no Wait or End does;
	// or a refusal with nothing left, so no job of it exists and a panic
	// in what follows doesn't keep the slot until the next start.
	var re *runstart.Error
	left := err != nil && errors.As(err, &re) && (re.Started || re.Pending)
	switch {
	case err == nil:
		if serr := lease.Started(r); serr != nil {
			ss.log.Warn("a git command's start could not be marked", "slot", slot, "err", serr)
		}
	case left:
		g.mu.Lock()
		g.pendingErr = err
		g.mu.Unlock()
	default:
		g.mu.Lock()
		g.inFlight = false
		g.mu.Unlock()
	}
	if !logonSeen {
		if why := ss.endChecked(g.rr.gen, slot, ""); why != nil {
			g.mu.Lock()
			g.unusable = errors.Join(g.unusable, why)
			g.mu.Unlock()
		}
	}
	if err != nil {
		// Runs are held, as for a run, and the transfer goes no further.
		if why := ss.taskHoldOf(err, slot); why != nil {
			g.mu.Lock()
			g.unusable, g.held = errors.Join(g.unusable, why), true
			g.mu.Unlock()
		}
		if left {
			// The program may have run, or something of it is left: a
			// process, never a start error.
			return &gitProc{g: g, startErr: err, out: out}, nil
		}
		// Nothing was started: the refusal's own cleanup is done; the
		// lease goes on unless its end can't be confirmed.
		if _, eerr := g.endOne(nil, err); eerr != nil {
			return nil, errors.Join(err, eerr)
		}
		return nil, err
	}
	out.start(r.Stdout, r.Stderr, c.Stdout, c.Stderr)
	return &gitProc{g: g, run: r, ctx: ctx, out: out}, nil
}

// endOne ends one command's run in the lease (leaseEndOne); an end it
// can't confirm ends the lease, keeping what made the slot unusable. A
// panic in the end counts as an end not confirmed.
func (g *gitLease) endOne(r *runstart.Run, startErr error) (res runstart.EndResult, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.over {
		return runstart.EndResult{}, errGitLeaseOver
	}
	defer func() {
		if p := recover(); p != nil {
			// The panic's type and its calls only: its value could hold
			// anything.
			g.ss.log.Error("a git command's end panicked", "panic", fmt.Sprintf("%T", p), "stack", runslots.PanicStack())
			err = errors.Join(runslots.ErrEndNotConfirmed, fmt.Errorf("a git command's end panicked (%T)", p))
		}
		if err != nil {
			g.over, g.unconfirmed = true, err
			return
		}
		// The command's end is confirmed: nothing of it is left.
		g.inFlight, g.pendingErr = false, nil
	}()
	return leaseEndOne(g.rr.lease, r, startErr, g.unusable)
}

// Close ends the transfer's lease once its last command's end is
// confirmed: the lease's Done (its folders, work/ included, removed once
// that is confirmed; the slot unusable if a logon said so), git's file
// released, the count of ss.runs and, after answerKept, the hold given
// back. A lease an unconfirmed end already ended keeps its slot out of
// use until Tidy confirms it. It returns why the slot is not free, if it
// is not.
func (g *gitLease) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	g.closed = true
	defer g.ss.runs.Done()
	defer time.AfterFunc(answerKept, g.h.Release)
	defer g.rr.prog.Close()
	// A command whose end isn't confirmed: Done ends what it knows of it
	// (the run marked started, or the refusal with its cleanup pending)
	// and frees the slot only once that end is confirmed. A start that
	// left nothing Done can end (a panic during it) is left as an
	// ordinary run's interrupted start is: the lease stays taken, armed,
	// until the service's next start, since a process of it may be left
	// in a job nobody holds; no run starts in that slot and a share is
	// refused meanwhile.
	startErr := error(nil)
	if g.inFlight {
		startErr = g.pendingErr
		if startErr == nil && !g.over && !g.rr.lease.HasStarted() {
			g.over = true
			g.ss.log.Error("a git command's start did not end cleanly; its slot stays taken until the service's next start", "slot", g.rr.lease.Slot())
			return errGitStartNotEnded
		}
	}
	unusable := g.unusable
	if g.over {
		// An end not confirmed has done the lease already, and a second
		// Done is refused; after a panic in a command's end it may not
		// have, and Done ends the lease, with the run marked started.
		_, _ = g.ss.done(g.rr.lease, nil, startErr, unusable)
		return g.unconfirmed
	}
	g.over = true
	_, err := g.ss.done(g.rr.lease, nil, startErr, unusable)
	return err
}

// gitOutput copies a command's two outputs to the transfer's writers.
type gitOutput struct {
	once    sync.Once
	started atomic.Bool
	done    sync.WaitGroup
	files   [2]*os.File
}

func (o *gitOutput) start(stdout, stderr *os.File, w1, w2 io.Writer) {
	o.once.Do(func() {
		o.started.Store(true)
		o.files = [2]*os.File{stdout, stderr}
		for i, w := range []io.Writer{w1, w2} {
			f := o.files[i]
			if w == nil {
				w = io.Discard
			}
			o.done.Add(1)
			go func() {
				defer o.done.Done()
				_, _ = io.Copy(w, f)
			}()
		}
	})
}

// finish waits up to d for the copies (a helper still holding the pipes
// after git's exit keeps them open), then closes the read ends, which
// ends them.
func (o *gitOutput) finish(d time.Duration) {
	if !o.started.Load() {
		return
	}
	ch := make(chan struct{})
	go func() { o.done.Wait(); close(ch) }()
	select {
	case <-ch:
	case <-time.After(d):
	}
	for _, f := range o.files {
		if f != nil {
			f.Close()
		}
	}
	<-ch
}

// gitProc is one command's run (gittransfer.Process).
type gitProc struct {
	g        *gitLease
	run      *runstart.Run
	startErr error // a refusal after the resume, or with its cleanup pending
	ctx      context.Context
	out      *gitOutput

	// waiting is held by Wait: End, called on a stop while Wait runs,
	// ends the run only once Wait has seen the stop (within waitStep), so
	// the run is never waited on and ended at once.
	waiting sync.Mutex
	endOnce sync.Once
	endErr  error
}

// errGitExit is a command's own non-zero exit.
type errGitExit uint32

func (e errGitExit) Error() string { return fmt.Sprintf("git exited with %d", uint32(e)) }

// Wait waits for the command to exit (or the time limit, or a stop) and
// for its outputs to be copied. After a stop, the time limit or an error
// the run is ended first (End's once), so a process left in its job that
// holds the outputs ends with it, and the outputs are finished after;
// the run and its token never outlive the stop by the readers' wait.
func (p *gitProc) Wait() error {
	p.waiting.Lock()
	defer p.waiting.Unlock()
	if p.run == nil {
		// A refusal after the resume, or with its cleanup pending: its
		// cleanup ends the job first, which ends any process still
		// holding the outputs, then they are finished, as for a stop.
		p.endLocked()
		p.out.finish(readerWait)
		return p.startErr
	}
	w := waitRun(p.ctx, p.g.ss.runCtx, runWait(p.run), waitStep, p.run.Deadline)
	if !w.exited {
		p.endLocked()
	}
	p.out.finish(readerWait)
	switch {
	case w.exited && w.exit == 0:
		return nil
	case w.exited:
		return errGitExit(w.exit)
	case w.timedOut:
		return errors.New("git transfer: the command's time limit passed")
	case w.stopped:
		return context.Canceled
	}
	return w.err
}

// End ends the command's run in the lease and confirms its job empty and
// closed (or finishes a refusal's cleanup), once; its result is kept.
func (p *gitProc) End() error {
	p.waiting.Lock()
	defer p.waiting.Unlock()
	return p.endLocked()
}

// endLocked is End's once; the caller holds waiting.
func (p *gitProc) endLocked() error {
	p.endOnce.Do(func() {
		_, p.endErr = p.g.endOne(p.run, p.startErr)
	})
	return p.endErr
}
