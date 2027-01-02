//go:build windows

package main

// The service's side of leash.run_with_secret on Windows (AGENT-PLAN
// §4.9; A3.8b): mcp.Runs. A call that passed the MCP checks is checked
// again by the run rules, its program resolved, held and hashed, and a
// run slot reserved, all before item.run is sent; only a value from the
// vault, answered within the call, is used: the run is armed with it
// (the runner's password read only then), started, waited for, and its
// redacted answer returned. A call answered pending (or vault_unreachable
// with the request's id) keeps its slot: when the vault's answer comes
// after the call has ended, the run starts in the background and its
// redacted answer is kept for leash.check_status (A3.8b part 4a). The
// runs are the service's vault link's (sessionLink), which outlives the
// stub while something is kept (part 4b): a kept run is read only by a
// caller whose token user is the one that asked, compared exactly. A run
// still waiting when the link closes is given back and never started.
//
// cwd, inputs and output come with a later part (the catalog's
// `folders`, VAULT-MESSAGING 0.93.0): until then a call with cwd is
// refused, and item.run leaves cwd out, so the run's own work/ folder is
// used (chosen; not in the spec).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/filexfer"
	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/leash"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/redact"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runstart"
	"github.com/vettid/vettid-vault/features/itemspec"
)

// runsStartAfterApproval says a run the vault answers after its tool
// call has ended is started (A3.8b part 4). Until it is true, no release
// may carry the service's runs: scripts/check-release-guard (run by the
// release workflow's draft job and by scripts/sign-release) refuses a
// tag whose Windows build does not compile it as a constant that is
// true.
const runsStartAfterApproval = true

// runAsker is the request client's run (request.Client.Run).
type runAsker interface {
	Run(ctx context.Context, r request.RunRequest) (*request.Outcome, error)
	Catalog(ctx context.Context) (*request.Outcome, error)
	// CatalogCheck is the catalog for a member folder's check: withdrawn,
	// with request.ErrNotInTime, if not answered within the call's budget.
	CatalogCheck(ctx context.Context) (*request.Outcome, error)
}

// runSlotOps is serviceSlots' side of a tool's run; a seam for tests.
type runSlotOps interface {
	reserveRun(ctx context.Context, h holder, program string) (reservedRun, runOutcome, bool)
	releaseRun(h holder, rr reservedRun) error
	armRun(h holder, rr reservedRun, args []string, env []runs.Var, sec runSecret, o runOutcome) (preparedRun, runOutcome, bool)
	launch(ctx context.Context, h holder, pr preparedRun, timeout time.Duration, fl runFiles, o runOutcome) runOutcome
	// judgeShare judges a member-folder cwd's share before the vault is
	// asked (serviceSlots.shareFor, nothing held).
	judgeShare(c *memberCwd) error
}

// toolRuns is the service's mcp.Runs: one per vault link, with that
// link's request client.
type toolRuns struct {
	slots   runSlotOps
	h       holder
	reqs    runAsker
	runPath []string
	// runVars are the operator's --run-env names.
	runVars []string
	log     *slog.Logger
	// resolve is run.ResolvePinned; a seam for tests.
	resolve func(argv0 string, runPath []string, pinned string) (string, error)
	// bg is the member's run context (serviceSlots.memberRunCtx): every
	// run of the link runs under it, not under its call's. It ends with
	// the service's stop, or when the member is found to be an
	// administrator. bgClosed, if set, is closed once the member's link
	// is closed after such an end (serviceSlots.memberRun).
	bg       context.Context
	bgClosed <-chan struct{}
	// keepFor is how long a kept run's answer stays after its end:
	// answerKept (AG9's 10 minutes); a seam for tests.
	keepFor time.Duration
	// beforeClaim, if set, is called just before a run claims its
	// reservation; a seam for tests.
	beforeClaim func()
	// afterWipe, if set, is called once a run the member's abort stopped
	// has wiped its value, before its line waits for the link's close; a
	// seam for tests.
	afterWipe func()
	// files is the service's file store, and reserveGit
	// serviceSlots.reserveGit: a git transfer's (gitkept_windows.go).
	files      *filexfer.Store
	reserveGit func(ctx context.Context, h holder, git string) (*gitLease, runOutcome, bool)
	// linkCtx is cancelled by Close: a transfer, unlike a run, ends with
	// its link (linkContext).
	linkCtx  context.Context
	linkStop context.CancelFunc

	mu     sync.Mutex
	kept   map[string]*referred // by request id
	closed bool
	// onEmpty, if set, is called (without mu) each time the last kept run
	// is dropped: the host may then close the link.
	onEmpty func()
}

func newToolRuns(ss *serviceSlots, h holder, reqs runAsker, log *slog.Logger) *toolRuns {
	t := &toolRuns{slots: ss, h: h, reqs: reqs, runPath: ss.run.path, runVars: runVarNames(ss.run.vars), log: log,
		resolve: runs.ResolvePinned, keepFor: answerKept}
	t.bg, t.bgClosed = ss.memberRun()
	t.reserveGit = ss.reserveGit
	return t
}

// The texts of a tool's run. TextRunFailed and TextProgramNotFound are
// AGENT-PLAN §11's; TextTwoRunning and TextSlotOutOfUse its NEW texts;
// the others NEW here (chosen; not in the spec).
const (
	TextRunFailed       = "The program could not be started."
	TextProgramNotFound = "The program was not found or cannot be run. Give an absolute path, or a name found in the connector's search path."
	TextTwoRunning      = "Two programs are already running with secrets. Wait for one to finish, then try again."
	TextSlotOutOfUse    = "No program can run now: the connector's run slots were not cleaned up after their last runs and stay out of use. Tell your administrator; `vettid-agent status` says which."
	TextShareInProgress = "The program was not started: an administrator is changing a folder shared with this connector's runs. Ask again once that is done."
	TextRunValue        = "The secret's value is empty, or holds characters that can't be passed this way, so nothing was run."
	TextRunStopped      = "The program was stopped before it finished: the connector's service stopped, or the run was ended. Its output is not shown."
	TextRunUnconfirmed  = "The program started, but VettID could not confirm how its run ended, so its output is not shown. Tell your administrator; `vettid-agent status` says more."
)

// The texts of AGENT-PLAN §11 for a run in a member folder (0.1.46):
// "Folder check failed", "Shared folders not readable", "Folder not
// openable" and "Folder name differs in capitals".
const (
	TextCwdNoCatalog     = "Your vault did not give the connector what it needs to check the folder, so nothing was run. Try again."
	TextSharesUnreadable = "The connector could not verify its list of shared folders on this computer, so nothing was run. Ask your administrator to run `vettid-agent status`."
	TextCwdNotOpenable   = "That folder could not be opened or checked on this computer, so nothing was run. Check that it exists, that its path is the real one with no link or short name in it, and that no other program is using it. If all that is right, ask your administrator to share it again."
	TextCwdCase          = "The folder's name on this computer differs in capitals from the one you listed or shared, so nothing was run. List it on your phone exactly as the computer shows it. If it was renamed, ask your administrator to share it again."
	TextOldVaultFolders  = "Your vault's software can't run programs in your folders or hand files in and out yet. Update your vault, or run without a folder."
)

// errOldVaultFolders is AGENT-PLAN §11 "Old vault, folders and files":
// an item whose catalog entry, or whose item.run answer, has no folders.
var errOldVaultFolders = &request.Error{Code: leash.ErrVaultTooOld.Code, Text: TextOldVaultFolders}

// ways maps a call's how to the secret's way.
var ways = map[string]runstart.Way{
	request.HowEnv: runstart.WayEnv, request.HowStdin: runstart.WayStdin, request.HowFile: runstart.WayFile,
}

// Run is mcp.Runs' Run.
func (t *toolRuns) Run(ctx context.Context, c mcp.RunCall) (*mcp.RunOutcome, error) {
	// The member folder's catalog check and item.run share the call's
	// one budget (AG9; AGENT-PLAN §4.9, step 2).
	ctx = request.WithCallStart(ctx, time.Now())
	way, ok := ways[c.How]
	switch {
	case !ok || len(c.Argv) == 0:
		return nil, &request.Error{Code: runs.CodeBadRequest, Text: "The request is not valid."}
	}
	if c.Name != "" && !runs.ValidName(c.Name) {
		return nil, &request.Error{Code: runs.CodeBadRequest, Text: "The variable name " + c.Name + " is not allowed."}
	}
	vars := envVars(c.Env)
	if err := runs.CheckRequestEnv(vars); err != nil {
		return nil, t.refusal(err)
	}
	// The operator's --run-env names are the operator's: a request may
	// not set one, nor name the secret's variable after one (any case).
	for _, n := range append(slices.Collect(maps.Keys(c.Env)), c.Name) {
		for _, op := range t.runVars {
			if n != "" && strings.EqualFold(n, op) {
				return nil, &request.Error{Code: runs.CodeBadRequest, Text: "The variable " + n + " is set by this computer's administrator for every run, so a request can't set it."}
			}
		}
	}
	program, err := t.resolve(c.Argv[0], t.runPath, "")
	if err != nil {
		return nil, t.refusal(err)
	}
	// A member folder (AGENT-PLAN §4.9 "A run in a member folder,
	// Windows"): its entry in the item's folders, from a new catalog
	// request, and its share, judged before a slot is reserved, only so
	// that the member is not asked for a run that would be refused. The
	// entry the vault's answer names decides (start), and the share is
	// read again once the run is armed.
	var cwd *memberCwd
	if c.Cwd != "" {
		e, err := t.cwdEntry(ctx, c.ItemID, c.Cwd)
		var ce *cwdRefused
		switch {
		case errors.As(err, &ce):
			return nil, t.refusal(err)
		case err != nil:
			// The catalog's own outcome, as leash.list_available's.
			return nil, err
		}
		cwd = &memberCwd{item: c.ItemID, path: c.Cwd, entry: e}
		// The share is judged now too (steps 4 and 5), so the member is
		// not asked, and no value arrives, for a run that would be
		// refused; the reading once the slot is armed decides.
		if err := t.slots.judgeShare(cwd); err != nil {
			return nil, t.refusal(err)
		}
	}
	// The slot is reserved before item.run is sent (AGENT-PLAN §4.9), so
	// a value never arrives for a run that can't start.
	rr, o, ok := t.slots.reserveRun(ctx, t.h, program)
	if !ok {
		return nil, t.refusal(o.Err)
	}
	rr.cwd = cwd
	ref := &referred{t: t, rr: rr, caller: callerOf(ctx), o: o, way: way, name: c.Name, args: c.Argv[1:], vars: vars, timeout: c.Timeout}
	out, err := t.reqs.Run(ctx, request.RunRequest{ItemID: c.ItemID, FieldID: c.FieldID, Program: rr.path, SHA256: rr.sha,
		Argv: c.Argv, Cwd: c.Cwd, How: c.How, Name: c.Name, Env: c.Env, Late: ref.late})
	var ue *request.Error
	switch {
	case err == nil && out != nil && out.Pending:
		// Referred, or slow: the slot stays reserved until the vault's
		// answer comes (ref.late) or the session ends. A link already
		// closed keeps nothing: the run will not start.
		if !t.keep(out.RequestID, ref, out.Waiting) {
			return nil, request.ErrStopped
		}
		return &mcp.RunOutcome{Pending: &mcp.RunPending{RequestID: out.RequestID, Waiting: out.Waiting, Text: request.TextRunPending}}, nil
	case errors.As(err, &ue) && ue.RequestID != "":
		// The vault was silent: its answer may still come, under this id.
		t.keep(ue.RequestID, ref, false)
		return nil, err
	case err != nil:
		ref.release()
		return nil, err
	case out == nil || out.Result == nil:
		// No outcome, or the request client closed with the session:
		// nothing to run.
		ref.release()
		if out == nil {
			return nil, errors.New("no outcome")
		}
		return nil, request.ErrStopped
	case ctx.Err() != nil:
		// The value came after the call ended: never used.
		out.Result.Wipe()
		ref.release()
		return nil, request.ErrRunLate
	case out.RequestID == "":
		// No id to keep it under: the run is the call's (the request
		// client gives every run's value one).
		return ref.start(ctx, out.Result)
	}
	return t.startKept(ctx, out.RequestID, ref, out.Result)
}

// startKept starts a run whose value came within its call as a referred
// run is started: under the member's run context, and kept under id for
// its caller while it runs (AGENT-SEPARATE-ACCOUNT §5: runs started for
// a stub go on when it leaves). The call waits for its end, or its own
// end, then answers by callAnswer.
func (t *toolRuns) startKept(ctx context.Context, id string, r *referred, res *request.Result) (*mcp.RunOutcome, error) {
	if !t.startAndWait(ctx, id, r, res) {
		return nil, request.ErrStopped
	}
	return t.callAnswer(id, r)
}

// startAndWait starts r, kept under id, with a value that came within
// its call, and waits for its end or the call's: false if the link has
// closed (res is wiped, and r given back by keep).
func (t *toolRuns) startAndWait(ctx context.Context, id string, r *referred, res *request.Result) bool {
	r.mu.Lock()
	r.starting = true
	r.finished = make(chan struct{})
	r.mu.Unlock()
	if !t.keep(id, r, false) {
		res.Wipe()
		return false
	}
	go r.run(t.bg, res)
	select {
	case <-r.finished:
	case <-ctx.Done():
	}
	return true
}

// startKeptJob is startKept for a job's entry: the call's answer is a
// copy of the job's, or pending, by callAnswer's rule; an answer that
// holds something to collect stays kept until it expires.
func (t *toolRuns) startKeptJob(ctx context.Context, id string, r *referred, res *request.Result) (*mcp.RunPending, keptAnswer, error) {
	if !t.startAndWait(ctx, id, r, res) {
		return nil, nil, request.ErrStopped
	}
	return t.callAnswerJob(id, r)
}

// callAnswerJob is callAnswer for a job's entry. A done entry whose
// answer holds something the caller collects later is not dropped: it
// expires as a kept answer does.
func (t *toolRuns) callAnswerJob(id string, r *referred) (*mcp.RunPending, keptAnswer, error) {
	// The job's texts, copy and holds run under r's lock: the unlock is
	// deferred, so a panic in one of them cannot leave it held (Close
	// would wait on it for ever).
	done, holds, p, a, err := func() (done, holds bool, p *mcp.RunPending, a keptAnswer, err error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		done = r.done
		if !done {
			r.unseen = true
		}
		p, a, err = r.jobOutcomeLocked(id)
		holds = done && r.other != nil && r.other.holds()
		return
	}()
	if done && !holds {
		t.drop(id, r)
	}
	return p, a, err
}

// callAnswer is the answer of a call whose run startKept started, by one
// rule, whichever of the run's end and the call's end came first: a
// final answer (the run's, or why it has none) is the call's, and the
// kept copy is dropped and zeroed; otherwise the run is still going, and
// the call answers pending. A call that ends before its run is never
// answered (the MCP server answers no cancelled call), so no one learns
// the run's id: it is marked unseen, and its answer is dropped as soon
// as it ends, not kept for leash.check_status (chosen; not in the spec).
//
// The choice and the answer are made under one hold of r's lock, so a
// run that ends between them is neither answered pending and dropped,
// nor answered and kept.
func (t *toolRuns) callAnswer(id string, r *referred) (*mcp.RunOutcome, error) {
	r.mu.Lock()
	done := r.done
	if !done {
		r.unseen = true
	}
	o, err := r.outcomeLocked(id)
	r.mu.Unlock()
	if done {
		t.drop(id, r)
	}
	return o, err
}

// drop removes a kept run whose answer was given within its call, or
// that no one can ask for (unseen), and zeroes the kept copy.
func (t *toolRuns) drop(id string, r *referred) {
	t.mu.Lock()
	emptied := false
	if t.kept[id] == r {
		delete(t.kept, id)
		emptied = len(t.kept) == 0
	}
	onEmpty := t.onEmpty
	t.mu.Unlock()
	r.mu.Lock()
	r.dropped = true
	r.mu.Unlock()
	r.wipe()
	if emptied && onEmpty != nil {
		onEmpty()
	}
}

// keptKind is what a kept entry is, and part of what is kept: a run
// (the zero value; leash.run_with_secret) or a git transfer
// (leash.git_transfer, AGENT-PLAN §4.9 "Git transfers"). An entry is
// answered only as its own kind: to a check for another kind, its id is
// not known.
type keptKind int

const (
	keptRun keptKind = iota
	keptGitTransfer
)

// keptJob is what an entry of a kind other than a run does where a
// run's is referred's own code (start, releaseNow, the answer's
// wipe). The keeping is referred's and toolRuns' for every kind: kept
// under the request id for the caller's token user only, started once
// claimed, answered for keepFor, given back or dropped when the link
// closes, and counted in Kept until then.
type keptJob interface {
	// kind is the entry's kind (never keptRun); it does not change.
	kind() keptKind
	// texts are the entry's own texts while it waits, starts and runs,
	// and when it is interrupted.
	texts() keptTexts
	// begin starts the entry with the vault's answer under ctx, once
	// claimed, and answers. res is the keeper's: it is wiped once begin
	// returns, whatever begin does. An answer given with an error is
	// forgotten at once.
	begin(ctx context.Context, res *request.Result) (keptAnswer, error)
	// release gives back what was reserved for the entry. The keeper
	// calls it exactly once: with started false when the entry ends
	// without being claimed (the reservation is still the job's), with
	// started true once begin has returned or panicked.
	release(started bool)
}

// keptTexts are a job's texts (keptJob.texts).
type keptTexts struct {
	pending, starting, running, interrupted string
}

// keptAnswer is a job's answer.
type keptAnswer interface {
	// copy is a copy for one reader, made under the entry's lock: what
	// forget does to the kept answer never reaches it, and the copy holds
	// nothing itself (forgetting it is not needed, and does nothing).
	copy() keptAnswer
	// holds says whether it names something the caller collects later
	// (a fetched bundle): answered within its call, the entry then stays
	// kept until it expires, so that it lives as long as a kept answer.
	holds() bool
	// forget zeroes it and drops what it names. The keeper calls it once,
	// outside every lock, and contains a panic in it. It may run after
	// the link's Close has returned (an expiry already cleaning up, or
	// begin still running at Close), also once a new pairing has started:
	// what it drops must be its own, never the next pairing's. No new
	// collection starts after it; something a reader is collecting is
	// deleted only once that reader lets go.
	forget()
}

// referred is one run (or another kind's entry, with a job) from its
// reservation on: in the call, or, once the call has returned pending,
// kept for the vault's late answer (late) and leash.check_status
// (Status). Its fields after mu are guarded by it.
type referred struct {
	t       *toolRuns
	job     keptJob // nil for a run
	rr      reservedRun
	o       runOutcome
	way     runstart.Way
	name    string
	args    []string
	vars    []runs.Var
	timeout time.Duration

	// caller is the token user of the stub whose call asked (callerOf):
	// only that user reads the kept run.
	caller string

	mu sync.Mutex
	// ended: the reservation is given back, or claimed for the start: a
	// value that comes after is wiped at once, and nothing launches.
	ended    bool
	waiting  bool // the vault holds it for the member's approval
	starting bool // its value came after the call; the start is not confirmed yet
	running  bool // launch confirmed the program's start
	done     bool
	finished chan struct{} // if set, closed once done (startKept)
	answer   *mcp.RunOutcome
	other    keptAnswer // a job's answer (begin's)
	err      error
	// released: the job's release has been called (releaseJob).
	released bool
	expiry   *time.Timer // drops the kept answer (expireLater)
	// id is the request id it is kept under (keep).
	id string
	// unseen: its call ended before it, unanswered, so no one knows its
	// id (callAnswer): its answer is dropped at its end, not kept.
	unseen bool
	// dropped: drop has taken it out of the kept runs; an expiry set
	// after is stopped at once.
	dropped bool
}

// kind is r's kind: its job's, or keptRun.
func (r *referred) kind() keptKind {
	if r.job == nil {
		return keptRun
	}
	return r.job.kind()
}

// releaseJob calls the job's release, once (keptJob.release), outside
// r's lock, containing a panic in it.
func (r *referred) releaseJob(started bool) {
	if r.job == nil {
		return
	}
	r.mu.Lock()
	if r.released {
		r.mu.Unlock()
		return
	}
	r.released = true
	r.mu.Unlock()
	defer func() {
		if p := recover(); p != nil {
			r.t.log.Error("a kept request's release panicked", "kind", r.kind(), "panic", fmt.Sprintf("%T", p))
		}
	}()
	r.job.release(started)
}

// forgetAnswer forgets a job's answer taken out of r (keptAnswer.forget),
// outside every lock, containing a panic in it.
func (r *referred) forgetAnswer(a keptAnswer) {
	if a == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			r.t.log.Error("a kept answer's forget panicked", "kind", r.kind(), "panic", fmt.Sprintf("%T", p))
		}
	}()
	a.forget()
}

// end marks the reservation spent; false if it was already.
func (r *referred) end() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return false
	}
	r.ended = true
	return true
}

// release gives the reserved slot back, once.
func (r *referred) release() {
	if !r.end() {
		return
	}
	r.releaseNow()
}

// releaseNow gives the reserved slot back (a job's reservation, by
// release, as not started): the caller has ended it.
func (r *referred) releaseNow() {
	if r.job != nil {
		r.releaseJob(false)
		return
	}
	if err := r.t.slots.releaseRun(r.t.h, r.rr); err != nil {
		r.t.log.Warn("a reserved run slot was given back with an error", "slot", r.o.Slot, "err", err)
	}
}

// The stages of start, for its panic's cleanup.
const (
	stageReserved  = iota // nothing taken from the reservation yet
	stageArming           // claimed, and in armRun, which owns the reservation
	stageLaunching        // armed, and in launch, which owns the run
	stageAnswered         // armRun refused, or launch returned
)

// TextRunInterrupted answers a run that panicked (chosen; not in the
// spec).
const TextRunInterrupted = "The run was stopped by an internal error in the connector. It may not have run, or may not have finished."

// start runs with res's value: checked, a redaction set made, claimed,
// armed, launched under ctx, and answered. res is wiped on every path,
// after the run has ended. A run the session has ended, or whose
// reservation is given back, starts nothing.
//
// A panic is contained here, and the run answered TextRunInterrupted:
// before arming, the slot is given back. Once armRun or launch had the
// run, whether a logon was made or a program started is not known, so
// its lease is left as it is: the slot stays taken, and no run is given
// it until the service's next start tidies it (chosen; not in the spec).
// The count of runs and the hold are given back as the panic passes (by
// armRun's guard, or launch's deferred steps); armRun's guard also
// clears the password and removes a secret file written, and in launch
// the held program is closed and the armed password cleared here.
func (r *referred) start(ctx context.Context, res *request.Result) (a *mcp.RunOutcome, err error) {
	defer res.Wipe()
	stage := stageReserved
	var pr preparedRun
	defer func() {
		p := recover()
		if p == nil {
			return
		}
		// The panic's type only: its value could hold anything.
		r.t.log.Error("a run panicked and was stopped", "slot", r.o.Slot, "stage", stage, "panic", fmt.Sprintf("%T", p))
		switch stage {
		case stageReserved:
			r.release()
		case stageLaunching:
			clear(pr.spec.Password)
			if r.rr.prog != nil {
				r.rr.prog.Close()
			}
		}
		a, err = nil, &request.Error{Code: runs.CodeRunFailed, Text: TextRunInterrupted}
	}()
	if res.Run == nil {
		r.release()
		return nil, errors.New("an answer with no run value")
	}
	v := res.Run.Value
	if r.way == runstart.WayEnv && (bytes.IndexByte(v, 0) >= 0 || !utf8.Valid(v)) {
		r.release()
		return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextRunValue}
	}
	set, err := redact.NewRunSet(v)
	if err != nil {
		r.release()
		return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextRunValue}
	}
	defer set.Clear()
	// rr is the reservation as armed: r.rr itself is never changed here,
	// since Close may read it meanwhile.
	rr := r.rr
	if rr.cwd != nil {
		// What the member approved: the entry the vault's answer names
		// decides from here on, never the catalog's (AGENT-PLAN §4.9,
		// step 3). It must be a valid entry (not a root) and hold cwd;
		// its write says whether the run is read only. Without one
		// nothing starts.
		a := res.Run.Cwd
		switch {
		case !res.Run.Folders:
			r.release()
			r.t.log.Warn("a run was refused: the vault's answer names no folders (a vault before VAULT-MESSAGING 0.100.31)")
			return nil, errOldVaultFolders
		case a == nil || !itemspec.ValidFolderPath(a.Path) || !launcher.InFolderExact(rr.cwd.path, a.Path):
			r.release()
			r.t.log.Warn("a run was refused: the vault's answer does not name an approved folder that holds the working folder", "named", a != nil)
			return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextCwdNoCatalog}
		}
		rr.cwd = &memberCwd{item: rr.cwd.item, path: rr.cwd.path, entry: *a}
	}
	if r.t.beforeClaim != nil {
		r.t.beforeClaim()
	}
	if !r.t.claim(r) {
		// Given back already, or the session has ended: nothing launches,
		// and the reservation is given back (if Close has not, for a run
		// not kept yet).
		r.release()
		return nil, request.ErrStopped
	}
	stage = stageArming
	pr, o, ok := r.t.slots.armRun(r.t.h, rr, r.args, r.vars, runSecret{way: r.way, name: r.name, value: v}, r.o)
	if !ok {
		stage = stageAnswered
		return nil, r.t.refusal(o.Err)
	}
	stage = stageLaunching
	onStart := func() {
		r.mu.Lock()
		r.starting, r.running = false, true
		r.mu.Unlock()
	}
	o = r.t.slots.launch(ctx, r.t.h, pr, r.timeout, runFiles{Redact: set, OnStart: onStart}, o)
	stage = stageAnswered
	if o.OwnStop && ctx == r.t.bg {
		// Stopped by the member's run context, which only abortMemberRuns
		// ends while the service runs: the member was found an
		// administrator (memberFoundAdmin). The run's end is tied to that
		// finding here, by its request id (chosen; not in the spec). A run
		// under its call's context (no request id) is stopped by the
		// call's end, not logged so. The line is written once the
		// member's link is closed and what it kept cleared
		// (AGENT-SEPARATE-ACCOUNT §3 "Logs"): nothing can use the request
		// id by then. The value is wiped before the wait (and again by the
		// defers).
		res.Wipe()
		set.Clear()
		if r.t.afterWipe != nil {
			r.t.afterWipe()
		}
		if r.t.bgClosed != nil {
			<-r.t.bgClosed
		}
		r.mu.Lock()
		id := r.id
		r.mu.Unlock()
		msg := msgRunEndedAdmin
		if !o.EndConfirmed {
			msg = msgRunEndUnconfirmedAdmin
		}
		r.t.log.Warn(msg, "request_id", id, "slot", o.Slot, "processes", o.Processes)
	}
	return r.t.answer(o)
}

// late takes the vault's answer that came after the call returned
// (request.RunRequest.Late): a value starts the run in the background,
// under the service's context, unless the session has ended or the
// reservation is given back (then the value is wiped at once); no value
// gives the slot back. Either way the outcome is kept for Status.
func (r *referred) late(id string, res *request.Result, rerr *request.Error) {
	// The id is bound before anything else: the answer can come before
	// Run has kept the run under it (keep sets the same id).
	r.mu.Lock()
	if r.id == "" {
		r.id = id
	}
	r.mu.Unlock()
	if res == nil {
		r.release()
		var err error = rerr
		if rerr == nil {
			err = errors.New("no outcome")
		}
		r.finish(nil, err)
		return
	}
	if r.t.ended() {
		res.Wipe()
		r.release()
		r.finish(nil, request.ErrStopped)
		return
	}
	r.mu.Lock()
	if r.ended || r.done {
		// The slot is given back already: nothing launches, and the
		// outcome kept stays as it is.
		r.mu.Unlock()
		res.Wipe()
		return
	}
	r.starting, r.waiting = true, false
	r.mu.Unlock()
	go r.run(r.t.bg, res)
}

// run starts r with res under ctx and records its outcome (finish): a
// run by start, another kind by its job (startJob).
func (r *referred) run(ctx context.Context, res *request.Result) {
	if r.job == nil {
		a, err := r.start(ctx, res)
		r.finish(a, err)
		return
	}
	o, err := r.startJob(ctx, res)
	r.finishWith(nil, o, err)
}

// startJob claims a job's entry and begins it with res: an entry the
// session has ended, or whose reservation is given back, begins nothing
// (its reservation is given back if Close has not). res is wiped on
// every path. Once claimed, the job's release is called once begin has
// returned or panicked; a panic is contained and answered with the
// job's interrupted text.
func (r *referred) startJob(ctx context.Context, res *request.Result) (o keptAnswer, err error) {
	defer res.Wipe()
	if r.t.beforeClaim != nil {
		r.t.beforeClaim()
	}
	if !r.t.claim(r) {
		r.release()
		return nil, request.ErrStopped
	}
	r.mu.Lock()
	r.starting, r.running = false, true
	r.mu.Unlock()
	defer r.releaseJob(true)
	defer func() {
		if p := recover(); p != nil {
			r.t.log.Error("a kept request panicked and was stopped", "kind", r.kind(), "panic", fmt.Sprintf("%T", p))
			o, err = nil, &request.Error{Code: runs.CodeRunFailed, Text: r.job.texts().interrupted}
		}
	}()
	return r.job.begin(ctx, res)
}

// finish records a kept run's outcome, kept for answerKept and then
// zeroed; a session that has ended keeps nothing.
// A run whose call ended unanswered (unseen) keeps nothing. The expiry
// is set before the call waiting in startKept is woken, so the call's
// drop stops it.
func (r *referred) finish(a *mcp.RunOutcome, err error) { r.finishWith(a, nil, err) }

// finishWith is finish, with a job's answer (other) too. An answer
// given with an error is not kept: it is forgotten at once.
func (r *referred) finishWith(a *mcp.RunOutcome, other keptAnswer, err error) {
	if other != nil && err != nil {
		r.forgetAnswer(other)
		other = nil
	}
	r.mu.Lock()
	r.starting, r.running, r.done, r.answer, r.other, r.err = false, false, true, a, other, err
	unseen, id := r.unseen, r.id
	r.mu.Unlock()
	switch {
	case unseen:
		r.t.drop(id, r)
	case !r.t.expireLater(r):
		r.wipe()
	}
	r.mu.Lock()
	if r.finished != nil {
		close(r.finished)
	}
	r.mu.Unlock()
}

// wipe zeroes a kept answer's output and stops its expiry. A job's
// answer is taken out under the lock, once, and forgotten after it.
func (r *referred) wipe() {
	r.mu.Lock()
	if r.expiry != nil {
		r.expiry.Stop()
	}
	if r.answer != nil && r.answer.Answer != nil {
		clear(r.answer.Answer.Stdout)
		clear(r.answer.Answer.Stderr)
	}
	r.answer = nil
	other := r.other
	r.other = nil
	r.mu.Unlock()
	r.forgetAnswer(other)
}

// jobOutcome is a job entry's state for its kind's check: pending (with
// the job's texts), or done, with a copy of begin's answer, made under
// the lock (forget never reaches it), or its error.
func (r *referred) jobOutcome(id string) (pending *mcp.RunPending, answer keptAnswer, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.jobOutcomeLocked(id)
}

// jobOutcomeLocked is jobOutcome, with r's lock held.
func (r *referred) jobOutcomeLocked(id string) (pending *mcp.RunPending, answer keptAnswer, err error) {
	tx := r.job.texts()
	switch {
	case r.done:
		if r.err != nil {
			return nil, nil, r.err
		}
		if r.other == nil {
			return nil, nil, request.ErrStopped
		}
		return nil, r.other.copy(), nil
	case r.running:
		return &mcp.RunPending{RequestID: id, Text: tx.running}, nil, nil
	case r.starting:
		return &mcp.RunPending{RequestID: id, Text: tx.starting}, nil, nil
	}
	return &mcp.RunPending{RequestID: id, Waiting: r.waiting, Text: tx.pending}, nil, nil
}

// outcome is a kept run's answer for leash.check_status: a copy, made
// under the lock, so expiry or Close may zero the kept one meanwhile.
func (r *referred) outcome(id string) (*mcp.RunOutcome, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.outcomeLocked(id)
}

// outcomeLocked is outcome, with r's lock held.
func (r *referred) outcomeLocked(id string) (*mcp.RunOutcome, error) {
	switch {
	case r.done:
		if r.err != nil {
			return nil, r.err
		}
		if r.answer == nil || r.answer.Answer == nil {
			return nil, request.ErrStopped
		}
		c := *r.answer.Answer
		c.Stdout, c.Stderr = slices.Clone(c.Stdout), slices.Clone(c.Stderr)
		return &mcp.RunOutcome{Answer: &c}, nil
	case r.running:
		return &mcp.RunOutcome{Pending: &mcp.RunPending{RequestID: id, Text: request.TextRunRunning}}, nil
	case r.starting:
		return &mcp.RunOutcome{Pending: &mcp.RunPending{RequestID: id, Text: request.TextRunStarting}}, nil
	}
	return &mcp.RunOutcome{Pending: &mcp.RunPending{RequestID: id, Waiting: r.waiting, Text: request.TextRunPending}}, nil
}

// claim ends r's reservation for its start, under the session's lock:
// false once the session has ended (Close gives r back) or r is ended.
func (t *toolRuns) claim(r *referred) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.closed && r.end()
}

// ended says whether the session has ended (Close).
func (t *toolRuns) ended() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// keep records a run whose call returned before the vault's answer (or
// that may outlive its call, startKept), for Status, to its caller
// only; once the link has closed, the run is given back instead, and
// keep reports false.
func (t *toolRuns) keep(id string, r *referred, waiting bool) bool {
	r.mu.Lock()
	r.id = id
	if !r.starting && !r.running && !r.done {
		r.waiting = waiting
	}
	r.mu.Unlock()
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		r.release()
		r.wipe() // an answer that already came is not kept either
		return false
	}
	if t.kept == nil {
		t.kept = make(map[string]*referred)
	}
	t.kept[id] = r
	t.mu.Unlock()
	return true
}

// expireLater drops r's entry keepFor from now, zeroing its answer;
// false once the session has ended (nothing is kept then).
func (t *toolRuns) expireLater(r *referred) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	timer := time.AfterFunc(t.keepFor, func() {
		t.mu.Lock()
		was := len(t.kept)
		for id, k := range t.kept {
			if k == r {
				delete(t.kept, id)
			}
		}
		emptied := was > 0 && len(t.kept) == 0
		onEmpty := t.onEmpty
		t.mu.Unlock()
		r.wipe()
		if emptied && onEmpty != nil {
			onEmpty()
		}
	})
	r.mu.Lock()
	if r.dropped {
		timer.Stop()
	} else {
		r.expiry = timer
	}
	r.mu.Unlock()
	return true
}

// Status is mcp.Runs' Status: a run kept for leash.check_status. Only
// the caller whose call asked reads it, by its token user compared
// exactly (callerOf; a caller with none reads nothing): a request id is
// not a capability. To any other caller the run is not known, and the
// request client, which gives no run's status (request.Options
// RunsApart), answers it as an id it does not know. The runs are the
// pairing's: a forget or a new pairing closes them.
func (t *toolRuns) Status(ctx context.Context, id string) (*mcp.RunOutcome, bool, error) {
	r := t.lookup(ctx, id, keptRun)
	if r == nil {
		return nil, false, nil
	}
	o, err := r.outcome(id)
	return o, true, err
}

// lookup is the entry kept under id for ctx's caller, of kind: nil when
// there is none, it is another caller's (or the caller has no token
// user), or it is of another kind.
func (t *toolRuns) lookup(ctx context.Context, id string, kind keptKind) *referred {
	caller := callerOf(ctx)
	t.mu.Lock()
	r, ok := t.kept[id]
	t.mu.Unlock()
	if !ok || caller == "" || r.caller != caller || r.kind() != kind {
		return nil
	}
	return r
}

// Kept is how many runs are kept (waiting, starting, running, or
// answered and not yet expired): while any is, the link stays.
func (t *toolRuns) Kept() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.kept)
}

// SetOnEmpty sets the call made each time the last kept run is dropped.
func (t *toolRuns) SetOnEmpty(f func()) {
	t.mu.Lock()
	t.onEmpty = f
	t.mu.Unlock()
}

// Close ends the link's runs when it closes (and again, doing nothing):
// no run starts after it; every run still waiting for the vault is
// given back; the kept answers are zeroed and dropped, their expiry
// stopped. A run already
// started goes on to its end, answered to no one (its output is zeroed
// then).
func (t *toolRuns) Close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	kept := t.kept
	t.kept = nil
	if t.linkStop != nil {
		t.linkStop()
	}
	t.mu.Unlock()
	for _, r := range kept {
		r.release()
		r.wipe()
	}
}

// linkContext is a context that the link's Close cancels (one already
// closed gives one cancelled): a git transfer's, which ends with the
// link, its command ended and no further one started.
func (t *toolRuns) linkContext() context.Context {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.linkCtx == nil {
		t.linkCtx, t.linkStop = context.WithCancel(context.Background())
		if t.closed {
			t.linkStop()
		}
	}
	return t.linkCtx
}

// answer is a launched run's answer, or why it has none: a run that did
// not start is refused; one whose end, its wait or its folder's read is
// not confirmed, one stopped by the service's stop or the call's end, or
// one whose folder became a link, is shown no output (fail secure).
func (t *toolRuns) answer(o runOutcome) (*mcp.RunOutcome, error) {
	switch {
	case !o.Started:
		return nil, t.refusal(o.Err)
	case o.Err != nil:
		var se *runstart.Error
		if errors.As(o.Err, &se) {
			// Done's copy of Pending, not the refusal's own: the slots'
			// Tidy may clear that one meanwhile. Without Done's word the
			// cleanup counts as pending: the program is never said to be
			// stopped on a guess.
			if text, ok := se.TextAt(!o.RefusalSettled); ok {
				t.log.Warn("a run was refused after it started", "slot", o.Slot, "err", o.Err)
				return nil, &request.Error{Code: runs.CodeRunFailed, Text: text}
			}
		}
		t.log.Warn("a run's end is not confirmed", "slot", o.Slot, "err", o.Err)
		return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextRunUnconfirmed}
	case !o.LinkRead || o.LinkErr != nil:
		t.log.Warn("a run's working folder was not read after its end", "slot", o.Slot, "err", o.LinkErr)
		return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextRunUnconfirmed}
	case o.WaitErr != nil:
		t.log.Warn("a run's wait failed", "slot", o.Slot, "err", o.WaitErr)
		return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextRunUnconfirmed}
	case o.Stopped:
		return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextRunStopped}
	case o.BecameLink:
		t.log.Warn("a run's working folder became a link", "slot", o.Slot)
		return nil, &request.Error{Code: runs.CodeRunFailed, Text: runstart.TextBecameLink}
	}
	return &mcp.RunOutcome{Answer: &mcp.RunAnswer{Exited: o.Exited, ExitCode: o.Exit, TimedOut: o.TimedOut,
		Stdout: o.Output, Stderr: o.ErrOutput, Truncated: o.Truncated, Redacted: o.Redacted}}, nil
}

// refusal is the tool's error for a run refused before it started: the
// run package's code with §11's text (its message names the request's
// own names only for bad_request), the slot texts, the start's texts,
// and TextRunFailed otherwise. The cause is logged.
func (t *toolRuns) refusal(err error) error {
	if err == nil {
		err = errors.New("no reason")
	}
	t.log.Warn("a run was refused", "err", err, "refusal", refusalCause(err))
	var se *runstart.Error
	var re *runs.Error
	var ce *cwdRefused
	switch {
	case errors.As(err, &ce) && ce.code != "":
		return &request.Error{Code: ce.code, Text: ce.text}
	case errors.As(err, &ce):
		return &request.Error{Code: codeCwdNotAllowed, Text: ce.text, Where: "cwd"}
	case errors.Is(err, errTwoRunning):
		return &request.Error{Code: "rate_limited_local", Text: TextTwoRunning}
	case errors.Is(err, errSlotOutOfUse):
		return &request.Error{Code: runs.CodeRunFailed, Text: TextSlotOutOfUse}
	case errors.Is(err, errShareInProgress):
		return &request.Error{Code: runs.CodeRunFailed, Text: TextShareInProgress}
	case errors.Is(err, runstart.ErrStoppedBeforeResume):
		// A stop during the set-up, answered as one before the launch.
		return &request.Error{Code: runs.CodeRunFailed, Text: TextRunFailed}
	case errors.As(err, &se):
		if text, ok := se.Text(); ok {
			return &request.Error{Code: runs.CodeRunFailed, Text: text}
		}
	case errors.As(err, &re):
		switch re.Code {
		case runs.CodeProgramNotFound:
			return &request.Error{Code: re.Code, Text: TextProgramNotFound}
		case runs.CodeBadRequest:
			return &request.Error{Code: re.Code, Text: "The request is not valid: " + re.Msg + "."}
		}
	}
	return &request.Error{Code: runs.CodeRunFailed, Text: TextRunFailed}
}

// envVars is a call's env as run.Var, in name order.
func envVars(env map[string]string) []runs.Var {
	out := make([]runs.Var, 0, len(env))
	for _, k := range slices.Sorted(maps.Keys(env)) {
		out = append(out, runs.Var{Name: k, Value: env[k]})
	}
	return out
}

// codeCwdNotAllowed is the vault's code for a cwd outside the item's
// folders (VAULT-MESSAGING 0.93.0), which the connector also answers for
// a folder not shared on this computer, outside the shared folder, or
// shared with write for a read-only entry (AGENT-PLAN §4.5, §4.9).
const codeCwdNotAllowed = "cwd_not_allowed"

// TextCwdReadOnly is AGENT-PLAN §11 "Read-only folder, share writable":
// %[1]s is the item's entry, %[2]s the shared folder (the same, one above
// it or one inside it), %[3]s the pairing's name.
const TextCwdReadOnly = "%[1]s is read only for this item, but %[2]s is shared with write access on this computer. Ask your administrator to share it read only (`vettid-agent share --name %[3]s %[2]s`, without `--write`), or allow changes to %[1]s for this item on your phone."

// memberCwd is a run's cwd in a member folder (AGENT-PLAN §4.9): the
// path as given (clean, never resolved) and the item's folders entry it
// is in.
type memberCwd struct {
	item  string
	path  string
	entry request.CatalogFolder
}

// cwdRefused is a run refused for its cwd: cwd_not_allowed with text,
// or code with text when code is set (run_failed for the texts of
// AGENT-PLAN §11 that say the computer could not check the folder).
type cwdRefused struct {
	code string
	text string
	// cause is what was wrong, as a fixed name with no path: the Event
	// Log's only reason for it (its handler drops err, which can hold
	// paths).
	cause string
	err   error
}

func (e *cwdRefused) Error() string {
	if e.err != nil {
		return "the working folder: " + e.err.Error()
	}
	return "the working folder: " + e.text
}

func (e *cwdRefused) Unwrap() error { return e.err }

// refusalCause is a run's refusal named for the Event Log, with no path
// or value: a working folder's cause, a start's step, or a code.
func refusalCause(err error) string {
	var ce *cwdRefused
	var se *runstart.Error
	var re *runs.Error
	var qe *request.Error
	switch {
	case errors.As(err, &ce) && ce.cause != "":
		return "cwd_" + ce.cause
	case errors.As(err, &se):
		return "step_" + se.Step
	case errors.As(err, &re):
		return re.Code
	case errors.As(err, &qe):
		return qe.Code
	}
	return "other"
}

// cwdNotShared is the refusal of a cwd not in the item's folders, not in
// a shared folder, or found elsewhere by the launcher.
func cwdNotShared(cause string, err error) *cwdRefused {
	return &cwdRefused{text: request.TextCwdNotShared, cause: cause, err: err}
}

// cwdEntry sends a new catalog request and returns the entry of item's
// folders that cwd is in, the folder itself or one above it, element by
// element with case kept, the drive letter aside (as the vault compares,
// AGENT-PLAN §4.9 "A run in a member folder, Windows", step 2):
// cwd_not_allowed when none is. An item not in the catalog is forbidden,
// as the vault answers for it;
// one without the run way, way_not_allowed; one without folders,
// vault_too_old; one whose folders broke the
// vault's rules has none (request.CatalogItem.FoldersRefused). A catalog
// not answered in time is run_failed, TextCwdNoCatalog; one answered with
// an error gives that error.
func (t *toolRuns) cwdEntry(ctx context.Context, item, cwd string) (request.CatalogFolder, error) {
	out, err := t.reqs.CatalogCheck(ctx)
	switch {
	case errors.Is(err, request.ErrNotInTime), request.LocalUnreachable(err),
		err == nil && (out == nil || out.Result == nil):
		// No answer in time, the vault silent, or the link gone: not an
		// error the vault sent. The request is withdrawn; no id is
		// passed on.
		code := "no_outcome"
		if re := (*request.Error)(nil); errors.As(err, &re) {
			code = re.Code
		} else if errors.Is(err, request.ErrNotInTime) {
			code = "not_in_time"
		}
		t.log.Warn("a run was refused: the item's folders did not come in time", "code", code)
		return request.CatalogFolder{}, &request.Error{Code: runs.CodeRunFailed, Text: TextCwdNoCatalog}
	case err != nil:
		return request.CatalogFolder{}, err
	}
	i := slices.IndexFunc(out.Result.Catalog, func(it request.CatalogItem) bool { return it.ItemID == item })
	if i < 0 {
		return request.CatalogFolder{}, request.ErrForbidden
	}
	it := out.Result.Catalog[i]
	switch {
	case !slices.Contains(it.Ways, "run"):
		list := "none"
		if len(it.Ways) > 0 {
			list = strings.Join(it.Ways, ", ")
		}
		return request.CatalogFolder{}, &request.Error{Code: "way_not_allowed", Text: fmt.Sprintf(request.TextWayNotAllowed, list), Ways: it.Ways}
	case it.Folders == nil:
		return request.CatalogFolder{}, errOldVaultFolders
	case it.FoldersRefused:
		return request.CatalogFolder{}, cwdNotShared("entries_refused", errors.New("the item's folders break the vault's rules, so none is used"))
	}
	// The vault's rules leave at most one entry holding cwd.
	for _, f := range it.Folders {
		if launcher.InFolderExact(cwd, f.Path) {
			return f, nil
		}
	}
	return request.CatalogFolder{}, cwdNotShared("no_entry", fmt.Errorf("%q is in none of the item's folders", cwd))
}
