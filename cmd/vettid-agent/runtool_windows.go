//go:build windows

package main

// The service's side of leash.run_with_secret on Windows (AGENT-PLAN
// §4.9; A3.8b): mcp.Runs. A call that passed the MCP checks is checked
// again by the run rules, its program resolved, held and hashed, and a
// run slot reserved, all before item.run is sent; only a value from the
// vault, answered within the call, is used: the run is armed with it
// (the runner's password read only then), started, waited for, and its
// redacted answer returned. A pending answer gives the slot back: until
// A3.8b part 4, a run approved after its call ended is never started.
//
// cwd, inputs and output come with a later part (the catalog's
// `folders`, VAULT-MESSAGING 0.93.0): until then a call with cwd is
// refused, and item.run leaves cwd out, so the run's own work/ folder is
// used (chosen; not in the spec).

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/redact"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// runsStartAfterApproval says a run the vault answers after its tool
// call has ended is started (A3.8b part 4). Until it is true, no release
// may carry the service's runs: the release workflow's draft job refuses
// a version tag while this line reads false.
const runsStartAfterApproval = false

// runAsker is the request client's run (request.Client.Run).
type runAsker interface {
	Run(ctx context.Context, r request.RunRequest) (*request.Outcome, error)
}

// runSlotOps is serviceSlots' side of a tool's run; a seam for tests.
type runSlotOps interface {
	reserveRun(ctx context.Context, h holder, program string) (reservedRun, runOutcome, bool)
	releaseRun(h holder, rr reservedRun) error
	armRun(h holder, rr reservedRun, args []string, env []runs.Var, sec runSecret, o runOutcome) (preparedRun, runOutcome, bool)
	launch(ctx context.Context, h holder, pr preparedRun, timeout time.Duration, fl runFiles, o runOutcome) runOutcome
}

// toolRuns is the service's mcp.Runs: one per MCP session, with that
// session's request client.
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
	// bg is the service's run context (serviceSlots.runCtx): a referred
	// run started after its call has ended runs under it.
	bg context.Context
	// keepFor is how long a kept run's answer stays after its end:
	// answerKept (AG9's 10 minutes); a seam for tests.
	keepFor time.Duration

	mu     sync.Mutex
	kept   map[string]*referred // by request id
	closed bool
}

func newToolRuns(ss *serviceSlots, h holder, reqs runAsker, log *slog.Logger) *toolRuns {
	return &toolRuns{slots: ss, h: h, reqs: reqs, runPath: ss.run.path, runVars: runVarNames(ss.run.vars), log: log,
		resolve: runs.ResolvePinned, bg: ss.runCtx, keepFor: answerKept}
}

// The texts of a tool's run. TextRunFailed and TextProgramNotFound are
// AGENT-PLAN §11's; TextTwoRunning and TextSlotOutOfUse its NEW texts;
// the others NEW here (chosen; not in the spec).
const (
	TextRunFailed       = "The program could not be started."
	TextProgramNotFound = "The program was not found or cannot be run. Give an absolute path, or a name found in the connector's search path."
	TextTwoRunning      = "Two programs are already running with secrets. Wait for one to finish, then try again."
	TextSlotOutOfUse    = "No program can run now: the connector's run slots were not cleaned up after their last runs and stay out of use. Tell your administrator; `vettid-agent status` says which."
	TextRunCwdLater     = "This version of the connector cannot run a program in a folder you choose yet. Leave out cwd: the program then runs in a folder of its own."
	TextRunValue        = "The secret's value is empty, or holds characters that can't be passed this way, so nothing was run."
	TextRunStopped      = "The program was stopped before it finished: the connector's service stopped, or this call ended. Its output is not shown."
	TextRunUnconfirmed  = "The program started, but VettID could not confirm how its run ended, so its output is not shown. Tell your administrator; `vettid-agent status` says more."
)

// ways maps a call's how to the secret's way.
var ways = map[string]runstart.Way{
	request.HowEnv: runstart.WayEnv, request.HowStdin: runstart.WayStdin, request.HowFile: runstart.WayFile,
}

// Run is mcp.Runs' Run.
func (t *toolRuns) Run(ctx context.Context, c mcp.RunCall) (*mcp.RunOutcome, error) {
	way, ok := ways[c.How]
	switch {
	case !ok || len(c.Argv) == 0:
		return nil, &request.Error{Code: runs.CodeBadRequest, Text: "The request is not valid."}
	case c.Cwd != "":
		return nil, &request.Error{Code: runs.CodeBadRequest, Text: TextRunCwdLater}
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
	// The slot is reserved before item.run is sent (AGENT-PLAN §4.9), so
	// a value never arrives for a run that can't start.
	rr, o, ok := t.slots.reserveRun(ctx, t.h, program)
	if !ok {
		return nil, t.refusal(o.Err)
	}
	ref := &referred{t: t, rr: rr, o: o, way: way, name: c.Name, args: c.Argv[1:], vars: vars, timeout: c.Timeout}
	out, err := t.reqs.Run(ctx, request.RunRequest{ItemID: c.ItemID, FieldID: c.FieldID, Program: rr.path, SHA256: rr.sha,
		Argv: c.Argv, How: c.How, Name: c.Name, Env: c.Env, Late: ref.late})
	var ue *request.Error
	switch {
	case err == nil && out != nil && out.Pending:
		// Referred, or slow: the slot stays reserved until the vault's
		// answer comes (ref.late) or the session ends.
		t.keep(out.RequestID, ref, out.Waiting)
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
	}
	return ref.start(ctx, out.Result)
}

// referred is one run from its reservation on: in the call, or, once
// the call has returned pending, kept for the vault's late answer
// (late) and leash.check_status (Status). Its fields after mu are
// guarded by it.
type referred struct {
	t       *toolRuns
	rr      reservedRun
	o       runOutcome
	way     runstart.Way
	name    string
	args    []string
	vars    []runs.Var
	timeout time.Duration

	mu sync.Mutex
	// ended: the reservation is given back, or the run armed: a value
	// that comes after is wiped at once, and nothing launches.
	ended   bool
	waiting bool // the vault holds it for the member's approval
	running bool
	done    bool
	answer  *mcp.RunOutcome
	err     error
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
	if err := r.t.slots.releaseRun(r.t.h, r.rr); err != nil {
		r.t.log.Warn("a reserved run slot was given back with an error", "slot", r.o.Slot, "err", err)
	}
}

// start runs with res's value: checked, a redaction set made, armed,
// launched under ctx, and answered. res is wiped on every path, after
// the run has ended. A reservation already given back runs nothing.
func (r *referred) start(ctx context.Context, res *request.Result) (*mcp.RunOutcome, error) {
	defer res.Wipe()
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
	if !r.end() {
		// Given back already (the session ended): nothing launches.
		return nil, request.ErrStopped
	}
	pr, o, ok := r.t.slots.armRun(r.t.h, r.rr, r.args, r.vars, runSecret{way: r.way, name: r.name, value: v}, r.o)
	if !ok {
		return nil, r.t.refusal(o.Err)
	}
	o = r.t.slots.launch(ctx, r.t.h, pr, r.timeout, runFiles{Redact: set}, o)
	return r.t.answer(o)
}

// late takes the vault's answer that came after the call returned
// (request.RunRequest.Late): a value starts the run in the background,
// under the service's context; no value gives the slot back. Either way
// the outcome is kept for Status.
func (r *referred) late(res *request.Result, rerr *request.Error) {
	if res == nil {
		r.release()
		var err error = rerr
		if rerr == nil {
			err = errors.New("no outcome")
		}
		r.finish(nil, err)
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
	r.running, r.waiting = true, false
	r.mu.Unlock()
	go func() {
		a, err := r.start(r.t.bg, res)
		r.finish(a, err)
	}()
}

// finish records a kept run's outcome, kept for answerKept and then
// zeroed; a session that has ended keeps nothing.
func (r *referred) finish(a *mcp.RunOutcome, err error) {
	r.mu.Lock()
	r.running, r.done, r.answer, r.err = false, true, a, err
	r.mu.Unlock()
	if !r.t.expireLater(r) {
		r.wipe()
	}
}

// wipe zeroes a kept answer's output.
func (r *referred) wipe() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.answer != nil && r.answer.Answer != nil {
		clear(r.answer.Answer.Stdout)
		clear(r.answer.Answer.Stderr)
	}
	r.answer = nil
}

// outcome is a kept run's answer for leash.check_status.
func (r *referred) outcome(id string) (*mcp.RunOutcome, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.done:
		if r.err != nil {
			return nil, r.err
		}
		if r.answer == nil {
			return nil, request.ErrStopped
		}
		return r.answer, nil
	case r.running:
		return &mcp.RunOutcome{Pending: &mcp.RunPending{RequestID: id, Text: request.TextRunRunning}}, nil
	}
	return &mcp.RunOutcome{Pending: &mcp.RunPending{RequestID: id, Waiting: r.waiting, Text: request.TextRunPending}}, nil
}

// keep records a run whose call returned before the vault's answer, for
// Status, in this session only.
func (t *toolRuns) keep(id string, r *referred, waiting bool) {
	r.mu.Lock()
	if !r.running && !r.done {
		r.waiting = waiting
	}
	r.mu.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		// The session is ending: its request client gives the slot back.
		return
	}
	if t.kept == nil {
		t.kept = make(map[string]*referred)
	}
	t.kept[id] = r
}

// expireLater drops r's entry answerKept from now, zeroing its answer;
// false once the session has ended (nothing is kept then).
func (t *toolRuns) expireLater(r *referred) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	time.AfterFunc(t.keepFor, func() {
		t.mu.Lock()
		for id, k := range t.kept {
			if k == r {
				delete(t.kept, id)
			}
		}
		t.mu.Unlock()
		r.wipe()
	})
	return true
}

// Status is mcp.Runs' Status: a run of this session kept for
// leash.check_status. Only the session that asked reads its runs (a
// request id is not a capability; chosen; not in the spec).
func (t *toolRuns) Status(_ context.Context, id string) (*mcp.RunOutcome, bool, error) {
	t.mu.Lock()
	r, ok := t.kept[id]
	t.mu.Unlock()
	if !ok {
		return nil, false, nil
	}
	o, err := r.outcome(id)
	return o, true, err
}

// Close ends the session's runs: the kept answers are zeroed and
// dropped, and a run still running is answered to no one (its output is
// zeroed when it ends). Runs still waiting are given back by the
// session's request client, which closes before this.
func (t *toolRuns) Close() {
	t.mu.Lock()
	t.closed = true
	kept := t.kept
	t.kept = nil
	t.mu.Unlock()
	for _, r := range kept {
		r.wipe()
	}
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
			if text, ok := se.Text(); ok {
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
	t.log.Warn("a run was refused", "err", err)
	var se *runstart.Error
	var re *runs.Error
	switch {
	case errors.Is(err, errTwoRunning):
		return &request.Error{Code: "rate_limited_local", Text: TextTwoRunning}
	case errors.Is(err, errSlotOutOfUse):
		return &request.Error{Code: runs.CodeRunFailed, Text: TextSlotOutOfUse}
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
