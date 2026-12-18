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
}

func newToolRuns(ss *serviceSlots, h holder, reqs runAsker, log *slog.Logger) *toolRuns {
	return &toolRuns{slots: ss, h: h, reqs: reqs, runPath: ss.run.path, runVars: runVarNames(ss.run.vars), log: log,
		resolve: runs.ResolvePinned}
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
	armed := false
	defer func() {
		if !armed {
			if err := t.slots.releaseRun(t.h, rr); err != nil {
				t.log.Warn("a reserved run slot was given back with an error", "slot", o.Slot, "err", err)
			}
		}
	}()
	out, err := t.reqs.Run(ctx, request.RunRequest{ItemID: c.ItemID, FieldID: c.FieldID, Program: rr.path, SHA256: rr.sha,
		Argv: c.Argv, How: c.How, Name: c.Name, Env: c.Env})
	if out != nil && out.Result != nil {
		// Zeroed on every path, once the run (if any) has ended.
		defer out.Result.Wipe()
	}
	switch {
	case err != nil:
		return nil, err
	case out == nil:
		return nil, errors.New("no outcome")
	case out.Pending:
		// The run's own pending text (mcp.TextRunPending) replaces this.
		return &mcp.RunOutcome{Pending: &mcp.RunPending{RequestID: out.RequestID, Waiting: out.Waiting, Text: out.Text}}, nil
	case out.Result == nil:
		// The request client closed with the session: nothing to run.
		return nil, request.ErrStopped
	case ctx.Err() != nil:
		// The value came after the call ended: never used.
		return nil, request.ErrRunLate
	case out.Result.Run == nil:
		return nil, errors.New("an answer with no run value")
	}
	v := out.Result.Run.Value
	if way == runstart.WayEnv && (bytes.IndexByte(v, 0) >= 0 || !utf8.Valid(v)) {
		return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextRunValue}
	}
	set, err := redact.NewRunSet(v)
	if err != nil {
		return nil, &request.Error{Code: runs.CodeRunFailed, Text: TextRunValue}
	}
	defer set.Clear()
	armed = true
	pr, o, ok := t.slots.armRun(t.h, rr, c.Argv[1:], vars, runSecret{way: way, name: c.Name, value: v}, o)
	if !ok {
		return nil, t.refusal(o.Err)
	}
	o = t.slots.launch(ctx, t.h, pr, c.Timeout, runFiles{Redact: set}, o)
	return t.answer(o)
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
