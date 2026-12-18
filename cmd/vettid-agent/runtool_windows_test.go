//go:build windows

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
)

type toolHolder struct{}

func (toolHolder) Hold()    {}
func (toolHolder) Release() {}

// fakeSlotOps records the tool's calls on the slots.
type fakeSlotOps struct {
	calls     []string
	reserveOK bool
	reserveO  runOutcome
	armOK     bool
	armErr    error
	sec       runSecret
	secSeen   []byte // a copy of the value, as armRun got it
	args      []string
	env       []runs.Var
	launched  runOutcome
}

func (f *fakeSlotOps) reserveRun(_ context.Context, _ holder, program string) (reservedRun, runOutcome, bool) {
	f.calls = append(f.calls, "reserve "+program)
	return reservedRun{path: program, sha: strings.Repeat("ab", 32)}, f.reserveO, f.reserveOK
}

func (f *fakeSlotOps) releaseRun(holder, reservedRun) error {
	f.calls = append(f.calls, "release")
	return nil
}

func (f *fakeSlotOps) armRun(_ holder, _ reservedRun, args []string, env []runs.Var, sec runSecret, o runOutcome) (preparedRun, runOutcome, bool) {
	f.calls = append(f.calls, "arm")
	f.sec, f.secSeen, f.args, f.env = sec, slices.Clone(sec.value), args, env
	o.Err = f.armErr
	return preparedRun{}, o, f.armOK
}

func (f *fakeSlotOps) launch(_ context.Context, _ holder, _ preparedRun, timeout time.Duration, fl runFiles, o runOutcome) runOutcome {
	f.calls = append(f.calls, "launch "+timeout.String())
	if fl.Redact.Empty() {
		f.calls = append(f.calls, "no redaction")
	}
	return f.launched
}

// fakeAsker answers item.run.
type fakeAsker struct {
	got    []request.RunRequest
	answer func(ctx context.Context) (*request.Outcome, error)
	value  []byte
}

func (a *fakeAsker) Run(ctx context.Context, r request.RunRequest) (*request.Outcome, error) {
	a.got = append(a.got, r)
	return a.answer(ctx)
}

func valueAnswer(a *fakeAsker, v string) func(context.Context) (*request.Outcome, error) {
	return func(context.Context) (*request.Outcome, error) {
		a.value = []byte(v)
		return &request.Outcome{Result: &request.Result{Op: request.OpRun,
			Run: &request.RunValue{ItemID: testRunItem, FieldID: "pw", Value: a.value}}}, nil
	}
}

const testRunItem = "01JB2Z6V9K3M4N5P6Q7R8S9XYZ"

func newTestToolRuns(f *fakeSlotOps, a *fakeAsker) *toolRuns {
	return &toolRuns{slots: f, h: toolHolder{}, reqs: a, runPath: []string{`C:\tools`}, runVars: []string{"OPVAR"},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		resolve: func(argv0 string, runPath []string, pinned string) (string, error) {
			if argv0 == "missing" {
				return "", runs.ErrProgramNotFound
			}
			return `C:\tools\` + argv0 + ".exe", nil
		}}
}

func call(how, name string) mcp.RunCall {
	return mcp.RunCall{ItemID: testRunItem, FieldID: "pw", Argv: []string{"git", "push", "{secret_file}"}, How: how, Name: name,
		Env: map[string]string{"B": "2", "A": "1"}, Timeout: 30 * time.Second}
}

func codeOf(err error) (string, string) {
	var re *request.Error
	if errors.As(err, &re) {
		return re.Code, re.Text
	}
	return "", ""
}

// TestToolRunOrder: a run's program is resolved, held and its slot
// reserved before item.run is sent with what was held, cwd left out;
// only then is it armed with the value, launched with a redaction set,
// and answered; the value is zeroed when Run returns.
func TestToolRunOrder(t *testing.T) {
	for _, tc := range []struct {
		how, name string
		way       runstart.Way
	}{{"env", "TOKEN", runstart.WayEnv}, {"stdin", "", runstart.WayStdin}, {"file", "TOKEN_FILE", runstart.WayFile}} {
		f := &fakeSlotOps{reserveOK: true, armOK: true, reserveO: runOutcome{Slot: 1},
			launched: runOutcome{Slot: 1, Started: true, Exited: true, Exit: 3, LinkRead: true, Output: []byte("out"), ErrOutput: []byte("err"), Truncated: true, Redacted: 2}}
		a := &fakeAsker{}
		a.answer = valueAnswer(a, "S3cret-value")
		c := call(tc.how, tc.name)
		argv := slices.Clone(c.Argv)
		o, err := newTestToolRuns(f, a).Run(context.Background(), c)
		if err != nil || o == nil || o.Answer == nil || o.Pending != nil {
			t.Fatalf("%s: %v %v", tc.how, o, err)
		}
		want := mcp.RunAnswer{Exited: true, ExitCode: 3, Stdout: []byte("out"), Stderr: []byte("err"), Truncated: true, Redacted: 2}
		if got := *o.Answer; got.Exited != want.Exited || got.ExitCode != want.ExitCode || string(got.Stdout) != "out" ||
			string(got.Stderr) != "err" || !got.Truncated || got.Redacted != 2 || got.TimedOut {
			t.Errorf("%s: answer %+v", tc.how, got)
		}
		if !slices.Equal(f.calls, []string{`reserve C:\tools\git.exe`, "arm", "launch 30s"}) {
			t.Errorf("%s: calls %q", tc.how, f.calls)
		}
		if len(a.got) != 1 {
			t.Fatalf("%s: %d sends", tc.how, len(a.got))
		}
		r := a.got[0]
		if r.Program != `C:\tools\git.exe` || r.SHA256 != strings.Repeat("ab", 32) || r.Cwd != "" || r.How != tc.how || r.Name != tc.name ||
			!slices.Equal(r.Argv, argv) || r.ItemID != testRunItem || r.FieldID != "pw" || len(r.Env) != 2 {
			t.Errorf("%s: sent %+v", tc.how, r)
		}
		if !slices.Equal(f.env, []runs.Var{{Name: "A", Value: "1"}, {Name: "B", Value: "2"}}) {
			t.Errorf("%s: armed with env %v", tc.how, f.env)
		}
		if f.sec.way != tc.way || f.sec.name != tc.name || string(f.secSeen) != "S3cret-value" || !slices.Equal(f.args, argv[1:]) {
			t.Errorf("%s: armed with %v %q %q %q", tc.how, f.sec.way, f.sec.name, f.secSeen, f.args)
		}
		if !slices.Equal(c.Argv, argv) {
			t.Errorf("%s: the call's argv changed: %q", tc.how, c.Argv)
		}
		if strings.Trim(string(a.value), "\x00") != "" {
			t.Errorf("%s: the value was not zeroed", tc.how)
		}
	}
}

// TestToolRunRefusedBeforeSend: what the run rules refuse, a program not
// found and a slot not free are answered before anything is sent, and a
// slot reserved is given back.
func TestToolRunRefusedBeforeSend(t *testing.T) {
	for _, tc := range []struct {
		desc      string
		edit      func(*mcp.RunCall)
		reserveO  runOutcome
		code      string
		text      string
		reserved  bool
		reserveOK bool
	}{
		{desc: "cwd", edit: func(c *mcp.RunCall) { c.Cwd = `C:\work` }, code: "bad_request", text: TextRunCwdLater},
		{desc: "a refused secret name", edit: func(c *mcp.RunCall) { c.Name = "NODE_OPTIONS" }, code: "bad_request"},
		{desc: "a minimal name", edit: func(c *mcp.RunCall) { c.Name = "APPDATA" }, code: "bad_request"},
		{desc: "a refused env name", edit: func(c *mcp.RunCall) { c.Env = map[string]string{"GIT_SSH_COMMAND": "x"} }, code: "bad_request"},
		{desc: "PATH in env", edit: func(c *mcp.RunCall) { c.Env = map[string]string{"PATH": "x"} }, code: "bad_request"},
		{desc: "an operator's name in env", edit: func(c *mcp.RunCall) { c.Env = map[string]string{"A": "1", "OPVAR": "x"} }, code: "bad_request"},
		{desc: "the secret named as an operator's", edit: func(c *mcp.RunCall) { c.Name = "OPVAR" }, code: "bad_request"},
		{desc: "not found", edit: func(c *mcp.RunCall) { c.Argv[0] = "missing" }, code: "program_not_found", text: TextProgramNotFound},
		{desc: "two running", reserveO: runOutcome{Err: errors.Join(errTwoRunning, runslots.ErrNoFreeSlot)}, reserved: true,
			code: "rate_limited_local", text: TextTwoRunning},
		{desc: "out of use", reserveO: runOutcome{Err: errors.Join(errSlotOutOfUse, runslots.ErrNoFreeSlot)}, reserved: true,
			code: "run_failed", text: TextSlotOutOfUse},
		{desc: "a script", reserveO: runOutcome{Err: &runs.Error{Code: runs.CodeProgramNotFound, Msg: `C:\x is a script`}}, reserved: true,
			code: "program_not_found", text: TextProgramNotFound},
		{desc: "held runs", reserveO: runOutcome{Err: errors.New("runs are held")}, reserved: true, code: "run_failed", text: TextRunFailed},
	} {
		f := &fakeSlotOps{reserveOK: tc.reserveOK, reserveO: tc.reserveO}
		a := &fakeAsker{}
		a.answer = valueAnswer(a, "v")
		c := call("env", "TOKEN")
		if tc.edit != nil {
			tc.edit(&c)
		}
		o, err := newTestToolRuns(f, a).Run(context.Background(), c)
		code, text := codeOf(err)
		if o != nil || code != tc.code || (tc.text != "" && text != tc.text) {
			t.Errorf("%s: %v %q %q", tc.desc, o, code, text)
		}
		if len(a.got) != 0 {
			t.Errorf("%s: item.run was sent", tc.desc)
		}
		if want := 0; tc.reserved {
			want = 1
			if len(f.calls) != want || !strings.HasPrefix(f.calls[0], "reserve") {
				t.Errorf("%s: calls %q", tc.desc, f.calls)
			}
		} else if len(f.calls) != 0 {
			t.Errorf("%s: calls %q", tc.desc, f.calls)
		}
	}
}

// TestToolRunNoValue: an answer with no value to use gives the reserved
// slot back, arms nothing, and zeroes a value that came.
func TestToolRunNoValue(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		desc    string
		how     string
		ctx     context.Context
		answer  func(a *fakeAsker) func(context.Context) (*request.Outcome, error)
		code    string
		pending bool
	}{
		{desc: "pending", answer: func(*fakeAsker) func(context.Context) (*request.Outcome, error) {
			return func(context.Context) (*request.Outcome, error) {
				return &request.Outcome{Pending: true, RequestID: "01JB2Z6V9K3M4N5P6Q7R8S9XY0", Waiting: true, Text: "t"}, nil
			}
		}, pending: true},
		{desc: "an error", answer: func(*fakeAsker) func(context.Context) (*request.Outcome, error) {
			return func(context.Context) (*request.Outcome, error) { return nil, request.ErrTooMany }
		}, code: "rate_limited_local"},
		{desc: "closed", answer: func(*fakeAsker) func(context.Context) (*request.Outcome, error) {
			return func(context.Context) (*request.Outcome, error) { return &request.Outcome{}, nil }
		}, code: "vault_unreachable"},
		{desc: "nil", answer: func(*fakeAsker) func(context.Context) (*request.Outcome, error) {
			return func(context.Context) (*request.Outcome, error) { return nil, nil }
		}},
		{desc: "late", ctx: ended, answer: func(a *fakeAsker) func(context.Context) (*request.Outcome, error) { return valueAnswer(a, "S3cret") },
			code: "run_not_started"},
		{desc: "env NUL", how: "env", answer: func(a *fakeAsker) func(context.Context) (*request.Outcome, error) {
			return valueAnswer(a, "S3\x00cret")
		},
			code: "run_failed"},
		{desc: "env not UTF-8", how: "env", answer: func(a *fakeAsker) func(context.Context) (*request.Outcome, error) {
			return valueAnswer(a, "S3\xffcret")
		},
			code: "run_failed"},
		{desc: "stdin empty", how: "stdin", answer: func(a *fakeAsker) func(context.Context) (*request.Outcome, error) { return valueAnswer(a, "") },
			code: "run_failed"},
	} {
		f := &fakeSlotOps{reserveOK: true, armOK: true}
		a := &fakeAsker{}
		a.answer = tc.answer(a)
		ctx := tc.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		how, name := tc.how, "TOKEN"
		if how == "" {
			how = "env"
		}
		if how == "stdin" {
			name = ""
		}
		o, err := newTestToolRuns(f, a).Run(ctx, call(how, name))
		if tc.pending {
			if err != nil || o == nil || o.Pending == nil || o.Answer != nil || o.Pending.RequestID != "01JB2Z6V9K3M4N5P6Q7R8S9XY0" || !o.Pending.Waiting {
				t.Errorf("%s: %+v %v", tc.desc, o, err)
			}
		} else if code, _ := codeOf(err); o != nil || err == nil || code != tc.code {
			t.Errorf("%s: %v %v", tc.desc, o, err)
		}
		if !slices.Equal(f.calls, []string{`reserve C:\tools\git.exe`, "release"}) {
			t.Errorf("%s: calls %q", tc.desc, f.calls)
		}
		if strings.Trim(string(a.value), "\x00") != "" {
			t.Errorf("%s: the value was not zeroed", tc.desc)
		}
	}
}

// TestToolRunAnswers: how a launched run is answered. Output is shown
// only for a run that started, whose end and working folder were read,
// and whose folder did not become a link.
func TestToolRunAnswers(t *testing.T) {
	refusedAfter := &runstart.Error{Step: runstart.StepCwdAfterResume, Started: true, Err: errors.New("moved")}
	for _, tc := range []struct {
		desc   string
		armErr error
		o      runOutcome
		code   string
		text   string
	}{
		{desc: "arm refused", armErr: errors.New("password"), code: "run_failed", text: TextRunFailed},
		{desc: "not started", o: runOutcome{Err: errors.New("x")}, code: "run_failed", text: TextRunFailed},
		{desc: "unconfirmed", o: runOutcome{Started: true, LinkRead: true, Err: errors.New("job"), Output: []byte("o")}, code: "run_failed", text: TextRunUnconfirmed},
		{desc: "refused after the resume", o: runOutcome{Started: true, Err: refusedAfter, Output: []byte("o")}, code: "run_failed", text: runstart.TextStopped},
		{desc: "folder not read", o: runOutcome{Started: true, Exited: true, Output: []byte("o")}, code: "run_failed", text: TextRunUnconfirmed},
		{desc: "folder read failed", o: runOutcome{Started: true, Exited: true, LinkRead: true, LinkErr: errors.New("read"), Output: []byte("o")},
			code: "run_failed", text: TextRunUnconfirmed},
		{desc: "wait failed", o: runOutcome{Started: true, LinkRead: true, WaitErr: errors.New("wait"), Output: []byte("o")},
			code: "run_failed", text: TextRunUnconfirmed},
		{desc: "stopped", o: runOutcome{Started: true, LinkRead: true, Stopped: true, Output: []byte("o")}, code: "run_failed", text: TextRunStopped},
		{desc: "became a link", o: runOutcome{Started: true, Exited: true, LinkRead: true, BecameLink: true, Output: []byte("o")}, code: "run_failed", text: runstart.TextBecameLink},
		{desc: "timed out", o: runOutcome{Started: true, LinkRead: true, TimedOut: true, Output: []byte("o")}},
	} {
		f := &fakeSlotOps{reserveOK: true, armOK: tc.armErr == nil, armErr: tc.armErr, launched: tc.o}
		a := &fakeAsker{}
		a.answer = valueAnswer(a, "S3cret")
		o, err := newTestToolRuns(f, a).Run(context.Background(), call("stdin", ""))
		if tc.code == "" {
			if err != nil || o == nil || o.Answer == nil || !o.Answer.TimedOut || o.Answer.Exited || string(o.Answer.Stdout) != "o" {
				t.Errorf("%s: %+v %v", tc.desc, o, err)
			}
		} else if code, text := codeOf(err); o != nil || code != tc.code || text != tc.text {
			t.Errorf("%s: %v %q %q", tc.desc, o, code, text)
		}
		if slices.Contains(f.calls, "release") {
			t.Errorf("%s: an armed run was given back as reserved: %q", tc.desc, f.calls)
		}
		if strings.Trim(string(a.value), "\x00") != "" {
			t.Errorf("%s: the value was not zeroed", tc.desc)
		}
	}
}
