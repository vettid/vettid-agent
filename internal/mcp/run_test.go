package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/leash/request"
)

const runArgs = `{"item_id":"` + testItem + `","field_id":"password","argv":["git","push"],"how":"env","name":"GH_TOKEN",` +
	`"env":{"GH_HOST":"example.com"},"timeout_seconds":30}`

// listTools returns the names of the tools a server lists, in order,
// and the run tool's definition when it is listed.
func listTools(t *testing.T, s *session) ([]string, map[string]any) {
	t.Helper()
	s.send(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	var tl struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(s.recvRaw(), &tl); err != nil {
		t.Fatal(err)
	}
	var names []string
	var run map[string]any
	for _, tool := range tl.Result.Tools {
		n, _ := tool["name"].(string)
		names = append(names, n)
		if n == ToolRunWithSecret {
			run = tool
		}
	}
	return names, run
}

// TestRunOutsideTheService: the connector in the agent's own account lists
// leash.run_with_secret in AG13's order and answers every call to it
// separate_account_required with the platform's text, sending nothing to
// the vault.
func TestRunOutsideTheService(t *testing.T) {
	f := &fakeRequests{}
	s := newSession(t, f, nil)
	s.init()
	names, def := listTools(t, s)
	want := []string{ToolListAvailable, ToolExecuteAction, ToolRunWithSecret, ToolOpenProxy, ToolCloseProxy, ToolRequestSecret, ToolCheckStatus, ToolConnectionInfo}
	if !slices.Equal(names, want) {
		t.Fatalf("tools %v, want %v", names, want)
	}
	schema, _ := def["inputSchema"].(map[string]any)
	if req, _ := schema["required"].([]any); len(req) != 4 || schema["additionalProperties"] != false {
		t.Errorf("input schema %v", schema)
	}
	if !strings.Contains(def["description"].(string), "separate_account_required") {
		t.Errorf("the description does not name separate_account_required")
	}
	wantText := TextSeparateAccountNotHere
	if runtime.GOOS == "windows" {
		wantText = TextSeparateAccountRequired
	}
	for i, args := range []string{runArgs, `{}`, `{"item_id":"x"}`} {
		sc, isErr := s.toolCall(10+i, ToolRunWithSecret, args)
		if !isErr || sc["code"] != CodeSeparateAccountRequired || sc["message"] != wantText {
			t.Errorf("%s: %v (error %v)", args, sc, isErr)
		}
	}
	if seen := f.seen(); len(seen) != 0 {
		t.Errorf("sent to the vault: %v", seen)
	}
}

// TestRunNotListedInTheService: until the service runs programs for the
// tool, a server in it does not list leash.run_with_secret and refuses a
// call to it as an unknown tool.
func TestRunNotListedInTheService(t *testing.T) {
	f := &fakeRequests{}
	s := newSession(t, f, func(o *Options) { o.InService = true })
	s.init()
	names, _ := listTools(t, s)
	if slices.Contains(names, ToolRunWithSecret) || len(names) != 5 {
		t.Fatalf("tools %v", names)
	}
	s.send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + ToolRunWithSecret + `","arguments":` + runArgs + `}}`)
	if raw := s.recvRaw(); !strings.Contains(string(raw), `"unknown tool"`) {
		t.Errorf("answer: %s", raw)
	}
	if seen := f.seen(); len(seen) != 0 {
		t.Errorf("sent to the vault: %v", seen)
	}
}

// TestRunWithoutTheService: the stub serving MCP itself, without its
// service, lists the service's tools: not leash.run_with_secret yet.
func TestRunWithoutTheService(t *testing.T) {
	s := newSession(t, nil, func(o *Options) { o.Unavailable, o.InService = NoService(), true })
	s.init()
	names, _ := listTools(t, s)
	if slices.Contains(names, ToolRunWithSecret) {
		t.Fatalf("tools %v", names)
	}
	sc, isErr := s.toolCall(2, ToolListAvailable, `{}`)
	if !isErr || sc["code"] != CodeServiceNotRunning {
		t.Errorf("answer %v (error %v)", sc, isErr)
	}
}

// TestSeparateAccountRequiredText: the code is the same everywhere; the
// text says what to do where the mode exists.
func TestSeparateAccountRequiredText(t *testing.T) {
	e := SeparateAccountRequired()
	if e.Code != CodeSeparateAccountRequired {
		t.Errorf("code %q", e.Code)
	}
	if runtime.GOOS == "windows" && e.Text != TextSeparateAccountRequired || runtime.GOOS != "windows" && e.Text != TextSeparateAccountNotHere {
		t.Errorf("%s: text %q", runtime.GOOS, e.Text)
	}
}

func errorsAs(err error, target **request.Error) bool {
	e, ok := err.(*request.Error)
	*target = e
	return ok
}

// TestRunSkipsBeforeCall: the local refusal runs no BeforeCall (which may
// ask the vault, such as the hold's recheck); another tool's call does.
func TestRunSkipsBeforeCall(t *testing.T) {
	var before atomic.Int32
	s := newSession(t, &fakeRequests{}, func(o *Options) { o.BeforeCall = func() { before.Add(1) } })
	s.init()
	for i := range 3 {
		if sc, isErr := s.toolCall(10+i, ToolRunWithSecret, runArgs); !isErr || sc["code"] != CodeSeparateAccountRequired {
			t.Fatalf("run: %v", sc)
		}
	}
	if n := before.Load(); n != 0 {
		t.Errorf("BeforeCall ran %d times for the run tool", n)
	}
	s.toolCall(20, ToolConnectionInfo, `{}`)
	if n := before.Load(); n != 1 {
		t.Errorf("BeforeCall ran %d times after another tool's call, want 1", n)
	}
}

// fakeRuns records the calls and answers with run.
type fakeRuns struct {
	mu    sync.Mutex
	calls []RunCall
	run   func(RunCall) (*RunOutcome, error)
	// status answers Status; nil knows no id.
	status func(id string) (*RunOutcome, bool, error)
}

func (f *fakeRuns) Status(_ context.Context, id string) (*RunOutcome, bool, error) {
	if f.status == nil {
		return nil, false, nil
	}
	return f.status(id)
}

func (f *fakeRuns) Run(_ context.Context, c RunCall) (*RunOutcome, error) {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	return f.run(c)
}

func (f *fakeRuns) seen() []RunCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func answered(a RunAnswer) func(RunCall) (*RunOutcome, error) {
	return func(RunCall) (*RunOutcome, error) { return &RunOutcome{Answer: &a}, nil }
}

// TestRunInTheService: with Runs (the service, once it runs programs)
// the tool is listed in AG13's order, it asks Runs with the call's
// arguments (timeout_seconds 60 when absent), BeforeCall runs for it as
// for every tool that asks the vault, and its answer is the run's, in
// both forms: exit_code, null when the program did not exit by itself.
func TestRunInTheService(t *testing.T) {
	var before atomic.Int32
	r := &fakeRuns{run: answered(RunAnswer{Exited: true, ExitCode: 3, Stdout: []byte("out [REDACTED]\n"), Stderr: []byte("é"),
		Truncated: true, Redacted: 1})}
	s := newSession(t, &fakeRequests{}, func(o *Options) {
		o.InService, o.Runs = true, r
		o.BeforeCall = func() { before.Add(1) }
	})
	s.init()
	names, _ := listTools(t, s)
	want := []string{ToolListAvailable, ToolExecuteAction, ToolRunWithSecret, ToolRequestSecret, ToolCheckStatus, ToolConnectionInfo}
	if !slices.Equal(names, want) {
		t.Fatalf("tools %v, want %v", names, want)
	}
	sc, isErr := s.toolCall(10, ToolRunWithSecret, runArgs)
	if isErr || sc["status"] != "ok" || sc["exit_code"] != float64(3) || sc["timed_out"] != false || sc["stdout"] != "out [REDACTED]\n" ||
		sc["stderr"] != "é" || sc["truncated"] != true || sc["redacted"] != float64(1) {
		t.Fatalf("answer %v (error %v)", sc, isErr)
	}
	if n := before.Load(); n != 1 {
		t.Errorf("BeforeCall ran %d times, want 1", n)
	}
	wantCall := RunCall{ItemID: testItem, FieldID: "password", Argv: []string{"git", "push"}, How: "env", Name: "GH_TOKEN",
		Env: map[string]string{"GH_HOST": "example.com"}, Timeout: 30 * time.Second}
	if got := r.seen(); len(got) != 1 || fmt.Sprint(got[0]) != fmt.Sprint(wantCall) {
		t.Errorf("calls %+v, want %+v", got, wantCall)
	}

	// Defaults: no cwd, name or env; 60 s.
	r.run = answered(RunAnswer{TimedOut: true})
	sc, isErr = s.toolCall(11, ToolRunWithSecret, `{"item_id":"`+testItem+`","field_id":"pw","argv":["/usr/bin/x"],"how":"stdin","cwd":"/w"}`)
	if isErr || sc["exit_code"] != nil || sc["timed_out"] != true || sc["stdout"] != "" || sc["redacted"] != float64(0) {
		t.Fatalf("timed-out answer %v (error %v)", sc, isErr)
	}
	if _, has := sc["exit_code"]; !has {
		t.Error("exit_code left out; want null")
	}
	got := r.seen()[1]
	if got.Timeout != 60*time.Second || got.Cwd != "/w" || got.Name != "" || got.Env != nil || got.How != "stdin" {
		t.Errorf("call %+v", got)
	}
}

// TestRunInTheServicePendingAndErrors: a referred run answers pending,
// with its request id; errors carry their code and text, with
// env_not_allowed's names (always a list) and cwd_not_allowed's where.
func TestRunInTheServicePendingAndErrors(t *testing.T) {
	r := &fakeRuns{}
	s := newSession(t, &fakeRequests{}, func(o *Options) { o.InService, o.Runs = true, r })
	s.init()
	r.run = func(RunCall) (*RunOutcome, error) {
		return &RunOutcome{Pending: &RunPending{RequestID: "01JB2Z6V9K3M4N5P6Q7R8S9XYZ", Waiting: true, Text: request.TextWaiting}}, nil
	}
	if sc, isErr := s.toolCall(1, ToolRunWithSecret, runArgs); isErr || sc["status"] != "pending" ||
		sc["request_id"] != "01JB2Z6V9K3M4N5P6Q7R8S9XYZ" || sc["waiting_for_approval"] != true {
		t.Fatalf("pending: %v (error %v)", sc, isErr)
	}
	for i, c := range []struct {
		err  error
		want map[string]any
	}{
		{&request.Error{Code: "env_not_allowed", Text: "t1", Names: []string{"NODE_OPTIONS"}}, map[string]any{"names": []any{"NODE_OPTIONS"}}},
		{&request.Error{Code: "env_not_allowed", Text: "t2"}, map[string]any{"names": []any{}}},
		{&request.Error{Code: "cwd_not_allowed", Text: "t3", Where: "input"}, map[string]any{"where": "input"}},
		{&request.Error{Code: "rate_limited_local", Text: "t4"}, map[string]any{}},
		{request.ErrProgramNotAllowed, map[string]any{}},
	} {
		r.run = func(RunCall) (*RunOutcome, error) { return nil, c.err }
		sc, isErr := s.toolCall(10+i, ToolRunWithSecret, runArgs)
		var re *request.Error
		_ = errorsAs(c.err, &re)
		if !isErr || sc["code"] != re.Code || sc["message"] != re.Text {
			t.Errorf("%v: %v (error %v)", c.err, sc, isErr)
		}
		for _, k := range []string{"names", "where", "ways"} {
			if fmt.Sprint(sc[k]) != fmt.Sprint(c.want[k]) {
				t.Errorf("%v: %s = %v, want %v", c.err, k, sc[k], c.want[k])
			}
		}
	}
	for i, o := range []*RunOutcome{nil, {}} {
		r.run = func(RunCall) (*RunOutcome, error) { return o, nil }
		if sc, isErr := s.toolCall(20+i, ToolRunWithSecret, runArgs); !isErr || sc["code"] != "internal_error" {
			t.Errorf("outcome %+v: %v", o, sc)
		}
	}
}

// TestRunInTheServiceBadArguments: a call whose arguments do not have the
// schema's types or bounds is bad_request, and Runs is not asked.
func TestRunInTheServiceBadArguments(t *testing.T) {
	r := &fakeRuns{run: answered(RunAnswer{Exited: true})}
	s := newSession(t, &fakeRequests{}, func(o *Options) { o.InService, o.Runs = true, r })
	s.init()
	base := `"item_id":"` + testItem + `","field_id":"pw","argv":["git"],"how":"stdin"`
	for i, args := range []string{
		`{}`,
		`{"field_id":"pw","argv":["git"],"how":"stdin"}`,
		`{"item_id":"` + testItem + `","argv":["git"],"how":"stdin"}`,
		`{"item_id":"` + testItem + `","field_id":"pw","how":"stdin"}`,
		`{"item_id":"` + testItem + `","field_id":"pw","argv":["git"]}`,
		`{` + base + `,"timeout_seconds":0}`,
		`{` + base + `,"timeout_seconds":601}`,
		`{` + base + `,"timeout_seconds":1.5}`,
		`{` + base + `,"argv2":1}`,
		`{` + base + `,"Cwd":"/w"}`,
		`{` + base + `,"cwd":null}`,
		`{` + base + `,"env":{"A":1}}`,
		`{"item_id":"` + testItem + `","field_id":"pw","argv":"git","how":"stdin"}`,
		// Inside the members, before any conversion.
		`{"item_id":"` + testItem + `","field_id":"pw","argv":["git",null],"how":"stdin"}`,
		`{"item_id":"` + testItem + `","field_id":"pw","argv":[],"how":"stdin"}`,
		`{"item_id":"` + testItem + `","field_id":"pw","argv":[` + strings.Repeat(`"a",`, 64) + `"a"],"how":"stdin"}`,
		`{"item_id":"` + testItem + `","field_id":"pw","argv":["` + strings.Repeat("a", 4097) + `"],"how":"stdin"}`,
		`{"item_id":"` + testItem + `","field_id":"pw","argv":[` + strings.Repeat(`"`+strings.Repeat("a", 4096)+`",`, 8) + `"a"],"how":"stdin"}`,
		`{"item_id":"` + testItem + `","field_id":"pw","argv":["git"],"how":"pipe"}`,
		`{"item_id":"` + testItem + `","field_id":"pw","argv":["git"],"how":"env","name":"lower"}`,
		`{` + base + `,"env":{"A":null}}`,
		`{` + base + `,"env":{"A":"1","A":"2"}}`,
		`{` + base + `,"env":{"a":"1"}}`,
		`{` + base + `,"env":{"A":"` + strings.Repeat("v", 4097) + `"}}`,
		`{` + base + `,"env":` + manyEnv(33) + `}`,
		`{` + base + `,"env":[]}`,
		`{` + base + `,"cwd":"/w\udc00"}`,
		`{` + base + `,"cwd":"/w\ud800x"}`,
		`{` + base + `,"cwd":"/w\ud800\u0041"}`,
		`{"item_id":"` + testItem + `","field_id":"pw","argv":["git"],"how":"stdin","argv":["x"]}`,
	} {
		if sc, isErr := s.toolCall(i+1, ToolRunWithSecret, args); !isErr || sc["code"] != "bad_request" {
			t.Errorf("%s: %v", args, sc)
		}
	}
	// Malformed UTF-8 inside a string, as raw bytes: the server refuses
	// the whole line before the tool (a parse error); the tool's own check
	// is a backstop, tested here directly.
	if _, ok := parseRunArgs([]byte(`{` + base + `,"cwd":"/w` + "\xff" + `"}`)); ok {
		t.Error("invalid UTF-8 accepted")
	}
	if _, ok := parseRunArgs([]byte(`{` + base + `,"cwd":"/w"}`)); !ok {
		t.Error("the same call with valid UTF-8 refused")
	}
	for _, sec := range []int{1, 600} {
		if sc, isErr := s.toolCall(100+sec, ToolRunWithSecret, `{`+base+`,"timeout_seconds":`+itoa(sec)+`}`); isErr {
			t.Errorf("timeout %d: %v", sec, sc)
		}
	}
	// At the bounds, and a pair of surrogate escapes, are accepted.
	for i, args := range []string{
		`{"item_id":"` + testItem + `","field_id":"pw","argv":[` + strings.Repeat(`"a",`, 63) + `"a"],"how":"stdin"}`,
		`{"item_id":"` + testItem + `","field_id":"pw","argv":[` + strings.Repeat(`"`+strings.Repeat("a", 4096)+`",`, 7) + `"` + strings.Repeat("a", 4096) + `"],"how":"stdin"}`,
		`{` + base + `,"env":` + manyEnv(32) + `}`,
		`{` + base + `,"cwd":"/w\ud83d\ude00 é"}`,
		// An escaped backslash, then text.
		`{` + base + `,"cwd":"/w\\ud800"}`,
	} {
		if sc, isErr := s.toolCall(200+i, ToolRunWithSecret, args); isErr {
			t.Errorf("%.80s: %v", args, sc)
		}
	}
	got := r.seen()
	if len(got) != 7 || got[0].Timeout != time.Second || got[1].Timeout != 600*time.Second || got[5].Cwd != "/w😀 é" ||
		got[6].Cwd != `/w\ud800` {
		t.Errorf("Runs asked %d times (%+v); want only the seven in bounds", len(got), got)
	}
}

func manyEnv(n int) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"V%d":"x"`, i)
	}
	b.WriteByte('}')
	return b.String()
}

// TestRunGate: the tool runs only in the service with Runs. In the four
// combinations: outside the service, with or without Runs, it is listed
// and answers separate_account_required, asking neither Runs nor the
// vault, and with no BeforeCall; in the service without Runs it is not
// listed; in the service with Runs it runs.
func TestRunGate(t *testing.T) {
	for _, c := range []struct {
		inService, runs bool
	}{{false, false}, {false, true}, {true, false}, {true, true}} {
		r := &fakeRuns{run: answered(RunAnswer{Exited: true})}
		f := &fakeRequests{}
		var before atomic.Int32
		s := newSession(t, f, func(o *Options) {
			o.InService = c.inService
			if c.runs {
				o.Runs = r
			}
			o.BeforeCall = func() { before.Add(1) }
		})
		s.init()
		names, _ := listTools(t, s)
		listed := slices.Contains(names, ToolRunWithSecret)
		var sc map[string]any
		var isErr bool
		if listed {
			sc, isErr = s.toolCall(5, ToolRunWithSecret, runArgs)
		} else {
			// Not listed: a call to it is an unknown tool's.
			s.send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"` + ToolRunWithSecret + `","arguments":` + runArgs + `}}`)
			m := s.recv()
			sc, isErr = map[string]any{"rpc_error": m["error"]}, true
		}
		switch {
		case !c.inService:
			if !listed || !isErr || sc["code"] != CodeSeparateAccountRequired || len(r.seen()) != 0 || before.Load() != 0 {
				t.Errorf("%+v: listed %v, %v, Runs asked %d, BeforeCall %d", c, listed, sc, len(r.seen()), before.Load())
			}
		case !c.runs:
			if listed || !isErr || sc["code"] == CodeSeparateAccountRequired || len(r.seen()) != 0 {
				t.Errorf("%+v: listed %v, %v", c, listed, sc)
			}
		default:
			if !listed || isErr || len(r.seen()) != 1 || before.Load() != 1 {
				t.Errorf("%+v: listed %v, %v, Runs asked %d, BeforeCall %d", c, listed, sc, len(r.seen()), before.Load())
			}
		}
		if seen := f.seen(); len(seen) != 0 {
			t.Errorf("%+v: sent to the vault: %v", c, seen)
		}
	}
}

// TestRunChecksBeforeHook: through the MCP entry point, every argument is
// checked before Options.BeforeCall (which may send vault.status while the
// vault is held) and before Runs: an invalid call leaves both untouched;
// a valid one runs the hook, then Runs.
func TestRunChecksBeforeHook(t *testing.T) {
	var mu sync.Mutex
	var order []string
	note := func(s string) {
		mu.Lock()
		order = append(order, s)
		mu.Unlock()
	}
	seen := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(order)
	}
	r := &fakeRuns{run: func(RunCall) (*RunOutcome, error) {
		note("run")
		return &RunOutcome{Answer: &RunAnswer{Exited: true}}, nil
	}}
	s := newSession(t, &fakeRequests{}, func(o *Options) {
		o.InService, o.Runs = true, r
		o.BeforeCall = func() { note("hook") }
	})
	s.init()
	ids := `"item_id":"` + testItem + `","field_id":"pw"`
	for i, args := range []string{
		`{"item_id":"not-a-ulid","field_id":"pw","argv":["git"],"how":"stdin"}`,
		`{"item_id":"8` + testItem[1:] + `","field_id":"pw","argv":["git"],"how":"stdin"}`,
		`{"item_id":"Z` + testItem[1:] + `","field_id":"pw","argv":["git"],"how":"stdin"}`,
		`{"item_id":"` + strings.ToLower(testItem) + `","field_id":"pw","argv":["git"],"how":"stdin"}`,
		`{"item_id":"` + testItem + `","field_id":"a b","argv":["git"],"how":"stdin"}`,
		`{"item_id":"` + testItem + `","field_id":"` + strings.Repeat("f", 33) + `","argv":["git"],"how":"stdin"}`,
		`{` + ids + `,"argv":["git","a\u0000b"],"how":"stdin"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"/w\u0000"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","env":{"V":"\u0000"}}`,
		`{` + ids + `,"argv":["git"],"how":"env"}`,
		`{` + ids + `,"argv":["git"],"how":"file"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","name":"V"}`,
		`{` + ids + `,"argv":["git"],"how":"env","name":"V","env":{"V":"x"}}`,
		`{` + ids + `,"argv":["git"],"how":"env","name":"` + strings.Repeat("N", 65) + `"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":""}`,
		`{` + ids + `,"argv":["git"],"how":"env","name":"NODE_OPTIONS"}`,
		`{` + ids + `,"argv":["git"],"how":"file","name":"APPDATA"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","env":{"GIT_SSH_COMMAND":"x"}}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","env":{"OK":"x","LD_PRELOAD":"x"}}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"/` + strings.Repeat("c", 4096) + `"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","timeout_seconds":0}`,
		// The cwd's form (AGENT-PLAN §4.9 "The directory").
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"proj"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"C:\\m\\proj\\"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"C:\\m\\..\\proj"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"C:\\m\\.\\proj"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"C:\\m\\\\proj"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"C:\\m\\proj:ads"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"C:\\m\\pr\u0007oj"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"C:\\m\\pr\u200eoj"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"C:\\m\\pr\u2028oj"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"\\\\server\\share"}`,
	} {
		if sc, isErr := s.toolCall(i+1, ToolRunWithSecret, args); !isErr || sc["code"] != "bad_request" {
			t.Errorf("%.100s: %v", args, sc)
		}
	}
	if got := seen(); len(got) != 0 {
		t.Fatalf("an invalid call reached %v", got)
	}
	for i, args := range []string{
		`{` + ids + `,"argv":["git"],"how":"env","name":"` + strings.Repeat("N", 64) + `"}`,
		`{` + ids + `,"argv":["git"],"how":"file","name":"_","cwd":"/` + strings.Repeat("c", 4095) + `"}`,
		`{"item_id":"7` + testItem[1:] + `","field_id":"pw","argv":["git"],"how":"stdin"}`,
		`{` + ids + `,"argv":["git"],"how":"stdin","cwd":"C:\\m\\proj"}`,
	} {
		if sc, isErr := s.toolCall(100+i, ToolRunWithSecret, args); isErr {
			t.Errorf("%.100s: %v", args, sc)
		}
	}
	if got := seen(); !slices.Equal(got, []string{"hook", "run", "hook", "run", "hook", "run", "hook", "run"}) {
		t.Errorf("order %v, want the hook before Runs, each call", got)
	}
}

// TestRunPendingEncoding: a run's pending answer is exactly {status,
// request_id, waiting_for_approval, message}, with the run's own text,
// whatever text the vault's outcome carried: nothing of a run's answer
// (stdout, exit_code) can be in it. An outcome with both Pending and
// Answer is not one.
func TestRunPendingEncoding(t *testing.T) {
	r := &fakeRuns{}
	s := newSession(t, &fakeRequests{}, func(o *Options) { o.InService, o.Runs = true, r })
	s.init()
	for i, waiting := range []bool{true, false} {
		r.run = func(RunCall) (*RunOutcome, error) {
			return &RunOutcome{Pending: &RunPending{RequestID: "01JB2Z6V9K3M4N5P6Q7R8S9XYZ", Waiting: waiting, Text: "approve on your phone"}}, nil
		}
		sc, isErr := s.toolCall(i+1, ToolRunWithSecret, runArgs)
		want := map[string]any{"status": "pending", "request_id": "01JB2Z6V9K3M4N5P6Q7R8S9XYZ", "waiting_for_approval": waiting,
			"message": "Your vault has not answered this run yet; it may be asking your phone. Once it is approved, the run starts on its own, even if this session has ended: check its result with leash.check_status. If the connector's service stops first, or a pair or forget is made, or the connection to your vault ends, the run does not start."}
		if isErr || fmt.Sprint(sc) != fmt.Sprint(want) {
			t.Errorf("waiting %v: %v"+"; want %v", waiting, sc, want)
		}
	}
	r.run = func(RunCall) (*RunOutcome, error) {
		return &RunOutcome{Pending: &RunPending{RequestID: "01JB2Z6V9K3M4N5P6Q7R8S9XYZ"}, Answer: &RunAnswer{Exited: true, Stdout: []byte("x")}}, nil
	}
	if sc, isErr := s.toolCall(9, ToolRunWithSecret, runArgs); !isErr || sc["code"] != "internal_error" {
		t.Errorf("both: %v", sc)
	}
}

// TestRunCheckStatus: leash.check_status asks Runs first; a run it keeps
// is answered by it (pending, with the run's own text; its answer; its
// error), and only an id it does not know goes to the request client.
func TestRunCheckStatus(t *testing.T) {
	const kept, other = "01JB2Z6V9K3M4N5P6Q7R8S9XY0", "01JB2Z6V9K3M4N5P6Q7R8S9XY1"
	var answer func() (*RunOutcome, error)
	r := &fakeRuns{status: func(id string) (*RunOutcome, bool, error) {
		if id != kept {
			return nil, false, nil
		}
		o, err := answer()
		return o, true, err
	}}
	reqs := &fakeRequests{status: func(string) (*request.Outcome, error) {
		return &request.Outcome{Pending: true, RequestID: other, Text: request.TextInFlight}, nil
	}}
	s := newSession(t, reqs, func(o *Options) { o.InService, o.Runs = true, r })
	s.init()
	args := func(id string) string { return `{"request_id":"` + id + `"}` }

	answer = func() (*RunOutcome, error) {
		return &RunOutcome{Pending: &RunPending{RequestID: kept, Waiting: true, Text: "anything"}}, nil
	}
	if sc, isErr := s.toolCall(20, ToolCheckStatus, args(kept)); isErr || sc["status"] != "pending" || sc["message"] != TextRunPending ||
		sc["waiting_for_approval"] != true {
		t.Errorf("waiting: %v %v", sc, isErr)
	}
	answer = func() (*RunOutcome, error) {
		return &RunOutcome{Pending: &RunPending{RequestID: kept, Text: request.TextRunRunning}}, nil
	}
	if sc, isErr := s.toolCall(21, ToolCheckStatus, args(kept)); isErr || sc["status"] != "pending" || sc["message"] != request.TextRunRunning {
		t.Errorf("running: %v %v", sc, isErr)
	}
	answer = func() (*RunOutcome, error) {
		return &RunOutcome{Answer: &RunAnswer{Exited: true, Stdout: []byte("ok")}}, nil
	}
	if sc, isErr := s.toolCall(22, ToolCheckStatus, args(kept)); isErr || sc["status"] != "ok" || sc["stdout"] != "ok" {
		t.Errorf("answer: %v %v", sc, isErr)
	}
	answer = func() (*RunOutcome, error) { return nil, &request.Error{Code: "denied", Text: "Declined."} }
	if sc, isErr := s.toolCall(23, ToolCheckStatus, args(kept)); !isErr || sc["code"] != "denied" {
		t.Errorf("denied: %v %v", sc, isErr)
	}
	if got := reqs.calls; len(got) != 0 {
		t.Errorf("the request client was asked for a kept run: %+v", got)
	}
	if sc, isErr := s.toolCall(24, ToolCheckStatus, args(other)); isErr || sc["status"] != "pending" || sc["message"] != request.TextInFlight {
		t.Errorf("other: %v %v", sc, isErr)
	}
	if got := reqs.calls; len(got) != 1 || got[0].reqID != other {
		t.Errorf("calls %+v", got)
	}
}

// TestRunWithSecretCwdForm: runWithSecret checks the cwd's form again
// on its own (checkRun runs first in a call, but runWithSecret does not
// rely on it): a cwd of a bad form is bad_request, and Runs is never
// asked.
func TestRunWithSecretCwdForm(t *testing.T) {
	r := &fakeRuns{run: answered(RunAnswer{Exited: true})}
	s := New(Options{InService: true, Runs: r, Version: "test", Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	for _, cwd := range []string{`C:\\m\\aux`, `C:\\m\\. .`, `C:\\m\\..`, `proj`} {
		out := s.runWithSecret(context.Background(), json.RawMessage(`{"item_id":"`+testItem+`","field_id":"pw","argv":["git"],"how":"stdin","cwd":"`+cwd+`"}`))
		if out == nil || !out.isError || out.logCode != "bad_request" || !strings.Contains(string(out.body), "cwd ") {
			t.Errorf("%s: %+v", cwd, out)
		}
	}
	if len(r.seen()) != 0 {
		t.Errorf("Runs was asked: %+v", r.seen())
	}
}
