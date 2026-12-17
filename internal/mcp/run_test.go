package mcp

import (
	"encoding/json"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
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
	want := []string{ToolListAvailable, ToolExecuteAction, ToolRunWithSecret, ToolRequestSecret, ToolCheckStatus, ToolConnectionInfo}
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
