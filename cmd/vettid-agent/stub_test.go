package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/invite"
	"github.com/vettid/vettid-vault/vms/paircode"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/mcp"
)

const stubPipe = "vettid-agent-work-0123456789abcdef0123456789abcdef"

// fakeService stands in for the channel: Dial returns one end of an
// in-memory pipe, whose other end the test drives as the service.
type fakeService struct {
	mu      sync.Mutex
	cfgs    []channel.DialConfig
	ends    chan net.Conn
	dialErr error
	pipeErr error
}

func withFakeService(t *testing.T) *fakeService {
	t.Helper()
	f := &fakeService{ends: make(chan net.Conn, 4)}
	quietMemberCheck(t)
	oldRead, oldDial, oldIn, oldStart, oldRefusal := stubReadPipe, stubDial, mcpIn, stubStartService, stubServiceRefusal
	stubStartService, stubServiceRefusal = nil, nil
	stubReadPipe = func(n string) (string, error) {
		if f.pipeErr != nil {
			return "", f.pipeErr
		}
		return stubPipe, nil
	}
	stubDial = func(ctx context.Context, cfg channel.DialConfig) (io.ReadWriteCloser, error) {
		f.mu.Lock()
		f.cfgs = append(f.cfgs, cfg)
		f.mu.Unlock()
		if f.dialErr != nil {
			return nil, f.dialErr
		}
		c, s := net.Pipe()
		f.ends <- s
		return c, nil
	}
	t.Cleanup(func() {
		stubReadPipe, stubDial, mcpIn, stubStartService, stubServiceRefusal = oldRead, oldDial, oldIn, oldStart, oldRefusal
	})
	return f
}

func (f *fakeService) end(t *testing.T) net.Conn {
	t.Helper()
	select {
	case s := <-f.ends:
		t.Cleanup(func() { s.Close() })
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("the stub did not dial")
		return nil
	}
}

// The stub dials the pairing's channel for MCP, with the service's SID
// derived from the name, and passes MCP messages both ways unchanged:
// standard output holds exactly what the service sent, and nothing
// else. It holds no state: there is no state directory at all here. It
// exits 0, closing the channel, when the client closes standard input.
func TestStubPassesMessages(t *testing.T) {
	f := withFakeService(t)
	inR, inW := io.Pipe()
	mcpIn = inR
	var out, errOut syncBuffer
	done := make(chan int, 1)
	go func() { done <- run([]string{"mcp", "--name", "work"}, &out, &errOut) }()
	s := f.end(t)
	cfg := f.cfgs[0]
	if cfg.Op != channel.OpMCP || cfg.Pipe != stubPipe || cfg.Service != channel.ServiceAccount("work") ||
		cfg.Version != readVersion().Version {
		t.Fatalf("dial config %+v", cfg)
	}
	req := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"leash.list_available","arguments":{}}}` + "\n"
	ans := `{"jsonrpc":"2.0","id":1,"result":{"x":"\u00e9 é"}}` + "\n" + `{"jsonrpc":"2.0","id":2,"result":{}}` + "\n"
	go func() { _, _ = io.WriteString(inW, req) }()
	got := make([]byte, len(req))
	if _, err := io.ReadFull(s, got); err != nil || string(got) != req {
		t.Fatalf("the service read %q, %v", got, err)
	}
	if _, err := io.WriteString(s, ans); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); out.String() != ans; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("stdout %q, want %q", out.String(), ans)
		}
	}
	inW.Close()
	select {
	case rc := <-done:
		if rc != 0 {
			t.Fatalf("exit %d: %s", rc, errOut.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stub did not exit when the client closed standard input")
	}
	// The channel is closed.
	_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := s.Read(make([]byte, 1)); err == nil {
		t.Fatal("the channel stays open")
	}
	if out.String() != ans {
		t.Fatalf("stdout %q", out.String())
	}
}

// When the service closes the channel, the stub exits 1 and says so on
// standard error only.
func TestStubServiceCloses(t *testing.T) {
	f := withFakeService(t)
	inR, _ := io.Pipe()
	mcpIn = inR
	var out, errOut syncBuffer
	done := make(chan int, 1)
	go func() { done <- run([]string{"mcp", "--name", "work"}, &out, &errOut) }()
	f.end(t).Close()
	select {
	case rc := <-done:
		if rc != 1 || out.String() != "" || !strings.Contains(errOut.String(), "closed the channel") {
			t.Fatalf("exit %d, stdout %q, stderr %q", rc, out.String(), errOut.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stub did not exit")
	}
}

// mcpSession runs the stub with the given messages on standard input and
// returns its answers, one per line.
func mcpSession(t *testing.T, args []string, msgs ...string) (rc int, answers []map[string]any, stdout, stderr string) {
	t.Helper()
	mcpIn = strings.NewReader(strings.Join(msgs, "\n") + "\n")
	var out, errOut bytes.Buffer
	rc = run(args, &out, &errOut)
	sc := bufio.NewScanner(bytes.NewReader(out.Bytes()))
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("stdout holds a line that is not JSON: %q", sc.Text())
		}
		answers = append(answers, m)
	}
	return rc, answers, out.String(), errOut.String()
}

const (
	msgInit = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
	msgList = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	msgCall = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"leash.list_available","arguments":{}}}`
)

// Without its service the stub answers MCP itself: every tool with "No
// service" (or "Versions differ"), the text on standard error once, and
// never the connector in its own process.
func TestStubWithoutService(t *testing.T) {
	cases := []struct {
		name             string
		pipeErr, dialErr error
		code, text       string
		stderr           string
	}{
		{"no configuration", fmt.Errorf("%w: no file", channel.ErrNoService), nil, mcp.CodeServiceNotRunning, mcp.NoService().Text, ""},
		{"no channel", nil, channel.ErrNoService, mcp.CodeServiceNotRunning, mcp.NoService().Text, ""},
		{"squatted", nil, channel.ErrNotService, mcp.CodeServiceNotRunning, mcp.NoService().Text, ""},
		{"another user", nil, channel.ErrAccessDenied, mcp.CodeNotAllowed, mcp.TextAccessDenied, ""},
		{"configuration refused to this account", fmt.Errorf("%w: work.json can't be opened by this account", channel.ErrAccessDenied), nil, mcp.CodeNotAllowed, mcp.TextAccessDenied, ""},
		{"not the member", nil, channel.ErrNotAllowed, mcp.CodeNotAllowed, mcp.TextNotTheMember, ""},
		{"administrator member", nil, channel.ErrMemberIsAdmin, mcp.CodeMemberIsAdmin, mcp.TextMemberIsAdmin, ""},
		{"versions differ", nil, channel.ErrVersionsDiffer, mcp.CodeVersionsDiffer, mcp.TextVersionsDiffer, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := withFakeService(t)
			f.pipeErr, f.dialErr = c.pipeErr, c.dialErr
			rc, ans, _, errOut := mcpSession(t, []string{"mcp", "--name", "work"}, msgInit, msgList, msgCall)
			if rc != 1 || len(ans) != 3 {
				t.Fatalf("exit %d, %d answers, stderr %q", rc, len(ans), errOut)
			}
			tools := ans[1]["result"].(map[string]any)["tools"].([]any)
			if len(tools) != 5 {
				t.Fatalf("tools/list: %v", ans[1])
			}
			res := ans[2]["result"].(map[string]any)
			sc := res["structuredContent"].(map[string]any)
			if res["isError"] != true || sc["code"] != c.code || sc["message"] != c.text {
				t.Fatalf("tool answer %v", res)
			}
			if strings.Count(errOut, c.text) != 1 || !strings.Contains(errOut, c.stderr) {
				t.Fatalf("stderr %q", errOut)
			}
		})
	}
}

// A second stub on the pairing: the service refuses it as in use; the
// stub exits 1 with the same words as the connector in the agent's
// account, and writes nothing to standard output.
func TestStubInUse(t *testing.T) {
	f := withFakeService(t)
	f.dialErr = channel.ErrInUse
	rc, _, out, errOut := mcpSession(t, []string{"mcp", "--name", "work"}, msgInit)
	if rc != 1 || out != "" || !strings.Contains(errOut, "in use by another agent app") {
		t.Fatalf("exit %d, stdout %q, stderr %q", rc, out, errOut)
	}
}

// The stub takes the pairing's name and --verbose only: no path, no
// state directory, no protector, and --run-path or --run-env with their
// own text.
func TestStubFlags(t *testing.T) {
	f := withFakeService(t)
	for _, args := range [][]string{
		{"mcp", "--name", "work", "--run-path", `C:\tools`},
		{"mcp", "--run-env=PATH", "--name=work"},
		{"mcp", "-name", "work", "-run-path=x"},
	} {
		rc, _, out, errOut := mcpSession(t, args)
		if rc != 2 || out != "" || !strings.Contains(errOut, TextStubRunFlags) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, rc, out, errOut)
		}
	}
	for _, args := range [][]string{
		{"mcp", "--name", "work", "--state-dir", t.TempDir()},
		{"mcp", "--name", "work", "--passphrase-file", "x"},
		{"mcp", "--name", "work", "--access-minutes", "5"},
		{"mcp", "--name", "work", "extra"},
		{"mcp", "--name", "Work"},
		{"mcp", "--name", `..\x`},
	} {
		rc, _, out, errOut := mcpSession(t, args)
		if rc != 2 || out != "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, rc, out, errOut)
		}
	}
	if len(f.cfgs) != 0 {
		t.Fatalf("a refused command dialed: %+v", f.cfgs)
	}
}

// pair, status and forget with --name dial for their operation, send
// their request and show the service's answer, with its exit code.
func TestChannelCommands(t *testing.T) {
	type served struct {
		req channel.Request
		err error
	}
	serve := func(f *fakeService, t *testing.T, text string, exit int) <-chan served {
		ch := make(chan served, 1)
		go func() {
			s := <-f.ends
			defer s.Close()
			r, err := channel.ReadRequest(s)
			if err == nil {
				_ = channel.WriteText(s, text)
				_ = channel.WriteExit(s, exit)
			}
			ch <- served{r, err}
		}()
		return ch
	}
	t.Run("status", func(t *testing.T) {
		f := withFakeService(t)
		got := serve(f, t, "Paired: yes", 0)
		var out, errOut bytes.Buffer
		if rc := run([]string{"status", "--name", "work"}, &out, &errOut); rc != 0 || out.String() != "Paired: yes\n" {
			t.Fatalf("exit %d, stdout %q, stderr %q", rc, out.String(), errOut.String())
		}
		if r := <-got; r.err != nil || r.req != (channel.Request{}) || f.cfgs[0].Op != channel.OpStatus {
			t.Fatalf("service got %+v, op %q", r, f.cfgs[0].Op)
		}
	})
	v := newVault(t)
	theCode, err := v.Code(invite.KindAgent, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("pair", func(t *testing.T) {
		f := withFakeService(t)
		got := serve(f, t, "Approve on your phone", 3)
		oldIn := codeIn
		codeIn = strings.NewReader(theCode)
		t.Cleanup(func() { codeIn = oldIn })
		var out, errOut bytes.Buffer
		rc := run([]string{"pair", "--name", "work", "--label", "Build box", "--restart"}, &out, &errOut)
		if rc != 3 || out.Len() != 0 || !strings.Contains(errOut.String(), "Approve on your phone\n") {
			t.Fatalf("exit %d, stdout %q, stderr %q", rc, out.String(), errOut.String())
		}
		r := <-got
		if r.err != nil || r.req != (channel.Request{Code: theCode, Label: "Build box", Restart: true}) || f.cfgs[0].Op != channel.OpPair {
			t.Fatalf("service got %+v, op %q", r, f.cfgs[0].Op)
		}
		if strings.Contains(errOut.String(), theCode) {
			t.Fatal("the code was shown")
		}
		// Its own path first, links (and short names) resolved.
		exe, err := os.Executable()
		if err == nil {
			exe, err = filepath.EvalSymlinks(exe)
		}
		if err == nil && !strings.HasPrefix(errOut.String(), "This is "+exe+".\n") {
			t.Errorf("the path not first: %q", errOut.String())
		}
	})
	// A short code with --relay: the request carries the relay in its
	// canonical form.
	t.Run("pair with a short code and --relay", func(t *testing.T) {
		raw, err := paircode.NewCode()
		if err != nil {
			t.Fatal(err)
		}
		short := paircode.Display(raw)
		f := withFakeService(t)
		got := serve(f, t, "ok", 0)
		var out, errOut bytes.Buffer
		if rc := run([]string{"pair", "--name", "work", "--relay", "RELAY.Example.org:8443", short}, &out, &errOut); rc != 0 {
			t.Fatalf("exit %d, stderr %q", rc, errOut.String())
		}
		r := <-got
		if r.err != nil || r.req != (channel.Request{Code: short, Relay: "https://relay.example.org:8443"}) || f.cfgs[0].Op != channel.OpPair {
			t.Fatalf("service got relay %q (error %v), op %q", r.req.Relay, r.err, f.cfgs[0].Op)
		}
	})
	// pair --name reads the code before it opens the channel: nothing is
	// typed while the service holds a stub's session off for it.
	t.Run("pair reads the code first", func(t *testing.T) {
		f := withFakeService(t)
		got := serve(f, t, "ok", 0)
		read := false
		oldIn, oldDial := codeIn, stubDial
		codeIn = readerFunc(func(p []byte) (int, error) {
			if read {
				return 0, io.EOF
			}
			read = true
			return copy(p, theCode), nil
		})
		stubDial = func(ctx context.Context, cfg channel.DialConfig) (io.ReadWriteCloser, error) {
			if !read {
				t.Error("the channel was opened before the code was read")
			}
			return oldDial(ctx, cfg)
		}
		t.Cleanup(func() { codeIn, stubDial = oldIn, oldDial })
		var out, errOut bytes.Buffer
		if rc := run([]string{"pair", "--name", "work"}, &out, &errOut); rc != 0 {
			t.Fatalf("exit %d, stderr %q", rc, errOut.String())
		}
		if r := <-got; r.req.Code != theCode {
			t.Fatalf("service got %+v", r.req)
		}
		// With no code, a mistyped one, one of another kind or an expired
		// one, nothing is opened: the agent's session is never ended for
		// it.
		f.mu.Lock()
		n := len(f.cfgs)
		f.mu.Unlock()
		read = true
		other, err := v.Code(invite.KindDesktop, 10*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		expired, err := v.Code(invite.KindAgent, -time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"", "not-a-pairing-code", theCode[:len(theCode)-6], other, expired} {
			codeIn = strings.NewReader(bad)
			errOut.Reset()
			if rc := run([]string{"pair", "--name", "work"}, &out, &errOut); rc != 1 || errOut.Len() == 0 {
				t.Fatalf("code %q: exit %d, stderr %q", bad, rc, errOut.String())
			}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.cfgs) != n {
			t.Fatal("the channel was opened for a code that isn't one")
		}
	})
	t.Run("forget", func(t *testing.T) {
		f := withFakeService(t)
		got := serve(f, t, "Forgotten", 0)
		var out, errOut bytes.Buffer
		if rc := run([]string{"forget", "--name", "work"}, &out, &errOut); rc != 0 || out.String() != "Forgotten\n" {
			t.Fatalf("exit %d, stdout %q, stderr %q", rc, out.String(), errOut.String())
		}
		if r := <-got; r.err != nil || f.cfgs[0].Op != channel.OpForget {
			t.Fatalf("service got %+v", r)
		}
	})
	// --wait-key, which the Start menu's shortcuts give: the window stays
	// open until Enter, after the answer or a refusal; only with --name.
	t.Run("wait-key", func(t *testing.T) {
		oldWait := waitStdin
		t.Cleanup(func() { waitStdin = oldWait })
		in := strings.NewReader("\nleft")
		waitStdin = in
		f := withFakeService(t)
		serve(f, t, "Forgotten", 0)
		var out, errOut bytes.Buffer
		if rc := run([]string{"forget", "--name", "work", "--wait-key"}, &out, &errOut); rc != 0 || out.String() != "Forgotten\n" ||
			errOut.String() != "Press Enter to close this window." || in.Len() == 5 {
			t.Fatalf("forget: exit %d, stdout %q, stderr %q, %d unread", rc, out.String(), errOut.String(), in.Len())
		}
		waitStdin = strings.NewReader("")
		f = withFakeService(t)
		f.dialErr = channel.ErrNotAllowed
		errOut.Reset()
		if rc := run([]string{"pair", "--name", "work", "--wait-key", theCode}, &out, &errOut); rc != 1 ||
			!strings.HasSuffix(errOut.String(), TextNeedsAdmin+"\nPress Enter to close this window.") {
			t.Fatalf("pair refused: exit %d, stderr %q", rc, errOut.String())
		}
		// Refused before anything is asked (a name not allowed, a relay
		// with no canonical form): the window still waits.
		for _, args := range [][]string{
			{"forget", "--name", "no/such", "--wait-key"},
			{"pair", "--name", "no/such", "--wait-key", theCode},
			{"pair", "--name", "work", "--relay", "a b", "--wait-key", theCode},
		} {
			errOut.Reset()
			if rc := run(args, &out, &errOut); rc == 0 || !strings.HasSuffix(errOut.String(), "Press Enter to close this window.") {
				t.Errorf("%q: exit %d, stderr %q", args, rc, errOut.String())
			}
		}
		errOut.Reset()
		if rc := run([]string{"pair", "--state-dir", t.TempDir(), "--wait-key", theCode}, &out, &errOut); rc != 2 {
			t.Fatalf("pair --state-dir --wait-key: exit %d, stderr %q", rc, errOut.String())
		}
	})
	// Refusals: pair and forget from a process that isn't an elevated
	// administrator, and a service of another version.
	for _, c := range []struct {
		args []string
		err  error
		want string
	}{
		{[]string{"pair", "--name", "work", theCode}, channel.ErrNotAllowed, TextNeedsAdmin},
		{[]string{"forget", "--name", "work"}, channel.ErrNotAllowed, TextNeedsAdmin},
		{[]string{"pair", "--name", "work", theCode}, channel.ErrMemberIsAdmin, "This account is the pairing's member and an administrator on this computer, so the connector service refuses to pair from it"},
		{[]string{"status", "--name", "work"}, channel.ErrMemberIsAdmin, mcp.TextMemberIsAdmin},
		{[]string{"status", "--name", "work"}, channel.ErrNotAllowed, mcp.TextNotTheMember},
		{[]string{"status", "--name", "work"}, channel.ErrAccessDenied, mcp.TextAccessDenied},
		{[]string{"pair", "--name", "work", theCode}, channel.ErrAccessDenied, mcp.TextAccessDenied},
		{[]string{"status", "--name", "work"}, channel.ErrBusy, channel.ErrBusy.Error()},
		{[]string{"status", "--name", "work"}, channel.ErrVersionsDiffer, mcp.TextVersionsDiffer},
		{[]string{"status", "--name", "work"}, channel.ErrNoService, mcp.NoService().Text},
		{[]string{"pair", "--name", "work", theCode}, channel.ErrNotService, mcp.NoService().Text},
	} {
		f := withFakeService(t)
		f.dialErr = c.err
		var out, errOut bytes.Buffer
		if rc := run(c.args, &out, &errOut); rc != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), c.want) {
			t.Errorf("%v with %v: exit %d, stdout %q, stderr %q", c.args, c.err, rc, out.String(), errOut.String())
		}
	}
	// A configuration file this account may not read: the same refusal,
	// not "not running".
	{
		f := withFakeService(t)
		f.pipeErr = fmt.Errorf("%w: work.json can't be opened by this account", channel.ErrAccessDenied)
		var out, errOut bytes.Buffer
		if rc := run([]string{"status", "--name", "work"}, &out, &errOut); rc != 1 || !strings.Contains(errOut.String(), mcp.TextAccessDenied) ||
			strings.Contains(errOut.String(), mcp.NoService().Text) || len(f.cfgs) != 0 {
			t.Errorf("configuration refused: exit %d, stderr %q, dials %d", rc, errOut.String(), len(f.cfgs))
		}
	}
	// A service that leaves without an exit code is a failure.
	f := withFakeService(t)
	go func() {
		s := <-f.ends
		_, _ = channel.ReadRequest(s)
		_ = channel.WriteText(s, "half")
		s.Close()
	}()
	var out, errOut bytes.Buffer
	if rc := run([]string{"status", "--name", "work"}, &out, &errOut); rc != 1 || !strings.Contains(errOut.String(), channel.ErrNoAnswer.Error()) {
		t.Fatalf("exit %d, stderr %q", rc, errOut.String())
	}
}

// With no channel, the stub starts the service and dials again; a
// service that refuses to start is said with its reason, and the
// connector never runs in the stub's process instead.
func TestStubStartsService(t *testing.T) {
	f := withFakeService(t)
	f.dialErr = channel.ErrNoService
	started := 0
	stubStartService = func(name string) error {
		started++
		if name != "work" {
			t.Errorf("started %q", name)
		}
		f.mu.Lock()
		f.dialErr = nil
		f.mu.Unlock()
		return nil
	}
	conn, err := dialService(context.Background(), "work", channel.OpStatus)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if started != 1 || len(f.cfgs) != 2 {
		t.Fatalf("started %d times, dialed %d times", started, len(f.cfgs))
	}

	// A channel that closed unanswered (the service stopping as it was
	// reached) is retried once, with a start.
	started = 0
	f.dialErr = channel.ErrBadHello
	conn, err = dialService(context.Background(), "work", channel.OpStatus)
	if err != nil || started != 1 {
		t.Fatalf("after an unanswered close: %v, started %d", err, started)
	}
	conn.Close()

	// Another refusal than these never starts it.
	started = 0
	f.dialErr = channel.ErrNotService
	if _, err := dialService(context.Background(), "work", channel.OpStatus); !errors.Is(err, channel.ErrNotService) || started != 0 {
		t.Fatalf("%v, started %d", err, started)
	}

	// A service that stops with a code of its own.
	f.dialErr = channel.ErrNoService
	stubStartService = func(string) error { return &serviceRefusedError{code: 104} }
	rc, ans, _, errOut := mcpSession(t, []string{"mcp", "--name", "work"}, msgInit, msgCall)
	if rc != 1 || len(ans) != 2 {
		t.Fatalf("exit %d, %d answers", rc, len(ans))
	}
	if sc := ans[1]["result"].(map[string]any)["structuredContent"].(map[string]any); sc["code"] != mcp.CodeServiceNotRunning {
		t.Fatalf("tool answer %v", sc)
	}
	if !strings.Contains(errOut, serviceRefusalText(104)) {
		t.Fatalf("stderr %q does not say why", errOut)
	}
	var out, serr bytes.Buffer
	if rc := run([]string{"status", "--name", "work"}, &out, &serr); rc != 1 || !strings.Contains(serr.String(), serviceRefusalText(104)) {
		t.Fatalf("status: exit %d, stderr %q", rc, serr.String())
	}

	// A start the service manager refused for want of a privilege the
	// service requires (1297): most likely the right install gave, with
	// the repair that gives it back; where the rights are read (an
	// elevated administrator), the one missing.
	oldHeld := startGrantHeld
	defer func() { startGrantHeld = oldHeld }()
	stubStartService = func(name string) error { return startError(name, errIncompatiblePrivilege) }
	repairs := "`vettid-agent install --repair --name work`"
	for _, c := range []struct {
		held, known bool
		want, not   string
	}{
		{false, false, "its account lacks a privilege the service requires (Windows error 1297), most likely the right \"Replace a process level token\" (SeAssignPrimaryTokenPrivilege), which install gave it", ""},
		{false, true, "its account no longer holds the right \"Replace a process level token\" (SeAssignPrimaryTokenPrivilege, Windows error 1297)", ""},
		{true, true, "so the next to check is the other privilege the service requires, \"Bypass traverse checking\" (SeChangeNotifyPrivilege)", repairs},
	} {
		startGrantHeld = func(string) (bool, bool) { return c.held, c.known }
		for _, args := range [][]string{{"status", "--name", "work"}, {"forget", "--name", "work"}} {
			out.Reset()
			serr.Reset()
			rc := run(args, &out, &serr)
			e := serr.String()
			if rc == 0 || !strings.Contains(e, c.want) || (c.not == "") != strings.Contains(e, repairs) {
				t.Errorf("held %v, known %v, %q: exit %d, stderr %q", c.held, c.known, args, rc, e)
			}
		}
	}
	startGrantHeld = func(string) (bool, bool) { return false, false }
	rc, _, _, errOut = mcpSession(t, []string{"mcp", "--name", "work"}, msgInit, msgCall)
	if rc != 1 || !strings.Contains(errOut, "(Windows error 1297), most likely the right") {
		t.Errorf("mcp: exit %d, stderr %q", rc, errOut)
	}
	if err := startError("work", errors.New("access is denied")); err.Error() != "starting the connector service: access is denied" {
		t.Errorf("another refusal: %v", err)
	}
	if err := startError("work", errIncompatiblePrivilege); !errors.Is(err, errIncompatiblePrivilege) {
		t.Errorf("1297 not kept: %v", err)
	}

	// A squatted name (a channel that isn't the service's) with the
	// service stopped by its own refusal: said with that reason.
	f.dialErr = channel.ErrNotService
	stubStartService = func(string) error { t.Error("started for a squatted name"); return nil }
	stubServiceRefusal = func(string) error { return &serviceRefusedError{code: 111} }
	serr.Reset()
	if rc := run([]string{"status", "--name", "work"}, &out, &serr); rc != 1 || !strings.Contains(serr.String(), serviceRefusalText(111)) {
		t.Fatalf("status, squatted: exit %d, stderr %q", rc, serr.String())
	}
	stubServiceRefusal = func(string) error { return nil }
	serr.Reset()
	if rc := run([]string{"status", "--name", "work"}, &out, &serr); rc != 1 || !strings.Contains(serr.String(), mcp.NoService().Text) {
		t.Fatalf("status, squatted, service not stopped by a refusal: exit %d, stderr %q", rc, serr.String())
	}
}
