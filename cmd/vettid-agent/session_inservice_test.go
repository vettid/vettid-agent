package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/state"
)

// toolNames reads the answers to msgInit and msgList and returns the
// tools listed.
func toolNames(t *testing.T, r io.Reader) []string {
	t.Helper()
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	var names []string
	for n := 0; n < 2 && sc.Scan(); n++ {
		var m struct {
			Result struct {
				Tools []struct {
					Name string `json:"name"`
				} `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("not JSON: %q", sc.Text())
		}
		for _, tl := range m.Result.Tools {
			names = append(names, tl.Name)
		}
	}
	return names
}

// TestSessionInServiceHidesRun: a session of the service (InService) does
// not list leash.run_with_secret; the connector's own session does.
func TestSessionInServiceHidesRun(t *testing.T) {
	for _, inService := range []bool{false, true} {
		v := newVault(t)
		dir := pairedDir(t, v)
		withTestMCP(t, v, nil)
		store, err := state.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		resolve := func(string) state.Protector { return cmdTestProtector{} }
		raw, err := store.Load(resolve)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := pairing.DecodeRecord(raw)
		if err != nil {
			t.Fatal(err)
		}
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		done := make(chan error, 1)
		go func() {
			done <- session{Store: store, Resolve: resolve, Record: rec, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
				Notices: io.Discard, In: inR, Out: outW, InService: inService}.run(ctx)
			outW.Close()
		}()
		go func() { _, _ = io.WriteString(inW, msgInit+"\n"+msgList+"\n") }()
		names := toolNames(t, outR)
		if listed := slices.Contains(names, "leash.run_with_secret"); listed == inService || len(names) == 0 {
			t.Errorf("in service %v: tools %v", inService, names)
		}
		inW.Close()
		go func() { _, _ = io.Copy(io.Discard, outR) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("the session did not end")
		}
		cancel()
		store.Close()
	}
}

// TestHostSessionHidesRun: a paired service's session, as the service
// wires it (runSession, with no runs set for the tool yet), does not list
// leash.run_with_secret: no run can be asked of it.
func TestHostSessionHidesRun(t *testing.T) {
	if names := hostSessionTools(t, nil); len(names) == 0 || slices.Contains(names, "leash.run_with_secret") {
		t.Errorf("the service's session lists %v", names)
	}
}

// noRuns is an mcp.Runs that runs nothing.
type noRuns struct{}

func (noRuns) Run(context.Context, mcp.RunCall) (*mcp.RunOutcome, error) {
	return nil, errors.New("not here")
}

func (noRuns) Status(context.Context, string) (*mcp.RunOutcome, bool, error) { return nil, false, nil }

// A host with ToolRuns gives each session its runs, made with the
// session's request client: the tool is listed.
func TestHostSessionListsRun(t *testing.T) {
	var made atomic.Int32
	names := hostSessionTools(t, func(c *request.Client) mcp.Runs {
		if c != nil {
			made.Add(1)
		}
		return noRuns{}
	})
	if !slices.Contains(names, "leash.run_with_secret") || made.Load() != 1 {
		t.Errorf("the service's session lists %v; runs made %d times with a client", names, made.Load())
	}
}

// hostSessionTools serves one paired MCP session through a service host
// with toolRuns, and returns the tools it lists, once the session has
// asked the vault (the paired session's, not the not-paired answer's).
func hostSessionTools(t *testing.T, toolRuns func(*request.Client) mcp.Runs) []string {
	t.Helper()
	v := newVault(t)
	dir := pairedDir(t, v)
	withTestMCP(t, v, nil)
	pairOptions = nil
	h := &serviceHost{Dir: dir, IdleStop: time.Minute, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Protectors: serviceProtectors(dir),
		resolve:    func(string) state.Protector { return cmdTestProtector{} }, ToolRuns: toolRuns}
	th := &testHost{h: h, clients: make(chan *hostConn), done: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	th.cancel = cancel
	go func() {
		th.done <- h.Serve(ctx, func(ctx context.Context) (*hostConn, error) {
			select {
			case c := <-th.clients:
				return c, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
	}()
	t.Cleanup(func() { cancel(); <-th.done })
	fc := th.connect(t, channel.OpMCP)
	fc.waitAnswer(t)
	_ = fc.SetDeadline(time.Now().Add(20 * time.Second))
	go func() { _, _ = io.WriteString(fc, msgInit+"\n"+msgList+"\n") }()
	names := toolNames(t, fc)
	// The paired session's, which asks the vault (not the not-paired
	// answer's).
	deadline := time.Now().Add(10 * time.Second)
	for !slices.Contains(v.Received(), "vault.status") {
		if time.Now().After(deadline) {
			t.Fatalf("not the paired session: the vault received %v", v.Received())
		}
		time.Sleep(10 * time.Millisecond)
	}
	return names
}
