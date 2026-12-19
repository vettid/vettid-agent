//go:build windows

package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"reflect"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vettid/vettid-vault/vms/envelope"

	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// silentVault is a request.Conn whose vault is alive but never answers:
// every request stays pending.
type silentVault struct{}

func (silentVault) NewID() (string, error) { return envelope.NewULID(time.Now()) }

func (silentVault) RequestWithID(ctx context.Context, _, _ string, _ json.RawMessage) (*vaultconn.Response, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (silentVault) LastContact() time.Time { return time.Now() }
func (silentVault) ClockSuspect() bool     { return false }

// openAccess is a request.Access with a live session.
type openAccess struct{}

func (openAccess) Ensure(context.Context) error { return nil }
func (openAccess) Snapshot() pairing.Access {
	return pairing.Access{State: pairing.AccessActive, SessionID: "s1"}
}
func (openAccess) OnAnswer(string, pairing.Access) {}
func (openAccess) Held() bool                      { return false }
func (openAccess) Verify(context.Context) error    { return nil }

// stubSession connects an MCP client to a server on reqs and runs,
// serving the stub of user (none if empty).
func stubSession(t *testing.T, reqs *request.Client, runs mcp.Runs, user string) *sdk.ClientSession {
	t.Helper()
	srv := mcp.New(mcp.Options{Requests: reqs, Runs: runs, InService: true, Version: "test",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	if user != "" {
		ctx = withCaller(ctx, user)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, inR, outW)
		outW.Close()
	}()
	cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer ccancel()
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "t", Version: "1"}, nil).Connect(cctx, &sdk.IOTransport{Reader: outR, Writer: inW}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cs.Close()
		inW.Close()
		cancel()
		<-done
	})
	return cs
}

// TestRunStatusOtherCaller: through the MCP server, with a real request
// client: a run's leash.check_status from a caller other than the one
// that asked (another user's SID, or none) gets exactly the answer an
// unknown request id gets, while the run is pending. The caller that
// asked gets the run's pending answer.
func TestRunStatusOtherCaller(t *testing.T) {
	reqs := request.New(silentVault{}, openAccess{}, request.Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Wait: 200 * time.Millisecond, Attempt: time.Minute, RunsApart: true})
	t.Cleanup(reqs.Close)
	f := &fakeSlotOps{reserveOK: true, armOK: true}
	tr := newTestToolRuns(f, nil)
	tr.reqs = reqs
	t.Cleanup(tr.Close)

	asker := stubSession(t, reqs, tr, testMemberSID)
	sc, isErr := callTool(t, asker, "leash.run_with_secret", map[string]any{"item_id": testRunItem, "field_id": "pw",
		"argv": []string{"git", "push"}, "how": "env", "name": "TOKEN"})
	id, _ := sc["request_id"].(string)
	if isErr || sc["status"] != "pending" || id == "" {
		t.Fatalf("run_with_secret: %v %v", sc, isErr)
	}
	if sc, isErr := callTool(t, asker, "leash.check_status", map[string]any{"request_id": id}); isErr || sc["status"] != "pending" {
		t.Fatalf("the caller that asked: %v %v", sc, isErr)
	}
	unknown, err := envelope.NewULID(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{"S-1-5-21-1000000001-1000000002-1000000003-1002", ""} {
		cs := stubSession(t, reqs, tr, user)
		got, gotErr := callTool(t, cs, "leash.check_status", map[string]any{"request_id": id})
		want, wantErr := callTool(t, cs, "leash.check_status", map[string]any{"request_id": unknown})
		if gotErr != wantErr || !reflect.DeepEqual(got, want) {
			t.Errorf("caller %q: the run's id gives %v (error %v), an unknown id %v (error %v)", user, got, gotErr, want, wantErr)
		}
	}
}
