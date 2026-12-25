//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vettid/vettid-vault/vms/envelope"

	"github.com/vettid/vettid-agent/internal/access"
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

// scriptedVault is a request.Conn whose vault has sent nothing (dead) or
// is alive, answers the catalog after catalogAfter with one item that
// may run in C:\m\proj, and never answers anything else.
type scriptedVault struct {
	dead         bool
	catalogAfter time.Duration
	// ids gets each request's id, if set.
	ids chan string
}

func (scriptedVault) NewID() (string, error) { return envelope.NewULID(time.Now()) }

func (v scriptedVault) RequestWithID(ctx context.Context, id, _ string, body json.RawMessage) (*vaultconn.Response, error) {
	if v.ids != nil {
		select {
		case v.ids <- id:
		default:
		}
	}
	if !v.dead && strings.Contains(string(body), `"op":"catalog"`) {
		select {
		case <-time.After(v.catalogAfter):
			return &vaultconn.Response{Type: "agent.request", OK: true, Body: json.RawMessage(`{"items":[{"item_id":"` + testRunItem +
				`","name":"Bank","category":"login","labels":[],"ways":["use","run"],"folders":[{"path":"C:\\m\\proj","write":false}]}]}`)}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (v scriptedVault) LastContact() time.Time {
	if v.dead {
		return time.Time{}
	}
	return time.Now()
}
func (scriptedVault) ClockSuspect() bool { return false }

// TestRunCatalogCheckRealClient: with a real request client, a run in a
// member folder whose catalog read has no answer in the call's budget is
// refused run_failed "Folder check failed", with no request id, and
// item.run is never sent; a catalog answered late in the budget leaves
// the run's request only what is left of the same budget.
func TestRunCatalogCheckRealClient(t *testing.T) {
	const wait = 400 * time.Millisecond
	newReqs := func(v scriptedVault) *request.Client {
		reqs := request.New(v, openAccess{}, request.Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Wait: wait, Attempt: time.Minute, RunsApart: true})
		t.Cleanup(reqs.Close)
		return reqs
	}
	c := call("env", "TOKEN")
	c.Cwd = `C:\m\proj\src`

	f := &fakeSlotOps{reserveOK: true, armOK: true}
	tr := newTestToolRuns(f, nil)
	ids := make(chan string, 4)
	reqs := newReqs(scriptedVault{dead: true, ids: ids})
	tr.reqs = reqs
	t.Cleanup(tr.Close)
	o, err := tr.Run(memberCtx(), c)
	var re *request.Error
	if code, text := codeOf(err); code != "run_failed" || text != TextCwdNoCatalog || !errors.As(err, &re) || re.RequestID != "" {
		t.Errorf("silent vault: %v %q %q %+v", o, code, text, re)
	}
	if f.armCwd != nil {
		t.Errorf("silent vault: armed with %+v", f.armCwd)
	}
	// The catalog's request was withdrawn: no one can ask for it by id.
	select {
	case id := <-ids:
		if _, err := reqs.Status(context.Background(), id); !errors.Is(err, request.ErrExpired) {
			t.Errorf("silent vault: Status of the catalog's request: %v", err)
		}
	default:
		t.Error("silent vault: nothing was sent")
	}

	f = &fakeSlotOps{reserveOK: true, armOK: true}
	tr = newTestToolRuns(f, nil)
	tr.reqs = newReqs(scriptedVault{catalogAfter: 300 * time.Millisecond})
	t.Cleanup(tr.Close)
	begin := time.Now()
	o, err = tr.Run(memberCtx(), c)
	d := time.Since(begin)
	if err != nil || o == nil || o.Pending == nil || o.Pending.RequestID == "" {
		t.Fatalf("late catalog: %+v %v", o, err)
	}
	if d > wait+150*time.Millisecond {
		t.Errorf("late catalog: the call took %v, more than one budget of %v", d, wait)
	}

	// The real access manager with a live session: the catalog answers
	// within the budget, the share check then spends the rest, and
	// item.run is still sent and handed back pending under its own id,
	// at once, not refused as if the vault were locked.
	f = &fakeSlotOps{reserveOK: true, armOK: true}
	tr = newTestToolRuns(f, nil)
	tr.slots = slowJudge{f, 200 * time.Millisecond}
	ids = make(chan string, 4)
	reqs = request.New(scriptedVault{catalogAfter: 300 * time.Millisecond, ids: ids},
		access.New(liveAccessConn{}, 0, nil), request.Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Wait: wait, Attempt: time.Minute, RunsApart: true})
	t.Cleanup(reqs.Close)
	tr.reqs = reqs
	t.Cleanup(tr.Close)
	begin = time.Now()
	o, err = tr.Run(memberCtx(), c)
	d = time.Since(begin)
	if err != nil || o == nil || o.Pending == nil || o.Pending.RequestID == "" {
		t.Fatalf("budget spent, live session: %+v %v", o, err)
	}
	if d > wait+300*time.Millisecond {
		t.Errorf("budget spent, live session: the call took %v", d)
	}
	<-ids // the catalog's
	select {
	case id := <-ids:
		if id != o.Pending.RequestID {
			t.Errorf("budget spent: item.run sent as %s, handed back as %s", id, o.Pending.RequestID)
		}
	case <-time.After(5 * time.Second):
		t.Error("budget spent, live session: item.run was not sent")
	}
}

// slowJudge is fakeSlotOps with a share check that takes d.
type slowJudge struct {
	*fakeSlotOps
	d time.Duration
}

func (s slowJudge) judgeShare(c *memberCwd) error {
	time.Sleep(s.d)
	return s.fakeSlotOps.judgeShare(c)
}

// liveAccessConn is an access.Conn with a live access session that is
// never asked anything.
type liveAccessConn struct{}

func (liveAccessConn) Request(context.Context, string, json.RawMessage) (*vaultconn.Response, error) {
	return nil, errors.New("not asked")
}
func (liveAccessConn) Access() pairing.Access {
	return pairing.Access{State: pairing.AccessActive, SessionID: "s1", ExpiresAt: time.Now().Add(time.Hour)}
}
func (liveAccessConn) CompareAndSetAccess(_, _ pairing.Access) bool { return false }
func (liveAccessConn) LastContact() time.Time                       { return time.Now() }
func (liveAccessConn) ClockSuspect() bool                           { return false }
