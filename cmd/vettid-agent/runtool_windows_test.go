//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/launcher"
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
	mu    sync.Mutex
	calls []string
	// panicIn names a step (arm, launch, launched) that panics: launched
	// panics in launch after OnStart.
	panicIn   string
	reserveOK bool
	reserveO  runOutcome
	armOK     bool
	armErr    error
	sec       runSecret
	secSeen   []byte // a copy of the value, as armRun got it
	args      []string
	env       []runs.Var
	launched  runOutcome
	// gate, if set, holds launch twice: before the start is confirmed
	// (OnStart), and after it.
	gate chan struct{}
	// launchCtx is the context launch was given.
	launchCtx context.Context
	// armCwd is the member folder armRun was given.
	armCwd *memberCwd
	// shareErr is judgeShare's answer.
	shareErr error
}

// add records a call.
func (f *fakeSlotOps) add(call string) {
	f.mu.Lock()
	f.calls = append(f.calls, call)
	f.mu.Unlock()
}

// seen is the calls so far.
func (f *fakeSlotOps) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeSlotOps) reserveRun(_ context.Context, _ holder, program string) (reservedRun, runOutcome, bool) {
	f.add("reserve " + program)
	return reservedRun{path: program, sha: strings.Repeat("ab", 32)}, f.reserveO, f.reserveOK
}

func (f *fakeSlotOps) judgeShare(c *memberCwd) error {
	f.add("judge " + c.path)
	return f.shareErr
}

func (f *fakeSlotOps) releaseRun(holder, reservedRun) error {
	f.add("release")
	return nil
}

func (f *fakeSlotOps) armRun(_ holder, rr reservedRun, args []string, env []runs.Var, sec runSecret, o runOutcome) (preparedRun, runOutcome, bool) {
	f.add("arm")
	f.mu.Lock()
	f.armCwd = rr.cwd
	f.mu.Unlock()
	if f.panicIn == "arm" {
		panic("arm")
	}
	f.sec, f.secSeen, f.args, f.env = sec, slices.Clone(sec.value), args, env
	o.Err = f.armErr
	return preparedRun{}, o, f.armOK
}

func (f *fakeSlotOps) launch(ctx context.Context, _ holder, _ preparedRun, timeout time.Duration, fl runFiles, o runOutcome) runOutcome {
	f.add("launch " + timeout.String())
	f.mu.Lock()
	f.launchCtx = ctx
	f.mu.Unlock()
	if fl.Redact.Empty() {
		f.add("no redaction")
	}
	if f.panicIn == "launch" {
		panic("launch")
	}
	if f.gate != nil {
		<-f.gate // the start, not yet confirmed
	}
	if f.launched.Started && fl.OnStart != nil {
		fl.OnStart()
	}
	if f.panicIn == "launched" {
		panic("launched")
	}
	if f.gate != nil {
		<-f.gate // the run, started
	}
	return f.launched
}

// fakeAsker answers item.run.
type fakeAsker struct {
	got    []request.RunRequest
	answer func(ctx context.Context) (*request.Outcome, error)
	value  []byte
	// folders are testRunItem's in the catalog; catalog, if set, is its
	// answer instead. catalogs counts the reads.
	folders  []request.CatalogFolder
	catalog  func() (*request.Outcome, error)
	catalogs int
	// item, if set, is testRunItem's catalog entry in place of one with
	// the run way and folders; noItem leaves the item out.
	item   *request.CatalogItem
	noItem bool
}

func (a *fakeAsker) Catalog(context.Context) (*request.Outcome, error) {
	a.catalogs++
	if a.catalog != nil {
		return a.catalog()
	}
	items := []request.CatalogItem{{ItemID: "01JB2Z6V9K3M4N5P6Q7R8S9XY0", Ways: []string{"run"}, Folders: []request.CatalogFolder{{Path: `C:\work`, Write: true}}}}
	switch {
	case a.noItem:
	case a.item != nil:
		items = append(items, *a.item)
	default:
		items = append(items, request.CatalogItem{ItemID: testRunItem, Ways: []string{"run"}, Folders: a.folders})
	}
	return &request.Outcome{Result: &request.Result{Op: request.OpCatalog, Catalog: items}}, nil
}

func (a *fakeAsker) CatalogCheck(ctx context.Context) (*request.Outcome, error) {
	return a.Catalog(ctx)
}

func (a *fakeAsker) Run(ctx context.Context, r request.RunRequest) (*request.Outcome, error) {
	a.got = append(a.got, r)
	return a.answer(ctx)
}

func valueAnswer(a *fakeAsker, v string) func(context.Context) (*request.Outcome, error) {
	return func(context.Context) (*request.Outcome, error) {
		a.value = []byte(v)
		return &request.Outcome{RequestID: testRunID, Result: &request.Result{Op: request.OpRun,
			Run: &request.RunValue{ItemID: testRunItem, FieldID: "pw", Value: a.value}}}, nil
	}
}

const testRunItem = "01JB2Z6V9K3M4N5P6Q7R8S9XYZ"

func newTestToolRuns(f *fakeSlotOps, a *fakeAsker) *toolRuns {
	return &toolRuns{slots: f, h: toolHolder{}, reqs: a, runPath: []string{`C:\tools`}, runVars: []string{"OPVAR"},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), bg: context.Background(), keepFor: time.Minute,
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
		o, err := newTestToolRuns(f, a).Run(memberCtx(), c)
		if err != nil || o == nil || o.Answer == nil || o.Pending != nil {
			t.Fatalf("%s: %v %v", tc.how, o, err)
		}
		want := mcp.RunAnswer{Exited: true, ExitCode: 3, Stdout: []byte("out"), Stderr: []byte("err"), Truncated: true, Redacted: 2}
		if got := *o.Answer; got.Exited != want.Exited || got.ExitCode != want.ExitCode || string(got.Stdout) != "out" ||
			string(got.Stderr) != "err" || !got.Truncated || got.Redacted != 2 || got.TimedOut {
			t.Errorf("%s: answer %+v", tc.how, got)
		}
		if !slices.Equal(f.seen(), []string{`reserve C:\tools\git.exe`, "arm", "launch 30s"}) {
			t.Errorf("%s: calls %q", tc.how, f.seen())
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

// TestToolRunMemberCwd: a cwd in one of the item's folders, from a
// catalog read for the call, is sent as given and armed with its entry;
// below a read-only entry nested in a writable one (which the vault
// refuses), the entry is the deeper and read only. A run without cwd
// reads no catalog.
func TestToolRunMemberCwd(t *testing.T) {
	for _, tc := range []struct {
		cwd     string
		folders []request.CatalogFolder
		want    request.CatalogFolder
	}{
		{`C:\m\proj\src`, []request.CatalogFolder{{Path: `C:\m\docs`, Write: true}, {Path: `C:\m\proj`}}, request.CatalogFolder{Path: `C:\m\proj`}},
		{`C:\m\docs`, []request.CatalogFolder{{Path: `C:\m\docs`, Write: true}}, request.CatalogFolder{Path: `C:\m\docs`, Write: true}},
		{`c:\m\proj\src`, []request.CatalogFolder{{Path: `C:\m\proj`}}, request.CatalogFolder{Path: `C:\m\proj`}},
	} {
		f := &fakeSlotOps{reserveOK: true, armOK: true, reserveO: runOutcome{Slot: 1},
			launched: runOutcome{Slot: 1, Started: true, Exited: true, LinkRead: true}}
		a := &fakeAsker{folders: tc.folders}
		approved := tc.want
		a.answer = func(context.Context) (*request.Outcome, error) {
			a.value = []byte("v")
			return &request.Outcome{RequestID: testRunID, Result: &request.Result{Op: request.OpRun,
				Run: &request.RunValue{ItemID: testRunItem, FieldID: "pw", Value: a.value, Folders: true, Cwd: &approved}}}, nil
		}
		c := call("env", "TOKEN")
		c.Cwd = tc.cwd
		if _, err := newTestToolRuns(f, a).Run(memberCtx(), c); err != nil {
			t.Fatalf("%s: %v", tc.cwd, err)
		}
		if len(a.got) != 1 || a.got[0].Cwd != tc.cwd || a.catalogs != 1 {
			t.Errorf("%s: sent %+v, %d catalog reads", tc.cwd, a.got, a.catalogs)
		}
		if f.armCwd == nil || f.armCwd.path != tc.cwd || f.armCwd.entry != tc.want {
			t.Errorf("%s: armed with %+v, want %+v", tc.cwd, f.armCwd, tc.want)
		}
		if calls := f.seen(); len(calls) == 0 || calls[0] != "judge "+tc.cwd {
			t.Errorf("%s: the share was not judged first: %q", tc.cwd, calls)
		}
	}
	f := &fakeSlotOps{reserveOK: true, armOK: true, reserveO: runOutcome{Slot: 1},
		launched: runOutcome{Slot: 1, Started: true, Exited: true, LinkRead: true}}
	a := &fakeAsker{}
	a.answer = valueAnswer(a, "v")
	if _, err := newTestToolRuns(f, a).Run(memberCtx(), call("env", "TOKEN")); err != nil || a.catalogs != 0 || f.armCwd != nil {
		t.Errorf("no cwd: %v, %d catalog reads, armed with %+v", err, a.catalogs, f.armCwd)
	}
}

// TestToolRunApprovedFolder: for a run in a member folder, the entry
// the vault's answer names (folders.cwd, VAULT-MESSAGING 0.100.31)
// decides, within the call or late, never the catalog's: its write says
// whether the run is read only. An answer without folders is
// vault_too_old; one whose entry is missing, does not hold cwd (case
// kept) or is not clean is run_failed, "Folder check failed". Either
// starts nothing, is never armed, gives the slot back and wipes the
// value. The catalog is read once, before the vault is asked.
func TestToolRunApprovedFolder(t *testing.T) {
	for _, late := range []bool{false, true} {
		for _, tc := range []struct {
			desc     string
			approved *request.CatalogFolder
			want     *request.CatalogFolder
			// noFolders: the answer has no folders member (a vault
			// before 0.100.31).
			noFolders bool
		}{
			{desc: "no folders", noFolders: true},
			{desc: "read only", approved: &request.CatalogFolder{Path: `C:\m\proj`}, want: &request.CatalogFolder{Path: `C:\m\proj`}},
			{desc: "with write", approved: &request.CatalogFolder{Path: `C:\m\proj`, Write: true}, want: &request.CatalogFolder{Path: `C:\m\proj`, Write: true}},
			{desc: "the folder itself", approved: &request.CatalogFolder{Path: `C:\m\proj\src`}, want: &request.CatalogFolder{Path: `C:\m\proj\src`}},
			{desc: "none named"},
			{desc: "another folder", approved: &request.CatalogFolder{Path: `C:\m\docs`, Write: true}},
			{desc: "another case", approved: &request.CatalogFolder{Path: `C:\m\Proj`, Write: true}},
			{desc: "inside cwd", approved: &request.CatalogFolder{Path: `C:\m\proj\src\x`, Write: true}},
			{desc: "not clean", approved: &request.CatalogFolder{Path: `C:\m\proj\..\proj`, Write: true}},
			{desc: "a drive root", approved: &request.CatalogFolder{Path: `C:\`, Write: true}},
			{desc: "dots and spaces", approved: &request.CatalogFolder{Path: `C:\m\proj\. .`, Write: true}},
		} {
			desc := fmt.Sprintf("%s (late %v)", tc.desc, late)
			f := &fakeSlotOps{reserveOK: true, armOK: true, reserveO: runOutcome{Slot: 1},
				launched: runOutcome{Slot: 1, Started: true, Exited: true, LinkRead: true}}
			a := &fakeAsker{folders: []request.CatalogFolder{{Path: `C:\m\proj`, Write: true}}}
			res := &request.Result{Op: request.OpRun, Run: &request.RunValue{ItemID: testRunItem, FieldID: "pw", Value: []byte("S3cret"), Folders: !tc.noFolders, Cwd: tc.approved}}
			if late {
				a.answer = pendingAnswer(a, false)
			} else {
				a.answer = func(context.Context) (*request.Outcome, error) {
					return &request.Outcome{RequestID: testRunID, Result: res}, nil
				}
			}
			c := call("env", "TOKEN")
			c.Cwd = `C:\m\proj\src`
			tr := newTestToolRuns(f, a)
			o, err := tr.Run(memberCtx(), c)
			if late {
				if err != nil || o == nil || o.Pending == nil {
					t.Fatalf("%s: %+v %v", desc, o, err)
				}
				a.got[0].Late(testRunID, res, nil)
				o, _, err = statusWhen(t, tr, func(o *mcp.RunOutcome, err error) bool { return err != nil || o.Answer != nil })
			}
			code, text := codeOf(err)
			calls := f.seen()
			switch {
			case a.catalogs != 1:
				t.Errorf("%s: %d catalog reads, want 1", desc, a.catalogs)
			case tc.want != nil && (err != nil || f.armCwd == nil || f.armCwd.entry != *tc.want):
				t.Errorf("%s: %v, armed with %+v, want %+v", desc, err, f.armCwd, tc.want)
			case tc.noFolders && (code != "vault_too_old" || text != TextOldVaultFolders || slices.Contains(calls, "arm") || !slices.Contains(calls, "release")):
				t.Errorf("%s: %+v %q %q, calls %q", desc, o, code, text, calls)
			case tc.want == nil && !tc.noFolders && (code != "run_failed" || text != TextCwdNoCatalog || slices.Contains(calls, "arm") || !slices.Contains(calls, "release")):
				t.Errorf("%s: %+v %q %q, calls %q", desc, o, code, text, calls)
			}
			if tc.want == nil && strings.Trim(string(res.Run.Value), "\x00") != "" {
				t.Errorf("%s: the value was not wiped", desc)
			}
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
		folders   []request.CatalogFolder
		catalog   func() (*request.Outcome, error)
		item      *request.CatalogItem
		noItem    bool
		shareErr  error
	}{
		// A cwd in none of the item's folders (another item's here).
		{desc: "cwd", folders: []request.CatalogFolder{{Path: `C:\m\proj`}}, edit: func(c *mcp.RunCall) { c.Cwd = `C:\work` }, code: "cwd_not_allowed", text: request.TextCwdNotShared},
		{desc: "cwd in another case", folders: []request.CatalogFolder{{Path: `C:\m\proj`}}, edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\Proj` },
			code: "cwd_not_allowed", text: request.TextCwdNotShared},
		{desc: "folders refused", item: &request.CatalogItem{ItemID: testRunItem, Ways: []string{"run"}, Folders: []request.CatalogFolder{}, FoldersRefused: true},
			edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "cwd_not_allowed", text: request.TextCwdNotShared},
		{desc: "no folders", item: &request.CatalogItem{ItemID: testRunItem, Ways: []string{"run"}},
			edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "vault_too_old", text: TextOldVaultFolders},
		{desc: "no run way", item: &request.CatalogItem{ItemID: testRunItem, Ways: []string{"use"}, Folders: []request.CatalogFolder{{Path: `C:\m\proj`}}},
			edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "way_not_allowed", text: fmt.Sprintf(request.TextWayNotAllowed, "use")},
		{desc: "item gone", noItem: true, edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "forbidden"},
		{desc: "share refused", folders: []request.CatalogFolder{{Path: `C:\m\proj`}}, shareErr: sharesUnreadable("shares_unreadable", errors.New("x")),
			edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "run_failed", text: TextSharesUnreadable},
		{desc: "share in another case", folders: []request.CatalogFolder{{Path: `C:\m\proj`}}, shareErr: &cwdRefused{text: TextCwdCase},
			edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "cwd_not_allowed", text: TextCwdCase},
		{desc: "cwd beside a folder", folders: []request.CatalogFolder{{Path: `C:\m\proj`}}, edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\project` },
			code: "cwd_not_allowed", text: request.TextCwdNotShared},
		{desc: "cwd above a folder", folders: []request.CatalogFolder{{Path: `C:\m\proj`}}, edit: func(c *mcp.RunCall) { c.Cwd = `C:\m` },
			code: "cwd_not_allowed", text: request.TextCwdNotShared},
		{desc: "catalog pending", catalog: func() (*request.Outcome, error) { return &request.Outcome{Pending: true, RequestID: "r"}, nil },
			edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "run_failed", text: TextCwdNoCatalog},
		{desc: "catalog refused", catalog: func() (*request.Outcome, error) { return nil, &request.Error{Code: "vault_locked", Text: "locked"} },
			edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "vault_locked", text: "locked"},
		{desc: "the vault's not_in_time", catalog: func() (*request.Outcome, error) { return nil, &request.Error{Code: "not_in_time", Text: "the vault's"} },
			edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "not_in_time", text: "the vault's"},
		{desc: "not in time", catalog: func() (*request.Outcome, error) { return nil, request.ErrNotInTime },
			edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "run_failed", text: TextCwdNoCatalog},
		{desc: "the vault's vault_unreachable", catalog: func() (*request.Outcome, error) {
			return nil, &request.Error{Code: "vault_unreachable", Text: "the vault's"}
		},
			edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "vault_unreachable", text: "the vault's"},
		{desc: "unreachable", catalog: func() (*request.Outcome, error) { return nil, request.ErrUnreachable },
			edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "run_failed", text: TextCwdNoCatalog},
		{desc: "stopped", catalog: func() (*request.Outcome, error) { return nil, request.ErrStopped },
			edit: func(c *mcp.RunCall) { c.Cwd = `C:\m\proj` }, code: "run_failed", text: TextCwdNoCatalog},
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
		f := &fakeSlotOps{reserveOK: tc.reserveOK, reserveO: tc.reserveO, shareErr: tc.shareErr}
		a := &fakeAsker{folders: tc.folders, catalog: tc.catalog, item: tc.item, noItem: tc.noItem}
		a.answer = valueAnswer(a, "v")
		c := call("env", "TOKEN")
		if tc.edit != nil {
			tc.edit(&c)
		}
		o, err := newTestToolRuns(f, a).Run(memberCtx(), c)
		code, text := codeOf(err)
		if o != nil || code != tc.code || (tc.text != "" && text != tc.text) {
			t.Errorf("%s: %v %q %q", tc.desc, o, code, text)
		}
		if len(a.got) != 0 {
			t.Errorf("%s: item.run was sent", tc.desc)
		}
		// Judging the share holds nothing: only a reservation counts.
		calls := slices.DeleteFunc(f.seen(), func(c string) bool { return strings.HasPrefix(c, "judge ") })
		if want := 0; tc.reserved {
			want = 1
			if len(calls) != want || !strings.HasPrefix(calls[0], "reserve") {
				t.Errorf("%s: calls %q", tc.desc, f.seen())
			}
		} else if len(calls) != 0 {
			t.Errorf("%s: calls %q", tc.desc, f.seen())
		}
	}
}

// TestToolRunNoValue: an answer with no value to use gives the reserved
// slot back, arms nothing, and zeroes a value that came.
func TestToolRunNoValue(t *testing.T) {
	ended, cancel := context.WithCancel(memberCtx())
	cancel()
	for _, tc := range []struct {
		desc   string
		how    string
		ctx    context.Context
		answer func(a *fakeAsker) func(context.Context) (*request.Outcome, error)
		code   string
	}{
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
			ctx = memberCtx()
		}
		how, name := tc.how, "TOKEN"
		if how == "" {
			how = "env"
		}
		if how == "stdin" {
			name = ""
		}
		o, err := newTestToolRuns(f, a).Run(ctx, call(how, name))
		if code, _ := codeOf(err); o != nil || err == nil || code != tc.code {
			t.Errorf("%s: %v %v", tc.desc, o, err)
		}
		if !slices.Equal(f.seen(), []string{`reserve C:\tools\git.exe`, "release"}) {
			t.Errorf("%s: calls %q", tc.desc, f.seen())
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
		{desc: "refused after the resume", o: runOutcome{Started: true, Err: refusedAfter, RefusalSettled: true, Output: []byte("o")}, code: "run_failed", text: runstart.TextStopped},
		{desc: "refused after the resume, no word from Done", o: runOutcome{Started: true, Err: refusedAfter, Output: []byte("o")}, code: "run_failed",
			text: fmt.Sprintf(launcher.TextStartedSafely, runstart.ClassResume)},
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
		o, err := newTestToolRuns(f, a).Run(memberCtx(), call("stdin", ""))
		if tc.code == "" {
			if err != nil || o == nil || o.Answer == nil || !o.Answer.TimedOut || o.Answer.Exited || string(o.Answer.Stdout) != "o" {
				t.Errorf("%s: %+v %v", tc.desc, o, err)
			}
		} else if code, text := codeOf(err); o != nil || code != tc.code || text != tc.text {
			t.Errorf("%s: %v %q %q", tc.desc, o, code, text)
		}
		if slices.Contains(f.seen(), "release") {
			t.Errorf("%s: an armed run was given back as reserved: %q", tc.desc, f.seen())
		}
		if strings.Trim(string(a.value), "\x00") != "" {
			t.Errorf("%s: the value was not zeroed", tc.desc)
		}
	}
}

const testRunID = "01JB2Z6V9K3M4N5P6Q7R8S9XY0"

// pendingAnswer answers item.run pending (or, silent, vault_unreachable
// with the request's id), keeping the run's Late.
func pendingAnswer(a *fakeAsker, silent bool) func(context.Context) (*request.Outcome, error) {
	return func(context.Context) (*request.Outcome, error) {
		if silent {
			return nil, &request.Error{Code: "vault_unreachable", Text: "t", RequestID: testRunID}
		}
		return &request.Outcome{Pending: true, RequestID: testRunID, Waiting: true, Text: "t"}, nil
	}
}

// statusWhen polls t.Status for id until ready says its outcome is final.
func statusWhen(t *testing.T, tr *toolRuns, ready func(*mcp.RunOutcome, error) bool) (*mcp.RunOutcome, bool, error) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		o, known, err := tr.Status(memberCtx(), testRunID)
		if !known || ready(o, err) || time.Now().After(deadline) {
			return o, known, err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// keptOut is the kept answer's own standard output for id (nil if none).
func keptOut(tr *toolRuns, id string) []byte {
	tr.mu.Lock()
	r := tr.kept[id]
	tr.mu.Unlock()
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.answer == nil || r.answer.Answer == nil {
		return nil
	}
	return r.answer.Answer.Stdout
}

// TestToolRunReferred: a run answered pending keeps its slot reserved;
// check_status (Status) answers pending, to the caller that asked only. The
// vault's late value starts it (armed, launched) and Status gives its
// answer; a late refusal, or the session's request client closing,
// gives the slot back with nothing armed (no logon). A value that comes
// once the slot is given back is zeroed and starts nothing.
func TestToolRunReferred(t *testing.T) {
	for _, tc := range []struct {
		desc   string
		silent bool
		late   string // value, denied, lapsed, stopped, closed-then-value
	}{
		{"approved", false, "value"},
		{"approved after silence", true, "value"},
		{"denied", false, "denied"},
		{"lapsed", false, "lapsed"},
		{"session ended while waiting", false, "stopped"},
		{"value after the slot was given back", false, "closed-then-value"},
	} {
		f := &fakeSlotOps{reserveOK: true, armOK: true,
			launched: runOutcome{Started: true, Exited: true, LinkRead: true, Output: []byte("ok")}}
		a := &fakeAsker{}
		a.answer = pendingAnswer(a, tc.silent)
		tr := newTestToolRuns(f, a)
		o, err := tr.Run(memberCtx(), call("env", "TOKEN"))
		if tc.silent {
			if code, _ := codeOf(err); o != nil || code != "vault_unreachable" {
				t.Fatalf("%s: Run: %+v %v", tc.desc, o, err)
			}
		} else if err != nil || o == nil || o.Pending == nil || o.Pending.RequestID != testRunID || !o.Pending.Waiting ||
			o.Pending.Text != request.TextRunPending {
			t.Fatalf("%s: Run: %+v %v", tc.desc, o, err)
		}
		if !slices.Equal(f.seen(), []string{`reserve C:\tools\git.exe`}) {
			t.Errorf("%s: calls before the answer %q", tc.desc, f.seen())
		}
		if p, known, err := tr.Status(memberCtx(), testRunID); !known || err != nil || p.Pending == nil {
			t.Errorf("%s: Status while waiting: %+v %v %v", tc.desc, p, known, err)
		}
		if _, known, _ := tr.Status(memberCtx(), "01JB2Z6V9K3M4N5P6Q7R8S9XZZ"); known {
			t.Errorf("%s: Status knew another id", tc.desc)
		}
		// Another link (another toolRuns) knows nothing of it.
		if _, known, _ := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{}).Status(memberCtx(), testRunID); known {
			t.Errorf("%s: another session read the run", tc.desc)
		}
		late := a.got[0].Late
		if late == nil {
			t.Fatalf("%s: no Late", tc.desc)
		}
		value := []byte("S3cret")
		res := &request.Result{Op: request.OpRun, Run: &request.RunValue{ItemID: testRunItem, FieldID: "pw", Value: value}}
		switch tc.late {
		case "value":
			late(testRunID, res, nil)
		case "denied":
			late(testRunID, nil, &request.Error{Code: "denied", Text: "Declined."})
		case "lapsed":
			late(testRunID, nil, &request.Error{Code: "approval_timeout", Text: "Too late."})
		case "stopped":
			late(testRunID, nil, request.ErrStopped)
			tr.Close()
		case "closed-then-value":
			late(testRunID, nil, request.ErrStopped)
			late(testRunID, res, nil)
		}
		got, known, err := statusWhen(t, tr, func(o *mcp.RunOutcome, err error) bool { return err != nil || o.Answer != nil })
		code, _ := codeOf(err)
		var kept []byte
		switch tc.late {
		case "value":
			if !known || err != nil || got.Answer == nil || string(got.Answer.Stdout) != "ok" {
				t.Fatalf("%s: Status: %+v %v %v", tc.desc, got, known, err)
			}
			// Status gives a copy: writing to it leaves the kept answer.
			clear(got.Answer.Stdout)
			if again, _, _ := tr.Status(memberCtx(), testRunID); again == nil || again.Answer == nil || string(again.Answer.Stdout) != "ok" {
				t.Errorf("%s: Status after its answer was written to: %+v", tc.desc, again)
			}
			kept = keptOut(tr, testRunID)
			if !slices.Equal(f.seen(), []string{`reserve C:\tools\git.exe`, "arm", "launch 30s"}) || string(f.secSeen) != "S3cret" {
				t.Errorf("%s: calls %q", tc.desc, f.seen())
			}
		case "denied", "lapsed", "closed-then-value":
			want := map[string]string{"denied": "denied", "lapsed": "approval_timeout", "closed-then-value": "vault_unreachable"}[tc.late]
			if !known || code != want {
				t.Errorf("%s: Status: %+v %v %v", tc.desc, got, known, err)
			}
		case "stopped":
			if known {
				t.Errorf("%s: kept after the session ended: %+v %v", tc.desc, got, err)
			}
		}
		if tc.late != "value" && !slices.Equal(f.seen(), []string{`reserve C:\tools\git.exe`, "release"}) {
			t.Errorf("%s: calls %q", tc.desc, f.seen())
		}
		if tc.late == "value" || tc.late == "closed-then-value" {
			if strings.Trim(string(value), "\x00") != "" {
				t.Errorf("%s: the value was not zeroed", tc.desc)
			}
		}
		tr.Close()
		if _, known, _ := tr.Status(memberCtx(), testRunID); known {
			t.Errorf("%s: kept after Close", tc.desc)
		}
		if tc.late == "value" && (len(kept) == 0 || strings.Trim(string(kept), "\x00") != "") {
			t.Errorf("%s: the kept output was not zeroed at Close", tc.desc)
		}
	}
}

// TestToolRunKeptExpires: a kept answer is dropped, its output zeroed,
// keepFor after the run's end.
func TestToolRunKeptExpires(t *testing.T) {
	f := &fakeSlotOps{reserveOK: true, armOK: true, launched: runOutcome{Started: true, Exited: true, LinkRead: true, Output: []byte("ok")}}
	a := &fakeAsker{}
	a.answer = pendingAnswer(a, false)
	tr := newTestToolRuns(f, a)
	tr.keepFor = 50 * time.Millisecond
	emptied := make(chan struct{}, 2)
	tr.SetOnEmpty(func() { emptied <- struct{}{} })
	if _, err := tr.Run(memberCtx(), call("env", "TOKEN")); err != nil {
		t.Fatal(err)
	}
	if n := tr.Kept(); n != 1 {
		t.Fatalf("kept %d while waiting, want 1", n)
	}
	a.got[0].Late(testRunID, &request.Result{Op: request.OpRun, Run: &request.RunValue{Value: []byte("S3cret")}}, nil)
	got, _, _ := statusWhen(t, tr, func(o *mcp.RunOutcome, err error) bool { return err != nil || o.Answer != nil })
	if got == nil || got.Answer == nil {
		t.Fatalf("Status: %+v", got)
	}
	out := keptOut(tr, testRunID)
	if string(out) != "ok" {
		t.Fatalf("kept: %q", out)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, known, _ := tr.Status(memberCtx(), testRunID); !known {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not dropped")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if strings.Trim(string(out), "\x00") != "" {
		t.Errorf("the output was not zeroed: %q", out)
	}
	// The host is told once that nothing is kept any more.
	select {
	case <-emptied:
	case <-time.After(5 * time.Second):
		t.Fatal("onEmpty was not called")
	}
	if n := tr.Kept(); n != 0 {
		t.Errorf("kept %d after the expiry", n)
	}
	select {
	case <-emptied:
		t.Error("onEmpty was called twice")
	case <-time.After(100 * time.Millisecond):
	}
}

// TestToolRunKeptForItsCaller: a kept run is read only by the caller
// whose call asked, its token user compared exactly: not by another
// user, not by a caller with no user, not by one whose SID differs only
// in case or by a suffix or prefix. To them the run is not known (the
// request client is asked instead).
func TestToolRunKeptForItsCaller(t *testing.T) {
	f := &fakeSlotOps{reserveOK: true, armOK: true, launched: runOutcome{Started: true, Exited: true, LinkRead: true, Output: []byte("ok")}}
	a := &fakeAsker{}
	a.answer = pendingAnswer(a, false)
	tr := newTestToolRuns(f, a)
	if _, err := tr.Run(memberCtx(), call("env", "TOKEN")); err != nil {
		t.Fatal(err)
	}
	a.got[0].Late(testRunID, &request.Result{Op: request.OpRun, Run: &request.RunValue{Value: []byte("S3cret")}}, nil)
	got, known, err := statusWhen(t, tr, func(o *mcp.RunOutcome, err error) bool { return err != nil || o.Answer != nil })
	if !known || err != nil || got == nil || got.Answer == nil || string(got.Answer.Stdout) != "ok" {
		t.Fatalf("the caller that asked: %+v %v %v", got, known, err)
	}
	for _, other := range []string{
		"S-1-5-21-1000000001-1000000002-1000000003-1002", // another user
		"", // none
		"s-1-5-21-1000000001-1000000002-1000000003-1001",  // case
		"S-1-5-21-1000000001-1000000002-1000000003-10010", // suffix
		"S-1-5-21-1000000001-1000000002-1000000003-100",   // prefix
	} {
		ctx := context.Background()
		if other != "" {
			ctx = withCaller(ctx, other)
		}
		if o, known, err := tr.Status(ctx, testRunID); known || o != nil || err != nil {
			t.Errorf("caller %q read the run: %+v %v %v", other, o, known, err)
		}
	}
	// A run asked with no caller known is read by no one, not even a
	// caller with none.
	a2 := &fakeAsker{}
	a2.answer = pendingAnswer(a2, false)
	tr2 := newTestToolRuns(f, a2)
	if _, err := tr2.Run(context.Background(), call("env", "TOKEN")); err != nil {
		t.Fatal(err)
	}
	if tr2.Kept() != 1 {
		t.Fatal("the run was not kept")
	}
	if _, known, _ := tr2.Status(context.Background(), testRunID); known {
		t.Error("a caller with no user read a run asked with none")
	}
	tr2.Close()
}

// waitCalls waits until f's calls are want.
func waitCalls(t *testing.T, f *fakeSlotOps, want []string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !slices.Equal(f.seen(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("calls %q, want %q", f.seen(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestToolRunSessionEnds: once the session has ended (Close), a run
// still waiting is given back and never armed: a value that comes after
// Close, or as Close runs (between the late answer and its claim), is
// zeroed and starts nothing; a run whose call is answered pending after
// Close is given back at once and answered stopped.
func TestToolRunSessionEnds(t *testing.T) {
	for _, how := range []string{"value after Close", "value at Close", "pending after Close"} {
		f := &fakeSlotOps{reserveOK: true, armOK: true, launched: runOutcome{Started: true, Exited: true}}
		a := &fakeAsker{}
		a.answer = pendingAnswer(a, false)
		tr := newTestToolRuns(f, a)
		if how == "pending after Close" {
			tr.Close()
		}
		_, err := tr.Run(memberCtx(), call("env", "TOKEN"))
		switch {
		case how == "pending after Close" && !errors.Is(err, request.ErrStopped):
			// Nothing is kept to start it: stopped, never pending.
			t.Fatalf("%s: Run: %v, want stopped", how, err)
		case how != "pending after Close" && err != nil:
			t.Fatalf("%s: Run: %v", how, err)
		}
		value := []byte("S3cret")
		res := &request.Result{Op: request.OpRun, Run: &request.RunValue{ItemID: testRunItem, FieldID: "pw", Value: value}}
		switch how {
		case "value after Close":
			tr.Close()
			a.got[0].Late(testRunID, res, nil)
		case "value at Close":
			tr.beforeClaim = tr.Close
			a.got[0].Late(testRunID, res, nil)
		}
		waitCalls(t, f, []string{`reserve C:\tools\git.exe`, "release"})
		if how != "pending after Close" && strings.Trim(string(value), "\x00") != "" {
			t.Errorf("%s: the value was not zeroed", how)
		}
		if _, known, _ := tr.Status(memberCtx(), testRunID); known {
			t.Errorf("%s: kept after Close", how)
		}
		time.Sleep(50 * time.Millisecond)
		if got := f.seen(); len(got) != 2 {
			t.Errorf("%s: calls after the release %q", how, got)
		}
	}
	// A run not kept yet (its late answer came before keep) is not
	// given back by Close: it is given back, and starts nothing, when
	// its value comes after Close, or as Close runs.
	for _, how := range []string{"after Close", "at Close"} {
		f := &fakeSlotOps{reserveOK: true, armOK: true}
		tr := newTestToolRuns(f, &fakeAsker{})
		ref := &referred{t: tr, way: runstart.WayEnv, name: "TOKEN", timeout: time.Second}
		value := []byte("S3cret")
		res := &request.Result{Op: request.OpRun, Run: &request.RunValue{Value: value}}
		if how == "after Close" {
			tr.Close()
			ref.late(testRunID, res, nil)
		} else {
			tr.beforeClaim = tr.Close
			if a, err := ref.start(memberCtx(), res); a != nil || err != request.ErrStopped {
				t.Errorf("not kept, %s: %+v %v", how, a, err)
			}
		}
		waitCalls(t, f, []string{"release"})
		if strings.Trim(string(value), "\x00") != "" {
			t.Errorf("not kept, %s: the value was not zeroed", how)
		}
	}
}

// TestToolRunPanicContained: a panic in armRun or launch, in the call or
// in a late run's background start, is answered TextRunInterrupted and
// the service goes on; the slot is left taken (not given back), since
// what the run left is not known.
func TestToolRunPanicContained(t *testing.T) {
	for _, late := range []bool{false, true} {
		for _, at := range []string{"arm", "launch", "launched"} {
			desc := at + map[bool]string{false: " in the call", true: " in a late run"}[late]
			f := &fakeSlotOps{reserveOK: true, armOK: true, panicIn: at, launched: runOutcome{Started: true}}
			a := &fakeAsker{}
			a.answer = valueAnswer(a, "S3cret")
			if late {
				a.answer = pendingAnswer(a, false)
			}
			tr := newTestToolRuns(f, a)
			o, err := tr.Run(memberCtx(), call("env", "TOKEN"))
			if late {
				if err != nil || o == nil || o.Pending == nil {
					t.Fatalf("%s: Run: %+v %v", desc, o, err)
				}
				a.got[0].Late(testRunID, &request.Result{Op: request.OpRun, Run: &request.RunValue{Value: []byte("S3cret")}}, nil)
				o, _, err = statusWhen(t, tr, func(o *mcp.RunOutcome, err error) bool { return err != nil || o.Answer != nil })
			}
			if code, text := codeOf(err); o != nil || code != "run_failed" || text != TextRunInterrupted {
				t.Errorf("%s: %+v %v", desc, o, err)
			}
			if slices.Contains(f.seen(), "release") {
				t.Errorf("%s: the slot was given back: %q", desc, f.seen())
			}
			tr.Close()
		}
	}
}

// TestToolRunStartingThenRunning: a late run is reported as being
// started until launch confirms its start, and as running only then.
func TestToolRunStartingThenRunning(t *testing.T) {
	f := &fakeSlotOps{reserveOK: true, armOK: true, gate: make(chan struct{}),
		launched: runOutcome{Started: true, Exited: true, LinkRead: true, Output: []byte("ok")}}
	a := &fakeAsker{}
	a.answer = pendingAnswer(a, false)
	tr := newTestToolRuns(f, a)
	defer tr.Close()
	if _, err := tr.Run(memberCtx(), call("env", "TOKEN")); err != nil {
		t.Fatal(err)
	}
	a.got[0].Late(testRunID, &request.Result{Op: request.OpRun, Run: &request.RunValue{Value: []byte("S3cret")}}, nil)
	waitCalls(t, f, []string{`reserve C:\tools\git.exe`, "arm", "launch 30s"})
	if o, _, err := tr.Status(memberCtx(), testRunID); err != nil || o.Pending == nil || o.Pending.Text != request.TextRunStarting {
		t.Errorf("before the start is confirmed: %+v %v", o, err)
	}
	f.gate <- struct{}{}
	o, _, err := statusWhen(t, tr, func(o *mcp.RunOutcome, err error) bool {
		return err != nil || o.Answer != nil || o.Pending.Text != request.TextRunStarting
	})
	if err != nil || o.Pending == nil || o.Pending.Text != request.TextRunRunning {
		t.Errorf("once started: %+v %v", o, err)
	}
	f.gate <- struct{}{}
	if o, _, err := statusWhen(t, tr, func(o *mcp.RunOutcome, err error) bool { return err != nil || o.Answer != nil }); err != nil || o.Answer == nil {
		t.Errorf("at its end: %+v %v", o, err)
	}
}

// TestToolRunKeepAfterClose: a run whose answer came before keep, kept
// once the session has ended, is not kept: its answer is zeroed.
func TestToolRunKeepAfterClose(t *testing.T) {
	f := &fakeSlotOps{}
	tr := newTestToolRuns(f, &fakeAsker{})
	out := []byte("ok")
	ref := &referred{t: tr, ended: true, done: true, answer: &mcp.RunOutcome{Answer: &mcp.RunAnswer{Stdout: out}}}
	tr.Close()
	tr.keep(testRunID, ref, false)
	if _, known, _ := tr.Status(memberCtx(), testRunID); known {
		t.Error("kept after Close")
	}
	if strings.Trim(string(out), "\x00") != "" || ref.answer != nil {
		t.Errorf("the answer was not zeroed: %q", out)
	}
	if got := f.seen(); len(got) != 0 {
		t.Errorf("calls %q (it was given back already)", got)
	}
}

// testMemberSID is the token user the tests' calls come from.
const testMemberSID = "S-1-5-21-1000000001-1000000002-1000000003-1001"

// memberCtx is a context of a call from testMemberSID's stub.
func memberCtx() context.Context { return withCaller(context.Background(), testMemberSID) }

// TestToolRunOutlivesItsCall: a run whose value came within its call runs
// under the member's run context, not the call's: when the call ends
// while the run goes on, the call answers pending (running) under the
// run's request id, and the run stays kept for its caller while it runs.
// That answer reaches no one (the MCP server answers no ended call), so
// at its end the run's answer is dropped.
func TestToolRunOutlivesItsCall(t *testing.T) {
	gate := make(chan struct{})
	f := &fakeSlotOps{reserveOK: true, armOK: true, gate: gate,
		launched: runOutcome{Started: true, Exited: true, LinkRead: true, Output: []byte("ok")}}
	a := &fakeAsker{}
	a.answer = valueAnswer(a, "S3cret")
	tr := newTestToolRuns(f, a)
	ctx, cancel := context.WithCancel(memberCtx())
	type ret struct {
		o   *mcp.RunOutcome
		err error
	}
	got := make(chan ret, 1)
	go func() {
		o, err := tr.Run(ctx, call("env", "TOKEN"))
		got <- ret{o, err}
	}()
	gate <- struct{}{} // the start is confirmed
	waitCalls(t, f, []string{`reserve C:\tools\git.exe`, "arm", "launch 30s"})
	cancel()
	var r ret
	select {
	case r = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the call did not end with its context")
	}
	if r.err != nil || r.o == nil || r.o.Pending == nil || r.o.Pending.RequestID != testRunID {
		t.Fatalf("the call's answer: %+v %v", r.o, r.err)
	}
	f.mu.Lock()
	lctx := f.launchCtx
	f.mu.Unlock()
	if lctx == nil || lctx.Err() != nil {
		t.Fatal("the run's context ended with its call")
	}
	if tr.Kept() != 1 {
		t.Fatalf("kept %d, want 1", tr.Kept())
	}
	if o, known, err := tr.Status(memberCtx(), testRunID); !known || err != nil || o == nil || o.Pending == nil {
		t.Fatalf("Status while it runs: %+v %v %v", o, known, err)
	}
	if _, known, _ := tr.Status(withCaller(context.Background(), "S-1-5-21-1000000001-1000000002-1000000003-1002"), testRunID); known {
		t.Error("another caller read the run")
	}
	emptied := make(chan struct{}, 1)
	tr.SetOnEmpty(func() { emptied <- struct{}{} })
	gate <- struct{}{} // the run ends
	// Its call ended unanswered, so no one knows its id: its answer is
	// dropped at its end, not kept for leash.check_status.
	select {
	case <-emptied:
	case <-time.After(5 * time.Second):
		t.Fatal("the run's answer was kept after its end")
	}
	if n := tr.Kept(); n != 0 {
		t.Fatalf("kept %d after the end of a run no one can ask for", n)
	}
	if _, known, _ := tr.Status(memberCtx(), testRunID); known {
		t.Error("the run is still kept")
	}
}

// TestToolRunAnsweredInItsCall: a run that ends within its call is
// answered there and not kept: its answer is the call's, intact.
func TestToolRunAnsweredInItsCall(t *testing.T) {
	f := &fakeSlotOps{reserveOK: true, armOK: true,
		launched: runOutcome{Started: true, Exited: true, LinkRead: true, Output: []byte("ok")}}
	a := &fakeAsker{}
	a.answer = valueAnswer(a, "S3cret")
	tr := newTestToolRuns(f, a)
	o, err := tr.Run(memberCtx(), call("env", "TOKEN"))
	if err != nil || o == nil || o.Answer == nil || string(o.Answer.Stdout) != "ok" {
		t.Fatalf("Run: %+v %v", o, err)
	}
	if n := tr.Kept(); n != 0 {
		t.Errorf("kept %d after an answer given in its call", n)
	}
	if _, known, _ := tr.Status(memberCtx(), testRunID); known {
		t.Error("the run is still kept")
	}
}

// keptDone is a run kept under testRunID whose answer has come, as
// finish leaves it (expiry set), with its output buffers.
func keptDone(t *testing.T, tr *toolRuns) (*referred, []byte) {
	t.Helper()
	out := []byte("secret-free output")
	r := &referred{t: tr, caller: testMemberSID, starting: true, finished: make(chan struct{})}
	if !tr.keep(testRunID, r, false) {
		t.Fatal("not kept")
	}
	r.finish(&mcp.RunOutcome{Answer: &mcp.RunAnswer{Exited: true, Stdout: out}}, nil)
	return r, out
}

// TestToolRunCallAnswerRule: one rule answers a call whose run startKept
// started, whichever end came first. A run that has ended is answered,
// the call's copy intact, and its kept copy dropped and zeroed, its
// expiry stopped, onEmpty told. A run still going is answered pending
// and stays kept; its answer is dropped at its end, as no one learns
// its id.
func TestToolRunCallAnswerRule(t *testing.T) {
	t.Run("ended", func(t *testing.T) {
		tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
		emptied := 0
		tr.SetOnEmpty(func() { emptied++ })
		r, out := keptDone(t, tr)
		o, err := tr.callAnswer(testRunID, r)
		if err != nil || o == nil || o.Answer == nil || string(o.Answer.Stdout) != "secret-free output" {
			t.Fatalf("the call's answer: %+v %v", o, err)
		}
		if tr.Kept() != 0 || emptied != 1 {
			t.Fatalf("kept %d, onEmpty %d", tr.Kept(), emptied)
		}
		if !slices.Equal(out, make([]byte, len(out))) {
			t.Errorf("the kept output was not zeroed: %q", out)
		}
		r.mu.Lock()
		expiry, answer := r.expiry, r.answer
		r.mu.Unlock()
		if answer != nil {
			t.Error("the kept answer stays")
		}
		if expiry == nil || expiry.Stop() {
			t.Error("the expiry was not stopped")
		}
	})
	t.Run("running", func(t *testing.T) {
		tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
		emptied := 0
		tr.SetOnEmpty(func() { emptied++ })
		r := &referred{t: tr, caller: testMemberSID, starting: true, finished: make(chan struct{})}
		if !tr.keep(testRunID, r, false) {
			t.Fatal("not kept")
		}
		o, err := tr.callAnswer(testRunID, r)
		if err != nil || o == nil || o.Pending == nil || o.Pending.RequestID != testRunID {
			t.Fatalf("the call's answer: %+v %v", o, err)
		}
		if tr.Kept() != 1 || emptied != 0 {
			t.Fatalf("kept %d, onEmpty %d while it runs", tr.Kept(), emptied)
		}
		out := []byte("output")
		r.finish(&mcp.RunOutcome{Answer: &mcp.RunAnswer{Exited: true, Stdout: out}}, nil)
		if tr.Kept() != 0 || emptied != 1 {
			t.Fatalf("kept %d, onEmpty %d after its end", tr.Kept(), emptied)
		}
		if !slices.Equal(out, make([]byte, len(out))) {
			t.Errorf("the answer of a run no one can ask for was not zeroed: %q", out)
		}
		r.mu.Lock()
		expiry := r.expiry
		r.mu.Unlock()
		if expiry != nil {
			t.Error("an expiry was set for a dropped run")
		}
	})
}

// TestToolRunExpiryAfterDrop: an expiry set after the run was dropped
// (its end racing its call's) is stopped at once.
func TestToolRunExpiryAfterDrop(t *testing.T) {
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	r := &referred{t: tr, caller: testMemberSID}
	tr.keep(testRunID, r, false)
	tr.drop(testRunID, r)
	if !tr.expireLater(r) {
		t.Fatal("expireLater refused on an open link")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.expiry != nil {
		t.Error("an expiry was kept for a dropped run")
	}
}

// TestToolRunKeepRefusedWipesValue: a value that came within its call on
// a link that has closed starts nothing, and is zeroed.
func TestToolRunKeepRefusedWipesValue(t *testing.T) {
	f := &fakeSlotOps{reserveOK: true, armOK: true}
	a := &fakeAsker{}
	tr := newTestToolRuns(f, a)
	tr.Close()
	v := []byte("S3cret")
	res := &request.Result{Op: request.OpRun, Run: &request.RunValue{ItemID: testRunItem, FieldID: "pw", Value: v}}
	r := &referred{t: tr, caller: testMemberSID}
	if _, err := tr.startKept(memberCtx(), testRunID, r, res); !errors.Is(err, request.ErrStopped) {
		t.Fatalf("startKept on a closed link: %v", err)
	}
	if !slices.Equal(v, make([]byte, len(v))) {
		t.Errorf("the value was not zeroed: %q", v)
	}
	if slices.Contains(f.seen(), "arm") {
		t.Error("a run was armed")
	}
}

// TestToolRunMemberAbortEndsRun: a run in flight is launched under the
// member's run context; when that ends (the member found to be an
// administrator), launch is told, and the run ends, stopped, with its
// output not shown. Its call's end alone does not end it
// (TestToolRunOutlivesItsCall).
func TestToolRunMemberAbortEndsRun(t *testing.T) {
	bg, abort := context.WithCancel(context.Background())
	defer abort()
	gate := make(chan struct{})
	f := &fakeSlotOps{reserveOK: true, armOK: true, gate: gate,
		launched: runOutcome{Started: true, Exited: true, LinkRead: true, Output: []byte("ok")}}
	a := &fakeAsker{}
	a.answer = valueAnswer(a, "S3cret")
	tr := newTestToolRuns(f, a)
	tr.bg = bg
	// The service's own log: what reaches the system log.
	sink := &recordSink{}
	tr.log = slog.New(&eventLogHandler{sink: sink, name: "work"})
	got := make(chan *mcp.RunOutcome, 1)
	go func() {
		o, _ := tr.Run(memberCtx(), call("env", "TOKEN"))
		got <- o
	}()
	gate <- struct{}{} // the start is confirmed
	waitCalls(t, f, []string{`reserve C:\tools\git.exe`, "arm", "launch 30s"})
	f.mu.Lock()
	lctx := f.launchCtx
	f.mu.Unlock()
	if lctx.Err() != nil {
		t.Fatal("the run's context ended early")
	}
	abort()
	if lctx.Err() == nil {
		t.Fatal("the member's abort did not reach the run")
	}
	f.mu.Lock()
	f.launched = runOutcome{Slot: 1, Started: true, Stopped: true, OwnStop: true, Processes: 2, EndConfirmed: true, LinkRead: true, Output: []byte("ok")}
	f.mu.Unlock()
	gate <- struct{}{} // launch returns, as it does once its context ends
	select {
	case o := <-got:
		if o != nil {
			t.Fatalf("a stopped run answered %+v", o)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the call did not end")
	}
	// The run's end is logged once, with its request id, the job's
	// processes when the end began and whether the end was confirmed;
	// never the value.
	line := strings.Join(sink.lines, "\n")
	want := "W pairing work: " + msgRunEndedAdmin + " request_id=" + testRunID + " slot=1 processes=2"
	if strings.Count(line, want) != 1 || strings.Count(line, "administrator") != 1 || strings.Contains(line, "S3cret") {
		t.Errorf("log: %q", line)
	}
}

// lockedBuffer is a log sink read while a run's goroutine may write.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A run whose value came with no request id runs under its call's
// context: its stop is the call's end, never logged as the member found
// an administrator.
func TestToolRunNoIDNotLoggedAsAdmin(t *testing.T) {
	f := &fakeSlotOps{reserveOK: true, armOK: true,
		launched: runOutcome{Slot: 1, Started: true, Stopped: true, OwnStop: true, Processes: 1, EndConfirmed: true, LinkRead: true}}
	a := &fakeAsker{}
	a.answer = func(context.Context) (*request.Outcome, error) {
		a.value = []byte("S3cret")
		return &request.Outcome{Result: &request.Result{Op: request.OpRun,
			Run: &request.RunValue{ItemID: testRunItem, FieldID: "pw", Value: a.value}}}, nil
	}
	tr := newTestToolRuns(f, a)
	// The member's run context is another context than the call's.
	bg, cancel := context.WithCancel(context.Background())
	defer cancel()
	tr.bg = bg
	var logged bytes.Buffer
	tr.log = slog.New(slog.NewTextHandler(&logged, nil))
	if o, _ := tr.Run(memberCtx(), call("env", "TOKEN")); o != nil {
		t.Fatalf("a stopped run answered %+v", o)
	}
	if strings.Contains(logged.String(), "administrator") {
		t.Errorf("log: %q", logged.String())
	}
}

// A late answer that comes before Run has kept the run under its id
// still logs the id: Late gives it.
func TestToolRunLateBeforeKeepLogsID(t *testing.T) {
	f := &fakeSlotOps{reserveOK: true, armOK: true,
		launched: runOutcome{Slot: 2, Started: true, Stopped: true, OwnStop: true, Processes: 1, EndConfirmed: false, LinkRead: true}}
	a := &fakeAsker{}
	var logged lockedBuffer
	const want = `msg="a run's end could not be confirmed: the member is an administrator" request_id=` + testRunID +
		" slot=2 processes=1"
	a.answer = func(context.Context) (*request.Outcome, error) {
		// The vault's approval and value come before Run returns pending,
		// and the run is stopped and logged before Run keeps it.
		a.got[0].Late(testRunID, &request.Result{Op: request.OpRun,
			Run: &request.RunValue{ItemID: testRunItem, FieldID: "pw", Value: []byte("S3cret")}}, nil)
		for end := time.Now().Add(5 * time.Second); !strings.Contains(logged.String(), "administrator"); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				break
			}
		}
		return &request.Outcome{Pending: true, RequestID: testRunID, Waiting: true, Text: "t"}, nil
	}
	tr := newTestToolRuns(f, a)
	tr.log = slog.New(slog.NewTextHandler(&logged, nil))
	if _, err := tr.Run(memberCtx(), call("env", "TOKEN")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), want) {
		t.Fatalf("log: %q", logged.String())
	}
}

// A run stopped by the service's stop, not the member's abort, logs no
// administrator line.
func TestToolRunServiceStopNotLoggedAsAdmin(t *testing.T) {
	f := &fakeSlotOps{reserveOK: true, armOK: true,
		launched: runOutcome{Slot: 1, Started: true, Stopped: true, Processes: 2, EndConfirmed: true, LinkRead: true}}
	a := &fakeAsker{}
	a.answer = valueAnswer(a, "S3cret")
	tr := newTestToolRuns(f, a)
	var logged bytes.Buffer
	tr.log = slog.New(slog.NewTextHandler(&logged, nil))
	if o, _ := tr.Run(memberCtx(), call("env", "TOKEN")); o != nil {
		t.Fatalf("a stopped run answered %+v", o)
	}
	if strings.Contains(logged.String(), "administrator") {
		t.Errorf("log: %q", logged.String())
	}
}

// A refusal after the start is answered by Done's copy of its Pending
// (runOutcome.RefusalSettled), not by the refusal's own field, which the
// slots' Tidy may clear meanwhile: a cleanup pending at Done says the
// safe-start text even if it has finished since, and one finished at
// Done says the step's own text. An outcome without Done's word (a zero
// EndResult, as Done's early returns give) counts as pending.
func TestToolRunAnswerUsesDonesPending(t *testing.T) {
	for _, c := range []struct {
		name                  string
		pendingNow, pendingAt bool
		want                  string
	}{
		{"pending at Done, finished since", false, true, fmt.Sprintf(launcher.TextStartedSafely, runstart.ClassResume)},
		{"finished at Done", true, false, runstart.TextStopped},
	} {
		t.Run(c.name, func(t *testing.T) {
			re := &runstart.Error{Step: runstart.StepCwdAfterResume, Started: true, Pending: c.pendingNow, Err: errors.New("refused")}
			f := &fakeSlotOps{reserveOK: true, armOK: true,
				launched: runOutcome{Slot: 1, Started: true, Err: re, RefusalSettled: !c.pendingAt, EndConfirmed: true, LinkRead: true}}
			a := &fakeAsker{}
			a.answer = valueAnswer(a, "S3cret")
			_, err := newTestToolRuns(f, a).Run(memberCtx(), call("env", "TOKEN"))
			if code, text := codeOf(err); code != runs.CodeRunFailed || text != c.want {
				t.Fatalf("answer %q %q (%v)", code, text, err)
			}
		})
	}
}

// A run the member's abort stops writes its line only once the member's
// link is closed (bgClosed): before, nothing is logged.
func TestToolRunAdminLineAfterLinkClosed(t *testing.T) {
	f := &fakeSlotOps{reserveOK: true, armOK: true,
		launched: runOutcome{Slot: 1, Started: true, Stopped: true, OwnStop: true, Processes: 2, EndConfirmed: true, LinkRead: true}}
	a := &fakeAsker{}
	a.answer = valueAnswer(a, "S3cret")
	tr := newTestToolRuns(f, a)
	bg, cancel := context.WithCancel(context.Background())
	defer cancel()
	closed := make(chan struct{})
	tr.bg, tr.bgClosed = bg, closed
	var logged lockedBuffer
	tr.log = slog.New(&eventLogHandler{sink: &lockedSink{w: &logged}, name: "work"})
	wiped := make(chan struct{})
	tr.afterWipe = func() { close(wiped) }
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = tr.Run(memberCtx(), call("env", "TOKEN"))
	}()
	select {
	case <-wiped:
	case <-done:
		t.Fatal("the run returned before its line waited for the link's close")
	case <-time.After(10 * time.Second):
		t.Fatal("the value was never wiped")
	}
	if strings.Contains(logged.String(), "administrator") {
		t.Fatalf("logged before the link closed: %q", logged.String())
	}
	// The value is wiped before the wait, not after it.
	if len(a.value) == 0 || strings.Trim(string(a.value), string(rune(0))) != "" {
		t.Fatalf("the value is kept while the line waits: %d bytes", len(a.value))
	}
	close(closed)
	<-done
	want := "W pairing work: " + msgRunEndedAdmin + " request_id=" + testRunID + " slot=1 processes=2"
	if strings.Count(logged.String(), want) != 1 {
		t.Fatalf("log: %q", logged.String())
	}
}

// lockedSink is an eventSink over a lockedBuffer, one line per event.
type lockedSink struct{ w *lockedBuffer }

func (l *lockedSink) line(k, m string) error {
	_, err := l.w.Write([]byte(k + " " + m + "\n"))
	return err
}
func (l *lockedSink) Info(_ uint32, m string) error    { return l.line("I", m) }
func (l *lockedSink) Warning(_ uint32, m string) error { return l.line("W", m) }
func (l *lockedSink) Error(_ uint32, m string) error   { return l.line("E", m) }

// TestMemberRunCtx: the member's run context ends with abortMemberRuns,
// and runs asked for after get a new one; the service's run context
// stays. A link's runs are started under it (newToolRuns).
func TestMemberRunCtx(t *testing.T) {
	ss := &serviceSlots{}
	ss.runCtx, ss.runCancel = context.WithCancel(context.Background())
	defer ss.runCancel()
	first := ss.memberRunCtx()
	if ss.memberRunCtx() != first {
		t.Fatal("a second context before any abort")
	}
	tr := newToolRuns(ss, toolHolder{}, &fakeAsker{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if tr.bg != first {
		t.Fatal("a link's runs are not under the member's run context")
	}
	linkClosed := ss.abortMemberRuns()
	if first.Err() == nil {
		t.Fatal("the abort did not end the member's runs")
	}
	if ss.runCtx.Err() != nil {
		t.Fatal("the abort ended the service's run context")
	}
	// The runs' lines wait for the link's close, not the abort.
	select {
	case <-tr.bgClosed:
		t.Fatal("the link was taken for closed at the abort")
	default:
	}
	next, nextClosed := ss.memberRun()
	if next == first || next.Err() != nil || nextClosed == tr.bgClosed {
		t.Fatal("no new context after the abort")
	}
	linkClosed()
	linkClosed()
	select {
	case <-tr.bgClosed:
	default:
		t.Fatal("the link's close was not passed on")
	}
	select {
	case <-nextClosed:
		t.Fatal("the next runs' link was taken for closed")
	default:
	}
	ss.runCancel()
	if next.Err() == nil {
		t.Fatal("the member's context outlived the service's stop")
	}
}

// A referred run on a link that closed while the vault was asked answers
// stopped, never pending: nothing is kept to start it, and its slot is
// given back.
func TestToolRunKeepOnClosedLink(t *testing.T) {
	f := &fakeSlotOps{reserveOK: true, armOK: true}
	a := &fakeAsker{}
	tr := newTestToolRuns(f, a)
	a.answer = func(context.Context) (*request.Outcome, error) {
		tr.Close()
		return &request.Outcome{Pending: true, RequestID: testRunID, Waiting: true, Text: "t"}, nil
	}
	o, err := tr.Run(memberCtx(), call("env", "TOKEN"))
	if !errors.Is(err, request.ErrStopped) || o != nil {
		t.Fatalf("%+v %v; want stopped", o, err)
	}
	if tr.Kept() != 0 || !slices.Contains(f.calls, "release") {
		t.Fatalf("kept %d, calls %v", tr.Kept(), f.calls)
	}
}
