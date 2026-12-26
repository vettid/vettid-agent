//go:build windows

package main

// A whole push and fetch through the service's transfer (transferWith),
// its keeper and its starter's lease, with the real git in place of
// runstart's start: each command is run by the stand-in as the test's
// own user, with the command's arguments, environment and folder, and
// the secret only through WayEnv, as runstart passes it. The server is a
// local smart-HTTP server over TLS (git-http-backend). The stand-in, and
// only it, turns http.sslVerify off for the test's own certificate.

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// realGit runs each command's run with the real git.
type realGit struct {
	git   string
	mu    sync.Mutex
	exits map[*runstart.Run]uint32
	// cmds are the commands run, by their git arguments; secret says
	// which had the secret (WayEnv).
	cmds   [][]string
	secret []bool
	// limits are the commands' time limits (Spec.Limit).
	limits []time.Duration
	// fail, if set, decides a command's exit (non-zero: not run).
	fail func(args []string) (uint32, bool)
	// endErr is what each command's end in the lease answers.
	endErr func(args []string) error
	ends   []error
}

func useRealGit(t *testing.T) *realGit {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on PATH")
	}
	rg := &realGit{git: git, exits: map[*runstart.Run]uint32{}}
	origWait, origEnd := runWait, leaseEndOne
	t.Cleanup(func() { runWait, leaseEndOne = origWait, origEnd })
	last := map[*runstart.Run][]string{}
	startProgram = func(spec runstart.Spec) (*runstart.Run, error) {
		clear(spec.Password)
		spec.AfterLogon(0, nil)
		args, err := windows.DecomposeCommandLine(spec.CmdLine)
		if err != nil {
			return nil, err
		}
		args = slices.Clone(args[1:])
		rg.mu.Lock()
		rg.cmds = append(rg.cmds, slices.Clone(args))
		rg.secret = append(rg.secret, spec.Way == runstart.WayEnv && len(spec.Value) > 0)
		rg.limits = append(rg.limits, spec.Limit)
		fail := rg.fail
		rg.mu.Unlock()
		for i, a := range args {
			if a == "http.sslVerify=true" {
				args[i] = "http.sslVerify=false" // the test's own certificate
			}
		}
		env := slices.Clone(spec.Env)
		if spec.Way == runstart.WayEnv {
			env = append(env, spec.SecretName+"="+string(spec.Value))
		}
		var so, se bytes.Buffer
		exit := uint32(0)
		if code, ok := func() (uint32, bool) {
			if fail != nil {
				return fail(args)
			}
			return 0, false
		}(); ok {
			exit = code
		} else {
			cmd := exec.Command(rg.git, args...)
			cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, spec.Cwd, &so, &se
			if spec.Way == runstart.WayStdin {
				cmd.Stdin = bytes.NewReader(spec.Value)
			}
			if err := cmd.Run(); err != nil {
				ee, ok := err.(*exec.ExitError)
				if !ok {
					return nil, err
				}
				exit = uint32(ee.ExitCode())
			}
			// What a run writes is its runner's: an elevated test
			// process's files are owned by Administrators, so the
			// bundle it made is given to the run's runner SID.
			if out := bundleOut(args); out != "" && exit == 0 {
				if err := ownBy(out, spec.RunnerSID); err != nil {
					return nil, err
				}
			}
		}
		pipe := func(b []byte) *os.File {
			r, w, _ := os.Pipe()
			go func() { _, _ = w.Write(b); w.Close() }()
			return r
		}
		r := &runstart.Run{Stdout: pipe(so.Bytes()), Stderr: pipe(se.Bytes()), Deadline: time.Now().Add(spec.Limit)}
		rg.mu.Lock()
		rg.exits[r] = exit
		last[r] = args
		rg.mu.Unlock()
		return r, nil
	}
	runWait = func(r *runstart.Run) func(time.Duration) (uint32, error) {
		return func(time.Duration) (uint32, error) {
			rg.mu.Lock()
			defer rg.mu.Unlock()
			return rg.exits[r], nil
		}
	}
	leaseEndOne = func(l *runslots.Lease, r *runstart.Run, startErr, _ error) (runstart.EndResult, error) {
		rg.mu.Lock()
		defer rg.mu.Unlock()
		var err error
		if rg.endErr != nil && r != nil {
			err = rg.endErr(last[r])
		}
		if err == nil {
			standInEnded(l)
		}
		rg.ends = append(rg.ends, err)
		return runstart.EndResult{JobEmpty: err == nil, JobEnded: err == nil}, err
	}
	return rg
}

// bundleOut is the file a "bundle create" command writes, if args are
// one.
func bundleOut(args []string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-c" {
			i++
			continue
		}
		if args[i] != "bundle" || args[i+1] != "create" {
			continue
		}
		for _, a := range args[i+2:] {
			if !strings.HasPrefix(a, "-") {
				return a
			}
		}
	}
	return ""
}

// ownBy makes sid the owner of the file at path.
func ownBy(path, sid string) error {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, s, nil, nil, nil)
}

// secretCmds is the commands that had the secret, by their first
// argument after the -c settings.
func (rg *realGit) secretCmds() []string {
	rg.mu.Lock()
	defer rg.mu.Unlock()
	var out []string
	for i, c := range rg.cmds {
		if rg.secret[i] {
			out = append(out, verb(c))
		}
	}
	return out
}

func (rg *realGit) verbs() []string {
	rg.mu.Lock()
	defer rg.mu.Unlock()
	var out []string
	for _, c := range rg.cmds {
		out = append(out, verb(c))
	}
	return out
}

// verb is a git command's subcommand: its first argument that is not a
// -c setting.
func verb(args []string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == "-c" {
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			return args[i]
		}
	}
	return ""
}

// gitServer is a local smart-HTTP git server over TLS at
// https://localhost:<port>/site.git (or, plain, at
// http://127.0.0.1:<port>/site.git), logging each request's method, path
// and whether it carried an Authorization header.
type gitServer struct {
	url, repo string
	mu        sync.Mutex
	log       []string
}

func newGitServer(t *testing.T, git string) *gitServer { return newGitServerOf(t, git, true) }

func newGitServerOf(t *testing.T, git string, tls bool) *gitServer {
	t.Helper()
	exe, err := exec.Command(git, "--exec-path").Output()
	if err != nil {
		t.Fatal(err)
	}
	backend := filepath.Join(strings.TrimSpace(string(exe)), "git-http-backend.exe")
	root := t.TempDir()
	s := &gitServer{repo: filepath.Join(root, "site.git")}
	gitIn(t, git, root, "init", "-q", "--bare", "-b", "main", "site.git")
	gitIn(t, git, s.repo, "config", "http.receivepack", "true")
	h := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		auth := "no auth"
		if r.Header.Get("Authorization") != "" {
			auth = "auth"
		}
		s.log = append(s.log, r.Method+" "+r.URL.Path+" "+auth)
		s.mu.Unlock()
		h.ServeHTTP(w, r)
	})
	if !tls {
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		s.url = srv.URL + "/site.git"
		return s
	}
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	s.url = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/site.git"
	return s
}

func (s *gitServer) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.log)
}

func gitIn(t *testing.T, git, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command(git, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+filepath.Join(dir, "no-global"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// wholeFixture is the server with one commit on main, a clone of it with
// one more, and that commit's bundle uploaded to the store.
type wholeFixture struct {
	*gitToolFixture
	rg               *realGit
	srv              *gitServer
	clone, id, first string
	bundle           []byte
}

func newWhole(t *testing.T) *wholeFixture {
	t.Helper()
	x := newGitTool(t)
	rg := useRealGit(t)
	srv := newGitServer(t, rg.git)
	seed, id, first, b := seedGit(t, rg.git, srv)
	return &wholeFixture{gitToolFixture: x, rg: rg, srv: srv, clone: seed, id: id, first: first, bundle: b}
}

// seedGit gives srv's repository one commit on main, and makes a clone
// with one more and that commit's bundle.
func seedGit(t *testing.T, git string, srv *gitServer) (clone, id, first string, bundle []byte) {
	t.Helper()
	seed := t.TempDir()
	gitIn(t, git, seed, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(seed, "a.txt"), []byte("one\n"), 0o600)
	gitIn(t, git, seed, "add", "a.txt")
	gitIn(t, git, seed, "commit", "-q", "-m", "one")
	gitIn(t, git, seed, "push", "-q", srv.repo, "main")
	first = gitIn(t, git, seed, "rev-parse", "HEAD")
	os.WriteFile(filepath.Join(seed, "a.txt"), []byte("two\n"), 0o600)
	gitIn(t, git, seed, "commit", "-q", "-am", "two")
	id = gitIn(t, git, seed, "rev-parse", "HEAD")
	gitIn(t, git, seed, "bundle", "create", "-q", filepath.Join(seed, "b.bundle"), "main", "^"+first)
	b, err := os.ReadFile(filepath.Join(seed, "b.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	return seed, id, first, b
}

func (w *wholeFixture) call(op string) mcp.GitCall {
	c := mcp.GitCall{ItemID: testRunItem, FieldID: "pw", Op: op, URL: w.srv.url, Branch: "main", Seconds: 120}
	if op == "push" {
		c.ID = w.id
	}
	return c
}

func (w *wholeFixture) answer(op string) func(context.Context) (*request.Outcome, error) {
	return func(context.Context) (*request.Outcome, error) {
		w.a.value = []byte("t0ken-for-the-test")
		return &request.Outcome{RequestID: testRunID, Result: &request.Result{Op: request.OpRun, Run: &request.RunValue{
			ItemID: testRunItem, FieldID: "pw", Value: w.a.value,
			Git: &request.RunGitAnswer{Op: op, URL: w.srv.url, Branch: "main", User: "x-access-token"}}}}, nil
	}
}

// A whole push, then a whole fetch, through the service's transfer: the
// server's branch is the agent's commit; the fetch's bundle is kept in
// the store for the caller, with the tip, and may be read again; the
// secret reached exactly the commands that talk to the server, and the
// server saw it only there; the slot is freed, the value wiped and the
// bundle released after each.
func TestGitWholePushAndFetch(t *testing.T) {
	w := newWhole(t)
	w.a.answer = w.answer("push")
	c := w.call("push")
	c.BundleRef = w.upload(t, w.bundle)
	o, err := w.gits.Transfer(w.ctx, c)
	if err != nil || o == nil || o.Answer == nil || !o.Answer.OK || o.Answer.Pushed != w.id {
		t.Fatalf("push: %s %v; commands %v", gitOutcomeText(o), err, w.rg.verbs())
	}
	if got := gitIn(t, w.rg.git, w.srv.repo, "rev-parse", "main"); got != w.id {
		t.Fatalf("the server's main is %s, want the agent's %s", got, w.id)
	}
	t.Logf("push: commands %v; with the secret %v", w.rg.verbs(), w.rg.secretCmds())
	pushSecret := w.rg.secretCmds()
	if !slices.Equal(pushSecret, []string{"ls-remote", "fetch", "push"}) {
		t.Errorf("the push's commands with the secret: %v, want exactly ls-remote, fetch, push", pushSecret)
	}
	// One time limit for the whole transfer: each command gets what is
	// left of it, never more than the call's seconds, never more than
	// the command before it.
	for i, l := range w.rg.limits {
		if l <= 0 || l > time.Duration(c.Seconds)*time.Second || (i > 0 && l > w.rg.limits[i-1]) {
			t.Fatalf("the commands' limits %v: not one shrinking limit of %d s", w.rg.limits, c.Seconds)
		}
	}
	if !zeroed(w.a.value) || !w.slotsFree() || w.storeFiles(t) != 0 || w.tr.Kept() != 0 {
		t.Fatalf("after the push: value wiped %v, slots free %v, files %d, kept %d", zeroed(w.a.value), w.slotsFree(), w.storeFiles(t), w.tr.Kept())
	}

	n := len(w.rg.verbs())
	w.a.answer = w.answer("fetch")
	o, err = w.gits.Transfer(w.ctx, w.call("fetch"))
	if err != nil || o == nil || o.Answer == nil || !o.Answer.OK || o.Answer.BundleRef == "" || o.Answer.Tip != w.id {
		t.Fatalf("fetch: %s %v; commands %v", gitOutcomeText(o), err, w.rg.verbs()[n:])
	}
	all := w.rg.secretCmds()
	t.Logf("fetch: commands %v; with the secret %v", w.rg.verbs()[n:], all[len(pushSecret):])
	if got := all[len(pushSecret):]; !slices.Equal(got, []string{"ls-remote", "fetch"}) {
		t.Errorf("the fetch's commands with the secret: %v, want exactly ls-remote, fetch", got)
	}
	for _, r := range w.srv.requests() {
		if !strings.HasSuffix(r, " auth") {
			t.Errorf("a request without the header: %s", r)
		}
	}
	for range 2 {
		d, err := w.store.Send(o.Answer.BundleRef, testMemberSID)
		if err != nil {
			t.Fatalf("the fetched bundle: %v", err)
		}
		d.Close()
	}
	// The answer names the bundle: it stays kept (and the bundle with
	// it) until its expiry; the slot is free.
	if !w.slotsFree() || w.tr.Kept() != 1 || !zeroed(w.a.value) {
		t.Fatalf("after the fetch: slots free %v, kept %d, value wiped %v", w.slotsFree(), w.tr.Kept(), zeroed(w.a.value))
	}
}

// A fetch whose bundle can't be made, after the tip is known, is
// bundle_missing with the tip and its text; one whose bundle is over the
// limit, read from the checked handle, is too_large with the tip; in
// both, nothing is kept and the slot is freed.
func TestGitWholeFetchFailures(t *testing.T) {
	for _, tc := range []struct{ name, code string }{{"not made", "bundle_missing"}, {"too large", "too_large"}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWhole(t)
			gitIn(t, w.rg.git, w.clone, "push", "-q", w.srv.repo, "main")
			if tc.code == "bundle_missing" {
				w.rg.fail = func(args []string) (uint32, bool) {
					if verb(args) == "bundle" {
						return 128, true
					}
					return 0, false
				}
			} else {
				old := maxFetched
				maxFetched = 10
				t.Cleanup(func() { maxFetched = old })
			}
			w.a.answer = w.answer("fetch")
			o, err := w.gits.Transfer(w.ctx, w.call("fetch"))
			if err != nil || o == nil || o.Answer == nil || o.Answer.OK || o.Answer.Error != tc.code || o.Answer.Tip != w.id || o.Answer.BundleRef != "" {
				t.Fatalf("%s %v", gitOutcomeText(o), err)
			}
			if tc.code == "bundle_missing" && !strings.Contains(o.Answer.Reason, "nothing was changed there") {
				t.Errorf("the reason: %q", o.Answer.Reason)
			}
			if !w.slotsFree() || w.tr.Kept() != 0 || w.storeFiles(t) != 0 {
				t.Fatalf("slots free %v, kept %d, files %d", w.slotsFree(), w.tr.Kept(), w.storeFiles(t))
			}
		})
	}
}

// A push whose push command's end can't be confirmed: what the server
// did is still answered (the branch is the agent's commit), and the
// slot is not freed: its end was never confirmed.
func TestGitWholePushUnconfirmed(t *testing.T) {
	w := newWhole(t)
	w.rg.endErr = func(args []string) error {
		if verb(args) == "push" {
			return runslots.ErrEndNotConfirmed
		}
		return nil
	}
	w.a.answer = w.answer("push")
	c := w.call("push")
	c.BundleRef = w.upload(t, w.bundle)
	o, err := w.gits.Transfer(w.ctx, c)
	if err != nil || o == nil || o.Answer == nil {
		t.Fatalf("%+v %v", o, err)
	}
	server := gitIn(t, w.rg.git, w.srv.repo, "rev-parse", "main")
	if !o.Answer.OK || o.Answer.Pushed != w.id || server != w.id {
		t.Fatalf("answer %+v, server's main %s", *o.Answer, server)
	}
	if w.slotsFree() {
		t.Fatal("the slot was freed though the push's end was not confirmed")
	}
	if !zeroed(w.a.value) || w.storeFiles(t) != 0 {
		t.Fatalf("value wiped %v, files %d", zeroed(w.a.value), w.storeFiles(t))
	}
}

// gitOutcomeText prints an outcome's answer, for a failure's message.
func gitOutcomeText(o *mcp.GitOutcome) string {
	if o == nil || o.Answer == nil {
		return fmt.Sprintf("%+v", o)
	}
	return fmt.Sprintf("%+v", *o.Answer)
}
