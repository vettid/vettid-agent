package gittransfer

import (
	"context"
	"encoding/base64"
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
)

// testSecret is a dummy, not a secret.
const testSecret = "DUMMY-NOT-A-SECRET-0123456789"

// gitPath is the git these tests run, or a skip.
func gitPath(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	p, err = filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	// reftable needs git 2.45 or later.
	dir := t.TempDir()
	if out, err := exec.Command(p, "init", "-q", "--bare", "--ref-format=reftable", dir).CombinedOutput(); err != nil {
		t.Skipf("this git can't make a reftable repository: %s", out)
	}
	return p
}

// sh runs git for the tests' own setup, in dir.
func sh(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "init.defaultBranch=main", "-c", "protocol.file.allow=always"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// server is a local smart-HTTP server (git http-backend through CGI)
// serving the bare repository site.git; it logs each request's method,
// path and Authorization header.
type server struct {
	url, repo string
	mu        sync.Mutex
	log       []string
}

func newServer(t *testing.T, git string) *server {
	t.Helper()
	exe, err := exec.Command(git, "--exec-path").Output()
	if err != nil {
		t.Fatal(err)
	}
	backend := filepath.Join(strings.TrimSpace(string(exe)), "git-http-backend")
	if _, err := os.Stat(backend + ".exe"); err == nil {
		backend += ".exe"
	}
	root := t.TempDir()
	s := &server{repo: filepath.Join(root, "site.git")}
	sh(t, root, "init", "-q", "--bare", "site.git")
	sh(t, s.repo, "config", "http.receivepack", "true")
	h := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.log = append(s.log, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		s.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	s.url = srv.URL + "/site.git"
	return s
}

func (s *server) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.log)
}

// fixture is a server with one commit on main and a member's clone of it
// with one more commit, bundled as the agent would bundle it.
type fixture struct {
	git    string
	srv    *server
	clone  string
	bundle string
	id     string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{git: gitPath(t)}
	f.srv = newServer(t, f.git)
	seed := t.TempDir()
	sh(t, seed, "init", "-q")
	os.WriteFile(filepath.Join(seed, "a"), []byte("base\n"), 0o644)
	sh(t, seed, "add", "a")
	sh(t, seed, "commit", "-q", "-m", "base")
	sh(t, seed, "push", "-q", f.srv.repo, "main")
	f.clone = filepath.Join(t.TempDir(), "member")
	sh(t, filepath.Dir(f.clone), "clone", "-q", f.srv.repo, "member")
	os.WriteFile(filepath.Join(f.clone, "a"), []byte("base\nmore\n"), 0o644)
	sh(t, f.clone, "commit", "-q", "-am", "work")
	f.id = sh(t, f.clone, "rev-parse", "main")
	f.bundle = filepath.Join(t.TempDir(), "in.bundle")
	sh(t, f.clone, "bundle", "create", "-q", f.bundle, "origin/main..main")
	return f
}

func (f *fixture) transfer(t *testing.T, user string) *Transfer {
	return &Transfer{Git: f.git, Work: t.TempDir(), URL: f.srv.url, Branch: "main",
		User: user, Secret: []byte(testSecret), allowHTTP: true}
}

func wantHeader(user string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+testSecret))
}

// TestPushAndFetch: a whole push lands the agent's commit; every request
// carries the header; a fetch returns a bundle the agent's clone takes;
// a fetch with nothing new is up_to_date with the tip.
func TestPushAndFetch(t *testing.T) {
	f := newFixture(t)
	tr := f.transfer(t, "x-access-token")
	res, err := tr.Push(context.Background(), f.bundle, f.id)
	if err != nil || !res.OK || res.Pushed != f.id {
		t.Fatalf("Push: %+v, %v", res, err)
	}
	if got := sh(t, f.srv.repo, "rev-parse", "main"); got != f.id {
		t.Fatalf("the server's main is %s, want %s", got, f.id)
	}
	reqs := f.srv.requests()
	if len(reqs) == 0 {
		t.Fatal("no request reached the server")
	}
	for _, r := range reqs {
		if !strings.HasSuffix(r, " "+wantHeader("x-access-token")) {
			t.Errorf("a request without the header: %.60q", r)
		}
	}

	// Another commit on the server, then a fetch from the member's old tip.
	seed := t.TempDir()
	sh(t, seed, "clone", "-q", f.srv.repo, "s")
	os.WriteFile(filepath.Join(seed, "s", "b"), []byte("other\n"), 0o644)
	sh(t, filepath.Join(seed, "s"), "add", "b")
	sh(t, filepath.Join(seed, "s"), "commit", "-q", "-m", "other")
	sh(t, filepath.Join(seed, "s"), "push", "-q", "origin", "main")
	tip := sh(t, f.srv.repo, "rev-parse", "main")
	tr = f.transfer(t, "oauth2")
	out := filepath.Join(tr.Work, "out.bundle")
	res, err = tr.Fetch(context.Background(), out, []string{f.id})
	if err != nil || !res.OK || res.Tip != tip || res.Bundle != out || res.UpToDate {
		t.Fatalf("Fetch: %+v, %v", res, err)
	}
	sh(t, f.clone, "fetch", "-q", out, "refs/heads/main:refs/remotes/origin/main")
	if got := sh(t, f.clone, "rev-parse", "origin/main"); got != tip {
		t.Fatalf("the clone's origin/main is %s, want %s", got, tip)
	}
	tr = f.transfer(t, "oauth2")
	res, err = tr.Fetch(context.Background(), filepath.Join(tr.Work, "none.bundle"), []string{tip})
	if err != nil || !res.OK || !res.UpToDate || res.Tip != tip || res.Bundle != "" {
		t.Fatalf("Fetch with nothing new: %+v, %v", res, err)
	}
	// A have that is not a commit there is left out, not an error.
	tr = f.transfer(t, "oauth2")
	res, err = tr.Fetch(context.Background(), filepath.Join(tr.Work, "all.bundle"), []string{strings.Repeat("ab", 20)})
	if err != nil || !res.OK || res.Bundle == "" {
		t.Fatalf("Fetch with an unknown have: %+v, %v", res, err)
	}
}

// TestSecretOnlyForTheServer: the secret's variables are set only for the
// commands that name the URL (ls-remote, fetch of the URL, push); the
// commands that read the agent's bundle run without them; and the file
// transport is allowed only for the fetch of the bundle.
func TestSecretOnlyForTheServer(t *testing.T) {
	f := newFixture(t)
	tr := f.transfer(t, "x-access-token")
	type seen struct {
		args   []string
		secret bool
	}
	var cmds []seen
	tr.Start = func(c *exec.Cmd) error {
		has := false
		for _, e := range c.Env {
			if strings.HasPrefix(e, "GIT_CONFIG_VALUE_0=") || strings.Contains(e, testSecret) {
				has = true
			}
		}
		cmds = append(cmds, seen{args: c.Args, secret: has})
		return c.Start()
	}
	if res, err := tr.Push(context.Background(), f.bundle, f.id); err != nil || !res.OK {
		t.Fatalf("Push: %+v, %v", res, err)
	}
	for _, c := range cmds {
		names := slices.Contains(c.args, f.srv.url) || slices.ContainsFunc(c.args, func(a string) bool { return a == f.srv.url })
		if names != c.secret {
			t.Errorf("secret %v for %q", c.secret, c.args)
		}
		file := slices.Contains(c.args, "protocol.file.allow=always")
		if file != (slices.Contains(c.args, "fetch") && slices.Contains(c.args, f.bundle)) {
			t.Errorf("file transport %v for %q", file, c.args)
		}
		for _, want := range []string{"protocol.allow=never", "http.followRedirects=false", "http.proxy=", "transfer.fsckObjects=true", "http.emptyAuth=false"} {
			if !slices.Contains(c.args, want) {
				t.Errorf("%q lacks -c %s", c.args, want)
			}
		}
		for _, a := range c.args {
			if strings.HasPrefix(a, "+refs/heads/") && slices.Contains(c.args, "push") {
				t.Errorf("a forced push refspec: %q", c.args)
			}
		}
	}
}

// TestPushRefused: a commit not named in the bundle, a tag object, a
// bundle whose prerequisite is not on the server's branch, a push that
// isn't a fast-forward: each refused, the server's branch unchanged.
func TestPushRefused(t *testing.T) {
	f := newFixture(t)
	before := sh(t, f.srv.repo, "rev-parse", "main")
	check := func(name, bundle, id, code string) {
		t.Helper()
		res, err := f.transfer(t, "x-access-token").Push(context.Background(), bundle, id)
		if err != nil || res.OK || res.Code != code {
			t.Errorf("%s: %+v, %v; want %s", name, res, err, code)
		}
		if got := sh(t, f.srv.repo, "rev-parse", "main"); got != before {
			t.Errorf("%s: the server's main moved to %s", name, got)
		}
	}
	check("a commit not in the bundle", f.bundle, strings.Repeat("ab", 20), CodeBadBundle)

	sh(t, f.clone, "tag", "-a", "-m", "t", "v1", "main")
	tagID := sh(t, f.clone, "rev-parse", "v1")
	tagBundle := filepath.Join(t.TempDir(), "tag.bundle")
	sh(t, f.clone, "bundle", "create", "-q", tagBundle, "refs/tags/v1", "^origin/main")
	check("a tag object", tagBundle, tagID, CodeBadBundle)

	// A commit on a history the server doesn't have.
	other := t.TempDir()
	sh(t, other, "init", "-q")
	os.WriteFile(filepath.Join(other, "x"), []byte("x\n"), 0o644)
	sh(t, other, "add", "x")
	sh(t, other, "commit", "-q", "-m", "one")
	os.WriteFile(filepath.Join(other, "x"), []byte("x\ny\n"), 0o644)
	sh(t, other, "commit", "-q", "-am", "two")
	alien := filepath.Join(t.TempDir(), "alien.bundle")
	sh(t, other, "bundle", "create", "-q", alien, "main~1..main")
	check("a prerequisite not on the server's branch", alien, sh(t, other, "rev-parse", "main"), CodeBadBundle)

	// The server moves on; the agent's bundle (made before) is no longer a
	// fast-forward.
	s := filepath.Join(t.TempDir(), "s")
	sh(t, filepath.Dir(s), "clone", "-q", f.srv.repo, "s")
	os.WriteFile(filepath.Join(s, "c"), []byte("c\n"), 0o644)
	sh(t, s, "add", "c")
	sh(t, s, "commit", "-q", "-m", "moved")
	sh(t, s, "push", "-q", "origin", "main")
	before = sh(t, f.srv.repo, "rev-parse", "main")
	check("not a fast-forward", f.bundle, f.id, CodeNotFastForward)
}

// TestFetchNotFound: a branch the server lacks is not_found, and nothing
// is written.
func TestFetchNotFound(t *testing.T) {
	f := newFixture(t)
	tr := f.transfer(t, "x-access-token")
	tr.Branch = "no-such"
	out := filepath.Join(tr.Work, "out.bundle")
	res, err := tr.Fetch(context.Background(), out, nil)
	if err != nil || res.OK || res.Code != CodeNotFound {
		t.Fatalf("Fetch: %+v, %v", res, err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a bundle was written")
	}
}

// TestSizeWatch: work/ passing the limit ends the run as too_large.
func TestSizeWatch(t *testing.T) {
	tr := &Transfer{Work: t.TempDir(), interval: 10 * time.Millisecond}
	ctx, stop := tr.watch(context.Background())
	defer stop()
	big := filepath.Join(tr.Work, "big")
	fh, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	// A sparse-free size is enough: the watch reads sizes, not contents.
	if err := fh.Truncate(MaxWork + 1); err != nil {
		t.Fatal(err)
	}
	fh.Close()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not end the run")
	}
	if code, _, ok := stopped(ctx); !ok || code != CodeTooLarge {
		t.Fatalf("stopped: %s %v", code, ok)
	}
}

// TestPushResult: the server's report decides; without one, an
// interruption is maybe_pushed with its reason, and a refusal before
// sending is its own code.
func TestPushResult(t *testing.T) {
	const id = "0123456789012345678901234567890123456789"
	r := &runner{t: &Transfer{Branch: "main"}}
	bg := context.Background()
	for _, c := range []struct {
		name, out, stderr string
		ctx               context.Context
		code              string
		ok                bool
	}{
		{"fast-forward", "To x\n \t" + id + ":refs/heads/main\t1..2\nDone\n", "", bg, "", true},
		{"new branch", "To x\n*\t" + id + ":refs/heads/main\t[new branch]\nDone\n", "", bg, "", true},
		{"already there", "To x\n=\t" + id + ":refs/heads/main\t[up to date]\nDone\n", "", bg, "", true},
		{"non-fast-forward", "To x\n!\t" + id + ":refs/heads/main\t[rejected] (non-fast-forward)\nDone\n", "", bg, CodeNotFastForward, false},
		{"fetch first", "To x\n!\t" + id + ":refs/heads/main\t[rejected] (fetch first)\nDone\n", "", bg, CodeNotFastForward, false},
		{"a hook", "To x\n!\t" + id + ":refs/heads/main\t[remote rejected] (pre-receive hook declined)\nDone\n", "", bg, CodeRejected, false},
		{"no report", "", "error: RPC failed; curl 56 Recv failure", bg, CodeMaybePushed, false},
		{"refused before sending", "", "fatal: Authentication failed for 'x'", bg, CodeAuthFailed, false},
	} {
		r.stderr = []byte(c.stderr)
		var err error
		if !c.ok && c.out == "" {
			err = exec.ErrNotFound
		}
		res := r.pushResult(c.ctx, []byte(c.out), err, id)
		if res.OK != c.ok || res.Code != c.code {
			t.Errorf("%s: %+v; want ok %v code %q", c.name, res, c.ok, c.code)
		}
	}
	for _, cause := range []error{errTooLarge, context.DeadlineExceeded, context.Canceled} {
		ctx, cancel := context.WithCancelCause(bg)
		cancel(cause)
		res := r.pushResult(ctx, nil, context.Canceled, id)
		if res.Code != CodeMaybePushed || res.Reason == "" {
			t.Errorf("interrupted by %v: %+v; want maybe_pushed with a reason", cause, res)
		}
	}
}

// TestRedactsHeaderForm: git's standard error is redacted of the secret
// and of base64(user:secret), the form the header carries, for a user
// whose prefix doesn't line the value's own base64 up (oauth2).
func TestRedactsHeaderForm(t *testing.T) {
	tr := &Transfer{Git: gitPathOr(t), Work: t.TempDir(), URL: "https://h.example/r", Branch: "main",
		User: "oauth2", Secret: []byte(testSecret)}
	r, err := tr.prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer r.redact.Clear()
	b64 := base64.StdEncoding.EncodeToString([]byte("oauth2:" + testSecret))
	in := []byte("remote: denied; you sent Basic " + b64 + " and " + testSecret)
	out, _, err := r.redact.RedactMax(in, -1)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), b64) || strings.Contains(string(out), testSecret) {
		t.Fatalf("not redacted: %q", out)
	}
}

// gitPathOr is an absolute path for git, existing or not: prepare only
// checks the form.
func gitPathOr(t *testing.T) string {
	if p, err := exec.LookPath("git"); err == nil {
		if a, err := filepath.Abs(p); err == nil {
			return a
		}
	}
	return filepath.Join(t.TempDir(), "git")
}

// TestPushNewBranchAndMerge: the agent's three bundles (AGENT-PLAN §4.9,
// "What the agent does") each land: a new branch (<branch> --not
// --remotes=origin), a branch with main merged into it
// (origin/<branch>..<branch>), and the whole branch as the fallback for
// a new branch with no new commit.
func TestPushNewBranchAndMerge(t *testing.T) {
	f := newFixture(t)
	push := func(name, branch, bundle, id string) {
		t.Helper()
		tr := f.transfer(t, "x-access-token")
		tr.Branch = branch
		res, err := tr.Push(context.Background(), bundle, id)
		if err != nil || !res.OK || res.Pushed != id {
			t.Fatalf("%s: %+v, %v", name, res, err)
		}
		if got := sh(t, f.srv.repo, "rev-parse", "refs/heads/"+branch); got != id {
			t.Fatalf("%s: the server's %s is %s, want %s", name, branch, got, id)
		}
	}
	dir := t.TempDir()
	// A new branch from the member's work.
	sh(t, f.clone, "checkout", "-q", "-b", "agent/x")
	b1 := filepath.Join(dir, "new.bundle")
	sh(t, f.clone, "bundle", "create", "-q", b1, "agent/x", "--not", "--remotes=origin")
	push("a new branch", "agent/x", b1, sh(t, f.clone, "rev-parse", "agent/x"))

	// main moves on the server; the agent merges it into agent/x and pushes.
	s := filepath.Join(dir, "s")
	sh(t, dir, "clone", "-q", f.srv.repo, "s")
	os.WriteFile(filepath.Join(s, "m"), []byte("m\n"), 0o644)
	sh(t, s, "add", "m")
	sh(t, s, "commit", "-q", "-m", "main moves")
	sh(t, s, "push", "-q", "origin", "main")
	sh(t, f.clone, "fetch", "-q", "origin")
	sh(t, f.clone, "merge", "-q", "--no-edit", "origin/main")
	b2 := filepath.Join(dir, "merge.bundle")
	sh(t, f.clone, "bundle", "create", "-q", b2, "origin/agent/x..agent/x")
	push("after merging main", "agent/x", b2, sh(t, f.clone, "rev-parse", "agent/x"))

	// A new branch at an existing commit: the first form is empty, so the
	// whole branch is bundled.
	sh(t, f.clone, "branch", "agent/y", "origin/main")
	b3 := filepath.Join(dir, "whole.bundle")
	sh(t, f.clone, "bundle", "create", "-q", b3, "agent/y")
	push("the whole-branch fallback", "agent/y", b3, sh(t, f.clone, "rev-parse", "agent/y"))
}
