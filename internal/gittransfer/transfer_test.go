package gittransfer

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	// hook, when set, sees each request first, with serve, which runs
	// git http-backend for it into any writer; true says it answered.
	hook func(w http.ResponseWriter, r *http.Request, serve func(http.ResponseWriter)) bool
}

func (s *server) setHook(h func(w http.ResponseWriter, r *http.Request, serve func(http.ResponseWriter)) bool) {
	s.mu.Lock()
	s.hook = h
	s.mu.Unlock()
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
		hook := s.hook
		s.mu.Unlock()
		if hook != nil && hook(w, r, func(w2 http.ResponseWriter) { h.ServeHTTP(w2, r) }) {
			return
		}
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
	return testTransfer(&Transfer{Git: f.git, Work: t.TempDir(), URL: f.srv.url, Branch: "main",
		User: user, Secret: []byte(testSecret), allowHTTP: true})
}

// testTransfer sets the tests' starter, and drops the schannel backend
// where git has none (production keeps it on every system).
func testTransfer(tr *Transfer) *Transfer {
	tr.Start = execStart
	if runtime.GOOS != "windows" {
		tr.sslBackend = "-"
	}
	return tr
}

// execProc is a command started with os/exec, for the tests: its End
// kills it, and WaitDelay closes its pipes soon after, so a child left
// holding them doesn't hold Wait. The service's starter is the run's.
type execProc struct {
	c      *exec.Cmd
	waited atomic.Bool
}

func (p *execProc) Wait() error { err := p.c.Wait(); p.waited.Store(true); return err }

// End kills the command; once it has been waited for there is nothing to
// end. A grandchild is not followed here: the service's starter ends the
// job.
func (p *execProc) End() error {
	if p.waited.Load() {
		return nil
	}
	if err := p.c.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	return nil
}

func execStart(_ context.Context, c Command) (Process, error) {
	cmd := &exec.Cmd{Path: c.Path, Args: c.Args, Env: c.Env, Dir: c.Dir,
		Stdin: c.Stdin, Stdout: c.Stdout, Stderr: c.Stderr, WaitDelay: time.Second}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &execProc{c: cmd}, nil
}

// pkt is a pkt-line; report is a receive-pack answer on side band 1
// with the given status lines.
func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

func report(lines ...string) string {
	inner := ""
	for _, l := range lines {
		inner += pkt(l + "\n")
	}
	return pkt("\x01"+inner+"0000") + "0000"
}

func isPost(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git-receive-pack")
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
	n := 0
	tr.Start = func(sctx context.Context, c Command) (Process, error) { n++; return execStart(sctx, c) }
	start := time.Now()
	res, err := pushIn(t, tr, limitCtx(t), f.bundle, f.id)
	if err != nil || !res.OK || res.Pushed != f.id {
		t.Fatalf("Push: %+v, %v", res, err)
	}
	t.Logf("a whole push: %d commands in %v", n, time.Since(start).Round(time.Millisecond))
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
	n = 0
	tr.Start = func(sctx context.Context, c Command) (Process, error) { n++; return execStart(sctx, c) }
	start = time.Now()
	res, err = tr.Fetch(limitCtx(t), out, []string{f.id})
	t.Logf("a whole fetch: %d commands in %v", n, time.Since(start).Round(time.Millisecond))
	if err != nil || !res.OK || res.Tip != tip || res.Bundle != out || res.UpToDate {
		t.Fatalf("Fetch: %+v, %v", res, err)
	}
	sh(t, f.clone, "fetch", "-q", out, "refs/heads/main:refs/remotes/origin/main")
	if got := sh(t, f.clone, "rev-parse", "origin/main"); got != tip {
		t.Fatalf("the clone's origin/main is %s, want %s", got, tip)
	}
	tr = f.transfer(t, "oauth2")
	res, err = tr.Fetch(limitCtx(t), filepath.Join(tr.Work, "none.bundle"), []string{tip})
	if err != nil || !res.OK || !res.UpToDate || res.Tip != tip || res.Bundle != "" {
		t.Fatalf("Fetch with nothing new: %+v, %v", res, err)
	}
	// A have that is not a commit there is left out, not an error.
	tr = f.transfer(t, "oauth2")
	res, err = tr.Fetch(limitCtx(t), filepath.Join(tr.Work, "all.bundle"), []string{strings.Repeat("ab", 20)})
	if err != nil || !res.OK || res.Bundle == "" {
		t.Fatalf("Fetch with an unknown have: %+v, %v", res, err)
	}
}

// TestSecretOnlyForTheServer: every command gets exactly the -c list and
// the environment of AGENT-PLAN §4.9, in order, copied here from the
// spec; the secret's variables only for the commands that name the URL
// (ls-remote, fetch of the URL, push), for that URL only; the file
// transport only for the fetch of the bundle; no forced refspec.
func TestSecretOnlyForTheServer(t *testing.T) {
	f := newFixture(t)
	tr := f.transfer(t, "x-access-token")
	var cmds []Command
	tr.Start = func(sctx context.Context, c Command) (Process, error) {
		cmds = append(cmds, c)
		return execStart(sctx, c)
	}
	if res, err := pushIn(t, tr, limitCtx(t), f.bundle, f.id); err != nil || !res.OK {
		t.Fatalf("Push: %+v, %v", res, err)
	}
	spec := []string{
		"protocol.allow=never", "protocol.https.allow=always",
		"http.followRedirects=false", "http.proxy=", "http.sslBackend=schannel", "http.sslVerify=true",
		"http.emptyAuth=false", "transfer.bundleURI=false",
		"credential.helper=", "core.askPass=", "core.hooksPath=" + os.DevNull,
		"transfer.fsckObjects=true", "fetch.fsckObjects=true", "fetch.unpackLimit=1",
		"fetch.recurseSubmodules=false", "push.recurseSubmodules=no", "push.followTags=false",
		"gc.auto=0", "maintenance.auto=false",
	}
	if !slices.Equal(productionConfig, spec) {
		t.Fatalf("the -c list:\n%q\nwant\n%q", productionConfig, spec)
	}
	var wantC []string
	for _, c := range spec {
		if c == "http.sslBackend=schannel" && tr.sslBackend == "-" {
			continue
		}
		wantC = append(wantC, "-c", c)
	}
	wantC = append(wantC, "-c", "protocol.http.allow=always") // the tests' http:// server
	home := filepath.Join(tr.Work, "git", "home")
	tmp := filepath.Join(tr.Work, "tmp")
	wantEnv := []string{
		"PATH=" + filepath.Dir(f.git),
		"TEMP=" + tmp, "TMP=" + tmp, "TMPDIR=" + tmp,
		"HOME=" + home, "USERPROFILE=" + home,
		"GIT_DIR=" + filepath.Join(tr.Work, "git", "repo.git"),
		"GIT_CEILING_DIRECTORIES=" + tr.Work,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=1", "GCM_INTERACTIVE=never",
		"LC_ALL=C",
	}
	if sr := os.Getenv("SystemRoot"); sr != "" {
		wantEnv = append(wantEnv, "SystemRoot="+sr)
	}
	secretEnv := []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http." + f.srv.url + ".extraHeader",
		"GIT_CONFIG_VALUE_0=Authorization: " + wantHeader("x-access-token")}
	if len(cmds) < 8 {
		t.Fatalf("%d commands", len(cmds))
	}
	for _, c := range cmds {
		args := c.Args[1:]
		names := slices.Contains(args, f.srv.url)
		want := slices.Clone(wantEnv)
		if names {
			want = append(want, secretEnv...)
		}
		if !slices.Equal(c.Env, want) {
			t.Errorf("the environment of %q:\n%q\nwant\n%q", args, c.Env, want)
		}
		file := slices.Contains(args, "fetch") && slices.Contains(args, filepath.Join(tr.Work, "in", filepath.Base(f.bundle)))
		wc := slices.Clone(wantC)
		if file {
			wc = append(wc, "-c", "protocol.file.allow=always")
		}
		if len(args) < len(wc) || !slices.Equal(args[:len(wc)], wc) || slices.Contains(args[len(wc):], "-c") {
			t.Errorf("the -c list of %q; want %q", args, wc)
		}
		if c.Path != f.git || c.Args[0] != f.git || c.Dir != filepath.Join(tr.Work, "git", "wd") {
			t.Errorf("%q: path %s, dir %s", args, c.Path, c.Dir)
		}
		for _, a := range args {
			if strings.HasPrefix(a, "+") && slices.Contains(args, "push") {
				t.Errorf("a forced push refspec: %q", args)
			}
		}
	}
}

// TestNoStarter: without a starter nothing runs, never as the service.
func TestNoStarter(t *testing.T) {
	tr := &Transfer{Git: gitPathOr(t), Work: t.TempDir(), URL: "https://h.example/r", Branch: "main",
		User: "u", Secret: []byte(testSecret)}
	if _, err := tr.Fetch(limitCtx(t), filepath.Join(tr.Work, "o"), nil); err == nil {
		t.Fatal("Fetch ran with no starter")
	}
}

// TestPushChecksItsInput: a URL, a branch, an id, a user or a bundle
// path not in the required form is refused before anything runs.
func TestPushChecksItsInput(t *testing.T) {
	ran := false
	base := func() *Transfer {
		return &Transfer{Git: gitPathOr(t), Work: t.TempDir(), URL: "https://h.example/r", Branch: "main",
			User: "u", Secret: []byte(testSecret), Start: func(context.Context, Command) (Process, error) { ran = true; return nil, errors.New("no") }}
	}
	abs := filepath.Join(t.TempDir(), "b.bundle")
	id := strings.Repeat("ab", 20)
	for name, c := range map[string]struct {
		mod        func(*Transfer)
		bundle, id string
	}{
		"http URL":       {func(tr *Transfer) { tr.URL = "http://h.example/r" }, abs, id},
		"URL with user":  {func(tr *Transfer) { tr.URL = "https://a@h.example/r" }, abs, id},
		"branch":         {func(tr *Transfer) { tr.Branch = "a..b" }, abs, id},
		"id":             {func(*Transfer) {}, abs, "HEAD"},
		"user with :":    {func(tr *Transfer) { tr.User = "a:b" }, abs, id},
		"relative path":  {func(*Transfer) {}, "b.bundle", id},
		"no secret":      {func(tr *Transfer) { tr.Secret = nil }, abs, id},
		"relative git":   {func(tr *Transfer) { tr.Git = "git.exe" }, abs, id},
		"no user":        {func(tr *Transfer) { tr.User = "" }, abs, id},
		"user too long":  {func(tr *Transfer) { tr.User = strings.Repeat("u", 129) }, abs, id},
		"user non-ASCII": {func(tr *Transfer) { tr.User = "\u00fc" }, abs, id},
	} {
		tr := base()
		c.mod(tr)
		if res, err := tr.Push(limitCtx(t), c.bundle, c.id); err == nil {
			t.Errorf("%s: %+v; want an error", name, res)
		}
	}
	if ran {
		t.Error("a command ran")
	}
}

// TestPushRefusedRows: the hostile bundles of AGENT-PLAN §4.9's steps 1
// to 5, each refused with the server's branch unchanged and no push.
func TestPushRefusedRows(t *testing.T) {
	f := newFixture(t)
	base := sh(t, f.srv.repo, "rev-parse", "main")
	check := func(name string, tr *Transfer, bundle, id, code string) {
		t.Helper()
		if tr == nil {
			tr = f.transfer(t, "x-access-token")
		}
		res, err := pushIn(t, tr, limitCtx(t), bundle, id)
		if err != nil || res.OK || res.Code != code {
			t.Errorf("%s: %+v, %v; want %s", name, res, err, code)
		}
		if got := sh(t, f.srv.repo, "rev-parse", "main"); got != base {
			t.Errorf("%s: the server's main moved to %s", name, got)
		}
		for _, l := range f.srv.requests() {
			if strings.HasPrefix(l, "POST /site.git/git-receive-pack") {
				t.Fatalf("%s: a push was sent", name)
			}
		}
	}
	// 1. id not named in the bundle, although the server has it: git
	// would not read the bundle for it, so only this check decides.
	check("id the server has, not named", nil, f.bundle, base, CodeBadBundle)

	// A filter capability.
	raw, err := os.ReadFile(f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	filtered := filepath.Join(t.TempDir(), "filter.bundle")
	os.WriteFile(filtered, append([]byte("# v3 git bundle\n@filter=blob:none\n"), raw[len("# v2 git bundle\n"):]...), 0o644)
	check("@filter", nil, filtered, f.id, CodeBadBundle)
	unknown := filepath.Join(t.TempDir(), "unknown.bundle")
	os.WriteFile(unknown, append([]byte("# v3 git bundle\n@something=x\n"), raw[len("# v2 git bundle\n"):]...), 0o644)
	check("an unknown capability", nil, unknown, f.id, CodeBadBundle)

	// A damaged pack: bundle verify or the fetch refuses it.
	broken := filepath.Join(t.TempDir(), "broken.bundle")
	b := slices.Clone(raw)
	b[len(b)-30] ^= 0xff
	os.WriteFile(broken, b, 0o644)
	check("a damaged pack", nil, broken, f.id, CodeBadBundle)

	// Not a regular file.
	check("a folder", nil, t.TempDir(), f.id, CodeBadBundle)

	// 3. An empty repository takes no prerequisites.
	empty := newServer(t, f.git)
	tr := f.transfer(t, "x-access-token")
	tr.URL = empty.url
	if res, err := pushIn(t, tr, limitCtx(t), f.bundle, f.id); err != nil || res.Code != CodeBadBundle {
		t.Errorf("an empty repository, a bundle with a prerequisite: %+v, %v", res, err)
	}

	// 5. Limits: the bundle's size, the new objects' count and bytes,
	// and output too long to count.
	set := func(p *int64, v int64) func() { old := *p; *p = v; return func() { *p = old } }
	restore := set(&maxBundle, 100)
	check("over 256 MiB in", nil, f.bundle, f.id, CodeTooLarge)
	restore()
	old := maxPushObjects
	maxPushObjects = 2
	check("over 1,000,000 objects", nil, f.bundle, f.id, CodeTooLarge)
	maxPushObjects = old
	restore = set(&maxPushBytes, 5)
	check("over 1 GiB", nil, f.bundle, f.id, CodeTooLarge)
	restore()
	oldOut := maxStdout
	maxStdout = 100
	check("rev-list's output past its limit", nil, f.bundle, f.id, CodeTooLarge)
	maxStdout = oldOut
}

// TestPushAnswers: what the server says after it applied the push, and
// what git then reports, measured end to end. A landed push is never a
// definite refusal: an HTTP error to the POST, a missing status line and
// a cut connection are maybe_pushed. A definite refusal stays one, also
// when the connection is cut after it; a refusal at discovery has its
// own code.
func TestPushAnswers(t *testing.T) {
	type answer func(w http.ResponseWriter, r *http.Request, serve func(http.ResponseWriter)) bool
	applied := func(then func(w http.ResponseWriter)) answer {
		return func(w http.ResponseWriter, r *http.Request, serve func(http.ResponseWriter)) bool {
			if !isPost(r) {
				return false
			}
			serve(httptest.NewRecorder())
			then(w)
			return true
		}
	}
	status := func(code int) answer {
		return applied(func(w http.ResponseWriter) { w.WriteHeader(code) })
	}
	raw := func(body string) func(w http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/x-git-receive-pack-result\r\nContent-Length: 100000\r\n\r\n%s", body)
			conn.Close()
		}
	}
	reply := func(body string) func(w http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
			io.WriteString(w, body)
		}
	}
	notApplied := func(then func(w http.ResponseWriter)) answer {
		return func(w http.ResponseWriter, r *http.Request, _ func(http.ResponseWriter)) bool {
			if !isPost(r) {
				return false
			}
			io.Copy(io.Discard, r.Body)
			then(w)
			return true
		}
	}
	discovery := func(code int) answer {
		return func(w http.ResponseWriter, r *http.Request, _ func(http.ResponseWriter)) bool {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/info/refs") && r.URL.Query().Get("service") == "git-receive-pack" {
				w.WriteHeader(code)
				return true
			}
			return false
		}
	}
	for _, c := range []struct {
		name   string
		answer answer
		code   string
		landed bool
	}{
		{"401 to the POST", status(401), CodeMaybePushed, true},
		{"403 to the POST", status(403), CodeMaybePushed, true},
		{"404 to the POST", status(404), CodeMaybePushed, true},
		{"502 to the POST", status(502), CodeMaybePushed, true},
		{"unpack ok, no line for the ref", applied(reply(report("unpack ok"))), CodeMaybePushed, true},
		{"cut after the pack", applied(raw("")), CodeMaybePushed, true},
		{"a definite refusal", notApplied(reply(report("unpack ok", "ng refs/heads/main denied"))), CodeRejected, false},
		// git shows no line for the ref when the answer is cut after the
		// refusal (curl 18): neither landed nor refused can be said.
		{"a definite refusal, then cut", notApplied(raw(pkt("\x01" + pkt("unpack ok\n") + pkt("ng refs/heads/main denied\n") + "0000"))), CodeMaybePushed, false},
		{"403 at discovery", discovery(403), CodeAuthFailed, false},
		{"404 at discovery", discovery(404), CodeNotFound, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			base := sh(t, f.srv.repo, "rev-parse", "main")
			f.srv.setHook(c.answer)
			res, err := pushIn(t, f.transfer(t, "x-access-token"), limitCtx(t), f.bundle, f.id)
			if err != nil || res.OK || res.Code != c.code {
				t.Errorf("%+v, %v; want %s", res, err, c.code)
			}
			got := sh(t, f.srv.repo, "rev-parse", "main")
			if c.landed && got != f.id || !c.landed && got != base {
				t.Errorf("the server's main is %s (landed %v)", got, c.landed)
			}
		})
	}
}

// TestReasonRedacted: a server whose refusal echoes the header and the
// secret hands neither to the agent: every field of the Result is
// redacted, and the server's text is cut.
func TestReasonRedacted(t *testing.T) {
	f := newFixture(t)
	f.srv.setHook(func(w http.ResponseWriter, r *http.Request, _ func(http.ResponseWriter)) bool {
		if !isPost(r) {
			return false
		}
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
		auth := r.Header.Get("Authorization")
		dec, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
		io.WriteString(w, pkt("\x02echo "+auth+" "+string(dec)+"\n")+
			report("unpack ok", "ng refs/heads/main denied "+auth+" "+string(dec)+" "+strings.Repeat("z", 600)))
		return true
	})
	res, err := pushIn(t, f.transfer(t, "oauth2"), limitCtx(t), f.bundle, f.id)
	if err != nil || res.Code != CodeRejected {
		t.Fatalf("Push: %+v, %v", res, err)
	}
	all := fmt.Sprintf("%+v", res)
	b64 := base64.StdEncoding.EncodeToString([]byte("oauth2:" + testSecret))
	if strings.Contains(all, testSecret) || strings.Contains(all, b64) || !strings.Contains(res.Reason, "denied") {
		t.Fatalf("not redacted: %s", all)
	}
	if len(res.Reason) > maxReason {
		t.Fatalf("Reason is %d bytes", len(res.Reason))
	}
}

// fakeProc is a command that writes out and errOut, then fails.
type fakeProc struct {
	c              Command
	out, errOut    []byte
	err            error
	ended, blocked chan struct{}
}

func (p *fakeProc) Wait() error {
	p.c.Stdout.Write(p.out)
	p.c.Stderr.Write(p.errOut)
	if p.blocked != nil {
		<-p.blocked
	}
	return p.err
}
func (p *fakeProc) End() error {
	if p.blocked != nil {
		select {
		case <-p.blocked:
		default:
			close(p.blocked)
		}
	}
	return nil
}

// TestStderrRedactedAndCut: git's standard error reaches the answer
// redacted of every form of the secret, cut to 4 KiB; past the read
// limit, a partial form at the end is withheld.
func TestStderrRedactedAndCut(t *testing.T) {
	user := "x-access-token"
	cred := []byte(user + ":" + testSecret)
	forms := []string{testSecret,
		base64.StdEncoding.EncodeToString(cred), base64.RawStdEncoding.EncodeToString(cred),
		base64.URLEncoding.EncodeToString(cred), base64.RawURLEncoding.EncodeToString(cred)}
	// The secret's base64 inside a longer text, at each of the three
	// alignments (after three, one or two other bytes): embedded whole,
	// and its middle, which depends on the secret alone, must be gone.
	var shifted, cores []string
	for _, pre := range []string{"abc", "x", "xy"} {
		e := base64.StdEncoding.EncodeToString([]byte(pre + testSecret + "zz"))
		shifted = append(shifted, e)
		cores = append(cores, e[(len(pre)*8+5)/6+1:len(e)-6])
	}
	fetch := func(errOut string) Result {
		t.Helper()
		tr := &Transfer{Git: gitPathOr(t), Work: t.TempDir(), URL: "https://h.example/r", Branch: "main",
			User: user, Secret: []byte(testSecret),
			Start: func(sctx context.Context, c Command) (Process, error) {
				return &fakeProc{c: c, errOut: []byte(errOut), err: errors.New("exit 128")}, nil
			}}
		res, err := tr.Fetch(limitCtx(t), filepath.Join(tr.Work, "o.bundle"), nil)
		if err != nil || res.OK {
			t.Fatalf("Fetch: %+v, %v", res, err)
		}
		return res
	}
	res := fetch("fatal: " + strings.Join(append(slices.Clone(forms), shifted...), " | ") + "\n")
	for _, f := range append(forms, cores...) {
		if strings.Contains(res.Stderr, f) {
			t.Errorf("Stderr holds %q: %q", f, res.Stderr)
		}
	}
	if res := fetch(strings.Repeat("e", 10000)); len(res.Stderr) != maxStderr {
		t.Errorf("Stderr is %d bytes; want %d", len(res.Stderr), maxStderr)
	}
	old := maxErrRead
	t.Cleanup(func() { maxErrRead = old })
	b64 := forms[1]
	maxErrRead = 100
	res = fetch(strings.Repeat("e", 100-len(b64)/2) + b64)
	if strings.Contains(res.Stderr, b64[:len(b64)/2]) || strings.Contains(res.Stderr, b64[:12]) {
		t.Errorf("a partial form past the read limit: %q", res.Stderr)
	}
}

// TestStopEndsTheRun: a server that stalls, and a time limit: the
// transfer ends soon after the limit, not when the server lets go; a
// stop before the push starts no push.
func TestStopEndsTheRun(t *testing.T) {
	f := newFixture(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	f.srv.setHook(func(w http.ResponseWriter, r *http.Request, _ func(http.ResponseWriter)) bool {
		select {
		case <-r.Context().Done():
		case <-release:
		case <-time.After(60 * time.Second):
		}
		return true
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	res, err := pushIn(t, f.transfer(t, "x-access-token"), ctx, f.bundle, f.id)
	took := time.Since(start)
	t.Logf("a stalled ls-remote with a 1 s limit: %+v after %v", res, took.Round(10*time.Millisecond))
	if err != nil || res.Code != CodeTimedOut {
		t.Errorf("Push: %+v, %v; want timed_out", res, err)
	}
	if took > 6*time.Second {
		t.Errorf("Push took %v", took)
	}

	// A stop before the run: nothing starts, no request is made.
	f.srv.setHook(nil)
	n := len(f.srv.requests())
	ctx, cancel = context.WithTimeout(context.Background(), time.Minute)
	cancel()
	started := 0
	tr := f.transfer(t, "x-access-token")
	tr.Start = func(sctx context.Context, c Command) (Process, error) { started++; return execStart(sctx, c) }
	res, err = pushIn(t, tr, ctx, f.bundle, f.id)
	if err != nil || res.Code != CodeTimedOut || started != 0 || len(f.srv.requests()) != n {
		t.Errorf("stopped before: %+v, %v, %d started", res, err, started)
	}

	// A stop while a step runs: End is called, and the run ends with no
	// later step started.
	var ended bool
	var steps []string
	ctx, cancel = context.WithTimeout(context.Background(), time.Minute)
	tr = f.transfer(t, "x-access-token")
	tr.Start = func(sctx context.Context, c Command) (Process, error) {
		steps = append(steps, c.Args[len(c.Args)-1])
		if slices.Contains(c.Args, "list-heads") {
			p := &fakeProc{c: c, blocked: make(chan struct{})}
			go cancel()
			return endSpy{p, &ended}, nil
		}
		return execStart(sctx, c)
	}
	res, err = pushIn(t, tr, ctx, f.bundle, f.id)
	if err != nil || res.Code != CodeTimedOut || !ended || len(steps) != 2 {
		t.Errorf("stopped during list-heads: %+v, %v, ended %v, steps %q", res, err, ended, steps)
	}

	// A stop before step 6: the push never starts, and the answer is
	// timed_out, not maybe_pushed. (Between two steps the window is too
	// short to hit from outside; the step is called with the stop made.)
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	pushes := 0
	tr = f.transfer(t, "x-access-token")
	tr.Start = func(sctx context.Context, c Command) (Process, error) { pushes++; return execStart(sctx, c) }
	rs, _ := redactSet("x-access-token", []byte(testSecret))
	r := &runner{t: tr, ctx: ctx, redact: rs}
	if res := r.pushStep(f.id); res.Code != CodeTimedOut || pushes != 0 {
		t.Errorf("stopped before the push: %+v, %d started", res, pushes)
	}
}

type endSpy struct {
	*fakeProc
	ended *bool
}

func (e endSpy) End() error { *e.ended = true; return e.fakeProc.End() }

// TestFetchTipIsWhatWasFetched: the branch moves between ls-remote and
// the fetch; the answer's tip is the commit fetched, and the bundle
// holds it; an up_to_date is judged against it.
func TestFetchTipIsWhatWasFetched(t *testing.T) {
	f := newFixture(t)
	old := sh(t, f.srv.repo, "rev-parse", "main")
	s := filepath.Join(t.TempDir(), "s")
	sh(t, filepath.Dir(s), "clone", "-q", f.srv.repo, "s")
	os.WriteFile(filepath.Join(s, "n"), []byte("n\n"), 0o644)
	sh(t, s, "add", "n")
	sh(t, s, "commit", "-q", "-m", "moves")
	moved := sh(t, s, "rev-parse", "HEAD")
	for _, have := range [][]string{nil, {old}} {
		sh(t, f.srv.repo, "update-ref", "refs/heads/main", old)
		tr := f.transfer(t, "x-access-token")
		tr.Start = func(sctx context.Context, c Command) (Process, error) {
			p, err := execStart(sctx, c)
			if err == nil && slices.Contains(c.Args, "ls-remote") {
				return moveAfter{p, func() { sh(t, s, "push", "-q", "-f", "origin", "HEAD:main") }}, nil
			}
			return p, err
		}
		out := filepath.Join(tr.Work, "out.bundle")
		res, err := tr.Fetch(limitCtx(t), out, have)
		if err != nil || !res.OK || res.UpToDate || res.Tip != moved {
			t.Fatalf("have %v: %+v, %v; want the tip %s", have, res, err, moved)
		}
		if heads := sh(t, s, "bundle", "list-heads", out); !strings.Contains(heads, moved) {
			t.Fatalf("the bundle holds %s", heads)
		}
	}
}

type moveAfter struct {
	Process
	move func()
}

func (m moveAfter) Wait() error { err := m.Process.Wait(); m.move(); return err }

// TestManyBranches: a new branch on a server with 1,200 branches: their
// tips are never put on a command line (Windows allows 32,767 characters).
func TestManyBranches(t *testing.T) {
	f := newFixture(t)
	base := sh(t, f.srv.repo, "rev-parse", "main")
	var in bytes.Buffer
	for i := range 1200 {
		fmt.Fprintf(&in, "create refs/heads/feature/branch-number-%04d %s\n", i, base)
	}
	cmd := exec.Command("git", "update-ref", "--stdin")
	cmd.Dir, cmd.Stdin = f.srv.repo, &in
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("update-ref: %v %s", err, out)
	}
	tr := f.transfer(t, "x-access-token")
	tr.Branch = "agent/new"
	longest := 0
	tr.Start = func(sctx context.Context, c Command) (Process, error) {
		longest = max(longest, len(strings.Join(c.Args, " ")))
		return execStart(sctx, c)
	}
	res, err := pushIn(t, tr, limitCtx(t), f.bundle, f.id)
	if err != nil || !res.OK {
		t.Fatalf("Push: %+v, %v", res, err)
	}
	if longest > 4000 {
		t.Errorf("a command line of %d characters", longest)
	}
}

// TestFetchWholeName: ls-remote's names are compared whole: a server
// with only agent/main has no main.
func TestFetchWholeName(t *testing.T) {
	f := newFixture(t)
	sh(t, f.srv.repo, "branch", "-m", "main", "agent/main")
	tr := f.transfer(t, "x-access-token")
	res, err := tr.Fetch(limitCtx(t), filepath.Join(tr.Work, "o.bundle"), nil)
	if err != nil || res.Code != CodeNotFound {
		t.Fatalf("Fetch: %+v, %v", res, err)
	}
}

// TestSizeWatch: work/ passing the limit ends the run as too_large, also
// while the file is still open for writing (the folder listing on
// Windows doesn't show its size until then); a work/ that can't be
// measured ends it too.
func TestSizeWatch(t *testing.T) {
	old := maxWork
	t.Cleanup(func() { maxWork = old })
	maxWork = 1 << 20
	tr := &Transfer{Work: t.TempDir(), interval: 10 * time.Millisecond}
	ctx, stop := tr.watch(context.Background())
	defer stop()
	fh, err := os.Create(filepath.Join(tr.Work, "tmp_pack_x"))
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	if _, err := fh.Write(make([]byte, 2<<20)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not end the run while the file was open")
	}
	if code, _, ok := stopped(ctx); !ok || code != CodeTooLarge {
		t.Fatalf("stopped: %s %v", code, ok)
	}

	gone := &Transfer{Work: filepath.Join(t.TempDir(), "missing"), interval: 10 * time.Millisecond}
	ctx2, stop2 := gone.watch(context.Background())
	defer stop2()
	select {
	case <-ctx2.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("an unmeasurable work/ did not end the run")
	}
	if code, why, ok := stopped(ctx2); !ok || code != CodeTooLarge || !strings.Contains(why, "measured") {
		t.Fatalf("stopped: %s %s %v", code, why, ok)
	}
}

// TestPushResult: the porcelain's rows. Only [rejected] and [remote
// rejected] are definite; any other ! line may have landed; without a
// report, only git's own discovery failure, with no RPC or send-pack
// line, is a code of its own, and the server's "remote:" lines choose
// nothing; a stop during the push is maybe_pushed with its reason.
func TestPushResult(t *testing.T) {
	const id = "0123456789012345678901234567890123456789"
	rs, err := redactSet("u", []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	bg := context.Background()
	line := func(flag, summary string) string {
		return "To x\n" + flag + "\t" + id + ":refs/heads/main\t" + summary + "\nDone\n"
	}
	fail := errors.New("exit 1")
	for _, c := range []struct {
		name, out, stderr string
		err               error
		code              string
		ok                bool
	}{
		{"fast-forward", line(" ", "1..2"), "", nil, "", true},
		{"new branch", line("*", "[new branch]"), "", nil, "", true},
		{"already there", line("=", "[up to date]"), "", nil, "", true},
		{"non-fast-forward", line("!", "[rejected] (non-fast-forward)"), "", fail, CodeNotFastForward, false},
		{"fetch first", line("!", "[rejected] (fetch first)"), "", fail, CodeNotFastForward, false},
		{"a hook", line("!", "[remote rejected] (pre-receive hook declined)"), "", fail, CodeRejected, false},
		{"a hook, then cut", line("!", "[remote rejected] (denied)"), "fatal: the remote end hung up unexpectedly", fail, CodeRejected, false},
		{"remote failure", line("!", "[remote failure] (remote failed to report status)"), "", fail, CodeMaybePushed, false},
		{"an unknown summary", line("!", "[no match]"), "", fail, CodeMaybePushed, false},
		{"another ref's line", "To x\n!\t" + id + ":refs/heads/other\t[rejected] (non-fast-forward)\n", "", fail, CodeMaybePushed, false},
		{"a longer name", "To x\n \t" + id + ":refs/heads/main-2\t1..2\n", "", fail, CodeMaybePushed, false},
		{"a shorter name", "To x\n \t" + id + ":refs/heads/mai\t1..2\n", "", fail, CodeMaybePushed, false},
		{"another commit", "To x\n \t" + strings.Repeat("9", 40) + ":refs/heads/main\t1..2\n", "", fail, CodeMaybePushed, false},
		{"no report, RPC failed", "", "error: RPC failed; HTTP 403 curl 22 The requested URL returned error: 403\nsend-pack: unexpected disconnect", fail, CodeMaybePushed, false},
		{"no report, a hook's text", "", "remote: fatal: Authentication failed\nremote: The requested URL returned error: 404\nfatal: the remote end hung up unexpectedly", fail, CodeMaybePushed, false},
		{"no report, exit 0", "", "", nil, CodeMaybePushed, false},
		{"refused before sending", "", "fatal: Authentication failed for 'x'", fail, CodeAuthFailed, false},
		{"not found before sending", "", "fatal: repository 'https://h.example/r/' not found", fail, CodeNotFound, false},
	} {
		r := &runner{t: &Transfer{Branch: "main"}, ctx: bg, redact: rs, stderr: []byte(c.stderr)}
		res := r.pushResult([]byte(c.out), c.err, id)
		if res.OK != c.ok || res.Code != c.code {
			t.Errorf("%s: %+v; want ok %v code %q", c.name, res, c.ok, c.code)
		}
	}
	// The ref and flag are matched in git's own line, so a branch whose
	// name holds the secret's text still matches; the reason that leaves
	// is redacted.
	r := &runner{t: &Transfer{Branch: "agent/" + testSecret}, ctx: bg, redact: rs}
	ref := id + ":refs/heads/agent/" + testSecret
	if res := r.pushResult([]byte("To x\n*\t"+ref+"\t[new branch]\n"), nil, id); !res.OK {
		t.Errorf("a branch named like the secret: %+v", res)
	}
	res := r.pushResult([]byte("To x\n!\t"+ref+"\t[remote rejected] (no "+testSecret+")\n"), fail, id)
	if res.Code != CodeRejected || strings.Contains(res.Reason, testSecret) {
		t.Errorf("a refusal naming the secret: %+v", res)
	}
	for _, cause := range []error{errTooLarge, context.DeadlineExceeded, context.Canceled} {
		ctx, cancel := context.WithCancelCause(bg)
		cancel(cause)
		r := &runner{t: &Transfer{Branch: "main"}, ctx: ctx, redact: rs}
		res := r.pushResult(nil, errStopped, id)
		if res.Code != CodeMaybePushed || res.Reason == "" {
			t.Errorf("interrupted by %v: %+v; want maybe_pushed with a reason", cause, res)
		}
	}
}

// TestFailCodeAfterAStop: a stop is answered as the stop, whatever the
// step that noticed it would have answered, except the server's definite
// refusals, which stay.
func TestFailCodeAfterAStop(t *testing.T) {
	rs, _ := redactSet("u", []byte(testSecret))
	ctx, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	<-ctx.Done()
	r := &runner{t: &Transfer{}, ctx: ctx, redact: rs}
	for _, code := range []string{CodeBadBundle, CodeUnreachable, CodeTooLarge, CodeNotFound} {
		if res := r.fail(code, "x"); res.Code != CodeTimedOut {
			t.Errorf("%s after the limit: %+v", code, res)
		}
	}
	for _, code := range []string{CodeRejected, CodeNotFastForward} {
		if res := r.fail(code, "x"); res.Code != code || res.Reason != "x" {
			t.Errorf("%s after the limit: %+v", code, res)
		}
	}
	for _, cause := range []error{errTooLarge, context.DeadlineExceeded} {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)
		r := &runner{t: &Transfer{Branch: "main"}, ctx: ctx, redact: rs}
		const id = "0123456789012345678901234567890123456789"
		for flag, want := range map[string]string{"!": CodeNotFastForward, " ": ""} {
			out := []byte("To x\n" + flag + "\t" + id + ":refs/heads/main\t[rejected] (non-fast-forward)\nDone\n")
			if res := r.pushResult(out, errStopped, id); res.Code != want || (want == "") != res.OK {
				t.Errorf("%q after %v: %+v", flag, cause, res)
			}
		}
	}
}

// TestRedactsHeaderForm: git's standard error is redacted of the secret
// and of base64(user:secret), the form the header carries, for a user
// whose prefix doesn't line the value's own base64 up (oauth2), padded
// or not, standard or URL-safe. The second dummy secret makes the
// URL-safe forms differ from the standard ones.
func TestRedactsHeaderForm(t *testing.T) {
	for _, c := range [][2]string{{"oauth2", testSecret}, {"x-access-token", testSecret}, {"u", testSecret}, {"ab", testSecret},
		{"x-access-token", "DUMMY>NOT?A~SECRET>>"}, {"oauth2", "DUMMY?>~NOT-A-SECRET??"}, {"u", "DUMMY?>~NOT-A-SECRET??"}} {
		user, secret := c[0], c[1]
		rs, err := redactSet(user, []byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		cred := []byte(user + ":" + secret)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			b64 := enc.EncodeToString(cred)
			out, _, err := rs.RedactMax([]byte("remote: denied; you sent Basic "+b64+" and "+secret), -1)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(out), b64[:len(b64)-3]) || strings.Contains(string(out), secret) {
				t.Errorf("%s: not redacted: %q", user, out)
			}
		}
		rs.Clear()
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
		res, err := pushIn(t, f.transfer(t, "x-access-token"), limitCtx(t), bundle, id)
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
	res, err := tr.Fetch(limitCtx(t), out, nil)
	if err != nil || res.OK || res.Code != CodeNotFound {
		t.Fatalf("Fetch: %+v, %v", res, err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a bundle was written")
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
		res, err := pushIn(t, tr, limitCtx(t), bundle, id)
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

// limitCtx is a context with the deadline Push and Fetch require.
func limitCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// pushIn puts the bundle in the run's work/ (work/in/<name>), where the
// service puts the stub's upload, and pushes it; a folder stays a folder.
func pushIn(t *testing.T, tr *Transfer, ctx context.Context, bundle, id string) (Result, error) {
	t.Helper()
	dst := filepath.Join(tr.Work, "in", filepath.Base(bundle))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(bundle); err == nil && fi.IsDir() {
		if err := os.Mkdir(dst, 0o700); err != nil {
			t.Fatal(err)
		}
	} else if b, err := os.ReadFile(bundle); err == nil {
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return tr.Push(ctx, dst, id)
}
