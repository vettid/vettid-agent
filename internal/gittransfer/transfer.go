package gittransfer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vettid/vettid-agent/internal/redact"
)

// The answers' error codes (AGENT-PLAN §4.2, the tool leash.git_transfer).
const (
	CodeNotFastForward = "not_fast_forward"
	CodeRejected       = "rejected"
	CodeMaybePushed    = "maybe_pushed"
	CodeNotFound       = "not_found"
	CodeTooLarge       = "too_large"
	CodeBadBundle      = "bad_bundle"
	CodeRefusedObjects = "refused_objects"
	CodeAuthFailed     = "auth_failed"
	CodeUnreachable    = "unreachable"
	CodeTimedOut       = "timed_out"
	CodeNotProtected   = "git_not_protected"
)

// The limits of AGENT-PLAN §4.9 "Git transfers".
const (
	// MaxWork: the run's work/ folder, watched during every step.
	MaxWork = 2 << 30
	// MaxBundle: a bundle the agent pushes or a fetch returns.
	MaxBundle = 256 << 20
	// maxPushBytes and maxPushObjects: the new objects a push may send.
	maxPushBytes   = 1 << 30
	maxPushObjects = 1_000_000
	// maxStderr: git's standard error in an answer, after redaction.
	maxStderr = 4 << 10
	// maxHave: the commits a fetch's request may name.
	maxHave = 16
)

// Transfer is one fetch or push, as the service runs it once the vault
// has answered (AGENT-PLAN §4.9 "Git transfers", "The run").
type Transfer struct {
	// Git is the pinned launcher (Root and CheckInstallation apply to
	// it); PATH holds its folder only.
	Git string
	// Work is the run's own work/ folder: absolute, the service's own.
	Work string
	// URL and Branch were checked (CheckURL, CheckBranch) and are the
	// ones in the vault's answer.
	URL, Branch string
	// User and Secret sign in: the header is "Authorization: Basic
	// base64(User:Secret)". Secret is the caller's; it is not kept.
	User   string
	Secret []byte
	// Start starts a command as the slot's runner in the run's job; nil
	// starts it as this process (tests).
	Start func(*exec.Cmd) error

	// allowHTTP lets the package's tests use a local http:// server; it
	// can't be set from outside the package.
	allowHTTP bool
	// interval is the size watch's period.
	interval time.Duration
}

// Result is a transfer's answer. OK with Pushed for a push; OK with Tip,
// and Bundle or UpToDate, for a fetch; otherwise Code and Reason, and
// Stderr, git's standard error redacted and cut to 4 KiB.
type Result struct {
	OK       bool
	Pushed   string
	Tip      string
	UpToDate bool
	Bundle   string
	Code     string
	Reason   string
	Stderr   string
}

// step is one git command of a transfer.
type step struct {
	args   []string
	secret bool
	file   bool // the bundle is read: the file transport for this command
	stdin  io.Reader
}

// runner holds what one transfer's commands share.
type runner struct {
	t      *Transfer
	ctx    context.Context
	env    []string
	header string
	redact redact.Set
	stderr []byte
}

func (t *Transfer) repo() string { return filepath.Join(t.Work, "git", "repo.git") }

// prepare makes work/git/{wd,home}, work/tmp and the environment.
func (t *Transfer) prepare(ctx context.Context) (*runner, error) {
	if !filepath.IsAbs(t.Git) || !filepath.IsAbs(t.Work) {
		return nil, errors.New("git transfer: git and work must be absolute paths")
	}
	if _, err := CheckURL(t.URL); err != nil && !(t.allowHTTP && strings.HasPrefix(t.URL, "http://127.0.0.1:")) {
		return nil, err
	}
	if err := CheckBranch(t.Branch); err != nil {
		return nil, err
	}
	if t.User == "" || len(t.Secret) == 0 {
		return nil, errors.New("git transfer: no user or secret")
	}
	for _, d := range []string{filepath.Join(t.Work, "git", "wd"), filepath.Join(t.Work, "git", "home"), filepath.Join(t.Work, "tmp")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("git transfer: %w", err)
		}
	}
	home := filepath.Join(t.Work, "git", "home")
	tmp := filepath.Join(t.Work, "tmp")
	env := []string{
		"PATH=" + filepath.Dir(t.Git),
		"TEMP=" + tmp, "TMP=" + tmp, "TMPDIR=" + tmp,
		"HOME=" + home, "USERPROFILE=" + home,
		"GIT_DIR=" + t.repo(),
		"GIT_CEILING_DIRECTORIES=" + t.Work,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=1", "GCM_INTERACTIVE=never",
	}
	if sr := os.Getenv("SystemRoot"); sr != "" {
		env = append(env, "SystemRoot="+sr)
	}
	cred := append([]byte(t.User+":"), t.Secret...)
	b64 := base64.StdEncoding.EncodeToString(cred)
	clear(cred)
	// The secret and the header's form of it are redacted from every
	// standard error (AGENT-PLAN §4.9, "The answer").
	vs, err := redact.NewRunSet(t.Secret)
	if err != nil {
		return nil, err
	}
	return &runner{t: t, ctx: ctx, env: env, header: "Authorization: Basic " + b64,
		redact: redact.Merge(vs, redact.NewSet([]byte(b64)))}, nil
}

// config is the -c list before every command (AGENT-PLAN §4.9).
func (r *runner) config(file bool) []string {
	c := []string{
		"protocol.allow=never", "protocol.https.allow=always",
		"http.followRedirects=false", "http.proxy=", "http.sslBackend=schannel", "http.sslVerify=true",
		"http.emptyAuth=false", "transfer.bundleURI=false",
		"credential.helper=", "core.askPass=", "core.hooksPath=" + os.DevNull,
		"transfer.fsckObjects=true", "fetch.fsckObjects=true",
		"fetch.recurseSubmodules=false", "push.recurseSubmodules=no", "push.followTags=false",
		"gc.auto=0", "maintenance.auto=false",
	}
	if r.t.allowHTTP {
		c = append(c, "protocol.http.allow=always")
	}
	if file {
		c = append(c, "protocol.file.allow=always")
	}
	out := make([]string, 0, 2*len(c))
	for _, s := range c {
		out = append(out, "-c", s)
	}
	return out
}

// run runs one step and returns its standard output. Its standard error
// is kept (redacted) for the answer.
func (r *runner) run(s step) ([]byte, error) {
	args := append(r.config(s.file), s.args...)
	cmd := exec.Command(r.t.Git, args...)
	cmd.Dir = filepath.Join(r.t.Work, "git", "wd")
	cmd.Env = append([]string(nil), r.env...)
	if s.secret {
		cmd.Env = append(cmd.Env, "GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http."+r.t.URL+".extraHeader", "GIT_CONFIG_VALUE_0="+r.header)
	}
	var out, errb bytes.Buffer
	cmd.Stdout = &limited{w: &out, n: 64 << 20}
	cmd.Stderr = &limited{w: &errb, n: 1 << 20}
	cmd.Stdin = s.stdin
	start := r.t.Start
	if start == nil {
		start = func(c *exec.Cmd) error { return c.Start() }
	}
	if err := start(cmd); err != nil {
		return nil, fmt.Errorf("git transfer: start git: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-r.ctx.Done():
		// The service ends the run's whole job; here the process at least.
		_ = cmd.Process.Kill()
		<-done
		err = context.Cause(r.ctx)
	}
	red, _, _ := r.redact.RedactMax(errb.Bytes(), -1)
	r.stderr = red
	return out.Bytes(), err
}

// limited writes at most n bytes to w and drops the rest.
type limited struct {
	w io.Writer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if l.n > 0 {
		k := min(len(p), l.n)
		_, _ = l.w.Write(p[:k])
		l.n -= k
	}
	return len(p), nil
}

// fail is a Result with code and reason, and the last standard error.
func (r *runner) fail(code, reason string) Result {
	s := r.stderr
	if len(s) > maxStderr {
		s = s[:maxStderr]
	}
	return Result{Code: code, Reason: reason, Stderr: string(s)}
}

// stopped is the code for a run ended from outside: the size watch, the
// time limit or a stop.
func stopped(ctx context.Context) (string, string, bool) {
	if ctx.Err() == nil {
		return "", "", false
	}
	switch c := context.Cause(ctx); {
	case errors.Is(c, errTooLarge):
		return CodeTooLarge, "work/ passed 2 GiB", true
	case errors.Is(c, context.DeadlineExceeded):
		return CodeTimedOut, "the time limit passed", true
	default:
		return CodeTimedOut, "the run was stopped", true
	}
}

var errTooLarge = errors.New("work/ passed its limit")

// watch ends the run when work/ passes MaxWork, measured once a second
// (AGENT-PLAN §4.9: during every step).
func (t *Transfer) watch(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	every := t.interval
	if every == 0 {
		every = time.Second
	}
	go func() {
		tk := time.NewTicker(every)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				if dirSize(t.Work) > MaxWork {
					cancel(errTooLarge)
					return
				}
			}
		}
	}()
	return ctx, func() { cancel(nil) }
}

// dirSize is the bytes of the files under dir (a folder that changes
// meanwhile is measured as found).
func dirSize(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if i, err := d.Info(); err == nil {
				n += i.Size()
			}
		}
		return nil
	})
	return n
}

// classify turns a failed command that talked to the server into a code.
func classify(stderr []byte) string {
	s := strings.ToLower(string(stderr))
	switch {
	case strings.Contains(s, "authentication failed") || strings.Contains(s, "http 401") ||
		strings.Contains(s, "http 403") || strings.Contains(s, "could not read username") ||
		strings.Contains(s, "terminal prompts disabled"):
		return CodeAuthFailed
	case strings.Contains(s, "repository not found") || strings.Contains(s, "http 404"):
		return CodeNotFound
	case strings.Contains(s, "fsck") || strings.Contains(s, "object file") && strings.Contains(s, "corrupt"):
		return CodeRefusedObjects
	default:
		return CodeUnreachable
	}
}

// remoteHeads is ls-remote's refs/heads/* as full names and ids,
// compared by whole name (AGENT-PLAN §4.9, Push step 2).
func (r *runner) remoteHeads() (map[string]string, error) {
	out, err := r.run(step{args: []string{"ls-remote", r.t.URL, "refs/heads/*"}, secret: true})
	if err != nil {
		return nil, err
	}
	heads := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		id, name, ok := strings.Cut(sc.Text(), "\t")
		if !ok || CheckID(id) != nil || !strings.HasPrefix(name, "refs/heads/") {
			continue
		}
		heads[name] = id
	}
	return heads, nil
}

func (r *runner) init(format string) error {
	_, err := r.run(step{args: []string{"init", "-q", "--bare", "--template=", "--ref-format=reftable",
		"--object-format=" + format, r.t.repo()}})
	if err != nil {
		return fmt.Errorf("git transfer: init: %w", err)
	}
	return nil
}

// bundleHeader is a bundle's header: its object format, its
// prerequisites and whether it has a filter.
type bundleHeader struct {
	format  string
	prereqs []string
	filter  bool
}

// readHeader reads a v2 or v3 bundle's header (at most 1 MiB).
func readHeader(path string) (bundleHeader, error) {
	h := bundleHeader{format: "sha1"}
	f, err := os.Open(path)
	if err != nil {
		return h, err
	}
	defer f.Close()
	br := bufio.NewReader(io.LimitReader(f, 1<<20))
	first, err := br.ReadString('\n')
	if err != nil || (first != "# v2 git bundle\n" && first != "# v3 git bundle\n") {
		return h, errors.New("not a v2 or v3 bundle")
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return h, errors.New("the header has no end")
		}
		line = strings.TrimSuffix(line, "\n")
		switch {
		case line == "":
			return h, nil
		case strings.HasPrefix(line, "@object-format="):
			h.format = strings.TrimPrefix(line, "@object-format=")
		case strings.HasPrefix(line, "@filter"):
			h.filter = true
		case strings.HasPrefix(line, "@"):
			return h, fmt.Errorf("an unknown capability %.40q", line)
		case strings.HasPrefix(line, "-"):
			id, _, _ := strings.Cut(line[1:], " ")
			if CheckID(id) != nil {
				return h, errors.New("a prerequisite that is not an id")
			}
			h.prereqs = append(h.prereqs, id)
		}
	}
}

// Push runs a push of the agent's bundle (bundle, in work/) with commit
// id onto the branch, in the order of AGENT-PLAN §4.9 "Push": a failing
// step 1-5 sends nothing.
func (t *Transfer) Push(ctx context.Context, bundle, id string) (Result, error) {
	if err := CheckID(id); err != nil {
		return Result{}, err
	}
	ctx, stop := t.watch(ctx)
	defer stop()
	r, err := t.prepare(ctx)
	if err != nil {
		return Result{}, err
	}
	defer r.redact.Clear()
	fi, err := os.Lstat(bundle)
	if err != nil || !fi.Mode().IsRegular() {
		return r.fail(CodeBadBundle, "the bundle is not a regular file"), nil
	}
	if fi.Size() > MaxBundle {
		return r.fail(CodeTooLarge, "the bundle is over 256 MiB"), nil
	}
	h, err := readHeader(bundle)
	if err != nil {
		return r.fail(CodeBadBundle, err.Error()), nil
	}
	if h.filter {
		return r.fail(CodeBadBundle, "a bundle with a filter is refused"), nil
	}
	if h.format != "sha1" && h.format != "sha256" {
		return r.fail(CodeBadBundle, "an unknown object format"), nil
	}
	if err := r.init(h.format); err != nil {
		return Result{}, err
	}
	// 1. id is named in the bundle.
	out, err := r.run(step{args: []string{"bundle", "list-heads", bundle}})
	if c, why, ok := stopped(ctx); ok {
		return r.fail(c, why), nil
	}
	if err != nil {
		return r.fail(CodeBadBundle, "list-heads failed"), nil
	}
	named := false
	for _, l := range strings.Split(string(out), "\n") {
		if f, _, _ := strings.Cut(l, " "); f == id {
			named = true
		}
	}
	if !named {
		return r.fail(CodeBadBundle, "the commit is not named in the bundle"), nil
	}
	// 2. The server's branch, or every branch for a new one.
	heads, err := r.remoteHeads()
	if c, why, ok := stopped(ctx); ok {
		return r.fail(c, why), nil
	}
	if err != nil {
		return r.fail(classify(r.stderr), "ls-remote failed"), nil
	}
	var tips []string
	if tip, ok := heads["refs/heads/"+t.Branch]; ok {
		_, err = r.run(step{args: []string{"fetch", "-q", "--no-tags", t.URL, "+refs/heads/" + t.Branch + ":refs/r/0"}, secret: true})
		tips = []string{tip}
	} else if len(heads) > 0 {
		_, err = r.run(step{args: []string{"fetch", "-q", "--no-tags", t.URL, "+refs/heads/*:refs/r/*"}, secret: true})
		for _, id := range heads {
			tips = append(tips, id)
		}
	}
	if c, why, ok := stopped(ctx); ok {
		return r.fail(c, why), nil
	}
	if err != nil {
		return r.fail(classify(r.stderr), "the server's branch could not be fetched"), nil
	}
	// 3. The bundle's prerequisites: present, and each an ancestor of a
	// tip fetched in step 2; an empty repository takes none.
	if len(tips) == 0 && len(h.prereqs) > 0 {
		return r.fail(CodeBadBundle, "the repository is empty, and the bundle has prerequisites"), nil
	}
	if _, err := r.run(step{args: []string{"bundle", "verify", "-q", bundle}}); err != nil {
		if c, why, ok := stopped(ctx); ok {
			return r.fail(c, why), nil
		}
		return r.fail(CodeBadBundle, "the bundle's prerequisites are not on the server's branch"), nil
	}
	for _, p := range h.prereqs {
		ok := false
		for _, tip := range tips {
			if _, err := r.run(step{args: []string{"merge-base", "--is-ancestor", p, tip}}); err == nil {
				ok = true
				break
			}
		}
		if !ok {
			return r.fail(CodeBadBundle, "a prerequisite is not on the server's branch"), nil
		}
	}
	// 4. The bundle's objects, with fsck, through the file transport for
	// this command only, with no secret; id must be a commit.
	if _, err := r.run(step{args: []string{"fetch", "-q", "--no-tags", bundle, id}, file: true}); err != nil {
		if c, why, ok := stopped(ctx); ok {
			return r.fail(c, why), nil
		}
		return r.fail(CodeBadBundle, "the bundle's objects were refused"), nil
	}
	if out, err := r.run(step{args: []string{"cat-file", "-t", id}}); err != nil || strings.TrimSpace(string(out)) != "commit" {
		return r.fail(CodeBadBundle, "the pushed object is not a commit"), nil
	}
	// 5. The size of what would be sent.
	if code, why := r.pushSize(id, tips); code != "" {
		return r.fail(code, why), nil
	}
	// 6. The push: one refspec, never forced.
	out, err = r.run(step{args: []string{"push", "--porcelain", t.URL, id + ":refs/heads/" + t.Branch}, secret: true})
	return r.pushResult(ctx, out, err, id), nil
}

// pushSize sums %(objectsize) over rev-list --objects id --not tips
// (AGENT-PLAN §4.9, Push step 5).
func (r *runner) pushSize(id string, tips []string) (string, string) {
	args := []string{"rev-list", "--objects", id}
	if len(tips) > 0 {
		args = append(append(args, "--not"), tips...)
	}
	out, err := r.run(step{args: args})
	if err != nil {
		if c, why, ok := stopped(r.ctx); ok {
			return c, why
		}
		return CodeBadBundle, "rev-list failed"
	}
	var ids bytes.Buffer
	n := 0
	for _, l := range bytes.Split(out, []byte("\n")) {
		if len(l) == 0 {
			continue
		}
		n++
		if n > maxPushObjects {
			return CodeTooLarge, "more than 1,000,000 new objects"
		}
		f, _, _ := bytes.Cut(l, []byte(" "))
		ids.Write(f)
		ids.WriteByte('\n')
	}
	out, err = r.run(step{args: []string{"cat-file", "--batch-check=%(objectsize)"}, stdin: &ids})
	if err != nil {
		return CodeBadBundle, "cat-file failed"
	}
	var sum int64
	for _, l := range strings.Fields(string(out)) {
		v, err := strconv.ParseInt(l, 10, 64)
		if err != nil {
			return CodeBadBundle, "an object's size could not be read"
		}
		sum += v
		if sum > maxPushBytes {
			return CodeTooLarge, "more than 1 GiB of new objects"
		}
	}
	return "", ""
}

// pushResult reads push --porcelain: the server's report for the ref
// decides; with none, an interruption once the update may have been
// sent is maybe_pushed, with the real reason.
func (r *runner) pushResult(ctx context.Context, out []byte, err error, id string) Result {
	dst := "refs/heads/" + r.t.Branch
	for _, l := range strings.Split(string(out), "\n") {
		parts := strings.SplitN(l, "\t", 3)
		if len(parts) < 2 || len(parts[0]) != 1 || !strings.HasSuffix(parts[1], ":"+dst) {
			continue
		}
		summary := ""
		if len(parts) == 3 {
			summary = parts[2]
		}
		switch parts[0] {
		case " ", "*", "=":
			return Result{OK: true, Pushed: id}
		case "!":
			if strings.Contains(summary, "non-fast-forward") || strings.Contains(summary, "fetch first") {
				return r.fail(CodeNotFastForward, summary)
			}
			return r.fail(CodeRejected, summary)
		}
	}
	if _, why, ok := stopped(ctx); ok {
		return r.fail(CodeMaybePushed, why)
	}
	if err == nil {
		return r.fail(CodeMaybePushed, "the server's report was missing")
	}
	switch c := classify(r.stderr); c {
	case CodeAuthFailed, CodeNotFound:
		return r.fail(c, "the push was refused before anything was sent")
	}
	return r.fail(CodeMaybePushed, "the push ended without the server's report")
}

// Fetch runs a fetch of the branch and writes a bundle of what the agent
// lacks to out (in work/), or answers UpToDate; the answer carries the
// branch's tip either way (AGENT-PLAN §4.9 "Fetch").
func (t *Transfer) Fetch(ctx context.Context, out string, have []string) (Result, error) {
	if len(have) > maxHave {
		return Result{}, formErr("have", "at most 16")
	}
	for _, h := range have {
		if err := CheckID(h); err != nil {
			return Result{}, err
		}
	}
	ctx, stop := t.watch(ctx)
	defer stop()
	r, err := t.prepare(ctx)
	if err != nil {
		return Result{}, err
	}
	defer r.redact.Clear()
	heads, err := r.remoteHeads()
	if c, why, ok := stopped(ctx); ok {
		return r.fail(c, why), nil
	}
	if err != nil {
		return r.fail(classify(r.stderr), "ls-remote failed"), nil
	}
	tip, ok := heads["refs/heads/"+t.Branch]
	if !ok {
		return r.fail(CodeNotFound, "the server has no such branch"), nil
	}
	format := "sha1"
	if len(tip) == 64 {
		format = "sha256"
	}
	if err := r.init(format); err != nil {
		return Result{}, err
	}
	ref := "refs/heads/" + t.Branch
	if _, err := r.run(step{args: []string{"fetch", "-q", "--no-tags", t.URL, "+" + ref + ":" + ref}, secret: true}); err != nil {
		if c, why, ok := stopped(ctx); ok {
			return r.fail(c, why), nil
		}
		return r.fail(classify(r.stderr), "the branch could not be fetched"), nil
	}
	var excl []string
	for _, h := range have {
		if o, err := r.run(step{args: []string{"cat-file", "-t", h}}); err != nil || strings.TrimSpace(string(o)) != "commit" {
			continue // not a commit in repo.git: left out
		}
		if h == tip {
			return Result{OK: true, UpToDate: true, Tip: tip}, nil
		}
		if _, err := r.run(step{args: []string{"merge-base", "--is-ancestor", tip, h}}); err == nil {
			return Result{OK: true, UpToDate: true, Tip: tip}, nil
		}
		excl = append(excl, "^"+h)
	}
	args := append([]string{"bundle", "create", "-q", out, ref}, excl...)
	if _, err := r.run(step{args: args}); err != nil {
		if c, why, ok := stopped(ctx); ok {
			return r.fail(c, why), nil
		}
		return Result{}, fmt.Errorf("git transfer: bundle create: %w", err)
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() > MaxBundle {
		_ = os.Remove(out)
		return r.fail(CodeTooLarge, "the bundle is over 256 MiB"), nil
	}
	return Result{OK: true, Tip: tip, Bundle: out}, nil
}
