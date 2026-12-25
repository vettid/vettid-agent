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
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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

// The limits of AGENT-PLAN §4.9 "Git transfers". Variables, so that the
// package's tests can use small ones.
var (
	// maxWork: the run's work/ folder, watched during every step.
	maxWork int64 = 2 << 30
	// maxBundle: a bundle the agent pushes or a fetch returns.
	maxBundle int64 = 256 << 20
	// maxPushBytes and maxPushObjects: the new objects a push may send.
	maxPushBytes   int64 = 1 << 30
	maxPushObjects       = 1_000_000
)

const (
	// maxStderr: git's standard error in an answer, after redaction.
	maxStderr = 4 << 10
	// maxReason: the server's text in an answer's Reason, after
	// redaction (chosen; not in the spec).
	maxReason = 256
	// maxHave: the commits a fetch's request may name.
	maxHave = 16
	// endWait: how long run waits for a command after its End.
	endWait = 10 * time.Second
)

// maxStdout and maxErrRead: what is read of a command's standard output
// and error. Output past maxStdout is an error, never cut silently;
// error past maxErrRead is dropped, its partial tail withheld before
// redaction. Variables for the tests.
var (
	maxStdout  = 64 << 20
	maxErrRead = 1 << 20
)

// Command is one git command of a transfer, for Start.
type Command struct {
	// Path is git; Args its arguments, Args[0] being Path.
	Path string
	Args []string
	// Env is the whole environment; Dir the working folder.
	Env []string
	Dir string
	// Stdin is nil for none; Stdout and Stderr receive the output.
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

// Process is a started command.
type Process interface {
	// Wait waits for the command to exit and its output to be copied.
	Wait() error
	// End ends the command and every process it started (the run's
	// job); Wait returns soon after.
	End()
}

// Starter starts one command as the slot's runner, in the run's job.
type Starter func(Command) (Process, error)

// Transfer is one fetch or push, as the service runs it once the vault
// has answered (AGENT-PLAN §4.9 "Git transfers", "The run"). One
// Transfer runs one Push or Fetch; two must not share a Work folder.
type Transfer struct {
	// Git is the pinned launcher, <root>\cmd\git.exe (CheckInstallation
	// applies to it); PATH holds its folder only.
	Git string
	// Work is the run's own work/ folder: absolute, the service's own,
	// removed by the caller afterwards.
	Work string
	// URL and Branch are the ones in the vault's answer; they are
	// checked again here (CheckURL, CheckBranch).
	URL, Branch string
	// User and Secret sign in: the header is "Authorization: Basic
	// base64(User:Secret)". User is the git entry's (1-128 bytes of
	// A-Z a-z 0-9 . _ - + @); Secret is the caller's, not kept.
	User   string
	Secret []byte
	// Start starts a command as the slot's runner in the run's job.
	// Required: there is no default, so no git ever runs as the service.
	Start Starter

	// The package's tests: a local http:// server, and the TLS backend
	// (schannel in production, on every system).
	allowHTTP  bool
	sslBackend string
	// interval is the size watch's period.
	interval time.Duration
}

// Result is a transfer's answer. OK with Pushed for a push; OK with Tip,
// and Bundle or UpToDate, for a fetch; otherwise Code and Reason, and
// Stderr, git's standard error redacted and cut to 4 KiB. Every text
// here that came from git or the server is redacted.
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

// checkUser is the vault's form of a git entry's user.
func checkUser(u string) error {
	if u == "" || len(u) > 128 {
		return formErr("user", "1 to 128 bytes")
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("._-+@", c) >= 0) {
			return formErr("user", "A-Z, a-z, 0-9, . _ - + @")
		}
	}
	return nil
}

// environment is the commands' environment, built from nothing
// (AGENT-PLAN §4.9, "The run"), in this order.
func (t *Transfer) environment() []string {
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
		"LC_ALL=C",
	}
	if sr := os.Getenv("SystemRoot"); sr != "" {
		env = append(env, "SystemRoot="+sr)
	}
	return env
}

// redactSet is the forms of the secret redacted from everything git or
// the server wrote: the secret's own forms (redact.NewRunSet), and the
// header's: base64 of user:secret, padded and not, standard and
// URL-safe, and the secret's base64 at the two other alignments, without
// the characters that depend on its neighbours.
func redactSet(user string, secret []byte) (redact.Set, error) {
	vs, err := redact.NewRunSet(secret)
	if err != nil {
		return redact.Set{}, err
	}
	sets := []redact.Set{vs}
	add := func(s string) {
		if len(s) >= 8 {
			b := []byte(s)
			sets = append(sets, redact.NewSet(b))
			clear(b)
		}
	}
	cred := append([]byte(user+":"), secret...)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		add(enc.EncodeToString(cred))
	}
	clear(cred)
	for k := 1; k <= 2; k++ {
		shifted := append(make([]byte, k), secret...)
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			s := enc.EncodeToString(shifted)
			// The first k*8 bits hold the neighbour (2 or 3 characters),
			// and the last character may hold the next one's bits.
			lead := (k*8 + 5) / 6
			if len(s) > lead+1 {
				add(s[lead : len(s)-1])
			}
		}
		clear(shifted)
	}
	return redact.Merge(sets...), nil
}

// prepare checks the transfer, makes work/git/{wd,home} and work/tmp,
// and the environment.
func (t *Transfer) prepare(ctx context.Context) (*runner, error) {
	if t.Start == nil {
		return nil, errors.New("git transfer: no starter: git never runs as the service")
	}
	if !filepath.IsAbs(t.Git) || !filepath.IsAbs(t.Work) {
		return nil, errors.New("git transfer: git and work must be absolute paths")
	}
	if _, err := CheckURL(t.URL); err != nil && !(t.allowHTTP && strings.HasPrefix(t.URL, "http://127.0.0.1:")) {
		return nil, err
	}
	if err := CheckBranch(t.Branch); err != nil {
		return nil, err
	}
	if err := checkUser(t.User); err != nil {
		return nil, err
	}
	if len(t.Secret) == 0 {
		return nil, errors.New("git transfer: no secret")
	}
	for _, d := range []string{filepath.Join(t.Work, "git", "wd"), filepath.Join(t.Work, "git", "home"), filepath.Join(t.Work, "tmp")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("git transfer: %w", err)
		}
	}
	rs, err := redactSet(t.User, t.Secret)
	if err != nil {
		return nil, err
	}
	cred := append([]byte(t.User+":"), t.Secret...)
	header := "Authorization: Basic " + base64.StdEncoding.EncodeToString(cred)
	clear(cred)
	return &runner{t: t, ctx: ctx, env: t.environment(), header: header, redact: rs}, nil
}

// productionConfig is the -c list before every command (AGENT-PLAN
// §4.9), in this order.
var productionConfig = []string{
	"protocol.allow=never", "protocol.https.allow=always",
	"http.followRedirects=false", "http.proxy=", "http.sslBackend=schannel", "http.sslVerify=true",
	"http.emptyAuth=false", "transfer.bundleURI=false",
	"credential.helper=", "core.askPass=", "core.hooksPath=" + os.DevNull,
	"transfer.fsckObjects=true", "fetch.fsckObjects=true",
	"fetch.recurseSubmodules=false", "push.recurseSubmodules=no", "push.followTags=false",
	"gc.auto=0", "maintenance.auto=false",
}

// config is the -c list for one command: the production list, with the
// tests' changes, and the file transport for the bundle's fetch.
func (r *runner) config(file bool) []string {
	var out []string
	for _, s := range productionConfig {
		if s == "http.sslBackend=schannel" && r.t.sslBackend != "" {
			if r.t.sslBackend == "-" {
				continue
			}
			s = "http.sslBackend=" + r.t.sslBackend
		}
		out = append(out, "-c", s)
	}
	if r.t.allowHTTP {
		out = append(out, "-c", "protocol.http.allow=always")
	}
	if file {
		out = append(out, "-c", "protocol.file.allow=always")
	}
	return out
}

// errOverflow: a command wrote more than maxStdout.
var errOverflow = errors.New("git transfer: a command's output passed its limit")

// errNotStarted: the run was stopped (the size watch, the time limit or
// a stop) before the command started; errStopped: while it ran.
var (
	errNotStarted = errors.New("git transfer: stopped before the command started")
	errStopped    = errors.New("git transfer: stopped")
)

// run runs one step and returns its standard output. Its standard error
// is kept, redacted, for the answer. No command starts after a stop.
func (r *runner) run(s step) ([]byte, error) {
	if r.ctx.Err() != nil {
		return nil, errNotStarted
	}
	stdout := &limited{n: maxStdout}
	stderr := &limited{n: maxErrRead}
	env := append([]string(nil), r.env...)
	if s.secret {
		env = append(env, "GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http."+r.t.URL+".extraHeader", "GIT_CONFIG_VALUE_0="+r.header)
	}
	c := Command{Path: r.t.Git, Args: append(append([]string{r.t.Git}, r.config(s.file)...), s.args...),
		Env: env, Dir: filepath.Join(r.t.Work, "git", "wd"), Stdin: s.stdin, Stdout: stdout, Stderr: stderr}
	p, err := r.t.Start(c)
	if err != nil {
		return nil, fmt.Errorf("git transfer: start git: %w", err)
	}
	if p == nil {
		return nil, errors.New("git transfer: the starter returned no process")
	}
	done := make(chan error, 1)
	go func() { done <- p.Wait() }()
	select {
	case err = <-done:
	case <-r.ctx.Done():
		p.End()
		select {
		case <-done:
		case <-time.After(endWait):
		}
		err = errStopped
	}
	// A command still writing after its End (endWait passed) writes into
	// buffers no longer read: snapshot copies them under the lock.
	e, eOver := stderr.snapshot()
	if eOver {
		e = e[:len(e)-r.redact.PartialTail(e)]
	}
	r.stderr, _, _ = r.redact.RedactMax(e, -1)
	o, oOver := stdout.snapshot()
	if err == nil && oOver {
		err = errOverflow
	}
	return o, err
}

// limited keeps at most n bytes and records whether more came.
type limited struct {
	mu   sync.Mutex
	b    []byte
	n    int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := min(len(p), l.n-len(l.b))
	if k > 0 {
		l.b = append(l.b, p[:k]...)
	}
	if k < len(p) {
		l.over = true
	}
	return len(p), nil
}

func (l *limited) snapshot() ([]byte, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Clone(l.b), l.over
}

// cut redacts s and cuts it to n bytes.
func (r *runner) cut(s []byte, n int) string {
	red, _, _ := r.redact.RedactMax(s, -1)
	if len(red) > n {
		red = red[:n]
	}
	return string(red)
}

// fail is a Result with code and reason, and the last standard error. A
// stop overrides any other code, except maybe_pushed, which keeps the
// stop as its reason: one place decides what a stop is answered as.
func (r *runner) fail(code, reason string) Result {
	if c, why, ok := stopped(r.ctx); ok {
		if code == CodeMaybePushed {
			reason = why
		} else {
			code, reason = c, why
		}
	}
	return Result{Code: code, Reason: r.cut([]byte(reason), maxReason), Stderr: r.cut(r.stderr, maxStderr)}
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
	case errors.Is(c, errUnmeasured):
		return CodeTooLarge, "work/ could not be measured", true
	case errors.Is(c, context.DeadlineExceeded):
		return CodeTimedOut, "the time limit passed", true
	default:
		return CodeTimedOut, "the run was stopped", true
	}
}

var (
	errTooLarge   = errors.New("work/ passed its limit")
	errUnmeasured = errors.New("work/ could not be measured")
)

// watch ends the run when work/ passes maxWork, or can't be measured,
// checked once a second (AGENT-PLAN §4.9: during every step). The
// returned stop ends the watch and waits for it.
func (t *Transfer) watch(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	every := t.interval
	if every == 0 {
		every = time.Second
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tk := time.NewTicker(every)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				n, err := dirSize(t.Work)
				switch {
				case err != nil:
					cancel(errUnmeasured)
					return
				case n > maxWork:
					cancel(errTooLarge)
					return
				}
			}
		}
	}()
	return ctx, func() { cancel(nil); wg.Wait() }
}

// dirSize is the bytes of the files under dir. Each size is read from
// the file itself (os.Lstat), never from the folder listing, which on
// Windows shows a file still being written as it was when opened
// (measured: 0 bytes for 50 MiB written). A folder that can't be listed
// is an error; a file gone meanwhile counts as nothing.
func dirSize(dir string) (int64, error) {
	var n int64
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		n += fi.Size()
		return nil
	})
	return n, err
}

// discovery turns git's failure to reach the server, before anything was
// sent, into a code. Lines the server or its hooks wrote ("remote: ...")
// are not read: their text must not choose the code.
func discovery(stderr []byte) string {
	var own []string
	for _, l := range strings.Split(string(stderr), "\n") {
		if !strings.HasPrefix(l, "remote:") {
			own = append(own, l)
		}
	}
	s := strings.ToLower(strings.Join(own, "\n"))
	switch {
	case strings.Contains(s, "fatal: authentication failed") || strings.Contains(s, "returned error: 401") ||
		strings.Contains(s, "returned error: 403") || strings.Contains(s, "could not read username") ||
		strings.Contains(s, "terminal prompts disabled"):
		return CodeAuthFailed
	case strings.Contains(s, "returned error: 404") || strings.Contains(s, "' not found") && strings.Contains(s, "fatal: repository '"):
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
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		id, name, ok := strings.Cut(sc.Text(), "\t")
		if !ok || CheckID(id) != nil || !strings.HasPrefix(name, "refs/heads/") {
			continue
		}
		heads[name] = id
	}
	if err := sc.Err(); err != nil {
		return nil, errOverflow
	}
	return heads, nil
}

// localTips is the commits the fetch stored under prefix in repo.git,
// read after it: the server's branch may have moved since ls-remote.
func (r *runner) localTips(prefix string) ([]string, error) {
	out, err := r.run(step{args: []string{"for-each-ref", "--format=%(objectname)", prefix}})
	if err != nil {
		return nil, err
	}
	var tips []string
	for _, l := range strings.Fields(string(out)) {
		if CheckID(l) != nil {
			return nil, fmt.Errorf("git transfer: for-each-ref gave %.80q", l)
		}
		tips = append(tips, l)
	}
	return tips, nil
}

func (r *runner) init(format string) error {
	_, err := r.run(step{args: []string{"init", "-q", "--bare", "--template=", "--ref-format=reftable",
		"--object-format=" + format, r.t.repo()}})
	return err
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

// Push runs a push of the agent's bundle (an absolute path) with commit
// id onto the branch, in the order of AGENT-PLAN §4.9 "Push": a failing
// step 1-5 sends nothing.
func (t *Transfer) Push(ctx context.Context, bundle, id string) (Result, error) {
	if err := CheckID(id); err != nil {
		return Result{}, err
	}
	if !filepath.IsAbs(bundle) {
		return Result{}, formErr("bundle", "an absolute path")
	}
	ctx, stop := t.watch(ctx)
	defer stop()
	r, err := t.prepare(ctx)
	if err != nil {
		return Result{}, err
	}
	defer r.redact.Clear()
	return r.push(bundle, id), nil
}

func (r *runner) push(bundle, id string) Result {
	t := r.t
	fi, err := os.Lstat(bundle)
	if err != nil || !fi.Mode().IsRegular() {
		return r.fail(CodeBadBundle, "the bundle is not a regular file")
	}
	if fi.Size() > maxBundle {
		return r.fail(CodeTooLarge, "the bundle is over 256 MiB")
	}
	h, err := readHeader(bundle)
	if err != nil {
		return r.fail(CodeBadBundle, err.Error())
	}
	if h.filter {
		return r.fail(CodeBadBundle, "a bundle with a filter is refused")
	}
	if h.format != "sha1" && h.format != "sha256" {
		return r.fail(CodeBadBundle, "an unknown object format")
	}
	if err := r.init(h.format); err != nil {
		return r.fail(CodeBadBundle, "the repository could not be made")
	}
	// 1. id is named in the bundle.
	out, err := r.run(step{args: []string{"bundle", "list-heads", bundle}})
	if err != nil {
		return r.fail(CodeBadBundle, "list-heads failed")
	}
	named := false
	for _, l := range strings.Split(string(out), "\n") {
		if f, _, _ := strings.Cut(l, " "); f == id {
			named = true
		}
	}
	if !named {
		return r.fail(CodeBadBundle, "the commit is not named in the bundle")
	}
	// 2. The server's branch, or every branch for a new one; the tips
	// are read back from what was fetched.
	heads, err := r.remoteHeads()
	if errors.Is(err, errOverflow) {
		return r.fail(CodeTooLarge, "the server lists more branches than can be read")
	}
	if err != nil {
		return r.fail(discovery(r.stderr), "ls-remote failed")
	}
	if _, ok := heads["refs/heads/"+t.Branch]; ok {
		_, err = r.run(step{args: []string{"fetch", "-q", "--no-tags", t.URL, "+refs/heads/" + t.Branch + ":refs/r/0"}, secret: true})
	} else if len(heads) > 0 {
		_, err = r.run(step{args: []string{"fetch", "-q", "--no-tags", t.URL, "+refs/heads/*:refs/r/*"}, secret: true})
	}
	if err != nil {
		return r.fail(discovery(r.stderr), "the server's branch could not be fetched")
	}
	tips, err := r.localTips("refs/r/")
	if err != nil {
		return r.fail(CodeBadBundle, "the fetched branches could not be read")
	}
	// 3. The bundle's prerequisites: present, and each an ancestor of a
	// fetched tip; an empty repository takes none.
	if len(tips) == 0 && len(h.prereqs) > 0 {
		return r.fail(CodeBadBundle, "the repository is empty, and the bundle has prerequisites")
	}
	if _, err := r.run(step{args: []string{"bundle", "verify", "-q", bundle}}); err != nil {
		return r.fail(CodeBadBundle, "the bundle's prerequisites are not on the server's branch")
	}
	for _, p := range h.prereqs {
		out, err := r.run(step{args: []string{"for-each-ref", "--count=1", "--format=%(objectname)", "--contains=" + p, "refs/r/"}})
		if err != nil || strings.TrimSpace(string(out)) == "" {
			return r.fail(CodeBadBundle, "a prerequisite is not on the server's branch")
		}
	}
	// 4. The bundle's objects, with fsck, through the file transport for
	// this command only, with no secret; id must be a commit.
	if _, err := r.run(step{args: []string{"fetch", "-q", "--no-tags", bundle, id}, file: true}); err != nil {
		return r.fail(CodeBadBundle, "the bundle's objects were refused")
	}
	if out, err := r.run(step{args: []string{"cat-file", "-t", id}}); err != nil || strings.TrimSpace(string(out)) != "commit" {
		return r.fail(CodeBadBundle, "the pushed object is not a commit")
	}
	// 5. The size of what would be sent.
	if code, why := r.pushSize(id); code != "" {
		return r.fail(code, why)
	}
	return r.pushStep(id)
}

// pushStep is step 6: one refspec, never forced. Not started after a
// stop (timed_out, nothing sent); once started, a stop may come after
// the update was sent (pushResult).
func (r *runner) pushStep(id string) Result {
	out, err := r.run(step{args: []string{"push", "--porcelain", r.t.URL, id + ":refs/heads/" + r.t.Branch}, secret: true})
	if errors.Is(err, errNotStarted) {
		return r.fail(CodeTimedOut, "stopped before the push")
	}
	return r.pushResult(out, err, id)
}

// pushSize sums %(objectsize) over rev-list --objects id --not the
// fetched tips (AGENT-PLAN §4.9, Push step 5). The tips are given by
// --glob, never on the command line, which has a length limit.
func (r *runner) pushSize(id string) (string, string) {
	out, err := r.run(step{args: []string{"rev-list", "--objects", "--no-object-names", id, "--not", "--glob=refs/r/*"}})
	switch {
	case errors.Is(err, errOverflow):
		return CodeTooLarge, "more new objects than can be counted"
	case err != nil:
		return CodeBadBundle, "rev-list failed"
	}
	ids := strings.Fields(string(out))
	if len(ids) > maxPushObjects {
		return CodeTooLarge, "more than 1,000,000 new objects"
	}
	if len(ids) == 0 {
		return "", ""
	}
	in := strings.Join(ids, "\n") + "\n"
	out, err = r.run(step{args: []string{"cat-file", "--batch-check=%(objectsize)"}, stdin: strings.NewReader(in)})
	if err != nil {
		return CodeBadBundle, "cat-file failed"
	}
	sizes := strings.Fields(string(out))
	if len(sizes) != len(ids) {
		return CodeBadBundle, "not every object's size could be read"
	}
	var sum int64
	for _, l := range sizes {
		v, err := strconv.ParseInt(l, 10, 64)
		if err != nil || v < 0 {
			return CodeBadBundle, "an object's size could not be read"
		}
		sum += v
		if sum > maxPushBytes {
			return CodeTooLarge, "more than 1 GiB of new objects"
		}
	}
	return "", ""
}

// pushResult reads push --porcelain, redacted before it is parsed. The
// server's report for the ref decides; only "[rejected]" and "[remote
// rejected]" are definite refusals. Without a report, a failure before
// anything was sent (git's own discovery failure, no "RPC failed" and no
// "send-pack:" line) has its own code; anything else, an interruption
// included, may have landed: maybe_pushed, with the reason.
func (r *runner) pushResult(out []byte, err error, id string) Result {
	red, _, _ := r.redact.RedactMax(out, -1)
	dst := "refs/heads/" + r.t.Branch
	for _, l := range strings.Split(string(red), "\n") {
		parts := strings.SplitN(l, "\t", 3)
		if len(parts) < 2 || len(parts[0]) != 1 || parts[1] != id+":"+dst {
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
			switch {
			case strings.HasPrefix(summary, "[rejected]") && (strings.Contains(summary, "non-fast-forward") || strings.Contains(summary, "fetch first")):
				return r.fail(CodeNotFastForward, summary)
			case strings.HasPrefix(summary, "[rejected]"), strings.HasPrefix(summary, "[remote rejected]"):
				return r.fail(CodeRejected, summary)
			}
			return r.fail(CodeMaybePushed, summary)
		}
	}
	if _, _, ok := stopped(r.ctx); ok {
		return r.fail(CodeMaybePushed, "")
	}
	e := string(r.stderr)
	if err != nil && !strings.Contains(e, "RPC failed") && !strings.Contains(e, "send-pack:") {
		if c := discovery(r.stderr); c == CodeAuthFailed || c == CodeNotFound {
			return r.fail(c, "the push was refused before anything was sent")
		}
	}
	return r.fail(CodeMaybePushed, "the push ended without the server's report")
}

// Fetch runs a fetch of the branch and writes a bundle of what the agent
// lacks to out (an absolute path in work/), or answers UpToDate; the
// answer carries the branch's tip, as fetched, either way (AGENT-PLAN
// §4.9 "Fetch").
func (t *Transfer) Fetch(ctx context.Context, out string, have []string) (Result, error) {
	if len(have) > maxHave {
		return Result{}, formErr("have", "at most 16")
	}
	for _, h := range have {
		if err := CheckID(h); err != nil {
			return Result{}, err
		}
	}
	if !filepath.IsAbs(out) {
		return Result{}, formErr("out", "an absolute path")
	}
	ctx, stop := t.watch(ctx)
	defer stop()
	r, err := t.prepare(ctx)
	if err != nil {
		return Result{}, err
	}
	defer r.redact.Clear()
	return r.fetch(out, have), nil
}

func (r *runner) fetch(out string, have []string) Result {
	t := r.t
	heads, err := r.remoteHeads()
	if errors.Is(err, errOverflow) {
		return r.fail(CodeTooLarge, "the server lists more branches than can be read")
	}
	if err != nil {
		return r.fail(discovery(r.stderr), "ls-remote failed")
	}
	first, ok := heads["refs/heads/"+t.Branch]
	if !ok {
		return r.fail(CodeNotFound, "the server has no such branch")
	}
	format := "sha1"
	if len(first) == 64 {
		format = "sha256"
	}
	if err := r.init(format); err != nil {
		return r.fail(CodeUnreachable, "the repository could not be made")
	}
	ref := "refs/heads/" + t.Branch
	if _, err := r.run(step{args: []string{"fetch", "-q", "--no-tags", t.URL, "+" + ref + ":" + ref}, secret: true}); err != nil {
		return r.fail(discovery(r.stderr), "the branch could not be fetched")
	}
	tips, err := r.localTips(ref)
	if err != nil || len(tips) != 1 {
		return r.fail(CodeUnreachable, "the fetched branch could not be read")
	}
	tip := tips[0]
	var excl []string
	for _, h := range have {
		if o, err := r.run(step{args: []string{"cat-file", "-t", h}}); err != nil || strings.TrimSpace(string(o)) != "commit" {
			if r.ctx.Err() != nil {
				return r.fail(CodeTimedOut, "")
			}
			continue // not a commit in repo.git: left out
		}
		if h == tip {
			return Result{OK: true, UpToDate: true, Tip: tip}
		}
		if _, err := r.run(step{args: []string{"merge-base", "--is-ancestor", tip, h}}); err == nil {
			return Result{OK: true, UpToDate: true, Tip: tip}
		}
		excl = append(excl, "^"+h)
	}
	args := append([]string{"bundle", "create", "-q", out, ref}, excl...)
	if _, err := r.run(step{args: args}); err != nil {
		_ = os.Remove(out)
		return r.fail(CodeUnreachable, "the bundle could not be made")
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() > maxBundle {
		_ = os.Remove(out)
		return r.fail(CodeTooLarge, "the bundle is over 256 MiB")
	}
	return Result{OK: true, Tip: tip, Bundle: out}
}
