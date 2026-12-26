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
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	// CodeBundleMissing: the fetch reached the server and knows the tip,
	// but no bundle was made; nothing was changed there.
	CodeBundleMissing = "bundle_missing"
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
)

// maxStdout and maxErrRead: what is read of a command's standard output
// and error. Output past maxStdout is an error, never cut silently;
// error past maxErrRead is dropped, its partial tail withheld before
// redaction. Variables for the tests.
var (
	maxStdout  = 64 << 20
	maxErrRead = 1 << 20
)

// endWait: how long run waits for a stopped command after its End; a
// variable for the tests.
var endWait = 10 * time.Second

// lstat reads an entry's size for the size watch; a variable for the
// tests.
var lstat = os.Lstat

// Command is one git command of a transfer, for Start.
type Command struct {
	// Path is git; Args its arguments, Args[0] being Path.
	Path string
	Args []string
	// Env is the whole environment of the command: nothing is added to
	// it and nothing inherited. For the commands that name the server's
	// URL it holds the secret (GIT_CONFIG_VALUE_0), which the service's
	// starter hands over through runstart's WayEnv; the others' hold no
	// secret. No other handle than the three standard ones is inherited.
	Env []string
	// Dir is the working folder.
	Dir string
	// Stdin is nil for none; Stdout and Stderr receive the output.
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

// Process is a started command.
type Process interface {
	// Wait waits for the command to exit and its output to be copied.
	Wait() error
	// End ends whatever is left of the command and every process it
	// started (the run's job), and confirms that nothing is: it is called
	// after every command, once Wait has returned, and on a stop before
	// that (then Wait returns soon after). It may be called more than
	// once. An error means it could not be confirmed that nothing is
	// left: then no further command starts, the Result says so
	// (Unconfirmed), and the caller keeps work/ until a later cleanup
	// confirms it.
	End() error
}

// Starter starts one command as the slot's runner, in the run's job,
// with the run's context: a stop during a start reaches it. It returns
// an error only when no process exists (a definite local failure: the
// command never ran); once one exists it returns it, and its End cleans
// up whatever the start left half done.
type Starter func(ctx context.Context, c Command) (Process, error)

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
	// Unconfirmed, when set, says why a command's end could not be
	// confirmed (Process.End failed, or the command did not end after
	// it): something of the run may be left, and no command started
	// after it. It sits beside the answer: what happened on the server
	// is still answered in OK, Pushed or Code.
	Unconfirmed string
}

// LocalError: a step of the transfer was never started, because git
// could not be started or a previous command's end was not confirmed. A
// definite local failure: nothing of that step reached the server. Push
// and Fetch return it with a Result that carries only Tip (when a fetch
// reached the server) and Unconfirmed.
type LocalError struct{ Reason string }

func (e *LocalError) Error() string { return "git transfer: " + e.Reason }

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
	// tip is the branch's tip once a fetch has read it back.
	tip string
	// unconfirmed: a command's end was not confirmed (Result.Unconfirmed);
	// blocked: a step was not started (LocalError).
	unconfirmed, blocked string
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
// URL-safe, and the secret's base64 inside a longer text at each of the
// three alignments, without the characters that depend on its
// neighbours.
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
	for k := 0; k <= 2; k++ {
		shifted := append(make([]byte, k), secret...)
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			s := enc.EncodeToString(shifted)
			// The first k*8 bits hold the neighbour (0, 2 or 3
			// characters), and the last character may hold the next
			// one's bits.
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
	if _, err := os.Lstat(t.repo()); !errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("git transfer: work/git/repo.git exists: a work/ folder serves one transfer")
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
// §4.9), in this order. fetch.unpackLimit=1 keeps every fetch's objects
// in one pack, never as loose files, so what a command leaves in work\git
// stays a few files for the next command's grant to walk (chosen; not in
// the spec).
var productionConfig = []string{
	"protocol.allow=never", "protocol.https.allow=always",
	"http.followRedirects=false", "http.proxy=", "http.sslBackend=schannel", "http.sslVerify=true",
	"http.emptyAuth=false", "transfer.bundleURI=false",
	"credential.helper=", "core.askPass=", "core.hooksPath=" + os.DevNull,
	"transfer.fsckObjects=true", "fetch.fsckObjects=true", "fetch.unpackLimit=1",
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

// errLocal: the command was not started (runner.blocked says why).
var errLocal = errors.New("git transfer: the command was not started")

// run runs one step and returns its standard output. Its standard error
// is kept, redacted, for the answer. No command starts after a stop.
func (r *runner) run(s step) ([]byte, error) {
	if r.blocked != "" {
		return nil, errLocal
	}
	if r.unconfirmed != "" {
		r.blocked = "a command was not started: the previous one's end was not confirmed"
		return nil, errLocal
	}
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
	p, err := r.t.Start(r.ctx, c)
	if err == nil && p == nil {
		err = errors.New("the starter returned no process")
	}
	if err != nil {
		if r.ctx.Err() != nil {
			// The stop reached the start.
			return nil, errNotStarted
		}
		r.blocked = r.cut([]byte("git could not be started: "+err.Error()), maxReason)
		return nil, errLocal
	}
	done := make(chan error, 1)
	go func() { done <- p.Wait() }()
	select {
	case err = <-done:
	case <-r.ctx.Done():
		endErr := p.End()
		select {
		case <-done:
			if endErr != nil {
				r.unconfirmed = "the stopped command's end was not confirmed"
			}
		case <-time.After(endWait):
			r.unconfirmed = "the stopped command did not end"
		}
		err = errStopped
	}
	// After every command, its job is confirmed empty.
	if endErr := p.End(); endErr != nil && r.unconfirmed == "" {
		r.unconfirmed = "a command's end was not confirmed"
	}
	// A command still writing after its End (endWait passed) writes into
	// buffers no longer read: snapshot copies them under the lock.
	e, eOver := stderr.snapshot()
	if eOver {
		e = e[:len(e)-r.redact.PartialTail(e)]
	}
	r.stderr, _, _ = r.redact.RedactMax(e, -1)
	o, oOver := stdout.snapshot()
	if oOver {
		// A line cut by the limit is not read, as on standard error.
		o = o[:bytes.LastIndexByte(o, '\n')+1]
		if err == nil {
			err = errOverflow
		}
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

// fail is a Result with code and reason, the last standard error, and
// the tip a fetch read. A stop overrides any other code, except
// maybe_pushed, which keeps the stop as its reason, and the server's
// definite refusals (rejected, not_fast_forward), which stay: one place
// decides what a stop is answered as. reason is redacted and cut here.
func (r *runner) fail(code, reason string) Result {
	if c, why, ok := stopped(r.ctx); ok {
		switch code {
		case CodeMaybePushed:
			reason = why
		case CodeRejected, CodeNotFastForward:
		default:
			code, reason = c, why
		}
	}
	return Result{Code: code, Reason: r.cut([]byte(reason), maxReason), Stderr: r.cut(r.stderr, maxStderr), Tip: r.tip}
}

// finish adds what the runner knows to a step's Result: Unconfirmed, and
// a LocalError in place of the answer when a step was never started.
func (r *runner) finish(res Result) (Result, error) {
	if r.blocked != "" {
		return Result{Tip: r.tip, Unconfirmed: r.unconfirmed}, &LocalError{Reason: r.blocked}
	}
	res.Unconfirmed = r.unconfirmed
	return res, nil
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

// rereadTries and rereadWait: how often, and after how long, a
// measurement looks again at a folder it could not list or a file it
// could not read; each wait is twice the one before, at most rereadMax,
// about a second in all (a file being deleted stays unreadable while
// another handle, such as a scanner's, holds it).
const (
	rereadTries = 8
	rereadWait  = 20 * time.Millisecond
	rereadMax   = 200 * time.Millisecond
)

// measureWithin bounds one whole measurement of work/, its rereads
// included: one not done by then counts as not measured, which ends the
// run (chosen; not in the spec). A variable for the tests.
var measureWithin = 10 * time.Second

// rereadAfter is the wait before try i (from 0).
func rereadAfter(i int) time.Duration {
	return min(rereadWait<<i, rereadMax)
}

var (
	errTooLarge   = errors.New("work/ passed its limit")
	errUnmeasured = errors.New("work/ could not be measured")
)

// watch ends the run when work/ passes maxWork, or can't be measured,
// checked once a second (AGENT-PLAN §4.9: during every step). A
// measurement stops as soon as what it has counted passes maxWork, and
// has until one deadline, measureWithin from when the watch began to
// want it, the same for its timer and its answer: the watch ends the
// run at that deadline without waiting for it (one call that hangs, on
// a file a filter holds, say, would hold it), and what that measurement
// answers later does not count. One measurement of a work folder runs
// at a time, across watches (walkers): a tick while one runs starts
// none, and one still hung from an earlier transfer in the same folder
// counts against this watch's deadline. Between two measurements work/
// can grow unseen for up to measureWithin and a tick, about 11 s, by
// what git writes in that time. The returned stop ends the watch and
// waits for it, and up to stopWait for a measurement under way to end
// (one that ends there leaves no folder open for the run's cleanup), not
// for one still hung in a call.
func (t *Transfer) watch(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	every := t.interval
	if every == 0 {
		every = time.Second
	}
	var mine atomic.Pointer[chan struct{}] // the walker this watch started, until it ends
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tk := time.NewTicker(every)
		defer tk.Stop()
		// results has room for the one measurement this watch starts,
		// which never waits to give its answer, read or not.
		results := make(chan error, 1)
		var deadline time.Time
		var timer *time.Timer
		var late <-chan time.Time
		defer func() {
			if timer != nil {
				timer.Stop()
			}
		}()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				if mine.Load() != nil {
					continue // ours is under way
				}
				if late == nil {
					deadline = time.Now().Add(measureWithin)
					timer = time.NewTimer(time.Until(deadline))
					late = timer.C
				}
				done, ok := walkers.start(t.Work)
				if !ok {
					continue // an earlier one is still under way there
				}
				mine.Store(&done)
				go func(deadline time.Time) {
					defer walkers.end(t.Work, done)
					_, err := measureUntil(ctx, t.Work, maxWork, deadline)
					results <- err
				}(deadline)
			case <-late:
				cancel(errUnmeasured)
				return
			case err := <-results:
				mine.Store(nil)
				timer.Stop()
				timer, late = nil, nil
				switch {
				case ctx.Err() != nil:
					return
				case errors.Is(err, errTooLarge):
					cancel(errTooLarge)
					return
				case err != nil:
					cancel(errUnmeasured)
					return
				}
			}
		}
	}()
	return ctx, func() {
		cancel(nil)
		wg.Wait()
		if d := mine.Load(); d != nil {
			select {
			case <-*d:
			case <-time.After(stopWait):
			}
		}
	}
}

// stopWait is how long a watch's stop waits for its measurement under
// way to end (it stops between entries once the watch's context ends).
var stopWait = time.Second

// walkers is the measurement under way in each work folder, across
// watches: a measurement hung in a call outlives its watch, and the
// next transfer in that folder starts none while it lasts.
var walkers = &walkerSet{m: map[string]chan struct{}{}}

type walkerSet struct {
	mu sync.Mutex
	m  map[string]chan struct{}
}

// start claims dir for one measurement: done closes when it ends (end).
// ok false: one is under way there.
func (w *walkerSet) start(dir string) (done chan struct{}, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, busy := w.m[dir]; busy {
		return nil, false
	}
	done = make(chan struct{})
	w.m[dir] = done
	return done, true
}

func (w *walkerSet) end(dir string, done chan struct{}) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.m[dir] == done {
		delete(w.m, dir)
	}
	close(done)
}

// dirSize is measure with no limit.
func dirSize(ctx context.Context, dir string) (int64, error) {
	return measure(ctx, dir, math.MaxInt64)
}

// measure is the bytes of the files under dir. Each size is read from
// the file itself (os.Lstat), never from the folder listing, which on
// Windows shows a file still being written as it was when opened
// (measured: 0 bytes for 50 MiB written). An entry gone between the
// listing and its Lstat, or a folder gone before it was listed, counts
// as nothing (git makes and removes folders while it runs). A folder
// that can't be listed, or a file that can't be read, for another
// reason is looked at again: gone, it counts as nothing; still there, it
// is measured again, up to rereadTries times (on Windows an entry being
// deleted can't be opened for a moment before it is gone). An error
// that stays, or dir itself missing, is an error. It stops with
// errTooLarge as soon as the bytes counted pass limit, and with
// errUnmeasured when the whole measurement passes measureWithin: an
// answer that comes after it (its last call was slow) does not count.
func measure(ctx context.Context, dir string, limit int64) (int64, error) {
	return measureUntil(ctx, dir, limit, time.Now().Add(measureWithin))
}

// measureNow is the clock a measurement's end is judged by; a test
// sets it.
var measureNow = time.Now

// measureUntil is measure with its deadline given.
func measureUntil(ctx context.Context, dir string, limit int64, deadline time.Time) (int64, error) {
	mctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	z := &sizer{ctx: mctx, limit: limit}
	err := z.walk(dir)
	// Judged by the deadline itself: the context's own error can still
	// be nil just after it.
	inTime := measureNow().Before(deadline)
	switch {
	case errors.Is(err, errTooLarge):
	case err == nil && inTime && mctx.Err() == nil:
	case ctx.Err() != nil:
		err = ctx.Err()
	case mctx.Err() != nil:
		err = errors.Join(errUnmeasured, mctx.Err())
	case err == nil: // done, but at or after the deadline
		err = errors.Join(errUnmeasured, context.DeadlineExceeded)
	}
	return z.n, err
}

// sizer is one measurement: its context (with measureWithin), its limit
// and what it has counted.
type sizer struct {
	ctx   context.Context
	limit int64
	n     int64
}

// add counts size; past the limit, errTooLarge.
func (z *sizer) add(size int64) error {
	z.n += size
	if z.n > z.limit {
		return errTooLarge
	}
	return nil
}

// sleep waits d, or until the measurement ends.
func (z *sizer) sleep(d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-z.ctx.Done():
		return z.ctx.Err()
	}
}

func (z *sizer) walk(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		// A stop ends the walk between entries: its waits add up.
		if z.ctx.Err() != nil {
			return z.ctx.Err()
		}
		if err != nil {
			if p == dir {
				return err
			}
			for i := range rereadTries {
				if errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				if serr := z.sleep(rereadAfter(i)); serr != nil {
					return serr
				}
				if _, err = lstat(p); err != nil {
					continue
				}
				// What a failed walk of p counted is taken back before p
				// is walked again.
				before := z.n
				if err = z.walk(p); err == nil {
					return fs.SkipDir
				}
				if errors.Is(err, errTooLarge) || z.ctx.Err() != nil {
					return err
				}
				z.n = before
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		fi, err := lstat(p)
		for i := 0; err != nil && !errors.Is(err, fs.ErrNotExist) && i < rereadTries; i++ {
			// A file being deleted can't be read for a moment (access
			// denied on Windows) before it is gone.
			if serr := z.sleep(rereadAfter(i)); serr != nil {
				return serr
			}
			fi, err = lstat(p)
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		return z.add(fi.Size())
	})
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
//
// ctx must have a deadline (the transfer's one time limit). The bundle
// must be in Work. A LocalError says a step was never started.
func (t *Transfer) Push(ctx context.Context, bundle, id string) (Result, error) {
	if err := CheckID(id); err != nil {
		return Result{}, err
	}
	if err := t.checkRun(ctx, "bundle", bundle); err != nil {
		return Result{}, err
	}
	ctx, stop := t.watch(ctx)
	defer stop()
	r, err := t.prepare(ctx)
	if err != nil {
		return Result{}, err
	}
	defer r.redact.Clear()
	return r.finish(r.push(bundle, id))
}

// checkRun checks what Push and Fetch share: a context with a deadline,
// and a file (the bundle, or out) that is a clean absolute path inside
// Work.
func (t *Transfer) checkRun(ctx context.Context, name, file string) error {
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("git transfer: the context has no deadline")
	}
	if !filepath.IsAbs(file) || filepath.Clean(file) != file || !filepath.IsAbs(t.Work) ||
		!strings.HasPrefix(file, filepath.Clean(t.Work)+string(filepath.Separator)) {
		return formErr(name, "an absolute path inside work/")
	}
	return nil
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
	if errors.Is(err, errNotStarted) || errors.Is(err, errLocal) {
		// Never started: nothing was sent (finish answers errLocal).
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

// pushResult reads push --porcelain. The ref and the flag are matched in
// git's own line; only the text that leaves (the reason) is redacted
// and cut, by fail. The server's report for the ref decides; only
// "[rejected]" and "[remote rejected]" are definite refusals. Without a
// report, a failure before anything was sent (git's own discovery
// failure, no "RPC failed" and no "send-pack:" line) has its own code
// when it is auth_failed or not_found; anything else, an interruption
// included, may have landed: maybe_pushed, with the reason. That
// includes a 500 (or any other error) at the push's discovery, when
// nothing was sent: git's text alone can't tell it from one after the
// pack, so it is answered on the safe side.
func (r *runner) pushResult(out []byte, err error, id string) Result {
	dst := "refs/heads/" + r.t.Branch
	for _, l := range strings.Split(string(out), "\n") {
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
// answer carries the branch's tip, as fetched, either way, and on any
// failure after the fetch (AGENT-PLAN §4.9 "Fetch"). ctx must have a
// deadline. A LocalError says a step was never started.
func (t *Transfer) Fetch(ctx context.Context, out string, have []string) (Result, error) {
	if len(have) > maxHave {
		return Result{}, formErr("have", "at most 16")
	}
	for _, h := range have {
		if err := CheckID(h); err != nil {
			return Result{}, err
		}
	}
	if err := t.checkRun(ctx, "out", out); err != nil {
		return Result{}, err
	}
	ctx, stop := t.watch(ctx)
	defer stop()
	r, err := t.prepare(ctx)
	if err != nil {
		return Result{}, err
	}
	defer r.redact.Clear()
	return r.finish(r.fetch(out, have))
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
	r.tip = tip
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
	// out is the runner's file: the service reads it only through a
	// checked handle, takes its size from that handle and leaves its
	// removal to the run's cleanup, never touching it by name here.
	args := append([]string{"bundle", "create", "-q", out, ref}, excl...)
	if _, err := r.run(step{args: args}); err != nil {
		return r.fail(CodeBundleMissing, "the bundle could not be made")
	}
	return Result{OK: true, Tip: tip, Bundle: out}
}
