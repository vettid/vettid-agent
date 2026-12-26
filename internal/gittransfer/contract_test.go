package gittransfer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// argsHave says whether a command's arguments hold every one of want.
func argsHave(c Command, want ...string) bool {
	for _, w := range want {
		if !slices.Contains(c.Args, w) {
			return false
		}
	}
	return true
}

// noPost fails if a push reached the server.
func noPost(t *testing.T, s *server) {
	t.Helper()
	for _, l := range s.requests() {
		if strings.HasPrefix(l, "POST /site.git/git-receive-pack") {
			t.Fatal("a push was sent")
		}
	}
}

// TestStartFails: a command that could not be started is a definite
// local failure (LocalError), never maybe_pushed, bad_bundle or
// unreachable, and nothing after it starts; a fetch that reached the
// server still answers its tip.
func TestStartFails(t *testing.T) {
	f := newFixture(t)
	base := sh(t, f.srv.repo, "rev-parse", "main")
	for _, at := range []string{"init", "list-heads", "ls-remote", "rev-list", "push"} {
		tr := f.transfer(t, "x-access-token")
		var after []string
		failed := false
		tr.Start = func(sctx context.Context, c Command) (Process, error) {
			if failed {
				after = append(after, c.Args[len(c.Args)-1])
			}
			if argsHave(c, at) {
				failed = true
				return nil, errors.New("CreateProcessWithLogonW: the account is locked out")
			}
			return execStart(sctx, c)
		}
		res, err := pushIn(t, tr, limitCtx(t), f.bundle, f.id)
		var le *LocalError
		if !errors.As(err, &le) || res.Code != "" || res.OK || !strings.Contains(le.Reason, "could not be started") {
			t.Errorf("a start failing at %s: %+v, %v", at, res, err)
		}
		if len(after) != 0 {
			t.Errorf("at %s: commands started after it: %q", at, after)
		}
		if got := sh(t, f.srv.repo, "rev-parse", "main"); got != base {
			t.Fatalf("at %s: the server's main moved", at)
		}
	}
	noPost(t, f.srv)

	// A fetch whose bundle can't be made: the tip it fetched is answered.
	tip := sh(t, f.srv.repo, "rev-parse", "main")
	tr := f.transfer(t, "x-access-token")
	tr.Start = func(sctx context.Context, c Command) (Process, error) {
		if argsHave(c, "bundle", "create") {
			return nil, errors.New("no")
		}
		return execStart(sctx, c)
	}
	res, err := tr.Fetch(limitCtx(t), filepath.Join(tr.Work, "o.bundle"), nil)
	var le *LocalError
	if !errors.As(err, &le) || res.Tip != tip || res.Code != "" {
		t.Errorf("a fetch whose bundle step didn't start: %+v, %v", res, err)
	}
}

// TestStopDuringAStart: the starter gets the run's context; a stop that
// reaches it during a start is the stop (timed_out), not a local failure.
func TestStopDuringAStart(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tr := f.transfer(t, "x-access-token")
	tr.Start = func(sctx context.Context, c Command) (Process, error) {
		if argsHave(c, "ls-remote") {
			go cancel()
			<-sctx.Done()
			return nil, sctx.Err()
		}
		return execStart(sctx, c)
	}
	res, err := pushIn(t, tr, ctx, f.bundle, f.id)
	if err != nil || res.Code != CodeTimedOut {
		t.Fatalf("a stop during a start: %+v, %v", res, err)
	}
}

// endProc is a command whose End is counted and may fail.
type endProc struct {
	Process
	mu    *sync.Mutex
	ends  *int
	err   error
	label string
}

func (p endProc) End() error {
	p.mu.Lock()
	*p.ends++
	p.mu.Unlock()
	if err := p.Process.End(); err != nil {
		return err
	}
	return p.err
}

// TestEndAfterEveryCommand: End runs after every command, success
// included. When it can't confirm the end, no further command starts and
// the Result says so beside the server's answer: a step that never
// started is a LocalError; after the last command (the push) the push's
// own answer stays, with Unconfirmed.
func TestEndAfterEveryCommand(t *testing.T) {
	f := newFixture(t)
	var mu sync.Mutex
	started, ends := 0, 0
	tr := f.transfer(t, "x-access-token")
	tr.Start = func(sctx context.Context, c Command) (Process, error) {
		p, err := execStart(sctx, c)
		if err != nil {
			return nil, err
		}
		started++
		return endProc{Process: p, mu: &mu, ends: &ends}, nil
	}
	f2 := newFixture(t)
	if res, err := pushIn(t, tr, limitCtx(t), f.bundle, f.id); err != nil || !res.OK || res.Unconfirmed != "" {
		t.Fatalf("Push: %+v, %v", res, err)
	}
	if ends < started || started < 8 {
		t.Fatalf("%d commands, %d ends", started, ends)
	}

	for _, at := range []string{"ls-remote", "list-heads"} {
		tr = f2.transfer(t, "x-access-token")
		var after []string
		failed := false
		tr.Start = func(sctx context.Context, c Command) (Process, error) {
			if failed {
				after = append(after, strings.Join(c.Args, " "))
			}
			p, err := execStart(sctx, c)
			if err != nil || !argsHave(c, at) {
				return p, err
			}
			failed = true
			return endProc{Process: p, mu: &mu, ends: new(int), err: errors.New("the job still holds a process")}, nil
		}
		res, err := pushIn(t, tr, limitCtx(t), f2.bundle, f2.id)
		var le *LocalError
		if !errors.As(err, &le) || res.Unconfirmed == "" || res.Code != "" || len(after) != 0 {
			t.Errorf("End failing after %s: %+v, %v, started after: %q", at, res, err, after)
		}
	}
	noPost(t, f2.srv)

	// After the push itself: pushed, and Unconfirmed beside it.
	tr = f2.transfer(t, "x-access-token")
	tr.Start = func(sctx context.Context, c Command) (Process, error) {
		p, err := execStart(sctx, c)
		if err != nil || !argsHave(c, "push") {
			return p, err
		}
		return endProc{Process: p, mu: &mu, ends: new(int), err: errors.New("left over")}, nil
	}
	res, err := pushIn(t, tr, limitCtx(t), f2.bundle, f2.id)
	if err != nil || !res.OK || res.Pushed != f2.id || res.Unconfirmed == "" {
		t.Fatalf("End failing after the push: %+v, %v", res, err)
	}

	// A stopped command whose End fails: Unconfirmed, beside timed_out.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tr = f2.transfer(t, "x-access-token")
	tr.Start = func(sctx context.Context, c Command) (Process, error) {
		if argsHave(c, "list-heads") {
			go cancel()
			return endProc{Process: &fakeProc{c: c, blocked: make(chan struct{})}, mu: &mu, ends: new(int), err: errors.New("left over")}, nil
		}
		return execStart(sctx, c)
	}
	res, err = pushIn(t, tr, ctx, f2.bundle, f2.id)
	if err != nil || res.Code != CodeTimedOut || res.Unconfirmed == "" {
		t.Fatalf("a stop whose End fails: %+v, %v", res, err)
	}
}

// TestRunChecks: a work/ that already holds repo.git, a context with no
// deadline, a bundle or out outside work/, and more than 16 commits in
// have are refused before anything runs.
func TestRunChecks(t *testing.T) {
	ran := false
	base := func() *Transfer {
		return &Transfer{Git: gitPathOr(t), Work: t.TempDir(), URL: "https://h.example/r", Branch: "main",
			User: "u", Secret: []byte(testSecret),
			Start: func(context.Context, Command) (Process, error) { ran = true; return nil, errors.New("no") }}
	}
	id := strings.Repeat("ab", 20)
	tr := base()
	in := filepath.Join(tr.Work, "in.bundle")
	if _, err := tr.Push(context.Background(), in, id); err == nil {
		t.Error("a push with no deadline")
	}
	if _, err := tr.Fetch(context.Background(), filepath.Join(tr.Work, "o.bundle"), nil); err == nil {
		t.Error("a fetch with no deadline")
	}
	for _, p := range []string{filepath.Join(t.TempDir(), "x.bundle"), tr.Work, filepath.Join(tr.Work, "a", "..", "..", "x.bundle"), tr.Work + "x" + string(filepath.Separator) + "b"} {
		if _, err := tr.Push(limitCtx(t), p, id); err == nil {
			t.Errorf("a bundle at %s", p)
		}
		if _, err := tr.Fetch(limitCtx(t), p, nil); err == nil {
			t.Errorf("out at %s", p)
		}
	}
	tr = base()
	os.MkdirAll(filepath.Join(tr.Work, "git", "repo.git"), 0o700)
	if _, err := tr.Fetch(limitCtx(t), filepath.Join(tr.Work, "o.bundle"), nil); err == nil || !strings.Contains(err.Error(), "repo.git") {
		t.Errorf("repo.git there: %v", err)
	}
	have := make([]string, 17)
	for i := range have {
		have[i] = fmt.Sprintf("%040x", i+1)
	}
	if _, err := base().Fetch(limitCtx(t), filepath.Join(t.TempDir(), "o"), have); err == nil {
		t.Error("17 commits in have")
	}
	if ran {
		t.Error("a command ran")
	}
}

// TestFetchLeavesTheBundle: Fetch neither sizes nor removes the bundle
// it names, whatever the limit: the file is the runner's, which the
// service reads only through a checked handle and leaves to the run's
// cleanup.
func TestFetchLeavesTheBundle(t *testing.T) {
	f := newFixture(t)
	old := maxBundle
	t.Cleanup(func() { maxBundle = old })
	maxBundle = 100
	tr := f.transfer(t, "x-access-token")
	out := filepath.Join(tr.Work, "o.bundle")
	res, err := tr.Fetch(limitCtx(t), out, nil)
	if err != nil || !res.OK || res.Bundle != out || res.Tip != sh(t, f.srv.repo, "rev-parse", "main") {
		t.Fatalf("Fetch: %+v, %v", res, err)
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() <= 100 {
		t.Fatalf("the bundle: %v, %v", fi, err)
	}
}

// TestFetchBundleNotMade: a bundle create that fails after the tip is
// known is bundle_missing, with the tip.
func TestFetchBundleNotMade(t *testing.T) {
	f := newFixture(t)
	tr := f.transfer(t, "x-access-token")
	tr.Start = func(sctx context.Context, c Command) (Process, error) {
		if argsHave(c, "bundle", "create") {
			return &fakeProc{c: c, err: errors.New("exit status 128")}, nil
		}
		return execStart(sctx, c)
	}
	res, err := tr.Fetch(limitCtx(t), filepath.Join(tr.Work, "o.bundle"), nil)
	if err != nil || res.OK || res.Code != CodeBundleMissing || res.Tip != sh(t, f.srv.repo, "rev-parse", "main") {
		t.Fatalf("Fetch: %+v, %v", res, err)
	}
}

// TestSizeCountMatchesIds: cat-file giving fewer sizes than ids is
// bad_bundle, and nothing is pushed.
func TestSizeCountMatchesIds(t *testing.T) {
	f := newFixture(t)
	tr := f.transfer(t, "x-access-token")
	tr.Start = func(sctx context.Context, c Command) (Process, error) {
		if argsHave(c, "cat-file", "--batch-check=%(objectsize)") {
			return &fakeProc{c: c, out: []byte("12\n")}, nil
		}
		return execStart(sctx, c)
	}
	res, err := pushIn(t, tr, limitCtx(t), f.bundle, f.id)
	if err != nil || res.Code != CodeBadBundle {
		t.Fatalf("Push: %+v, %v", res, err)
	}
	noPost(t, f.srv)
}

// TestSizeIsOnlyTheNew: the size step counts only the objects the
// server lacks (--glob of the fetched tips): a limit equal to the new
// objects' bytes lets the push through.
func TestSizeIsOnlyTheNew(t *testing.T) {
	f := newFixture(t)
	var sum int64
	for _, o := range strings.Fields(sh(t, f.clone, "rev-list", "--objects", "--no-object-names", "origin/main..main")) {
		var n int64
		fmt.Sscan(sh(t, f.clone, "cat-file", "-s", o), &n)
		sum += n
	}
	old := maxPushBytes
	t.Cleanup(func() { maxPushBytes = old })
	maxPushBytes = sum
	res, err := pushIn(t, f.transfer(t, "x-access-token"), limitCtx(t), f.bundle, f.id)
	if err != nil || !res.OK {
		t.Fatalf("Push with the limit at the new objects' %d bytes: %+v, %v", sum, res, err)
	}
}

// TestRepoForm: repo.git is made without a template (no hooks, no
// description), as reftable, and takes no tags from the server.
func TestRepoForm(t *testing.T) {
	f := newFixture(t)
	sh(t, f.srv.repo, "tag", "v0", "main")
	sh(t, f.srv.repo, "tag", "-a", "-m", "t", "v0a", "main")
	check := func(name string, tr *Transfer) {
		t.Helper()
		repo := filepath.Join(tr.Work, "git", "repo.git")
		for _, p := range []string{"hooks", "description", "info"} {
			if _, err := os.Lstat(filepath.Join(repo, p)); err == nil {
				t.Errorf("%s: repo.git has %s: a template was used", name, p)
			}
		}
		if fi, err := os.Stat(filepath.Join(repo, "reftable")); err != nil || !fi.IsDir() {
			t.Errorf("%s: repo.git is not reftable: %v", name, err)
		}
		if tags := sh(t, tr.Work, "--git-dir="+repo, "for-each-ref", "refs/tags/"); tags != "" {
			t.Errorf("%s: tags taken: %s", name, tags)
		}
	}
	tr := f.transfer(t, "x-access-token")
	if res, err := pushIn(t, tr, limitCtx(t), f.bundle, f.id); err != nil || !res.OK {
		t.Fatalf("Push: %+v, %v", res, err)
	}
	check("push", tr)
	tr = f.transfer(t, "x-access-token")
	if res, err := tr.Fetch(limitCtx(t), filepath.Join(tr.Work, "o.bundle"), nil); err != nil || !res.OK {
		t.Fatalf("Fetch: %+v, %v", res, err)
	}
	check("fetch", tr)
}

// TestOverflowLineHasNoText: push --porcelain cut by the output limit:
// the cut line is not read, so its text never reaches the answer.
func TestOverflowLineHasNoText(t *testing.T) {
	const id = "0123456789012345678901234567890123456789"
	old := maxStdout
	t.Cleanup(func() { maxStdout = old })
	full := "To x\n!\t" + id + ":refs/heads/main\t[rejected] (non-fast-forward) " + testSecret[:10]
	maxStdout = len(full)
	rs, _ := redactSet("u", []byte(testSecret))
	tr := &Transfer{Branch: "main", Git: "git", Work: t.TempDir(),
		Start: func(_ context.Context, c Command) (Process, error) {
			return &fakeProc{c: c, out: []byte(full + testSecret[10:] + "\n")}, nil
		}}
	r := &runner{t: tr, ctx: limitCtx(t), redact: rs}
	res := r.pushStep(id)
	if res.Code != CodeMaybePushed || strings.Contains(res.Reason, "DUMMY") || strings.Contains(res.Reason, "rejected") {
		t.Fatalf("%+v", res)
	}
}

// TestDirSizeChurn: folders that come and go while the walk runs (git
// makes and removes them) are counted as nothing, never an error.
func TestDirSizeChurn(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "keep"), make([]byte, 100), 0o600)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				d := filepath.Join(dir, fmt.Sprintf("tmp_%d_%d", w, i%3), "a", "b")
				os.MkdirAll(d, 0o700)
				os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0o600)
				os.RemoveAll(filepath.Join(dir, fmt.Sprintf("tmp_%d_%d", w, (i+1)%3)))
			}
		}()
	}
	failed := 0
	for range 1000 {
		if n, err := dirSize(context.Background(), dir); err != nil || n < 100 {
			failed++
			if failed < 3 {
				t.Logf("dirSize: %d, %v", n, err)
			}
		}
	}
	close(stop)
	wg.Wait()
	if failed != 0 {
		t.Fatalf("%d of 1000 walks failed", failed)
	}
	if _, err := dirSize(context.Background(), filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing root measured")
	}
	// A folder that stays unreadable is still an error.
	if runtime.GOOS != "windows" && os.Getuid() != 0 {
		locked := filepath.Join(dir, "locked")
		os.Mkdir(locked, 0o700)
		os.Chmod(locked, 0)
		t.Cleanup(func() { os.Chmod(locked, 0o700) })
		if _, err := dirSize(context.Background(), dir); err == nil {
			t.Fatal("an unreadable folder measured")
		}
	}
}

// stuckProc is a command that never ends, whatever End does.
type stuckProc struct{ c Command }

func (stuckProc) Wait() error { select {} }
func (stuckProc) End() error  { return nil }

// TestStoppedCommandDoesNotEnd: a stopped command that hasn't ended
// within endWait leaves the run unconfirmed, beside the stop's code, and
// nothing starts after it.
func TestStoppedCommandDoesNotEnd(t *testing.T) {
	old := endWait
	t.Cleanup(func() { endWait = old })
	endWait = 100 * time.Millisecond
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tr := f.transfer(t, "x-access-token")
	after := 0
	stuck := false
	tr.Start = func(sctx context.Context, c Command) (Process, error) {
		if stuck {
			after++
		}
		if argsHave(c, "list-heads") {
			stuck = true
			go cancel()
			return stuckProc{c}, nil
		}
		return execStart(sctx, c)
	}
	start := time.Now()
	res, err := pushIn(t, tr, ctx, f.bundle, f.id)
	if err != nil || res.Code != CodeTimedOut || !strings.Contains(res.Unconfirmed, "did not end") || after != 0 {
		t.Fatalf("%+v, %v, %d started after", res, err, after)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("took %v", took)
	}
}

// TestLstatRetry: an entry that can't be read for a moment (access
// denied while it is deleted) is read again: counted once readable, as
// nothing once gone; an error that stays is an error.
func TestLstatRetry(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	os.WriteFile(p, make([]byte, 100), 0o600)
	old := lstat
	t.Cleanup(func() { lstat = old })
	denied := &os.PathError{Op: "GetFileAttributesEx", Path: p, Err: os.ErrPermission}
	for name, c := range map[string]struct {
		fail   int  // reads that fail first
		gone   bool // then it is gone
		want   int64
		wantOK bool
	}{
		"readable on the third read": {2, false, 100, true},
		"gone after two reads":       {2, true, 0, true},
		"never readable":             {99, false, 0, false},
	} {
		n := 0
		lstat = func(q string) (os.FileInfo, error) {
			if q != p {
				return old(q)
			}
			n++
			switch {
			case n <= c.fail:
				return nil, denied
			case c.gone:
				return nil, &os.PathError{Op: "GetFileAttributesEx", Path: p, Err: os.ErrNotExist}
			}
			return old(q)
		}
		size, err := dirSize(context.Background(), dir)
		if (err == nil) != c.wantOK || err == nil && size != c.want {
			t.Errorf("%s: %d, %v", name, size, err)
		}
	}
}

// TestSizeWatchStopsBetweenEntries: a stop ends a walk that is waiting
// on unreadable entries, instead of waiting for each in turn.
func TestSizeWatchStopsBetweenEntries(t *testing.T) {
	dir := t.TempDir()
	for i := range 40 {
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%02d", i)), []byte("x"), 0o600)
	}
	old, within := lstat, measureWithin
	t.Cleanup(func() { lstat, measureWithin = old, within })
	measureWithin = time.Minute
	// Each entry is readable only on its fifth read: 300 ms of waits
	// each, about 12 s for the 40.
	var mu sync.Mutex
	reads := map[string]int{}
	lstat = func(q string) (os.FileInfo, error) {
		mu.Lock()
		reads[q]++
		n := reads[q]
		mu.Unlock()
		if q == dir || n > 4 {
			return old(q)
		}
		return nil, &os.PathError{Op: "GetFileAttributesEx", Path: q, Err: os.ErrPermission}
	}
	if n, err := dirSize(context.Background(), dir); err != nil || n != 40 {
		t.Fatalf("without a stop: %d, %v", n, err)
	}
	clear(reads)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	if _, err := dirSize(ctx, dir); err == nil {
		t.Fatal("no error")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the walk took %v after a stop at 50 ms", took)
	}
}

// TestRereadAfter: the rereads back off from rereadWait to rereadMax and
// wait about a second in all, never longer than 2 s.
func TestRereadAfter(t *testing.T) {
	var total time.Duration
	for i := range rereadTries {
		d := rereadAfter(i)
		if d < rereadWait || d > rereadMax || (i > 0 && d < rereadAfter(i-1)) {
			t.Fatalf("try %d waits %v", i, d)
		}
		total += d
	}
	if total < 900*time.Millisecond || total > 2*time.Second {
		t.Fatalf("the rereads wait %v in all", total)
	}
}

// TestMeasureWithin: one measurement has measureWithin in all, its
// rereads included: entries that each stay unreadable for a while make
// it end not measured, at about that time, not after each entry's own
// rereads in turn.
func TestMeasureWithin(t *testing.T) {
	dir := t.TempDir()
	for i := range 40 {
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%02d", i)), []byte("x"), 0o600)
	}
	old, within := lstat, measureWithin
	t.Cleanup(func() { lstat, measureWithin = old, within })
	measureWithin = 200 * time.Millisecond
	var mu sync.Mutex
	reads := map[string]int{}
	lstat = func(q string) (os.FileInfo, error) {
		mu.Lock()
		reads[q]++
		n := reads[q]
		mu.Unlock()
		if q == dir || n > 4 {
			return old(q)
		}
		return nil, &os.PathError{Op: "GetFileAttributesEx", Path: q, Err: os.ErrPermission}
	}
	start := time.Now()
	_, err := dirSize(context.Background(), dir)
	if !errors.Is(err, errUnmeasured) {
		t.Fatalf("a measurement past its time: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("it took %v with %v allowed", took, measureWithin)
	}
	// An entry that stays unreadable: the measurement's end cuts its
	// waits short (about 1.1 s of them in all).
	clear(reads)
	lstat = func(q string) (os.FileInfo, error) {
		if q == dir {
			return old(q)
		}
		return nil, &os.PathError{Op: "GetFileAttributesEx", Path: q, Err: os.ErrPermission}
	}
	measureWithin = 100 * time.Millisecond
	start = time.Now()
	if _, err := dirSize(context.Background(), dir); !errors.Is(err, errUnmeasured) {
		t.Fatalf("an entry never readable: %v", err)
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Fatalf("an entry's waits went on %v past a measurement of %v", took, measureWithin)
	}
}

// TestMeasureStopsOverTheLimit: a measurement stops as soon as what it
// counted passes the limit, without reading the rest.
func TestMeasureStopsOverTheLimit(t *testing.T) {
	dir := t.TempDir()
	for i := range 40 {
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%02d", i)), make([]byte, 10), 0o600)
	}
	old := lstat
	t.Cleanup(func() { lstat = old })
	reads := 0
	lstat = func(q string) (os.FileInfo, error) {
		reads++
		return old(q)
	}
	n, err := measure(context.Background(), dir, 55)
	if !errors.Is(err, errTooLarge) || n != 60 {
		t.Fatalf("over the limit: %d, %v; want errTooLarge at 60", n, err)
	}
	if reads != 6 {
		t.Fatalf("%d files read; want it stopped at the sixth", reads)
	}
	if n, err := measure(context.Background(), dir, 400); err != nil || n != 400 {
		t.Fatalf("at the limit: %d, %v", n, err)
	}
}
