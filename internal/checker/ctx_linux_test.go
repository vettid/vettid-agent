//go:build linux

package checker

// The caller's context reaches every package read (AGENT-LINUX-RUNTIME
// §11.4): a canceled context kills a running rpm or pacman, stops every
// per-file loop at the next file or chunk, and the answer is the context's
// error, which the policy part records as not checked.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/polkitscan"
)

func hasArg(args []string, a string) bool { return slices.Contains(args, a) }

// blockOn wraps run so that a call whose arguments satisfy match blocks until
// its context ends (a program that never answers), and says so.
func blockOn(run func(context.Context, string, ...string) ([]byte, []byte, int, error), match func(args []string) bool,
	started chan<- struct{}, sawEnd *atomic.Bool) func(context.Context, string, ...string) ([]byte, []byte, int, error) {
	return func(ctx context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
		if match(args) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-ctx.Done() // what exec.CommandContext does: the child is killed
			sawEnd.Store(true)
			return nil, nil, -1, ctx.Err()
		}
		return run(ctx, prog, args...)
	}
}

// cancelsRunningProgram runs check with a ctx that is canceled once the
// program is running, and wants the context's error back at once, with the
// program's own context ended.
func cancelsRunningProgram(t *testing.T, started <-chan struct{}, sawEnd *atomic.Bool, check func(ctx context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- check(ctx) }()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the program was never run")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want the context's error", err)
		}
		if got := pkgErrCode(err); got != CodePkgCanceled {
			t.Fatalf("the code is %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a canceled context did not stop the read")
	}
	if !sawEnd.Load() {
		t.Fatal("the running program's context did not end")
	}
}

func TestCancelReachesARunningRpm(t *testing.T) {
	// "-qf" is the owner question, "-q" a package's records (a failure there
	// leaves the package in doubt, which must not hide the cancel).
	for name, match := range map[string]func([]string) bool{
		"owner":   func(a []string) bool { return hasArg(a, "-qf") },
		"records": func(a []string) bool { return hasArg(a, "-q") && !hasArg(a, "-qf") },
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeRpmSys(t)
			a.install("gnome", "/usr/lib/h", "AAAA")
			c := a.checker()
			rp := c.Backends[0].(*Rpm)
			started, saw := make(chan struct{}, 1), new(atomic.Bool)
			// polkitd's own look-up goes through unblocked: only the
			// question about the checked file blocks
			var calls atomic.Int32
			rp.Run = blockOn(rp.Run, func(args []string) bool {
				return match(args) && calls.Add(1) > 1
			}, started, saw)
			cancelsRunningProgram(t, started, saw, func(ctx context.Context) error {
				_, _, err := c.Check(ctx, []PkgInput{{Path: "/usr/lib/h", Kind: PkgHelper}})
				return err
			})
		})
	}
}

func TestCancelReachesARunningPacman(t *testing.T) {
	for name, match := range map[string]func([]string) bool{
		"owner":   func(a []string) bool { return hasArg(a, "-Qqo") },
		"version": func(a []string) bool { return hasArg(a, "-Q") },
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeArch(t)
			a.install("gnome", "/usr/lib/h", "AAAA")
			c := a.checker()
			pm := c.Backends[0].(*Pacman)
			started, saw := make(chan struct{}, 1), new(atomic.Bool)
			var calls atomic.Int32
			pm.Run = blockOn(pm.Run, func(args []string) bool {
				return match(args) && calls.Add(1) > 1
			}, started, saw)
			cancelsRunningProgram(t, started, saw, func(ctx context.Context) error {
				_, _, err := c.Check(ctx, []PkgInput{{Path: "/usr/lib/h", Kind: PkgHelper}})
				return err
			})
		})
	}
}

// The production runner: a canceled context kills the child at once (it
// does not wait for the program's own time limit).
func TestRunProgramKilledByContext(t *testing.T) {
	sleep := "/bin/sleep"
	if _, err := os.Stat(sleep); err != nil {
		sleep = "/usr/bin/sleep"
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, _, _, err := runProgramWith(ctx, 1024, []string{"LC_ALL=C"}, sleep, "60")
	if err == nil {
		t.Fatal("a killed program is not an answer")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the child ran %v after the cancel", d)
	}
}

// Every loop stops at the next file or chunk of a canceled context.

func TestRpmLookupStopsAtTheNextFile(t *testing.T) {
	a := newFakeRpmSys(t)
	for _, p := range []string{"/usr/lib/a", "/usr/lib/b", "/usr/lib/c", "/usr/lib/d"} {
		a.install("gnome", p, "AAAA")
	}
	rp := a.rpm()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var owners int
	run := rp.Run
	rp.Run = func(c context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
		if hasArg(args, "-qf") {
			if owners++; owners == 1 {
				cancel() // the first answer comes back, then the context ends
			}
		}
		return run(c, prog, args...)
	}
	_, err := rp.Lookup(ctx, []string{"/usr/lib/a", "/usr/lib/b", "/usr/lib/c", "/usr/lib/d"})
	if !errors.Is(err, context.Canceled) || owners != 1 {
		t.Fatalf("%v after %d questions", err, owners)
	}
}

func TestPacmanLookupStopsAtTheNextEntry(t *testing.T) {
	a := newFakeArch(t)
	for _, n := range []string{"a", "b", "c", "d"} {
		a.install(n, "/usr/lib/"+n, "AAAA")
	}
	pm := a.pacman()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seen := 0
	pm.scanHook = func(string) {
		if seen++; seen == 1 {
			cancel()
		}
	}
	_, err := pm.Lookup(ctx, []string{"/usr/lib/a"})
	if !errors.Is(err, context.Canceled) || seen != 1 {
		t.Fatalf("%v after %d entries", err, seen)
	}
}

func TestDpkgLookupStopsOnACanceledContext(t *testing.T) {
	f := newFakeSys(t)
	for _, n := range []string{"a", "b", "c"} {
		f.install(n, "/usr/lib/"+n, "AAAA")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.dpkg().Lookup(ctx, []string{"/usr/lib/a"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	// and not canceled it answers, so the check above is the context's
	if m, err := f.dpkg().Lookup(context.Background(), []string{"/usr/lib/a"}); err != nil || len(m["/usr/lib/a"].Owners) != 1 {
		t.Fatalf("%v %v", m, err)
	}
}

func TestDigestFileStopsAtTheNextChunk(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(p, make([]byte, 3*pkgChunk), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, _, err := digestFile(ctx, p, "sha256", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	if _, _, size, _, err := digestFile(context.Background(), p, "sha256", false); err != nil || size != 3*pkgChunk {
		t.Fatalf("%d %v", size, err)
	}
}

func TestCheckStopsAtTheNextInput(t *testing.T) {
	f := newFakeSys(t)
	var in []PkgInput
	for _, n := range []string{"a", "b", "c", "d"} {
		f.install(n, "/usr/lib/"+n, "AAAA")
		in = append(in, PkgInput{Path: "/usr/lib/" + n, Kind: PkgHelper})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, files, err := f.checker().Check(ctx, in); !errors.Is(err, context.Canceled) || files != nil {
		t.Fatalf("%v %v", files, err)
	}
	// a context that ends while the files are judged is not a verdict either
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	be := &ctxBackend{PkgBackend: f.dpkg(), after: cancel}
	c := f.checker()
	c.Backends = []PkgBackend{be}
	if _, files, err := c.Check(ctx, in); !errors.Is(err, context.Canceled) || files != nil {
		t.Fatalf("%v %v", files, err)
	}
}

// ctxBackend calls after once its Lookup of the files (not of polkitd's
// program) has answered.
type ctxBackend struct {
	PkgBackend
	after func()
	n     int
}

func (b *ctxBackend) Lookup(ctx context.Context, paths []string) (map[string]PkgEntry, error) {
	m, err := b.PkgBackend.Lookup(ctx, paths)
	if b.n++; b.n > 1 {
		b.after()
	}
	return m, err
}

// A folder source that counts the files read, and cancels at the first.
type countSource struct {
	reads, opens int
	cancel       func()
}

func (s *countSource) OpenDir(string) (polkitscan.Folder, error) {
	s.opens++
	return &countFolder{s: s}, nil
}

type countFolder struct{ s *countSource }

func (f *countFolder) Names() ([]string, error) {
	return []string{"a.rules", "b.rules", "c.rules"}, nil
}
func (f *countFolder) ReadFile(string, int) ([]byte, error) {
	f.s.reads++
	if f.s.reads == 1 {
		f.s.cancel()
	}
	return []byte("// nothing\n"), nil
}
func (f *countFolder) Check() error { return nil }
func (f *countFolder) Close() error { return nil }

// The scan of polkit's rules stops at the next file, and the policy check
// that was cut short is not checked with the deadline's code and holds no
// digest or finding.
func TestPolicyScanStopsAtTheNextFile(t *testing.T) {
	root := t.TempDir()
	polk := filepath.Join(root, "polk")
	if err := os.MkdirAll(filepath.Join(polk, "etc/polkit-1/rules.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := &countSource{cancel: cancel}
	p := UnbuiltPolicyScan(InputsUnder(polk), filepath.Join(root, "subgid"), filepath.Join(root, "nss"), src, nil)(ctx)
	if src.reads != 1 {
		t.Fatalf("%d files read after the cancel", src.reads)
	}
	if p.Result != ResultNotChecked || !slices.Equal(p.NotChecked, []string{CodePolicyDeadline}) || p.D != "" || len(p.Files) != 0 {
		t.Fatalf("%+v", p)
	}
	// the same with the context ended before the start: no folder is opened
	pre, stop := context.WithCancel(context.Background())
	stop()
	src2 := &countSource{cancel: func() {}}
	q := UnbuiltPolicyScan(InputsUnder(polk), filepath.Join(root, "subgid"), filepath.Join(root, "nss"), src2, nil)(pre)
	if src2.reads != 0 || !slices.Equal(q.NotChecked, []string{CodePolicyDeadline}) {
		t.Fatalf("%d %+v", src2.reads, q)
	}
}

// The package part: a canceled context is "not checked" with the existing
// code and never clear, whichever backend it reaches.
func TestPackagePolicyCanceledIsNotChecked(t *testing.T) {
	a := newFakeRpmSys(t)
	c := a.checker()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	base := func(context.Context) AdminPolicy {
		return AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked, NotChecked: []string{CodePolicyCheck}}}
	}
	p := c.PackagePolicy(base, Inputs{}, []string{"/usr/lib/h"})(ctx)
	if p.Result != ResultNotChecked || !slicesHas(p.NotChecked, CodePkgCanceled) || len(p.Files) != 0 {
		t.Fatalf("%+v", p)
	}
}

// ---- each cancel check stands alone: a test fails if it is taken out

// stopsAfterFirst runs lookup with a context that the first counted program
// call cancels, and wants the context's error and exactly one such call: the
// loop's own check, not the one at the end of Lookup, is what stops it.
func stopsAfterFirst(t *testing.T, calls *int, lookup func() error) {
	t.Helper()
	err := lookup()
	if !errors.Is(err, context.Canceled) || *calls != 1 {
		t.Fatalf("%v after %d questions", err, *calls)
	}
}

func TestPacmanLoopsStopAtTheNextQuestion(t *testing.T) {
	for name, flag := range map[string]string{"owners": "-Qqo", "records": "-Q"} {
		t.Run(name, func(t *testing.T) {
			a := newFakeArch(t)
			a.install("one", "/usr/lib/a", "AAAA")
			a.install("two", "/usr/lib/b", "BBBB")
			a.install("three", "/usr/lib/c", "CCCC")
			pm := a.pacman()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			n := 0
			run := pm.Run
			pm.Run = func(c context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
				if hasArg(args, flag) {
					if n++; n == 1 {
						cancel()
					}
				}
				return run(c, prog, args...)
			}
			stopsAfterFirst(t, &n, func() error {
				_, err := pm.Lookup(ctx, []string{"/usr/lib/a", "/usr/lib/b", "/usr/lib/c"})
				return err
			})
		})
	}
}

func TestRpmRecordsLoopStopsAtTheNextPackage(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("one", "/usr/lib/a", "AAAA")
	a.install("two", "/usr/lib/b", "BBBB")
	rp := a.rpm()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	run := rp.Run
	rp.Run = func(c context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
		if hasArg(args, "-q") && !hasArg(args, "-qf") {
			if n++; n == 1 {
				cancel()
			}
		}
		return run(c, prog, args...)
	}
	stopsAfterFirst(t, &n, func() error {
		_, err := rp.Lookup(ctx, []string{"/usr/lib/a", "/usr/lib/b"})
		return err
	})
}

func TestDpkgLoopsStopMidWay(t *testing.T) {
	for _, loop := range []string{"list", "owner"} {
		t.Run(loop, func(t *testing.T) {
			f := newFakeSys(t)
			f.install("one", "/usr/lib/a", "AAAA")
			f.install("two", "/usr/lib/b", "BBBB")
			d := f.dpkg()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			n := 0
			d.loopHook = func(l, _ string) {
				if l == loop {
					if n++; n == 1 {
						cancel()
					}
				}
			}
			stopsAfterFirst(t, &n, func() error {
				_, err := d.Lookup(ctx, []string{"/usr/lib/a", "/usr/lib/b"})
				return err
			})
		})
	}
}

// WaitLock gives the context's error when the context ended and the read
// failed for it: in prepare (the program was killed) and in the lock probe.
func TestWaitLockCancelIsTheContextsError(t *testing.T) {
	boom := errors.New("killed")
	cancelled := func() context.Context {
		c, cancel := context.WithCancel(context.Background())
		cancel()
		return c
	}
	want := func(t *testing.T, err error) {
		t.Helper()
		if !errors.Is(err, context.Canceled) || pkgErrCode(err) != CodePkgCanceled {
			t.Fatalf("%v", err)
		}
	}
	t.Run("rpm prepare", func(t *testing.T) {
		a := newFakeRpmSys(t)
		rp := a.rpm()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		run := rp.Run
		rp.Run = func(c context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
			if hasArg(args, "-E") {
				cancel()
				return nil, nil, -1, boom
			}
			return run(c, prog, args...)
		}
		want(t, rp.WaitLock(ctx))
	})
	t.Run("rpm lock probe", func(t *testing.T) {
		a := newFakeRpmSys(t)
		rp := a.rpm()
		if err := rp.prepare(context.Background()); err != nil {
			t.Fatal(err)
		}
		rp.Owner++ // the probe now fails, for a reason that is not the context's
		if err := rp.WaitLock(context.Background()); err == nil || errors.Is(err, context.Canceled) {
			t.Fatalf("%v", err)
		}
		want(t, rp.WaitLock(cancelled()))
	})
	t.Run("pacman prepare", func(t *testing.T) {
		a := newFakeArch(t)
		pm := a.pacman()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		run := pm.Run
		pm.Run = func(c context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
			if filepath.Base(prog) == "pacman-conf" {
				cancel()
				return nil, nil, -1, boom
			}
			return run(c, prog, args...)
		}
		want(t, pm.WaitLock(ctx))
	})
	t.Run("pacman lock probe", func(t *testing.T) {
		a := newFakeArch(t)
		pm := a.pacman()
		if err := pm.prepare(context.Background()); err != nil {
			t.Fatal(err)
		}
		pm.Owner++
		if err := pm.WaitLock(context.Background()); err == nil || errors.Is(err, context.Canceled) {
			t.Fatalf("%v", err)
		}
		want(t, pm.WaitLock(cancelled()))
	})
}

// waitCancelBackend cancels once the manager's lock is free, and counts the
// look-ups.
type waitCancelBackend struct {
	PkgBackend
	cancel  func()
	lookups int
}

func (b *waitCancelBackend) WaitLock(ctx context.Context) error {
	err := b.PkgBackend.WaitLock(ctx)
	b.cancel()
	return err
}

func (b *waitCancelBackend) Lookup(ctx context.Context, paths []string) (map[string]PkgEntry, error) {
	b.lookups++
	return b.PkgBackend.Lookup(ctx, paths)
}

// A context that ends after the manager is chosen and its lock is free stops
// Check at its first input: no path is resolved or looked up.
func TestCheckStopsBeforeTheFirstInput(t *testing.T) {
	f := newFakeSys(t)
	var in []PkgInput
	for _, n := range []string{"a", "b", "c"} {
		f.install(n, "/usr/lib/"+n, "AAAA")
		in = append(in, PkgInput{Path: "/usr/lib/" + n, Kind: PkgHelper})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	be := &waitCancelBackend{PkgBackend: f.dpkg(), cancel: cancel}
	c := f.checker()
	c.Backends = []PkgBackend{be}
	_, files, err := c.Check(ctx, in)
	if !errors.Is(err, context.Canceled) || files != nil || be.lookups != 1 { // 1: polkitd's own
		t.Fatalf("%v %v, %d look-ups", files, err, be.lookups)
	}
}

func TestCtxSourceDoesNotOpenWhenCanceled(t *testing.T) {
	src := &countSource{cancel: func() {}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (ctxSource{ctx, src}).OpenDir("/x"); !errors.Is(err, context.Canceled) || src.opens != 0 {
		t.Fatalf("%v, %d opens", err, src.opens)
	}
	if _, err := (ctxSource{context.Background(), src}).OpenDir("/x"); err != nil || src.opens != 1 {
		t.Fatalf("%v, %d opens", err, src.opens)
	}
	// and a file is not read once the context ended
	f, err := (ctxSource{context.Background(), src}).OpenDir("/x")
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	g := ctxFolder{ctx2, f}
	cancel2()
	if _, err := g.ReadFile("a.rules", 10); !errors.Is(err, context.Canceled) || src.reads != 0 {
		t.Fatalf("%v, %d reads", err, src.reads)
	}
}

// Nothing of the policy check is read after its context ended: the clock the
// bounds use is not asked again after the cancel (no digest, no second
// reading of D, no file's digest), and a cancel that comes while the two
// files are digested is the deadline's result too, not a half policy.
func TestPolicyCheckReadsNothingAfterTheCancel(t *testing.T) {
	root := t.TempDir()
	polk := filepath.Join(root, "polk")
	if err := os.MkdirAll(filepath.Join(polk, "etc/polkit-1/rules.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	reads := 0
	old := policyClock
	policyClock = func() (int64, error) { reads++; return Boottime() }
	defer func() { policyClock = old }()
	run := func(ctx context.Context, src polkitscan.Source) AdminPolicy {
		return UnbuiltPolicyScan(InputsUnder(polk), filepath.Join(root, "subgid"), filepath.Join(root, "nss"), src, nil)(ctx)
	}

	// cancel while the rules are read
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	atCancel := -1
	src := &countSource{cancel: func() { atCancel = reads; cancel() }}
	p := run(ctx, src)
	if atCancel < 0 || reads != atCancel || !reflect.DeepEqual(p, NotCheckedPolicy(CodePolicyDeadline)) {
		t.Fatalf("%d clock reads, %d at the cancel: %+v", reads, atCancel, p)
	}

	// cancel at the last clock read of an unhindered run (the second file's
	// digest): the part is the deadline's, not the policy as far as it got
	reads = 0
	run(context.Background(), &countSource{cancel: func() {}})
	total := reads
	reads = 0
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	policyClock = func() (int64, error) {
		if reads++; reads == total {
			cancel2()
		}
		return Boottime()
	}
	if p := run(ctx2, &countSource{cancel: func() {}}); !reflect.DeepEqual(p, NotCheckedPolicy(CodePolicyDeadline)) {
		t.Fatalf("%+v", p)
	}
}

// scanRulesAround says "canceled", not what the cut-short scan made of it.
func TestScanRulesAroundCanceled(t *testing.T) {
	root := t.TempDir()
	polk := filepath.Join(root, "polk")
	if err := os.MkdirAll(filepath.Join(polk, "etc/polkit-1/rules.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	in := InputsUnder(polk)
	d, m, err := Digest(in, func() int64 { t, _ := Boottime(); return t }, int64(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := scanRulesAround(ctx, in, &countSource{cancel: func() {}}, d, m, func() int64 { t, _ := Boottime(); return t })
	if got != UndecidedRules(RulesReasonCanceled) {
		t.Fatalf("%+v", got)
	}
}

// NotCheckedPolicy's reasons follow its code.
func TestNotCheckedPolicyReasons(t *testing.T) {
	for _, c := range []struct {
		code        string
		rules, scan string
	}{
		{CodePolicyDeadline, RulesReasonCanceled, ScanReasonCanceled},
		{CodePolicyManagerUnbuilt, RulesReasonUnset, ScanReasonUnset},
		{CodePolicyConfig, RulesReasonUnset, ScanReasonUnset},
	} {
		p := NotCheckedPolicy(c.code)
		if p.Result != ResultNotChecked || !slices.Equal(p.NotChecked, []string{c.code}) ||
			p.Rules != UndecidedRules(c.rules) || p.Scan != UndecidedScan(c.scan) || p.D != "" || len(p.Files) != 0 {
			t.Fatalf("%s: %+v", c.code, p)
		}
	}
}
