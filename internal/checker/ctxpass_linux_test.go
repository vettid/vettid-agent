//go:build linux

package checker

// A pass whose context has ended is one result and holds nothing; the context
// has the last word in Check; WritePolicy takes only what was agreed; and a
// program that rpm or pacman runs does not outlive its context
// (AGENT-LINUX-RUNTIME §11.4).

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type ctxKey struct{}

// The caller's context, not a background one, reaches `rpm -E` and
// `pacman-conf` (the first runs of a backend).
func TestContextReachesThePreparingProgram(t *testing.T) {
	ctx := context.WithValue(context.Background(), ctxKey{}, "caller")
	t.Run("rpm -E", func(t *testing.T) {
		a := newFakeRpmSys(t)
		rp := a.rpm()
		seen := false
		run := rp.Run
		rp.Run = func(c context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
			if hasArg(args, "-E") {
				seen = c.Value(ctxKey{}) == "caller"
			}
			return run(c, prog, args...)
		}
		if err := rp.WaitLock(ctx); err != nil || !seen {
			t.Fatalf("%v, caller's context seen: %v", err, seen)
		}
	})
	t.Run("pacman-conf", func(t *testing.T) {
		a := newFakeArch(t)
		pm := a.pacman()
		seen := false
		run := pm.Run
		pm.Run = func(c context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
			if filepath.Base(prog) == "pacman-conf" {
				seen = c.Value(ctxKey{}) == "caller"
			}
			return run(c, prog, args...)
		}
		if err := pm.WaitLock(ctx); err != nil || !seen {
			t.Fatalf("%v, caller's context seen: %v", err, seen)
		}
	})
}

// lockProbeBackend runs after on each successful probe of the lock.
type lockProbeBackend struct {
	PkgBackend
	after func()
}

func (b *lockProbeBackend) LockFree() error {
	err := b.PkgBackend.LockFree()
	b.after()
	return err
}

// A cancel inside the last, successful probe of the lock is not a pass: no
// file, the context's error.
func TestCheckCancelInTheLastProbe(t *testing.T) {
	f := newFakeSys(t)
	f.install("a", "/usr/lib/a", "AAAA")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := f.checker()
	c.Backends = []PkgBackend{&lockProbeBackend{PkgBackend: f.dpkg(), after: cancel}}
	_, files, err := c.Check(ctx, []PkgInput{{Path: "/usr/lib/a", Kind: PkgHelper}})
	if !errors.Is(err, context.Canceled) || files != nil {
		t.Fatalf("%v %v", files, err)
	}
	// uncanceled, the same check is ok
	c.Backends = []PkgBackend{&lockProbeBackend{PkgBackend: f.dpkg(), after: func() {}}}
	if _, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/a", Kind: PkgHelper}}); err != nil || files[0].Status != PkgOK {
		t.Fatalf("%v %v", files, err)
	}
}

// seqCtx says nil to its first ok calls of Err and "canceled" after.
type seqCtx struct {
	context.Context
	mu    sync.Mutex
	ok    int
	calls int
}

func (c *seqCtx) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.calls++; c.calls > c.ok {
		return context.Canceled
	}
	return nil
}

// digestFile checks its context at every chunk: one chunk in, it stops.
func TestDigestFileStopsOneChunkIn(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(p, make([]byte, 3*pkgChunk), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := &seqCtx{Context: context.Background(), ok: 1}
	if _, _, _, _, err := digestFile(ctx, p, "sha256", false); !errors.Is(err, context.Canceled) || ctx.calls > 4 { // stopped at the second look, not after the three chunks
		t.Fatalf("%v after %d looks", err, ctx.calls)
	}
}

// With no folder of its database, a canceled context is the answer and not
// "none here" (dpkg's Lookup), nor "no manager" (Check).
func TestCanceledIsNotNoDatabase(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	d := &Dpkg{Root: root, Owner: uint32(os.Getuid()), LockWait: time.Second, Poll: 20 * time.Millisecond, Now: Boottime, Sleep: sleepCtx}
	dead, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.Lookup(context.Background(), []string{"/x"}); !errors.Is(err, ErrPkgNone) {
		t.Fatalf("%v", err)
	}
	if _, err := d.Lookup(dead, []string{"/x"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	c := &PkgChecker{Root: root, Backends: []PkgBackend{d}, Polkitd: []string{polkitdPath}}
	in := []PkgInput{{Path: "/x", Kind: PkgHelper}}
	if _, _, err := c.Check(context.Background(), in); !errors.Is(err, ErrPkgNoManager) {
		t.Fatalf("%v", err)
	}
	if _, files, err := c.Check(dead, in); !errors.Is(err, context.Canceled) || files != nil {
		t.Fatalf("%v %v", files, err)
	}
}

// dpkg: the owners of one path are looked at one by one, and the context is
// asked between them.
func TestDpkgSumsLoopStopsBetweenOwners(t *testing.T) {
	f := newFakeSys(t)
	f.install("one", "/usr/lib/a", "AAAA")
	f.install("two", "/usr/lib/a", "AAAA")
	d := f.dpkg()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	d.loopHook = func(l, _ string) {
		if l == "sums" {
			if n++; n == 1 {
				cancel()
			}
		}
	}
	stopsAfterFirst(t, &n, func() error {
		_, err := d.Lookup(ctx, []string{"/usr/lib/a"})
		return err
	})
}

// dpkg's WaitLock gives the context's error for a probe that failed when the
// context had ended, as rpm's and pacman's do.
func TestDpkgWaitLockCancelIsTheContextsError(t *testing.T) {
	f := newFakeSys(t)
	d := f.dpkg()
	d.Owner++ // the probe fails, for a reason that is not the context's
	if err := d.WaitLock(context.Background()); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	dead, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.WaitLock(dead); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

// ---- a pass whose context ended is one result

func deadlineOnly(t *testing.T, p AdminPolicy, what string) {
	t.Helper()
	if !reflect.DeepEqual(p, NotCheckedPolicy(CodePolicyDeadline)) {
		t.Fatalf("%s: %+v", what, p)
	}
}

func TestPackagePolicyEndedIsTheDeadlineAndHoldsNothing(t *testing.T) {
	filled := func(context.Context) AdminPolicy { // a base that read everything
		p := clearPolicy(hexD)
		p.Result, p.NotChecked = ResultNotChecked, []string{CodePolicyCheck}
		return p
	}
	newCase := func(t *testing.T) *PkgChecker {
		a := newFakeRpmSys(t)
		a.install("gnome", "/usr/lib/h", "AAAA")
		return a.checker()
	}
	helpers := []string{"/usr/lib/h"}
	// the control: not ended, the pass keeps what it read, and every stage
	// is reached
	c := newCase(t)
	var all []string
	c.stageHook = func(s string) { all = append(all, s) }
	if p := c.PackagePolicy(filled, Inputs{}, helpers)(context.Background()); p.D != hexD || len(p.Files) == 0 {
		t.Fatalf("%+v", p)
	}
	if !slices.Equal(all, []string{"checked", "reduced", "recorded"}) {
		t.Fatalf("%v", all)
	}
	// cancel at a stage (or in the base): the answer is the deadline's, and
	// no later stage is reached
	for _, tc := range []struct {
		at   string // "" is the base
		want []string
	}{
		{"", nil},
		{"checked", []string{"checked"}},
		{"reduced", []string{"checked", "reduced"}},
		{"recorded", []string{"checked", "reduced", "recorded"}},
	} {
		t.Run("ended at "+tc.at, func(t *testing.T) {
			c := newCase(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var got []string
			c.stageHook = func(s string) {
				got = append(got, s)
				if s == tc.at {
					cancel()
				}
			}
			base := filled
			if tc.at == "" {
				base = func(ctx context.Context) AdminPolicy { cancel(); return filled(ctx) }
			}
			deadlineOnly(t, c.PackagePolicy(base, Inputs{}, helpers)(ctx), tc.at)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("stages %v, want %v", got, tc.want)
			}
		})
	}
	t.Run("ended in the actions folders", func(t *testing.T) {
		c := newCase(t)
		root := t.TempDir()
		in := InputsUnder(root)
		if len(actionsDirs(in)) < 2 {
			t.Fatalf("%v", actionsDirs(in))
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var got []string
		c.stageHook = func(s string) {
			got = append(got, s)
			if s == "folder" {
				cancel()
			}
		}
		deadlineOnly(t, c.PackagePolicy(filled, in, nil)(ctx), "folders")
		if !slices.Equal(got, []string{"folder"}) {
			t.Fatalf("stages %v", got)
		}
	})
}

// UnbuiltPolicyScan with a context that ended reads nothing.
func TestPolicyEndedBeforeItStartsReadsNothing(t *testing.T) {
	root := t.TempDir()
	reads := 0
	old := policyClock
	policyClock = func() (int64, error) { reads++; return Boottime() }
	defer func() { policyClock = old }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := UnbuiltPolicyScan(InputsUnder(root), filepath.Join(root, "subgid"), filepath.Join(root, "nss"), &countSource{cancel: func() {}}, nil)(ctx)
	deadlineOnly(t, p, "start")
	if reads != 0 {
		t.Fatalf("%d clock reads", reads)
	}
}

// A cancel that comes after dpkg's last loop is still the answer.
func TestDpkgLookupCancelAtTheEnd(t *testing.T) {
	f := newFakeSys(t)
	f.install("one", "/usr/lib/a", "AAAA")
	d := f.dpkg()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.loopHook = func(l, _ string) {
		if l == "sums" {
			cancel() // the only owner of the only path: no loop is left to ask
		}
	}
	if _, err := d.Lookup(ctx, []string{"/usr/lib/a"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

// What AgreePolicy holds is its own copy: the caller changing its slices
// afterwards changes nothing.
func TestAgreePolicyHoldsACopy(t *testing.T) {
	a, b := clearPolicy(hexD), clearPolicy(hexD)
	g, ok := AgreePolicy(ran(a), ran(b))
	if !ok {
		t.Fatal("they agree")
	}
	b.Files[0].Path = "/usr/bin/changed"
	b.NotChecked = append(b.NotChecked, "x")
	if got := g.Policy(); got.Files[0].Path != "/usr/bin/x" || len(got.NotChecked) != 0 {
		t.Fatalf("%+v", got)
	}
}

// The scan of /etc/subgid cut short by the pass's context is the deadline's
// result, not subgid_canceled or the like, and the digests read are dropped.
func TestPolicyEndedInTheSubgidScan(t *testing.T) {
	fx := newScanFx(t, "alice:100000:10\n")
	polk := filepath.Join(fx.dir, "polk")
	if err := os.MkdirAll(filepath.Join(polk, "etc/polkit-1/rules.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fx.hook = func(int) { cancel() }
	in := InputsUnder(polk)
	in.Root = fx.sc.GroupsRoot // the group sources the scan reads, so it runs
	p := UnbuiltPolicyScan(in, fx.path("subgid"), fx.path("nsswitch.conf"), &countSource{cancel: func() {}}, fx.sc)(ctx)
	if len(fx.calls) == 0 {
		t.Fatal("the scan did not run")
	}
	deadlineOnly(t, p, "subgid scan")
}

// ---- processes of a program that is killed

func pidGone(pid int) bool {
	for i := 0; i < 50; i++ {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func readPid(t *testing.T, p string) int {
	t.Helper()
	for i := 0; i < 100; i++ {
		if b, err := os.ReadFile(p); err == nil && strings.HasSuffix(string(b), "\n") {
			n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			return n
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the program did not write its child's pid")
	return 0
}

func TestRunProgramGroup(t *testing.T) {
	sh := "/bin/sh"
	if _, err := os.Stat(sh); err != nil {
		t.Skip(err)
	}
	env := []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	t.Run("answers as before", func(t *testing.T) {
		out, errb, code, err := runProgramWith(context.Background(), 1024, env, sh, "-c", "echo out; echo err >&2; exit 3")
		if err != nil || code != 3 || string(out) != "out\n" || string(errb) != "err\n" {
			t.Fatalf("%q %q %d %v", out, errb, code, err)
		}
		if _, _, _, err := runProgramWith(context.Background(), 4, env, sh, "-c", "echo toolong"); !errors.Is(err, errPacmanOut) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a cancel kills the child of the program", func(t *testing.T) {
		pf := filepath.Join(t.TempDir(), "pid")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, _, _, err := runProgramWith(ctx, 1024, env, sh, "-c", "sleep 60 & echo $! > "+pf+"; wait")
			done <- err
		}()
		child := readPid(t, pf)
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("%v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the cancel did not return")
		}
		if !pidGone(child) {
			t.Fatalf("the child %d of the killed program is still running", child)
		}
	})
	t.Run("a child that holds the output after exit 1 is an error, and is killed", func(t *testing.T) {
		pf := filepath.Join(t.TempDir(), "pid")
		start := time.Now()
		_, _, code, err := runProgramWith(context.Background(), 1024, env, sh, "-c", "sleep 60 & echo $! > "+pf+"; exit 1")
		if !errors.Is(err, errPacmanStuck) || code == 1 {
			t.Fatalf("code %d, %v", code, err)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("took %v", d)
		}
		if child := readPid(t, pf); !pidGone(child) {
			t.Fatalf("the child %d is still running", child)
		}
	})
	t.Run("a child that holds the output after exit 0 is an error too", func(t *testing.T) {
		if _, _, _, err := runProgramWith(context.Background(), 1024, env, sh, "-c", "sleep 60 & exit 0"); !errors.Is(err, errPacmanStuck) {
			t.Fatalf("%v", err)
		}
	})
}

// A read of the output that fails is an error of the run, whatever the exit,
// unless it is our own limit or our own close of the pipe.
func TestRunProgramReadErrorIsAnError(t *testing.T) {
	sh := "/bin/sh"
	if _, err := os.Stat(sh); err != nil {
		t.Skip(err)
	}
	env := []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	old := copyPipe
	defer func() { copyPipe = old }()
	boom := errors.New("input/output error")
	copyPipe = func(dst io.Writer, src io.Reader) (int64, error) {
		n, _ := io.Copy(dst, src)
		return n, boom
	}
	if _, _, code, err := runProgramWith(context.Background(), 1024, env, sh, "-c", "echo out"); !errors.Is(err, errPacmanRead) || code != -1 {
		t.Fatalf("code %d, %v", code, err)
	}
	// our own close of the pipe is not a failure
	copyPipe = func(dst io.Writer, src io.Reader) (int64, error) {
		n, _ := io.Copy(dst, src)
		return n, os.ErrClosed
	}
	if out, _, code, err := runProgramWith(context.Background(), 1024, env, sh, "-c", "echo out"); err != nil || code != 0 || string(out) != "out\n" {
		t.Fatalf("%q %d %v", out, code, err)
	}
}

// countBackend counts the look-ups and the probes of the lock, and runs
// onLookup after each look-up.
type countBackend struct {
	PkgBackend
	lookups, lockFrees int
	onLookup           func(n int)
}

func (b *countBackend) Lookup(ctx context.Context, paths []string) (map[string]PkgEntry, error) {
	m, err := b.PkgBackend.Lookup(ctx, paths)
	b.lookups++
	if b.onLookup != nil {
		b.onLookup(b.lookups)
	}
	return m, err
}

func (b *countBackend) LockFree() error {
	b.lockFrees++
	return b.PkgBackend.LockFree()
}

// A cancel during the last file, after the files were looked up and judged,
// is the context's error and no file, and the lock is not probed again.
func TestCheckCancelDuringTheLastFile(t *testing.T) {
	f := newFakeSys(t)
	f.install("a", "/usr/lib/a", "AAAA")
	in := []PkgInput{{Path: "/usr/lib/a", Kind: PkgHelper}}
	run := func(ok int) (*countBackend, *seqCtx, error, []PkgFile) {
		ctx := &seqCtx{Context: context.Background(), ok: ok}
		be := &countBackend{PkgBackend: f.dpkg()}
		c := f.checker()
		c.Backends = []PkgBackend{be}
		_, files, err := c.Check(ctx, in)
		return be, ctx, err, files
	}
	// the control, and the number of looks at the context when the file
	// look-up (the second) has answered
	var seen int
	ctx := &seqCtx{Context: context.Background(), ok: 1 << 30}
	be := &countBackend{PkgBackend: f.dpkg()}
	be.onLookup = func(n int) {
		if n == 2 {
			seen = ctx.calls
		}
	}
	c := f.checker()
	c.Backends = []PkgBackend{be}
	if _, files, err := c.Check(ctx, in); err != nil || files[0].Status != PkgOK || seen == 0 {
		t.Fatalf("%v %v %d", files, err, seen)
	}
	// after the look-up: the judge loop's look, two looks inside the file's
	// read (a small file: one chunk, then its end), and then the look after
	// the judged files: that one finds the context ended
	b2, _, err, files := run(seen + 3)
	if !errors.Is(err, context.Canceled) || files != nil || b2.lockFrees != 0 {
		t.Fatalf("%v %v, %d probes of the lock", files, err, b2.lockFrees)
	}
}
