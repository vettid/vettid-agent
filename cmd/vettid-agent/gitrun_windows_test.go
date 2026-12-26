package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/filexfer"
	"github.com/vettid/vettid-agent/internal/gittransfer"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

// gitStandIn stands in for runstart's start, a run's wait and its end in
// the lease, recording what each was given.
type gitStandIn struct {
	mu     sync.Mutex
	specs  []runstart.Spec
	ends   []error // each EndOne's startErr
	endErr error   // what EndOne answers
	refuse error   // what Start answers, with no run
	stdout string
}

func useGitStandIn(t *testing.T) *gitStandIn {
	t.Helper()
	s := &gitStandIn{stdout: "out\n"}
	origWait, origEnd := runWait, leaseEndOne
	t.Cleanup(func() { runWait, leaseEndOne = origWait, origEnd })
	startProgram = func(spec runstart.Spec) (*runstart.Run, error) {
		s.mu.Lock()
		cp := spec
		cp.Env = slices.Clone(spec.Env)
		cp.Value = bytes.Clone(spec.Value)
		s.specs = append(s.specs, cp)
		refuse, stdout := s.refuse, s.stdout
		s.mu.Unlock()
		clear(spec.Password)
		spec.AfterLogon(0, nil)
		if refuse != nil {
			return nil, refuse
		}
		outR, outW, _ := os.Pipe()
		errR, errW, _ := os.Pipe()
		outW.Write([]byte(stdout))
		outW.Close()
		errW.Close()
		return &runstart.Run{Stdout: outR, Stderr: errR, Deadline: time.Now().Add(spec.Limit)}, nil
	}
	runWait = func(*runstart.Run) func(time.Duration) (uint32, error) {
		return func(time.Duration) (uint32, error) { return 0, nil }
	}
	leaseEndOne = func(l *runslots.Lease, r *runstart.Run, startErr, _ error) (runstart.EndResult, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.ends = append(s.ends, startErr)
		if s.endErr == nil {
			standInEnded(l)
		}
		return runstart.EndResult{JobEmpty: true, JobEnded: true}, s.endErr
	}
	return s
}

// standInEnded does for a stand-in of a confirmed EndOne what the real
// one does to the lease: its run is no longer the one a later Done ends.
func standInEnded(l *runslots.Lease) { _ = l.Started(nil) }

func gitCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// run starts c in g and waits for it, as gittransfer does.
func runCmd(t *testing.T, g *gitLease, ctx context.Context, c gittransfer.Command) (error, error) {
	t.Helper()
	p, err := g.Start(ctx, c)
	if err != nil {
		return err, nil
	}
	werr := p.Wait()
	return werr, p.End()
}

// A transfer's commands run in one lease: each its own run, ended
// (EndOne) before the next; the slot stays taken from the first to
// Close, and no other Take gets it; the secret reaches only the command
// that has it, and only through WayEnv; standard input through
// WayStdin; the command's whole environment, its folder and the time
// left are given; Close ends the lease and frees the slot.
func TestGitLeaseRunsInTurn(t *testing.T) {
	f := newRunFixture(t)
	s := useGitStandIn(t)
	g, o, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatalf("reserveGit: %+v", o)
	}
	work := g.Work()
	wd := filepath.Join(work, "git", "wd")
	base := []string{"PATH=x", "HOME=" + work}
	secretEnv := append(slices.Clone(base), "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.https://h/r.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic DUMMY")
	ctx := gitCtx(t)
	var out bytes.Buffer
	cmds := []gittransfer.Command{
		{Path: g.Git(), Args: []string{g.Git(), "init", "-q"}, Env: base, Dir: wd},
		{Path: g.Git(), Args: []string{g.Git(), "ls-remote", "https://h/r"}, Env: secretEnv, Dir: wd, Stdout: &out},
		{Path: g.Git(), Args: []string{g.Git(), "cat-file", "--batch-check"}, Env: base, Dir: wd, Stdin: strings.NewReader("ids\n")},
	}
	for i, c := range cmds {
		if werr, eerr := runCmd(t, g, ctx, c); werr != nil || eerr != nil {
			t.Fatalf("command %d: %v, %v", i, werr, eerr)
		}
		if len(s.ends) != i+1 {
			t.Fatalf("command %d: %d ends", i, len(s.ends))
		}
		if st := f.ss.slots.Status(); st[g.rr.lease.Slot()-1].State != runslots.InUse {
			t.Fatalf("command %d: the slot is %v", i, st[g.rr.lease.Slot()-1].State)
		}
	}
	if out.String() != "out\n" {
		t.Errorf("standard output %q", out.String())
	}
	for i, sp := range s.specs {
		for _, kv := range sp.Env {
			if strings.Contains(kv, "DUMMY") {
				t.Errorf("command %d: the secret in its environment: %q", i, kv)
			}
		}
		if sp.Cwd != wd || sp.Limit <= 0 || sp.Limit > time.Minute || sp.Stop == nil {
			t.Errorf("command %d: cwd %s, limit %v", i, sp.Cwd, sp.Limit)
		}
	}
	if sp := s.specs[1]; sp.Way != runstart.WayEnv || sp.SecretName != gitSecretVar || string(sp.Value) != "Authorization: Basic DUMMY" ||
		!slices.Equal(sp.Env, secretEnv[:len(secretEnv)-1]) {
		t.Errorf("the URL's command: way %v %s %q, env %q", sp.Way, sp.SecretName, sp.Value, sp.Env)
	}
	for _, i := range []int{0, 2} {
		if sp := s.specs[i]; sp.Way == runstart.WayEnv || !slices.Equal(sp.Env, base) {
			t.Errorf("command %d: way %v, env %q", i, sp.Way, sp.Env)
		}
	}
	if sp := s.specs[2]; sp.Way != runstart.WayStdin || string(sp.Value) != "ids\n" {
		t.Errorf("standard input: way %v, %q", sp.Way, sp.Value)
	}
	if _, err := f.ss.slots.Take(false); err != nil {
		t.Fatalf("the other slot: %v", err)
	}
	if _, err := f.ss.slots.Take(false); !errors.Is(err, runslots.ErrNoFreeSlot) {
		t.Fatalf("a third Take: %v", err)
	}
	if err := g.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if st := f.ss.slots.Status(); st[g.rr.lease.Slot()-1].State != runslots.Free {
		t.Fatalf("after Close the slot is %v", st[g.rr.lease.Slot()-1].State)
	}
	if _, err := g.Start(ctx, cmds[0]); !errors.Is(err, errGitLeaseOver) {
		t.Fatalf("a command after Close: %v", err)
	}
}

// A refusal after the program's resume (Started), or with its cleanup
// pending, is a process, never a start error: its Wait gives the
// refusal, its End ends it in the lease. A refusal before anything ran
// is a start error, and the lease goes on.
func TestGitLeaseRefusals(t *testing.T) {
	f := newRunFixture(t)
	s := useGitStandIn(t)
	g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatal("reserveGit")
	}
	defer g.Close()
	c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "x"}, Env: []string{"PATH=x"}, Dir: g.Work()}
	ctx := gitCtx(t)
	for _, re := range []*runstart.Error{
		{Step: runstart.StepSecretWrite, Started: true, Err: errors.New("after the resume")},
		{Step: runstart.StepLauncherResume, Pending: true, Err: errors.New("cleanup pending")},
	} {
		s.refuse = re
		p, err := g.Start(ctx, c)
		if err != nil || p == nil {
			t.Fatalf("%v: a start error %v", re, err)
		}
		if werr := p.Wait(); !errors.Is(werr, re) {
			t.Fatalf("Wait: %v", werr)
		}
		p.End()
		p.End()
		if n := len(s.ends); s.ends[n-1] != re {
			t.Fatalf("EndOne got %v", s.ends[n-1])
		}
	}
	n := len(s.ends)
	s.refuse = &runstart.Error{Step: runstart.StepSignIn, Err: errors.New("before anything ran")}
	if p, err := g.Start(ctx, c); err == nil || p != nil {
		t.Fatalf("a refusal before the run: %v, %v", p, err)
	}
	if len(s.ends) != n+1 {
		t.Fatal("the refusal's cleanup was not ended in the lease")
	}
	s.refuse = nil
	if werr, eerr := runCmd(t, g, ctx, c); werr != nil || eerr != nil {
		t.Fatalf("the lease did not go on: %v, %v", werr, eerr)
	}
}

// An end the lease can't confirm ends it: nothing starts after it, and
// Close says why the slot is not free.
func TestGitLeaseUnconfirmed(t *testing.T) {
	f := newRunFixture(t)
	s := useGitStandIn(t)
	g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatal("reserveGit")
	}
	c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "x"}, Env: []string{"PATH=x"}, Dir: g.Work()}
	s.endErr = runslots.ErrEndNotConfirmed
	if _, eerr := runCmd(t, g, gitCtx(t), c); !errors.Is(eerr, runslots.ErrEndNotConfirmed) {
		t.Fatalf("End: %v", eerr)
	}
	starts := len(s.specs)
	if _, err := g.Start(gitCtx(t), c); !errors.Is(err, errGitLeaseOver) || len(s.specs) != starts {
		t.Fatalf("a command after an unconfirmed end: %v", err)
	}
	if err := g.Close(); !errors.Is(err, runslots.ErrEndNotConfirmed) {
		t.Fatalf("Close: %v", err)
	}
}

// Refused before anything is started: another program than the git
// held, the secret's variable twice, the secret with standard input, no
// deadline.
func TestGitLeaseRefusesBadCommands(t *testing.T) {
	f := newRunFixture(t)
	s := useGitStandIn(t)
	g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatal("reserveGit")
	}
	defer g.Close()
	good := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "x"}, Env: []string{"PATH=x"}, Dir: g.Work()}
	other := good
	other.Path, other.Args = `C:\Windows\System32\cmd.exe`, []string{`C:\Windows\System32\cmd.exe`}
	twice := good
	twice.Env = []string{"GIT_CONFIG_VALUE_0=a", "GIT_CONFIG_VALUE_0=b"}
	both := good
	both.Env, both.Stdin = []string{"GIT_CONFIG_VALUE_0=a"}, strings.NewReader("x")
	for name, c := range map[string]gittransfer.Command{"another program": other, "the secret twice": twice, "secret and stdin": both} {
		if _, err := g.Start(gitCtx(t), c); err == nil {
			t.Errorf("%s: started", name)
		}
	}
	if _, err := g.Start(context.Background(), good); err == nil {
		t.Error("no deadline: started")
	}
	if len(s.specs) != 0 {
		t.Fatalf("%d starts", len(s.specs))
	}
}

// gitJobFixture is a reserved transfer, the store, and a push's bundle
// taken from it.
type gitJobFixture struct {
	f     *runFixture
	s     *gitStandIn
	g     *gitLease
	store *filexfer.Store
	j     *gitJob
}

func newGitJob(t *testing.T, op string, bundle []byte) *gitJobFixture {
	t.Helper()
	f := newRunFixture(t)
	s := useGitStandIn(t)
	origCheck := checkInstallation
	t.Cleanup(func() { checkInstallation = origCheck })
	checkInstallation = func(context.Context, string) error { return nil }
	store, err := filexfer.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	g, o, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatalf("reserveGit: %+v", o)
	}
	c := mcp.GitCall{ItemID: testRunItem, FieldID: "pw", Op: op, URL: "https://github.com/acme/site.git", Branch: "main", Seconds: 60}
	j := &gitJob{g: g, c: c, store: store, user: testMemberSID}
	if bundle != nil {
		ref, err := store.Receive(testMemberSID, int64(len(bundle)), sha256.Sum256(bundle), bytes.NewReader(bundle))
		if err != nil {
			t.Fatal(err)
		}
		if j.bundle, err = store.Take(ref, testMemberSID); err != nil {
			t.Fatal(err)
		}
		j.c.ID, j.c.BundleRef = strings.Repeat("ab", 20), ref
	}
	return &gitJobFixture{f: f, s: s, g: g, store: store, j: j}
}

// gitValue is the vault's answer for the call, its git as given.
func gitValue(git *request.RunGitAnswer) *request.Result {
	return &request.Result{Op: request.OpRun, Run: &request.RunValue{ItemID: testRunItem, FieldID: "pw", Value: []byte("S3cret"), Git: git}}
}

// slotFree says whether the fixture's slot is free again.
func (x *gitJobFixture) slotFree() bool {
	return x.f.ss.slots.Status()[x.g.rr.lease.Slot()-1].State == runslots.Free
}

// A transfer is refused, and nothing starts, when the vault's answer has
// no git or one that differs from the request, when git's installation
// is refused (git_not_protected), or when the bundle read back differs
// from what was received. On each, the value is wiped, the slot freed
// and the bundle released.
func TestGitTransferRefusedBeforeStart(t *testing.T) {
	good := &request.RunGitAnswer{Op: "push", URL: "https://github.com/acme/site.git", Branch: "main", User: "x-access-token"}
	for _, tc := range []struct {
		name  string
		git   *request.RunGitAnswer
		setup func(x *gitJobFixture)
		code  string // the error's code, or the answer's error
		text  string
	}{
		{"no git", nil, nil, "run_failed", TextGitAnswer},
		{"another branch", &request.RunGitAnswer{Op: "push", URL: good.URL, Branch: "dev", User: "u"}, nil, "run_failed", TextGitAnswer},
		{"another op", &request.RunGitAnswer{Op: "fetch", URL: good.URL, Branch: "main", User: "u"}, nil, "run_failed", TextGitAnswer},
		{"installation", good, func(x *gitJobFixture) {
			checkInstallation = func(context.Context, string) error { return gittransfer.ErrNotProtected }
		}, "git_not_protected", TextGitNotProtected},
		{"bundle changed", good, func(x *gitJobFixture) {
			if err := os.WriteFile(x.j.bundle.Path, []byte("another bundle!"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "run_failed", TextGitBundleChanged},
		{"bundle changed, same length", good, func(x *gitJobFixture) {
			if err := os.WriteFile(x.j.bundle.Path, []byte("the bundlE"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "run_failed", TextGitBundleChanged},
		{"bundle grew", good, func(x *gitJobFixture) {
			if err := os.WriteFile(x.j.bundle.Path, []byte("the bundle and more"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "run_failed", TextGitBundleChanged},
		// A copy that can't be written (here, its name is taken, as a full
		// disk would fail it) is a transfer not run, not a changed bundle.
		{"the copy can't be written", good, func(x *gitJobFixture) {
			if err := os.WriteFile(filepath.Join(x.g.rr.lease.Folders.Path(runfolders.In), gitPushName), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "run_failed", TextGitNotRun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newGitJob(t, "push", []byte("the bundle"))
			if tc.setup != nil {
				tc.setup(x)
			}
			res := gitValue(tc.git)
			v := res.Run.Value
			a, err := x.j.transferWith(context.Background(), res)
			(&gitKeptJob{j: x.j}).release(true)
			code, text := codeOf(err)
			if a != nil {
				code, text = a.Error, a.Reason
			}
			if code != tc.code || text != tc.text {
				t.Fatalf("answer %+v, error %v", a, err)
			}
			if len(x.s.specs) != 0 {
				t.Fatalf("%d commands started", len(x.s.specs))
			}
			if !bytes.Equal(v, make([]byte, len(v))) {
				t.Error("the value was not wiped")
			}
			if !x.slotFree() {
				t.Error("the slot was not freed")
			}
			if _, err := os.Stat(x.j.bundle.Path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the bundle was not released: %v", err)
			}
		})
	}
}

// A push whose first command can't be started (after the service read
// the bundle's header) sends nothing, and is answered as not run; the
// slot is freed.
func TestGitTransferNotStarted(t *testing.T) {
	x := newGitJob(t, "push", []byte("# v2 git bundle\n"+strings.Repeat("ab", 20)+" refs/heads/main\n\nPACK"))
	x.s.refuse = &runstart.Error{Step: runstart.StepSignIn, Err: errors.New("no logon")}
	a, err := x.j.transferWith(context.Background(), gitValue(&request.RunGitAnswer{Op: "push", URL: "https://github.com/acme/site.git", Branch: "main", User: "u"}))
	if code, text := codeOf(err); code != "run_failed" || text != TextGitNotRun || a != nil {
		t.Fatalf("%+v, %v", a, err)
	}
	if !x.slotFree() {
		t.Error("the slot was not freed")
	}
}

// A stop during a start: runstart is given the stop (Spec.Stop), and a
// refusal it answers with its cleanup pending is a process, whose End
// ends it in the lease. After the stop, no further command starts.
func TestGitLeaseStopDuringStart(t *testing.T) {
	f := newRunFixture(t)
	s := useGitStandIn(t)
	g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatal("reserveGit")
	}
	defer g.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	inStart := make(chan struct{})
	startProgram = func(spec runstart.Spec) (*runstart.Run, error) {
		clear(spec.Password)
		spec.AfterLogon(0, nil)
		close(inStart)
		<-spec.Stop // the stop reaches the start
		return nil, &runstart.Error{Step: runstart.StepLauncherResume, Pending: true, Err: errors.New("stopped during the start")}
	}
	c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "ls-remote"}, Env: []string{"PATH=x"}, Dir: g.Work()}
	go func() { <-inStart; cancel() }()
	p, err := g.Start(ctx, c)
	if err != nil || p == nil {
		t.Fatalf("a stop during a start: %v; want a process", err)
	}
	if werr := p.Wait(); werr == nil {
		t.Error("Wait: no error")
	}
	if err := p.End(); err != nil {
		t.Fatalf("End: %v", err)
	}
	if n := len(s.ends); n != 1 || s.ends[0] == nil {
		t.Fatalf("ends %v", s.ends)
	}
	starts := len(s.specs)
	if _, err := g.Start(ctx, c); err == nil {
		t.Fatal("a command started after the stop")
	}
	if len(s.specs) != starts {
		t.Error("the start was attempted")
	}
}

// A git command refused because the run account is not denied scheduled
// tasks holds runs as a run's start does: the transfer starts no further
// command, and the next run is refused before it starts. Task folders
// that could not be read refuse that command only.
func TestGitLeaseTaskDenyHolds(t *testing.T) {
	for _, missing := range []bool{true, false} {
		f := newRunFixture(t)
		s := useGitStandIn(t)
		cause := errors.New("the task folder C:\\Windows\\Tasks could not be read: Access is denied.")
		if missing {
			cause = fmt.Errorf("%w: C:\\Windows\\Tasks has no deny entry for it", taskdeny.ErrMissing)
		}
		s.refuse = &runstart.Error{Step: runstart.StepTaskDeny, Err: cause}
		g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
		if !ok {
			t.Fatal("reserveGit")
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "ls-remote"}, Env: []string{"PATH=x"}, Dir: g.Work()}
		if _, err := g.Start(ctx, c); err == nil {
			t.Fatalf("missing %v: the refused command started", missing)
		}
		s.refuse = nil
		p, err := g.Start(ctx, c)
		if (err != nil) != missing {
			t.Errorf("missing %v: a second command: %v", missing, err)
		}
		if p != nil {
			// Ended as a transfer ends each command.
			p.Wait()
			if err := p.End(); err != nil {
				t.Errorf("missing %v: the second command's end: %v", missing, err)
			}
		}
		cancel()
		work := g.Work()
		g.Close()
		// The lease ends: the slot is not kept in use, work\ is gone and a
		// share can hold the slots.
		if st := f.ss.slots.Status()[g.rr.lease.Slot()-1].State; st == runslots.InUse {
			t.Errorf("missing %v: after Close the slot is still in use", missing)
		}
		if _, err := os.Lstat(work); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("missing %v: work\\ after Close: %v", missing, err)
		}
		if release, err := f.ss.shareHoldRuns(); err != nil {
			t.Errorf("missing %v: a share after Close: %v", missing, err)
		} else {
			release()
		}
		_, held := f.ss.taskHeld()
		if held != missing {
			t.Errorf("missing %v: runs held %v", missing, held)
		}
		o := f.ss.startRunFiles(context.Background(), f.h, f.prog, nil, time.Second, runFiles{})
		if heldRun := o.Err != nil && strings.HasPrefix(o.Err.Error(), "runs are held: "); heldRun != missing {
			t.Errorf("missing %v: the next run: %v", missing, o.Err)
		}
	}
}

// A stopped command whose job holds a process that keeps the outputs
// open (a child of git's): Wait ends the run first, which ends that
// process and closes the outputs, then finishes them; it returns well
// within the readers' wait, not after it.
func TestGitProcStopEndsBeforeOutputs(t *testing.T) {
	f := newRunFixture(t)
	s := useGitStandIn(t)
	var held *os.File
	startProgram = func(spec runstart.Spec) (*runstart.Run, error) {
		clear(spec.Password)
		spec.AfterLogon(0, nil)
		outR, outW, _ := os.Pipe()
		errR, errW, _ := os.Pipe()
		errW.Close()
		held = outW // a child still holds standard output
		s.mu.Lock()
		s.specs = append(s.specs, spec)
		s.mu.Unlock()
		return &runstart.Run{Stdout: outR, Stderr: errR, Deadline: time.Now().Add(spec.Limit)}, nil
	}
	runWait = func(*runstart.Run) func(time.Duration) (uint32, error) {
		return func(d time.Duration) (uint32, error) {
			time.Sleep(d)
			return 0, runstart.ErrNotExited
		}
	}
	ended := false
	leaseEndOne = func(l *runslots.Lease, _ *runstart.Run, startErr, _ error) (runstart.EndResult, error) {
		ended = true
		standInEnded(l)
		held.Close() // the job's end ends the child
		return runstart.EndResult{JobEmpty: true, JobEnded: true}, nil
	}
	g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatal("reserveGit")
	}
	defer g.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "fetch"}, Env: []string{"PATH=x"}, Dir: g.Work(), Stdout: io.Discard, Stderr: io.Discard}
	p, err := g.Start(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	start := time.Now()
	werr := p.Wait()
	if d := time.Since(start); d > readerWait/2 {
		t.Fatalf("Wait took %v after the stop; the run was not ended first", d)
	}
	if !errors.Is(werr, context.Canceled) || !ended {
		t.Fatalf("Wait: %v, ended %v", werr, ended)
	}
	if err := p.End(); err != nil {
		t.Fatal(err)
	}
}

// A command started and never ended (its caller stopped between the
// start and the end), and a command whose end panics: after Close the
// slot is neither in use nor free while the command's run may still
// run; the lease's Done ended it (here a stand-in run, whose end can't
// be confirmed).
func TestGitLeaseCloseEndsAStartedCommand(t *testing.T) {
	for _, panics := range []bool{false, true} {
		f := newRunFixture(t)
		useGitStandIn(t)
		var logged bytes.Buffer
		if panics {
			leaseEndOne = func(*runslots.Lease, *runstart.Run, error, error) (runstart.EndResult, error) {
				panic("an end that panics")
			}
			f.ss.log = slog.New(slog.NewTextHandler(&logged, nil))
		}
		g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
		if !ok {
			t.Fatal("reserveGit")
		}
		ctx := gitCtx(t)
		c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "init", "-q"}, Env: []string{"PATH=x"}, Dir: g.Work()}
		p, err := g.Start(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		if panics {
			p.Wait()
			if err := p.End(); !errors.Is(err, runslots.ErrEndNotConfirmed) {
				t.Fatalf("an end that panics: %v", err)
			}
			// Its type and its calls, from the panic's site; never its value.
			if l := logged.String(); !strings.Contains(l, "stack=") || !strings.Contains(l, "gitrun_windows_test.go:") || strings.Contains(l, "an end that panics") {
				t.Errorf("the end's panic was logged as %q", l)
			}
		}
		g.Close()
		if st := f.ss.slots.Status()[g.rr.lease.Slot()-1].State; st != runslots.OutOfUse {
			t.Errorf("panics %v: after Close the slot is %v; want out of use", panics, st)
		}
	}
}

// The same order for a start refused after the resume with its cleanup
// pending, whose job holds a process keeping standard output open: Wait
// finishes the refusal's cleanup first (which ends that process), then
// the outputs, well within the readers' wait.
func TestGitProcRefusalEndsBeforeOutputs(t *testing.T) {
	f := newRunFixture(t)
	s := useGitStandIn(t)
	var held *os.File
	startProgram = func(spec runstart.Spec) (*runstart.Run, error) {
		clear(spec.Password)
		spec.AfterLogon(0, nil)
		outR, outW, _ := os.Pipe()
		errR, errW, _ := os.Pipe()
		errW.Close()
		held = outW // a child still holds standard output
		spec.Output(outR, errR)
		s.mu.Lock()
		s.specs = append(s.specs, spec)
		s.mu.Unlock()
		return nil, &runstart.Error{Step: runstart.StepCwdAfterResume, Started: true, Pending: true, Err: errors.New("a check after the resume")}
	}
	ended := false
	leaseEndOne = func(l *runslots.Lease, _ *runstart.Run, startErr, _ error) (runstart.EndResult, error) {
		ended = true
		standInEnded(l)
		held.Close() // the cleanup's end of the job ends the child
		return runstart.EndResult{JobEmpty: true, JobEnded: true}, nil
	}
	g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatal("reserveGit")
	}
	defer g.Close()
	c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "fetch"}, Env: []string{"PATH=x"}, Dir: g.Work(), Stdout: io.Discard, Stderr: io.Discard}
	p, err := g.Start(gitCtx(t), c)
	if err != nil || p == nil {
		t.Fatalf("a refusal after the resume: %v; want a process", err)
	}
	start := time.Now()
	werr := p.Wait()
	if d := time.Since(start); d > readerWait/2 {
		t.Fatalf("Wait took %v; the cleanup was not finished first", d)
	}
	if werr == nil || !ended {
		t.Fatalf("Wait: %v, ended %v", werr, ended)
	}
	if err := p.End(); err != nil {
		t.Fatal(err)
	}
}

// A hold that begins during a transfer (another slot's run) is read
// before the next command: it does not start, nor any after it, and the
// lease ends at Close.
func TestGitLeaseReadsTheHoldEachCommand(t *testing.T) {
	f := newRunFixture(t)
	s := useGitStandIn(t)
	g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatal("reserveGit")
	}
	ctx := gitCtx(t)
	c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "init", "-q"}, Env: []string{"PATH=x"}, Dir: g.Work()}
	if werr, eerr := runCmd(t, g, ctx, c); werr != nil || eerr != nil {
		t.Fatalf("the first command: %v, %v", werr, eerr)
	}
	f.ss.heldMu.Lock()
	f.ss.held = "runs are held: a run account is not denied scheduled tasks"
	f.ss.heldMu.Unlock()
	t.Cleanup(func() {
		f.ss.heldMu.Lock()
		f.ss.held = ""
		f.ss.heldMu.Unlock()
	})
	starts := len(s.specs)
	if _, err := g.Start(ctx, c); err == nil || !strings.HasPrefix(err.Error(), "runs are held: ") {
		t.Fatalf("a command after the hold: %v", err)
	}
	f.ss.heldMu.Lock()
	f.ss.held = ""
	f.ss.heldMu.Unlock()
	if _, err := g.Start(ctx, c); !errors.Is(err, errGitLeaseOver) {
		t.Fatalf("a command after the hold was lifted: %v", err)
	}
	if len(s.specs) != starts {
		t.Fatal("a command was started")
	}
	g.Close()
	if st := f.ss.slots.Status()[g.rr.lease.Slot()-1].State; st == runslots.InUse {
		t.Fatalf("after Close the slot is %v", st)
	}
}

// A transfer's link that closed refuses the next command with
// errGitLinkClosed, before anything of it is started; a lease with no
// link, or a live one, starts it.
func TestGitLeaseLinkClosed(t *testing.T) {
	f := newRunFixture(t)
	s := useGitStandIn(t)
	g, _, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if !ok {
		t.Fatal("reserveGit")
	}
	defer g.Close()
	ctx := gitCtx(t)
	c := gittransfer.Command{Path: g.Git(), Args: []string{g.Git(), "init", "-q"}, Env: []string{"PATH=x"}, Dir: g.Work()}
	if werr, eerr := runCmd(t, g, ctx, c); werr != nil || eerr != nil {
		t.Fatalf("with no link: %v, %v", werr, eerr)
	}
	link, closeLink := context.WithCancel(context.Background())
	g.setLink(link)
	if werr, eerr := runCmd(t, g, ctx, c); werr != nil || eerr != nil {
		t.Fatalf("with a live link: %v, %v", werr, eerr)
	}
	closeLink()
	starts := len(s.specs)
	if _, err := g.Start(ctx, c); !errors.Is(err, errGitLinkClosed) {
		t.Fatalf("after the link closed: %v", err)
	}
	if len(s.specs) != starts {
		t.Fatal("a command was started after the link closed")
	}
}
