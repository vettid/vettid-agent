package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/gittransfer"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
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
	leaseEndOne = func(l *runslots.Lease, r *runstart.Run, startErr error) (runstart.EndResult, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.ends = append(s.ends, startErr)
		return runstart.EndResult{JobEmpty: true, JobEnded: true}, s.endErr
	}
	return s
}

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
