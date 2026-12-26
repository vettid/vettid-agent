//go:build windows && runtest

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/filexfer"
	"github.com/vettid/vettid-agent/internal/gittransfer"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
)

// The runtest build's whole git transfer (channel.OpTestGit): the
// service's own transfer (gitJob.transferWith) through its starter,
// with real runs as the slot's runner, against a test server at
// http://127.0.0.1 (tweakTransfer), with the value the request gives in
// the vault's place. Absent from every other build.

func init() { testOpHandlers[channel.OpTestGit] = testGit }

// tweakTransfer lets the runtest build's transfers reach a test server
// at http://127.0.0.1 (gittransfer.AllowLocalHTTP).
func tweakTransfer(t *gittransfer.Transfer) { gittransfer.AllowLocalHTTP(t) }

// testGitAnswer is OpTestGit's answer: the transfer's answer or error,
// and a fetched bundle's bytes.
type testGitAnswer struct {
	Slot   int            `json:"slot"`
	Answer *mcp.GitAnswer `json:"answer,omitempty"`
	Err    string         `json:"err,omitempty"`
	Bundle []byte         `json:"bundle,omitempty"`
	// Commands is each git command's subcommand, start error, exit and
	// the end of its standard error, for a failure's diagnosis.
	Commands []string `json:"commands,omitempty"`
}

// commandLog records each command a transfer starts (the runtest
// build's diagnosis only).
type commandLog struct {
	mu    sync.Mutex
	lines []string
}

// starter wraps s, recording each command's subcommand, start error,
// Wait's error and the last 400 bytes of its standard error.
func (l *commandLog) starter(s gittransfer.Starter) gittransfer.Starter {
	return func(ctx context.Context, c gittransfer.Command) (gittransfer.Process, error) {
		verb := ""
		for i := 1; i < len(c.Args); i++ {
			if c.Args[i] == "-c" {
				i++
				continue
			}
			if !strings.HasPrefix(c.Args[i], "-") {
				verb = c.Args[i]
				break
			}
		}
		tail := &tailBuffer{}
		if c.Stderr != nil {
			c.Stderr = io.MultiWriter(c.Stderr, tail)
		} else {
			c.Stderr = tail
		}
		p, err := s(ctx, c)
		if err != nil {
			l.add(fmt.Sprintf("%s: not started: %v", verb, err))
			return nil, err
		}
		// The folders' descriptors while this command's grant is on
		// (read before its run can end and the grant be taken back).
		if c.Dir != "" {
			work := filepath.Dir(filepath.Dir(c.Dir))
			for _, d := range []string{work, filepath.Join(work, "git"), c.Dir, filepath.Join(work, "tmp")} {
				l.add(fmt.Sprintf("%s: %s: %s", verb, d, describeFolder(d)))
			}
		}
		return &loggedProc{Process: p, done: func(werr error) {
			l.add(fmt.Sprintf("%s: in %s: wait %v: stderr %q", verb, c.Dir, werr, tail.String()))
		}}, nil
	}
}

func (l *commandLog) add(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, s)
}

type loggedProc struct {
	gittransfer.Process
	done func(error)
}

func (p *loggedProc) Wait() error {
	err := p.Process.Wait()
	p.done(err)
	return err
}

// tailBuffer keeps the last 400 bytes written.
type tailBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > 400 {
		t.b = t.b[len(t.b)-400:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.b)
}

const testGitUser = "testgit"

func testGit(ctx context.Context, h *serviceHost, rw io.ReadWriter, requestRead func()) {
	out := &consoleWriter{w: rw}
	req, err := channel.ReadTestGit(rw)
	if err != nil {
		fmt.Fprintln(out, "The request could not be read.")
		out.exit(1)
		return
	}
	requestRead()
	defer clear(req.Value)
	a := runTestGit(ctx, h, req)
	b, _ := json.Marshal(a)
	fmt.Fprintln(out, string(b))
	out.exit(0)
}

func runTestGit(ctx context.Context, h *serviceHost, req channel.TestGitRequest) (a testGitAnswer) {
	ss, ok := h.runs.(*serviceSlots)
	if !ok {
		a.Err = "the service holds no run slots"
		return
	}
	dir, err := os.MkdirTemp("", "vettid-testgit-")
	if err != nil {
		a.Err = err.Error()
		return
	}
	defer os.RemoveAll(dir)
	store, err := filexfer.Open(filepath.Join(dir, "files"))
	if err != nil {
		a.Err = err.Error()
		return
	}
	var taken *filexfer.Taken
	if req.Op == request.GitPush {
		ref, err := store.Receive(testGitUser, int64(len(req.Bundle)), sha256.Sum256(req.Bundle), bytes.NewReader(req.Bundle))
		if err == nil {
			taken, err = store.Take(ref, testGitUser)
		}
		if err != nil {
			a.Err = "the bundle: " + err.Error()
			return
		}
		defer taken.Release()
	}
	g, o, ok := ss.reserveGit(ctx, h, req.Git)
	a.Slot = o.Slot
	if !ok {
		a.Err = fmt.Sprint(o.Err)
		return
	}
	j := &gitJob{g: g, c: mcp.GitCall{Op: req.Op, URL: req.URL, Branch: req.Branch, ID: req.ID, Seconds: req.Seconds},
		bundle: taken, store: store, user: testGitUser}
	value := bytes.Clone(req.Value)
	res := &request.Result{Op: request.OpRun, Run: &request.RunValue{Value: value,
		Git: &request.RunGitAnswer{Op: req.Op, URL: req.URL, Branch: req.Branch, User: req.User}}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	// The test operations run one at a time: the starter is wrapped for
	// this transfer only.
	cl := &commandLog{}
	orig := gitStarter
	gitStarter = func(g *gitLease) gittransfer.Starter { return cl.starter(orig(g)) }
	defer func() { gitStarter = orig }()
	defer func() {
		cl.mu.Lock()
		a.Commands = cl.lines
		cl.mu.Unlock()
	}()
	ans, err := j.transferWith(ctx, res)
	if err != nil {
		a.Err = err.Error()
		return
	}
	a.Answer = ans
	if ans != nil && ans.BundleRef != "" {
		d, err := store.Send(ans.BundleRef, testGitUser)
		if err != nil {
			a.Err = "the fetched bundle: " + err.Error()
			return
		}
		defer d.Close()
		if a.Bundle, err = io.ReadAll(io.LimitReader(d, 32<<10)); err != nil {
			a.Err = "the fetched bundle: " + err.Error()
		}
	}
	return a
}

// describeFolder is path's owner, group, list and label as SDDL, or why
// they could not be read.
func describeFolder(path string) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.LABEL_SECURITY_INFORMATION)
	if err != nil {
		return "not read: " + err.Error()
	}
	return sd.String()
}
