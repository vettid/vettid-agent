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
	"time"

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
