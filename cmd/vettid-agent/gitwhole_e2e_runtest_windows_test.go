//go:build windows && runtest

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
)

// sendTestGit asks pairing n's running service for a whole git transfer
// (the runtest build's operation) and returns its answer and the text.
func sendTestGit(t *testing.T, n string, req channel.TestGitRequest) (testGitAnswer, string) {
	t.Helper()
	pipe, err := stubReadPipe(n)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	conn, err := stubDial(ctx, channel.DialConfig{Pipe: pipe, Service: stubService(n), Op: channel.OpTestGit, Version: readVersion().Version})
	if err != nil {
		t.Fatalf("dialling the test transfer: %v", err)
	}
	defer conn.Close()
	if err := channel.SendTestGit(conn, req); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code, err := channel.Relay(io.LimitReader(conn, 4<<20), &out)
	if err != nil || code != 0 {
		t.Fatalf("the test transfer's answer: exit %d, %v: %.300q", code, err, out.String())
	}
	var a testGitAnswer
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &a); err != nil {
		t.Fatalf("the test transfer's answer: %v: %.300q", err, out.String())
	}
	return a, out.String()
}

// realGitTransfer: a whole push, then a whole fetch, through the
// service's own transfer and starter, each git command a real run as the
// slot's runner on a logon of its own in one lease, against a local
// git server: git's installation passes its check; the push lands the
// agent's commit (a later command writes into the repository an earlier
// one made, so work\git's grant across logons holds); the fetch hands
// back a bundle of that commit with its tip; every request carried the
// header; the value never comes back.
func realGitTransfer(t *testing.T, in *installed) {
	gitPath := filepath.Join(os.Getenv("ProgramFiles"), "Git", "cmd", "git.exe")
	if _, err := os.Stat(gitPath); err != nil {
		t.Fatalf("git for the runs: %v", err)
	}
	gitPath = finalPath(t, gitPath)
	local, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("git for the server: %v", err)
	}
	srv := newGitServerOf(t, local, false)
	clone, id, _, bundle := seedGit(t, local, srv)
	const value = "e2e-t0ken-not-a-real-one"
	base := channel.TestGitRequest{Git: gitPath, URL: srv.url, Branch: "main", User: "x-access-token", Value: []byte(value), Seconds: 300}

	push := base
	push.Op, push.ID, push.Bundle = "push", id, bundle
	a, text := sendTestGit(t, in.n, push)
	t.Logf("the push: slot %d, %+v, err %q", a.Slot, a.Answer, a.Err)
	for _, c := range a.Commands {
		t.Logf("  %s", c)
	}
	if strings.Contains(text, value) {
		t.Error("the push's answer holds the value")
	}
	if a.Err != "" || a.Answer == nil || !a.Answer.OK || a.Answer.Pushed != id {
		t.Fatalf("the push: %+v %q", a.Answer, a.Err)
	}
	if got := gitIn(t, local, srv.repo, "rev-parse", "main"); got != id {
		t.Fatalf("the server's main is %s, want %s", got, id)
	}

	fetch := base
	fetch.Op = "fetch"
	a, text = sendTestGit(t, in.n, fetch)
	t.Logf("the fetch: slot %d, %+v, err %q, bundle %d bytes", a.Slot, a.Answer, a.Err, len(a.Bundle))
	for _, c := range a.Commands {
		t.Logf("  %s", c)
	}
	if strings.Contains(text, value) {
		t.Error("the fetch's answer holds the value")
	}
	if a.Err != "" || a.Answer == nil || !a.Answer.OK || a.Answer.Tip != id || len(a.Bundle) == 0 {
		t.Fatalf("the fetch: %+v %q", a.Answer, a.Err)
	}
	got := filepath.Join(t.TempDir(), "got.bundle")
	if err := os.WriteFile(got, a.Bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	if heads := gitIn(t, local, clone, "bundle", "list-heads", got); !strings.Contains(heads, id) {
		t.Fatalf("the fetched bundle's heads: %q, want %s", heads, id)
	}
	reqs := srv.requests()
	for _, r := range reqs {
		if !strings.HasSuffix(r, " auth") {
			t.Errorf("a request without the header: %s", r)
		}
	}
	t.Logf("the server saw %d requests, each with the header: %s", len(reqs), fmt.Sprint(reqs))
}
