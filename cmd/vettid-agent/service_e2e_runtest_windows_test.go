//go:build windows && runtest

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
)

func init() { e2eRuns = realRunAndStopRule }

// sendTestRun asks pairing n's running service for a test run (the
// runtest build's operation) and returns its answer's text and code.
func sendTestRun(t *testing.T, n string, req channel.TestRunRequest) (string, int) {
	t.Helper()
	pipe, err := stubReadPipe(n)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	conn, err := stubDial(ctx, channel.DialConfig{Pipe: pipe, Service: stubService(n), Op: channel.OpTestRun, Version: readVersion().Version})
	if err != nil {
		t.Fatalf("dialling the test run: %v", err)
	}
	defer conn.Close()
	if err := channel.SendTestRun(conn, req); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code, err := channel.Relay(io.LimitReader(conn, 2<<20), &out)
	if err != nil {
		t.Fatalf("the test run's answer: %v", err)
	}
	return strings.TrimSpace(out.String()), code
}

// realRunAndStopRule: with two real runners and their passwords stored,
// the service runs a real program in a slot as that slot's runner (its
// exit code and output come back, and the slot is free again after), and
// the stop rule holds: a run in flight and its kept answer keep the
// service from its idle stop, and it stops once neither is left
// (AGENT-PLAN A3.10c; the runtest build keeps an answer 15 s).
func realRunAndStopRule(t *testing.T, in *installed) {
	in.stop(t)
	var pws [][]byte
	for slot := 1; slot <= runner.Slots; slot++ {
		_, pw, err := runner.Create(in.n, slot)
		if err != nil {
			t.Fatalf("runner.Create(%d): %v", slot, err)
		}
		pws = append(pws, pw)
		t.Cleanup(func() {
			if err := runner.Remove(in.n, slot); err != nil {
				t.Errorf("runner.Remove(%d): %v", slot, err)
			}
		})
	}
	defer func() {
		for _, pw := range pws {
			clear(pw)
		}
	}()
	startByMember(t, in)
	answer, err := sendRunners(in.n, pws)
	noCredential(t, "the runners op", answer, err, pws)
	if err != nil {
		t.Fatalf("sendRunners: %v", err)
	}
	in.stop(t)
	startByMember(t, in)

	sys := filepath.Join(os.Getenv("SystemRoot"), "System32")
	cmd := finalPath(t, filepath.Join(sys, "cmd.exe"))
	// A run to its end: its output and exit code come back.
	text, code := sendTestRun(t, in.n, channel.TestRunRequest{Program: cmd, Args: []string{"/d", "/c", "echo ran-as-the-runner& exit 7"}})
	noCredential(t, "the test run", text, nil, pws)
	var a testRunAnswer
	if code != 0 || json.Unmarshal([]byte(text), &a) != nil {
		t.Fatalf("the test run: exit %d, %q", code, text)
	}
	if !a.Started || !a.Exited || a.Exit != 7 || !strings.Contains(a.Output, "ran-as-the-runner") || a.Err != "" || a.Slot < 1 || a.Slot > 2 {
		t.Errorf("the test run: %+v", a)
	}
	t.Logf("the test run: slot %d, exit %d, output %q", a.Slot, a.Exit, a.Output)
	// Its slot is free again: Done ended the job and removed its folders.
	rc, out, errOut := runAs(t, nil, "status", "--name", in.n)
	noCredential(t, "status", out+errOut, nil, pws)
	if !strings.Contains(out, "Run slot 1: free.") || !strings.Contains(out, "Run slot 2: free.") {
		t.Errorf("status after the run: exit %d, %q", rc, out)
	}

	// The stop rule: a detached run of about 24 s. The configured idle
	// stop is 10 s; the run holds the service while in flight and its
	// answer is kept 15 s after its end, so the service runs at least
	// until about 39 s, then stops after its 10 s idle.
	ping := finalPath(t, filepath.Join(sys, "PING.EXE"))
	start := time.Now()
	text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: ping, Args: []string{"-n", "25", "127.0.0.1"}, Detach: true})
	if code != 0 || !strings.Contains(text, `"detached":true`) {
		t.Fatalf("the detached test run: exit %d, %q", code, text)
	}
	var stoppedAt time.Duration
	for end := start.Add(120 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if in.query(t).CurrentState == windows.SERVICE_STOPPED {
			stoppedAt = time.Since(start)
			break
		}
	}
	t.Logf("the service stopped %v after the detached run started", stoppedAt.Round(time.Second))
	switch {
	case stoppedAt == 0:
		t.Error("the service did not stop within 120 s of the run's start")
	case stoppedAt < 35*time.Second:
		t.Errorf("the service stopped %v after the run started: before the run and its kept answer were done (about 39 s)", stoppedAt)
	}
	if ss := in.query(t); ss.CurrentState == windows.SERVICE_STOPPED && ss.Win32ExitCode != 0 {
		t.Errorf("the service stopped with %d (service %d), want an idle stop", ss.Win32ExitCode, ss.ServiceSpecificExitCode)
	}
}
