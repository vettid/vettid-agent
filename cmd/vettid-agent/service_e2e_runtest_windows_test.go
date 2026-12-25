//go:build windows && runtest

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

func init() { e2eRuns = realRunAndStopRule }

// testRunErr asks pairing n's running service for a test run (the
// runtest build's operation) and returns its answer's text and code.
func testRunErr(n string, req channel.TestRunRequest) (string, int, error) {
	pipe, err := stubReadPipe(n)
	if err != nil {
		return "", 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	conn, err := stubDial(ctx, channel.DialConfig{Pipe: pipe, Service: stubService(n), Op: channel.OpTestRun, Version: readVersion().Version})
	if err != nil {
		return "", 0, fmt.Errorf("dialling the test run: %w", err)
	}
	defer conn.Close()
	if err := channel.SendTestRun(conn, req); err != nil {
		return "", 0, err
	}
	var out bytes.Buffer
	code, err := channel.Relay(io.LimitReader(conn, 4<<20), &out)
	if err != nil {
		return "", 0, fmt.Errorf("the test run's answer: %w", err)
	}
	return strings.TrimSpace(out.String()), code, nil
}

// sendTestRun is testRunErr, failing the test on an error.
func sendTestRun(t *testing.T, n string, req channel.TestRunRequest) (string, int) {
	t.Helper()
	text, code, err := testRunErr(n, req)
	if err != nil {
		t.Fatal(err)
	}
	return text, code
}

// runAnswer reads a test run's answer, failing the test if it is not one.
func runAnswer(t *testing.T, what, text string, code int) testRunAnswer {
	t.Helper()
	a, err := parseTestRun(text)
	if code != 0 || err != nil {
		t.Fatalf("%s: exit %d, %v", what, code, err)
	}
	return a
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
		acct, pw, err := runner.Create(in.n, slot)
		if err != nil {
			t.Fatalf("runner.Create(%d): %v", slot, err)
		}
		pws = append(pws, pw)
		t.Cleanup(func() {
			if err := runner.Remove(in.n, slot); err != nil {
				t.Errorf("runner.Remove(%d): %v", slot, err)
			}
		})
		// Denied scheduled tasks, as install does: a run checks it first.
		if err := taskdeny.Add(acct.SID); err != nil {
			t.Fatalf("taskdeny.Add(%d): %v", slot, err)
		}
		t.Cleanup(func() {
			if err := taskdeny.Remove(acct.SID); err != nil {
				t.Errorf("taskdeny.Remove(%d): %v", slot, err)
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
	// A run to its end: its output and exit code come back, standard
	// output and standard error apart.
	text, code := sendTestRun(t, in.n, channel.TestRunRequest{Program: cmd, Args: []string{"/d", "/c", "echo ran-as-the-runner& echo to-standard-error 1>&2& exit 7"}})
	noCredential(t, "the test run", text, nil, pws)
	a := runAnswer(t, "the test run", text, code)
	if !a.Started || !a.Exited || a.Exit != 7 || !strings.Contains(a.text(), "ran-as-the-runner") || a.Err != "" || a.Slot < 1 || a.Slot > 2 {
		t.Errorf("the test run: %+v", a)
	}
	t.Logf("the test run: slot %d, exit %d, output %q", a.Slot, a.Exit, a.text())
	if !strings.Contains(a.Output, "ran-as-the-runner") || strings.Contains(a.Output, "to-standard-error") || !strings.Contains(a.ErrOutput, "to-standard-error") {
		t.Errorf("standard output %q, standard error %q: want each line on its own", a.Output, a.ErrOutput)
	}
	// A whole git transfer through the service's starter (A3.10e), while
	// both runners are set and denied scheduled tasks.
	t.Run("a whole git push and fetch", func(t *testing.T) { realGitTransfer(t, in) })
	// A run can't schedule a task: schtasks, run as the runner, fails,
	// and no task of that name exists after.
	schtasks := finalPath(t, filepath.Join(sys, "schtasks.exe"))
	task := `\vtdrtest` + randomHex(4)
	text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: schtasks, Args: []string{"/create", "/tn", task, "/tr", cmd, "/sc", "once", "/st", "23:59", "/f"}})
	if a := runAnswer(t, "schtasks /create as the runner", text, code); !a.Started || !a.Exited || a.Exit == 0 {
		t.Errorf("schtasks /create as the runner: %+v", a)
	} else {
		t.Logf("schtasks /create as the runner: exit %d, %q", a.Exit, a.text())
	}
	if out, err := exec.Command(schtasks, "/query", "/tn", task).CombinedOutput(); err == nil {
		t.Errorf("the runner's task %s exists: %s", task, out)
		_ = exec.Command(schtasks, "/delete", "/tn", task, "/f").Run()
	}
	if !a.LinkRead || a.BecameLink {
		t.Errorf("the test run's folder read after its end: read %v, link %v; want read and clean", a.LinkRead, a.BecameLink)
	}
	// A run past its time limit: the wait says so, the job is ended, and
	// its folder is read after.
	pingPath := finalPath(t, filepath.Join(sys, "PING.EXE"))
	text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: pingPath, Args: []string{"-n", "30", "127.0.0.1"}, TimeoutSeconds: 3})
	if a := runAnswer(t, "a run past its time limit", text, code); !a.Started || !a.TimedOut || a.Exited || a.Stopped || a.WaitErr != "" || !a.LinkRead {
		t.Errorf("a run past its time limit: %+v", a)
	}
	// An output under 64 KiB comes back whole; one past it (80 KiB, or
	// past the 1 MiB read) is cut to 64 KiB and said truncated.
	line := "0123456789012345678901234567890123456789012345678901234567890"
	for _, c := range []struct {
		lines     int
		truncated bool
	}{{1000, false}, {1300, true}, {17500, true}} {
		text, code := sendTestRun(t, in.n, channel.TestRunRequest{Program: cmd, Args: []string{"/d", "/c", fmt.Sprintf("for /l %%i in (1,1,%d) do @echo %s", c.lines, line)}})
		a := runAnswer(t, "a long output", text, code)
		want := c.lines * (len(line) + 2)
		if c.truncated {
			want = 64 << 10
		}
		if !a.Exited || a.Exit != 0 || len(a.Output) != want || a.Truncated != c.truncated || !strings.HasPrefix(a.Output, line) {
			t.Errorf("%d lines of output: exited %v (%d), %d bytes (want %d), truncated %v", c.lines, a.Exited, a.Exit, len(a.Output), want, a.Truncated)
		}
	}
	// About 1.1 MiB on standard error alone, while standard output stays
	// open and idle: standard error is read to 1 MiB, cut to 64 KiB and
	// said truncated, and the run still exits.
	text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: cmd, Args: []string{"/d", "/c", fmt.Sprintf("for /l %%i in (1,1,17500) do @echo %s 1>&2", line)}})
	if a := runAnswer(t, "a long standard error", text, code); !a.Exited || a.Exit != 0 || a.Output != "" || len(a.ErrOutput) != 64<<10 || !a.Truncated || !strings.HasPrefix(a.ErrOutput, line) {
		t.Errorf("a long standard error: exited %v (%d), %d bytes of output, %d of standard error, truncated %v", a.Exited, a.Exit, len(a.Output), len(a.ErrOutput), a.Truncated)
	}
	// Its slot is free again: Done ended the job and removed its folders.
	rc, out, errOut := runAs(t, nil, "status", "--name", in.n)
	noCredential(t, "status", out+errOut, nil, pws)
	if !strings.Contains(out, "Run slot 1: free.") || !strings.Contains(out, "Run slot 2: free.") {
		t.Errorf("status after the run: exit %d, %q", rc, out)
	}
	realRunFiles(t, in, cmd)

	// The stop rule: a detached run of about 24 s. The configured idle
	// stop is 10 s; the run holds the service while in flight and its
	// answer is kept 15 s after its end, so the service runs at least
	// until about 39 s, then stops after its 10 s idle: about 49 s.
	ping := finalPath(t, filepath.Join(sys, "PING.EXE"))
	start := time.Now()
	text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: ping, Args: []string{"-n", "25", "127.0.0.1"}, Detach: true})
	if code != 0 || !strings.Contains(text, `"detached":true`) {
		t.Fatalf("the detached test run: exit %d, %q", code, text)
	}
	// Who the program runs as, read from outside: its token's user is
	// one of the pairing's runners, never the service or this account.
	runners := map[string]bool{}
	for slot := 1; slot <= runner.Slots; slot++ {
		if sid, ok, err := runner.LocalSID(in.n, slot); err == nil && ok {
			runners[sid.String()] = true
		}
	}
	_, user := runnerProcess(t, ping, runners)
	t.Logf("the running program's token user is a runner of this pairing (%s)", user)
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
	case stoppedAt < 45*time.Second:
		t.Errorf("the service stopped %v after the run started, before the run, its kept answer and the idle stop (about 49 s)", stoppedAt)
	}
	if ss := in.query(t); ss.CurrentState == windows.SERVICE_STOPPED && ss.Win32ExitCode != 0 {
		t.Errorf("the service stopped with %d (service %d), want an idle stop", ss.Win32ExitCode, ss.ServiceSpecificExitCode)
	}

	// A stop during a run: the service ends the run's job and stops
	// promptly, not when the run would have ended (about 60 s); at its
	// next start both slots are free.
	startByMember(t, in)
	text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: ping, Args: []string{"-n", "60", "127.0.0.1"}, Detach: true})
	if code != 0 || !strings.Contains(text, `"detached":true`) {
		t.Fatalf("the detached run to stop: exit %d, %q", code, text)
	}
	// In flight before the stop (this run's process, by its handle), gone
	// after it.
	inFlight, _ := runnerProcess(t, ping, runners)
	stopAt := time.Now()
	in.stop(t)
	if took := time.Since(stopAt); took > 30*time.Second {
		t.Errorf("the stop during a run took %v, want it to end the run", took)
	} else {
		t.Logf("the stop during a run took %v", took.Round(100*time.Millisecond))
	}
	if !gone(inFlight, 15*time.Second) {
		t.Error("the run's program is still there after the stop")
	}

	// A stop during a run the caller waits on (not detached): the stop
	// reaches the run through the host's context, ends it, and the
	// service stops promptly. The run's "stopped" answer is not asserted
	// here: the channel closes as the service stops, often before it is
	// read; only that error is accepted besides an answer.
	startByMember(t, in)
	type result struct {
		text string
		code int
		err  error
	}
	fg := make(chan result, 1)
	go func() {
		text, code, err := testRunErr(in.n, channel.TestRunRequest{Program: ping, Args: []string{"-n", "60", "127.0.0.1"}})
		fg <- result{text, code, err}
	}()
	waited, _ := runnerProcess(t, ping, runners)
	stopAt = time.Now()
	in.stop(t)
	if took := time.Since(stopAt); took > 30*time.Second {
		t.Errorf("the stop during a waited-on run took %v", took)
	}
	select {
	case r := <-fg:
		switch {
		case r.err != nil && !strings.Contains(r.err.Error(), "stopped before it answered"):
			t.Errorf("the waited-on run after the stop: %v", r.err)
		case r.err == nil:
			if a, err := parseTestRun(r.text); err != nil || !a.Stopped {
				t.Errorf("the waited-on run's answer after the stop: %+v, %v", a, err)
			}
		}
		t.Logf("the waited-on run after the stop: %v", r.err)
	case <-time.After(30 * time.Second):
		t.Error("the waited-on run's caller did not return after the stop")
	}
	if !gone(waited, 15*time.Second) {
		t.Error("the waited-on run's program is still there after the stop")
	}
	startByMember(t, in)
	rc, out, errOut = runAs(t, nil, "status", "--name", in.n)
	noCredential(t, "status", out+errOut, nil, pws)
	if !strings.Contains(out, "Run slot 1: free.") || !strings.Contains(out, "Run slot 2: free.") {
		t.Errorf("status after the stop during a run: exit %d, %q", rc, out)
	}

	// A password the runner refuses at a run (changed since the start):
	// the run is refused at its sign-in, the password marked refused, and
	// the slot out of use; the other slot still runs.
	name1, _ := runner.Name(in.n, 1)
	if out, err := exec.Command("net", "user", name1, "Changed-Since-1!").CombinedOutput(); err != nil {
		t.Fatalf("changing slot 1's runner password: %v: %d bytes of output", err, len(out))
	}
	text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: cmd, Args: []string{"/d", "/c", "exit 0"}})
	noCredential(t, "the refused run", text, nil, pws)
	a = runAnswer(t, "a run whose password was changed", text, code)
	if a.Slot != 1 || a.Started || !strings.Contains(a.Err, "sign") {
		t.Errorf("a run whose password was changed: %+v", a)
	}
	rc, out, errOut = runAs(t, nil, "status", "--name", in.n)
	noCredential(t, "status", out+errOut, nil, pws)
	if !strings.Contains(out, "Run slot 1: out of use: the runner account "+name1+" refused its stored password (a wrong password); an administrator stores a new pair (vettid-agent install --repair --name "+in.n+").") {
		t.Errorf("status after the refused run: exit %d, %q", rc, out)
	}
	text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: cmd, Args: []string{"/d", "/c", "exit 3"}})
	a = runAnswer(t, "a run in the other slot", text, code)
	if a.Slot != 2 || !a.Exited || a.Exit != 3 {
		t.Errorf("a run in the other slot: %+v", a)
	}

	// With the runners' scheduled-task deny entries taken off, a run is
	// refused before its sign-in, and runs are held: put back, the next
	// run is refused still, and a restart keeps the hold (until install
	// --upgrade or the repair).
	var sids []*windows.SID
	for slot := 1; slot <= runner.Slots; slot++ {
		sid, ok, err := runner.LocalSID(in.n, slot)
		if err != nil || !ok {
			t.Fatalf("slot %d's SID: %v %v", slot, ok, err)
		}
		if err := taskdeny.Remove(sid); err != nil {
			t.Fatal(err)
		}
		sids = append(sids, sid)
	}
	text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: cmd, Args: []string{"/d", "/c", "echo not-to-run"}})
	for _, sid := range sids {
		if err := taskdeny.Add(sid); err != nil {
			t.Errorf("putting the deny entries back: %v", err)
		}
	}
	if a := runAnswer(t, "a run without the deny", text, code); a.Started || !strings.Contains(a.Err, "refused at task_deny") || strings.Contains(a.text(), "not-to-run") {
		t.Errorf("a run without the deny: %+v", a)
	}
	for _, restart := range []bool{false, true} {
		if restart {
			in.stop(t)
			startByMember(t, in)
		}
		text, code = sendTestRun(t, in.n, channel.TestRunRequest{Program: cmd, Args: []string{"/d", "/c", "echo not-to-run"}})
		if a := runAnswer(t, "a run with the deny back", text, code); a.Started || !strings.HasPrefix(a.Err, "runs are held: ") {
			t.Errorf("a run with the deny back (restarted %v): %+v", restart, a)
		}
	}
	rc, out, errOut = runAs(t, nil, "status", "--name", in.n)
	noCredential(t, "status", out+errOut, nil, pws)
	if !strings.Contains(out, "Run slot 2: out of use: runs are held: a run was refused because a run account is not denied scheduled tasks (") {
		t.Errorf("status while held: exit %d, %q", rc, out)
	}
	in.stop(t)
}

// runnerProcess waits up to 10 s for the run's process: one of image (a
// full path) whose token user is one of runners, read by this elevated
// administrator (the run's token lists grant Administrators TOKEN_QUERY,
// for the elevated sweep). It returns a handle to it (closed at the
// test's end) and that user. Any other process of the image is not taken
// for it, and a failed listing fails the test.
func runnerProcess(t *testing.T, image string, runners map[string]bool) (windows.Handle, string) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
		if err != nil {
			t.Fatalf("listing the processes: %v", err)
		}
		var pe windows.ProcessEntry32
		pe.Size = uint32(unsafe.Sizeof(pe))
		for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
			if !strings.EqualFold(windows.UTF16ToString(pe.ExeFile[:]), filepath.Base(image)) {
				continue
			}
			h, oerr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pe.ProcessID)
			if oerr != nil {
				continue
			}
			var tok windows.Token
			if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) == nil {
				u, uerr := tok.GetTokenUser()
				tok.Close()
				if uerr == nil && runners[u.User.Sid.String()] {
					windows.CloseHandle(snap)
					t.Cleanup(func() { windows.CloseHandle(h) })
					return h, u.User.Sid.String()
				}
			}
			windows.CloseHandle(h)
		}
		windows.CloseHandle(snap)
		if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			t.Fatalf("listing the processes: %v", err)
		}
	}
	t.Fatalf("no process of %s running as a runner of this pairing", image)
	return 0, ""
}

// gone says whether the process h has ended within d.
func gone(h windows.Handle, d time.Duration) bool {
	ev, err := windows.WaitForSingleObject(h, uint32(d.Milliseconds()))
	return err == nil && ev == windows.WAIT_OBJECT_0
}
