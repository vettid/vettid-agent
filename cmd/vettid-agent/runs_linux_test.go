//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

type fakeHolder struct{ held, released int }

func (f *fakeHolder) Hold()    { f.held++ }
func (f *fakeHolder) Release() { f.released++ }

type nopLog struct{}

func (nopLog) Warn(string, ...any) {}

// A service whose accounts are not kept apart refuses every run before it
// resolves, seals or sends anything, and says why with status's text
// (AGENT-LINUX-RUNTIME §4).
func TestRunsRefusedWhenAccountsAreNotApart(t *testing.T) {
	for _, reason := range []channel.Reason{channel.ReasonRunnerIsMember, channel.ReasonMemberGroup, channel.ReasonAccountMissing} {
		acc := newAccountsState("work", &channel.AccountsError{Reason: reason})
		lr := newLinuxRuns("work", channel.ServiceConfig{}, acc, nopLog{})
		called := ""
		lr.resolve = func(string, string) (string, error) { called += "resolve "; return "", errors.New("x") }
		lr.prepare = func(string) (*runs.Program, error) { called += "prepare "; return nil, errors.New("x") }
		lr.connect = func(context.Context, string) (*runhelper.Client, error) {
			called += "connect "
			return nil, errors.New("x")
		}
		h := &fakeHolder{}
		o := lr.startRun(context.Background(), h, runRequest{Argv0: "/usr/bin/true", Timeout: time.Second})
		if o.Err == nil || !strings.HasPrefix(o.Err.Error(), "Runs and proxies are off: ") {
			t.Errorf("%s: %v", reason, o.Err)
		}
		if called != "" || o.Started || o.Slot != 0 || h.held != 0 {
			t.Errorf("%s: reached %q (held %d) past the refusal", reason, called, h.held)
		}
	}
	// Unread databases refuse too.
	lr := newLinuxRuns("work", channel.ServiceConfig{}, newAccountsState("work", errors.New("unreadable")), nopLog{})
	if o := lr.startRun(context.Background(), &fakeHolder{}, runRequest{Argv0: "/usr/bin/true"}); o.Err == nil {
		t.Error("an unread accounts check ran a program")
	}
}

// With the accounts kept apart the run goes on to resolve the program.
func TestRunsGoOnWhenAccountsPass(t *testing.T) {
	lr := newLinuxRuns("work", channel.ServiceConfig{}, newAccountsState("work", nil), nopLog{})
	resolved := false
	lr.resolve = func(string, string) (string, error) { resolved = true; return "", errors.New("not found") }
	o := lr.startRun(context.Background(), &fakeHolder{}, runRequest{Argv0: "/nope"})
	if !resolved || o.Err == nil || !strings.Contains(o.Err.Error(), "the program") {
		t.Errorf("resolved %v: %v", resolved, o.Err)
	}
}

func TestBuildEnvironment(t *testing.T) {
	cfg := channel.ServiceConfig{RunEnv: map[string]string{"MYVAR": "private-value"}, RunPath: []string{"/opt/tools/bin"}}
	lr := newLinuxRuns("work", cfg, newAccountsState("work", nil), nopLog{})
	rq := runRequest{Argv0: "/x", Args: []string{"a", "{secret_file}"}, Way: wayFile, SecName: "TOKEN_FILE", Secret: []byte("s"),
		Listed: []string{"VT_ONE"}, Env: []runs.Var{{Name: "VT_ONE", Value: "1"}}}
	dir := "/var/lib/vettid-agent-run/work/1-" + strings.Repeat("a", 32)
	argv, env, err := lr.build(rq, "/usr/bin/prog", dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		got[k] = v
	}
	want := map[string]string{
		"HOME": dir + "/home", "TMPDIR": dir + "/tmp", "USER": channel.RunnerUser("work", 1), "LOGNAME": channel.RunnerUser("work", 1),
		"MYVAR": "private-value", "VT_ONE": "1", "TOKEN_FILE": dir + "/secret/value",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if !strings.HasSuffix(got["PATH"], ":/opt/tools/bin") || !strings.HasPrefix(got["PATH"], "/usr/local/bin:") {
		t.Errorf("PATH %q", got["PATH"])
	}
	// Nothing else: no variable of the connector's environment but the
	// minimal set.
	for k := range got {
		if _, ok := want[k]; !ok && k != "PATH" && k != "LANG" && k != "LC_ALL" && k != "LC_CTYPE" && k != "TZ" {
			t.Errorf("an unexpected variable %s", k)
		}
	}
	if len(argv) != 3 || argv[0] != "/usr/bin/prog" || argv[2] != dir+"/secret/value" {
		t.Errorf("argv %q", argv)
	}
	// The env way adds the secret's variable with its value; a request
	// naming HOME is refused.
	rq = runRequest{Argv0: "/x", Way: wayEnv, SecName: "TOKEN", Secret: []byte("sek")}
	_, env, err = lr.build(rq, "/usr/bin/prog", dir, 2)
	if err != nil || !contains(env, "TOKEN=sek") || !contains(env, "USER="+channel.RunnerUser("work", 2)) {
		t.Errorf("%v %q", err, env)
	}
	rq = runRequest{Argv0: "/x", Listed: []string{"HOME"}, Env: []runs.Var{{Name: "HOME", Value: "/root"}}}
	if _, _, err := lr.build(rq, "/usr/bin/prog", dir, 1); err == nil {
		t.Error("a request's HOME accepted")
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestSlotTexts(t *testing.T) {
	lr := newLinuxRuns("work", channel.ServiceConfig{}, newAccountsState("work", nil), nopLog{})
	lr.out[2] = "files,jobs"
	lines := lr.slotLines()
	if len(lines) != 1 || !strings.Contains(lines[0], "Run slot 2 is out of use") || !strings.Contains(lines[0], "temporary folder") || !strings.Contains(lines[0], "scheduled job") {
		t.Errorf("%q", lines)
	}
	if s := lr.takeSlot(); s != 1 {
		t.Errorf("slot %d", s)
	}
	if s := lr.takeSlot(); s != 0 {
		t.Errorf("a slot out of use or busy was taken: %d", s)
	}
	for _, r := range []string{"process", "process_uid", "ipc", "files", "crash", "jobs", "run_folder", "cgroup", "unconfirmed", "x"} {
		if textSlotReason(r) == "" {
			t.Errorf("no text for %s", r)
		}
	}
}

// A helper that systemd has stopped for its start limit is refused at once
// with the limit's text, and status says it until a connection works; a
// helper that said why it could not start is refused with that word; any
// other failure keeps the plain text.
func TestHelperUnreachable(t *testing.T) {
	lr := newLinuxRuns("work", channel.ServiceConfig{}, newAccountsState("work", nil), nopLog{})
	self, _ := os.Executable()
	lr.resolve = func(string, string) (string, error) { return self, nil }
	connErr := errors.New("connect: connection refused")
	lr.connect = func(context.Context, string) (*runhelper.Client, error) { return nil, connErr }
	run := func() error {
		return lr.startRun(context.Background(), &fakeHolder{}, runRequest{Argv0: "/usr/bin/true"}).Err
	}
	lr.limit = func(string) bool { return false }
	if err := run(); err == nil || !strings.Contains(err.Error(), "can't be reached") || len(lr.slotLines()) != 0 {
		t.Errorf("plain failure: %v %q", err, lr.slotLines())
	}
	lr.limit = func(string) bool { return true }
	if err := run(); err == nil || err.Error() != textHelperLimit {
		t.Errorf("limit: %v", err)
	}
	if l := lr.slotLines(); len(l) != 1 || l[0] != textHelperLimit {
		t.Errorf("status: %q", l)
	}
	lr.limit = func(string) bool { return false }
	if err := run(); err == nil || len(lr.slotLines()) != 0 {
		t.Errorf("after the limit cleared: %v %q", err, lr.slotLines())
	}
	for code, want := range map[string]string{runhelper.CodeCoreHandler: "crash handler", runhelper.CodeHelperNotReady: "could not start"} {
		lr.connect = func(context.Context, string) (*runhelper.Client, error) {
			return nil, &runhelper.StartError{Code: code, Msg: "x"}
		}
		lr.limit = func(string) bool { t.Error("the limit was probed for a helper's own word"); return false }
		if err := run(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", code, err)
		}
	}
}

type fakeDecider struct {
	goes, refuses int
	final         string
}

func (f *fakeDecider) Go(final string) error { f.goes++; f.final = final; return nil }
func (f *fakeDecider) Refuse() error         { f.refuses++; return nil }

// The folder the helper holds must be the run's own work/ exactly.
func TestApproveCwdOnlyTheRunsOwnFolder(t *testing.T) {
	const want = "/var/lib/vettid-agent-run/work/1-abc/work"
	var o runOutcome
	f := &fakeDecider{}
	approveCwd(f, want, want, &o)
	if f.goes != 1 || f.refuses != 0 || f.final != want || o.Err != nil {
		t.Errorf("%+v %v", f, o.Err)
	}
	for _, other := range []string{want + "/", want + "x", "/var/lib/vettid-agent-run/work/2-abc/work", "", "/"} {
		var o runOutcome
		f := &fakeDecider{}
		approveCwd(f, other, want, &o)
		if f.goes != 0 || f.refuses != 1 || o.Err == nil {
			t.Errorf("%q: %+v %v", other, f, o.Err)
		}
	}
}

// scriptedRun feeds converse the helper's messages in order and records
// what the connector answers.
type scriptedRun struct {
	fakeDecider
	msgs       []runhelper.Message
	terminates int
	collected  int
}

func (s *scriptedRun) Next(ctx context.Context) (runhelper.Message, error) {
	if len(s.msgs) == 0 {
		<-ctx.Done()
		return runhelper.Message{}, ctx.Err()
	}
	m := s.msgs[0]
	s.msgs = s.msgs[1:]
	return m, nil
}
func (s *scriptedRun) Terminate() error { s.terminates++; return nil }
func (s *scriptedRun) Collected() error { s.collected++; return nil }

// converse approves the helper's folder only when it is the run's own
// work/, refuses any other with the run's error, and goes on to the end.
func TestConverseApprovesOnlyTheRunsOwnFolder(t *testing.T) {
	const dir = "/var/lib/vettid-agent-run/work/1-abc"
	clean := true
	for _, tc := range []struct {
		final string
		goes  int
		err   bool
	}{{dir + "/work", 1, false}, {dir + "/work/", 0, true}, {"/etc", 0, true}} {
		lr := newLinuxRuns("work", channel.ServiceConfig{}, newAccountsState("work", nil), nopLog{})
		s := &scriptedRun{msgs: []runhelper.Message{
			{Type: runhelper.TypeCwd, Final: tc.final},
			{Type: runhelper.TypeOutputs},
			{Type: runhelper.TypeEnded, Clean: &clean},
		}}
		var o runOutcome
		lr.converse(context.Background(), s, dir, time.Second, &o)
		if s.goes != tc.goes || s.refuses != 1-tc.goes || (o.Err != nil) != tc.err || s.collected != 1 {
			t.Errorf("%q: goes %d refuses %d collected %d err %v", tc.final, s.goes, s.refuses, s.collected, o.Err)
		}
		if tc.goes == 1 && s.final != tc.final {
			t.Errorf("approved %q", s.final)
		}
	}
}

// timedRun is a helper that sends its messages when the test says; Terminate
// ends it.
type timedRun struct {
	fakeDecider
	in         chan runhelper.Message
	terminates int
}

func (s *timedRun) Next(ctx context.Context) (runhelper.Message, error) {
	select {
	case m := <-s.in:
		return m, nil
	case <-ctx.Done():
		return runhelper.Message{}, ctx.Err()
	}
}
func (s *timedRun) Terminate() error {
	s.terminates++
	clean := true
	go func() { s.in <- runhelper.Message{Type: runhelper.TypeEnded, Clean: &clean} }()
	return nil
}
func (s *timedRun) Collected() error { return nil }

// The run's time limit begins at `started`: a helper that takes longer than
// the limit to answer its administrator check does not make a cleared run
// time out, and the run then gets its full time; a run that outlasts its
// limit after starting still does.
func TestRunLimitBeginsAtStarted(t *testing.T) {
	const dir = "/var/lib/vettid-agent-run/work/1-abc"
	lr := newLinuxRuns("work", channel.ServiceConfig{}, newAccountsState("work", nil), nopLog{})
	s := &timedRun{in: make(chan runhelper.Message, 8)}
	clean := true
	go func() {
		time.Sleep(400 * time.Millisecond) // the check takes longer than the limit
		s.in <- adminMsgGen(1, runhelper.AdminClear)
		s.in <- runhelper.Message{Type: runhelper.TypeCwd, Final: dir + "/work"}
		s.in <- runhelper.Message{Type: runhelper.TypeStarted}
		time.Sleep(150 * time.Millisecond) // within the run's own 300 ms
		s.in <- runhelper.Message{Type: runhelper.TypeExited, Code: json.RawMessage("0")}
		s.in <- runhelper.Message{Type: runhelper.TypeEnded, Clean: &clean}
	}()
	var o runOutcome
	lr.converse(context.Background(), s, dir, 300*time.Millisecond, &o)
	if o.TimedOut || !o.Started || !o.Exited || s.terminates != 0 {
		t.Errorf("%+v, %d terminates", o, s.terminates)
	}

	// Once started, the limit still ends the run.
	s = &timedRun{in: make(chan runhelper.Message, 8)}
	s.in <- adminMsgGen(2, runhelper.AdminClear)
	s.in <- runhelper.Message{Type: runhelper.TypeStarted}
	o = runOutcome{}
	lr.converse(context.Background(), s, dir, 100*time.Millisecond, &o)
	if !o.TimedOut || s.terminates != 1 {
		t.Errorf("%+v, %d terminates", o, s.terminates)
	}
}
