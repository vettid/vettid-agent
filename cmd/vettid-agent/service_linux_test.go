//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/state"
)

// linuxFixture is serveLinux on a state folder of the test's own, with a
// fake channel that clients are handed to, and a log kept as the journal
// gets it.
type linuxFixture struct {
	t        *testing.T
	log      *syncBuffer
	parts    serveParts
	clients  chan *hostConn
	listened int
	dir      string
}

func newLinuxFixture(t *testing.T) *linuxFixture {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	f := &linuxFixture{t: t, log: &syncBuffer{}, clients: make(chan *hostConn), dir: dir}
	f.parts = serveParts{
		readConfig: func(string) (channel.ServiceConfig, error) {
			return channel.ServiceConfig{MemberUID: 1001, ConnectorUID: 990, RunnerUIDs: []uint32{991, 992}, AccessMinutes: 60}, nil
		},
		stateDir: func(string) (string, error) { return dir, nil },
		accounts: func(string, channel.ServiceConfig) error { return nil },
		listen: func(string, channel.ServiceConfig, *slog.Logger) (func(context.Context) (*hostConn, error), func() error, error) {
			f.listened++
			return func(ctx context.Context) (*hostConn, error) {
				select {
				case c := <-f.clients:
					return c, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}, func() error { return nil }, nil
		},
		// The test protector: a state file made under it opens, and a new
		// pairing gets it.
		key: func(string, channel.ServiceConfig) keyProtection {
			return keyProtection{
				Resolve: func(string) state.Protector { return cmdTestProtector{} },
				New:     func() (state.Protector, string, error) { return cmdTestProtector{}, "", nil },
			}
		},
	}
	return f
}

func (f *linuxFixture) logger() *slog.Logger {
	return slog.New(&eventLogHandler{sink: &journalSink{w: f.log}, name: "work"})
}

// run starts serveLinux and returns its exit code once it ends.
func (f *linuxFixture) run(ctx context.Context) <-chan int {
	done := make(chan int, 1)
	go func() { done <- serveLinux(ctx, "work", f.logger(), f.parts) }()
	return done
}

func (f *linuxFixture) wait(done <-chan int) int {
	f.t.Helper()
	select {
	case c := <-done:
		return c
	case <-time.After(10 * time.Second):
		f.t.Fatal("serveLinux did not end")
		return -1
	}
}

// connect hands the service a client for op; the returned conn is the
// client's end.
func (f *linuxFixture) connect(op channel.Op) net.Conn {
	f.t.Helper()
	server, client := net.Pipe()
	c := &hostConn{rw: server, op: op,
		accept:      func() error { return nil },
		refuse:      func(error) error { return server.Close() },
		close:       server.Close,
		setDeadline: server.SetDeadline,
	}
	select {
	case f.clients <- c:
	case <-time.After(5 * time.Second):
		f.t.Fatal("the service took no client")
	}
	f.t.Cleanup(func() { client.Close() })
	return client
}

func consoleOf(t *testing.T, c net.Conn) (string, int) {
	t.Helper()
	var out bytes.Buffer
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	code, err := channel.Relay(c, &out)
	if err != nil {
		t.Fatalf("console: %v (so far %q)", err, out.String())
	}
	return out.String(), code
}

// After its idle time the service exits 0: systemd's socket starts it
// again (AGENT-PLAN §4.9; AGENT-LINUX-RUNTIME §4).
func TestServeLinuxIdleStopExitsZero(t *testing.T) {
	f := newLinuxFixture(t)
	f.parts.idleStop = 150 * time.Millisecond
	start := time.Now()
	if code := f.wait(f.run(context.Background())); code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	if time.Since(start) < 100*time.Millisecond {
		t.Error("it stopped before its idle time")
	}
	if !strings.Contains(f.log.String(), "stopped: idle") {
		t.Errorf("log %q", f.log.String())
	}
}

// A client held keeps the service up; once it leaves the idle time
// counts again.
func TestServeLinuxIdleStopWaitsForClients(t *testing.T) {
	f := newLinuxFixture(t)
	f.parts.idleStop = 200 * time.Millisecond
	done := f.run(context.Background())
	st := f.connect(channel.OpStatus)
	if err := channel.SendRequest(st, channel.Request{}); err != nil {
		t.Fatal(err)
	}
	out, code := consoleOf(t, st)
	if code != 0 || !strings.Contains(out, "Not paired") {
		t.Fatalf("status: %d %q", code, out)
	}
	mcp := f.connect(channel.OpMCP) // a stub's session, held open
	select {
	case c := <-done:
		t.Fatalf("it stopped (%d) with a stub's session open", c)
	case <-time.After(600 * time.Millisecond):
	}
	mcp.Close()
	if code := f.wait(done); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

func TestServeLinuxStoppedBySystemdExitsZero(t *testing.T) {
	f := newLinuxFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := f.run(ctx)
	time.Sleep(50 * time.Millisecond)
	cancel()
	if code := f.wait(done); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(f.log.String(), "stopped by systemd") {
		t.Errorf("log %q", f.log.String())
	}
}

// A refusal to start is its own exit code, logged with the code's fixed
// text and never the error's, which can name a path; nothing is taken
// from the system after it.
func TestServeLinuxRefusals(t *testing.T) {
	secret := "/etc/vettid-agent/work/secret-path-9f3"
	for _, tc := range []struct {
		name string
		set  func(*linuxFixture)
		code int
		text string
	}{
		{"configuration", func(f *linuxFixture) {
			f.parts.readConfig = func(string) (channel.ServiceConfig, error) { return channel.ServiceConfig{}, errors.New(secret) }
		}, 110, "its configuration file is missing, is not valid, or can be changed by someone other than root"},
		{"state folder", func(f *linuxFixture) {
			f.parts.stateDir = func(string) (string, error) { return "", errors.New(secret) }
		}, 112, "its channel or its state folder failed"},
		{"not activated", func(f *linuxFixture) {
			f.parts.listen = func(string, channel.ServiceConfig, *slog.Logger) (func(context.Context) (*hostConn, error), func() error, error) {
				return nil, nil, fmt.Errorf("%w: %s", channel.ErrNotActivated, secret)
			}
		}, 111, "the socket systemd gave it is not its channel's"},
		{"socket failed", func(f *linuxFixture) {
			f.parts.listen = func(string, channel.ServiceConfig, *slog.Logger) (func(context.Context) (*hostConn, error), func() error, error) {
				return nil, nil, errors.New(secret)
			}
		}, 112, "its channel or its state folder failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLinuxFixture(t)
			tc.set(f)
			if code := f.wait(f.run(context.Background())); code != tc.code {
				t.Fatalf("exit %d, want %d", code, tc.code)
			}
			l := f.log.String()
			if !strings.Contains(l, tc.text) || !strings.Contains(l, fmt.Sprintf("code=%d", tc.code)) || !strings.HasPrefix(l, "<3>") {
				t.Errorf("log %q", l)
			}
			if strings.Contains(l, "secret-path") {
				t.Errorf("the log names the error's path: %q", l)
			}
		})
	}
	// The state folder is judged before the socket is taken.
	f := newLinuxFixture(t)
	f.parts.stateDir = func(string) (string, error) { return "", errors.New("x") }
	f.wait(f.run(context.Background()))
	if f.listened != 0 {
		t.Error("the socket was taken after the state folder was refused")
	}
}

// With the accounts not kept apart, the service still serves status,
// forget and pair, refuses runs, and status says why (AGENT-LINUX-RUNTIME
// §4).
func TestServeLinuxAccountsRefusal(t *testing.T) {
	f := newLinuxFixture(t)
	f.parts.accounts = func(string, channel.ServiceConfig) error {
		return &channel.AccountsError{Reason: channel.ReasonRunnerIsMember}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := f.run(ctx)
	st := f.connect(channel.OpStatus)
	if err := channel.SendRequest(st, channel.Request{}); err != nil {
		t.Fatal(err)
	}
	out, code := consoleOf(t, st)
	if code != 0 || !strings.Contains(out, "Not paired") || !strings.Contains(out, "Runs and proxies are off: a run account is the member's account, or root.") {
		t.Fatalf("status: %d %q", code, out)
	}
	if !strings.Contains(f.log.String(), "runs and proxies are refused code=runner_is_member") {
		t.Errorf("log %q", f.log.String())
	}
	fg := f.connect(channel.OpForget)
	if err := channel.SendRequest(fg, channel.Request{}); err != nil {
		t.Fatal(err)
	}
	if out, code := consoleOf(t, fg); code != 0 || !strings.Contains(out, "Nothing to forget") {
		t.Fatalf("forget: %d %q", code, out)
	}
	cancel()
	if code := f.wait(done); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

func TestServeLinuxAccountsPassSaysNothingOfRuns(t *testing.T) {
	f := newLinuxFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := f.run(ctx)
	st := f.connect(channel.OpStatus)
	if err := channel.SendRequest(st, channel.Request{}); err != nil {
		t.Fatal(err)
	}
	out, _ := consoleOf(t, st)
	if strings.Contains(out, "Runs and proxies are off") || strings.Contains(f.log.String(), "refused") {
		t.Errorf("status %q log %q", out, f.log.String())
	}
	cancel()
	f.wait(done)
}

// A state file made under the test protector is read by the service's
// status through the key seam.
func TestServeLinuxStatusThroughTheKeySeam(t *testing.T) {
	f := newLinuxFixture(t)
	store, err := state.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := (&pairing.Record{Phase: pairing.PhasePaired, Device: []byte(`{"name":"agent","vault_id":"v1","device_id":"d1"}`)}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Create(cmdTestProtector{}, raw); err != nil {
		t.Fatal(err)
	}
	store.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := f.run(ctx)
	st := f.connect(channel.OpStatus)
	if err := channel.SendRequest(st, channel.Request{}); err != nil {
		t.Fatal(err)
	}
	out, code := consoleOf(t, st)
	if code != 0 || !strings.Contains(out, `Paired: yes, as "agent"`) {
		t.Fatalf("status %d %q", code, out)
	}
	cancel()
	f.wait(done)
}

// A state file that can't be read does not hide the accounts refusal:
// status says why runs and proxies are off after the state's own text.
func TestServeLinuxStatusSaysRefusalWhenStateUnreadable(t *testing.T) {
	f := newLinuxFixture(t)
	store, err := state.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := (&pairing.Record{Phase: pairing.PhasePaired, Device: []byte(`{"name":"agent","vault_id":"v1","device_id":"d1"}`)}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Create(cmdTestProtector{}, raw); err != nil {
		t.Fatal(err)
	}
	store.Close()
	// No protector can be found for the file: it can't be read.
	f.parts.key = func(string, channel.ServiceConfig) keyProtection {
		return keyProtection{
			Resolve: func(string) state.Protector { return nil },
			New:     func() (state.Protector, string, error) { return nil, "", errKeyLater },
		}
	}
	f.parts.accounts = func(string, channel.ServiceConfig) error {
		return &channel.AccountsError{Reason: channel.ReasonConnectorAdmin}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := f.run(ctx)
	st := f.connect(channel.OpStatus)
	if err := channel.SendRequest(st, channel.Request{}); err != nil {
		t.Fatal(err)
	}
	out, code := consoleOf(t, st)
	i, j := strings.Index(out, "The state file cannot be read"), strings.Index(out, "Runs and proxies are off: the connector's account is in a group")
	if code != 1 || i < 0 || j < i {
		t.Fatalf("status %d %q", code, out)
	}
	cancel()
	f.wait(done)
}

// In production the key seam gives no protector in this part: a pairing
// can't be made, and no state file is opened, with the reason said.
func TestProductionKeySeamIsClosed(t *testing.T) {
	k := serviceKey(t.TempDir(), channel.ServiceConfig{})
	if p := k.Resolve("systemd-cred"); p != nil {
		t.Errorf("a protector was resolved: %v", p)
	}
	if _, _, err := k.New(); err == nil || !strings.Contains(err.Error(), "the data key comes with part 2") {
		t.Errorf("New: %v", err)
	}
	// Through the service's pair: the request fails with that reason, and
	// nothing is written.
	f := newLinuxFixture(t)
	f.parts.key = serviceKey
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := f.run(ctx)
	pc := f.connect(channel.OpPair)
	if err := channel.SendRequest(pc, channel.Request{Code: "ABCDEFGH"}); err != nil {
		t.Fatal(err)
	}
	out, code := consoleOf(t, pc)
	if code != 1 || !strings.Contains(out, "the data key comes with part 2") {
		t.Fatalf("pair: %d %q", code, out)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "state")); err == nil {
		t.Error("a state file was written")
	}
	cancel()
	f.wait(done)
}

func TestCheckedStateDir(t *testing.T) {
	uid := uint32(os.Getuid())
	dir := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := checkStateDirAt(dir, uid, false); err != nil || got != dir {
		t.Fatalf("a good folder: %q %v", got, err)
	}
	if _, err := checkStateDirAt(dir, uid+1, false); err == nil {
		t.Error("another owner accepted")
	}
	for _, mode := range []os.FileMode{0o750, 0o755, 0o710, 0o701, 0o770, 0o600} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := checkStateDirAt(dir, uid, false); err == nil {
			t.Errorf("mode %o accepted", mode)
		}
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(dir), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := checkStateDirAt(link, uid, false); err == nil {
		t.Error("a link accepted")
	}
	file := filepath.Join(filepath.Dir(dir), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := checkStateDirAt(file, uid, false); err == nil {
		t.Error("a file accepted")
	}
	if _, err := checkStateDirAt(filepath.Join(dir, "missing"), uid, false); err == nil {
		t.Error("a missing folder accepted")
	}
	// With the walk, the folders above must be root's: the test's own are
	// not (unless the test runs as root).
	if os.Getuid() != 0 {
		if _, err := checkStateDirAt(dir, uid, true); err == nil {
			t.Error("a state folder under this user's folders passed the walk")
		}
	}
}

// Started by hand, the service says so and does nothing: no
// configuration is read.
func TestRunServiceRefusesWithoutActivation(t *testing.T) {
	old := socketActivated
	socketActivated = func() bool { return false }
	defer func() { socketActivated = old }()
	var out, errb bytes.Buffer
	if code := runService([]string{"--name", "work"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), textServiceFromSystemd) {
		t.Errorf("exit %d, %q", code, errb.String())
	}
	errb.Reset()
	if code := runService([]string{"--name", "Bad Name"}, &out, &errb); code != 2 {
		t.Errorf("a bad name: exit %d", code)
	}
	if code := runService([]string{"--name", "work", "extra"}, &out, &errb); code != 2 {
		t.Errorf("an extra argument: exit %d", code)
	}
	if code := runService(nil, &out, &errb); code != 2 {
		t.Errorf("no name: exit %d", code)
	}
}

func TestSocketActivatedReadsTheVariables(t *testing.T) {
	t.Setenv("LISTEN_PID", fmt.Sprint(os.Getpid()))
	t.Setenv("LISTEN_FDS", "1")
	if !socketActivated() {
		t.Error("an activated process not seen")
	}
	t.Setenv("LISTEN_FDS", "2")
	if socketActivated() {
		t.Error("two descriptors accepted")
	}
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_PID", fmt.Sprint(os.Getpid()+1))
	if socketActivated() {
		t.Error("another process's activation accepted")
	}
	t.Setenv("LISTEN_PID", "")
	if socketActivated() {
		t.Error("no pid accepted")
	}
}

func TestJournalSink(t *testing.T) {
	var b bytes.Buffer
	l := slog.New(&eventLogHandler{sink: &journalSink{w: &b}, name: "work"})
	l.Info("started", "code", 0, "err", "/etc/secret", "value", "hunter2")
	l.Warn("two\nlines")
	l.Error("failed", "code", 112)
	want := "<6>pairing work: started code=0\n<4>pairing work: two lines\n<3>pairing work: failed code=112\n"
	if b.String() != want {
		t.Errorf("got %q, want %q", b.String(), want)
	}
	_ = io.Discard
}

func TestParseRefusal(t *testing.T) {
	failed := func(status string) string {
		return "ActiveState=failed\nResult=exit-code\nExecMainStatus=" + status + "\n"
	}
	for _, c := range []uint32{110, 111, 112} {
		var re *serviceRefusedError
		if err := parseRefusal(failed(fmt.Sprint(c))); !errors.As(err, &re) || re.code != c {
			t.Errorf("code %d: %v", c, err)
		}
		hit := fmt.Sprintf("ActiveState=failed\nSubState=failed\nResult=start-limit-hit\nExecMainStatus=%d\n", c)
		if err := parseRefusal(hit); !errors.As(err, &re) || re.code != c {
			t.Errorf("start limit hit, code %d: %v", c, err)
		}
	}
	for _, out := range []string{
		"ActiveState=failed\nResult=start-limit-hit\nExecMainStatus=1\n",
		"ActiveState=failed\nResult=start-limit-hit\nExecMainStatus=0\n",
	} {
		if err := parseRefusal(out); err != nil {
			t.Errorf("%q: %v", out, err)
		}
	}
	for _, out := range []string{
		"ActiveState=activating\nSubState=start\nResult=exit-code\nExecMainStatus=110\n",
		failed("1"), failed("109"), failed("113"), failed("x"),
		"ActiveState=active\nResult=success\nExecMainStatus=110\n",
		"ActiveState=failed\nResult=signal\nExecMainStatus=110\n",
		"ActiveState=inactive\nResult=exit-code\nExecMainStatus=110\n",
		"",
	} {
		if err := parseRefusal(out); err != nil {
			t.Errorf("%q: %v", out, err)
		}
	}
	var re *serviceRefusedError
	if err := parseRefusal("ActiveState=activating\nSubState=auto-restart\nResult=exit-code\nExecMainStatus=110\n"); !errors.As(err, &re) || re.code != 110 {
		t.Errorf("a unit waiting to restart: %v", err)
	}
	err := parseRefusal(failed("110"))
	if !strings.Contains(err.Error(), "configuration file is missing, is not valid, or can be changed by someone other than root") || !strings.Contains(err.Error(), "journal") {
		t.Errorf("text %q", err)
	}
}

// The refusal is read through systemctl by absolute path, with a fixed
// environment; a missing or failing systemctl says nothing.
func TestServiceRefusalAsksSystemctl(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "systemctl")
	args := filepath.Join(dir, "args")
	body := "#!/bin/sh\necho \"$@\" > " + args + "\nprintf 'ActiveState=failed\\nResult=exit-code\\nExecMainStatus=112\\n'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	old := systemctlPaths
	systemctlPaths = []string{filepath.Join(dir, "none"), script}
	defer func() { systemctlPaths = old }()
	var re *serviceRefusedError
	if err := serviceRefusal("work"); !errors.As(err, &re) || re.code != 112 {
		t.Fatalf("%v", err)
	}
	got, _ := os.ReadFile(args)
	if strings.TrimSpace(string(got)) != "show --property=ActiveState,SubState,Result,ExecMainStatus -- vettid-agent-work.service" {
		t.Errorf("systemctl got %q", got)
	}
	systemctlPaths = []string{filepath.Join(dir, "missing")}
	if err := serviceRefusal("work"); err != nil {
		t.Errorf("a missing systemctl: %v", err)
	}
}

// systemctl's output is read up to a bound (past it, nothing is said),
// and a program that holds the pipe after systemctl is killed does not
// hold the stub.
func TestServiceRefusalBoundsSystemctl(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old, oldT, oldW := systemctlPaths, systemctlTimeout, systemctlWaitDelay
	defer func() { systemctlPaths, systemctlTimeout, systemctlWaitDelay = old, oldT, oldW }()
	const refused = "printf 'ActiveState=failed\\nResult=exit-code\\nExecMainStatus=112\\n'\n"

	// Just under the bound (the answer, then padding): read.
	pad := func(n int) string { return "head -c " + fmt.Sprint(n) + " /dev/zero | tr '\\0' 'x'; echo\n" }
	systemctlPaths = []string{write("under", "#!/bin/sh\n"+refused+pad(maxSystemctlOutput-200))}
	var re *serviceRefusedError
	if err := serviceRefusal("work"); !errors.As(err, &re) || re.code != 112 {
		t.Errorf("an answer under the bound: %v", err)
	}
	// Past it: nothing is said, whatever it starts with.
	systemctlPaths = []string{write("over", "#!/bin/sh\n"+refused+pad(maxSystemctlOutput+10))}
	if err := serviceRefusal("work"); err != nil {
		t.Errorf("an answer past the bound: %v", err)
	}
	// A background program holding the pipe after systemctl is killed.
	systemctlTimeout, systemctlWaitDelay = 200*time.Millisecond, 200*time.Millisecond
	systemctlPaths = []string{write("hold", "#!/bin/sh\nsleep 30 &\nsleep 30\n")}
	start := time.Now()
	if err := serviceRefusal("work"); err != nil {
		t.Errorf("a hung systemctl: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("a hung systemctl held the stub for %v", d)
	}
}

// Every reason the accounts check gives has its own text.
func TestRunsRefusedTexts(t *testing.T) {
	seen := map[string]channel.Reason{}
	for _, r := range []channel.Reason{channel.ReasonAccountMissing, channel.ReasonMemberIsRoot, channel.ReasonConnectorIsMember,
		channel.ReasonRunnerIsMember, channel.ReasonRunnersNotApart, channel.ReasonConnectorAdmin, channel.ReasonRunnerAdmin,
		channel.ReasonRunnerGrouped, channel.ReasonConnectorInMember, channel.ReasonMemberInConnector, channel.ReasonRunnerGroupShared,
		channel.ReasonAccountAliased, channel.ReasonServiceGroups, channel.ReasonConnectorGroup} {
		text := textRunsRefused(&channel.AccountsError{Reason: r})
		if !strings.HasPrefix(text, "Runs and proxies are off: ") || strings.Contains(text, string(r)) || strings.Contains(text, "its accounts are not kept apart") {
			t.Errorf("%s: %q", r, text)
		}
		if prev, dup := seen[text]; dup {
			t.Errorf("%s and %s share a text", prev, r)
		}
		seen[text] = r
	}
	if text := textRunsRefused(errors.New("/etc/passwd: gone")); strings.Contains(text, "passwd") {
		t.Errorf("an unread database is named in the text: %q", text)
	}
	a := newAccountsState("work", errors.New("x"))
	if a.code() != "accounts_unread" || a.RunsRefused() == nil || len(a.lines()) != 1 {
		t.Error("an unread database")
	}
	if len(newAccountsState("work", nil).lines()) != 0 {
		t.Error("a passing check says something")
	}
}

// A growth of the gap between CLOCK_BOOTTIME and CLOCK_MONOTONIC is a
// sleep.
func TestFollowResume(t *testing.T) {
	var mu sync.Mutex
	boot, mono := time.Hour, 50*time.Minute
	clocks := func() (time.Duration, time.Duration, error) {
		mu.Lock()
		defer mu.Unlock()
		return boot, mono, nil
	}
	advance := func(b, m time.Duration) {
		mu.Lock()
		boot, mono = boot+b, mono+m
		mu.Unlock()
	}
	var n int
	var nmu sync.Mutex
	count := func() int { nmu.Lock(); defer nmu.Unlock(); return n }
	log := &syncBuffer{}
	stop := followResume(context.Background(), slog.New(&eventLogHandler{sink: &journalSink{w: log}, name: "work"}), clocks, 5*time.Millisecond,
		func() { nmu.Lock(); n++; nmu.Unlock() })
	defer stop()
	waitFor := func(want int) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); count() != want; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("resumes %d, want %d", count(), want)
			}
		}
	}
	// Time passing evenly is not a sleep.
	advance(time.Second, time.Second)
	time.Sleep(60 * time.Millisecond)
	if count() != 0 {
		t.Fatal("time passing counted as a sleep")
	}
	// A short gap is not either.
	advance(100*time.Millisecond, 0)
	time.Sleep(60 * time.Millisecond)
	if count() != 0 {
		t.Fatal("a gap of 100 ms counted as a sleep")
	}
	advance(30*time.Second, 0)
	waitFor(1)
	advance(time.Second, time.Second)
	advance(10*time.Minute, 0)
	waitFor(2)
	if !strings.Contains(log.String(), "resumed from sleep") {
		t.Errorf("log %q", log.String())
	}
}

func TestFollowResumeNeedsAClock(t *testing.T) {
	stop := followResume(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), nil, time.Second, func() { t.Error("called") })
	stop()
	bad := func() (time.Duration, time.Duration, error) { return 0, 0, errors.New("no clock") }
	stop = followResume(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), bad, time.Millisecond, func() { t.Error("called") })
	stop()
}

func TestBootAndMonotonic(t *testing.T) {
	b, m, err := bootAndMonotonic()
	if err != nil || b+time.Second < m || m <= 0 {
		t.Errorf("boot %v monotonic %v: %v", b, m, err)
	}
}
