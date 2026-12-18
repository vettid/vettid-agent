//go:build linux

package main

// Root tests of the connector service on Linux (AGENT-PLAN A5.6;
// AGENT-LINUX-RUNTIME §4, §13). They run only as root with
// VETTID_TEST_LINUX_ROOT=1, on a Linux VM or the ubuntu CI runner: a
// throwaway pairing with its accounts and groups, the test binary copied
// to a root-owned folder, and the real units of install.ConnectorServiceText
// and ConnectorSocketText (without the run helper's socket) written to
// /etc/systemd/system, with the sealed key as LoadCredentialEncrypted= loads it. Each
// test removes everything it made in cleanup when it fails, though not
// when the test binary is killed or times out (Go runs no cleanup then):
// on a reused machine remove any vettid-c-*, vettid-r-* and vettid-m-*
// accounts, the vettid-agent-t* units and /etc/vettid-agent/t* left by
// such a run.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/syscred"
)

const rootRoleVar = "VETTID_TEST_SERVICE_ROLE"

// TestRootHelperService is the service as systemd starts it.
func TestRootHelperService(t *testing.T) {
	if os.Getenv(rootRoleVar) != "service" {
		t.Skip("a helper process of the root tests")
	}
	os.Exit(runService([]string{"--name", os.Getenv("VETTID_TEST_NAME")}, os.Stdout, os.Stderr))
}

// TestRootHelperClient is a client run as another user: it dials and
// prints "result" and the outcome.
func TestRootHelperClient(t *testing.T) {
	if os.Getenv(rootRoleVar) != "client" {
		t.Skip("a helper process of the root tests")
	}
	n := os.Getenv("VETTID_TEST_NAME")
	fmt.Println("result", dialOutcome(n, channel.Op(os.Getenv("VETTID_TEST_OP"))))
}

// TestRootHelperStub is the member's `status --name`, through the real stub
// dial path: it prints what the stub tells on standard error.
func TestRootHelperStub(t *testing.T) {
	if os.Getenv(rootRoleVar) != "stub" {
		t.Skip("a helper process of the root tests")
	}
	var out, errb bytes.Buffer
	code := runChannelCommand("status", os.Getenv("VETTID_TEST_NAME"), channel.OpStatus, noRequest, &out, &errb)
	fmt.Printf("stub exit %d\nstub says %s\n", code, strings.ReplaceAll(strings.TrimSpace(errb.String()+out.String()), "\n", " | "))
}

// dialOutcome dials pairing n's channel for op and names the outcome.
// For status it also sends the request and returns the text.
func dialOutcome(n string, op channel.Op) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	f, err := channel.Dial(ctx, channel.DialConfig{Pipe: channel.SocketPath(n), Service: channel.ServiceAccount(n), Op: op, Version: readVersion().Version})
	if err != nil {
		for _, e := range []struct {
			err  error
			name string
		}{
			{channel.ErrNoService, "no_service"}, {channel.ErrNotService, "not_service"}, {channel.ErrAccessDenied, "access_denied"},
			{channel.ErrNotAllowed, "not_allowed"}, {channel.ErrMemberIsAdmin, "member_is_admin"}, {channel.ErrVersionsDiffer, "versions_differ"},
			{channel.ErrBadHello, "bad_hello"}, {channel.ErrBusy, "busy"}, {channel.ErrInUse, "in_use"},
		} {
			if errors.Is(err, e.err) {
				return e.name
			}
		}
		return "other: " + err.Error()
	}
	defer f.Close()
	switch op {
	case channel.OpStatus, channel.OpForget:
		if err := channel.SendRequest(f, channel.Request{}); err != nil {
			return "other: " + err.Error()
		}
		_ = f.SetDeadline(time.Now().Add(20 * time.Second))
		var out bytes.Buffer
		code, err := channel.Relay(f, &out)
		if err != nil {
			return "other: " + err.Error()
		}
		return fmt.Sprintf("ok %d %s", code, strings.ReplaceAll(strings.TrimSpace(out.String()), "\n", " | "))
	}
	return "ok"
}

type svcEnv struct {
	t         *testing.T
	name      string
	bin       string
	conn      string
	runners   [2]string
	member    string
	group     string // the member group
	service   string // unit names
	socket    string
	cfgDir    string
	stateDir  string
	connUID   uint32
	runnerUID [2]uint32
	memberUID uint32
}

func randHex(t *testing.T, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func (e *svcEnv) cmd(args ...string) string {
	e.t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		e.t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// later runs a cleanup step, reporting a failure without stopping the
// others.
func (e *svcEnv) later(args ...string) {
	e.t.Cleanup(func() {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			e.t.Errorf("cleanup %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	})
}

func idsOf(t *testing.T, name string) (uint32, uint32) {
	t.Helper()
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	return uint32(uid), uint32(gid)
}

func (e *svcEnv) show(prop string) string {
	out, err := exec.Command("systemctl", "show", "--value", "--property="+prop, e.service).Output()
	if err != nil {
		e.t.Fatalf("systemctl show %s: %v", prop, err)
	}
	return strings.TrimSpace(string(out))
}

// writeConfig writes the pairing's configuration as install will:
// root:<connector's group>, 0640, in /etc/vettid-agent/<n> (root, 0755).
func (e *svcEnv) writeConfig(mode os.FileMode, mutate func(map[string]any)) {
	e.t.Helper()
	cfg := map[string]any{"member_uid": e.memberUID, "connector_uid": e.connUID, "runner_uids": []uint32{e.runnerUID[0], e.runnerUID[1]},
		"idle_stop_seconds": 30, "no_tpm": true}
	if mutate != nil {
		mutate(cfg)
	}
	b, _ := json.Marshal(cfg)
	p := filepath.Join(e.cfgDir, "service.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		e.t.Fatal(err)
	}
	_, gid := idsOf(e.t, e.conn)
	if err := os.Chown(p, 0, int(gid)); err != nil {
		e.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		e.t.Fatal(err)
	}
}

func (e *svcEnv) restartService() {
	e.t.Helper()
	// stop the running service (if any), clear a failure, and let the
	// socket start it at the next connect
	_ = exec.Command("systemctl", "stop", e.service).Run()
	_ = exec.Command("systemctl", "reset-failed", e.service, e.socket).Run()
	_ = exec.Command("systemctl", "start", e.socket).Run()
}

// setupSvc makes the pairing's accounts and units, and starts the
// socket.
func setupSvc(t *testing.T) *svcEnv { return setupSvcWith(t, "") }

// setupSvcWith is setupSvc with RestartSec= set to restartSec if given.
func setupSvcWith(t *testing.T, restartSec string) *svcEnv {
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	r := randHex(t, 3)
	e := &svcEnv{t: t, name: "t" + r}
	e.conn = channel.ConnectorUser(e.name)
	e.runners = [2]string{channel.RunnerUser(e.name, 1), channel.RunnerUser(e.name, 2)}
	e.member, e.group = "vtm"+r, channel.MemberGroup(e.name)
	e.service, e.socket = install.ConnectorServiceUnit(e.name), install.ConnectorSocketUnit(e.name)
	e.cfgDir, e.stateDir = channel.ConfigDir(e.name), filepath.Join(stateRoot, e.name)

	for _, u := range []string{e.conn, e.runners[0], e.runners[1], e.member} {
		args := []string{"useradd", "--no-create-home", "--shell", "/usr/sbin/nologin", "--user-group"}
		if u != e.member {
			args = append(args, "--system")
		}
		e.cmd(append(args, u)...)
		e.later("userdel", u)
	}
	e.cmd("groupadd", "--system", e.group)
	e.later("groupdel", e.group)
	e.cmd("gpasswd", "-a", e.member, e.group)
	e.connUID, _ = idsOf(t, e.conn)
	e.runnerUID[0], _ = idsOf(t, e.runners[0])
	e.runnerUID[1], _ = idsOf(t, e.runners[1])
	e.memberUID, _ = idsOf(t, e.member)

	// The test binary, where the connector's account can run it.
	dir := "/usr/local/libexec/vettid-test-" + r
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	e.bin = filepath.Join(dir, "vettid-agent.test")
	dst, err := os.OpenFile(e.bin, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	dst.Close()

	// The configuration folder, as install makes it: /etc/vettid-agent
	// (root, 0755; left in place when other pairings use it) and
	// <n> in it.
	if err := os.MkdirAll(channel.ConfigRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(e.cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(e.cfgDir); _ = os.Remove(channel.ConfigRoot) })
	e.writeConfig(0o640, nil)
	// The sealed key, as install seals its placeholder: to the host key
	// (the TPM tests of keys_root_linux_test.go seal to a TPM).
	e.seal(syscred.ModeHost)

	// The real units, with the helper's socket (a later part) left out and
	// the test binary as the program.
	svc := install.ConnectorServiceText(e.name)
	var lines []string
	for _, l := range strings.Split(svc, "\n") {
		switch {
		case strings.HasPrefix(l, "ExecStart="):
			l = "ExecStart=" + e.bin + " -test.run=^TestRootHelperService$ -test.count=1\n" +
				"Environment=" + rootRoleVar + "=service VETTID_TEST_NAME=" + e.name
		case restartSec != "" && strings.HasPrefix(l, "RestartSec="):
			l = "RestartSec=" + restartSec
		case strings.HasPrefix(l, "Requires=") || strings.HasPrefix(l, "After="):
			l = strings.Split(l, " ")[0]
		}
		lines = append(lines, l)
	}
	units := "/etc/systemd/system/"
	write := func(name, text string) {
		if err := os.WriteFile(units+name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(e.service, strings.Join(lines, "\n"))
	write(e.socket, install.ConnectorSocketText(e.name))
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "stop", e.socket, e.service).Run()
		_ = exec.Command("systemctl", "reset-failed", e.service, e.socket).Run()
		os.Remove(units + e.service)
		os.Remove(units + e.socket)
		_ = exec.Command("systemctl", "daemon-reload").Run()
		os.RemoveAll(e.stateDir)
		_ = os.Remove(stateRoot) // only when empty: never a real pairing's
		os.Remove(channel.SocketPath(e.name))
		_ = os.Remove(channel.SocketDir)
	})
	e.cmd("systemctl", "daemon-reload")
	e.cmd("systemctl", "start", e.socket)
	return e
}

// as runs the test binary as user, in role.
func (e *svcEnv) as(name, role string, op channel.Op) string {
	e.t.Helper()
	if role == "stub" {
		return e.runAs(name, "TestRootHelperStub", role, op, "stub says ")
	}
	return e.runAs(name, "TestRootHelperClient", role, op, "result ")
}

func (e *svcEnv) runAs(name, test, role string, op channel.Op, prefix string) string {
	e.t.Helper()
	uid, gid := idsOf(e.t, name)
	c := exec.Command(e.bin, "-test.run=^"+test+"$", "-test.count=1", "-test.v")
	c.Env = []string{"PATH=/usr/bin:/bin", rootRoleVar + "=" + role, "VETTID_TEST_NAME=" + e.name, "VETTID_TEST_OP=" + string(op)}
	c.Dir = "/"
	// The member's groups as its login holds them: its primary group and
	// the member group.
	groups := []uint32{gid}
	if name == e.member {
		_, mg := idsOfGroup(e.t, e.group)
		groups = append(groups, mg)
	}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: groups}}
	out, err := c.CombinedOutput()
	for _, l := range strings.Split(string(out), "\n") {
		if r, ok := strings.CutPrefix(l, prefix); ok {
			return r
		}
	}
	e.t.Fatalf("client as %s: %v\n%s", name, err, out)
	return ""
}

func idsOfGroup(t *testing.T, name string) (string, uint32) {
	g, err := user.LookupGroup(name)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseUint(g.Gid, 10, 32)
	return g.Name, uint32(id)
}

// waitFor polls until f is true.
func waitFor(t *testing.T, what string, within time.Duration, f func() bool) {
	t.Helper()
	for end := time.Now().Add(within); !f(); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// The socket starts the service as the connector's account, under the
// unit's hardening, with the state folder systemd made; root gets status
// and forget, the member gets its tools and not pair; the accounts check
// passes for the accounts install makes (AGENT-LINUX-RUNTIME §4, §13).
func TestRootServiceStartsAndServes(t *testing.T) {
	e := setupSvc(t)
	got := dialOutcome(e.name, channel.OpStatus)
	if !strings.HasPrefix(got, "ok 0 Not paired.") || strings.Contains(got, "Runs and proxies are off") {
		t.Fatalf("status as root: %q", got)
	}
	pid := e.show("MainPID")
	status, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		fmt.Sprintf("\nUid:\t%d\t%d\t%d\t%d\n", e.connUID, e.connUID, e.connUID, e.connUID),
		"\nNoNewPrivs:\t1\n",
		"\nCapEff:\t0000000000000000\n",
		"\nCapBnd:\t0000000000000000\n",
	} {
		if !strings.Contains(string(status), want) {
			t.Errorf("the service's /proc status lacks %q", strings.TrimSpace(want))
		}
	}
	// The state folder systemd made passes the service's own check, and is
	// the connector's, 0700.
	var st syscall.Stat_t
	if err := syscall.Lstat(e.stateDir, &st); err != nil || st.Uid != e.connUID || st.Mode&0o7777 != 0o700 {
		t.Errorf("the state folder: %v uid %d mode %o", err, st.Uid, st.Mode&0o7777)
	}
	for op, want := range map[channel.Op]string{channel.OpForget: "ok 0 Nothing to forget: this connector holds no pairing.", channel.OpMCP: "not_allowed"} {
		if got := dialOutcome(e.name, op); got != want {
			t.Errorf("root %s: %q, want %q", op, got, want)
		}
	}
	// This service has no run helper to ask, so the member's tools wait
	// for a first administrator check that never comes and are refused
	// (AGENT-LINUX-RUNTIME §11.3, fail closed); with a helper they are
	// admitted (TestRootRunHelperFirstCheckAdmitsTools).
	for op, want := range map[channel.Op]string{channel.OpMCP: "not_allowed", channel.OpPair: "not_allowed", channel.OpForget: "not_allowed"} {
		if got := e.as(e.member, "client", op); got != want {
			t.Errorf("member %s: %q, want %q", op, got, want)
		}
	}
	if got := e.as(e.runners[0], "client", channel.OpStatus); got != "access_denied" {
		t.Errorf("a runner's status: %q, want access_denied", got)
	}
}

// After its idle time the service exits 0 and the socket stays; the next
// client starts it again (AGENT-PLAN §4.9).
func TestRootServiceIdleStopAndRestart(t *testing.T) {
	e := setupSvc(t)
	if got := dialOutcome(e.name, channel.OpStatus); !strings.HasPrefix(got, "ok 0") {
		t.Fatalf("status: %q", got)
	}
	first := e.show("MainPID")
	if first == "0" || first == "" {
		t.Fatalf("no service pid: %q", first)
	}
	waitFor(t, "the idle stop", 60*time.Second, func() bool { return e.show("ActiveState") == "inactive" })
	if r, s := e.show("Result"), e.show("ExecMainStatus"); r != "success" || s != "0" {
		t.Errorf("the idle stop: result %q status %q, want success and 0", r, s)
	}
	if e.show("ActiveState") == "failed" || strings.TrimSpace(e.cmdOut("systemctl", "is-active", e.socket)) != "active" {
		t.Error("the socket does not stay up after the idle stop")
	}
	if got := dialOutcome(e.name, channel.OpStatus); !strings.HasPrefix(got, "ok 0") {
		t.Fatalf("status after the idle stop: %q", got)
	}
	if second := e.show("MainPID"); second == first {
		t.Errorf("the same process (%s) after an idle stop", second)
	}
}

// poke connects to the socket and leaves, which starts the service
// without waiting for its answer.
func (e *svcEnv) poke() {
	c, err := net.Dial("unix", channel.SocketPath(e.name))
	if err != nil {
		e.t.Fatal(err)
	}
	c.Close()
}

func (e *svcEnv) cmdOut(args ...string) string {
	out, _ := exec.Command(args[0], args[1:]...).CombinedOutput()
	return string(out)
}

// With a runner in the connector's group the service serves status, and
// says runs and proxies are off, and why.
func TestRootServiceAccountsRefusal(t *testing.T) {
	e := setupSvc(t)
	e.cmd("gpasswd", "-a", e.runners[0], e.conn)
	e.restartService()
	got := dialOutcome(e.name, channel.OpStatus)
	if !strings.HasPrefix(got, "ok 0 Not paired.") || !strings.Contains(got, "Runs and proxies are off: a run account is in the connector's group or the member's group.") {
		t.Fatalf("status: %q", got)
	}
	// Put right, the next start runs again.
	e.cmd("gpasswd", "-d", e.runners[0], e.conn)
	e.restartService()
	if got := dialOutcome(e.name, channel.OpStatus); strings.Contains(got, "Runs and proxies are off") {
		t.Errorf("status after the fix: %q", got)
	}
	// The member in the connector's group.
	e.cmd("gpasswd", "-a", e.member, e.conn)
	e.later("gpasswd", "-d", e.member, e.conn)
	e.restartService()
	if got := dialOutcome(e.name, channel.OpStatus); !strings.Contains(got, "Runs and proxies are off: the member is in the connector's group.") {
		t.Errorf("status with the member in the connector's group: %q", got)
	}
}

// A configuration that fails its check stops the service with code 110,
// and the stub's refusal reading names it from systemd's state.
func TestRootServiceConfigRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		mode   os.FileMode
		mutate func(e *svcEnv)
	}{
		"mode 0644":                 {0o644, nil},
		"group write":               {0o660, nil},
		"not root's":                {0o640, func(e *svcEnv) { _ = os.Chown(filepath.Join(e.cfgDir, "service.json"), int(e.memberUID), -1) }},
		"wrong group":               {0o640, func(e *svcEnv) { _ = os.Chown(filepath.Join(e.cfgDir, "service.json"), 0, 0) }},
		"folder writable by others": {0o640, func(e *svcEnv) { _ = os.Chmod(e.cfgDir, 0o777) }},
	} {
		t.Run(name, func(t *testing.T) {
			e := setupSvc(t)
			e.writeConfig(tc.mode, nil)
			if tc.mutate != nil {
				tc.mutate(e)
			}
			e.restartService()
			e.poke()
			var re *serviceRefusedError
			waitFor(t, "systemd's record of the refusal", 15*time.Second, func() bool {
				err := serviceRefusal(e.name)
				return errors.As(err, &re) && re.code == 110
			})
			if !strings.Contains(re.Error(), "its configuration file is missing, is not valid, or can be changed by someone other than root") {
				t.Errorf("text %q", re)
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		e := setupSvc(t)
		if err := os.Remove(filepath.Join(e.cfgDir, "service.json")); err != nil {
			t.Fatal(err)
		}
		e.restartService()
		e.poke()
		var re *serviceRefusedError
		waitFor(t, "systemd's record of the refusal", 15*time.Second, func() bool {
			return errors.As(serviceRefusal(e.name), &re) && re.code == 110
		})
	})
}

// A configuration naming other uids than the accounts' stops nothing but
// says runs are off (the accounts check, not the file check).
func TestRootServiceConfigUIDsDiffer(t *testing.T) {
	e := setupSvc(t)
	e.writeConfig(0o640, func(c map[string]any) { c["runner_uids"] = []uint32{e.runnerUID[0], e.runnerUID[0]} })
	e.restartService()
	got := dialOutcome(e.name, channel.OpStatus)
	if !strings.Contains(got, "Runs and proxies are off: an account of this pairing is missing, is not the one its configuration names, or the connector's own group is not its primary group.") {
		t.Errorf("status: %q", got)
	}
}

// Started by hand, as root, the service refuses and exits 2 with its
// text, and never takes a socket.
func TestRootServiceByHandRefuses(t *testing.T) {
	e := setupSvc(t)
	c := exec.Command(e.bin, "-test.run=^TestRootHelperService$", "-test.count=1")
	c.Env = []string{"PATH=/usr/bin:/bin", rootRoleVar + "=service", "VETTID_TEST_NAME=" + e.name}
	var errb bytes.Buffer
	c.Stderr = &errb
	err := c.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 2 || !strings.Contains(errb.String(), textServiceFromSystemd) {
		t.Errorf("by hand: %v %q", err, errb.String())
	}
}

// The journal holds the pairing's name and fixed words only.
func TestRootServiceJournalHoldsNoValues(t *testing.T) {
	e := setupSvc(t)
	e.cmd("gpasswd", "-a", e.runners[1], e.group)
	e.restartService()
	if got := dialOutcome(e.name, channel.OpStatus); !strings.HasPrefix(got, "ok 0") {
		t.Fatalf("status: %q", got)
	}
	out := e.cmdOut("journalctl", "-u", e.service, "--no-pager", "-o", "cat")
	if !strings.Contains(out, "pairing "+e.name+": started") || !strings.Contains(out, "runs and proxies are refused code=runner_grouped") {
		t.Errorf("journal: %q", out)
	}
	for _, bad := range []string{"/etc/", "/var/lib", strconv.Itoa(int(e.connUID)) + ":", e.conn, "uid"} {
		if strings.Contains(out, bad) {
			t.Errorf("the journal holds %q: %q", bad, out)
		}
	}
}

// The member's stub shows the service's own reason for a refusal to start,
// inside the first restart window (the dial ends at the hello) and after
// the start limit is hit (the socket is gone): the real stub dial path
// against the real units, with a configuration that fails its check.
func TestRootServiceStubShowsRefusal(t *testing.T) {
	const reason = "the connector service refused to start: its configuration file is missing, is not valid, or can be changed by someone other than root. The system journal has an entry from it."
	t.Run("in the restart window", func(t *testing.T) {
		e := setupSvcWith(t, "60")
		e.writeConfig(0o644, nil)
		e.poke()
		waitFor(t, "the unit waiting to restart", 15*time.Second, func() bool {
			return e.show("ActiveState") == "activating" && e.show("SubState") == "auto-restart"
		})
		got := e.as(e.member, "stub", channel.OpStatus)
		if !strings.Contains(got, reason) {
			t.Errorf("the stub says %q, want it to hold %q", got, reason)
		}
	})
	t.Run("after the start limit", func(t *testing.T) {
		e := setupSvcWith(t, "1")
		e.writeConfig(0o644, nil)
		e.poke()
		// systemd marks the socket failed (service-start-limit-hit) and
		// removes its file; the service unit itself stays failed with its
		// last exit's result and status.
		waitFor(t, "the start limit", 30*time.Second, func() bool {
			return strings.TrimSpace(e.cmdOut("systemctl", "show", "--value", "--property=Result", e.socket)) == "service-start-limit-hit"
		})
		if _, err := os.Lstat(channel.SocketPath(e.name)); err == nil {
			t.Error("the socket's file is still there after the start limit")
		}
		got := e.as(e.member, "stub", channel.OpStatus)
		if !strings.Contains(got, reason) {
			t.Errorf("the stub says %q, want it to hold %q", got, reason)
		}
		// With the configuration put right and the failure cleared, the
		// stub gets the service again.
		e.writeConfig(0o640, nil)
		e.restartService()
		if got := e.as(e.member, "stub", channel.OpStatus); strings.Contains(got, "refused to start") || !strings.Contains(got, "Not paired") {
			t.Errorf("the stub after the fix says %q", got)
		}
	})
}

// A service whose own groups include the member group refuses runs (a gid
// no group names is the unit test's: systemd won't start a unit holding one).
func TestRootServiceHeldGroupRefusal(t *testing.T) {
	e := setupSvc(t)
	// The unit gives the connector the member group as a supplementary
	// group, as a mistaken edit could.
	if err := os.MkdirAll("/etc/systemd/system/"+e.service+".d", 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll("/etc/systemd/system/" + e.service + ".d") })
	drop := "[Service]\nSupplementaryGroups=" + e.group + "\n"
	if err := os.WriteFile("/etc/systemd/system/"+e.service+".d/groups.conf", []byte(drop), 0o644); err != nil {
		t.Fatal(err)
	}
	e.cmd("systemctl", "daemon-reload")
	e.restartService()
	got := dialOutcome(e.name, channel.OpStatus)
	const want = "Runs and proxies are off: the connector holds a group other than its own."
	if !strings.Contains(got, want) {
		t.Errorf("status: %q", got)
	}
}
