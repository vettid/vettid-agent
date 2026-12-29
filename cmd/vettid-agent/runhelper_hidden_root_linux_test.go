//go:build linux

package main

// Root tests of the hidden paths (AGENT-LINUX-CHECKER §8, §9 "Varlink and
// the hidden paths"): the real helper unit with a socket of the test's own
// hidden in its InaccessiblePaths= and listed in varlink.json, a run going
// in it, and the socket made again, or another one made, in the host. The
// run is ended at once with hidden_path, the helper exits 0, and the next
// start finds a fresh helper that hides the new file. Run as root with
// VETTID_TEST_LINUX_ROOT=1 (see runhelper_root_linux_test.go).

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// vtSockPath is where a test makes a socket of its own that the helper's unit
// shows: the folder /run/systemd/resolve is the one the unit binds back that
// a test can write to besides the journal's (the rest of /run/systemd is an
// empty tmpfs in the unit, so a socket made there is never seen). The folder
// is made if the machine has none (no resolved), and removed after.
func vtSockPath(t *testing.T) string {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	const dir = "/run/systemd/resolve"
	if _, err := os.Lstat(dir); err != nil {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = exec.Command("restorecon", dir).Run()
		t.Cleanup(func() { _ = os.Remove(dir) })
	}
	return dir + "/vt-" + randHex(t, 3) + ".sock"
}

// hiddenSock is a Unix socket of the test's, made in /run/systemd/resolve.
type hiddenSock struct {
	t    *testing.T
	path string
	l    *net.UnixListener
}

// bindHidden makes the socket file at p, serving Varlink GetInfo with the
// interfaces (none: it never answers).
func bindHidden(t *testing.T, p string, interfaces ...string) *hiddenSock {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	_ = os.Remove(p)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	// Under SELinux a socket made here by a test is labeled for what made it
	// (init_var_run_t on AlmaLinux 10), which the manager may not mount over;
	// the file contexts of the path give it the label of resolved's own
	// sockets. Without SELinux there is no restorecon or it changes nothing.
	_ = exec.Command("restorecon", p).Run()
	s := &hiddenSock{t: t, path: p, l: l}
	t.Cleanup(func() { l.Close(); os.Remove(p) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 256)
				_, _ = c.Read(buf)
				if len(interfaces) == 0 {
					time.Sleep(3 * time.Second)
					return
				}
				b, _ := json.Marshal(map[string]any{"parameters": map[string]any{"interfaces": interfaces}})
				_, _ = c.Write(append(b, 0))
			}()
		}
	}()
	return s
}

// remake is what a daemon does that restarts: the file is unlinked and a
// new one bound in its place.
func (s *hiddenSock) remake(interfaces ...string) {
	s.l.Close()
	_ = os.Remove(s.path)
	*s = *bindHidden(s.t, s.path, interfaces...)
}

// hiddenUnitLines are the lines that give a test's helper the configuration
// the guard is for: the resolver's folder bound back whole, and each socket
// of the file's hidden list made inaccessible in it, as a unit that binds a
// folder would. The unit install writes binds only what it keeps, one by one,
// so nothing in it needs hiding; these tests keep the guard's own work under
// test, a socket made again over its node or a new one in a bound folder.
func hiddenUnitLines(hide []string) []string {
	out := []string{"BindReadOnlyPaths=-" + runhelper.ResolveDir}
	if len(hide) > 0 {
		out = append(out, "InaccessiblePaths=-"+strings.Join(hide, " -"))
	}
	return out
}

// machineFile is the file install would write for this machine now: every
// socket under /run/systemd judged, with the extra hidden ones of the test.
func machineFile(t *testing.T, extra ...string) runhelper.VarlinkFile {
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	// Making a socket in a bound folder inaccessible is refused by some
	// SELinux policies (AlmaLinux 10: an AVC on mounton, and the unit fails
	// with 226), which is why install's unit binds the sockets one by one.
	// These tests use the folder bind, so they run under an enforcing
	// SELinux only when asked.
	if b, err := os.ReadFile("/sys/fs/selinux/enforce"); err == nil && strings.TrimSpace(string(b)) == "1" && os.Getenv("VETTID_TEST_SELINUX_HIDE") == "" {
		t.Skip("SELinux is enforcing: the folder bind these tests use needs VETTID_TEST_SELINUX_HIDE=1")
	}
	f, err := runhelper.JudgeVarlink(runhelper.VarlinkSystemd, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range extra {
		// On the hidden list, and no longer on the kept one.
		f.Kept = slices.DeleteFunc(f.Kept, func(k runhelper.VarlinkKept) bool { return k.Path == p })
		if !slices.ContainsFunc(f.Hidden, func(h runhelper.VarlinkHidden) bool { return h.Path == p }) {
			f.Hidden = append(f.Hidden, runhelper.VarlinkHidden{Path: p, Reason: runhelper.VarlinkReasonInterface})
		}
	}
	sort.Slice(f.Hidden, func(i, j int) bool { return f.Hidden[i].Path < f.Hidden[j].Path })
	return f
}

// setupHiddenHelper is a helper whose unit hides what the file lists as
// hidden, as install's unit does, besides its own list; write: the file is
// written (without it the helper reads none). The unit's own hidden list
// is then the file's.
func setupHiddenHelper(t *testing.T, write bool, extra ...string) *hEnv {
	t.Helper()
	vf := machineFile(t, extra...)
	var hide []string
	for _, h := range vf.Hidden {
		hide = append(hide, h.Path)
	}
	h := setupHelperWith(t, func(lines []string) []string {
		var out []string
		for _, l := range lines {
			out = append(out, l)
			if strings.HasPrefix(l, "InaccessiblePaths=-/run/dbus") {
				out = append(out, hiddenUnitLines(hide)...)
			}
		}
		return out
	})
	if write {
		writeVarlink(t, h, vf)
	}
	return h
}

func writeVarlink(t *testing.T, h *hEnv, vf runhelper.VarlinkFile) {
	t.Helper()
	b, err := vf.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(channel.ConfigDir(h.name), runhelper.VarlinkFileName)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
}

// startedFile is the file the helper makes when a run has been told started
// and is about to wait for its end (the runtest seam VETTID_TEST_STARTED). It
// is in the helper's own folder under /run, the one place the helper's unit
// leaves writable there (all of /run is read only to it).
// The gate files of the seamed tests are in /run/vettid-policycheck, which the
// unit leaves writable too.
func (h *hEnv) startedFile() string { return checker.Dir(h.name) + "/vtstarted" }

// holdRun starts a run that sleeps for a few seconds, as the connector, and
// waits until it has started: going in its cgroup, and the helper past
// telling the connector started. A path that shows through before that ends
// the run as a refusal, with no exit to tell. The wait needs the runtest
// build, whose seam makes the started file.
func holdRun(t *testing.T, h *hEnv, extra ...string) chan []outcome {
	t.Helper()
	_ = os.Remove(h.startedFile())
	done := make(chan []outcome, 1)
	go func() { done <- h.connector("hold", append([]string{"VT_SECRET=x"}, extra...)...) }()
	waitFor(t, "a run going in the helper's cgroup", 30*time.Second, func() bool { return h.runProcs() > 0 })
	waitFor(t, "the run to have started", 30*time.Second, func() bool {
		_, err := os.Lstat(h.startedFile())
		return err == nil
	})
	return done
}

// runProcs counts the processes in the helper's run cgroups.
func (h *hEnv) runProcs() int {
	pid := h.mainPID()
	if pid == 0 {
		return 0
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return 0
	}
	rel := strings.TrimPrefix(strings.TrimSpace(string(b)), "0::")
	rel = strings.TrimSuffix(rel, "/supervisor")
	n := 0
	for _, s := range []string{"run-1", "run-2"} {
		if p, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", rel, s, "cgroup.procs")); err == nil {
			n += len(strings.Fields(string(p)))
		}
	}
	return n
}

// hiddenAgain holds a run so the helper is up, and checks that the path
// is the empty node in its view: the fresh helper hides it again.
func (h *hEnv) hiddenAgain(t *testing.T, p string) {
	t.Helper()
	done := holdRun(t, h)
	defer func() { <-done }()
	pid := strconv.Itoa(h.mainPID())
	var st, node syscallStat
	if !st.read("/proc/"+pid+"/root"+p) || !node.read("/proc/"+pid+"/root/run/systemd/inaccessible/sock") || st != node {
		t.Errorf("%s is not hidden again in the fresh helper", p)
	}
}

// helperExitedClean waits for the helper's service to be inactive and says
// that it ended with status 0 and Result=success.
func (h *hEnv) helperExitedClean(t *testing.T) {
	t.Helper()
	waitFor(t, "the helper to exit", 20*time.Second, func() bool { return !h.helperActive() })
	out, _ := exec.Command("systemctl", "show", "--property=Result,ExecMainStatus", h.hService).Output()
	if !strings.Contains(string(out), "Result=success") || !strings.Contains(string(out), "ExecMainStatus=0") {
		t.Errorf("the helper did not exit 0: %s", out)
	}
}

// endedAtOnce checks a run ended by something showing through: no later than
// a few seconds after, not the program's own 8 s and not terminate's grace.
func endedAtOnce(t *testing.T, done chan []outcome, since time.Time) outcome {
	t.Helper()
	select {
	case res := <-done:
		if time.Since(since) > 6*time.Second {
			t.Errorf("the run ended %v after the path showed through", time.Since(since))
		}
		if len(res) != 1 {
			t.Fatalf("%+v", res)
		}
		return res[0]
	case <-time.After(30 * time.Second):
		t.Fatal("the run did not end")
	}
	return outcome{}
}

const (
	textShown   = "showed through"
	textUpgrade = "vettid-agent install --upgrade"
)

// A hidden socket made again while a run goes: the run is ended at once
// with hidden_path and killed, the helper exits 0, and the next start has a
// fresh helper that hides the new file (§8, §9).
func TestRootRunHelperHiddenPathShowsThroughEndsTheRun(t *testing.T) {
	sock := vtSockPath(t)
	s := bindHidden(t, sock, "io.systemd.Manager")
	h := setupHiddenHelper(t, true, sock)
	done := holdRun(t, h)
	pid := h.mainPID()
	// A run can't reach it (§9: a run can't reach a hidden socket); the
	// helper's own namespace holds the empty node.
	if c, err := net.DialTimeout("unix", "/proc/"+strconv.Itoa(pid)+"/root"+sock, 2*time.Second); err == nil {
		c.Close()
		t.Error("the socket was reached from inside the helper's unit")
	}
	t0 := time.Now()
	s.remake("io.systemd.Manager")
	o := endedAtOnce(t, done, t0)
	if !o.Started || o.Signal != "KILL" || !strings.Contains(o.Err, textShown) || o.Unclean != "" {
		t.Errorf("the run's end: %+v", o)
	}
	h.helperExitedClean(t)
	// The next start: a fresh helper, with the new file hidden.
	res := h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Err != "" || !res[0].Started {
		t.Fatalf("the next start: %+v", res)
	}
	done = holdRun(t, h)
	if c, err := net.DialTimeout("unix", "/proc/"+strconv.Itoa(h.mainPID())+"/root"+sock, 2*time.Second); err == nil {
		c.Close()
		t.Error("the new file is not hidden in the fresh helper")
	}
	<-done
}

// A path that is on the list but absent at the start refuses nothing; once
// it is made while the helper runs, the run is ended (§9: a transient socket
// on the list).
func TestRootRunHelperHiddenTransientSocketOnTheList(t *testing.T) {
	sock := vtSockPath(t)
	h := setupHiddenHelper(t, true, sock)
	res := h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Err != "" || !res[0].Started {
		t.Fatalf("absent: %+v", res)
	}
	done := holdRun(t, h)
	t0 := time.Now()
	bindHidden(t, sock, "io.systemd.Manager")
	o := endedAtOnce(t, done, t0)
	if !strings.Contains(o.Err, textShown) || o.Signal != "KILL" {
		t.Errorf("%+v", o)
	}
	h.helperExitedClean(t)
}

// /run/dbus made again (the old one moved away and a new folder made, as a
// daemon that removes and makes its folder does) is caught the same way.
func TestRootRunHelperHiddenDbusMadeAgain(t *testing.T) {
	if _, err := os.Stat("/run/dbus"); err != nil {
		t.Skip("this computer has no /run/dbus")
	}
	h := setupHelper(t)
	done := holdRun(t, h)
	moved := "/run/dbus.vt-" + randHex(t, 3)
	if err := os.Rename("/run/dbus", moved); err != nil {
		t.Fatal(err)
	}
	restore := func() {
		_ = os.Remove("/run/dbus") // the new, empty one
		if _, err := os.Stat(moved); err == nil {
			_ = os.Rename(moved, "/run/dbus")
		}
	}
	t.Cleanup(restore)
	t0 := time.Now()
	if err := os.Mkdir("/run/dbus", 0o755); err != nil {
		restore()
		t.Fatal(err)
	}
	o := endedAtOnce(t, done, t0)
	restore()
	if !strings.Contains(o.Err, textShown) {
		t.Errorf("%+v", o)
	}
	h.helperExitedClean(t)
	if res := h.connector("steps", "VT_STEPS=whoami"); len(res) != 1 || res[0].Err != "" {
		t.Errorf("the next start: %+v", res)
	}
}

// systemd re-executing itself makes /run/systemd/private again, as a
// systemd upgrade does. The unit's tmpfs has no such file for the helper:
// it is not there before, and not there after, so the run goes on and ends
// as any other (before the tmpfs the helper's list hid the file by a unit
// line, and the run was ended when the new one showed).
func TestRootRunHelperHiddenDaemonReexec(t *testing.T) {
	h := setupHelper(t)
	done := holdRun(t, h)
	pid := strconv.Itoa(h.mainPID())
	if out, err := exec.Command("systemctl", "daemon-reexec").CombinedOutput(); err != nil {
		t.Fatalf("daemon-reexec: %v %s", err, out)
	}
	// The new socket is made at once; give the watch time to have seen
	// anything it would see.
	time.Sleep(4 * time.Second)
	for _, n := range []string{"private", "io.systemd.Manager", "userdb"} {
		if _, err := os.Lstat("/proc/" + pid + "/root/run/systemd/" + n); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("/run/systemd/%s in the helper's view after the re-exec: %v", n, err)
		}
	}
	select {
	case res := <-done:
		if len(res) != 1 || res[0].Err != "" || !res[0].Started || res[0].Signal != "" {
			t.Fatalf("the run did not end as any other: %+v", res)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no end")
	}
	if r := h.connector("steps", "VT_STEPS=whoami"); len(r) != 1 || r[0].Err != "" {
		t.Errorf("the next start: %+v", r)
	}
}

// After a restart of systemd-resolved, whatever the helper's view shows:
// a socket of resolved's listed as hidden that shows through ends the run,
// and one that does not (26.04) leaves it going (§8, measured). Which
// branch is taken is up to the machine's systemd: on 24.04 the new socket
// shows (the run ends), on 26.04, where CI runs it, it stays hidden (the
// run goes on). CI has systemd-resolved running, so there the test does not
// skip: a machine without it fails (VETTID_TEST_REQUIRE_RESOLVED=1, set by the CI step).
func TestRootRunHelperHiddenResolvedRestart(t *testing.T) {
	const sock = "/run/systemd/resolve/io.systemd.Resolve"
	if out, _ := exec.Command("systemctl", "is-active", "systemd-resolved").Output(); !strings.Contains(string(out), "active") {
		if os.Getenv("VETTID_TEST_REQUIRE_RESOLVED") != "" {
			t.Fatal("systemd-resolved is not running on the CI machine")
		}
		t.Skip("systemd-resolved is not running")
	}
	h := setupHiddenHelper(t, true, sock)
	done := holdRun(t, h)
	pid := h.mainPID()
	if out, err := exec.Command("systemctl", "restart", "systemd-resolved").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("systemctl", "start", "systemd-resolved").Run() })
	// Whether the new socket shows in the helper's view is up to this
	// machine's systemd (24.04: it does; 26.04: it stays hidden). If it
	// shows, the run is ended at once; if not, the run goes on.
	select {
	case res := <-done:
		if len(res) != 1 || !strings.Contains(res[0].Err, textShown) || res[0].Signal != "KILL" {
			t.Fatalf("the run ended otherwise: %+v", res)
		}
		h.helperExitedClean(t)
		if r := h.connector("steps", "VT_STEPS=whoami"); len(r) != 1 || r[0].Err != "" {
			t.Errorf("the next start: %+v", r)
		}
		h.hiddenAgain(t, sock)
	case <-time.After(3 * time.Second):
		var st, node syscallStat
		if !st.read("/proc/"+strconv.Itoa(pid)+"/root"+sock) || !node.read("/proc/"+strconv.Itoa(pid)+"/root/run/systemd/inaccessible/sock") || st != node {
			t.Fatal("the socket shows through in the helper's view and the run goes on")
		}
		t.Log("the socket stayed hidden here (26.04's systemd): the run went on")
		<-done
	}
}

// A socket on neither list made while a run goes is judged on the event
// and ends the run when it would be hidden (§9).
func TestRootRunHelperHiddenNewSocketJudgedOnTheEvent(t *testing.T) {
	h := setupHiddenHelper(t, true)
	done := holdRun(t, h)
	t0 := time.Now()
	bindHidden(t, vtSockPath(t), "io.systemd.Manager")
	o := endedAtOnce(t, done, t0)
	if o.Signal != "KILL" || o.Err == "" {
		t.Errorf("%+v", o)
	}
	h.helperExitedClean(t)
}

// A socket made after install, before the helper starts, is judged at the
// start: every run is refused with the text naming the elevated upgrade,
// and the helper exits each time without failing (§9).
func TestRootRunHelperHiddenNewSocketAtTheRunStart(t *testing.T) {
	h := setupHiddenHelper(t, true)
	bad := bindHidden(t, vtSockPath(t), "io.systemd.Manager")
	for i := 0; i < 3; i++ {
		res := h.connector("steps", "VT_STEPS=whoami")
		if len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, textUpgrade) {
			t.Fatalf("start %d: %+v", i, res)
		}
		h.helperExitedClean(t)
	}
	out, _ := exec.Command("systemctl", "show", "--property=Result", h.hService, h.hSocket).Output()
	if strings.Contains(string(out), "limit") {
		t.Errorf("the helper's units hit their start limit: %s", out)
	}
	// With the bad one gone, the run is served by the next helper.
	bad.l.Close()
	_ = os.Remove(bad.path)
	if res := h.connector("steps", "VT_STEPS=whoami"); len(res) != 1 || res[0].Err != "" || !res[0].Started {
		t.Errorf("after the socket is gone: %+v", res)
	}
}

// A socket on neither list that serves only the allowed interfaces is
// kept: it refuses nothing.
func TestRootRunHelperHiddenKeptSocketRefusesNothing(t *testing.T) {
	h := setupHiddenHelper(t, true)
	bindHidden(t, vtSockPath(t), "io.systemd", "org.varlink.service")
	if res := h.connector("steps", "VT_STEPS=whoami"); len(res) != 1 || res[0].Err != "" || !res[0].Started {
		t.Fatalf("%+v", res)
	}
}

// No varlink.json: the sockets on neither list are not judged (to be made
// "not checked" in the install part); a file that is there and not usable
// refuses every run with the text naming the elevated upgrade.
func TestRootRunHelperHiddenVarlinkFileStates(t *testing.T) {
	bad := bindHidden(t, vtSockPath(t), "io.systemd.Manager")
	_ = bad
	t.Run("absent", func(t *testing.T) {
		h := setupHiddenHelper(t, false)
		if res := h.connector("steps", "VT_STEPS=whoami"); len(res) != 1 || res[0].Err != "" || !res[0].Started {
			t.Fatalf("%+v", res)
		}
	})
	cases := map[string]func(t *testing.T, p string){
		"invalid": func(t *testing.T, p string) { _ = os.WriteFile(p, []byte("{"), 0o644) },
		"wrong mode": func(t *testing.T, p string) {
			_ = os.WriteFile(p, []byte(`{"v":1,"kept":[],"hidden":[]}`), 0o666)
			_ = os.Chmod(p, 0o666)
		},
		"wrong owner": func(t *testing.T, p string) {
			_ = os.WriteFile(p, []byte(`{"v":1,"kept":[],"hidden":[]}`), 0o644)
			_ = os.Chown(p, 12345, 12345)
		},
		"a link": func(t *testing.T, p string) {
			real := p + ".real"
			_ = os.WriteFile(real, []byte(`{"v":1,"kept":[],"hidden":[]}`), 0o644)
			_ = os.Symlink(real, p)
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			h := setupHiddenHelper(t, false)
			mk(t, filepath.Join(channel.ConfigDir(h.name), runhelper.VarlinkFileName))
			res := h.connector("steps", "VT_STEPS=whoami")
			if len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, textUpgrade) {
				t.Fatalf("%+v", res)
			}
			h.helperExitedClean(t)
		})
	}
}

// A run ended for hidden_path whose cleanup fails is ended at once all the
// same, its `ended` is not clean, the helper still exits, and the slot is
// still out of use for the next helper (§9; the exit with a slot out of use
// is chosen, not in the spec).
func TestRootRunHelperHiddenEndWithAFailedCleanup(t *testing.T) {
	sock := vtSockPath(t)
	s := bindHidden(t, sock, "io.systemd.Manager")
	h := setupHiddenHelper(t, true, sock)
	done := holdRun(t, h)
	// A scheduled job of the runner of slot 1 appears while it runs: the
	// cleanup of the slot can't be confirmed.
	crontab := "/var/spool/cron/crontabs/" + h.runners[0]
	if err := os.MkdirAll("/var/spool/cron/crontabs", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crontab, []byte("* * * * * true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(crontab) })
	t0 := time.Now()
	s.remake("io.systemd.Manager")
	o := endedAtOnce(t, done, t0)
	if o.Unclean == "" || !strings.Contains(o.Unclean, "jobs") || !strings.Contains(o.Err, textShown) {
		t.Errorf("%+v", o)
	}
	h.helperExitedClean(t)
	// The next helper finds the slot out of use, as for any other.
	res := h.connector("slots")
	if len(res) != 1 || res[0].Err != "" || res[0].Slot != 2 || !strings.Contains(strings.Join(res[0].Lines, "\n"), "slot1=jobs") {
		t.Errorf("the next helper: %+v", res)
	}
}

// syscallStat is the identity of a file.
type syscallStat struct{ dev, ino uint64 }

func (s *syscallStat) read(p string) bool {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		return false
	}
	s.dev, s.ino = uint64(st.Dev), uint64(st.Ino)
	return true
}
