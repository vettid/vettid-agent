//go:build linux

package busask

// Root tests of the hop to the member's service manager against the real
// system (AGENT-LINUX-RUNTIME §11.4), run in a VM:
//
//	sudo env VETTID_TEST_LINUX_ROOT=1 VETTID_TEST_CHECKER_MEMBER=<account> \
//	  ./busask.test -test.run 'TestRootHop'
//
// The account is an unprivileged one that holds no session and does not
// linger; each test makes it linger (so that user@<uid>.service runs) and
// puts that back. The test binary is the program both units run (TestMain).

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
)

// hopRig is a member with a running manager and a Hop made for it.
type hopRig struct {
	u   *user.User
	uid uint32
	dir string // the reply folder, root's
	exe string // the program, a copy of the test binary the member can run
	h   *Hop
}

func newHopRig(t *testing.T, linger bool) *hopRig {
	t.Helper()
	u := testMember(t)
	r := &hopRig{u: u, uid: uidOf(t, u)}
	_ = exec.Command("loginctl", "disable-linger", u.Username).Run()
	if err := exec.Command("systemctl", "stop", "user@"+u.Uid+".service").Run(); err != nil {
		t.Logf("stop user@: %v", err)
	}
	if !linger {
		// nothing of the member's is left from an earlier test
		_ = exec.Command("systemctl", "stop", "user-runtime-dir@"+u.Uid+".service", "user-"+u.Uid+".slice").Run()
		for i := 0; i < 50; i++ {
			if _, err := os.Stat("/run/user/" + u.Uid); err != nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	// The earlier test's manager must be gone before this one's starts.
	for i := 0; i < 100; i++ {
		if exec.Command("systemctl", "is-active", "--quiet", "user@"+u.Uid+".service").Run() != nil &&
			exec.Command("systemctl", "is-active", "--quiet", "--", "user-runtime-dir@"+u.Uid+".service").Run() != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if linger {
		sh(t, "loginctl", "enable-linger", u.Username)
		ok := func() bool {
			_, err := os.Stat("/run/user/" + u.Uid + "/bus")
			return err == nil && exec.Command("systemctl", "is-active", "--quiet", "user@"+u.Uid+".service").Run() == nil
		}
		for i := 0; i < 100 && !ok(); i++ {
			if i == 30 {
				_ = exec.Command("systemctl", "start", "user@"+u.Uid+".service").Run()
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !ok() {
			t.Fatal("the member's manager did not start")
		}
		// the manager has taken its name on the member's bus
		for i := 0; i < 100; i++ {
			if _, err := r.userSystemctl("is-system-running"); err == nil || i > 20 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	t.Cleanup(func() {
		_ = exec.Command("loginctl", "disable-linger", u.Username).Run()
		_ = exec.Command("systemctl", "stop", "user@"+u.Uid+".service").Run()
	})
	base := "/usr/local/libexec"
	_ = os.MkdirAll(base, 0o755)
	d, err := os.MkdirTemp(base, "vettid-hoptest-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r.exe = filepath.Join(d, "agent")
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.OpenFile(r.exe, os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	in.Close()
	out.Close()
	// The reply folder is under /run, where the checker's own is: its files
	// carry the label systemd may write to under SELinux.
	r.dir, err = os.MkdirTemp("/run", "vettid-hoptest-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(r.dir) })
	r.h = &Hop{Exe: r.exe}
	return r
}

// listUnits runs `systemctl list-units --all` for a pattern and returns the
// units it names with their state ("name (active/sub)"). A failure of
// systemctl is an error of the test, not an empty list: a list that could
// not be read must not read as "nothing left". It is tried twice, since a
// manager may be answering its last call.
func listUnits(t *testing.T, args []string, prefix string) []string {
	t.Helper()
	return listUnitsWith(t, "systemctl", args, prefix)
}

func listUnitsWith(t *testing.T, name string, args []string, prefix string) []string {
	t.Helper()
	var out []byte
	var err error
	for i := 0; i < 2; i++ {
		out, err = exec.Command(name, append(args, "list-units", "--all", "--no-legend", "--plain", prefix+"*")...).CombinedOutput()
		if err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil && name == "setpriv" && strings.Contains(string(out), "Failed to connect") {
		return nil // the member's manager is gone: it has no units
	}
	if err != nil {
		t.Errorf("systemctl %v list-units: %v: %s", args, err, out)
	}
	var l []string
	for _, ln := range strings.Split(string(out), "\n") {
		if f := strings.Fields(ln); len(f) >= 4 && strings.HasPrefix(f[0], prefix) {
			l = append(l, fmt.Sprintf("%s (%s/%s)", f[0], f[2], f[3]))
		}
	}
	return l
}

func unitNames(l []string) []string {
	n := make([]string, len(l))
	for i, s := range l {
		n[i], _, _ = strings.Cut(s, " ")
	}
	return n
}

// userUnitsState lists the member's manager's transient units of ours with
// their states.
func (r *hopRig) userUnitsState(t *testing.T) []string {
	t.Helper()
	return listUnitsWith(t, "setpriv", r.userCmd(), "vettid-checker-")
}

// userUnits lists their names.
func (r *hopRig) userUnits(t *testing.T) []string {
	t.Helper()
	return unitNames(r.userUnitsState(t))
}

func systemUnitsState(t *testing.T) []string {
	t.Helper()
	return listUnits(t, nil, "vettid-checker-hop-")
}

func systemUnits(t *testing.T) []string { t.Helper(); return unitNames(systemUnitsState(t)) }

// userCmd is setpriv's arguments up to the systemctl's own: as the member, with
// its bus, with no PAM session.
func (r *hopRig) userCmd() []string {
	return []string{"--reuid=" + r.u.Uid, "--regid=" + r.u.Gid, "--clear-groups", "env", "XDG_RUNTIME_DIR=/run/user/" + r.u.Uid,
		"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/" + r.u.Uid + "/bus", "systemctl", "--user"}
}

// userSystemctl runs systemctl --user against the member's own manager.
func (r *hopRig) userSystemctl(args ...string) (string, error) {
	// As the member through its own bus, with no PAM session (a --machine call
	// opens one, and is not possible from a service domain under SELinux).
	out, err := exec.Command("setpriv", append(r.userCmd(), args...)...).CombinedOutput()
	return string(out), err
}

// leftovers: the hop units the system manager still has (any state), the
// waiting units the member's has, and the processes of either mode.
func (r *hopRig) leftovers(t *testing.T) (sys, usr []string, procs []int) {
	t.Helper()
	sys = systemUnitsState(t)
	if _, err := os.Stat("/run/user/" + r.u.Uid + "/bus"); err == nil {
		usr = r.userUnitsState(t)
	}
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, _ := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		c := strings.ReplaceAll(string(b), "\x00", " ")
		if strings.Contains(c, " checker --hop-uid ") || strings.Contains(c, " checker --hop-wait") {
			procs = append(procs, pid)
		}
	}
	return
}

// gone waits until nothing of the hop is left, at most d; it returns how
// long that took and what is left.
func (r *hopRig) gone(t *testing.T, d time.Duration) (time.Duration, []string) {
	t.Helper()
	return r.goneExcept(t, d, nil)
}

// goneExcept is gone, ignoring the waiting units named (those whose hop and
// checker were both killed, which only their own limit ends) and, while
// there are any, the waiting processes.
func (r *hopRig) goneExcept(t *testing.T, d time.Duration, except map[string]bool) (time.Duration, []string) {
	t.Helper()
	start := time.Now()
	for {
		sys, usr, procs := r.leftovers(t)
		var keep []string
		for _, u := range usr {
			if n, _, _ := strings.Cut(u, " "); !except[n] {
				keep = append(keep, u)
			}
		}
		usr = keep
		if len(except) > 0 {
			procs = nil
		}
		if len(sys)+len(usr)+len(procs) == 0 {
			return time.Since(start), nil
		}
		if time.Since(start) > d {
			return time.Since(start), append(append(sys, usr...), fmt.Sprint(procs))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// dropin puts a drop-in for every user unit named vettid-checker-wait-* (the
// member's own folder, which systemd reads for a name prefix) and has the
// member's manager read it again.
func (r *hopRig) dropin(t *testing.T, text string) {
	t.Helper()
	cfg := filepath.Join(r.u.HomeDir, ".config", "systemd", "user", "vettid-checker-wait-.service.d")
	uid, _ := strconv.Atoi(r.u.Uid)
	gid, _ := strconv.Atoi(r.u.Gid)
	for _, d := range []string{filepath.Join(r.u.HomeDir, ".config"), filepath.Join(r.u.HomeDir, ".config", "systemd"),
		filepath.Join(r.u.HomeDir, ".config", "systemd", "user"), cfg} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Chown(d, uid, gid)
	}
	f := filepath.Join(cfg, "10-test.conf")
	if err := os.WriteFile(f, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(f, uid, gid)
	t.Cleanup(func() {
		os.RemoveAll(filepath.Join(r.u.HomeDir, ".config", "systemd"))
		_, _ = r.userSystemctl("daemon-reload")
	})
	if out, err := r.userSystemctl("daemon-reload"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}

// script makes a program of the hop's place that is a shell script, as the
// member would write one.
func (r *hopRig) script(t *testing.T, body string) {
	t.Helper()
	p := filepath.Join(filepath.Dir(r.exe), "hopscript")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.h.Exe = p
}

func (r *hopRig) start(t *testing.T) (*HopResult, error, time.Duration) {
	t.Helper()
	hopDebug = func(stage string, err error) { t.Logf("cause (%s): %v", stage, err) }
	t.Cleanup(func() { hopDebug = nil })
	start := time.Now()
	res, err := r.h.Start(context.Background(), r.uid)
	return res, err, time.Since(start)
}

func (r *hopRig) managerPID(t *testing.T) int {
	t.Helper()
	pid, err := UserManagerPID(context.Background(), r.uid)
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

// ---- the hop works, and what it makes ----

func TestRootHopRuns(t *testing.T) {
	r := newHopRig(t, true)
	var times []time.Duration
	// (the test's own systemctl --machine= opens a session of the member's
	// for a moment; wait until the sessions stand still, and look at them
	// before the next such call)
	sessionsBefore := stableSessions(t, r.u.Uid)
	for i := 0; i < 10; i++ {
		res, err, d := r.start(t)
		if err != nil {
			t.Fatalf("%v (%s)", err, HopCode(err))
		}
		times = append(times, d)
		if i > 0 {
			res.Close()
			continue
		}
		pid := res.Proc.PID
		// no session was opened for the member by the hop: the sessions it
		// has are those it had before (the manager's own, class manager or,
		// on systemd 252, background, is opened by the lingering user@)
		if now := memberSessions(t, r.u.Uid); !slices.Equal(now, sessionsBefore) {
			t.Errorf("sessions of the member's: %v before the hop, %v with it", sessionsBefore, now)
		}
		// the waiting process
		st, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if !strings.Contains(string(st), "NoNewPrivs:\t0") || !strings.Contains(string(st), "Uid:\t"+r.u.Uid+"\t"+r.u.Uid+"\t"+r.u.Uid+"\t"+r.u.Uid) {
			t.Errorf("the waiting process: %s", strings.Join(grepLines(string(st), "Uid", "NoNewPrivs", "CapEff"), " "))
		}
		cgp, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
		t.Logf("cgroup of the waiting process: %s", strings.TrimSpace(string(cgp)))
		if uu := r.userUnits(t); len(uu) != 1 || cgroupPath(string(cgp)) != waitCgroup(r.uid, strings.TrimSuffix(strings.TrimPrefix(uu[0], waitPrefix), ".service")) {
			t.Errorf("cgroup %s, units %v", cgp, uu)
		}
		// the hop unit, as the system manager has it
		sys := systemUnits(t)
		if len(sys) != 1 {
			t.Fatalf("hop units %v", sys)
		}
		show := func(args ...string) map[string]string {
			out, err := exec.Command("systemctl", args...).CombinedOutput()
			if err != nil {
				t.Fatalf("%v %s", err, out)
			}
			m := map[string]string{}
			for _, ln := range strings.Split(string(out), "\n") {
				if k, v, ok := strings.Cut(ln, "="); ok {
					m[k] = v
				}
			}
			return m
		}
		hs := show("show", sys[0], "-p", "User,PAMName,ProtectHome,PrivateUsers,RestrictAddressFamilies,TemporaryFileSystem,"+
			"CollectMode,RuntimeMaxUSec,TimeoutStartUSec,TasksMax,MemoryMax,CapabilityBoundingSet,Type,NoNewPrivileges,SELinuxContext,StandardInput,StandardError,ActiveState")
		t.Logf("hop unit: %v", hs)
		if hs["User"] != r.u.Uid && hs["User"] != r.u.Username || hs["PAMName"] != "" || hs["ProtectHome"] != "no" ||
			hs["PrivateUsers"] != "no" || (hs["RestrictAddressFamilies"] != "" && hs["RestrictAddressFamilies"] != "~") || hs["TemporaryFileSystem"] != "" ||
			hs["CollectMode"] != "inactive-or-failed" || hs["RuntimeMaxUSec"] != "30s" || hs["ActiveState"] != "active" ||
			hs["TimeoutStartUSec"] != "10s" || hs["TasksMax"] != strconv.Itoa(hopTasksMax) || hs["MemoryMax"] != strconv.Itoa(hopMemoryMax) ||
			hs["CapabilityBoundingSet"] != "" || hs["NoNewPrivileges"] != "yes" {
			t.Errorf("the hop unit: %v", hs)
		}
		// the hop's process: the member's, no capabilities
		hpid, _ := strconv.Atoi(show("show", sys[0], "-p", "MainPID")["MainPID"])
		hst, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", hpid))
		if !strings.Contains(string(hst), "Uid:\t"+r.u.Uid+"\t") || !strings.Contains(string(hst), "CapEff:\t0000000000000000") ||
			!strings.Contains(string(hst), "CapBnd:\t0000000000000000") || !strings.Contains(string(hst), "NoNewPrivs:\t1") {
			t.Errorf("the hop's process: %s", strings.Join(grepLines(string(hst), "Uid", "CapEff", "CapBnd"), " "))
		}
		// not dumpable: the files of its /proc folder that carry its memory
		// and environment belong to root, so the member can't read them or
		// attach to it (the folder itself stays the member's)
		if fi, err := os.Stat(fmt.Sprintf("/proc/%d/environ", hpid)); err != nil || fi.Sys().(*syscall.Stat_t).Uid != 0 {
			t.Errorf("the hop's /proc/<pid>/environ: %v %v", fi, err)
		}
		// the waiting unit, as the member's manager has it
		usr := r.userUnits(t)
		if len(usr) != 1 {
			t.Fatalf("waiting units %v", usr)
		}
		out, _ := r.userSystemctl("show", usr[0], "-p", "NoNewPrivileges,CollectMode,RuntimeMaxUSec,TimeoutStartUSec,Type,ActiveState,MainPID")
		t.Logf("waiting unit: %s", strings.ReplaceAll(strings.TrimSpace(out), "\n", " "))
		if !strings.Contains(out, "NoNewPrivileges=no") || !strings.Contains(out, "RuntimeMaxUSec=30s") ||
			!strings.Contains(out, "TimeoutStartUSec=5s") || !strings.Contains(out, "CollectMode=inactive-or-failed") || !strings.Contains(out, "MainPID="+strconv.Itoa(pid)) {
			t.Errorf("the waiting unit: %s", out)
		}
		res.Close()
		if d, left := r.gone(t, 5*time.Second); left != nil {
			t.Errorf("after Close, %v later: %v", d, left)
		} else {
			t.Logf("both units gone %v after Close", d)
		}
	}
	slices.Sort(times)
	t.Logf("hop start to pid, 10 runs: min %v median %v max %v", times[0], times[5], times[9])
	if times[9] > HopBound {
		t.Errorf("a run took %v", times[9])
	}
}

// ---- not asked ----

// With no manager running (the member does not linger and has no session),
// nothing is started: not the manager, not a unit; the answer is "not asked".
func TestRootHopNoManager(t *testing.T) {
	r := newHopRig(t, false)
	if exec.Command("systemctl", "is-active", "--quiet", "user@"+r.u.Uid+".service").Run() == nil {
		t.Skip("a manager of the member's is running (a session of the member's)")
	}
	res, err, d := r.start(t)
	if res != nil || !errors.Is(err, ErrNoManager) {
		t.Fatalf("%v %v", res, err)
	}
	t.Logf("no manager: %v after %v", err, d)
	time.Sleep(500 * time.Millisecond)
	if exec.Command("systemctl", "is-active", "--quiet", "user@"+r.u.Uid+".service").Run() == nil {
		t.Error("user@<uid>.service was started")
	}
	if _, err := os.Stat("/run/user/" + r.u.Uid); err == nil {
		t.Error("the member's runtime folder exists")
	}
	if sys, usr, procs := r.leftovers(t); len(sys)+len(usr)+len(procs) != 0 {
		t.Errorf("%v %v %v", sys, usr, procs)
	}
	// a uid that has no such user at all
	h := &Hop{Exe: r.exe}
	if _, err := h.Start(context.Background(), 4294967290); !errors.Is(err, ErrNoManager) {
		t.Errorf("%v", err)
	}
}

// ---- aborted runs ----

// TestMain's hop caller: a checker that starts the hop and says so, then
// waits to be killed. The test kills it at different moments.
func hopCaller(args []string) int {
	uid, _ := strconv.ParseUint(args[0], 10, 32)
	h := &Hop{Exe: args[1], Name: func(p string) (string, error) {
		s, err := randHex(16)
		return p + s + ".service", err
	}}
	fmt.Println("begin")
	res, err := h.Start(context.Background(), uint32(uid))
	if err != nil {
		fmt.Println("failed", HopCode(err))
		return 1
	}
	fmt.Println("started", res.Proc.PID)
	time.Sleep(10 * time.Minute)
	res.Close()
	return 0
}

func (r *hopRig) caller(t *testing.T) (*exec.Cmd, *bufio.Scanner) {
	t.Helper()
	cmd := exec.Command(r.exe, "hopcaller", r.u.Uid, r.exe)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	// a caller that says nothing is not waited for for ever
	time.AfterFunc(40*time.Second, func() { _ = cmd.Process.Kill() })
	return cmd, bufio.NewScanner(out)
}

func (r *hopRig) killHopUnit(t *testing.T) {
	t.Helper()
	for _, u := range systemUnits(t) {
		_ = exec.Command("systemctl", "kill", "--signal=SIGKILL", u).Run()
	}
}

// Twenty runs ended early in five ways: the hop killed, the hop and the
// checker killed, a waiting unit that never runs, a waiting unit that is
// somewhere else than the checker looks, and (last, since it leaves both
// units to their own limits) the checker killed at different moments: the
// hop no longer sees a checker go (§11.4 "C7h", point 3), so both units stay
// until the waiting program ends at 25 s and the hop sees that. Afterwards
// nothing of either unit is left.
func TestRootHopAbortedRuns(t *testing.T) {
	r := newHopRig(t, true)
	modes := []string{"hop-killed", "no-pid", "never-ready", "hop-killed", "hop-and-checker-killed", "no-pid", "hop-killed",
		"never-ready", "hop-and-checker-killed", "no-pid", "hop-killed", "never-ready", "hop-and-checker-killed",
		"killed-early", "killed-after-start", "killed-early", "killed-after-start", "killed-early", "killed-after-start", "killed-early"}
	worst := map[string]time.Duration{}
	delays := []time.Duration{0, 4 * time.Millisecond, 12 * time.Millisecond, 25 * time.Millisecond, 40 * time.Millisecond}
	var fdsBefore int
	if ents, err := os.ReadDir("/proc/self/fd"); err == nil {
		fdsBefore = len(ents)
	}
	immediate := 0
	lingering := map[string]bool{} // waiting units that only their own limit ends
	// The hop units of the killed checkers stay with them; the wait for
	// "nothing left" of the later modes would see them, so those modes go
	// first and these last.
	killedCheckers := false
	for i, mode := range modes {
		note := func(d time.Duration) {
			if d > worst[mode] {
				worst[mode] = d
			}
		}
		switch mode {
		case "killed-early":
			killedCheckers = true
			cmd, sc := r.caller(t)
			sc.Scan() // begin
			time.Sleep(delays[i%len(delays)])
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		case "killed-after-start":
			killedCheckers = true
			cmd, sc := r.caller(t)
			if !sc.Scan() || sc.Text() != "begin" || !sc.Scan() || !strings.HasPrefix(sc.Text(), "started") {
				t.Fatalf("run %d: %q", i, sc.Text())
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		case "hop-killed":
			res, err, _ := r.start(t)
			if err != nil {
				t.Fatalf("run %d: %v", i, err)
			}
			r.killHopUnit(t)
			time.Sleep(200 * time.Millisecond)
			start := time.Now()
			// The checker's end: the hop unit is gone already, and the waiting
			// unit has nobody to stop it, so it ends by itself (25 s; 30 s at
			// the latest); nothing is signalled by the pidfd.
			res.Close()
			if sys := systemUnitsState(t); len(sys) != 0 {
				t.Errorf("run %d %s: hop units left: %v", i, mode, sys)
			}
			for _, u := range unitNames(r.userUnitsState(t)) {
				lingering[u] = true
			}
			note(time.Since(start))
		case "hop-and-checker-killed":
			cmd, sc := r.caller(t)
			if !sc.Scan() || !sc.Scan() || !strings.HasPrefix(sc.Text(), "started") {
				t.Fatalf("run %d: %q", i, sc.Text())
			}
			r.killHopUnit(t)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			// the waiting unit has nobody to stop it: only its own limit
			time.Sleep(300 * time.Millisecond)
			_, usr, _ := r.leftovers(t)
			for _, u := range unitNames(usr) {
				lingering[u] = true
			}
		case "no-pid":
			// the waiting unit runs, but in a slice other than the one the
			// checker reads: no pid within the bound
			r.dropin(t, "[Service]\nSlice=vettid-test.slice\n")
			res, err, d := r.start(t)
			if res != nil || HopCode(err) != checker.CodeHopPidCount {
				t.Errorf("run %d: %v %v", i, res, err)
			}
			if d < WaitStartBound-200*time.Millisecond || d > WaitStartBound+2*time.Second {
				t.Errorf("run %d: the bound is %v, the run took %v", i, WaitStartBound, d)
			}
			note(d)
			if d2, left := r.goneExcept(t, 8*time.Second, lingering); left != nil {
				t.Errorf("run %d %s: left after %v: %v", i, mode, d2, left)
			}
			os.RemoveAll(filepath.Join(r.u.HomeDir, ".config", "systemd"))
			_, _ = r.userSystemctl("daemon-reload")
		case "never-ready":
			// the unit's condition fails: it is skipped and never runs, the
			// hop ends, and the wait ends with it
			r.dropin(t, "[Unit]\nConditionPathExists=/nonexistent-for-the-test\n")
			res, err, d := r.start(t)
			if res != nil || HopCode(err) != checker.CodeHop {
				t.Errorf("run %d: %v %v", i, res, err)
			}
			if d > WaitStartBound {
				t.Errorf("run %d: the wait did not end with the hop: %v", i, d)
			}
			note(d)
			if d2, left := r.goneExcept(t, 8*time.Second, lingering); left != nil {
				t.Errorf("run %d %s: left after %v: %v", i, mode, d2, left)
			}
			// the drop-in is taken away for the next runs
			os.RemoveAll(filepath.Join(r.u.HomeDir, ".config", "systemd"))
			_, _ = r.userSystemctl("daemon-reload")
		}
		if !killedCheckers {
			if d, left := r.goneExcept(t, 0, lingering); d >= 0 && left != nil {
				immediate++
			}
		}
	}
	t.Logf("runs with a unit or process of theirs left right after the run (not counting the %d waiting units of the runs whose hop and checker were both killed): %d", len(lingering), immediate)
	for m, d := range worst {
		t.Logf("worst time to end, %s: %v", m, d)
	}
	// What only a limit can end: the waiting unit of a run whose hop and
	// checker were both killed, and both units of a killed checker. Both
	// limits are 30 s.
	d, left := r.gone(t, UnitRunMax+10*time.Second)
	t.Logf("20 aborted runs: %d units or processes left after %v (%v)", len(left), d, left)
	if left != nil {
		t.Errorf("left over: %v", left)
	}
	if ents, err := os.ReadDir("/proc/self/fd"); err == nil && len(ents) > fdsBefore+3 {
		t.Errorf("descriptors: %d before, %d after", fdsBefore, len(ents))
	}
}

// ---- what the member can do on purpose ----

// A drop-in of the member's, for every waiting unit, shapes the unit; each
// ends in a result within the time limit, with no root process waiting and
// the hop unit gone. A pid found is the member's own process in the waiting
// unit's own place, whatever program it is.
func TestRootHopMemberDropins(t *testing.T) {
	r := newHopRig(t, true)
	cases := []struct {
		name, text string
		code       string        // "" for a pid
		limit      time.Duration // from the call to its end, Close included
	}{
		{"the program fails at once", "[Service]\nExecStart=\nExecStart=/bin/false\n", "any", 8 * time.Second},
		// the ExecStartPre process is in the unit's own cgroup, so a pid is
		// found: the checker can't tell it from the waiter (§11.4 "C7h"); a
		// program that is not the waiting program costs the whole 5 s bound
		// of the wait for it
		{"a long ExecStartPre", "[Service]\nExecStartPre=/bin/sleep 60\n", "any", 12 * time.Second},
		// no pid within the bound: "no pid", or a time error when a read or the
		// state lookup of the last round comes back after the bound
		{"another slice", "[Service]\nSlice=vettid-test.slice\n", "bound", 9 * time.Second},
		{"the condition fails", "[Unit]\nConditionPathExists=/nonexistent-for-the-test\n", checker.CodeHop, 8 * time.Second},
		{"another program, no run limit", "[Service]\nExecStart=\nExecStart=/bin/sleep 600\nRuntimeMaxSec=infinity\n", "", 8 * time.Second},
		{"restarts at once", "[Service]\nExecStart=\nExecStart=/bin/true\nRestart=always\nRestartSec=50ms\nType=simple\n", "any", 8 * time.Second},
		{"a unit that ignores SIGTERM, with a long stop", "[Service]\nExecStart=\nExecStart=/bin/sh -c 'trap \"\" TERM; exec sleep 600'\nExecStop=/bin/sleep 600\nTimeoutStopSec=infinity\nRuntimeMaxSec=infinity\nKillMode=process\n", "", 10 * time.Second},
		{"an invalid unit", "[Service]\nExecStart=\nExecStart=\nType=nonsense\n", "any", 8 * time.Second},
		{"asks to run before a masked unit", "[Unit]\nRequires=masked-by-the-member.service\nAfter=masked-by-the-member.service\n", "any", 8 * time.Second},
	}
	// a masked unit the drop-in refers to
	mdir := filepath.Join(r.u.HomeDir, ".config", "systemd", "user")
	_ = os.MkdirAll(mdir, 0o755)
	_ = os.Symlink("/dev/null", filepath.Join(mdir, "masked-by-the-member.service"))
	for _, c := range cases {
		r.dropin(t, c.text)
		res, err, d := r.start(t)
		total := d
		switch {
		case err == nil:
			t.Logf("%s: a pid %d after %v", c.name, res.Proc.PID, d)
			s := time.Now()
			res.Close()
			total += time.Since(s)
			if c.code != "" && c.code != "any" {
				t.Errorf("%s: a pid, want code %s", c.name, c.code)
			}
		default:
			t.Logf("%s: code %s after %v", c.name, HopCode(err), d)
			if c.code == "bound" {
				if hc := HopCode(err); hc != checker.CodeHopPidCount && hc != checker.CodeHopTime {
					t.Errorf("%s: code %q, want %q or %q", c.name, hc, checker.CodeHopPidCount, checker.CodeHopTime)
				}
			} else if c.code != "any" && HopCode(err) != c.code {
				t.Errorf("%s: code %q, want %q", c.name, HopCode(err), c.code)
			}
			if HopCode(err) == "" {
				t.Errorf("%s: %v is no code", c.name, err)
			}
		}
		if total > c.limit {
			t.Errorf("%s: %v, over %v", c.name, total, c.limit)
		}
		// the hop unit is gone at once; the member's own waiting unit may
		// be kept by its own drop-in (a unit that stops only when it likes
		// is the member's, a process of the member's, no root process waits)
		sys := systemUnits(t)
		if len(sys) != 0 {
			t.Errorf("%s: hop units left: %v", c.name, sys)
		}
		_, usr, _ := r.leftovers(t)
		t.Logf("%s: member's waiting units after the end: %v", c.name, usr)
		// clear the member's units for the next case
		for _, u := range unitNames(usr) {
			_, _ = r.userSystemctl("kill", "--signal=SIGKILL", u)
			_, _ = r.userSystemctl("reset-failed", u)
		}
		time.Sleep(300 * time.Millisecond)
		if d, left := r.gone(t, 20*time.Second); left != nil {
			t.Logf("%s: a unit of the member's is left %v later: %v", c.name, d, left)
			for _, u := range left {
				_, _ = r.userSystemctl("kill", "--signal=SIGKILL", u)
			}
		}
	}
}

// The member stops its own manager while the hop waits for the waiting
// unit.
func TestRootHopManagerStopped(t *testing.T) {
	r := newHopRig(t, true)
	// no pid shows where the checker reads, so the wait lasts
	r.dropin(t, "[Service]\nSlice=vettid-test.slice\n")
	go func() {
		time.Sleep(1200 * time.Millisecond)
		_ = exec.Command("systemctl", "stop", "user@"+r.u.Uid+".service").Run()
	}()
	res, err, d := r.start(t)
	if res != nil || HopCode(err) == "" {
		t.Fatalf("%v %v", res, err)
	}
	t.Logf("the manager stopped during the hop: code %s after %v", HopCode(err), d)
	if d > HopBound+time.Second {
		t.Errorf("took %v", d)
	}
	if d2, left := r.gone(t, 8*time.Second); left != nil {
		t.Errorf("left after %v: %v", d2, left)
	}
}

// The member's manager hangs (stopped by SIGSTOP): its bus answers nobody.
func TestRootHopManagerHung(t *testing.T) {
	r := newHopRig(t, true)
	mp := r.managerPID(t)
	if err := syscall.Kill(mp, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	cont := func() { _ = syscall.Kill(mp, syscall.SIGCONT) }
	t.Cleanup(cont)
	res, err, d := r.start(t)
	// the hop's call to the member's bus is never answered, so the waiting
	// unit is never started and no pid shows within the bound
	if res != nil || (HopCode(err) != checker.CodeHopPidCount && HopCode(err) != checker.CodeHopTime) {
		t.Errorf("%v %v", res, err)
	}
	end := time.Now()
	t.Logf("a hung manager: code %s after %v", HopCode(err), d)
	if d > HopBound+stopBound {
		t.Errorf("took %v", d)
	}
	sys := systemUnits(t)
	t.Logf("the hop unit %v after the end (took %v to stop)", sys, time.Since(end))
	cont()
	// the manager now starts the unit the hop asked for, if it was asked;
	// the unit's own limit ends it
	if d2, left := r.gone(t, UnitRunMax+10*time.Second); left != nil {
		t.Errorf("left after %v: %v", d2, left)
	} else {
		t.Logf("everything gone %v after the manager went on", d2)
	}
}

// ---- a waiter that is not the program ----

// The hop and the waiting program run as the member, so what they do is the
// member's word. The checker reads the waiting unit's own cgroup.procs, and
// what it finds there it confirms as before: a process of the member's in
// that exact cgroup, whatever program it runs. A replaced waiter is found
// (it can't be told apart, §11.4 "C7h"); a unit placed elsewhere is not; a
// waiter that forks at once shows one pid or two, and two are "could not
// check".
func TestRootHopHostileWaiters(t *testing.T) {
	r := newHopRig(t, true)
	mp := r.managerPID(t)
	// The member's drop-in replaces the waiting program (the hop itself is
	// the real one).
	cases := []struct {
		name, program string
		want          []string // codes allowed; "" for a pid
	}{
		{"a replaced waiter", "/bin/sleep 100", []string{""}},
		{"a waiter that runs another program in the background", "/bin/sh -c 'sleep 100 & exec sleep 100'", []string{"", checker.CodeHopPidCount}},
		{"a waiter that ends at once", "/bin/true", []string{"", checker.CodeHop, checker.CodeHopPidCount, checker.CodeHopPid}},
	}
	for _, k := range cases {
		r.dropin(t, "[Service]\nExecStart=\nExecStart="+k.program+"\nKillMode=control-group\n")
		res, err, d := r.start(t)
		code := ""
		if err != nil {
			code = HopCode(err)
			if code == "" {
				t.Errorf("%s: %v is no code", k.name, err)
			}
		}
		if !slices.Contains(k.want, code) {
			t.Errorf("%s: code %q (%v), want one of %q", k.name, code, err, k.want)
		}
		t.Logf("%s: code %q after %v", k.name, code, d)
		if res != nil {
			// the process is the member's own, in the waiting unit's place
			if cg, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", res.Proc.PID)); cgroupPath(string(cg)) != waitCgroup(res.uid, res.id) {
				t.Errorf("%s: cgroup %s", k.name, cg)
			}
			res.Close()
		}
		if d2, left := r.gone(t, 12*time.Second); left != nil {
			t.Errorf("%s: left after %v: %v", k.name, d2, left)
		}
	}
	// whatever the waiter does, the member's manager is not touched
	if syscall.Kill(mp, 0) != nil {
		t.Error("the member's manager was killed")
	}
}

func mustAtoi(t *testing.T, s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func grepLines(s string, prefixes ...string) []string {
	var l []string
	for _, ln := range strings.Split(s, "\n") {
		for _, p := range prefixes {
			if strings.HasPrefix(ln, p) {
				l = append(l, ln)
			}
		}
	}
	return l
}

// memberSessions lists the ids of the member's logind sessions.
func memberSessions(t *testing.T, uid string) []string {
	t.Helper()
	var l []string
	for _, ln := range strings.Split(sh(t, "loginctl", "list-sessions", "--no-legend"), "\n") {
		if f := strings.Fields(ln); len(f) > 1 && f[1] == uid {
			l = append(l, f[0])
		}
	}
	slices.Sort(l)
	return l
}

func stableSessions(t *testing.T, uid string) []string {
	t.Helper()
	last := memberSessions(t, uid)
	for same := 0; same < 5; {
		time.Sleep(200 * time.Millisecond)
		if now := memberSessions(t, uid); slices.Equal(now, last) {
			same++
		} else {
			last, same = now, 0
		}
	}
	return last
}

// The program ends, or its time runs out, right after the start call went
// out: nothing of root's stays (the units end by their own means), and what
// the caller concludes is "could not check", never "not asked" and never a
// result that was not made. The process cases end the caller at once after
// the start begins; the others give Start a time that runs out during it.
func TestRootHopCheckerEndsRightAfterTheStartCall(t *testing.T) {
	r := newHopRig(t, true)
	for i, d := range []time.Duration{0, 5, 20, 60} {
		cmd, sc := r.caller(t)
		sc.Scan() // begin
		time.Sleep(d * time.Millisecond)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		// the checker's end leaves both units to their own limits (about 26
		// s; §11.4 "C7h", point 3)
		if dd, left := r.gone(t, UnitRunMax+10*time.Second); left != nil {
			t.Errorf("process end %d (%v): left after %v: %v", i, d*time.Millisecond, dd, left)
		}
	}
	for _, d := range []time.Duration{1, 2, 3, 5, 8, 12, 20, 30} {
		ctx, cancel := context.WithTimeout(context.Background(), d*time.Millisecond)
		res, err := r.h.Start(ctx, r.uid)
		cancel()
		switch {
		case res != nil:
			res.Close() // it was quick enough: a real result
		case errors.Is(err, ErrNoManager):
			t.Errorf("%v: a manager that runs read as not asked", d*time.Millisecond)
		case HopCode(err) != checker.CodeHop && HopCode(err) != checker.CodeHopTime:
			t.Errorf("%v: %v", d*time.Millisecond, err)
		}
		if dd, left := r.gone(t, 10*time.Second); left != nil {
			t.Errorf("time %v: left after %v: %v", d*time.Millisecond, dd, left)
		}
	}
}
