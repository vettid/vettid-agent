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

	"golang.org/x/sys/unix"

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
	var out []byte
	var err error
	for i := 0; i < 2; i++ {
		out, err = exec.Command("systemctl", append(args, "list-units", "--all", "--no-legend", "--plain", prefix+"*")...).CombinedOutput()
		if err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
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
	return listUnits(t, []string{"--machine=" + r.u.Username + "@.host", "--user"}, "vettid-checker-")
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

// userSystemctl runs systemctl --user against the member's own manager.
func (r *hopRig) userSystemctl(args ...string) (string, error) {
	out, err := exec.Command("systemctl", append([]string{"--machine=" + r.u.Username + "@.host", "--user"}, args...)...).CombinedOutput()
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
	var lives []time.Duration
	onShortEnd = func(d time.Duration) { lives = append(lives, d) }
	defer func() { onShortEnd = nil }()
	defer func() {
		slices.Sort(lives)
		if len(lives) > 0 {
			t.Logf("the connection of the start call lived: min %v median %v max %v (%d calls)", lives[0], lives[len(lives)/2], lives[len(lives)-1], len(lives))
		}
	}()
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

// Twenty runs ended early in six ways: the checker killed at different
// moments, the hop killed, a hop that never replies, a waiting program
// that never runs. Afterwards nothing of either unit is left.
func TestRootHopAbortedRuns(t *testing.T) {
	r := newHopRig(t, true)
	modes := []string{"killed-early", "killed-after-start", "hop-killed", "hop-and-checker-killed", "no-reply", "killed-early",
		"killed-after-start", "hop-killed", "hop-and-checker-killed", "no-reply", "killed-early", "killed-after-start", "hop-killed",
		"hop-and-checker-killed", "never-ready", "killed-early", "no-reply", "hop-killed", "never-ready", "hop-and-checker-killed"}
	worst := map[string]time.Duration{}
	delays := []time.Duration{0, 4 * time.Millisecond, 12 * time.Millisecond, 25 * time.Millisecond, 40 * time.Millisecond}
	var fdsBefore int
	if ents, err := os.ReadDir("/proc/self/fd"); err == nil {
		fdsBefore = len(ents)
	}
	immediate := 0
	lingering := map[string]bool{} // waiting units that only their own limit ends
	for i, mode := range modes {
		note := func(d time.Duration) {
			if d > worst[mode] {
				worst[mode] = d
			}
		}
		switch mode {
		case "killed-early":
			cmd, sc := r.caller(t)
			sc.Scan() // begin
			time.Sleep(delays[i%len(delays)])
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			d, left := r.goneExcept(t, 8*time.Second, lingering)
			if left != nil {
				t.Errorf("run %d %s: left after %v: %v", i, mode, d, left)
			}
			note(d)
		case "killed-after-start":
			cmd, sc := r.caller(t)
			if !sc.Scan() || sc.Text() != "begin" || !sc.Scan() || !strings.HasPrefix(sc.Text(), "started") {
				t.Fatalf("run %d: %q", i, sc.Text())
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			d, left := r.goneExcept(t, 8*time.Second, lingering)
			if left != nil {
				t.Errorf("run %d %s: left after %v: %v", i, mode, d, left)
			}
			note(d)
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
		case "no-reply":
			r.h.Exe = r.exe
			r.script(t, "exec sleep 100")
			r.h.Bound = 2 * time.Second
			res, err, d := r.start(t)
			r.h.Bound = 0
			r.h.Exe = r.exe
			if res != nil || HopCode(err) != checker.CodeHopTime {
				t.Errorf("run %d: %v %v", i, res, err)
			}
			note(d)
			if d, left := r.goneExcept(t, 8*time.Second, lingering); left != nil {
				t.Errorf("run %d %s: left after %v: %v", i, mode, d, left)
			}
		case "never-ready":
			r.dropin(t, "[Service]\nExecStartPre=/bin/sleep 60\n")
			res, err, d := r.start(t)
			if res != nil || HopCode(err) != checker.CodeHop {
				t.Errorf("run %d: %v %v", i, res, err)
			}
			note(d)
			if d2, left := r.goneExcept(t, 8*time.Second, lingering); left != nil {
				t.Errorf("run %d %s: left after %v: %v", i, mode, d2, left)
			}
			// the drop-in is taken away for the next runs
			os.RemoveAll(filepath.Join(r.u.HomeDir, ".config", "systemd"))
			_, _ = r.userSystemctl("daemon-reload")
		}
		if d, left := r.goneExcept(t, 0, lingering); d >= 0 && left != nil {
			immediate++
		}
	}
	t.Logf("runs with a unit or process of theirs left right after the run (not counting the %d waiting units of the runs whose hop and checker were both killed): %d of 20", len(lingering), immediate)
	for m, d := range worst {
		t.Logf("worst time to end, %s: %v", m, d)
	}
	// What only a limit can end: the waiting unit of a run whose hop and
	// checker were both killed. Both limits are 30 s.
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
// the hop unit gone.
func TestRootHopMemberDropins(t *testing.T) {
	r := newHopRig(t, true)
	cases := []struct {
		name, text string
		code       string        // "" for a pid
		limit      time.Duration // from the call to its end, Close included
	}{
		{"the program fails at once", "[Service]\nExecStart=\nExecStart=/bin/false\n", checker.CodeHop, 4 * time.Second},
		{"a long ExecStartPre", "[Service]\nExecStartPre=/bin/sleep 60\n", checker.CodeHop, 8 * time.Second},
		{"another program, no run limit", "[Service]\nExecStart=\nExecStart=/bin/sleep 600\nRuntimeMaxSec=infinity\n", "", 5 * time.Second},
		{"restarts at once", "[Service]\nExecStart=\nExecStart=/bin/true\nRestart=always\nRestartSec=50ms\nType=simple\n", "any", 8 * time.Second},
		{"a unit that ignores SIGTERM, with a long stop", "[Service]\nExecStart=\nExecStart=/bin/sh -c 'trap \"\" TERM; exec sleep 600'\nExecStop=/bin/sleep 600\nTimeoutStopSec=infinity\nRuntimeMaxSec=infinity\nKillMode=process\n", "", 8 * time.Second},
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
			if c.code != "any" && HopCode(err) != c.code {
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
	r.dropin(t, "[Service]\nExecStartPre=/bin/sleep 20\n")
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
	if res != nil || HopCode(err) != checker.CodeHopTime {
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

// ---- a hop that lies ----

// The hop runs as the member, so its word is the member's: a pid of root's,
// of another member's, of the member's own outside its manager, or in any
// other form is refused; the checker's own uid is not the hop's to change.
func TestRootHopHostileReplies(t *testing.T) {
	r := newHopRig(t, true)
	rootSleep := exec.Command("sleep", "120")
	if err := rootSleep.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rootSleep.Process.Kill(); _ = rootSleep.Wait() })
	// the member's own process outside its manager: a system service as it
	unit := fmt.Sprintf("vettid-hoptest-%d", time.Now().UnixNano())
	sh(t, "systemd-run", "--collect", "--quiet", "--unit", unit, "-p", "User="+r.u.Username, "-p", "StandardInput=null", "/bin/sleep", "120")
	t.Cleanup(func() { _ = exec.Command("systemctl", "stop", unit+".service").Run() })
	outside, _ := strconv.Atoi(sh(t, "systemctl", "show", "-p", "MainPID", "--value", unit+".service"))
	mp := r.managerPID(t)

	type c struct {
		name, body, code string
	}
	cases := []c{
		{"root's process", fmt.Sprintf("echo 'pid %d'", rootSleep.Process.Pid), checker.CodeHopPid},
		{"the member's own process, outside its manager", fmt.Sprintf("echo 'pid %d'", outside), checker.CodeHopPid},
		{"pid 1", "echo 'pid 1'", checker.CodeHopReply},
		{"a pid that is not there", "echo 'pid 4194303'", checker.CodeHopPid},
		{"nothing, then the end", "true", checker.CodeHop},
		{"a text", "echo 'hello'", checker.CodeHopReply},
		{"the right form, then more", fmt.Sprintf("printf 'pid %d\\nmore'", mp), checker.CodeHopReply},
		{"a long line", "head -c 5000 /dev/zero | tr '\\0' a", checker.CodeHopReply},
		{"a long line never ended", "head -c 5000 /dev/zero | tr '\\0' a; sleep 100", checker.CodeHopReply},
		{"a negative pid", "echo 'pid -7'", checker.CodeHopReply},
		{"a zero pid", "echo 'pid 0'", checker.CodeHopReply},
		{"dribbles one byte a second", "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do printf p; sleep 1; done", checker.CodeHopTime},
		{"says a pid after the time limit", fmt.Sprintf("sleep 14; echo 'pid %d'", mp), checker.CodeHopTime},
	}
	// another member's manager
	if name := os.Getenv("VETTID_TEST_CHECKER_MEMBER2"); name != "" {
		u2, err := user.Lookup(name)
		if err != nil {
			t.Fatal(err)
		}
		sh(t, "loginctl", "enable-linger", name)
		t.Cleanup(func() {
			_ = exec.Command("loginctl", "disable-linger", name).Run()
			_ = exec.Command("systemctl", "stop", "user@"+u2.Uid+".service").Run()
		})
		var p2 int
		for i := 0; i < 100 && p2 <= 1; i++ {
			p2, _ = UserManagerPID(context.Background(), uidOf(t, u2))
			time.Sleep(100 * time.Millisecond)
		}
		if p2 <= 1 {
			t.Fatal("the second member's manager is not running")
		}
		cases = append(cases, c{"another member's manager process", fmt.Sprintf("echo 'pid %d'", p2), checker.CodeHopPid})
		// its waiting-like unit in its own manager
		sh(t, "systemd-run", "--machine="+name+"@.host", "--user", "--collect", "--quiet", "--unit", "vettid-checker-wait-"+strings.Repeat("a", 32), "/bin/sleep", "120")
		var p3 int
		for i := 0; i < 50 && p3 <= 1; i++ {
			out, _ := exec.Command("systemctl", "--machine="+name+"@.host", "--user", "show", "-p", "MainPID", "--value", "vettid-checker-wait-"+strings.Repeat("a", 32)+".service").Output()
			p3, _ = strconv.Atoi(strings.TrimSpace(string(out)))
			time.Sleep(100 * time.Millisecond)
		}
		cases = append(cases, c{"another member's waiting unit", fmt.Sprintf("echo 'pid %d'", p3), checker.CodeHopPid})
	}
	for _, k := range cases {
		r.script(t, k.body)
		start := time.Now()
		res, err, d := r.start(t)
		if res != nil {
			res.Close()
		}
		if res != nil || HopCode(err) != k.code {
			t.Errorf("%s: %v %v, want %s", k.name, res, err, k.code)
		}
		t.Logf("%s: code %s after %v", k.name, HopCode(err), d)
		if d2, left := r.gone(t, 8*time.Second); left != nil {
			t.Errorf("%s: left after %v: %v", k.name, d2, left)
		}
		_ = start
	}
	// the manager's own process is the member's, in a cgroup under its
	// manager, but it is not this pass's waiting unit: refused, and never
	// killed by the checker's end
	r.script(t, fmt.Sprintf("echo 'pid %d'; sleep 100", mp))
	if res, err, _ := r.start(t); res != nil || HopCode(err) != checker.CodeHopPid {
		t.Errorf("the manager's own pid: %v %v", res, err)
	}
	if syscall.Kill(mp, 0) != nil {
		t.Error("the member's manager was killed")
	}
	// another pass's waiting process (a real one, from a pass of its own
	// that is still running): refused, and not killed by this pass's end
	r.h.Exe = r.exe
	b, err, _ := r.start(t)
	if err != nil {
		t.Fatal(err)
	}
	r.script(t, fmt.Sprintf("echo 'pid %d'; sleep 100", b.Proc.PID))
	if res, err, _ := r.start(t); res != nil || HopCode(err) != checker.CodeHopPid {
		t.Errorf("another pass's waiting process: %v %v", res, err)
	}
	time.Sleep(700 * time.Millisecond)
	if syscall.Kill(b.Proc.PID, 0) != nil {
		t.Error("another pass's waiting process was killed")
	}
	// ... even by a pass that holds its pidfd and is closed: it is not in
	// this pass's unit
	r.h.Exe = r.exe
	a, err, _ := r.start(t)
	if err != nil {
		t.Fatal(err)
	}
	a.Pidfd.Close()
	pfd, err := pidfdOf(b.Proc.PID)
	if err != nil {
		t.Fatal(err)
	}
	a.Proc, a.Pidfd = b.Proc, pfd
	a.Close()
	if syscall.Kill(b.Proc.PID, 0) != nil {
		t.Error("another pass's waiting process was killed by this pass's Close")
	}
	b.Close()
}

func pidfdOf(pid int) (*os.File, error) {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "pidfd"), nil
}

// A checker that is gone before the hop writes: the hop (as the member,
// really run) does not die of SIGPIPE; it ends by itself with its code and
// the waiting unit is stopped.
func TestRootHopCheckerGoneBeforeTheWrite(t *testing.T) {
	r := newHopRig(t, true)
	r.dropin(t, "[Service]\nExecStartPre=/bin/sleep 1\n")
	id, _ := randHex(16)
	cmd := exec.Command(r.exe, HopArgs(r.uid, id)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: r.uid, Gid: uint32(mustAtoi(t, r.u.Gid))}}
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = wr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	wr.Close()
	rd.Close() // the checker is gone: nothing reads
	err = cmd.Wait()
	ee, _ := err.(*exec.ExitError)
	if ee == nil || ee.ExitCode() != hopNoReply {
		t.Errorf("the hop ended with %v (signal: %v)", err, ee != nil && ee.Sys().(syscall.WaitStatus).Signaled())
	}
	if d, left := r.gone(t, 5*time.Second); left != nil {
		t.Errorf("left after %v: %v", d, left)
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
	for i, d := range []time.Duration{0, 0, 2, 5, 10, 20, 35, 60} {
		cmd, sc := r.caller(t)
		sc.Scan() // begin
		time.Sleep(d * time.Millisecond)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if dd, left := r.gone(t, 10*time.Second); left != nil {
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
