//go:build linux

package admincheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// sigkillPending is true when SIGKILL is pending for the process (in
// /proc/<pid>/status, SigPnd or ShdPnd has bit 9's mask, 0x100).
func sigkillPending(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok || (k != "SigPnd" && k != "ShdPnd") {
			continue
		}
		if m, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64); err == nil && m&(1<<(uint(unix.SIGKILL)-1)) != 0 {
			return true
		}
	}
	return false
}

// A program that is still running at its time limit is killed with its
// whole group, and what it left behind goes when it exits.
func TestExecEndsTheGroup(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	// A background child that outlives the shell, and a shell that exits.
	sh := "/bin/sh"
	res, err := System{}.Exec(context.Background(), sh, []string{"-c", "sleep 60 & echo $! > " + pidFile + "; echo out"})
	if err != nil || res.Code != 0 || !strings.Contains(res.Stdout, "out") {
		t.Fatalf("%+v %v", res, err)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	// Killed: gone, or a zombie until init reaps it. Init can reap it
	// between the two looks, so a stat that can't be read is looked at
	// again as gone.
	gone := func() bool {
		if err := unix.Kill(pid, 0); errors.Is(err, unix.ESRCH) {
			return true
		}
		st, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return errors.Is(unix.Kill(pid, 0), unix.ESRCH)
		}
		return strings.Contains(string(st), ") Z ")
	}
	// Decided once: a pid that is gone can be given to a new process at
	// once, so it is not looked at again after it was seen gone.
	ended := gone()
	for deadline := time.Now().Add(10 * time.Second); !ended && time.Now().Before(deadline); ended = gone() {
		time.Sleep(20 * time.Millisecond)
	}
	if !ended {
		t.Errorf("the child %d of the program is still running (SIGKILL pending: %v)", pid, sigkillPending(pid))
		_ = unix.Kill(pid, unix.SIGKILL)
	}
	// The limit.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	res, err = System{}.Exec(ctx, sh, []string{"-c", "sleep 30"})
	if !res.TimedOut && err == nil {
		t.Errorf("not timed out: %+v", res)
	}
	if time.Since(t0) > 3*time.Second {
		t.Errorf("took %s", time.Since(t0))
	}
}

// A path under one the unit hides is never read as "not there": the walk
// says so, and so does a link into one.
func TestWalkRefusesHiddenPaths(t *testing.T) {
	// The unit's own list first; then it is emptied, as the test's folders
	// are under /tmp, which it hides.
	for _, p := range []string{"/home/x", "/root/.x", "/run/user/1000/x", "/tmp/x", "/var/tmp/x"} {
		if !(System{}).hidden(p) {
			t.Errorf("%s is not hidden", p)
		}
		if _, _, err := (System{}).Input(p, 10); !errors.Is(err, errHidden) {
			t.Errorf("Input %s: %v", p, err)
		}
	}
	for _, p := range []string{"/etc/sudoers", "/homework", "/tmpx", "/usr/local/etc"} {
		if (System{}).hidden(p) {
			t.Errorf("%s is hidden", p)
		}
	}
	old := UnitHidden
	UnitHidden = nil
	defer func() { UnitHidden = old }()
	hidden := t.TempDir()
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(hidden, "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "g"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hidden, filepath.Join(other, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(hidden, "f"), filepath.Join(other, "flink")); err != nil {
		t.Fatal(err)
	}
	sy := System{ExtraHidden: []string{hidden}}
	for _, p := range []string{hidden, filepath.Join(hidden, "f"), filepath.Join(other, "link"), filepath.Join(other, "link", "f"), filepath.Join(other, "flink"), filepath.Join(hidden, "missing")} {
		if _, _, err := sy.Input(p, 100); !errors.Is(err, errHidden) {
			t.Errorf("Input %s: %v", p, err)
		}
		if _, err := sy.Chain(p); !errors.Is(err, errHidden) {
			t.Errorf("Chain %s: %v", p, err)
		}
	}
	if _, _, err := sy.InputDir(filepath.Join(other, "link")); !errors.Is(err, errHidden) {
		t.Errorf("InputDir: %v", err)
	}
	if _, _, err := sy.Input(filepath.Join(other, "g"), 100); err != nil {
		t.Errorf("a path that is not hidden: %v", err)
	}
	// A probe path directly under a hidden folder, there or not, can't be
	// told "not reachable".
	for _, p := range []string{filepath.Join(hidden, "f"), filepath.Join(hidden, "missing")} {
		for _, sock := range []bool{false, true} {
			res := sy.Probe(context.Background(), nobody2(), []ProbeTarget{{Name: "x", Path: p, Socket: sock}})
			if res[0].Status != ProbeCouldNot {
				t.Errorf("a probe of %s (socket %v): %d, want could not check", p, sock, res[0].Status)
			}
		}
	}
	// With the member's home unknown nothing is read.
	if _, _, err := (System{AllHidden: true}).Input("/etc/passwd", 100); !errors.Is(err, errHidden) {
		t.Errorf("AllHidden: %v", err)
	}
	if _, err := (System{AllHidden: true}).Stat("/usr/local/bin"); !errors.Is(err, errHidden) {
		t.Errorf("AllHidden Stat: %v", err)
	}
	// A link in /usr/local style: Stat goes through the walk, so a link into
	// a hidden folder is "could not check", never "not there".
	if _, err := sy.Stat(filepath.Join(other, "link")); !errors.Is(err, errHidden) {
		t.Errorf("Stat through a link into a hidden folder: %v", err)
	}
	if fi, err := sy.Stat(filepath.Join(other, "g")); err != nil || fi.Mode == 0 {
		t.Errorf("Stat of a plain file: %+v %v", fi, err)
	}
	// A broken link inside a hidden place, and the probe's view of one.
	res := sy.Probe(context.Background(), nobody2(), []ProbeTarget{{Name: "x", Path: filepath.Join(other, "flink")}})
	if res[0].Status != ProbeCouldNot {
		t.Errorf("a probe through a hidden path: %d", res[0].Status)
	}
}

func nobody2() Subject {
	return Subject{User: User{Name: "nobody", UID: 65534, GID: 65534}, GIDs: []uint32{65534}}
}

// CheckRoot counts access lists: a named user with write on the program or
// a folder above it is refused, and so is a list that can't be read.
func TestCheckRootChainCountsAccessLists(t *testing.T) {
	const none = 0
	plain := aclRaw([3]uint32{aclUserObj, 6, none}, [3]uint32{aclGroupObj, 4, none}, [3]uint32{aclOther, 4, none})
	named := aclRaw([3]uint32{aclUserObj, 6, none}, [3]uint32{aclUser, 6, 1001}, [3]uint32{aclGroupObj, 4, none}, [3]uint32{aclMask, 6, none}, [3]uint32{aclOther, 4, none})
	group := aclRaw([3]uint32{aclUserObj, 6, none}, [3]uint32{aclGroup, 2, 50}, [3]uint32{aclGroupObj, 4, none}, [3]uint32{aclMask, 2, none}, [3]uint32{aclOther, 4, none})
	readOnly := aclRaw([3]uint32{aclUserObj, 6, none}, [3]uint32{aclUser, 4, 1001}, [3]uint32{aclGroupObj, 4, none}, [3]uint32{aclMask, 4, none}, [3]uint32{aclOther, 4, none})
	for name, c := range map[string]struct {
		fi   FileInfo
		fail bool
	}{
		"no list":                 {FileInfo{UID: 0, Mode: 0o755}, false},
		"a list with no extras":   {FileInfo{UID: 0, Mode: 0o755, ACL: plain}, false},
		"a read-only named user":  {FileInfo{UID: 0, Mode: 0o755, ACL: readOnly}, false},
		"a named user, write":     {FileInfo{UID: 0, Mode: 0o755, ACL: named}, true},
		"a named group, write":    {FileInfo{UID: 0, Mode: 0o755, ACL: group}, true},
		"a list that is bad":      {FileInfo{UID: 0, Mode: 0o755, ACLBad: true}, true},
		"a list that won't parse": {FileInfo{UID: 0, Mode: 0o755, ACL: "xx"}, true},
	} {
		// On the program and on a folder above it.
		for _, chain := range [][]FileInfo{{c.fi}, {c.fi, {UID: 0, Mode: 0o755}}, {{UID: 0, Mode: 0o755}, c.fi}} {
			if err := checkRootChain(chain); (err != nil) != c.fail {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}

// A probe thread that is left behind at the deadline keeps the check slot
// until it has returned: the check that comes meanwhile is refused (not
// checked), and one after it runs again.
func TestProbeThreadKeepsTheSlotUntilItReturns(t *testing.T) {
	waitWorkerIdle(t)
	// A root-owned file on a root-owned path, so the probe thread starts
	// (a path under a folder open to every account is judged before it).
	file := "/etc/passwd"
	block, entered := make(chan struct{}), make(chan struct{}, 1)
	var unblock sync.Once
	defer unblock.Do(func() { close(block) })
	probeHook = func() {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-block
	}
	defer func() { probeHook = nil }()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var sy System
	res := sy.Probe(ctx, nobody2(), []ProbeTarget{{Name: "x", Path: file}})
	if res[0].Status != ProbeCouldNot {
		t.Errorf("at the deadline: %d", res[0].Status)
	}
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the probe thread did not start")
	}
	if !slotBusy() {
		t.Fatal("the slot was given back while the probe thread is still blocked")
	}
	cf := baseCfg(baseSys(t))
	if o := cf.Run(context.Background()); o.Result != OutNotChecked {
		t.Errorf("a check while the probe thread blocks: %+v", o)
	}
	unblock.Do(func() { close(block) })
	waitWorkerIdle(t)
	if slotBusy() {
		t.Error("the slot was not given back")
	}
}
