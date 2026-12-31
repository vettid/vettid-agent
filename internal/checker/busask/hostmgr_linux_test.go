//go:build linux

package busask

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func selfPidfd(t *testing.T, pid int) *os.File {
	t.Helper()
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Skipf("pidfd_open: %v", err)
	}
	f := os.NewFile(uintptr(fd), "pidfd")
	t.Cleanup(func() { f.Close() })
	return f
}

// ReadHop gives what the process's own files say, and refuses a process
// whose start time changed between its two readings.
func TestReadHop(t *testing.T) {
	pid := os.Getpid()
	cg := "0::" + hopCgroup + "\n"
	h := fakeProcFS(t, map[int]fakeProc{pid: {uids: "1000\t1000\t1000\t1000", cgroup: cg, start: 777}})
	setStatus := func(extra string) {
		st := "Name:\tx\nUid:\t1000\t1000\t1000\t1000\nGid:\t1\t1\t1\t1\n" + extra
		if err := os.WriteFile(filepath.Join(h.Proc, fmt.Sprint(pid), "status"), []byte(st), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	hop := &ManagerHop{Proc: Proc{PID: pid, Start: 777}, Pidfd: selfPidfd(t, pid), Cgroup: hopCgroup}

	setStatus("NoNewPrivs:\t0\n")
	f, err := h.ReadHop(hop, 1000)
	want := HopFacts{Start: 777, Cgroup: hopCgroup, Uids: true, Known: true}
	if err != nil || f != want {
		t.Fatalf("%+v %v", f, err)
	}
	setStatus("NoNewPrivs:\t1\n")
	if f, err := h.ReadHop(hop, 1000); err != nil || !f.NoNewPrivs || !f.Known {
		t.Errorf("NoNewPrivs 1: %+v %v", f, err)
	}
	setStatus("")
	if f, err := h.ReadHop(hop, 1000); err != nil || f.Known {
		t.Errorf("no NoNewPrivs line: %+v %v", f, err)
	}
	if f, err := h.ReadHop(hop, 1001); err != nil || f.Uids {
		t.Errorf("another member: %+v %v", f, err)
	}
	// in a session
	sess := "0::/user.slice/user-1000.slice/session-3.scope\n"
	if err := os.WriteFile(filepath.Join(h.Proc, fmt.Sprint(pid), "cgroup"), []byte(sess), 0o644); err != nil {
		t.Fatal(err)
	}
	if f, err := h.ReadHop(hop, 1000); err != nil || f.Session != "3" {
		t.Errorf("session: %+v %v", f, err)
	}
	// a zombie, and a process that is gone
	z := fakeProcFS(t, map[int]fakeProc{pid: {uids: "1000\t1000\t1000\t1000", cgroup: cg, start: 777, state: "Z"}})
	if f, err := z.ReadHop(hop, 1000); err != nil || !f.Ended {
		t.Errorf("zombie: %+v %v", f, err)
	}
	gone := fakeProcFS(t, nil)
	if _, err := gone.ReadHop(hop, 1000); err == nil {
		t.Error("a process with no files was read")
	}
	if _, err := h.ReadHop(&ManagerHop{Proc: hop.Proc}, 1000); err == nil {
		t.Error("no pidfd was read")
	}
}

// The pidfd says the process ended, though its files still read.
func TestReadHopPidfdEnded(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	pid := cmd.Process.Pid
	pfd := selfPidfd(t, pid)
	h := fakeProcFS(t, map[int]fakeProc{pid: {uids: "1000\t1000\t1000\t1000", cgroup: "0::/x\n", start: 5}})
	hop := &ManagerHop{Proc: Proc{PID: pid, Start: 5}, Pidfd: pfd}
	if f, err := h.ReadHop(hop, 1000); err != nil || f.Ended {
		t.Fatalf("alive: %+v %v", f, err)
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
	if f, err := h.ReadHop(hop, 1000); err != nil || !f.Ended {
		t.Errorf("ended: %+v %v", f, err)
	}
}
