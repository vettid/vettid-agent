//go:build linux

package runhelper

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// A fake cgroup folder and /proc, with real descriptors for the pidfd seam.
func fakeCgroup(t *testing.T, procs map[int]string) (*RunCgroup, *[]int) {
	t.Helper()
	d := t.TempDir()
	cg := filepath.Join(d, "cg")
	os.Mkdir(cg, 0o755)
	proc := filepath.Join(d, "proc")
	var list string
	for pid, in := range procs {
		os.MkdirAll(filepath.Join(proc, strconv.Itoa(pid)), 0o755)
		os.WriteFile(filepath.Join(proc, strconv.Itoa(pid), "cgroup"), []byte("0::"+in+"\n"), 0o644)
		list += strconv.Itoa(pid) + "\n"
	}
	os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte(list), 0o644)
	os.WriteFile(filepath.Join(cg, "cgroup.freeze"), nil, 0o644)
	os.WriteFile(filepath.Join(cg, "cgroup.kill"), nil, 0o644)
	var signaled []int
	cur := 0
	r := &RunCgroup{path: cg, fd: -1, rel: "/unit/run-1", procRoot: proc}
	r.pidfd = func(pid int) (int, error) {
		cur = pid
		return unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	}
	r.signal = func(fd int, sig unix.Signal) error {
		if sig != unix.SIGTERM {
			t.Errorf("signal %v", sig)
		}
		signaled = append(signaled, cur)
		return nil
	}
	return r, &signaled
}

func TestTerminateSignalsThroughPidfdsOfTheRunsCgroupOnly(t *testing.T) {
	r, signaled := fakeCgroup(t, map[int]string{101: "/unit/run-1", 102: "/unit/run-2"})
	if err := r.Terminate(); err == nil {
		t.Error("a process of another cgroup was not an error")
	}
	for _, p := range *signaled {
		if p == 102 {
			t.Error("a process outside the run's cgroup was signaled")
		}
	}
	// The failure ended the run with cgroup.kill.
	if b, _ := os.ReadFile(filepath.Join(r.path, "cgroup.kill")); string(b) != "1" {
		t.Errorf("cgroup.kill: %q", b)
	}
	r, signaled = fakeCgroup(t, map[int]string{201: "/unit/run-1", 202: "/unit/run-1"})
	if err := r.Terminate(); err != nil || len(*signaled) != 2 {
		t.Errorf("%v %v", err, *signaled)
	}
	if b, _ := os.ReadFile(filepath.Join(r.path, "cgroup.kill")); string(b) != "" {
		t.Errorf("a clean terminate killed: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(r.path, "cgroup.freeze")); string(b) != "0" {
		t.Errorf("not thawed: %q", b)
	}
}

func TestTerminateFreezeFailureKills(t *testing.T) {
	r, signaled := fakeCgroup(t, map[int]string{301: "/unit/run-1"})
	if err := os.Remove(filepath.Join(r.path, "cgroup.freeze")); err != nil {
		t.Fatal(err)
	}
	if err := r.Terminate(); err == nil {
		t.Error("a failed freeze is not an error")
	}
	if len(*signaled) != 0 {
		t.Error("signaled after a failed freeze")
	}
	if b, _ := os.ReadFile(filepath.Join(r.path, "cgroup.kill")); string(b) != "1" {
		t.Errorf("cgroup.kill: %q", b)
	}
}

// A closed cgroup is reached by nothing: a late kill can't touch another
// cgroup made under the same name.
func TestClosedCgroupIsNotReachedByName(t *testing.T) {
	r, _ := fakeCgroup(t, nil)
	r.closed = true
	if err := r.Kill(); err == nil {
		t.Error("a closed cgroup was killed by name")
	}
	if b, _ := os.ReadFile(filepath.Join(r.path, "cgroup.kill")); string(b) != "" {
		t.Errorf("cgroup.kill written: %q", b)
	}
}

// A cgroup with no cgroup.kill is refused at the start, and a run's cgroup
// whose cgroup.kill is missing is not taken as ended.
func TestNoCgroupKillIsRefused(t *testing.T) {
	d := t.TempDir()
	if err := requireKill(d); err == nil {
		t.Error("a cgroup with no cgroup.kill was accepted")
	}
	_ = os.WriteFile(filepath.Join(d, "cgroup.kill"), nil, 0o644)
	if err := requireKill(d); err != nil {
		t.Errorf("a cgroup with cgroup.kill: %v", err)
	}
	r, _ := fakeCgroup(t, nil)
	_ = os.WriteFile(filepath.Join(r.path, "cgroup.events"), []byte("populated 0\nfrozen 0\n"), 0o644)
	_ = os.Remove(filepath.Join(r.path, "cgroup.kill"))
	// The error is the missing cgroup.kill's own, not a later one.
	if err := r.Close(); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a cgroup with no cgroup.kill was closed as ended: %v", err)
	}
}
