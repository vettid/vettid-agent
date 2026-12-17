//go:build linux

package runhelper

// A run's cgroup (AGENT-LINUX-RUNTIME §6 "Per-run limits", §9 "The
// cgroups", "The end of a run"). The helper's unit has Delegate=yes, so it
// owns its subtree. At start the helper moves itself into a leaf,
// <unit>/supervisor (the "no internal processes" rule), enables the
// controllers for its children, makes <unit>/run-<slot> for each run with
// its limits, and opens it for clone3's CLONE_INTO_CGROUP, so the child is
// never outside it. The run's end writes cgroup.kill.

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Per-run limits (§6; chosen).
const (
	pidsMax   = 512
	memoryMax = 2 << 30
	// emptyWait is how long a run's cgroup gets to become empty after
	// cgroup.kill (§9: at most 10 s; chosen).
	emptyWait = 10 * time.Second
	// termWait is the time between SIGTERM and cgroup.kill for a
	// `terminate` (§7: 5 s).
	termWait = 5 * time.Second
)

// Cgroups is the helper's subtree.
type Cgroups struct {
	base string // the helper's own cgroup folder, under cgroupRoot
	root string // /sys/fs/cgroup
}

// OpenCgroups finds the helper's own cgroup, moves the helper into the
// leaf `supervisor`, and enables the controllers for the runs' cgroups.
// It is an error if any of this fails: no run is made without its limits.
func OpenCgroups(cgroupRoot string) (*Cgroups, error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return nil, err
	}
	var rel string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if r, ok := strings.CutPrefix(l, "0::"); ok {
			rel = r
		}
	}
	if rel == "" || !strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") {
		return nil, errors.New("the helper's cgroup is not on the unified hierarchy")
	}
	base := filepath.Join(cgroupRoot, rel)
	// Already in the leaf (a restart of the helper process cannot be: the
	// unit's cgroup is new), or at the unit's own folder.
	base = strings.TrimSuffix(base, "/supervisor")
	g := &Cgroups{base: base, root: cgroupRoot}
	sup := filepath.Join(base, "supervisor")
	if err := os.Mkdir(sup, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("the supervisor cgroup can't be made: %w", err)
	}
	if err := os.WriteFile(filepath.Join(sup, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		return nil, fmt.Errorf("the helper can't move into its leaf cgroup: %w", err)
	}
	if err := os.WriteFile(filepath.Join(base, "cgroup.subtree_control"), []byte("+pids +memory"), 0o644); err != nil {
		return nil, fmt.Errorf("the controllers can't be enabled for the runs: %w", err)
	}
	return g, nil
}

// RunCgroup is a run's cgroup.
type RunCgroup struct {
	path string
	fd   int // for UseCgroupFD
}

// NewRun makes <unit>/run-<slot> fresh, with the run's limits, and opens
// it. A cgroup of that name that still exists is an error (the slot's last
// run is not cleaned).
func (g *Cgroups) NewRun(slot int) (*RunCgroup, error) {
	if slot != 1 && slot != 2 {
		return nil, errors.New("not a slot")
	}
	p := filepath.Join(g.base, "run-"+strconv.Itoa(slot))
	if err := os.Mkdir(p, 0o755); err != nil {
		return nil, err
	}
	r := &RunCgroup{path: p, fd: -1}
	fail := func(err error) (*RunCgroup, error) {
		_ = os.Remove(p)
		return nil, err
	}
	for f, v := range map[string]string{"pids.max": strconv.Itoa(pidsMax), "memory.max": strconv.Itoa(memoryMax)} {
		if err := os.WriteFile(filepath.Join(p, f), []byte(v), 0o644); err != nil {
			return fail(fmt.Errorf("the run's limit %s can't be set: %w", f, err))
		}
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	r.fd = fd
	return r, nil
}

// FD is the cgroup's descriptor for SysProcAttr.CgroupFD.
func (r *RunCgroup) FD() int { return r.fd }

// Path is the cgroup's folder.
func (r *RunCgroup) Path() string { return r.path }

// Rel is the cgroup's path as /proc/<pid>/cgroup shows it.
func (r *RunCgroup) Rel(cgroupRoot string) string {
	return "/" + strings.TrimPrefix(strings.TrimPrefix(r.path, cgroupRoot), "/")
}

// ConfirmPlaced checks that process pid is in this cgroup, as the kernel
// says (§8, "Placement is confirmed").
func (r *RunCgroup) ConfirmPlaced(cgroupRoot string, pid int) error {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return err
	}
	want := "0::" + r.Rel(cgroupRoot)
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l == want {
			return nil
		}
	}
	return errors.New("the run's process is not in the run's cgroup")
}

// Kill writes cgroup.kill: every process of the run ends, a `setsid nohup`
// daemon included.
func (r *RunCgroup) Kill() error {
	return os.WriteFile(filepath.Join(r.path, "cgroup.kill"), []byte("1"), 0o644)
}

// populated reads cgroup.events.
func (r *RunCgroup) populated() (bool, error) {
	f, err := os.Open(filepath.Join(r.path, "cgroup.events"))
	if err != nil {
		return false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "populated "); ok {
			return v == "1", nil
		}
	}
	return false, errors.New("cgroup.events has no populated line")
}

// Empty waits up to emptyWait for the cgroup to have no process.
func (r *RunCgroup) Empty() error {
	end := time.Now().Add(emptyWait)
	for {
		p, err := r.populated()
		if err != nil {
			return err
		}
		if !p {
			return nil
		}
		if time.Now().After(end) {
			return errors.New("the run's cgroup is not empty")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Close kills what is left, waits for the cgroup to be empty and removes
// it. An error means the cgroup is still there or not empty.
func (r *RunCgroup) Close() error {
	var errs []error
	if err := r.Kill(); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if err := r.Empty(); err != nil {
		errs = append(errs, err)
	}
	if r.fd >= 0 {
		unix.Close(r.fd)
		r.fd = -1
	}
	if err := os.Remove(r.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Terminate is the connector's time limit (§7): freeze the cgroup, send
// SIGTERM to every process in it, thaw it, and after termWait write
// cgroup.kill (the caller's Close does that if the run has not ended).
func (r *RunCgroup) Terminate() error {
	freeze := filepath.Join(r.path, "cgroup.freeze")
	_ = os.WriteFile(freeze, []byte("1"), 0o644)
	defer func() { _ = os.WriteFile(freeze, []byte("0"), 0o644) }()
	b, err := os.ReadFile(filepath.Join(r.path, "cgroup.procs"))
	if err != nil {
		return err
	}
	for _, f := range strings.Fields(string(b)) {
		if pid, err := strconv.Atoi(f); err == nil && pid > 1 {
			_ = syscall.Kill(pid, syscall.SIGTERM)
		}
	}
	return nil
}
