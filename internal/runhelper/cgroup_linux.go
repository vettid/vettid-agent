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
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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
	// cgroup.kill is how a run is ended as a whole (Linux 5.14): its
	// absence is a refusal to start.
	if err := requireKill(base); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(base, "cgroup.subtree_control"), []byte("+pids +memory"), 0o644); err != nil {
		return nil, fmt.Errorf("the controllers can't be enabled for the runs: %w", err)
	}
	return g, nil
}

// RunCgroup is a run's cgroup.
type RunCgroup struct {
	path   string
	mu     sync.Mutex // guards fd and closed
	closed bool       // Close has run: nothing is reached by name any more
	fd     int        // for UseCgroupFD; the cgroup's files are reached through it
	rel    string     // the cgroup's path as /proc/<pid>/cgroup shows it

	// Seams for tests: where /proc is, how a process is pinned, and how it
	// is signaled.
	procRoot string
	pidfd    func(pid int) (int, error)
	signal   func(pidfd int, sig unix.Signal) error
	events   func() (io.ReadCloser, error) // tests: the open of cgroup.events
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
	r := &RunCgroup{path: p, fd: -1, rel: "/" + strings.TrimPrefix(strings.TrimPrefix(p, g.root), "/")}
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

// file opens one of the cgroup's control files. It goes through the held
// descriptor, so a cgroup removed and made again under the same name is
// never reached by a stale run's end; without one (tests) by path.
func (r *RunCgroup) file(name string, flags int) (*os.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, os.ErrClosed
	}
	if r.fd < 0 {
		return os.OpenFile(filepath.Join(r.path, name), flags, 0)
	}
	fd, err := unix.Openat(r.fd, name, flags|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// cgPidfdSend is pidfd_send_signal; a test build replaces it.
var cgPidfdSend = func(fd int, sig unix.Signal) error { return unix.PidfdSendSignal(fd, sig, nil, 0) }

// cgWriteHook is a test seam: a file write that fails (-tags runtest).
var cgWriteHook func(name string) error

func (r *RunCgroup) write(name, v string) error {
	if cgWriteHook != nil {
		if err := cgWriteHook(name); err != nil {
			return err
		}
	}
	f, err := r.file(name, os.O_WRONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(v)
	return err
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

// requireKill refuses a cgroup that has no cgroup.kill (Linux before 5.14).
func requireKill(base string) error {
	if _, err := os.Stat(filepath.Join(base, "cgroup.kill")); err != nil {
		return fmt.Errorf("the cgroups have no cgroup.kill: %w", err)
	}
	return nil
}

// Kill writes cgroup.kill: every process of the run ends, a `setsid nohup`
// daemon included.
func (r *RunCgroup) Kill() error {
	return r.write("cgroup.kill", "1")
}

// FreezeKill ends the run at once, with no grace period (AGENT-LINUX-CHECKER
// §8, unlike `terminate`'s 5 seconds): the cgroup is frozen, so nothing in it
// forks on, and cgroup.kill is written. A freeze that fails does not stop the
// kill; a kill that fails is made by signaling each process of the cgroup
// (chosen; not in the spec), and only when that fails too is there an error.
func (r *RunCgroup) FreezeKill() error {
	_ = r.write("cgroup.freeze", "1")
	err := r.Kill()
	if err == nil {
		return nil
	}
	if perr := r.killProcs(); perr != nil {
		return errors.Join(err, perr)
	}
	return nil
}

// killProcs sends SIGKILL to every process in cgroup.procs, as Terminate
// signals: through a pidfd opened for the pid and only after /proc shows the
// process in this run's cgroup, never by a bare pid (AGENT-LINUX-RUNTIME
// §9). It reads the list again until it is empty (a process that forked
// meanwhile is found by the next round), for a bounded time. A pid that has
// gone or is not in the run's cgroup is not signaled. It is an error when
// processes are left.
func (r *RunCgroup) killProcs() error {
	open, send, proc := r.pidfd, r.signal, r.procRoot
	if open == nil {
		open = func(pid int) (int, error) { return unix.PidfdOpen(pid, 0) }
	}
	if send == nil {
		send = cgPidfdSend
	}
	if proc == "" {
		proc = "/proc"
	}
	var left int
	for i := 0; i < 50; i++ {
		f, err := r.file("cgroup.procs", os.O_RDONLY)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			return err
		}
		pids := strings.Fields(string(b))
		if left = len(pids); left == 0 {
			return nil
		}
		for _, s := range pids {
			pid, err := strconv.Atoi(s)
			if err != nil || pid <= 1 {
				continue
			}
			fd, err := open(pid)
			if err != nil {
				continue
			}
			if cg, err := os.ReadFile(filepath.Join(proc, s, "cgroup")); err == nil && strings.Contains("\n"+string(cg), "\n0::"+r.rel+"\n") {
				_ = send(fd, unix.SIGKILL)
			}
			unix.Close(fd)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Errorf("the run's cgroup still has %d processes", left)
}

// populated reads cgroup.events. A cgroup folder the helper holds that has
// been removed normally answers ENOENT at an open of its files, and ENODEV
// at the read of one opened before the removal (or, in a narrow race, at
// the open); both are "not there" (os.ErrNotExist), as for a name that is
// gone. Any other failure, and a file without a populated line, is an error
// that the cgroup could not be checked.
func (r *RunCgroup) populated() (bool, error) {
	r.mu.Lock()
	held := !r.closed && r.fd >= 0
	r.mu.Unlock()
	gone := func(err error) error {
		if held && errors.Is(err, unix.ENODEV) {
			return fmt.Errorf("the run's cgroup is gone (%v): %w", err, os.ErrNotExist)
		}
		return err
	}
	var f io.ReadCloser
	var err error
	if r.events != nil {
		f, err = r.events()
	} else {
		f, err = r.file("cgroup.events", os.O_RDONLY)
	}
	if err != nil {
		return false, fmt.Errorf("%w: %w", errEventsOpen, gone(err))
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "populated "); ok {
			return v == "1", nil
		}
	}
	if err := sc.Err(); err != nil {
		return false, fmt.Errorf("%w: %w", errEventsRead, gone(err))
	}
	return false, errNoPopulatedLine
}

// The failures of a check of cgroup.events, which endResult names in the
// log by a fixed word.
var (
	errEventsOpen      = errors.New("cgroup.events could not be opened")
	errEventsRead      = errors.New("cgroup.events could not be read")
	errNoPopulatedLine = errors.New("cgroup.events has no populated line")
	errStillPopulated  = errors.New("the run's cgroup is not empty")
)

// gone reports whether the cgroup has nothing left because it is closed, or
// because cgroup.events of the folder the helper holds open says that it
// has been removed. A folder that is not held, a cgroup that is there
// (populated or not), and a read that fails in another way are not gone;
// the error is that of the read.
func (r *RunCgroup) gone() (bool, error) {
	r.mu.Lock()
	closed, held := r.closed, !r.closed && r.fd >= 0
	r.mu.Unlock()
	if closed {
		return true, nil
	}
	_, err := r.populated()
	switch {
	case errors.Is(err, os.ErrClosed):
		return true, nil
	case held && errors.Is(err, os.ErrNotExist):
		return true, nil
	}
	return false, err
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
			return errStillPopulated
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Close kills what is left, waits for the cgroup to be empty and removes
// it. An error means the cgroup is still there or not empty.
func (r *RunCgroup) Close() error {
	r.mu.Lock()
	done := r.closed
	r.mu.Unlock()
	if done {
		return nil
	}
	var errs []error
	if err := r.Kill(); err != nil {
		// A cgroup that is gone altogether has nothing to kill; a missing
		// cgroup.kill in a cgroup that is there is an error.
		if _, serr := os.Lstat(r.path); !(errors.Is(err, os.ErrNotExist) && errors.Is(serr, os.ErrNotExist)) {
			errs = append(errs, err)
		}
	}
	if err := r.Empty(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		// Still held by its descriptor, so a retry reaches this cgroup and
		// no other of the same name.
		return errors.Join(errs...)
	}
	if err := os.Remove(r.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	r.mu.Lock()
	if r.fd >= 0 {
		unix.Close(r.fd)
		r.fd = -1
	}
	r.closed = true
	r.mu.Unlock()
	return nil
}

// Terminate is the connector's time limit (§7): freeze the cgroup, send
// SIGTERM to every process in it, thaw it, and after termWait write
// cgroup.kill (the caller's Close does that if the run has not ended).
// Each process is signaled through a pidfd, opened first and confirmed to
// be in this cgroup (§9: a targeted kill never goes by a bare pid). A
// freeze that fails, a process that can't be pinned or confirmed, or a
// signal that fails ends the run with cgroup.kill at once, and the error
// says so.
func (r *RunCgroup) Terminate() error {
	if err := r.write("cgroup.freeze", "1"); err != nil {
		_ = r.Kill()
		return fmt.Errorf("the run's cgroup can't be frozen (it was killed): %w", err)
	}
	defer func() { _ = r.write("cgroup.freeze", "0") }()
	f, err := r.file("cgroup.procs", os.O_RDONLY)
	if err != nil {
		_ = r.Kill()
		return err
	}
	b, err := io.ReadAll(f)
	f.Close()
	if err != nil {
		_ = r.Kill()
		return err
	}
	open, send, proc := r.pidfd, r.signal, r.procRoot
	if open == nil {
		open = func(pid int) (int, error) { return unix.PidfdOpen(pid, 0) }
	}
	if send == nil {
		send = cgPidfdSend
	}
	if proc == "" {
		proc = "/proc"
	}
	var failed error
	for _, fld := range strings.Fields(string(b)) {
		pid, err := strconv.Atoi(fld)
		if err != nil || pid <= 1 {
			continue
		}
		fd, err := open(pid)
		if err != nil {
			if !errors.Is(err, unix.ESRCH) {
				failed = err
			}
			continue
		}
		cg, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "cgroup"))
		switch {
		case err != nil:
			failed = err
		case !strings.Contains("\n"+string(cg), "\n0::"+r.rel+"\n"):
			failed = errors.New("a process is not in the run's cgroup")
		default:
			if err := send(fd, unix.SIGTERM); err != nil && !errors.Is(err, unix.ESRCH) {
				failed = err
			}
		}
		unix.Close(fd)
	}
	if failed != nil {
		_ = r.Kill()
	}
	return failed
}
