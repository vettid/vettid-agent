//go:build linux

package busask

// The real Host (ask.go): /proc, the cgroup files, pidfds and the checker's
// own waiting child.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

// WaitArgs is the checker's own program's arguments in the mode that only
// waits (the no-session subject, §11.5); the flag is not documented.
var WaitArgs = []string{"checker", "--wait"}

// WaitBound is how long the waiting program lives if nobody kills it: past
// the whole pass, so it can't end on its own while it is asked about.
const WaitBound = time.Duration(checker.DefaultBudget) + 5*time.Second

// SysHost is the production Host.
type SysHost struct {
	// Proc is the /proc folder ("/proc").
	Proc string
	// WaiterPath and WaiterArgs start the waiting program: by default
	// /proc/self/exe, the checker's own program, and WaitArgs.
	WaiterPath string
	WaiterArgs []string
	// Groups gives the member's groups from the group database, the
	// primary gid first (getgrouplist); nil uses os/user.
	Groups func(uid uint32) (gid uint32, groups []uint32, err error)
	// Hop makes the hop to the member's service manager; nil is the
	// zero Hop (production), with Proc as the folder of /proc.
	Hop *Hop
	// ReadFile reads a file of /proc/<pid>/ (tests); nil reads the file
	// itself, within its bound.
	ReadFile func(path string) ([]byte, error)
}

// NewHost is the production Host.
func NewHost() *SysHost { return &SysHost{Proc: "/proc"} }

func (h *SysHost) proc() string {
	if h.Proc == "" {
		return "/proc"
	}
	return h.Proc
}

// readProc reads a file of /proc/<pid>/ within its bound (ProcBound); a
// longer one is ErrTooLong, which every caller takes as "could not check".
func (h *SysHost) readProc(pid int, name string) ([]byte, error) {
	path, max := fmt.Sprintf("%s/%d/%s", h.proc(), pid, name), ProcBound(name)
	if h.ReadFile != nil {
		b, err := h.ReadFile(path)
		if err == nil && len(b) > max {
			return nil, ErrTooLong
		}
		return b, err
	}
	return readBounded(path, max)
}

// ProcStartTicks is field 22 of /proc/<pid>/stat (§5.2 step 1).
func (h *SysHost) ProcStartTicks(pid int) (uint64, error) {
	b, err := h.readProc(pid, "stat")
	if err != nil {
		return 0, err
	}
	if t := admincheck.StatStartTime(b); t != 0 {
		return t, nil
	}
	return 0, errors.New("unreadable stat")
}

var (
	polkitUnitDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
		"/usr/lib/systemd/system", "/lib/systemd/system"}
	polkitUnitNames = []string{"polkit.service", "polkitd.service"}
	// polkitPrograms are where distributions put polkitd (chosen; not in
	// the spec).
	polkitPrograms = []string{"/usr/lib/polkit-1/polkitd", "/usr/libexec/polkitd", "/usr/libexec/polkit-1/polkitd",
		"/lib/polkit-1/polkitd", "/usr/local/lib/polkit-1/polkitd", "/usr/local/libexec/polkitd"}
)

// PolkitInstalled: a polkit service unit or a polkitd program exists (a
// masked unit counts: it is there). A path that can't be looked at for a
// reason other than its absence is an error, so no doubt reads as "none".
func (h *SysHost) PolkitInstalled() (bool, error) {
	var paths []string
	for _, d := range polkitUnitDirs {
		for _, n := range polkitUnitNames {
			paths = append(paths, d+"/"+n)
		}
	}
	paths = append(paths, polkitPrograms...)
	for _, p := range paths {
		var st unix.Stat_t
		err := unix.Lstat(p, &st)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR):
		default:
			return false, err
		}
	}
	return false, nil
}

// cgroupSession is the logind session a /proc/<pid>/cgroup puts a process
// in, as sd_pid_get_session reads it (cg_path_get_session): the first
// component after the leading slices must be session-<id>.scope. "" if none.
func cgroupSession(cg string) string {
	for _, line := range strings.Split(cg, "\n") {
		path, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		for _, c := range strings.Split(path, "/") {
			if c == "" || strings.HasSuffix(c, ".slice") {
				continue
			}
			id, ok := strings.CutPrefix(c, "session-")
			if !ok {
				return ""
			}
			id, ok = strings.CutSuffix(id, ".scope")
			if !ok || !okSessionID(id) {
				return ""
			}
			return id
		}
	}
	return ""
}

// cgroupPlace is where a /proc/<pid>/cgroup puts a process (§11.4 "One polkit
// question for each kind of subject", point 1): in a session scope (the
// session's id), else in a user-<uid>.slice (the member's service manager's
// processes), else nowhere. ok is false for a cgroup file that gives no
// unified line.
func cgroupPlace(cg string) (Place, bool) {
	if id := cgroupSession(cg); id != "" {
		return Place{Session: id}, true
	}
	for _, line := range strings.Split(cg, "\n") {
		path, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		for _, c := range strings.Split(path, "/") {
			n, ok := strings.CutPrefix(c, "user-")
			if !ok {
				continue
			}
			n, ok = strings.CutSuffix(n, ".slice")
			if !ok || n == "" || len(n) > 10 {
				continue
			}
			u, err := strconv.ParseUint(n, 10, 32)
			if err != nil || strconv.FormatUint(u, 10) != n {
				continue
			}
			return Place{UserSlice: true, UID: uint32(u)}, true
		}
		return Place{}, true
	}
	return Place{}, false
}

// SubjectPlace reads the process's cgroup, and confirms after it that the
// pid is still the process p names (a pid reused in between has another
// start time).
func (h *SysHost) SubjectPlace(p Proc) (Place, error) {
	cg, err := h.readProc(p.PID, "cgroup")
	if err != nil {
		return Place{}, err
	}
	pl, ok := cgroupPlace(string(cg))
	if !ok {
		return Place{}, errors.New("no cgroup line")
	}
	if t, err := h.ProcStartTicks(p.PID); err != nil || t != p.Start {
		return Place{}, errors.New("the process is not the one meant")
	}
	return pl, nil
}

// eligible says whether the process is the member's (all four uids), alive,
// and in the session; start is its start time.
func (h *SysHost) eligible(pid int, uid uint32, session string) (start uint64, ok bool) {
	st, err := h.readProc(pid, "status")
	if err != nil || !admincheck.StatusUids(string(st), strconv.FormatUint(uint64(uid), 10)) {
		return 0, false
	}
	stat, err := h.readProc(pid, "stat")
	if err != nil {
		return 0, false
	}
	if s := admincheck.StatState(stat); s == 0 || s == 'Z' || s == 'X' {
		return 0, false
	}
	start = admincheck.StatStartTime(stat)
	cg, err := h.readProc(pid, "cgroup")
	if err != nil || start == 0 || cgroupSession(string(cg)) != session {
		return 0, false
	}
	return start, true
}

// SessionProcess finds the lowest pid that is the member's and that logind
// places in the session (its cgroup is the session's scope), other than the
// session's leader (a tty session's is login, running as root).
func (h *SysHost) SessionProcess(ctx context.Context, uid uint32, session string, leader int) (Proc, error) {
	ents, err := os.ReadDir(h.proc())
	if err != nil {
		return Proc{}, err
	}
	var pids []int
	for _, e := range ents {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)
	for _, pid := range pids {
		if err := ctx.Err(); err != nil {
			return Proc{}, err
		}
		if pid == leader {
			continue // never the session's leader (§11.4)
		}
		if start, ok := h.eligible(pid, uid, session); ok {
			return Proc{PID: pid, Start: start}, nil
		}
	}
	return Proc{}, ErrNoProcess
}

// InSession says the process is still the one found.
func (h *SysHost) InSession(p Proc, uid uint32, session string) bool {
	start, ok := h.eligible(p.PID, uid, session)
	return ok && start == p.Start
}

// OpenPidfd opens a pidfd, then confirms the process it names is still the
// one meant: the same start time (a pid reused before the open has another).
func (h *SysHost) OpenPidfd(p Proc) (*os.File, error) {
	fd, err := unix.PidfdOpen(p.PID, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "pidfd")
	if t, err := h.ProcStartTicks(p.PID); err != nil || t != p.Start {
		f.Close()
		return nil, errors.New("the process is not the one meant")
	}
	return f, nil
}

// Conditions reads the allowlist's conditions fresh.
func (h *SysHost) Conditions() (admincheck.Conditions, error) {
	return admincheck.ReadConditions(os.ReadFile)
}

func (h *SysHost) groups(uid uint32) (uint32, []uint32, error) {
	if h.Groups != nil {
		return h.Groups(uid)
	}
	return checker.DatabaseGroups(uid)
}

type childWaiter struct {
	h    *SysHost
	p    *os.Process
	proc Proc
}

// Alive: the child is not reaped here until Close, so a killed child is a
// zombie; that, a missing process or another start time is "not alive".
func (w *childWaiter) Alive() bool {
	b, err := w.h.readProc(w.proc.PID, "stat")
	if err != nil {
		return false
	}
	s := admincheck.StatState(b)
	return s != 0 && s != 'Z' && s != 'X' && admincheck.StatStartTime(b) == w.proc.Start
}

// Placed: the child is still in the checker's own cgroup. A member can ask
// systemd, with the child's pid, to move it into its user manager or a
// session scope, which polkit would then judge as a session's (chosen; not
// in the spec).
func (w *childWaiter) Placed() bool { return w.h.inOwnCgroup(w.proc.PID) }

func (w *childWaiter) Proc() Proc { return w.proc }
func (w *childWaiter) Close() {
	_ = w.p.Kill()
	_, _ = w.p.Wait()
}

// StartWaiter forks the checker's own program as the member (§11.5): the
// member's database groups (getgrouplist), its gid and uid, no capabilities,
// in no session (the checker's own service is in none), in the checker's own cgroup, in a mode that only
// waits; it sets NoNewPrivs itself and says when it has. The pid is then
// confirmed here: the member's four uids, NoNewPrivs 1, no capabilities, in
// no session and in the checker's own cgroup. Its program is not compared
// with the checker's (see waiterOK). Close kills it and
// reaps it, and the child also ends after WaitBound and when the checker
// dies.
func (h *SysHost) StartWaiter(uid uint32, ready time.Duration) (Waiter, error) {
	if uid == 0 {
		return nil, errors.New("the member is root")
	}
	gid, groups, err := h.groups(uid)
	if err != nil {
		return nil, err
	}
	path, args := h.WaiterPath, h.WaiterArgs
	if path == "" {
		path = "/proc/self/exe"
	}
	if args == nil {
		args = WaitArgs
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	cmd := newCmd(path, args, w, uid, gid, groups)
	err = cmd.Start()
	w.Close()
	if err != nil {
		return nil, err
	}
	kill := func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }
	_ = r.SetReadDeadline(time.Now().Add(ready))
	var one [1]byte
	if n, err := bufio.NewReader(r).Read(one[:]); err != nil || n != 1 || one[0] != 'r' {
		kill()
		return nil, errors.New("the waiting program did not say it is ready")
	}
	pid := cmd.Process.Pid
	start, err := h.ProcStartTicks(pid)
	if err != nil || !h.waiterOK(pid, uid) {
		kill()
		return nil, errors.New("the waiting program is not as meant")
	}
	return &childWaiter{h: h, p: cmd.Process, proc: Proc{PID: pid, Start: start}}, nil
}

// cgroupPath is the unified hierarchy's line of a /proc/<pid>/cgroup, the
// "0::" one; "" if there is none.
func cgroupPath(cg string) string {
	for _, line := range strings.Split(cg, "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			return p
		}
	}
	return ""
}

// inOwnCgroup says the process is in the very cgroup the checker is in. Not
// knowing either is "no".
func (h *SysHost) inOwnCgroup(pid int) bool {
	mine, err := readBounded(h.proc()+"/self/cgroup", MaxProcCgroup)
	if err != nil {
		return false
	}
	theirs, err := h.readProc(pid, "cgroup")
	if err != nil {
		return false
	}
	a, b := cgroupPath(string(mine)), cgroupPath(string(theirs))
	return a != "" && a == b
}

// waiterOK confirms the child itself (§11.5): its uids, NoNewPrivs,
// capabilities, that it is in no session and that it is in the checker's own
// cgroup.
//
// The program it runs is not compared with the checker's own (its
// /proc/<pid>/exe against /proc/self/exe), and must not be put back: another
// uid's exe link can be read only with CAP_SYS_PTRACE, which the checker's
// unit does not have (AGENT-LINUX-CHECKER §7), and AGENT-LINUX-RUNTIME §11.4
// judged that capability more risk than it takes away. The child is the
// checker's own, started by it, and is not reaped until Close, so its pid
// can't become another process. A program the member made it run instead is
// the member's own process, in the checker's cgroup, as for the manager
// subject's process (§11.4 "The hop as built", 0.1.13).
func (h *SysHost) waiterOK(pid int, uid uint32) bool {
	stb, err := h.readProc(pid, "status")
	if err != nil {
		return false
	}
	st := string(stb)
	if !admincheck.StatusUids(st, strconv.FormatUint(uint64(uid), 10)) {
		return false
	}
	if nnp, found := admincheck.StatusNoNewPrivs(st); !found || !nnp {
		return false
	}
	for _, line := range strings.Split(st, "\n") {
		for _, p := range []string{"CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"} {
			if v, ok := strings.CutPrefix(line, p); ok && p != "CapBnd:" && strings.Trim(strings.TrimSpace(v), "0") != "" {
				return false
			}
		}
	}
	cg, err := h.readProc(pid, "cgroup")
	if err != nil || cgroupSession(string(cg)) != "" {
		return false // in a session: polkit would judge it by that one
	}
	if !h.inOwnCgroup(pid) {
		return false // moved into a unit or scope of the member's
	}
	return true
}
