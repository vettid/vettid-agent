//go:build linux

package busask

// The checker's half of the hop to the member's service manager
// (AGENT-LINUX-RUNTIME §11.4, "while the member's service manager runs, a
// transient unit of it"): a transient system service as the member, which
// runs this program in the hop mode (hopmode_linux.go) and asks the member's
// manager to start the waiting unit under the name the checker chose. The hop
// happens outside the checker's sandbox, since the checker's own unit can't
// reach the member's bus.
//
// Everything the hop does is the member's word, and it says nothing: no
// descriptor, no pipe and no reply pass between it and the checker (§11.4
// "C7h", point 1). The checker finds the waiting process itself, in the
// waiting unit's own cgroup (cgroup.procs), and the pid it finds leads to
// nothing here but a pidfd, after the process is found to be the member's and
// to sit in the waiting unit's own cgroup. That is all Start says of it: see
// HopResult. The further confirmations, before the policy question and
// after, are the asker's (ask.go).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

// hopDebug is set by tests to see the cause behind a code; never in production.
var hopDebug func(stage string, err error)

func dbg(stage string, err error) {
	if hopDebug != nil {
		hopDebug(stage, err)
	}
}

// Hop makes the hop. The zero value of each field is the production one.
type Hop struct {
	// Open connects to the system manager.
	Open func(ctx context.Context) (Systemd, error)
	// Proc is "/proc"; SELinuxFS is "/sys/fs/selinux".
	Proc, SELinuxFS string
	// Exe is the path of this program, which both units run; by default
	// os.Executable.
	Exe string
	// CgroupFS is "/sys/fs/cgroup".
	CgroupFS string
	// ReadProcs reads a cgroup.procs file: at most MaxCgroupProcs+1 bytes,
	// nil for a file that is not there (not yet); readCgroupProcs by default.
	ReadProcs func(path string) ([]byte, error)
	// PollBound is how long the waiting process is looked for, counted from
	// the return of the start call: WaitStartBound.
	PollBound time.Duration
	// Bound is HopBound.
	Bound time.Duration
	// OnRead, if set, is told each read of a /proc file with its bound
	// (tests).
	OnRead func(path string, max int)
	// ReadFile reads a file of /proc; os.ReadFile by default.
	ReadFile func(path string) ([]byte, error)
	// Name makes the hop unit's name from its prefix.
	Name func(prefix string) (string, error)
	// WaitID makes the waiting unit's name's random part (32 lowercase hex
	// digits): the checker's choice, told to the hop.
	WaitID func() (string, error)
	// Poll is how often cgroup.procs is read (procsPoll).
	Poll time.Duration
}

func (h *Hop) read(path string, max int) ([]byte, error) {
	if h.OnRead != nil {
		h.OnRead(path, max)
	}
	if h.ReadFile != nil {
		b, err := h.ReadFile(path)
		if err == nil && len(b) > max {
			return nil, ErrTooLong
		}
		return b, err
	}
	return readBounded(path, max)
}

func (h *Hop) proc() string {
	if h.Proc == "" {
		return "/proc"
	}
	return h.Proc
}

// HopResult is a hop that succeeded, and says no more than this: a process
// of the member's (all four uids) that sat in the cgroup of the waiting unit
// whose name the checker chose, at the moment Start looked, and had not yet
// ended then (its pidfd was not readable). The program it runs, its
// NoNewPrivs and its capabilities are not checked here, nor is the unit's
// properties or drop-ins; what the member runs there is the member's word.
// The caller confirms the rest through the pidfd (Host.ReadHop: NoNewPrivs,
// no session, the cgroup, the uids) before and after it asks polkitd.
type HopResult struct {
	// Proc is the pid the hop named, with its start time, as described above.
	Proc Proc
	// Pidfd refers to that process; the caller owns it until Close.
	Pidfd *os.File

	h    *Hop
	sd   Systemd
	drop context.CancelFunc
	uid  uint32
	id   string
	unit string
	done bool
}

// stopHopUnit ends the hop unit by its name, and waits a little to see it
// gone: the hop stops the waiting unit as it ends.
func stopHopUnit(sd Systemd, unit string) {
	ctx, cancel := context.WithTimeout(context.Background(), stopBound)
	defer cancel()
	if err := sd.Stop(ctx, unit); errors.Is(err, ErrNoUnit) {
		return
	}
	gone, cancel2 := context.WithTimeout(context.Background(), goneBound)
	defer cancel2()
	for {
		st, err := sd.State(gone, unit)
		if err != nil || st.Ended() {
			return
		}
		select {
		case <-gone.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Close ends both units: the hop unit by its name, which makes the hop stop
// the waiting unit (and ends the hop itself if it is stuck: TimeoutStopSec,
// then SIGKILL). It is safe to call twice. The waiting process is not
// signalled (chosen; not in the spec: a signal by pidfd to a process that may
// have run another program since the check is not worth it). What ends the
// waiting unit when the hop could not stop it (killed, say) is its own limit:
// the waiting program ends after WaitBound (25 s) and the unit after
// UnitRunMax (30 s) as the checker sets them, but a drop-in of the member's,
// which its own manager reads, can swap the waiting program and lift the
// limit. The member then keeps a process of their own, in their own manager,
// and root holds nothing of it: no pidfd, no unit and no wait. A checker that
// is killed leaves both units, which end by their own limits (§11.4 "C7h",
// point 3): the hop notices its waiting unit gone once a second.
func (r *HopResult) Close() {
	if r == nil || r.done {
		return
	}
	r.done = true
	stopHopUnit(r.sd, r.unit)
	if r.Pidfd != nil {
		r.Pidfd.Close()
	}
	r.sd.Close()
	r.drop()
}

// hopUnitProps is the hop unit's properties (§11.4): the member's uid as
// User=, no PAMName (no session, no PAM stack), and none of ProtectHome=, a
// tmpfs over /run, PrivateUsers= or an address-family restriction without
// AF_UNIX, each of which would hide or block the member's bus. It is passed
// no descriptor, and its input, output and error are none. It ends by
// itself after UnitRunMax, or TimeoutStart if it never starts, and is
// collected when it is inactive or failed. It holds nothing that the member
// could use: no capability, no new privileges, at most hopTasksMax tasks and
// hopMemoryMax bytes (chosen; not in the spec). NoNewPrivileges together with
// SELinuxContext was measured to work on Fedora 45 (enforcing): the hop still
// reaches the member's bus. (The waiting unit has none: it is the member's
// own user service, which sets nothing of the kind.)
func hopUnitProps(uid uint32, id, exe string, selinux string) []Prop {
	u := strconv.FormatUint(uint64(uid), 10)
	props := []Prop{
		strProp("Description", "VettID agent checker hop"),
		strProp("Type", "exec"),
		strProp("User", u),
		strProp("CollectMode", "inactive-or-failed"),
		usecProp("RuntimeMaxUSec", uint64(UnitRunMax/time.Microsecond)),
		usecProp("TimeoutStartUSec", uint64(HopBound/time.Microsecond)),
		usecProp("TimeoutStopUSec", uint64(stopBound/time.Microsecond)),
		usecProp("TasksMax", hopTasksMax),
		usecProp("MemoryMax", hopMemoryMax),
		usecProp("CapabilityBoundingSet", 0),
		boolProp("NoNewPrivileges", true),
		strProp("StandardInput", "null"),
		strProp("StandardOutput", "null"),
		strProp("StandardError", "null"),
		strProp("WorkingDirectory", "/"),
		execProp(exe, append([]string{exe}, HopArgs(uid, id)...)...),
	}
	if selinux != "" {
		props = append(props, strProp("SELinuxContext", selinux))
	}
	return props
}

// okSELinuxContext: what an SELinux context is made of (user:role:type:level
// with categories), short.
func okSELinuxContext(s string) bool {
	// A leading letter: a "-" in front of SELinuxContext= means "ignore a
	// failure to set it".
	if s == "" || len(s) > 256 || strings.Count(s, ":") < 3 || !(s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z') {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_:.,-", c) >= 0) {
			return false
		}
	}
	return true
}

// managerSELinuxContext is the SELinux context of the member's manager
// process, which the hop takes (measured needed on Fedora 44: the member's
// bus refused a system service's own context). "" where SELinux is not on
// (selinuxfs not mounted); where it is, a context that can't be read is an
// error, never "". The process is held through a pidfd while it is read: its
// start time must be the same before and after, and its uids the member's.
func (h *Hop) managerSELinuxContext(pid int, uid uint32) (string, error) {
	fs := h.SELinuxFS
	if fs == "" {
		fs = "/sys/fs/selinux"
	}
	if _, err := os.Stat(filepath.Join(fs, "enforce")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	rd := func(name string) ([]byte, error) {
		return h.read(fmt.Sprintf("%s/%d/%s", h.proc(), pid, name), ProcBound(name))
	}
	stat, err := rd("stat")
	if err != nil {
		return "", err
	}
	start := admincheck.StatStartTime(stat)
	if start == 0 {
		return "", errors.New("unreadable stat")
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	b, err := rd("attr/current")
	if err != nil {
		return "", err
	}
	stat2, err := rd("stat")
	if err != nil || admincheck.StatStartTime(stat2) != start {
		return "", errors.New("not the process meant")
	}
	st, err := rd("status")
	if err != nil || !admincheck.StatusUids(string(st), strconv.FormatUint(uint64(uid), 10)) {
		return "", errors.New("not the member's")
	}
	if pidfdEnded(fd) {
		return "", errors.New("the process has ended")
	}
	s := strings.TrimRight(string(b), "\x00\n")
	if !okSELinuxContext(s) {
		return "", ErrBadReply
	}
	return s, nil
}

func (h *Hop) exe() (string, error) {
	p := h.Exe
	if p == "" {
		var err error
		if p, err = os.Executable(); err != nil {
			return "", err
		}
	}
	// A program replaced or removed since this one started reads
	// "<path> (deleted)": its path now names another file, so it is refused
	// (could not check) rather than run; a path that really ends so is
	// refused too (chosen; not in the spec).
	if !filepath.IsAbs(p) || strings.HasSuffix(p, " (deleted)") || strings.ContainsAny(p, "\x00\n") {
		return "", errors.New("the program's path is not usable")
	}
	return p, nil
}

// Start makes the hop for the member with this uid: the uid is the
// caller's alone. It returns ErrNoManager, without having started anything,
// when user@<uid>.service is not loaded, inactive or failed ("not asked",
// AGENT-LINUX-RUNTIME §11.4: only while it is already active; any other
// state of a manager that lives is "could not check"), and otherwise either a result or a
// *HopError with its code. Every unit it started is ended on every error
// return.
//
// The hop's start passes no descriptor. The waiting unit's name is the
// checker's choice, told to the hop, and the waiting process is found by
// reading that unit's own cgroup.procs (§11.4 "C7h", point 1).
func (h *Hop) Start(ctx context.Context, uid uint32) (*HopResult, error) {
	res, cleanup, err := h.StartDeferred(ctx, uid)
	if cleanup != nil {
		cleanup()
	}
	return res, err
}

// StartDeferred is Start, except that what an error leaves (the units it
// started and the connection it opened) is not ended before it returns: the
// cleanup, which takes up to five seconds, is returned for the caller to run
// when it chooses, after its own result is written (§3.2 step 5). cleanup is
// nil when nothing is left; it may be called once.
func (h *Hop) StartDeferred(ctx context.Context, uid uint32) (res *HopResult, cleanup func(), err error) {
	if uid == 0 {
		return nil, nil, hopErr(checker.CodeHop)
	}
	bound := h.Bound
	if bound == 0 {
		bound = HopBound
	}
	// One deadline for the whole of Start, the caller's cancellation
	// included: opening, the manager's state, the start, the wait for the
	// waiting process and its confirmation. Ending the units on an error takes
	// up to 5 s more (stopBound and goneBound), under contexts of their own.
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	deadline, _ := ctx.Deadline()
	timeOr := func(code string) error {
		// The deadline's own timer and the opening's may fire in either order:
		// past the deadline is a time error whichever ran first.
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return hopErr(checker.CodeHopTime)
		}
		return hopErr(code)
	}
	open := h.Open
	if open == nil {
		open = OpenSystemd
	}
	sd, drop, err := openBounded(ctx, bound, open)
	if err != nil {
		dbg("open", err)
		return nil, nil, timeOr(checker.CodeHop)
	}
	ok := false
	unitNamed := false
	var unit string
	defer func() {
		if !ok {
			// What is left is ended by the cleanup, in this order: the unit
			// by its own name (the waiting unit with it), then the
			// connection.
			cleanup = func() {
				if unitNamed {
					stopHopUnit(sd, unit)
				}
				sd.Close()
				drop()
			}
		}
	}()
	// The manager: only while user@<uid>.service is already active; it is
	// looked up, never started.
	mgr, err := sd.State(ctx, "user@"+strconv.FormatUint(uint64(uid), 10)+".service")
	switch {
	case errors.Is(err, ErrNoUnit):
		return nil, nil, ErrNoManager
	case err != nil:
		dbg("manager", err)
		return nil, nil, timeOr(checker.CodeHop)
	case mgr.Active == "inactive" || mgr.Active == "failed":
		// Not running: not asked (never started for this), even with a start
		// queued.
		return nil, nil, ErrNoManager
	case mgr.Active != "active" || mgr.MainPID <= 1 || mgr.MainPID > maxPid:
		// A manager that lives but is reloading, starting, stopping or has no
		// usable main pid: it can be held in such a state by the member, so it
		// is "could not check", never "not asked".
		return nil, nil, hopErr(checker.CodeHop)
	}
	selinux, err := h.managerSELinuxContext(int(mgr.MainPID), uid)
	if err != nil {
		dbg("selinux", err)
		return nil, nil, hopErr(checker.CodeHop)
	}
	exe, err := h.exe()
	if err != nil {
		dbg("exe", err)
		return nil, nil, hopErr(checker.CodeHop)
	}
	mkName := h.Name
	if mkName == nil {
		mkName = func(p string) (string, error) {
			s, err := randHex(16)
			return p + s + ".service", err
		}
	}
	unit, err = mkName(hopPrefix)
	if err != nil {
		return nil, nil, hopErr(checker.CodeHop)
	}
	newID := h.WaitID
	if newID == nil {
		newID = func() (string, error) { return randHex(16) }
	}
	id, err := newID()
	if err != nil || !OKWaitID(id) {
		return nil, nil, hopErr(checker.CodeHop)
	}
	unitNamed = true // whatever happens from here, the unit by its own name goes
	err = sd.StartTransient(ctx, unit, hopUnitProps(uid, id, exe, selinux))
	if err != nil {
		dbg("start", err)
		return nil, nil, timeOr(checker.CodeHop)
	}
	// The bound of the wait counts from here, inside the hop's own.
	pollBound := h.PollBound
	if pollBound == 0 {
		pollBound = WaitStartBound
	}
	until := time.Now().Add(pollBound)
	if until.After(deadline) {
		until = deadline
	}
	pid, err := h.findWaiting(ctx, sd, unit, uid, id, until)
	if err != nil {
		return nil, nil, err
	}
	// The pid can show in cgroup.procs before the program is executed; wait
	// for it, within the same bound, so that what is read next is the
	// program's (§11.4 "C7h", point 1).
	h.waitProgram(ctx, pid, exe, until)
	p, pfd, err := h.confirm(pid, uid, id)
	if err != nil {
		return nil, nil, timeOr(checker.CodeHopPid)
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		// The confirmations ran past Start's own deadline: no result.
		pfd.Close()
		return nil, nil, hopErr(checker.CodeHopTime)
	}
	ok = true
	return &HopResult{Proc: p, Pidfd: pfd, h: h, sd: sd, drop: drop, uid: uid, id: id, unit: unit}, nil, nil
}

func (h *Hop) poll() time.Duration {
	if h.Poll > 0 {
		return h.Poll
	}
	return procsPoll
}

// procsPath is the waiting unit's cgroup.procs.
func (h *Hop) procsPath(uid uint32, id string) string {
	fs := h.CgroupFS
	if fs == "" {
		fs = "/sys/fs/cgroup"
	}
	return fs + waitCgroup(uid, id) + "/cgroup.procs"
}

// findWaiting polls the waiting unit's cgroup.procs until it holds a pid,
// until the bound, and ends early when the hop unit has ended. A missing or
// empty file is "not yet"; exactly one pid is judged at the first read that
// isn't empty (ParseCgroupProcs). None within the bound is "could not check"
// with CodeHopPidCount, as is more than one.
//
// One context, ended at the bound (or at Start's own deadline, if that is
// sooner), covers every step: the reads of the file and the lookup of the
// unit's state. It is looked at before each read and again when the read
// has returned, before a pid is taken: a read that comes back after the
// bound with a pid, or with an error, is a time error. One that comes back
// after the poll's own bound with nothing in it, with Start's deadline not
// reached, is "no pid" (CodeHopPidCount), as at the top of the loop: nothing
// showed within the bound, and a busy machine's slow read must not change
// which code that is.
func (h *Hop) findWaiting(ctx context.Context, sd Systemd, unit string, uid uint32, id string, until time.Time) (int, error) {
	read := h.ReadProcs
	if read == nil {
		read = readCgroupProcs
	}
	pctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	path := h.procsPath(uid, id)
	// pastStart: Start's own deadline is reached, whichever of the context's
	// timer and the clock read comes first.
	pastStart := func(now time.Time) bool {
		d, ok := ctx.Deadline()
		return ctx.Err() != nil || (ok && !now.Before(d))
	}
	nextLook := time.Now().Add(hopLook)
	for {
		now := time.Now()
		if pctx.Err() != nil || !now.Before(until) {
			// At the Start's own deadline it is a time error; only the
			// poll's own bound, ended with time left, is "no pid".
			if pastStart(now) {
				return 0, hopErr(checker.CodeHopTime)
			}
			return 0, hopErr(checker.CodeHopPidCount)
		}
		b, err := read(path)
		if now := time.Now(); pctx.Err() != nil || !now.Before(until) {
			// The read came back after the bound: empty, with Start's time
			// left, nothing showed within the bound; anything else is late.
			if err == nil && len(b) == 0 && !pastStart(now) {
				return 0, hopErr(checker.CodeHopPidCount)
			}
			return 0, hopErr(checker.CodeHopTime)
		}
		if err != nil {
			dbg("procs", err)
			return 0, hopErr(checker.CodeHop)
		}
		if len(b) > 0 {
			pid, res := ParseCgroupProcs(b)
			switch res {
			case ProcsOne:
				return pid, nil
			case ProcsMany:
				return 0, hopErr(checker.CodeHopPidCount)
			default:
				return 0, hopErr(checker.CodeHopPid)
			}
		}
		if !now.Before(nextLook) {
			nextLook = now.Add(hopLook)
			st, serr := sd.State(pctx, unit)
			if pctx.Err() != nil {
				// The lookup came back at the bound: Start's own deadline
				// is a time error, the poll's own bound ended with time
				// left is "no pid", as at the top of the loop.
				if pastStart(time.Now()) {
					return 0, hopErr(checker.CodeHopTime)
				}
				return 0, hopErr(checker.CodeHopPidCount)
			}
			if serr != nil || st.Ended() || (st.Active != "active" && st.Active != "activating" && !st.Pending()) {
				// The hop ended (or can't be read): no more waiting.
				return 0, hopErr(checker.CodeHop)
			}
		}
		wait := min(h.poll(), time.Until(until))
		select {
		case <-pctx.Done():
		case <-time.After(wait):
		}
	}
}

// waitProgram waits until the process's command line is the waiting
// program's (the checker's own program in the waiting mode), within the same
// bound; before that the process is the manager's fork, not yet executed. A
// process that never shows it, because the member replaced the program, is
// not refused here (the confirmations say nothing of the program: §11.4 "The
// hop as built"); what the member does after the check is read again after
// the question (chosen; not in the spec).
func (h *Hop) waitProgram(ctx context.Context, pid int, exe string, until time.Time) {
	want := append([]byte(exe), 0)
	for _, a := range HopWaitArgs {
		want = append(append(want, a...), 0)
	}
	for {
		// The command line is the member's to shape: at most one byte more
		// than the one wanted is read, and a longer one is not the wanted.
		b, err := h.read(fmt.Sprintf("%s/%d/cmdline", h.proc(), pid), len(want)+1)
		if err == nil && bytes.Equal(b, want) {
			return
		}
		if err != nil && errors.Is(err, os.ErrNotExist) {
			return // gone: the confirmation says so
		}
		if ctx.Err() != nil || !time.Now().Before(until) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(h.poll()):
		}
	}
}

// confirm turns the pid the hop named into a pidfd of a process that is the
// member's (all four uids) and sits in a cgroup under user@<uid>.service of
// the member's own slice: the pid's start time is read, the pidfd opened,
// the start time read again, then the status and the cgroup, and the pidfd
// must still refer to a live process. A process of another uid, another
// user's manager, the manager itself, another pass's waiting unit or a zombie
// is refused. (The caller reads the rest through the pidfd, before and after
// the question: Host.ReadHop.)
func (h *Hop) confirm(pid int, uid uint32, id string) (Proc, *os.File, error) {
	rd := func(name string) ([]byte, error) {
		return h.read(fmt.Sprintf("%s/%d/%s", h.proc(), pid, name), ProcBound(name))
	}
	stat, err := rd("stat")
	if err != nil {
		return Proc{}, nil, err
	}
	start := admincheck.StatStartTime(stat)
	if start == 0 {
		return Proc{}, nil, errors.New("unreadable stat")
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return Proc{}, nil, err
	}
	f := os.NewFile(uintptr(fd), "waiting unit")
	fail := func(err error) (Proc, *os.File, error) {
		f.Close()
		return Proc{}, nil, err
	}
	stat2, err := rd("stat")
	if err != nil || admincheck.StatStartTime(stat2) != start {
		return fail(errors.New("not the process meant"))
	}
	if s := admincheck.StatState(stat2); s == 0 || s == 'Z' || s == 'X' {
		return fail(errors.New("not running"))
	}
	st, err := rd("status")
	if err != nil || !admincheck.StatusUids(string(st), strconv.FormatUint(uint64(uid), 10)) {
		return fail(errors.New("not the member's"))
	}
	cg, err := rd("cgroup")
	if err != nil || cgroupPath(string(cg)) != waitCgroup(uid, id) {
		return fail(errors.New("not under the member's manager"))
	}
	// The last look: the pidfd is readable once the process has ended, which
	// signal 0 does not say of a zombie.
	if pidfdEnded(fd) {
		return fail(errors.New("the process has ended"))
	}
	return Proc{PID: pid, Start: start}, f, nil
}

// waitCgroup is where the member's manager places the waiting unit: a
// transient user service goes to app.slice (measured on Ubuntu 26.04,
// Fedora 45 and Debian 12; chosen, not in the spec: a manager that places
// it elsewhere makes the hop "could not check", never a wrong process).
func waitCgroup(uid uint32, id string) string {
	u := strconv.FormatUint(uint64(uid), 10)
	return "/user.slice/user-" + u + ".slice/user@" + u + ".service/app.slice/" + waitPrefix + id + ".service"
}

// pidfdEnded says the process the pidfd refers to has ended (it is readable
// then, a zombie included); a poll that fails says it has too.
func pidfdEnded(fd int) bool {
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(pfd, 0)
		if err == unix.EINTR {
			continue
		}
		return err != nil || n > 0
	}
}
