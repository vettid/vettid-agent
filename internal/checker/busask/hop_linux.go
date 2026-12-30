//go:build linux

package busask

// The checker's half of the hop to the member's service manager
// (AGENT-LINUX-RUNTIME §11.4, "while the member's service manager runs, a
// transient unit of it"): a transient system service as the member, which
// runs this program in the hop mode (hopmode_linux.go) and says the pid of
// the waiting unit it asked the member's manager to start. The hop happens
// outside the checker's sandbox, since the checker's own unit can't reach
// the member's bus.
//
// Everything the hop says is the member's word. The uid is the caller's and
// nothing the hop or the bus says changes it; the reply is one short line
// read with a deadline; the pid it names leads to nothing here but a pidfd,
// after the process is found to be the member's, in a cgroup under
// user@<uid>.service. The policy question about the process, its further
// confirmations and the stored result are C7g2b's.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/checker"
)

// HopError is a hop that could not be made: Code is the checker's reason
// code, and nothing else (no text from the bus or the hop) is kept.
type HopError struct{ Code string }

func (e *HopError) Error() string { return e.Code }

func hopErr(code string) error { return &HopError{code} }

// hopDebug is set by tests to see the cause behind a code; never in production.
var hopDebug func(stage string, err error)

func dbg(stage string, err error) {
	if hopDebug != nil {
		hopDebug(stage, err)
	}
}

// HopCode is the reason code of an error from Start; "" for ErrNoManager,
// which is not "could not check" but "not asked".
func HopCode(err error) string {
	var h *HopError
	if errors.As(err, &h) {
		return h.Code
	}
	return ""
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
	// NewChan makes the reply channel.
	NewChan func() (replyChan, error)
	// Bound is HopBound.
	Bound time.Duration
	// Name makes the hop unit's name from its prefix.
	Name func(prefix string) (string, error)
	// WaitID makes the waiting unit's name's random part (32 lowercase hex
	// digits): the checker's choice, told to the hop.
	WaitID func() (string, error)
}

func (h *Hop) proc() string {
	if h.Proc == "" {
		return "/proc"
	}
	return h.Proc
}

// HopResult is a hop that succeeded: the process of the member's waiting
// unit, held through a pidfd, and what ends the units.
type HopResult struct {
	// Proc is the pid the hop named, with its start time, confirmed to be
	// the member's by Start.
	Proc Proc
	// Pidfd refers to that process; the caller owns it until Close.
	Pidfd *os.File

	h    *Hop
	sd   Systemd
	drop context.CancelFunc
	uid  uint32
	id   string
	unit string
	ch   replyChan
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
		if err != nil || st.Active == "inactive" || st.Active == "failed" {
			return
		}
		select {
		case <-gone.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Close ends both units: the hop unit by its name (which stops the waiting
// unit, and ends if the hop is stuck: TimeoutStopSec and SIGKILL), then the
// waiting process if it is still there, by the pidfd (the member's own
// process, which the pidfd keeps from being any other). It is safe to call
// twice. The checker's own death does the same without this: the hop sees
// the channel close.
func (r *HopResult) Close() {
	if r == nil || r.done {
		return
	}
	r.done = true
	stopHopUnit(r.sd, r.unit)
	if r.Pidfd != nil {
		pfd := []unix.PollFd{{Fd: int32(r.Pidfd.Fd()), Events: unix.POLLIN}}
		if n, _ := unix.Poll(pfd, int(killGrace/time.Millisecond)); n == 0 && r.h.inWaitingUnit(r.Proc, r.uid, r.id) {
			_ = unix.PidfdSendSignal(int(r.Pidfd.Fd()), unix.SIGKILL, nil, 0)
		}
		r.Pidfd.Close()
	}
	r.ch.Close()
	r.sd.Close()
	r.drop()
}

// hopUnitProps is the hop unit's properties (§11.4): the member's uid as
// User=, no PAMName (no session, no PAM stack), and none of ProtectHome=, a
// tmpfs over /run, PrivateUsers= or an address-family restriction without
// AF_UNIX, each of which would hide or block the member's bus. Its standard
// output is the reply channel; its input and error are none. It ends by
// itself after UnitRunMax, and is collected when it is inactive or failed.
func hopUnitProps(uid uint32, id, exe string, out *os.File, selinux string) []Prop {
	u := strconv.FormatUint(uint64(uid), 10)
	props := []Prop{
		strProp("Description", "VettID agent checker hop"),
		strProp("Type", "exec"),
		strProp("User", u),
		strProp("CollectMode", "inactive-or-failed"),
		usecProp("RuntimeMaxUSec", uint64(UnitRunMax/time.Microsecond)),
		usecProp("TimeoutStopUSec", uint64(stopBound/time.Microsecond)),
		strProp("StandardInput", "null"),
		Prop{"StandardOutputFileDescriptor", dbus.MakeVariant(dbus.UnixFD(out.Fd()))},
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
		return os.ReadFile(fmt.Sprintf("%s/%d/%s", h.proc(), pid, name))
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
	if err := unix.PidfdSendSignal(fd, 0, nil, 0); err != nil {
		return "", err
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
	// A program replaced since it started reads "<path> (deleted)".
	if !filepath.IsAbs(p) || strings.HasSuffix(p, " (deleted)") || strings.ContainsAny(p, "\x00\n") {
		return "", errors.New("the program's path is not usable")
	}
	return p, nil
}

// Start makes the hop for the member with this uid: the uid is the
// caller's alone. It returns ErrNoManager, without having started anything,
// when user@<uid>.service is not active, and otherwise either a result or a
// *HopError with its code. Every unit it started is ended on every error
// return.
func (h *Hop) Start(ctx context.Context, uid uint32) (*HopResult, error) {
	if uid == 0 {
		return nil, hopErr(checker.CodeHop)
	}
	bound := h.Bound
	if bound == 0 {
		bound = HopBound
	}
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	timeOr := func(code string) error {
		if ctx.Err() != nil {
			return hopErr(checker.CodeHopTime)
		}
		return hopErr(code)
	}
	open := h.Open
	if open == nil {
		open = OpenSystemd
	}
	sd, drop, err := openBounded(bound, open)
	if err != nil {
		dbg("open", err)
		return nil, timeOr(checker.CodeHop)
	}
	ok := false
	defer func() {
		if !ok {
			sd.Close()
			drop()
		}
	}()
	// The manager: only while user@<uid>.service is already active; it is
	// looked up, never started.
	mgr, err := sd.State(ctx, "user@"+strconv.FormatUint(uint64(uid), 10)+".service")
	switch {
	case errors.Is(err, ErrNoUnit):
		return nil, ErrNoManager
	case err != nil:
		dbg("manager", err)
		return nil, timeOr(checker.CodeHop)
	case mgr.Active != "active" || mgr.MainPID <= 1 || mgr.MainPID > maxPid:
		return nil, ErrNoManager
	}
	selinux, err := h.managerSELinuxContext(int(mgr.MainPID), uid)
	if err != nil {
		dbg("selinux", err)
		return nil, hopErr(checker.CodeHop)
	}
	exe, err := h.exe()
	if err != nil {
		dbg("exe", err)
		return nil, hopErr(checker.CodeHop)
	}
	newChan := h.NewChan
	if newChan == nil {
		newChan = newPipe
	}
	ch, err := newChan()
	if err != nil {
		dbg("channel", err)
		return nil, hopErr(checker.CodeHop)
	}
	mkName := h.Name
	if mkName == nil {
		mkName = func(p string) (string, error) {
			s, err := randHex(16)
			return p + s + ".service", err
		}
	}
	unit, err := mkName(hopPrefix)
	if err != nil {
		ch.Close()
		return nil, hopErr(checker.CodeHop)
	}
	newID := h.WaitID
	if newID == nil {
		newID = func() (string, error) { return randHex(16) }
	}
	id, err := newID()
	if err != nil || !OKWaitID(id) {
		ch.Close()
		return nil, hopErr(checker.CodeHop)
	}
	var res *HopResult
	defer func() {
		if !ok {
			// Whatever happened, the unit by its own name goes, and the
			// waiting unit with it (the hop stops it; the limits end it
			// otherwise).
			stopHopUnit(sd, unit)
			ch.Close()
		}
	}()
	err = sd.StartTransient(ctx, unit, hopUnitProps(uid, id, exe, ch.Peer(), selinux))
	runtime.KeepAlive(ch)
	ch.ClosePeer()
	if err != nil {
		dbg("start", err)
		return nil, timeOr(checker.CodeHop)
	}
	pid, err := h.readReply(ctx, sd, ch, unit)
	if err != nil {
		return nil, err
	}
	p, pfd, err := h.confirm(pid, uid, id)
	if err != nil {
		return nil, hopErr(checker.CodeHopPid)
	}
	ok = true
	res = &HopResult{Proc: p, Pidfd: pfd, h: h, sd: sd, drop: drop, uid: uid, id: id, unit: unit, ch: ch}
	return res, nil
}

// readReply reads the hop's one line within ctx, and between reads looks at
// the hop unit: one that ended, or is not running, ends the wait. Nothing is
// read past MaxHopReply+1 bytes.
func (h *Hop) readReply(ctx context.Context, sd Systemd, ch replyChan, unit string) (int, error) {
	var buf []byte
	tmp := make([]byte, MaxHopReply+1)
	for {
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			if i != len(buf)-1 {
				return 0, hopErr(checker.CodeHopReply) // bytes after the line
			}
			break
		}
		if len(buf) > MaxHopReply {
			return 0, hopErr(checker.CodeHopReply)
		}
		if ctx.Err() != nil {
			return 0, hopErr(checker.CodeHopTime)
		}
		dl := time.Now().Add(replyPoll)
		if d, ok := ctx.Deadline(); ok && d.Before(dl) {
			dl = d
		}
		_ = ch.SetReadDeadline(dl)
		n, err := ch.Read(tmp[:MaxHopReply+1-len(buf)])
		buf = append(buf, tmp[:n]...)
		if n > 0 {
			continue
		}
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, hopErr(checker.CodeHop)
		}
		// Nothing came: the hop unit must still be starting or running.
		st, serr := sd.State(ctx, unit)
		if ctx.Err() == nil && (serr != nil || st.Active != "active" && st.Active != "activating") {
			// The hop unit ended (or can't be read): one more read, for a
			// line written just before, and then no more waiting.
			_ = ch.SetReadDeadline(time.Now())
			n, _ := ch.Read(tmp[:MaxHopReply+1-len(buf)])
			buf = append(buf, tmp[:n]...)
			if bytes.IndexByte(buf, '\n') < 0 {
				return 0, hopErr(checker.CodeHop)
			}
		}
	}
	pid, err := ParseHopReply(buf)
	if err != nil {
		return 0, hopErr(checker.CodeHopReply)
	}
	return pid, nil
}

// confirm turns the pid the hop named into a pidfd of a process that is the
// member's (all four uids) and sits in a cgroup under user@<uid>.service of
// the member's own slice: the pid's start time is read, the pidfd opened,
// the start time read again, then the status and the cgroup, and the pidfd
// must still refer to a live process. A process of another uid, another
// user's manager, the manager itself, another pass's waiting unit or a zombie
// is refused. (The further
// confirmations are C7g2b's.)
func (h *Hop) confirm(pid int, uid uint32, id string) (Proc, *os.File, error) {
	rd := func(name string) ([]byte, error) {
		return os.ReadFile(fmt.Sprintf("%s/%d/%s", h.proc(), pid, name))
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
	if err := unix.PidfdSendSignal(fd, 0, nil, 0); err != nil {
		return fail(err)
	}
	return Proc{PID: pid, Start: start}, f, nil
}

// waitCgroup is where the member's manager places the waiting unit: a
// transient user service goes to app.slice (measured on Ubuntu 26.04,
// Fedora 45 and Debian 12).
func waitCgroup(uid uint32, id string) string {
	u := strconv.FormatUint(uint64(uid), 10)
	return "/user.slice/user-" + u + ".slice/user@" + u + ".service/app.slice/" + waitPrefix + id + ".service"
}

// inWaitingUnit says the process is still the one named, the member's (all
// four uids), and sits in this pass's own waiting unit's cgroup: only that
// process is killed by the pidfd, never another process of the member's the
// hop may have named, nor another pass's waiting unit.
func (h *Hop) inWaitingUnit(p Proc, uid uint32, id string) bool {
	rd := func(name string) ([]byte, error) {
		return os.ReadFile(fmt.Sprintf("%s/%d/%s", h.proc(), p.PID, name))
	}
	b, err := rd("stat")
	if err != nil || admincheck.StatStartTime(b) != p.Start {
		return false
	}
	st, err := rd("status")
	if err != nil || !admincheck.StatusUids(string(st), strconv.FormatUint(uint64(uid), 10)) {
		return false
	}
	cg, err := rd("cgroup")
	return err == nil && OKWaitID(id) && cgroupPath(string(cg)) == waitCgroup(uid, id)
}
