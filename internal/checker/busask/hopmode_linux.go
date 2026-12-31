//go:build linux

package busask

// The hop's own program (AGENT-LINUX-RUNTIME §11.4): `vettid-agent checker
// --hop-uid <uid>`, started by the checker as a transient system service
// with User=<member>, so it runs as the member, in no session. It connects
// to /run/user/<uid>/bus, asks the member's manager to start the waiting
// program as an ordinary transient user service (no NoNewPrivileges), waits
// for it to run, says its pid on its standard output, and then waits for
// the checker to go: when the channel has no reader any more, or on SIGTERM,
// it stops the waiting unit and ends. It runs as the member, so what it does
// and says is the member's word; the checker trusts none of it for the uid.

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The hop's exit codes. They tell the test and the journal nothing the
// checker reads; the checker judges the reply and the unit's state alone.
const (
	hopOK       = 0
	hopNoUID    = 2 // the uid it was told is not its own
	hopNoBus    = 3
	hopNoStart  = 4
	hopNotReady = 5
	hopNoReply  = 6
	hopNoDump   = 7 // the process could not be made not dumpable
)

// HopWaitArgs is the waiting program's arguments in the unit mode (no
// NoNewPrivs of its own: an ordinary user service); the flag is not
// documented. The hop unit's are HopArgs(uid).
var HopWaitArgs = []string{"checker", "--hop-wait"}

// HopArgs is the hop program's arguments for a member's uid and the id of
// the waiting unit's name, which the checker chose.
func HopArgs(uid uint32, id string) []string {
	return []string{"checker", "--hop-uid", strconv.FormatUint(uint64(uid), 10), "--hop-id", id}
}

// OKWaitID says an id is exactly 32 lowercase hex digits: 128 random bits,
// what follows "vettid-checker-wait-" in the waiting unit's name.
func OKWaitID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range []byte(id) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// WaitUnit is the waiting program in the unit mode: it sleeps until it is
// stopped or WaitBound passes. It sets nothing, reads nothing and writes
// nothing.
func WaitUnit() int {
	time.Sleep(WaitBound)
	return 0
}

// HopRun is the hop's body; the fields are the seams of the tests.
type HopRun struct {
	// Out is the reply channel (the standard output).
	Out *os.File
	// Open connects to the member's own manager.
	Open func(ctx context.Context, uid uint32) (Systemd, error)
	// Exe is the program the waiting unit runs; by default this one.
	Exe string
	// UID is the process's own uid; by default os.Getuid.
	UID func() int
	// ID is the waiting unit's name's random part, chosen by the checker (a
	// hop that picked its own would be the member's choice).
	ID string
	// Undumpable makes the process not dumpable; by default PR_SET_DUMPABLE=0
	// (a seam of the tests).
	Undumpable func() error
	// StartBound is how long the member's manager has to run the waiting
	// unit: WaitStartBound.
	StartBound time.Duration
}

// waitUnitProps is the waiting unit's properties: an ordinary transient
// user service of the member's manager, started with Type=exec so that it
// is active only once the program has been executed, with no input or
// output, and no NoNewPrivileges (nothing here sets it: a user service of
// the member runs without; §11.4). It ends by itself after UnitRunMax and
// is collected when it is inactive or failed.
func waitUnitProps(exe string) []Prop {
	return []Prop{
		strProp("Description", "VettID agent checker waiting program"),
		strProp("Type", "exec"),
		strProp("CollectMode", "inactive-or-failed"),
		usecProp("RuntimeMaxUSec", uint64(UnitRunMax/time.Microsecond)),
		usecProp("TimeoutStartUSec", uint64(WaitStartBound/time.Microsecond)),
		strProp("StandardInput", "null"),
		strProp("StandardOutput", "null"),
		strProp("StandardError", "null"),
		execProp(exe, append([]string{exe}, HopWaitArgs...)...),
	}
}

// HopMain is `checker --hop-uid <uid> --hop-id <id>`: the hop with the real seams.
// Its first act is to make the process not dumpable: another process of the
// member's (the same uid) can then not attach to it with ptrace or read its
// memory while it holds the member's bus connection (chosen; not in the spec).
func HopMain(uid uint32, id string, out *os.File) int {
	return (&HopRun{Out: out, ID: id}).Run(uid)
}

// makeUndumpable is PR_SET_DUMPABLE=0.
func makeUndumpable() error { return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }

// Run is the hop; it returns the exit code.
func (r *HopRun) Run(told uint32) int {
	// The first act: not dumpable (see HopMain). A call that fails ends the hop
	// at once with hopNoDump, before any bus is opened; the checker then sees
	// a hop that said nothing, "could not check".
	dump := r.Undumpable
	if dump == nil {
		dump = makeUndumpable
	}
	if err := dump(); err != nil {
		return hopNoDump
	}
	own := os.Getuid
	if r.UID != nil {
		own = r.UID
	}
	// It refuses to act for any uid but its own (the checker never trusts
	// the hop for this, and the bus path is made from the uid alone).
	if told == 0 || uint32(own()) != told || uint32(os.Geteuid()) != told || !OKWaitID(r.ID) {
		return hopNoUID
	}
	// A checker that is gone before the hop writes must give EPIPE, not a
	// SIGPIPE that ends the hop before it stops the waiting unit.
	signal.Ignore(syscall.SIGPIPE)
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(sigs)
	// The whole hop is bounded by the unit's RuntimeMaxSec; this bounds the
	// bus's opening and the waiting unit's start (chosen; not in the spec).
	ctx, cancel := context.WithTimeout(context.Background(), HopBound)
	defer cancel()
	// A stop ends the calls that wait on the manager at once (a manager that
	// hangs answers nobody), and ends the hold.
	stopped := make(chan struct{})
	over := make(chan struct{})
	defer close(over)
	go func() {
		select {
		case <-sigs:
			close(stopped)
			cancel()
		case <-over:
		}
	}()
	open := r.Open
	if open == nil {
		open = OpenUserSystemd
	}
	sd, drop, err := openBounded(ctx, HopBound, func(c context.Context) (Systemd, error) { return open(c, told) })
	if err != nil {
		return hopNoBus
	}
	defer drop()
	defer sd.Close()
	unit := waitPrefix + r.ID + ".service"
	exe := r.Exe
	if exe == "" {
		if exe, err = os.Executable(); err != nil {
			return hopNoStart
		}
	}
	started := false
	// Whatever happens next, the waiting unit is stopped by name.
	defer func() {
		if started {
			stop, c := context.WithTimeout(context.Background(), stopBound)
			defer c()
			_ = sd.Stop(stop, unit)
		}
	}()
	started = true // the call may have taken effect, even if it errors
	// A manager that has only just started has not taken its name on the
	// member's bus yet: the call is repeated while the bus says so, within
	// the time for the waiting unit's start.
	startBy := time.Now().Add(r.startBound())
	for {
		err = sd.StartTransient(ctx, unit, waitUnitProps(exe))
		if err == nil {
			break
		}
		if !(errors.Is(err, ErrNoOwner) || isNoService(err)) || time.Now().After(startBy) {
			return hopNoStart
		}
		select {
		case <-ctx.Done():
			return hopNoStart
		case <-time.After(50 * time.Millisecond):
		}
	}
	pid, ok := r.waitRunning(ctx, sd, unit)
	if !ok {
		return hopNotReady
	}
	if n, err := r.Out.Write(HopReplyLine(pid)); err != nil || n != len(HopReplyLine(pid)) {
		return hopNoReply
	}
	// Wait for the checker to go (the channel has no reader: POLLERR), for a
	// stop, or for the waiting unit to end.
	r.hold(stopped, sd, unit)
	return hopOK
}

func (r *HopRun) startBound() time.Duration {
	if r.StartBound == 0 {
		return WaitStartBound
	}
	return r.StartBound
}

// waitRunning polls the waiting unit until it is active and running with a
// pid, within WaitStartBound (chosen; not in the spec). A unit that failed,
// ended or is not there is a failure at once.
func (r *HopRun) waitRunning(ctx context.Context, sd Systemd, unit string) (int, bool) {
	ctx, cancel := context.WithTimeout(ctx, r.startBound())
	defer cancel()
	for {
		st, err := sd.State(ctx, unit)
		if err != nil {
			return 0, false
		}
		switch {
		case st.Active == "active":
			if st.Sub == "running" && st.MainPID > 1 && st.MainPID <= maxPid {
				return int(st.MainPID), true
			}
		case st.Active == "activating", st.Pending():
			// Still starting, or its start queued behind the manager's other
			// jobs: wait, within the bound.
		default:
			return 0, false
		}
		select {
		case <-ctx.Done():
			return 0, false
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// hold returns when the checker has gone (no reader on the channel), when a
// stop signal comes, or when the waiting unit is no longer there.
func (r *HopRun) hold(stopped chan struct{}, sd Systemd, unit string) {
	last := time.Now()
	for {
		select {
		case <-stopped:
			return
		default:
		}
		pfd := []unix.PollFd{{Fd: int32(r.Out.Fd()), Events: 0}}
		n, err := unix.Poll(pfd, 100)
		if err == nil && n > 0 && pfd[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return
		}
		if time.Since(last) >= time.Second {
			last = time.Now()
			ctx, c := context.WithTimeout(context.Background(), stopBound)
			st, err := sd.State(ctx, unit)
			c()
			if err != nil || (st.Active != "active" && st.Active != "activating" && !st.Pending()) {
				return
			}
		}
	}
}
