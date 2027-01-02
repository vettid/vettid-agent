//go:build linux

package busask

// The real Host's part for the member's service-manager subject
// (AGENT-LINUX-RUNTIME §11.4): the hop (hop_linux.go) and the readings of
// its process through the pidfd.

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// StartManagerHop makes the hop (Hop.Start) for the member, within bound.
func (h *SysHost) StartManagerHop(uid uint32, bound time.Duration) (*ManagerHop, error) {
	hop := Hop{Proc: h.Proc}
	if h.Hop != nil {
		hop = *h.Hop
	}
	hop.Bound = bound
	res, cleanup, err := hop.StartDeferred(context.Background(), uid)
	if err != nil {
		// What the failed start left is ended by the caller's Close, after
		// the pass's result is written.
		if cleanup != nil {
			return &ManagerHop{Close: cleanup}, err
		}
		return nil, err
	}
	return &ManagerHop{Proc: res.Proc, Pidfd: res.Pidfd, Cgroup: waitCgroup(uid, res.id), Close: res.Close}, nil
}

// ReadHop reads the process's stat (its start time), then its status, its
// cgroup and its stat again, all with the pidfd held, and last asks the pidfd
// whether the process has ended. A start time that differs between the two
// readings is the pid of another process: an error, not a reading.
func (h *SysHost) ReadHop(hop *ManagerHop, uid uint32) (HopFacts, error) {
	if hop == nil || hop.Pidfd == nil || hop.Proc.PID <= 0 {
		return HopFacts{}, errors.New("no process")
	}
	pid := hop.Proc.PID
	stat, err := h.readProc(pid, "stat")
	if err != nil {
		return HopFacts{}, err
	}
	start := admincheck.StatStartTime(stat)
	if start == 0 {
		return HopFacts{}, errors.New("unreadable stat")
	}
	st, err := h.readProc(pid, "status")
	if err != nil {
		return HopFacts{}, err
	}
	cg, err := h.readProc(pid, "cgroup")
	if err != nil {
		return HopFacts{}, err
	}
	stat2, err := h.readProc(pid, "stat")
	if err != nil {
		return HopFacts{}, err
	}
	if admincheck.StatStartTime(stat2) != start {
		return HopFacts{}, errors.New("not the process meant")
	}
	f := HopFacts{Start: start, Cgroup: cgroupPath(string(cg)), Session: cgroupSession(string(cg))}
	f.Uids = admincheck.StatusUids(string(st), strconv.FormatUint(uint64(uid), 10))
	f.NoNewPrivs, f.Known = admincheck.StatusNoNewPrivs(string(st))
	state := admincheck.StatState(stat2)
	f.Ended = state == 0 || state == 'Z' || state == 'X' || pidfdEnded(int(hop.Pidfd.Fd()))
	return f, nil
}

// ManagerState reads user@<uid>.service over the system bus, in a connection
// of its own that ends with the call; it starts nothing.
func (h *SysHost) ManagerState(ctx context.Context, uid uint32) (ManagerState, error) {
	open := OpenSystemd
	if h.Hop != nil && h.Hop.Open != nil {
		open = h.Hop.Open
	}
	sd, drop, err := openBounded(ctx, stopBound, open)
	if err != nil {
		return ManagerState{}, err
	}
	defer drop()
	defer sd.Close()
	st, err := sd.State(ctx, "user@"+strconv.FormatUint(uint64(uid), 10)+".service")
	switch {
	case errors.Is(err, ErrNoUnit):
		return ManagerState{}, nil
	case err != nil:
		return ManagerState{}, err
	}
	return ManagerState{Loaded: true, Active: st.Active, MainPID: st.MainPID}, nil
}
