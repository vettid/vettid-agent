//go:build linux

package runhelper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// testGate is a test seam: just before the last check, after the connector's
// go.
var testGate = func() {}

// beforeRunning is a test seam: called just before the loop that waits for
// the run's end.
var beforeRunning = func() {}

// runOne is one run, from its `start` to its `ended`.
func (h *Helper) runOne(ctx context.Context, conn *Conn, rs *runState) {
	slot := rs.slot
	idx := slot - 1
	defer closeAll(rs.files)
	send := func(m Message) {
		m.Run = rs.run
		_ = conn.Send(m)
	}
	// stage is a fixed word for the log: where the run failed, never why in
	// the error's own words (which can name a path).
	stage := ""
	// registered: the run is counted among those that something showing
	// through ends at once (§8); from then on whatever fails, fails with
	// hidden_path if that is why.
	registered := false
	failWith := func(code string) {
		if registered && h.hiddenCode() != "" {
			code = CodeHiddenPath
		}
		if stage != "" {
			h.cfg.Log.Warn("a run failed", "code", code+":"+stage)
		}
		send(Message{Type: TypeError, Code: CodeWord(code)})
	}

	var (
		rd   *RunDir
		cg   *RunCgroup
		l    *Launched
		made bool // anything the cleanup must look at was made
	)
	// The end: whatever the way, the cgroup is killed and removed, the
	// folder removed, the slot cleaned, and then `ended` is sent.
	end := func(collect bool) {
		var (
			reasons []string
			leftCg  *RunCgroup
			leftDir *RunDir
		)
		if l != nil {
			l.Close()
		}
		if cg != nil {
			if h.unkillable.Load() && h.hiddenCode() != "" {
				// Not closed: its kill failed, and closing waits for it.
				leftCg = cg
				reasons = append(reasons, ReasonCgroup)
			} else if err := cg.Close(); err != nil {
				leftCg = cg
				reasons = append(reasons, ReasonCgroup)
			}
		}
		// Every process of the runner is ended before the outputs are read
		// and the run's folder is removed: one that is still there could
		// write behind the removal.
		collectOutputs := func() {
			if collect && ctx.Err() == nil {
				// No outputs in this part (inputs and outputs come later):
				// an empty list, and the connector's `collected`.
				send(Message{Type: TypeOutputs})
				timeout := time.After(h.cfg.CollectWait)
			collected:
				for {
					select {
					case m := <-rs.in:
						if m.Type == TypeCollected {
							break collected
						}
					case <-ctx.Done():
						break collected
					case <-timeout:
						break collected
					}
				}
			}
		}
		var more []string
		more, leftDir = endRunDir(h.cfg.Cleaners[idx], rd, made, collectOutputs)
		for _, r := range more {
			if !contains(reasons, r) {
				reasons = append(reasons, r)
			}
		}
		if made {
			for _, r := range h.cfg.Cleaners[idx].Run() {
				if !contains(reasons, r) {
					reasons = append(reasons, r)
				}
			}
		}
		h.mu.Lock()
		s := &h.slots[idx]
		s.reasons, s.cg, s.dir = reasons, leftCg, leftDir
		s.busy = false
		h.mu.Unlock()
		if rs.retire != nil {
			rs.retire()
		}
		clean := len(reasons) == 0
		m := Message{Type: TypeEnded, Clean: &clean}
		if !clean {
			m.Reason = strings.Join(reasons, ",")
			h.cfg.Log.Warn(fmt.Sprintf("slot %d is out of use", slot), "code", m.Reason)
		}
		send(m)
		h.answered()
		afterEndedSent()
	}

	// The administrator check comes first, before anything is made, with
	// the hidden-path check in it (§8).
	res := h.admin(false)
	h.logNotChecked(res)
	send(adminMessage("", res))
	if res.Result != AdminClear {
		// A result that is only about the service's own accounts is not the
		// member's (the connector tells them apart); anything else, a result
		// that could not be completed included, is member_is_admin (§7).
		failWith(refusalCode(res))
		end(false)
		return
	}
	if p, err := h.cfg.CorePattern(); err != nil || CheckCorePattern(p) != nil {
		failWith(CodeCoreHandler)
		end(false)
		return
	}

	// From here the run is one something showing through ends at once: its
	// cgroup is frozen and killed with no grace period, it gets an error
	// hidden_path, and it is ended as any run is (§8). A run that finds it
	// already showed through is refused the same way.
	if !h.enter() {
		registered = true
		failWith(CodeHiddenPath)
		end(false)
		return
	}
	defer h.live.Done()
	registered = true
	rctx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	var hcg atomic.Pointer[RunCgroup]
	runDone := make(chan struct{})
	defer close(runDone)
	go func() {
		select {
		case <-h.hidCh:
			c := hcg.Load()
			failed := c != nil && h.killFailed(c)
			cancelRun()
			if c != nil && !failed {
				h.verifyEnded(c)
			}
		case <-runDone:
		}
	}()
	// stopped says that this run is to end because something showed through,
	// and ends its cgroup if it has one: the watcher above may have looked
	// before the cgroup was made.
	stopped := func() bool {
		if h.hiddenCode() == "" {
			return false
		}
		if cg != nil {
			h.endAtOnce(cg)
		}
		return true
	}
	made = true
	uid, gid := h.cfg.Svc.RunnerUIDs[idx], h.cfg.RunnerGIDs[idx]
	var err error
	stage = "folder"
	rd, err = MakeRunDir(h.cfg.Root, slot, rs.run, uid, gid)
	if err != nil {
		code := CodeRunFailed
		if errors.Is(err, unix.EEXIST) && rd == nil {
			code = CodeBadRun
		}
		// A folder that was there is not this run's to remove (rd is nil);
		// one this run made and could not remove is kept for the end,
		// which tries again and keeps the slot out of use if it can't.
		if code == CodeBadRun {
			made = false
		}
		failWith(code)
		end(false)
		return
	}
	if m := rs.files; len(m) > 4 {
		stage = "secret"
		if err := rd.WriteSecret(m[4]); err != nil {
			failWith(CodeRunFailed)
			end(false)
			return
		}
	}
	stage = "cgroup"
	cg, err = h.cfg.Cg.NewRun(slot)
	if err != nil {
		failWith(CodeRunFailed)
		end(false)
		return
	}
	hcg.Store(cg)
	if stopped() {
		failWith(CodeHiddenPath)
		end(false)
		return
	}
	stage = "launcher"
	l, err = StartLauncher(LaunchSpec{
		Path: h.cfg.LauncherPath, UID: uid, GID: gid, CgroupFD: cg.FD(),
		Program: rs.files[0], Streams: [3]*os.File{rs.files[1], rs.files[2], rs.files[3]},
	})
	if err != nil {
		failWith(CodeRunFailed)
		end(false)
		return
	}
	// The program's descriptor and the streams are the launcher's now.
	closeAll(rs.files)
	rs.files = nil
	stage = "placement"
	if err := cg.ConfirmPlaced(h.cfg.CgroupRoot, l.Cmd.Process.Pid); err != nil {
		failWith(CodeRunFailed)
		end(false)
		return
	}
	if stopped() {
		failWith(CodeHiddenPath)
		end(false)
		return
	}
	cwd := rd.Path("work")
	if rs.cwd != nil {
		cwd = *rs.cwd
	}
	stage = "open"
	final, writable, code, err := l.Open(rctx, cwd, rs.argv, rs.env, h.cfg.MemberHome, h.cfg.LaunchWait)
	switch {
	case err != nil:
		failWith(CodeRunFailed)
		end(false)
		return
	case code != "":
		switch code {
		case lErrOpen, lErrSearch:
			failWith(CodeCwdNotAllowed)
		default:
			failWith(CodeRunFailed)
		}
		_ = l.Decide(false)
		end(false)
		return
	}
	send(Message{Type: TypeCwd, Final: final, Writable: writable})

	// The connector's decision.
	approved, gone := awaitGo(rctx, rs.in, l.Done, final, h.cfg.GoWait)
	if stopped() {
		failWith(CodeHiddenPath)
		_ = l.Decide(false)
		end(false)
		return
	}
	if gone {
		failWith(CodeRunFailed)
		end(false)
		return
	}
	if !approved {
		_ = l.Decide(false)
		end(false)
		return
	}
	// One more check right before the program starts: between the first and
	// this one come the launcher's start, its opening of the folder and the
	// wait for the connector's go, up to a minute and a half, which only the
	// watches would cover (AGENT-LINUX-CHECKER §8; chosen; not in the spec).
	testGate()
	if res, refuse, latched := h.lastCheck(); refuse {
		if latched {
			// Frozen and killed as any run is when something shows through,
			// whether or not the helper's own flag is set yet.
			h.endAtOnce(cg)
			failWith(CodeHiddenPath)
		} else {
			h.logNotChecked(res)
			send(adminMessage("", res))
			failWith(refusalCode(res))
		}
		_ = l.Decide(false)
		end(false)
		return
	}
	if err := l.Decide(true); err != nil {
		failWith(CodeRunFailed)
		end(false)
		return
	}
	if stopped() {
		failWith(CodeHiddenPath)
		end(false)
		return
	}
	send(Message{Type: TypeStarted})

	var kill *time.Timer
	defer func() {
		if kill != nil {
			kill.Stop()
		}
	}()
	waited := false
	stage = "running"
	hidCh := h.hidCh
	ended := false // ended at once because something showed through
	beforeRunning()
running:
	for {
		select {
		case <-hidCh:
			// Frozen, then killed, with no grace period (§8); the error
			// goes to the run before it is cleaned and `ended`.
			hidCh = nil
			ended = true
			_ = h.killFailed(cg)
			failWith(CodeHiddenPath)
			// Not waited for the program's own end, which a kill that failed
			// would never bring: the end below checks the cgroup.
			break running

		case <-l.Done:
			waited = true
			break running
		case m := <-rs.in:
			if m.Type == TypeTerminate && kill == nil {
				_ = cg.Terminate()
				kill = time.AfterFunc(termWait, func() { _ = cg.Kill() })
			}
		case <-ctx.Done():
			_ = cg.Kill()
			select {
			case <-l.Done:
				waited = true
			case <-time.After(emptyWait):
			}
			break running
		}
	}
	// The select above takes either of two ready cases at random: a run that
	// ended by itself at the moment something showed through is told as the
	// others are.
	if !ended && stopped() {
		ended = true
		failWith(CodeHiddenPath)
	}
	if ended {
		// The run was ended at once: no outputs are collected.
		// A run that could not be killed is not waited for, nor is its cgroup:
		// the cleanup below ends what it can, and the helper exits with an
		// error for the unit's stop to end the rest.
		if !waited && !h.unkillable.Load() {
			select {
			case <-l.Done:
				waited = true
			case <-time.After(emptyWait):
			}
		}
		if !h.unkillable.Load() {
			h.verifyEnded(cg)
		}
		send(Message{Type: TypeExited, Signal: "KILL"})
		if kill != nil {
			kill.Stop()
		}
		end(false)
		return
	}
	if waited && l.LaunchFailed() {
		// The launcher failed after the go: no program ran, so there is no
		// exit to report (its status is the launcher's own).
		stage = "exec"
		failWith(CodeRunFailed)
		end(false)
		return
	}
	x := Message{Type: TypeExited}
	switch {
	case !waited:
		// Not waited for (the exit status is not settled): killed.
		x.Signal = "KILL"
	case l.Signal != "":
		x.Signal = l.Signal
	default:
		x.Code = CodeNumber(l.ExitCode)
	}
	send(x)
	// The terminate timer ends here, before the cgroup does: a kill that
	// fires later must find nothing to reach.
	if kill != nil {
		kill.Stop()
	}
	end(true)
}

// awaitGo waits for the connector's `go` for the folder named, or its
// refusal or terminate, for at most wait counted from now: a message that
// is not the decision does not start the wait again. gone says that the
// launcher ended first.
func awaitGo(ctx context.Context, in <-chan Message, launcherDone <-chan struct{}, final string, wait time.Duration) (approved, gone bool) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case m := <-in:
			switch m.Type {
			case TypeGo:
				return m.Final == final, false
			case TypeRefuse, TypeTerminate:
				return false, false
			}
		case <-ctx.Done():
			return false, false
		case <-timer.C:
			return false, false
		case <-launcherDone:
			return false, true
		}
	}
}

// endRunDir ends every process of the runner, then calls between (the
// outputs are read), then removes the run's folder. It returns the reasons
// the slot can't be used (a process left, the folder not removed) and the
// folder if it is still there, to be tried again.
func endRunDir(c *Cleaner, rd *RunDir, made bool, between func()) (reasons []string, left *RunDir) {
	if made {
		reasons = append(reasons, c.endProcesses()...)
	}
	between()
	if rd != nil {
		if err := rd.Remove(); err != nil {
			left = rd
			reasons = append(reasons, ReasonRunDir)
		}
	}
	return reasons, left
}

// killFailed ends a run's cgroup at once and says whether even that failed
// (cgroup.kill and the kill by pidfd both): the helper is then to exit with an
// error, and the run's end skips every wait for what can't come.
func (h *Helper) killFailed(cg *RunCgroup) bool {
	err := cg.FreezeKill()
	if err == nil || errors.Is(err, os.ErrClosed) {
		// A cgroup the run's end has closed has nothing left.
		return false
	}
	// Close removes the folder before it marks the cgroup closed, so a kill
	// in between finds the files gone. Only cgroup.events saying that the
	// held cgroup is gone lifts the mark; a failed kill alone never does.
	gone, gerr := cg.gone()
	if gone {
		return false
	}
	result := ResultKillFailed
	if gerr != nil {
		result = endResult(gerr)
	}
	h.cfg.Log.Warn(MsgRunNotKilled, "code", CodeHiddenPath, "result", result)
	h.unkillable.Store(true)
	return true
}

// endAtOnce is killFailed and, when the kill worked, the check that the
// cgroup is empty.
func (h *Helper) endAtOnce(cg *RunCgroup) {
	if !h.killFailed(cg) {
		h.verifyEnded(cg)
	}
}

// verifyEnded checks that a run that something showing through ended has no
// process left, within the cgroup's own wait. A run that can't be shown to
// have ended (its kill failed in both ways) makes the helper exit with an
// error when its connection is done, and the unit's stop then ends what is
// left. A cgroup that is gone or closed has nothing left.
func (h *Helper) verifyEnded(cg *RunCgroup) {
	err := cg.Empty()
	if err == nil || errors.Is(err, os.ErrClosed) || errors.Is(err, os.ErrNotExist) {
		return
	}
	h.cfg.Log.Warn(MsgRunNotEnded, "code", CodeHiddenPath, "result", endResult(err))
	h.unkillable.Store(true)
}

// endResult is the log's fixed word for why a run's end could not be
// shown: never the error's text, which can name a path.
func endResult(err error) string {
	switch {
	case errors.Is(err, errStillPopulated):
		return ResultPopulated
	case errors.Is(err, errEventsOpen):
		return ResultEventsOpenFailed
	case errors.Is(err, errEventsRead):
		return ResultEventsReadFailed
	case errors.Is(err, errNoPopulatedLine):
		return ResultNoPopulatedLine
	}
	return ResultOther
}
