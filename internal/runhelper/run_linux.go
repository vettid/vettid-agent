//go:build linux

package runhelper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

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
	failWith := func(code string) {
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
			if err := cg.Close(); err != nil {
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
		afterEndedSent()
	}

	// The administrator check comes first, before anything is made.
	res := h.cfg.Admin(h.cfg.Svc.MemberUID)
	send(Message{Type: TypeAdmin, At: now().UTC().Format(time.RFC3339), Gen: h.genOf(res), Result: res.Result, Reasons: res.Reasons, Reported: res.Reported})
	if res.Result != AdminClear {
		// A result that is only about the service's own accounts is not the
		// member's (the connector tells them apart); anything else, a result
		// that could not be completed included, is member_is_admin (§7).
		if res.Result == AdminAdmin && !res.MemberAdmin() {
			failWith(CodeServiceAdmin)
		} else {
			failWith(CodeMemberIsAdmin)
		}
		end(false)
		return
	}
	if p, err := h.cfg.CorePattern(); err != nil || CheckCorePattern(p) != nil {
		failWith(CodeCoreHandler)
		end(false)
		return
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
	cwd := rd.Path("work")
	if rs.cwd != nil {
		cwd = *rs.cwd
	}
	stage = "open"
	final, writable, code, err := l.Open(ctx, cwd, rs.argv, rs.env, h.cfg.MemberHome, h.cfg.LaunchWait)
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
	approved, gone := awaitGo(ctx, rs.in, l.Done, final, h.cfg.GoWait)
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
	if err := l.Decide(true); err != nil {
		failWith(CodeRunFailed)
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
running:
	for {
		select {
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
