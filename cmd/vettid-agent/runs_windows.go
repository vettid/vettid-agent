//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// answerKept is how long the service is held after a run's end for its
// answer (AGENT-SEPARATE-ACCOUNT §5: no idle stop while a run is in
// flight or its answer is kept). Only the hold is built here: keeping the
// answer itself, under its request, and giving it out comes with the tool
// that asks for runs (A3.8b). A variable only so the runtest build can
// shorten it.
var answerKept = 10 * time.Minute

// launcherPath is the launcher's path: vettid-agent-launcher.exe beside
// this program, in its administrator-only folder, which is also the
// launcher's current directory (chosen; not in the spec). A variable so a
// test can name another.
var launcherPath = func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exe), "vettid-agent-launcher.exe"), nil
}

// maxRunOutput bounds the output a run's outcome keeps (chosen); what
// comes after it is read and dropped, so the program never blocks on a
// full pipe.
const maxRunOutput = 1 << 20

// readerWait bounds the wait for the output's reader after Done: past it
// the output pipe is closed under the reader (chosen).
const readerWait = 5 * time.Second

// waitStep is how often a run's wait looks at the service's stop and its
// time limit (chosen).
const waitStep = 200 * time.Millisecond

// holder is what holds the service up (the host's Hold and Release).
type holder interface {
	Hold()
	Release()
}

// runOutcome is what a run came to, each part kept apart.
type runOutcome struct {
	// Slot is the slot the run used; 0 if none was taken.
	Slot int
	// Started says the program was resumed: Start returned a run, or
	// refused after the resume (runstart.Error.Started).
	Started bool
	// Exited and Exit: the program exited by itself, with that code.
	Exited bool
	Exit   uint32
	// TimedOut: its time limit passed and the job was ended. Stopped: the
	// service stopped and the job was ended. WaitErr: the wait failed.
	TimedOut bool
	Stopped  bool
	WaitErr  error
	// BecameLink, Tag and LinkErr are Done's read of the held working
	// folder after the job ended (runstart.EndResult): a folder that
	// became a link means the run's results need the folder warning.
	BecameLink bool
	Tag        uint32
	LinkErr    error
	// Output is the program's standard output and error, at most
	// maxRunOutput; Truncated says more was dropped.
	Output    []byte
	Truncated bool
	// Err is why the run did not start, or why its end is not confirmed
	// (the slot then stays out of use until Tidy confirms it).
	Err error
}

// startRun runs program (an absolute path) with args in a free slot, as
// that slot's runner (AGENT-PLAN A3.10c): Take, runstart.Start with the
// slot's stored password of the generation checked at the service's
// start, Started, the wait (until the program exits, timeout passes, ctx
// ends or the service stops), then Done, which ends the job and removes
// the run's folders. The service is held from the Take until answerKept
// after Done (h).
//
// The run's logon is bracketed by the slot's attempt mark, as the check
// at the start is (runslots.Passwords.Begin, End): a lasting refusal of
// the password marks it refused and makes the slot unusable after Done;
// one for now (the account's own state) makes it unusable until the next
// start. A pair stored since the start is not used before the next start.
// A batch file is refused here: its command line is A3.8b's.
func (ss *serviceSlots) startRun(ctx context.Context, h holder, program string, args []string, timeout time.Duration) runOutcome {
	lease, spec, gen, o, ok := ss.prepareRun(h, program, args)
	if !ok {
		return o
	}
	defer ss.runs.Done()
	defer time.AfterFunc(answerKept, h.Release)
	slot := lease.Slot()

	r, err := runstart.Start(spec)
	clear(spec.Password) // runstart cleared it at the logon; again here for an earlier refusal
	var re *runstart.Error
	unusable := ss.logonOutcome(gen, slot, spec.RunnerName, err)
	if err != nil {
		o.Started = errors.As(err, &re) && re.Started
		_, derr := lease.Done(nil, err)
		o.Err = errors.Join(err, derr)
		ss.afterRun(slot, unusable)
		return o
	}
	defer r.Output.Close()
	o.Started = true
	if err := lease.Started(r); err != nil {
		ss.log.Warn("a run's start could not be marked", "slot", slot, "err", err)
	}
	type read struct {
		b         []byte
		truncated bool
	}
	done := make(chan read, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, io.LimitReader(r.Output, maxRunOutput))
		n, _ := io.Copy(io.Discard, r.Output)
		done <- read{buf.Bytes(), n > 0}
	}()
	deadline := time.Now().Add(timeout)
wait:
	for {
		exit, werr := r.Wait(waitStep)
		switch {
		case werr == nil:
			o.Exited, o.Exit = true, exit
			break wait
		case !errors.Is(werr, runstart.ErrNotExited):
			o.WaitErr = werr
			break wait
		case ctx.Err() != nil || ss.runCtx.Err() != nil:
			o.Stopped = true
			break wait
		case time.Now().After(deadline):
			o.TimedOut = true
			break wait
		}
	}
	res, derr := lease.Done(r, nil)
	if !o.Exited && res.Exited {
		o.Exited, o.Exit = true, res.ExitCode
	}
	o.BecameLink, o.Tag, o.LinkErr = res.BecameLink, res.Tag, res.LinkErr
	o.Err = derr
	select {
	case rd := <-done:
		o.Output, o.Truncated = rd.b, rd.truncated
	case <-time.After(readerWait):
		r.Output.Close()
		rd := <-done
		o.Output, o.Truncated = rd.b, rd.truncated
	}
	ss.afterRun(slot, unusable)
	return o
}

// prepareRun is startRun's part under the read lock: the program held,
// the launcher there, a free slot taken, the service held, the stored
// password of the checked generation opened, its attempt mark written,
// and the run's spec. ok false: o says why, and nothing is left taken or
// held (a slot taken is given back by Done). ok true: the caller owns the
// lease, the hold, the spec's password and one count of ss.runs.
func (ss *serviceSlots) prepareRun(h holder, program string, args []string) (lease *runslots.Lease, spec runstart.Spec, gen string, o runOutcome, ok bool) {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	if ss.slots == nil || ss.pws == nil {
		o.Err = errors.New("the service holds no run slots: " + ss.why)
		return
	}
	if ss.runCtx.Err() != nil {
		o.Err = errors.New("the service is stopping")
		return
	}
	p, err := runs.Prepare(program, "")
	if err != nil {
		o.Err = fmt.Errorf("the program: %w", err)
		return
	}
	defer p.Close()
	vol, idx, batch := p.Image()
	if batch {
		o.Err = errors.New("a batch file is not run here")
		return
	}
	launcher, err := launcherPath()
	if err == nil {
		_, err = os.Stat(launcher)
	}
	if err != nil {
		o.Err = fmt.Errorf("the launcher: %w", err)
		return
	}
	lease, err = ss.slots.Take(false)
	if err != nil {
		o.Err = err
		return
	}
	h.Hold()
	o.Slot = lease.Slot()
	giveBack := func(why error) {
		_, derr := lease.Done(nil, nil)
		o.Err = errors.Join(why, derr)
		time.AfterFunc(answerKept, h.Release)
	}
	gen = ss.gen
	spec, err = ss.runSpec(lease, launcher, p.Path, args, vol, idx, gen)
	if err != nil {
		giveBack(err)
		return
	}
	ss.runs.Add(1)
	return lease, spec, gen, o, true
}

// logonOutcome reads the run's logon from Start's error (err): it removes
// the slot's attempt mark once the logon's answer is known, and marks a
// lasting refusal refused. It returns why the slot is unusable after the
// run, nil when it is not.
func (ss *serviceSlots) logonOutcome(gen string, slot int, name string, err error) error {
	var re *runstart.Error
	if !errors.As(err, &re) || re.Step != runstart.StepSignIn {
		// The logon succeeded (or the run never reached it after the mark
		// was written: Start's earlier steps make no logon).
		if eerr := endAttempt(ss.pws, gen, slot); eerr != nil {
			ss.log.Warn("an attempt mark could not be cleared", "slot", slot, "err", eerr)
		}
		return nil
	}
	le := &runner.LogonError{Name: name, Code: windows.Errno(re.Code)}
	cause := strings.TrimSuffix(le.Error(), ".")
	if !le.Lasting() {
		if eerr := endAttempt(ss.pws, gen, slot); eerr != nil {
			ss.log.Warn("an attempt mark could not be cleared", "slot", slot, "err", eerr)
			return fmt.Errorf("%s, and its logon attempt mark could not be cleared, so it is not tried again; an administrator stores a new pair", cause)
		}
		return fmt.Errorf("%s; it is tried again at the service's next start", cause)
	}
	reason := cause + "; an administrator stores a new pair"
	if rerr := ss.pws.Refuse(gen, slot, reason); rerr != nil {
		ss.log.Warn("a refused runner password could not be marked", "slot", slot, "err", rerr)
	}
	ss.log.Warn("a runner password was refused at a run", "slot", slot)
	return errors.New(reason)
}

// afterRun makes the slot unusable for why, after its Done, when the run's
// logon was refused.
func (ss *serviceSlots) afterRun(slot int, why error) {
	if why == nil {
		return
	}
	if err := ss.slots.Unusable(slot, why); err != nil {
		ss.log.Warn("a slot could not be made unusable", "slot", slot, "err", err)
	}
}

// runSpec is the run's runstart.Spec for lease: the slot's runner and
// its stored password of generation gen (refused if the stored pair is
// another: it takes effect at the next start), whose attempt mark is
// written before it is opened; the launcher; an environment the service
// builds with the run's own profile folders (§3 (a)); and the run's work
// folder as its current directory.
func (ss *serviceSlots) runSpec(lease *runslots.Lease, launcher, program string, args []string, vol uint32, idx uint64, gen string) (runstart.Spec, error) {
	slot := lease.Slot()
	sealed, ok, err := ss.pws.Load()
	switch {
	case err != nil || !ok:
		return runstart.Spec{}, fmt.Errorf("the runner passwords: %v (stored %v)", err, ok)
	case gen == "" || sealed.Generation != gen:
		return runstart.Spec{}, errors.New("the runner passwords were stored again since the service started; they take effect at its next start")
	}
	name, err := runner.Name(ss.n, slot)
	if err != nil {
		return runstart.Spec{}, err
	}
	sid, ok, err := runner.LocalSID(ss.n, slot)
	if err != nil || !ok {
		return runstart.Spec{}, fmt.Errorf("slot %d's runner account: %v (there %v)", slot, err, ok)
	}
	if mark, _, err := ss.pws.MarkOf(gen, slot); err != nil || mark != runslots.NotTried {
		return runstart.Spec{}, fmt.Errorf("slot %d's password is marked (%v, %v)", slot, mark, err)
	}
	if err := ss.pws.Begin(gen, slot); err != nil {
		return runstart.Spec{}, fmt.Errorf("its logon attempt cannot be recorded, so it is not tried: %w", err)
	}
	pw, err := sealed.Open(slot)
	if err != nil {
		_ = endAttempt(ss.pws, gen, slot) // no logon was made
		return runstart.Spec{}, err
	}
	f := lease.Folders
	sysRoot := os.Getenv("SystemRoot")
	env := []string{
		"SystemRoot=" + sysRoot, "windir=" + sysRoot, "SystemDrive=" + os.Getenv("SystemDrive"),
		"PATH=" + filepath.Join(sysRoot, "System32"),
		"USERPROFILE=" + f.Path(runfolders.Home), "HOME=" + f.Path(runfolders.Home),
		"TEMP=" + f.Path(runfolders.Tmp), "TMP=" + f.Path(runfolders.Tmp),
		"APPDATA=" + f.Path(runfolders.AppData), "LOCALAPPDATA=" + f.Path(runfolders.LocalAppData),
	}
	cmd := []string{windows.EscapeArg(program)}
	for _, a := range args {
		cmd = append(cmd, windows.EscapeArg(a))
	}
	return runstart.Spec{
		Slot: slot, RunnerName: name, RunnerSID: sid.String(), Password: pw, ServiceSID: ss.service,
		Launcher: launcher, LauncherDir: filepath.Dir(launcher), Env: env,
		Program: program, CmdLine: strings.Join(cmd, " "), Cwd: f.Path(runfolders.Work),
		ImageVolume: vol, ImageIndex: idx, Way: runstart.WayNone,
		Folders: f, Record: ss.slots.Records(), Log: ss.log,
	}, nil
}
