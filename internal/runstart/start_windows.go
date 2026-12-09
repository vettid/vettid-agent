//go:build windows

package runstart

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/launcher"
)

// Way is how a run's secret is used (AGENT-SEPARATE-ACCOUNT §2, "The
// secret, by the way it is used").
type Way int

const (
	// WayNone is a run with no secret.
	WayNone Way = iota
	// WayEnv: the launcher receives the value over the secret pipe and
	// puts it in the program's environment.
	WayEnv
	// WayKey: the runner-owned key file, written by the launcher in key/.
	WayKey
	// WayFile: the service grants the secret's file last, before the
	// program's resume (Folders.GrantSecret).
	WayFile
	// WayStdin: the service writes the value to the program's standard
	// input after the check after the resume.
	WayStdin
)

// Folders is the run folders' side of a start (part 3 of A3.10c: the
// grants, key/ and secret/), called at the points §2 names.
type Folders interface {
	// GrantRun grants the logon SID on the run folders (step 5), secret/
	// excepted, and makes key/ for WayKey.
	GrantRun(logon string) error
	// RemoveKeyEntry is the key/ entry removal for WayKey, right after
	// the launcher-gone check.
	RemoveKeyEntry(logon string) error
	// GrantSecret is WayFile's grant (or the file's writing), the last
	// step before the program's resume.
	GrantSecret(logon string) error
	// Revoke removes the grants made, on a refused run.
	Revoke(logon string) error
}

// Recorder keeps the durable record of §2 step 6 for a slot.
type Recorder interface {
	// Creating records "launcher being created, slot N", before the
	// create.
	Creating(slot int) error
	// Created adds the launcher's process id and creation time, right
	// after the create.
	Created(slot int, pid uint32, created windows.Filetime) error
	// Clear clears the record, only after the in-job check succeeded or
	// the launcher's end was confirmed.
	Clear(slot int) error
}

// Spec is one run's start.
type Spec struct {
	// Slot is the run's slot, for the durable record.
	Slot int
	// RunnerName and RunnerSID are the slot's runner account; Password
	// is its password, which the caller clears after Start.
	RunnerName, RunnerSID string
	Password              []byte
	// ServiceSID is the service's own SID, named in the run's lists.
	ServiceSID string
	// Launcher is the launcher's path, and LauncherDir its own
	// administrator-only folder, the launcher's current directory.
	Launcher, LauncherDir string
	// Env is the launcher's environment, "NAME=value" each, which the
	// service builds (§3 (a)).
	Env []string
	// Program, CmdLine, Cwd and ReadOnly go to the launcher (§3 (f)).
	Program, CmdLine, Cwd string
	ReadOnly              bool
	// ImageVolume and ImageIndex are the program file's identity, read
	// by the service from the file it holds (internal/run's Prepare).
	ImageVolume uint32
	ImageIndex  uint64
	// Way, SecretName (WayEnv), KeyPath (WayKey) and Value (WayEnv,
	// WayKey, WayStdin; the caller clears it after Start) are the
	// secret.
	Way        Way
	SecretName string
	KeyPath    string
	Value      []byte
	// Folders and Record are the run folders' and the record's sides.
	Folders Folders
	Record  Recorder
	// Timeout bounds the launcher's part (its reports and exit); 0 is
	// 30 s.
	Timeout time.Duration
	// Log receives ids, steps and errors, never values; nil discards.
	Log *slog.Logger
}

// Error is a refused run.
type Error struct {
	// Step is the failed step, the service's (Step*) or the launcher's
	// (launcher.Step*); MemberText(Step, Code) is the member's text.
	Step string
	// Code is LogonUser's error number, for StepSignIn.
	Code uint32
	// Started says the program had been resumed (StepCwdAfterResume):
	// TextStopped is shown.
	Started bool
	// Pending says the run's cleanup did not finish (the job not
	// confirmed ended, the station entry or desktop not removed, a grant
	// not revoked, or the durable record not cleared): the slot stays
	// out of use until it is done.
	Pending bool
	Err     error
}

func (e *Error) Error() string { return "the run was refused at " + e.Step + ": " + e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// Run is a started run: the program resumed in its job, its working
// folder checked after the resume.
type Run struct {
	// PID is the program's process id.
	PID uint32
	// Output is the program's standard output and error; read it to its
	// end.
	Output *os.File
	// EntryName is the held entry's name, for status, or "".
	EntryName string
	// GoneAfter is how long the launcher-gone check took, for logs.
	GoneAfter time.Duration

	job      windows.Handle
	proc     windows.Handle
	held     *launcher.HeldCwd
	checked  <-chan struct{}
	ws       windows.Handle
	desk     windows.Handle
	logon    string
	stdinW   windows.Handle
	endOnce  sync.Once
	endState EndResult
	endErr   error
}

// EndResult is what the run's end found.
type EndResult struct {
	// ExitCode is the program's exit code, when it had exited before the
	// end; Exited says so.
	ExitCode uint32
	Exited   bool
	// BecameLink says the held folder was found a redirecting reparse
	// point after the job ended (TextBecameLink); Tag is the reparse tag
	// of any reparse point found, 0 for none.
	BecameLink bool
	Tag        uint32
	LinkErr    error
}

// Wait waits up to d for the program to exit and returns its exit code.
func (r *Run) Wait(d time.Duration) (uint32, error) {
	ms := uint32(windows.INFINITE)
	if d >= 0 {
		ms = uint32(d / time.Millisecond)
	}
	ev, err := windows.WaitForSingleObject(r.proc, ms)
	if err != nil {
		return 0, err
	}
	if ev != windows.WAIT_OBJECT_0 {
		return 0, errors.New("the program has not exited")
	}
	var c uint32
	err = windows.GetExitCodeProcess(r.proc, &c)
	return c, err
}

// End ends the run: the job terminated and confirmed empty, then the
// held folder read once for a link (BecameLink), then the held handles,
// the job, the station entry and the desktop closed and removed. An
// error means the slot's cleanup is pending (*Error with Pending).
func (r *Run) End() (EndResult, error) {
	r.endOnce.Do(func() {
		var res EndResult
		if c, err := r.Wait(0); err == nil {
			res.ExitCode, res.Exited = c, true
		}
		var errs []error
		if err := endJob(r.job, 5*time.Second); err != nil {
			errs = append(errs, err)
		}
		<-r.checked // the check after the resume's worker has returned
		if len(errs) == 0 && r.held != nil {
			res.BecameLink, res.Tag, res.LinkErr = r.held.BecameLink()
		}
		if r.held != nil {
			if err := r.held.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if len(errs) == 0 {
			windows.CloseHandle(r.job)
		}
		windows.CloseHandle(r.proc)
		if r.stdinW != 0 {
			windows.CloseHandle(r.stdinW)
		}
		errs = append(errs, removeDesk(r.ws, r.desk, r.logon)...)
		r.endState = res
		if len(errs) > 0 {
			r.endErr = &Error{Step: "end", Pending: true, Err: errors.Join(errs...)}
		}
	})
	return r.endState, r.endErr
}

func removeDesk(ws, desk windows.Handle, logon string) []error {
	var errs []error
	if logon != "" && ws != 0 {
		if err := stationEntrySet(ws, logon, true); err != nil {
			errs = append(errs, fmt.Errorf("removing the station entry: %w", err))
		}
	}
	if desk != 0 {
		if err := closeDesktop(desk); err != nil {
			errs = append(errs, fmt.Errorf("closing the desktop: %w", err))
		}
	}
	return errs
}

// starter is one start in progress: what has been made, so a refusal
// removes it.
type starter struct {
	s       Spec
	log     *slog.Logger
	job     windows.Handle
	pipes   *stdPipes
	tok     windows.Token
	logon   string
	ws      windows.Handle
	stEntry bool
	desk    windows.Handle
	granted bool
	report  *runPipe
	secret  *runPipe
	pi      windows.ProcessInformation
	record  bool // a durable record that is not cleared
	// goneAfter is how long the launcher-gone check took.
	goneAfter time.Duration
}

// goneWait bounds the launcher-gone check (chosen; not in the spec): a
// launcher whose process object is still open by its id with the same
// creation time is read again every 10 ms for this long, for a holder
// the system releases just after the exit; then the run is refused as
// "the lock". Any other result refuses at once.
const goneWait = 2 * time.Second

// stillThereHook, when set (tests only), is called with the launcher's
// process id and first thread's id before a refusal at the launcher-gone check, so a test can
// look for what holds it.
var stillThereHook func(pid, tid uint32, releases string)

// releases (tests only) closes, one at a time, what the service holds
// of the run that could keep the launcher's process object, and reads
// the launcher-gone check after each: which release lets it go.
func (st *starter) releases(pid uint32, created windows.Filetime) string {
	out := ""
	try := func(name string, f func()) {
		f()
		err := launcherGone(pid, created)
		out += fmt.Sprintf("%s: %v; ", name, err)
	}
	try("none", func() {})
	try("report pipe", func() { st.report.close() })
	try("secret pipe", func() { st.secret.close() })
	try("output pipes", func() { st.pipes.close() })
	try("desktop", func() { _ = closeDesktop(st.desk); st.desk = 0 })
	try("station entry", func() { _ = stationEntrySet(st.ws, st.logon, true); st.stEntry = false })
	try("job ended", func() { _ = endJob(st.job, 5*time.Second) })
	try("job closed", func() { windows.CloseHandle(st.job); st.job = 0 })
	return out
}

// Start starts the run (AGENT-SEPARATE-ACCOUNT §2 steps 1 to 9, the late
// checks, the program's resume and the check after it). On a refusal it
// returns *Error, having removed what it made; with Pending set, some of
// it could not be removed.
func Start(s Spec) (*Run, error) {
	st := &starter{s: s, log: s.Log}
	if st.log == nil {
		st.log = slog.New(slog.DiscardHandler)
	}
	if st.s.Timeout == 0 {
		st.s.Timeout = 30 * time.Second
	}
	run, err := st.start()
	if err != nil {
		var e *Error
		if !errors.As(err, &e) {
			e = &Error{Step: launcher.StepReport, Err: err}
		}
		if cerr := st.cleanup(); cerr != nil {
			e.Pending = true
			e.Err = errors.Join(e.Err, cerr)
		}
		st.log.Warn("run refused", "slot", s.Slot, "step", e.Step, "pending", e.Pending, "err", e.Err)
		return nil, e
	}
	return run, nil
}

func refuse(step string, err error) error { return &Error{Step: step, Err: err} }

func (st *starter) start() (*Run, error) {
	s := st.s
	var err error
	// Step 1: the job with its UI limits, and the output pipes.
	if st.job, err = newJob(); err != nil {
		return nil, refuse(StepJob, err)
	}
	if st.pipes, err = newStdPipes(); err != nil {
		return nil, refuse(StepOutputPipes, err)
	}
	// Step 2: the batch logon.
	tok, code, err := logonBatch(s.RunnerName, s.Password)
	if err != nil {
		return nil, &Error{Step: StepSignIn, Code: code, Err: err}
	}
	st.tok = tok
	// Step 3: the logon SID, from the token held.
	if st.logon, err = launcher.LogonSID(tok); err != nil {
		return nil, refuse(StepTokenLogonSID, err)
	}
	// The desktop and the station entry, for that logon SID, before any
	// process of the run exists.
	ws, wsName, err := station()
	if err != nil {
		return nil, refuse(StepStation, err)
	}
	st.ws = ws
	if err := stationEntrySet(ws, st.logon, false); err != nil {
		return nil, refuse(StepStation, err)
	}
	st.stEntry = true
	desk, deskName, err := newDesktop(wsName, s.ServiceSID, st.logon)
	if err != nil {
		return nil, refuse(StepDesktop, err)
	}
	st.desk = desk
	// Step 4: the token's default list, the logon SID's entry kept.
	def := fmt.Sprintf("D:(A;;GA;;;%s)(A;;GA;;;SY)(A;;0x121001;;;%s)(A;;0x100000;;;OW)", st.logon, s.ServiceSID)
	if err := launcher.SetDefaultList(tok, def); err != nil {
		return nil, refuse(StepDefaultList, err)
	}
	if got, err := launcher.DefaultList(tok); err != nil {
		return nil, refuse(StepDefaultList, err)
	} else if want, werr := launcher.NormalList(def); werr != nil || !launcher.SameList(got, want) {
		return nil, refuse(StepDefaultList, fmt.Errorf("it reads back as %s", got))
	}
	// Step 5: the run folders, then the pipes.
	if s.Folders != nil {
		st.granted = true
		if err := s.Folders.GrantRun(st.logon); err != nil {
			return nil, refuse(StepRunGrant, err)
		}
	}
	if st.report, err = newRunPipe(true, fmt.Sprintf("D:P(A;;FA;;;%s)(A;;0x100002;;;%s)", s.ServiceSID, st.logon)); err != nil {
		return nil, refuse(StepReportPipe, err)
	}
	piped := s.Way == WayEnv || s.Way == WayKey
	if piped {
		if st.secret, err = newRunPipe(false, fmt.Sprintf("D:P(A;;0x100081;;;%s)(A;;0x100081;;;%s)", s.ServiceSID, st.logon)); err != nil {
			return nil, refuse(StepSecretPipe, err)
		}
	}
	// Step 6: the first hive check, the record, the create.
	if err := hiveCheck(s.RunnerSID); err != nil {
		return nil, refuse(StepHive, err)
	}
	if s.Record != nil {
		st.record = true
		if err := s.Record.Creating(s.Slot); err != nil {
			return nil, refuse(StepRecord, err)
		}
	}
	args := []string{s.Launcher, "-report", st.report.name, "-service", s.ServiceSID, "-cwd", s.Cwd,
		"-program", s.Program, "-cmdline", s.CmdLine}
	if s.ReadOnly {
		args = append(args, "-readonly")
	}
	switch s.Way {
	case WayEnv:
		args = append(args, "-secret", st.secret.name, "-env", s.SecretName)
	case WayKey:
		args = append(args, "-secret", st.secret.name, "-key", s.KeyPath)
	}
	env, err := envBlock(s.Env)
	if err != nil {
		return nil, refuse(StepLauncherStart, err)
	}
	pi, err := createLauncher(createSpec{
		tok: tok, exe: s.Launcher, cmdLine: windows.ComposeCommandLine(args), dir: s.LauncherDir,
		desktop: deskName, env: env,
		procList:   fmt.Sprintf("D:P(A;;0x1fffff;;;%s)(A;;0x1fffff;;;SY)(A;;0x121001;;;%s)(A;;0x100000;;;OW)", st.logon, s.ServiceSID),
		threadList: fmt.Sprintf("D:P(A;;0x1fffff;;;%s)(A;;0x1fffff;;;SY)(A;;0x100802;;;%s)(A;;0x100800;;;OW)", st.logon, s.ServiceSID),
		job:        st.job, stdin: st.pipes.inR, stdout: st.pipes.outW,
	})
	var left *privilegeLeftEnabled
	if errors.As(err, &left) {
		st.log.Warn("SeAssignPrimaryTokenPrivilege left enabled", "slot", s.Slot, "err", left.err)
		err = nil
	}
	if err != nil {
		if s.Record != nil {
			if cerr := s.Record.Clear(s.Slot); cerr == nil {
				st.record = false
			}
		}
		return nil, refuse(StepLauncherStart, err)
	}
	st.pi = pi
	created, cterr := creationTime(pi.Process)
	if s.Record != nil {
		if err := s.Record.Created(s.Slot, pi.ProcessId, created); err != nil {
			return nil, refuse(StepRecord, err)
		}
	}
	if cterr != nil {
		return nil, refuse(StepLauncherStart, fmt.Errorf("the launcher's creation time: %w", cterr))
	}
	// The service's ends stay here; the launcher has its duplicates.
	windows.CloseHandle(st.pipes.inR)
	st.pipes.inR = 0
	windows.CloseHandle(st.pipes.outW)
	st.pipes.outW = 0
	// Step 7: the launcher in its job; the record cleared only then.
	if in, err := isInJob(pi.Process, st.job); err != nil || !in {
		return nil, refuse(StepLauncherJob, fmt.Errorf("IsProcessInJob: %v, %v", in, err))
	}
	if s.Record != nil {
		if err := s.Record.Clear(s.Slot); err != nil {
			return nil, refuse(StepRecord, err)
		}
		st.record = false
	}
	st.tok.Close()
	st.tok = 0
	// Step 8: the resume, count 1.
	if n, err := windows.ResumeThread(pi.Thread); err != nil || n != 1 {
		return nil, refuse(StepLauncherResume, fmt.Errorf("ResumeThread: %d, %v", n, err))
	}
	deadline := time.Now().Add(s.Timeout)
	// A watchdog ends the job at the deadline, so a launcher that hangs
	// breaks the pipes the service reads.
	stop := make(chan struct{})
	var stopOnce sync.Once
	stopWatch := func() { stopOnce.Do(func() { close(stop) }) }
	defer stopWatch()
	go func() {
		select {
		case <-stop:
		case <-time.After(time.Until(deadline)):
			_ = windows.TerminateJobObject(st.job, 1)
		}
	}()
	if err := st.report.accept(pi.Process, pi.ProcessId, deadline); err != nil {
		return nil, refuse(StepLauncherReport, fmt.Errorf("the report pipe: %w", err))
	}
	if piped {
		if err := st.sendSecret(deadline); err != nil {
			return nil, err
		}
	}
	final, err := launcher.ReadFrame(st.report)
	if err != nil {
		return nil, refuse(StepLauncherReport, fmt.Errorf("the final report: %w", err))
	}
	if final.Kind != launcher.KindFinal {
		return nil, refuse(StepLauncherReport, fmt.Errorf("a %q report in place of the final one", final.Kind))
	}
	if step := final.Failed(); step != "" {
		return nil, refuse(step, errors.New("the launcher reported the step failed"))
	}
	// Step 9: the launcher's exit code, its handles closed, gone.
	if ev, err := windows.WaitForSingleObject(pi.Process, msUntil(deadline)); err != nil || ev != windows.WAIT_OBJECT_0 {
		return nil, refuse(StepLauncherExit, fmt.Errorf("the launcher did not exit: %d, %v", ev, err))
	}
	var exit uint32
	if err := windows.GetExitCodeProcess(pi.Process, &exit); err != nil || exit != 0 {
		return nil, refuse(StepLauncherExit, fmt.Errorf("the launcher's exit code %d, %v", exit, err))
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	st.pi.Thread, st.pi.Process = 0, 0
	goneStart := time.Now()
	for {
		err := launcherGone(pi.ProcessId, created)
		if err == nil {
			break
		}
		if !errors.Is(err, errStillThere) || time.Since(goneStart) > goneWait {
			if stillThereHook != nil {
				stillThereHook(pi.ProcessId, pi.ThreadId, st.releases(pi.ProcessId, created)) // tests only
			}
			return nil, refuse(StepLauncherGone, fmt.Errorf("%w (after %v)", err, time.Since(goneStart).Round(time.Millisecond)))
		}
		time.Sleep(10 * time.Millisecond)
	}
	st.goneAfter = time.Since(goneStart)
	if s.Way == WayKey && s.Folders != nil {
		if err := s.Folders.RemoveKeyEntry(st.logon); err != nil {
			return nil, refuse(StepKeyEntry, err)
		}
	}
	// The late checks: the SID, the program's ids, the job, the image,
	// the last hive check.
	if final.LogonSID != st.logon {
		return nil, refuse(StepLauncherReport, fmt.Errorf("the reported logon SID %s is not the token's %s", final.LogonSID, st.logon))
	}
	// The launcher's part is over: the watchdog stops before the program
	// is checked and resumed.
	stopWatch()
	return st.program(final)
}

// msUntil is the milliseconds left until deadline, 0 if it has passed.
func msUntil(deadline time.Time) uint32 {
	d := time.Until(deadline)
	if d <= 0 {
		return 0
	}
	return uint32(d / time.Millisecond)
}

// sendSecret reads the launcher's early report and, if every step
// succeeded, the SID matches and the hive check passes, writes the value
// to the secret pipe and closes it.
func (st *starter) sendSecret(deadline time.Time) error {
	if err := st.secret.accept(st.pi.Process, st.pi.ProcessId, deadline); err != nil {
		if errors.Is(err, errLauncherExited) {
			// The launcher stopped before the secret pipe: its final
			// report says why.
			if r, rerr := launcher.ReadFrame(st.report); rerr == nil {
				if step := r.Failed(); step != "" {
					return refuse(step, errors.New("the launcher reported the step failed"))
				}
			}
		}
		return refuse(StepSecretPipe, err)
	}
	early, err := launcher.ReadFrame(st.report)
	if err != nil {
		return refuse(StepLauncherReport, fmt.Errorf("the early report: %w", err))
	}
	if step := early.Failed(); step != "" {
		return refuse(step, errors.New("the launcher reported the step failed"))
	}
	if early.Kind != launcher.KindEarly || early.LogonSID != st.logon {
		return refuse(StepLauncherReport, fmt.Errorf("the early report: kind %q, logon SID %s, the token's %s", early.Kind, early.LogonSID, st.logon))
	}
	if err := hiveCheck(st.s.RunnerSID); err != nil {
		return refuse(StepHive, err)
	}
	if err := writeAll(st.secret.h, st.s.Value); err != nil {
		return refuse(StepSecretWrite, err)
	}
	if err := windows.FlushFileBuffers(st.secret.h); err != nil {
		return refuse(StepSecretWrite, err)
	}
	st.secret.close()
	return nil
}

// program checks the program the launcher reported, grants a file
// secret, resumes the program and checks its working folder after the
// resume.
func (st *starter) program(rep *launcher.Report) (*Run, error) {
	s := st.s
	proc, err := windows.OpenProcess(programAccess, false, rep.PID)
	if err != nil {
		return nil, refuse(StepProgramIDs, fmt.Errorf("opening the program: %w", err))
	}
	keepProc := false
	defer func() {
		if !keepProc {
			windows.CloseHandle(proc)
		}
	}()
	th, err := windows.OpenThread(threadAccess, false, rep.TID)
	if err != nil {
		return nil, refuse(StepProgramIDs, fmt.Errorf("opening the program's thread: %w", err))
	}
	defer windows.CloseHandle(th)
	if pid, err := processIDOfThread(th); err != nil || pid != rep.PID {
		return nil, refuse(StepProgramIDs, fmt.Errorf("GetProcessIdOfThread: %d, %v; reported %d", pid, err, rep.PID))
	}
	if in, err := isInJob(proc, st.job); err != nil || !in {
		return nil, refuse(StepProgramIDs, fmt.Errorf("IsProcessInJob: %v, %v", in, err))
	}
	// The job holds exactly the program within 5 s.
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		ids, err := jobProcesses(st.job)
		if err == nil && len(ids) == 1 && uint32(ids[0]) == rep.PID {
			break
		}
		if time.Now().After(end) {
			return nil, refuse(StepProgramJob, fmt.Errorf("the job holds %v (%v), not the program alone", ids, err))
		}
	}
	vol, idx, err := imageID(proc)
	if err != nil {
		return nil, refuse(StepProgramImage, err)
	}
	if vol != s.ImageVolume || idx != s.ImageIndex || rep.ImageVolume != vol || rep.ImageIndex != idx {
		return nil, refuse(StepProgramImage, fmt.Errorf("the image %d/%d, reported %d/%d, the file held %d/%d",
			vol, idx, rep.ImageVolume, rep.ImageIndex, s.ImageVolume, s.ImageIndex))
	}
	if err := hiveCheck(s.RunnerSID); err != nil {
		return nil, refuse(StepHive, err)
	}
	held, err := launcher.CwdBeforeResume(proc, rep)
	if err != nil {
		return nil, refuse(StepCwdBeforeResume, err)
	}
	keepHeld := false
	defer func() {
		if !keepHeld {
			_ = held.Close()
		}
	}()
	if s.Way == WayFile && s.Folders != nil {
		if err := s.Folders.GrantSecret(st.logon); err != nil {
			return nil, refuse(StepSecretGrant, err)
		}
	}
	if n, err := windows.ResumeThread(th); err != nil || n != 1 {
		return nil, refuse(StepProgramResume, fmt.Errorf("ResumeThread: %d, %v", n, err))
	}
	checked, err := launcher.CwdAfterResume(proc, st.job, rep)
	if err != nil {
		<-checked
		e := &Error{Step: StepCwdAfterResume, Started: true, Err: err}
		if errors.Is(err, launcher.ErrJobNotEnded) {
			e.Pending = true
		}
		return nil, e
	}
	if s.Way == WayStdin {
		if err := writeAll(st.pipes.inW, s.Value); err != nil {
			<-checked
			return nil, &Error{Step: StepSecretWrite, Started: true, Err: err}
		}
	}
	windows.CloseHandle(st.pipes.inW)
	st.pipes.inW = 0
	run := &Run{
		PID: rep.PID, Output: os.NewFile(uintptr(st.pipes.outR), "run-"+strconv.Itoa(s.Slot)),
		EntryName: held.EntryName(), GoneAfter: st.goneAfter,
		job: st.job, proc: proc, held: held, checked: checked,
		ws: st.ws, desk: st.desk, logon: st.logon,
	}
	// Handed to the Run.
	st.pipes.outR, st.job, st.desk, st.stEntry, st.granted = 0, 0, 0, false, false
	keepProc, keepHeld = true, true
	return run, nil
}

// cleanup removes what a refused start made: the job ended and
// confirmed empty, the grants revoked, the station entry and desktop
// removed, the pipes and token closed, and the record kept if it could
// not be cleared. An error means some of it is left: the slot stays out
// of use.
func (st *starter) cleanup() error {
	var errs []error
	if st.job != 0 {
		if err := endJob(st.job, 5*time.Second); err != nil {
			errs = append(errs, err)
		} else {
			windows.CloseHandle(st.job)
		}
	}
	if st.pi.Process != 0 {
		if st.record && st.s.Record != nil {
			// The launcher was created: its end is confirmed by a wait on
			// the create's handle before the record is cleared.
			_ = windows.TerminateProcess(st.pi.Process, 1)
			if ev, err := windows.WaitForSingleObject(st.pi.Process, 5000); err == nil && ev == windows.WAIT_OBJECT_0 {
				if err := st.s.Record.Clear(st.s.Slot); err == nil {
					st.record = false
				}
			}
		}
		windows.CloseHandle(st.pi.Thread)
		windows.CloseHandle(st.pi.Process)
	}
	if st.record {
		errs = append(errs, errors.New("the durable record is not cleared"))
	}
	if st.granted && st.s.Folders != nil {
		if err := st.s.Folders.Revoke(st.logon); err != nil {
			errs = append(errs, fmt.Errorf("revoking the run's grants: %w", err))
		}
	}
	if !st.stEntry {
		st.ws = 0
	}
	errs = append(errs, removeDesk(st.ws, st.desk, st.logon)...)
	st.report.close()
	st.secret.close()
	if st.pipes != nil {
		st.pipes.close()
	}
	if st.tok != 0 {
		st.tok.Close()
	}
	return errors.Join(errs...)
}
