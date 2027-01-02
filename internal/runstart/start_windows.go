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
	"github.com/vettid/vettid-agent/internal/taskdeny"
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
	// Revoke removes the grants made, on a refused run. After a run that
	// started, the grants are the slot cleanup's (part 3), with
	// Run.Logon.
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
	// CwdWithin is the folder the launcher's held working folder must
	// be in, by its final path, case ignored (launcher.InFolder): for a
	// member's folder the deeper of the approved entry and the share
	// (AGENT-PLAN §4.9), or the run's own work/. Required: an empty one
	// refuses the run.
	CwdWithin string
	// CwdEntry and CwdShared, for a member's folder, are the approved
	// entry and the shared folder's recorded path: the held folder's
	// final path must be in each with case kept, the drive letter aside
	// (launcher.InFolderExact), so that in a tree with case sensitivity
	// on, PROJ is not taken for proj. In either but for case is
	// StepCwdCase.
	CwdEntry, CwdShared string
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
	// Folders and Record are the run folders' and the record's sides;
	// both are required.
	Folders Folders
	Record  Recorder
	// Timeout bounds the launcher's part (its reports and exit); 0 is
	// 30 s.
	Timeout time.Duration
	// Limit is the run's time limit (AGENT-PLAN §4.9's timeout_seconds),
	// counted from just before the program's resume, so the set-up before
	// it is not charged to the run: it bounds the write of a stdin value,
	// and its end is returned as Run.Deadline, for the caller's wait. 0 is
	// Timeout.
	Limit time.Duration
	// Stop, when closed, cuts a stdin write short (the service's stop, or
	// the end of the run's call): the job is ended, and the run refused at
	// StepSecretWrite. Closed when it is read just before the program's
	// resume, the resume is not made: the run is refused at
	// StepProgramResume, not started. Closed after that read, the run
	// starts, and the caller's wait ends it.
	Stop <-chan struct{}
	// Output, when set, is called once, just before the program is
	// resumed, with its standard output and standard error: the Run's
	// Stdout and Stderr, given early so the caller reads them from the
	// program's first byte. A program that writes more than a pipe holds
	// before it reads its standard input would otherwise block, and a
	// stdin value would never be written. Until Start returns the files
	// stay the starter's: a refused start closes them, and a read then
	// ends with an error. Output must not block.
	Output func(stdout, stderr *os.File)
	// Log receives ids, steps and errors, never values; nil discards.
	Log *slog.Logger
	// AfterLogon, when set, is called once the batch logon has returned,
	// before anything else of the run: with LogonUser's error number and
	// error (both zero on success). The password's bytes are already
	// cleared then. A caller brackets the logon with it (the attempt
	// mark of runslots.Passwords), so the bracket spans the logon only.
	AfterLogon func(code uint32, err error)
}

// heldFolder is the service's hold of the working folder after the
// check before the resume (*launcher.HeldCwd); an interface so a test can
// see the order of its release.
type heldFolder interface {
	BecameLink() (link bool, tag uint32, err error)
	EntryName() string
	Close() error
}

// programResume resumes the program's first thread; launcherCreated
// reads the launcher's creation time. Vars, so a test can make them fail.
var (
	// logonUser is logonBatch; a variable so a test can answer for the
	// runner account.
	logonUser = logonBatch
	// taskDenyCheck is checkTaskDeny; a variable so a test of a later step
	// can pass it.
	taskDenyCheck = checkTaskDeny
	programResume = windows.ResumeThread
	// secretWrite writes the value to the secret pipe (writeAll).
	secretWrite     = writeAll
	launcherCreated = creationTime
	// reportRead reads the launcher's early and final reports
	// (launcher.ReadFrame); a test can make them differ.
	reportRead = launcher.ReadFrame
)

// heldWrap, when set (tests only), wraps the held folder as it passes to
// the starter, so a test sees that it did, and what is done to it; it is
// given the program's process handle too, for a test's own look at what
// the program holds.
var heldWrap func(heldFolder, windows.Handle) heldFolder

// stepEnd is the step of Run.End's error: a pending end, for status and
// the slot, never a member-facing refusal (Error.Text gives no text).
const stepEnd = "end"

// workerWait bounds the waits for the check after the resume's worker
// (launcher.CwdAfterResume's workerDone), at a refusal and at the end; a
// worker not returned by then leaves the slot's cleanup pending.
var workerWait = 10 * time.Second

// Error is a refused run.
type Error struct {
	// Step is the failed step, the service's (Step*) or the launcher's
	// (launcher.Step*); Text gives the member's text.
	Step string
	// Code is LogonUser's error number, for StepSignIn.
	Code uint32
	// Started says the program had been resumed before the refusal.
	Started bool
	// Pending says the run's cleanup did not finish (the job not
	// confirmed ended, the check's worker not returned, the station entry
	// or desktop not removed, a grant not revoked, or the durable record
	// not cleared): the slot stays out of use until Finish succeeds.
	Pending bool
	// BecameLink and Tag are what a read of the held folder found once
	// the job had ended, after a refusal that held it (as Run.End's
	// EndResult); for status and the Event Log.
	BecameLink bool
	Tag        uint32
	// LinkErr is that read's failure, if it failed: BecameLink is then
	// not known, not false.
	LinkErr error
	// LinkRead says that read has been made: until then BecameLink, Tag
	// and LinkErr say nothing (a refusal whose cleanup is pending may not
	// have read the folder yet).
	LinkRead bool
	// Processes is how many processes the job held when the refusal's
	// end of it began (as EndResult.Processes): 0 when no job was made
	// or none was running, -1 when the job could not be read.
	// JobEnded says the job's end is confirmed, or no job was made.
	Processes int
	JobEnded  bool
	// StopCut says Spec.Stop cut the write to the program's standard
	// input: the refusal is the stop's, not the program's or the start's.
	StopCut bool
	Err     error

	retry func() error
}

func (e *Error) Error() string { return "the run was refused at " + e.Step + ": " + e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// Text is what the member is told (MemberText). A program that had
// started and whose end is not confirmed (Pending) is never said to be
// stopped: the safe-start text with "the resume" is shown instead.
func (e *Error) Text() (string, bool) {
	// Pending is read only for a started program: a refusal before the
	// resume has the same text either way, and its Pending is not read.
	return e.TextAt(e.Started && e.Pending)
}

// TextAt is Text with pending in Pending's place: for a caller that may
// not read Pending (once the run slots own the refusal, their Tidy's
// Finish may clear it), with a copy read where it could be.
func (e *Error) TextAt(pending bool) (string, bool) {
	if e.Step == stepEnd {
		return "", false // the run's end, not a refusal: no member text
	}
	if e.Started && pending {
		return fmt.Sprintf(launcher.TextStartedSafely, ClassResume), true
	}
	return MemberText(e.Step, e.Code)
}

// Finish tries the pending cleanup again; nil means it is done (Pending
// is then false) or there was none.
func (e *Error) Finish() error {
	if e.retry == nil {
		return nil
	}
	if err := e.retry(); err != nil {
		return err
	}
	e.retry, e.Pending = nil, false
	return nil
}

// Run is a started run: the program resumed in its job, its working
// folder checked after the resume.
type Run struct {
	// PID is the program's process id.
	PID uint32
	// Stdout and Stderr are the program's standard output and error,
	// each a pipe of its own; read both to their ends, at once (a program
	// can block writing to the one not read).
	Stdout, Stderr *os.File
	// EntryName is the held entry's name, for status, or "".
	EntryName string
	// Logon is the run's logon SID, for the slot cleanup's removal of the
	// run folders' grants (End does not remove them).
	Logon string
	// GoneAfter is how long the launcher-gone check took, for logs.
	GoneAfter time.Duration
	// Deadline is the end of the run's time limit (Spec.Limit), set just
	// before the program's resume: the stdin write had until then, and
	// the caller's wait has what is left.
	Deadline time.Time

	mu       sync.Mutex
	job      windows.Handle
	jobEnded bool
	proc     windows.Handle
	held     heldFolder
	linkRead bool
	checked  <-chan struct{}
	ws       windows.Handle // the station, while its entry is to be removed
	desk     windows.Handle
	ended    bool
	result   EndResult
	exitRead bool
	// emptyRead: JobEmpty has been read (at the first End).
	emptyRead bool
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
	// LinkRead says the held folder's read has been made: until then
	// BecameLink, Tag and LinkErr say nothing.
	LinkRead bool
	// JobEmpty says the job held no running process when the first End
	// began, read before the job was ended: nothing of the run was still
	// running, so its outputs were closed by the processes themselves. A
	// process that has ended but is still listed (runningInJob) is not
	// running. False when one runs, or the job could not be read.
	JobEmpty bool
	// Processes is how many processes of the job were running when the
	// first End began, read with JobEmpty before the job was ended: what
	// was still running when the end came. -1 when the job could not be
	// read.
	Processes int
	// JobEnded says the job's end is confirmed: terminated, and read
	// empty after (endJob). False while it is not (the End's error is
	// then Pending).
	JobEnded bool
	// RefusalSettled is the run slots' (Done, for a refused start): the
	// refusal's cleanup was finished when Done returned (its Error.Pending
	// read false, under the slots' lock). False when Done did not read it:
	// a zero result counts as pending, the safe answer.
	RefusalSettled bool
}

// ErrNotExited: Wait's time passed with the program still running.
var ErrNotExited = errors.New("the program has not exited")

// Wait waits up to d (a negative d: without a limit) for the program to
// exit and returns its exit code; ErrNotExited if it has not.
func (r *Run) Wait(d time.Duration) (uint32, error) {
	ms := uint32(windows.INFINITE)
	if d >= 0 {
		ms = uint32(min(d/time.Millisecond, windows.INFINITE-1))
	}
	ev, err := windows.WaitForSingleObject(r.proc, ms)
	if err != nil {
		return 0, err
	}
	if ev != windows.WAIT_OBJECT_0 {
		return 0, ErrNotExited
	}
	var c uint32
	err = windows.GetExitCodeProcess(r.proc, &c)
	return c, err
}

// closedWithin says whether ch is closed within d.
func closedWithin(ch <-chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-time.After(d):
		return false
	}
}

// End ends the run: the job terminated and confirmed empty, the check
// after the resume's worker returned, then the held folder read once for
// a link (BecameLink), then the held handles, the job, the station entry
// and the desktop closed and removed. An error (*Error with Pending)
// means some of it is left: the slot stays out of use, and End may be
// called again to finish it. The run folders' grants are not removed
// here (Run.Logon).
func (r *Run) End() (EndResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return r.result, nil
	}
	if !r.exitRead {
		if c, err := r.Wait(0); err == nil {
			r.result.ExitCode, r.result.Exited = c, true
		}
		r.exitRead = true
	}
	var errs []error
	if !r.jobEnded && !r.emptyRead {
		n, err := runningInJob(r.job)
		r.result.JobEmpty = err == nil && n == 0
		r.result.Processes = n
		if err != nil {
			r.result.Processes = -1
		}
		r.emptyRead = true
	}
	if !r.jobEnded {
		if err := endJob(r.job, 5*time.Second); err != nil {
			errs = append(errs, err)
		} else {
			r.jobEnded = true
		}
	}
	if r.checked != nil {
		if closedWithin(r.checked, workerWait) {
			r.checked = nil
		} else {
			errs = append(errs, errors.New("the check after the resume's worker has not returned"))
		}
	}
	if r.jobEnded && r.checked == nil {
		if r.held != nil && !r.linkRead {
			r.result.BecameLink, r.result.Tag, r.result.LinkErr = r.held.BecameLink()
			r.linkRead, r.result.LinkRead = true, true
		}
		if r.held != nil {
			if err := r.held.Close(); err != nil {
				errs = append(errs, err)
			} else {
				r.held = nil
			}
		}
		if r.job != 0 {
			windows.CloseHandle(r.job)
			r.job = 0
		}
		if r.proc != 0 {
			windows.CloseHandle(r.proc)
			r.proc = 0
		}
	}
	errs = append(errs, removeDesk(&r.ws, &r.desk, r.Logon)...)
	r.result.JobEnded = r.jobEnded
	if len(errs) > 0 {
		return r.result, &Error{Step: stepEnd, Pending: true, Err: errors.Join(errs...)}
	}
	r.ended = true
	return r.result, nil
}

// readProcs reads, once, how many processes the job holds, before its
// end: -1 when they cannot be listed. No job: none.
func (st *starter) readProcs() {
	if st.procsRead || st.job == 0 {
		return
	}
	ids, err := jobProcesses(st.job)
	st.procs, st.procsRead = len(ids), true
	if err != nil {
		st.procs = -1
	}
}

// removeDesk removes the logon SID's station entry (ws non-zero) and
// closes the desktop, zeroing each once done.
func removeDesk(ws, desk *windows.Handle, logon string) []error {
	var errs []error
	if *ws != 0 {
		if err := stationEntrySet(*ws, logon, true); err != nil {
			errs = append(errs, fmt.Errorf("removing the station entry: %w", err))
		} else {
			*ws = 0
		}
	}
	if *desk != 0 {
		if err := closeDesktop(*desk); err != nil {
			errs = append(errs, fmt.Errorf("closing the desktop: %w", err))
		} else {
			*desk = 0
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
	ws      windows.Handle // the station, while its entry is to be removed
	desk    windows.Handle
	granted bool
	report  *runPipe
	secret  *runPipe
	pi      windows.ProcessInformation
	record  bool            // a durable record that is not cleared
	checked <-chan struct{} // the check after the resume's worker
	// proc and held are the program's handle and the held folder after a
	// refusal that followed the resume, released once the job's end is
	// confirmed and the worker has returned; stdinDone is a stdin writer
	// that has not returned.
	proc      windows.Handle
	held      heldFolder
	stdinDone <-chan struct{}
	// deadline is the run's (Run.Deadline), set just before the resume.
	deadline time.Time
	// outF and errF are the outputs once given to Spec.Output: the
	// starter's to close on a refusal, the Run's once it is returned.
	outF, errF *os.File
	// link, tag and linkRead are the held folder's read for a link, made
	// once before its release.
	link     bool
	tag      uint32
	linkErr  error
	linkRead bool
	// procs is how many processes the job held when its end began
	// (readProcs; -1 not read), once procsRead.
	procs     int
	procsRead bool
	// stopCut: Spec.Stop cut the standard input's write (writeStdin).
	stopCut bool
	// early is the early report the working folder was accepted on
	// (sendSecret): the final report must say the same of it.
	early *launcher.Report
	// goneAfter is how long the launcher-gone check took.
	goneAfter time.Duration
}

// goneWait bounds the launcher-gone check (chosen; not in the spec): a
// launcher whose process object is still open by its id with the same
// creation time is read again every 10 ms for this long, for the run
// pipes' reference to it, which the system may release a little after
// their close; then the run is refused as "the lock". Any other result
// refuses at once.
const goneWait = 2 * time.Second

// beforeGoneHook, when set (tests only), is called with the launcher's
// process id before the service closes its handles to it, so a test can
// keep one and see the run refused.
var beforeGoneHook func(pid uint32)

// waitGone reads check (the launcher-gone check) until it passes, every
// 10 ms while it says errStillThere, within wait: a pass observed after
// wait refuses too, and any other result refuses at once. It returns how
// long it took.
func waitGone(check func() error, wait time.Duration) (time.Duration, error) {
	start := time.Now()
	for {
		err := check()
		took := time.Since(start)
		if took > wait {
			if err == nil {
				err = errors.New("the launcher was seen gone only after the bound")
			}
			return took, fmt.Errorf("%w (after %v)", err, took.Round(time.Millisecond))
		}
		if err == nil {
			return took, nil
		}
		if !errors.Is(err, errStillThere) {
			return took, fmt.Errorf("%w (after %v)", err, took.Round(time.Millisecond))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// errBadSpec is a Spec Start does not take.
var errBadSpec = errors.New("runstart: the spec is not complete")

// Start starts the run (AGENT-SEPARATE-ACCOUNT §2 steps 1 to 9, the late
// checks, the program's resume and the check after it). On a refusal it
// returns *Error, having removed what it made; with Pending set, some of
// it could not be removed, and Error.Finish tries again. A Spec without
// Folders, Record or CwdWithin, or with an unknown Way, is refused before
// anything is made (errBadSpec).
func Start(s Spec) (*Run, error) {
	if s.Folders == nil || s.Record == nil || s.CwdWithin == "" || s.Way < WayNone || s.Way > WayStdin {
		return nil, errBadSpec
	}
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
		st.refused(e)
		st.log.Warn("run refused", "slot", s.Slot, "step", e.Step, "pending", e.Pending, "err", e.Err)
		return nil, e
	}
	return run, nil
}

func refuse(step string, err error) error { return &Error{Step: step, Err: err} }

// ErrStoppedBeforeResume: Spec.Stop was closed before the program's
// resume, which is then never made: the run is refused, not started,
// at StepProgramResume.
var ErrStoppedBeforeResume = errors.New("the run was stopped before the program was resumed")

// checkCwdReport is the service's own decision on the launcher's claims
// about the working folder (AGENT-PLAN §4.9 "A run in a member folder,
// Windows", steps 6 and 7): its final path, from the held handle, is in
// s.CwdWithin (else StepCwdOutside), and in s.CwdEntry and s.CwdShared
// with case kept (else StepCwdCase); for a read-only run the read-only
// check was reported as made (else StepLauncherReport) and found no
// write or delete right for the program's token on the folder itself
// (else StepReadOnlyWrite). It is made on the early report, before a
// secret is written, and again on the final one.
func checkCwdReport(s *Spec, rep *launcher.Report) error {
	within := s.CwdWithin
	if within == "" {
		return refuse(StepCwdOutside, errors.New("no folder was given for the working folder to be in"))
	}
	if !launcher.InFolder(rep.CwdFinal, within) {
		return refuse(StepCwdOutside, fmt.Errorf("the held folder %q is not in %q", rep.CwdFinal, within))
	}
	for _, f := range []string{s.CwdEntry, s.CwdShared} {
		if f != "" && !launcher.InFolderExact(rep.CwdFinal, f) {
			return refuse(StepCwdCase, fmt.Errorf("the held folder %q is in %q only if case is ignored", rep.CwdFinal, f))
		}
	}
	switch {
	case !s.ReadOnly:
	case !rep.ReadOnlyChecked:
		return refuse(StepLauncherReport, errors.New("the read-only check was asked for and not reported"))
	case rep.WriteGranted:
		return refuse(StepReadOnlyWrite, errors.New("the program's token may write or delete in the read-only working folder"))
	}
	return nil
}

// sameCwdReport refuses, at StepLauncherReport, a final report whose
// working folder (its final path, the read-only check's being made and
// its result) is not the one of early, the early report the folder was
// accepted on (AGENT-PLAN §4.9, "When 6 and 7 are decided"). With no
// early report (a stdin secret), there is nothing to compare.
func sameCwdReport(early, final *launcher.Report) error {
	if early == nil || final.CwdFinal == early.CwdFinal && final.ReadOnlyChecked == early.ReadOnlyChecked && final.WriteGranted == early.WriteGranted {
		return nil
	}
	return refuse(StepLauncherReport, fmt.Errorf("the final report's working folder %q (read-only check %v, write %v) is not the early one's %q (%v, %v)",
		final.CwdFinal, final.ReadOnlyChecked, final.WriteGranted, early.CwdFinal, early.ReadOnlyChecked, early.WriteGranted))
}

// refused runs the cleanup for the refusal e and carries onto e what it
// found of the held folder; if the cleanup is left pending, e.Finish runs
// it again and carries that too.
func (st *starter) refused(e *Error) {
	carry := func() {
		e.BecameLink, e.Tag, e.LinkErr, e.LinkRead = st.link, st.tag, st.linkErr, st.linkRead
		e.Processes, e.JobEnded = st.procs, st.job == 0
	}
	e.StopCut = st.stopCut // set before the refusal, never by its retry
	cerr := st.cleanup()
	carry()
	if cerr != nil {
		e.Pending = true
		e.Err = errors.Join(e.Err, cerr)
		// The retry keeps only what the cleanup reads: not the start's
		// own fields (Output, AfterLogon, the value, the password), which
		// would otherwise live on as long as the Error.
		st.s = Spec{Slot: st.s.Slot, Folders: st.s.Folders, Record: st.s.Record, Log: st.s.Log}
		e.retry = func() error {
			err := st.cleanup()
			carry()
			return err
		}
	}
}

// watchdog ends the job at deadline unless stopped first; stop returns
// only once the watchdog can no longer act.
type watchdog struct {
	mu      sync.Mutex
	stopped bool
	done    chan struct{}
}

func startWatchdog(job windows.Handle, deadline time.Time) *watchdog {
	w := &watchdog{done: make(chan struct{})}
	go func() {
		select {
		case <-w.done:
		case <-time.After(time.Until(deadline)):
			w.mu.Lock()
			if !w.stopped {
				_ = windows.TerminateJobObject(job, 1)
			}
			w.mu.Unlock()
		}
	}()
	return w
}

func (w *watchdog) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.stopped {
		w.stopped = true
		close(w.done)
	}
}

func (st *starter) start() (*Run, error) {
	s := st.s
	var err error
	// Before anything is made or signed in: the runner denied scheduled
	// tasks (AGENT-PLAN A3.10c: denied at install, checked by the service
	// before each run). One not denied, or not read, is refused.
	if err := taskDenyCheck(s.RunnerSID); err != nil {
		return nil, refuse(StepTaskDeny, err)
	}
	// Step 1: the job with its UI limits, and the output pipes.
	if st.job, err = newJob(); err != nil {
		return nil, refuse(StepJob, err)
	}
	if st.pipes, err = newStdPipes(); err != nil {
		return nil, refuse(StepOutputPipes, err)
	}
	// Step 2: the batch logon.
	tok, code, err := logonUser(s.RunnerName, s.Password)
	// The password is used up: its bytes (the caller's) are cleared now,
	// not after the launcher's handshake (the caller clears them again).
	clear(s.Password)
	if s.AfterLogon != nil {
		s.AfterLogon(code, err)
	}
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
	if err := stationEntrySet(ws, st.logon, false); err != nil {
		return nil, refuse(StepStation, err)
	}
	st.ws = ws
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
	st.granted = true
	if err := s.Folders.GrantRun(st.logon); err != nil {
		return nil, refuse(StepRunGrant, err)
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
	st.record = true
	if err := s.Record.Creating(s.Slot); err != nil {
		return nil, refuse(StepRecord, err)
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
		job:        st.job, stdin: st.pipes.inR, stdout: st.pipes.outW, stderr: st.pipes.errW,
	})
	if pi.Process == 0 {
		// No launcher: the record is cleared (by the cleanup, again if
		// need be).
		return nil, refuse(StepLauncherStart, err)
	}
	// A launcher exists, even when err is the privilege's disable after
	// it: its id and creation time go into the record before anything
	// else, and a refusal ends it by the cleanup, its end confirmed
	// before the record is cleared. The record stays "creating" if the
	// creation time can't be read.
	createErr := err
	st.pi = pi
	created, err := launcherCreated(pi.Process)
	if err != nil {
		return nil, refuse(StepLauncherStart, errors.Join(createErr, fmt.Errorf("the launcher's creation time: %w", err)))
	}
	if err := s.Record.Created(s.Slot, pi.ProcessId, created); err != nil {
		return nil, refuse(StepRecord, errors.Join(createErr, err))
	}
	if createErr != nil {
		return nil, refuse(StepLauncherStart, createErr)
	}
	// The service's ends stay here; the launcher has its duplicates.
	windows.CloseHandle(st.pipes.inR)
	st.pipes.inR = 0
	windows.CloseHandle(st.pipes.outW)
	st.pipes.outW = 0
	windows.CloseHandle(st.pipes.errW)
	st.pipes.errW = 0
	// Step 7: the launcher in its job; the record cleared only then.
	if in, err := isInJob(pi.Process, st.job); err != nil || !in {
		return nil, refuse(StepLauncherJob, fmt.Errorf("IsProcessInJob: %v, %v", in, err))
	}
	if err := s.Record.Clear(s.Slot); err != nil {
		return nil, refuse(StepRecord, err)
	}
	st.record = false
	st.tok.Close()
	st.tok = 0
	// Step 8: the resume, count 1.
	if n, err := windows.ResumeThread(pi.Thread); err != nil || n != 1 {
		return nil, refuse(StepLauncherResume, fmt.Errorf("ResumeThread: %d, %v", n, err))
	}
	deadline := time.Now().Add(s.Timeout)
	// A watchdog ends the job at the deadline, so a launcher that hangs
	// breaks the pipes the service reads.
	wd := startWatchdog(st.job, deadline)
	defer wd.stop()
	if err := st.report.accept(pi.Process, pi.ProcessId, deadline); err != nil {
		step := StepLauncherReport
		if errors.Is(err, errWrongClient) {
			step = StepReportPipe
		}
		return nil, refuse(step, fmt.Errorf("the report pipe: %w", err))
	}
	if piped {
		if err := st.sendSecret(deadline); err != nil {
			return nil, err
		}
	}
	final, err := reportRead(st.report)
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
	// The run pipes' server ends keep a reference to their client's
	// process (measured: with the report pipe open, the exited launcher
	// stayed openable by its id with no handle to it anywhere; closing
	// the pipe let it go), so they are closed with the launcher's handles.
	if beforeGoneHook != nil {
		beforeGoneHook(pi.ProcessId) // tests only
	}
	st.report.close()
	st.secret.close()
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	st.pi.Thread, st.pi.Process = 0, 0
	if st.goneAfter, err = waitGone(func() error { return launcherGone(pi.ProcessId, created) }, goneWait); err != nil {
		return nil, refuse(StepLauncherGone, err)
	}
	if s.Way == WayKey {
		if err := s.Folders.RemoveKeyEntry(st.logon); err != nil {
			return nil, refuse(StepKeyEntry, err)
		}
	}
	// The late checks: the SID, the program's ids, the job, the image,
	// the last hive check.
	if final.LogonSID != st.logon {
		return nil, refuse(StepLauncherReport, fmt.Errorf("the reported logon SID %s is not the token's %s", final.LogonSID, st.logon))
	}
	if err := sameCwdReport(st.early, final); err != nil {
		return nil, err
	}
	if err := checkCwdReport(&s, final); err != nil {
		return nil, err
	}
	// The launcher's part is over: the watchdog stops before the program
	// is checked and resumed.
	wd.stop()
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
// succeeded, the SID matches, the working folder is allowed
// (checkCwdReport) and the hive check passes, writes the value to the
// secret pipe and closes it.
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
	early, err := reportRead(st.report)
	if err != nil {
		return refuse(StepLauncherReport, fmt.Errorf("the early report: %w", err))
	}
	if step := early.Failed(); step != "" {
		return refuse(step, errors.New("the launcher reported the step failed"))
	}
	if early.Kind != launcher.KindEarly || early.LogonSID != st.logon {
		return refuse(StepLauncherReport, fmt.Errorf("the early report: kind %q, logon SID %s, the token's %s", early.Kind, early.LogonSID, st.logon))
	}
	// The working folder is decided on the early report before the value
	// leaves the service: a run refused here never has its secret in the
	// launcher. A refusal on the final report, or by the later checks of
	// the folder, comes after the hand-over; the program is still never
	// resumed.
	if err := checkCwdReport(&st.s, early); err != nil {
		return err
	}
	st.early = early
	if err := hiveCheck(st.s.RunnerSID); err != nil {
		return refuse(StepHive, err)
	}
	if err := secretWrite(st.secret.h, st.s.Value); err != nil {
		return refuse(StepSecretWrite, err)
	}
	if err := windows.FlushFileBuffers(st.secret.h); err != nil {
		return refuse(StepSecretWrite, err)
	}
	st.secret.close()
	return nil
}

// stdinWait bounds the wait for the stdin writer after the job is ended
// at the timeout; a var so a test can shorten it.
var stdinWait = 5 * time.Second

// writeStdin writes the stdin value before the run's deadline: past it,
// or once Spec.Stop is closed, the job is ended, which breaks the pipe,
// and the write is refused. A write cut at the deadline is refused at
// StepSecretWrite like any other failed write, answered run_failed with
// its text, not timed_out (chosen; not in the spec: the program is not
// known to have read its secret, so it is no run that went over its
// time). The
// writer writes its own copy of the value, wiped when it returns; one
// that has not returned within stdinWait is left to the cleanup
// (st.stdinDone), which keeps the pipe open until it has.
func (st *starter) writeStdin() error {
	buf := append([]byte(nil), st.s.Value...)
	done := make(chan error, 1)
	finished := make(chan struct{})
	st.stdinDone = finished
	h := st.pipes.inW
	go func() {
		err := writeAll(h, buf)
		clear(buf)
		done <- err
		close(finished)
	}()
	timer := time.NewTimer(time.Until(st.deadline))
	defer timer.Stop()
	var late error
	select {
	case err := <-done:
		st.stdinDone = nil
		return err
	case <-timer.C:
		late = errors.New("the program did not read its standard input within the run's time limit")
	case <-st.s.Stop:
		late = errors.New("the service is stopping, or the run's call ended")
		st.stopCut = true
	}
	st.readProcs()
	if err := windows.TerminateJobObject(st.job, 1); err != nil {
		late = errors.Join(late, fmt.Errorf("ending the job: %w", err))
	}
	select {
	case err := <-done:
		st.stdinDone = nil
		return errors.Join(late, err)
	case <-time.After(stdinWait):
		return errors.Join(late, errors.New("the writer has not returned"))
	}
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
	// From here the program's handle and the held folder are the
	// starter's: a refusal releases them as Run.End does, once the job's
	// end is confirmed (and the check's worker has returned).
	var hf heldFolder = held
	if heldWrap != nil {
		hf = heldWrap(hf, proc) // tests only
	}
	st.proc, st.held = proc, hf
	keepProc = true
	if s.Way == WayFile {
		if err := s.Folders.GrantSecret(st.logon); err != nil {
			return nil, refuse(StepSecretGrant, err)
		}
	}
	if s.Output != nil {
		// Read from the program's first byte, before any stdin write.
		st.outF = os.NewFile(uintptr(st.pipes.outR), "run-"+strconv.Itoa(s.Slot)+"-stdout")
		st.errF = os.NewFile(uintptr(st.pipes.errR), "run-"+strconv.Itoa(s.Slot)+"-stderr")
		st.pipes.outR, st.pipes.errR = 0, 0
		s.Output(st.outF, st.errF)
	}
	limit := s.Limit
	if limit == 0 {
		limit = s.Timeout
	}
	st.deadline = time.Now().Add(limit)
	// The stop is read once more right before the resume, as its own
	// step: a run whose call or service ended during the set-up, before
	// this read, is not resumed. A stop that comes between this read and
	// ResumeThread is not seen here; the run starts, and the wait's stop
	// ends it. The refusal is the stop's (StopCut), and nothing started.
	if s.Stop != nil {
		select {
		case <-s.Stop:
			st.stopCut = true
			return nil, refuse(StepProgramResume, ErrStoppedBeforeResume)
		default:
		}
	}
	if n, err := programResume(th); err != nil || n != 1 {
		// A count of 0 says the thread was already running; with an error
		// the count is unknown: either way the program may have run.
		return nil, &Error{Step: StepProgramResume, Started: err != nil || n == 0,
			Err: fmt.Errorf("ResumeThread: %d, %v", n, err)}
	}
	checked, err := launcher.CwdAfterResume(proc, st.job, rep)
	if err != nil {
		// The job's end (and so Pending, and the text) is decided by the
		// cleanup, which waits for the worker.
		st.checked = checked
		return nil, &Error{Step: StepCwdAfterResume, Started: true, Err: err}
	}
	if s.Way == WayStdin {
		if err := st.writeStdin(); err != nil {
			st.checked = checked
			return nil, &Error{Step: StepSecretWrite, Started: true, Err: err}
		}
	}
	windows.CloseHandle(st.pipes.inW)
	st.pipes.inW = 0
	if st.outF == nil {
		st.outF = os.NewFile(uintptr(st.pipes.outR), "run-"+strconv.Itoa(s.Slot)+"-stdout")
		st.errF = os.NewFile(uintptr(st.pipes.errR), "run-"+strconv.Itoa(s.Slot)+"-stderr")
	}
	run := &Run{
		PID:       rep.PID,
		Stdout:    st.outF,
		Stderr:    st.errF,
		EntryName: hf.EntryName(), Logon: st.logon, GoneAfter: st.goneAfter, Deadline: st.deadline,
		job: st.job, proc: proc, held: hf, checked: checked,
		ws: st.ws, desk: st.desk,
	}
	// Handed to the Run.
	st.pipes.outR, st.pipes.errR, st.job, st.ws, st.desk, st.granted = 0, 0, 0, 0, 0, false
	st.outF, st.errF = nil, nil
	st.proc, st.held = 0, nil
	return run, nil
}

// cleanup removes what a refused start made: the job ended and
// confirmed empty, the check's worker returned, the grants revoked, the
// station entry and desktop removed, the pipes and token closed, and the
// record kept if it could not be cleared. An error means some of it is
// left: the slot stays out of use. It may be called again: what is done
// is not done twice.
func (st *starter) cleanup() error {
	var errs []error
	st.readProcs()
	if st.job != 0 {
		if err := endJob(st.job, 5*time.Second); err != nil {
			errs = append(errs, err)
		} else {
			windows.CloseHandle(st.job)
			st.job = 0
		}
	}
	if st.checked != nil {
		if closedWithin(st.checked, workerWait) {
			st.checked = nil
		} else {
			errs = append(errs, errors.New("the check after the resume's worker has not returned"))
		}
	}
	if st.stdinDone != nil {
		if closedWithin(st.stdinDone, workerWait) {
			st.stdinDone = nil
		} else {
			errs = append(errs, errors.New("the stdin writer has not returned"))
		}
	}
	// As in Run.End: the held folder and the program's handle only once
	// the job's end is confirmed and the worker has returned.
	if st.job == 0 && st.checked == nil {
		if st.held != nil && !st.linkRead {
			st.link, st.tag, st.linkErr = st.held.BecameLink()
			st.linkRead = true
		}
		if st.held != nil {
			if err := st.held.Close(); err != nil {
				errs = append(errs, err)
			} else {
				st.held = nil
			}
		}
		if st.proc != 0 {
			windows.CloseHandle(st.proc)
			st.proc = 0
		}
	}
	if st.record && st.pi.Process == 0 {
		// No launcher was made, or its handles are closed after its end
		// was confirmed: the record is cleared (again).
		if err := st.s.Record.Clear(st.s.Slot); err == nil {
			st.record = false
		}
	}
	if st.pi.Process != 0 {
		if st.record {
			// The launcher was created: its end is confirmed by a wait on
			// the create's handle before the record is cleared.
			_ = windows.TerminateProcess(st.pi.Process, 1)
			if ev, err := windows.WaitForSingleObject(st.pi.Process, 5000); err == nil && ev == windows.WAIT_OBJECT_0 {
				if err := st.s.Record.Clear(st.s.Slot); err == nil {
					st.record = false
				}
			}
		}
		if !st.record {
			windows.CloseHandle(st.pi.Thread)
			windows.CloseHandle(st.pi.Process)
			st.pi.Thread, st.pi.Process = 0, 0
		}
	}
	if st.record {
		errs = append(errs, errors.New("the durable record is not cleared"))
	}
	if st.granted {
		if err := st.s.Folders.Revoke(st.logon); err != nil {
			errs = append(errs, fmt.Errorf("revoking the run's grants: %w", err))
		} else {
			st.granted = false
		}
	}
	errs = append(errs, removeDesk(&st.ws, &st.desk, st.logon)...)
	st.report.close()
	st.secret.close()
	if st.pipes != nil && st.stdinDone == nil {
		st.pipes.close()
	}
	// Outputs given to Spec.Output: closed so the caller's reads end.
	// On Windows, os.File.Close on a pipe cancels a read in progress
	// (CancelIoEx) and then waits for that read to return. With the
	// job's end confirmed the close is done here; otherwise it is done
	// in a goroutine, so the cleanup never waits on a reader.
	for _, f := range []**os.File{&st.outF, &st.errF} {
		if *f == nil {
			continue
		}
		if st.job == 0 {
			(*f).Close()
		} else {
			go (*f).Close()
		}
		*f = nil
	}
	if st.tok != 0 {
		st.tok.Close()
		st.tok = 0
	}
	return errors.Join(errs...)
}

// checkTaskDeny is taskdeny.Check for the runner's SID, as a string.
func checkTaskDeny(runner string) error {
	sid, err := windows.StringToSid(runner)
	if err != nil {
		return fmt.Errorf("the runner's SID %q: %w", runner, err)
	}
	return taskdeny.Check(sid)
}
