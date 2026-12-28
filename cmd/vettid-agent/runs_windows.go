//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/files"
	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/redact"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
	"github.com/vettid/vettid-agent/internal/share"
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

// localSID and startProgram are runner.LocalSID and runstart.Start;
// variables so a test can stand in for the runner account and the start.
var (
	localSID     = runner.LocalSID
	startProgram = runstart.Start
	// beforeLaunch runs just before the pre-launch stop check; a test
	// stops the service there.
	beforeLaunch = func(*serviceSlots) {}
	// writeInputs and readOutputs are runfolders.Run's WriteInputs and
	// ReadOutputs; variables so a test can refuse a write.
	writeInputs = (*runfolders.Run).WriteInputs
	readOutputs = (*runfolders.Run).ReadOutputs
	// leaseDone ends a lease (runslots.Lease.Done, or DoneUnusable when
	// why is not nil), and runWait is a started run's Wait; variables so a
	// test can tell the end's result apart from a refusal's own fields,
	// and run a stand-in program.
	leaseDone = func(lease *runslots.Lease, r *runstart.Run, startErr, why error) (runstart.EndResult, error) {
		if why != nil {
			return lease.DoneUnusable(r, startErr, why)
		}
		return lease.Done(r, startErr)
	}
	runWait = func(r *runstart.Run) func(time.Duration) (uint32, error) { return r.Wait }
)

// runFiles is what a run is handed and hands back (AGENT-PLAN A3.10d):
// the inputs, received by the service, written read-only into work\in
// before the start; the names of work\out's files read back once the
// run's job is confirmed empty and closed; and the value each output's
// bytes are redacted for. The stub (the member) reads the inputs from
// and writes the outputs to the member's folders; the service never
// opens a member folder.
type runFiles struct {
	Inputs  []files.Input
	Outputs []string
	Redact  redact.Set
	// OnStart, if set, is called once the program's start is confirmed
	// (Start returned a run), before the wait.
	OnStart func()
}

// maxRunOutput bounds what a run's outcome keeps of each of standard
// output and standard error (AGENT-PLAN §4.9, "The output"); what comes
// after it is read and dropped, so the program never blocks on a full
// pipe.
const maxRunOutput = 1 << 20

// readerWait bounds the wait for each output's reader after Done: past it
// that pipe is closed under its reader (chosen).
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
	// service stopped (or the caller ended) and the job was ended, or the
	// run was not launched. WaitErr: the wait failed.
	TimedOut bool
	Stopped  bool
	WaitErr  error
	// OwnStop: the run was stopped by the end of the context it was
	// started under (launch's ctx), before its launch, while it ran, or
	// while its standard input was written: that context ended while the
	// service's run context still ran, or the member's abort ended it
	// first, even if the service's stop began after (serviceSlots.ownStop).
	// Which context that is, and so why it ended, is the caller's to say. Processes is how many processes the run's job held
	// when its end began (runstart.EndResult.Processes, or Error's for a
	// refusal after the resume; -1 not known, 0 for a run not launched),
	// and EndConfirmed says the job's end is confirmed (or nothing was
	// launched).
	OwnStop      bool
	Processes    int
	EndConfirmed bool
	// RefusalSettled: for a refusal after Start (Err a *runstart.Error),
	// its cleanup was finished when Done returned, as Done read it under
	// the slots' lock; false when Done did not say so (pending, the safe
	// answer). The refusal's own Pending is not read after Done: Tidy's
	// Finish may clear it meanwhile.
	RefusalSettled bool
	// LinkRead says the held working folder has been read after the job
	// ended (Done's runstart.EndResult): until then BecameLink, Tag and
	// LinkErr say nothing, and the folder is not known clean (a refusal
	// whose cleanup is still pending). A folder that became a link means
	// the run's results need the folder warning.
	LinkRead   bool
	BecameLink bool
	Tag        uint32
	LinkErr    error
	// Output is the program's standard output and ErrOutput its standard
	// error, read apart, each at most maxRunOutput, then redacted and cut
	// to maxAnswerOutput as UTF-8 (answerOutput); Truncated says more of
	// either was dropped, a reader was cut off, or the cut dropped bytes
	// (what is returned is then shorter than what was written, less what
	// redaction replaced).
	Output, ErrOutput []byte
	Truncated         bool
	// Redacted counts the occurrences of the value's forms replaced in
	// the two (the answer's `redacted`).
	Redacted int
	// Outputs is what the copy-back made of each named output (read,
	// checked and redacted), in the order named; nil when none was read,
	// and FilesErr then says why when outputs were named.
	Outputs  []files.Output
	FilesErr error
	// Err is why the run did not start, or why its end is not confirmed
	// (the slot then stays out of use until Tidy confirms it); it also
	// carries why the slot is out of use after the run, once.
	Err error
}

// preparedRun is a run set up and not yet started.
type preparedRun struct {
	lease *runslots.Lease
	spec  runstart.Spec
	gen   string
	// prog holds the program file open with read-only sharing until
	// Start has returned: closed, it could be rewritten in place, keeping
	// its file id, and the image check would pass on other bytes.
	prog *runs.Program
	// shared is the share a member-folder cwd is in; "" for work/.
	shared string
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
// at the start is (runslots.Passwords.Begin, then End once LogonUser
// returns, through Spec.AfterLogon): a lasting refusal of the password
// marks it refused and makes the slot unusable; one for now (the
// account's own state) makes it unusable until the next start; a mark
// left behind makes it unusable. A slot made unusable is made so by
// Done itself (DoneUnusable). A pair stored since the start is not used
// before the next start. A batch file is refused here: its command line
// is A3.8b's.
func (ss *serviceSlots) startRun(ctx context.Context, h holder, program string, args []string, timeout time.Duration) runOutcome {
	return ss.startRunFiles(ctx, h, program, args, timeout, runFiles{})
}

// copyBack is a run's copy-back of its outputs: read reads them in the
// slot's end, under the slots' lock (runslots.Lease.AfterEnd; bounded by
// the caps, and no wait on another handle), and finish redacts what was
// read into the outcome after Done, out of the lock.
type copyBack struct {
	names  []string
	redact redact.Set
	runner string
	out    []files.Output
	err    error
}

func (c *copyBack) read(r *runfolders.Run) {
	c.out, c.err = readOutputs(r, c.names, c.runner)
}

func (c *copyBack) finish(o *runOutcome) {
	if c.err != nil {
		o.FilesErr = fmt.Errorf("no output was read: %w", c.err)
		return
	}
	if c.out != nil {
		files.RedactOutputs(c.out, c.redact)
		o.Outputs = c.out
	}
}

// startRunFiles is startRun with files handed in and out (runFiles;
// AGENT-PLAN A3.10d). The inputs and output names are checked before a
// slot is taken; the inputs are written into the run's work\in before
// the start (runstart.Start's grants then give the program read and
// execute on them, nothing more), and a refused write stops the run
// before it starts. The outputs are read in the slot's end, only once the
// job is confirmed empty and closed (runslots.Lease.AfterEnd), on handles
// that follow no link, then redacted. Nothing is read for a run that did
// not start or whose end is not confirmed.
func (ss *serviceSlots) startRunFiles(ctx context.Context, h holder, program string, args []string, timeout time.Duration, fl runFiles) (o runOutcome) {
	if len(fl.Outputs) > 0 {
		defer func() {
			if o.Outputs == nil && o.FilesErr == nil {
				o.FilesErr = errors.New("no output was read: the run did not start, or its end is not confirmed")
			}
		}()
	}
	if err := files.CheckInputs(fl.Inputs); err != nil {
		return runOutcome{Err: fmt.Errorf("the inputs: %w", err)}
	}
	if len(fl.Outputs) > 0 {
		if err := files.CheckOutputNames(fl.Outputs); err != nil {
			return runOutcome{Err: fmt.Errorf("the outputs: %w", err)}
		}
		// A Set that redacts nothing would hand the outputs back as they
		// are: none is read without one (chosen; not in the spec).
		if fl.Redact.Empty() {
			return runOutcome{Err: errors.New("the outputs: there is no value to redact them for")}
		}
	}
	pr, o, ok := ss.prepareRun(ctx, h, program, args)
	if !ok {
		return o
	}
	return ss.launch(ctx, h, pr, timeout, fl, o)
}

// launch is startRunFiles' part after prepareRun (apart, so a caller can
// do more between the two): the inputs handed in,
// the start (pr.spec, its secret included), the wait, Done, and the
// outputs read. o is prepareRun's outcome. It owns pr: every path ends
// it.
func (ss *serviceSlots) launch(ctx context.Context, h holder, pr preparedRun, timeout time.Duration, fl runFiles, prep runOutcome) (o runOutcome) {
	// Named: the copy-back's finish (deferred below) writes the outcome
	// returned.
	o = prep
	defer ss.runs.Done()
	defer time.AfterFunc(answerKept, h.Release)
	slot := pr.lease.Slot()
	if len(fl.Outputs) > 0 {
		cb := &copyBack{names: fl.Outputs, redact: fl.Redact, runner: pr.spec.RunnerSID}
		pr.lease.AfterEnd(cb.read)
		defer cb.finish(&o)
	}
	if err := writeInputs(pr.lease.Folders, fl.Inputs); err != nil {
		pr.prog.Close()
		clear(pr.spec.Password)
		unusable := ss.endChecked(pr.gen, slot, "")
		_, derr := ss.done(pr.lease, nil, nil, unusable)
		o.Err = errors.Join(fmt.Errorf("the inputs could not be handed in: %w", err), derr)
		return o
	}

	logonSeen := false
	var unusable error
	pr.spec.AfterLogon = func(code uint32, err error) {
		logonSeen = true
		unusable = ss.logonOutcome(pr.gen, slot, pr.spec.RunnerName, code, err)
	}
	// Checked again just before the launch: a stop meanwhile starts
	// nothing.
	beforeLaunch(ss)
	if ctx.Err() != nil || ss.runCtx.Err() != nil {
		pr.prog.Close()
		clear(pr.spec.Password)
		unusable = ss.endChecked(pr.gen, slot, "")
		_, derr := ss.done(pr.lease, nil, nil, unusable)
		o.Stopped, o.Err = true, errors.Join(errors.New("the service is stopping"), derr)
		o.OwnStop = ss.ownStop(ctx)
		o.EndConfirmed = true // nothing was launched
		return o
	}
	// Both outputs are read at once, from the program's first byte
	// (Spec.Output, before any stdin write): a program that fills the
	// pipe no one reads would block.
	readOut, readErr := make(chan outputRead, 1), make(chan outputRead, 1)
	var reading atomic.Bool
	pr.spec.Output = func(stdout, stderr *os.File) {
		reading.Store(true)
		go func() { readOut <- readOutput(stdout) }()
		go func() { readErr <- readOutput(stderr) }()
	}
	// The run's time limit is counted from just before the program's
	// resume (Start): the stdin write has until its end, and the wait
	// below what is left of it (Run.Deadline). The service's stop and the
	// call's end both cut the write short.
	pr.spec.Limit = timeout
	stopCtx, stopWrite := context.WithCancel(ctx)
	defer stopWrite()
	defer context.AfterFunc(ss.runCtx, stopWrite)()
	pr.spec.Stop = stopCtx.Done()
	r, err := startProgram(pr.spec)
	pr.prog.Close() // held until Start returned
	clear(pr.spec.Password)
	if !logonSeen {
		// Start refused before the logon: none was made, the mark goes.
		unusable = ss.endChecked(pr.gen, slot, "")
	}
	if err != nil {
		var re *runstart.Error
		o.Started = errors.As(err, &re) && re.Started
		// Decided now, before Done: a program cut while its standard
		// input was written (Spec.Stop) by its own context's end is
		// stopped as a running one is. A refusal of its own is not, even
		// if that context ends during the cleanup.
		o.OwnStop = re != nil && re.Started && re.StopCut && ss.ownStop(ctx)
		if errors.Is(err, runstart.ErrStoppedBeforeResume) {
			// A stop during the set-up, as one just before the launch:
			// nothing of the program ran.
			o.Stopped = true
			o.OwnStop = ss.ownStop(ctx)
		}
		unusable = errors.Join(unusable, ss.taskHoldOf(err, slot))
		// The held folder's read comes through Done: made in Start, or
		// by the cleanup Done finishes.
		res, derr := ss.done(pr.lease, nil, err, unusable)
		if res.LinkRead {
			o.LinkRead, o.BecameLink, o.Tag, o.LinkErr = true, res.BecameLink, res.Tag, res.LinkErr
		}
		o.Err = errors.Join(ss.cwdStepRefused(pr, re, err), derr)
		if re != nil {
			// From Done, which may have finished the refusal's cleanup,
			// read under the slots' lock.
			o.Processes, o.EndConfirmed = res.Processes, res.JobEnded
			o.RefusalSettled = res.RefusalSettled
		}
		if reading.Load() {
			// The starter closed the outputs it gave: the readers end, and
			// what they read (which may hold the value) is cleared.
			discardOutput(readOut, readerWait)
			discardOutput(readErr, readerWait)
		}
		return o
	}
	// Each output has one close, shared by the end of this function and
	// a reader cut off below.
	closeOut := sync.OnceFunc(func() { r.Stdout.Close() })
	closeErr := sync.OnceFunc(func() { r.Stderr.Close() })
	defer closeOut()
	defer closeErr()
	o.Started = true
	if fl.OnStart != nil {
		fl.OnStart()
	}
	if err := pr.lease.Started(r); err != nil {
		ss.log.Warn("a run's start could not be marked", "slot", slot, "err", err)
	}
	if !reading.Load() {
		go func() { readOut <- readOutput(r.Stdout) }()
		go func() { readErr <- readOutput(r.Stderr) }()
	}
	o.apply(waitRun(ctx, ss.runCtx, runWait(r), waitStep, r.Deadline))
	o.OwnStop = o.Stopped && ss.ownStop(ctx)
	res, derr := ss.done(pr.lease, r, nil, unusable)
	o.Processes, o.EndConfirmed = res.Processes, res.JobEnded
	if !o.Exited && res.Exited {
		o.Exited, o.Exit = true, res.ExitCode
	}
	o.LinkRead, o.BecameLink, o.Tag, o.LinkErr = res.LinkRead, res.BecameLink, res.Tag, res.LinkErr
	o.Err = derr
	// The two waits run one after the other, so the second has had the
	// first's time too: neither waits less than readerWait.
	rd := awaitOutput(readOut, closeOut, readerWait)
	re := awaitOutput(readErr, closeErr, readerWait)
	// Cleared whatever happens below (answerOutput clears them too).
	defer clear(rd.b)
	defer clear(re.b)
	// A stream is all the program wrote only when it was read to its end
	// and the program exited by itself: a killed program may have been
	// mid-write.
	// Nothing of the run was left for the end to kill: no child still
	// writing got a clean end of file from it.
	whole := o.Exited && !o.TimedOut && !o.Stopped && res.JobEmpty
	var nOut, nErr int
	var cutOut, cutErr bool
	o.Output, nOut, cutOut = answerOutput(fl.Redact, rd.b, whole && !rd.truncated)
	o.ErrOutput, nErr, cutErr = answerOutput(fl.Redact, re.b, whole && !re.truncated)
	o.Redacted = nOut + nErr
	o.Truncated = rd.truncated || re.truncated || cutOut || cutErr
	return o
}

// maxAnswerOutput bounds each of standard output and standard error in a
// run's answer, after redaction (AGENT-PLAN §4.9, "The output").
const maxAnswerOutput = 64 << 10

// answerOutput is what a run's answer holds of one stream read (raw, at
// most maxRunOutput; complete says it is all the program wrote). Each
// position is a position in raw:
//  1. the whole occurrences of set's forms in raw as read, and in raw
//     as UTF-8 two ways: each invalid byte replaced with U+FFFD (Go's
//     rule), and each maximal ill-formed subpart replaced with one
//     (Unicode §3.9, as .NET, Python, Rust and browsers do), either of
//     which can complete a value that holds U+FFFD; each widened to
//     whole characters of raw (a subpart's every byte), and those that
//     overlap joined: each is one mark, counted once;
//  2. when not complete, the start of what is unresolved at the end:
//     the earliest of a UTF-8 sequence raw ends before finishing, and the
//     longest end that could begin an occurrence (redact.Set.PartialTail)
//     of raw, or of either converted text before that sequence, moved
//     back to a character's start. Plain bytes
//     from it on are withheld; marks are kept wherever they are;
//  3. the plain bytes between marks as UTF-8, the marks as redact.Mark,
//     and the whole cut at a character's end to at most maxAnswerOutput
//     bytes. Marks are not scanned again.
//
// It says how many marks it gave, and whether what it returns is short
// of all the program wrote (not complete, or cut). raw, and every buffer
// between, sized exactly, is cleared: they may hold the value.
func answerOutput(set redact.Set, raw []byte, complete bool) ([]byte, int, bool) {
	defer clear(raw)
	// Not all the program wrote: said truncated, whatever is withheld.
	cut := !complete
	rm := newRuneMap(raw)
	defer rm.clear()
	// A capture that is UTF-8 already is its own conversion: one scan.
	conv := raw
	if len(rm.invalid) > 0 {
		conv = rm.convert(raw)
		defer clear(conv)
	}

	var marks []redact.Span
	rawSpans, _ := set.Spans(raw, len(raw))
	for _, sp := range rawSpans {
		if sp.Mark {
			marks = append(marks, redact.Span{Start: rm.startAtOrBefore(sp.Start), End: rm.startAtOrAfter(sp.End), Mark: true})
		}
	}
	if len(rm.invalid) > 0 {
		convSpans, _ := set.Spans(conv, len(conv))
		for _, sp := range convSpans {
			if sp.Mark {
				marks = append(marks, redact.Span{Start: rm.source(sp.Start), End: rm.sourceEnd(sp.End), Mark: true})
			}
		}
	}
	// By maximal subparts: another text only where a subpart is longer
	// than a byte.
	sm := newSubpartMap(raw, rm)
	defer sm.clear()
	var conv2 []byte
	if sm.longer {
		conv2 = sm.convert(raw)
		defer clear(conv2)
		convSpans, _ := set.Spans(conv2, len(conv2))
		for _, sp := range convSpans {
			if sp.Mark {
				marks = append(marks, redact.Span{Start: sm.source(sp.Start), End: sm.sourceEnd(sp.End), Mark: true})
			}
		}
	}
	marks = joinMarks(marks)

	hold := len(raw)
	if !complete {
		u := unfinishedRune(raw)
		hold = min(len(raw)-set.PartialTail(raw), u)
		// The converted text up to an unfinished sequence: converted, its
		// bytes would be U+FFFD, though the program was writing a character
		// the capture ends inside, so a form's start is looked for before
		// it.
		if len(rm.invalid) > 0 {
			cu := u + 2*rm.invalidBefore(u)
			if l := set.PartialTail(conv[:cu]); l > 0 {
				hold = min(hold, rm.source(cu-l))
			}
		}
		// The same by maximal subparts: one ends at or before u, whose
		// lead byte continues none.
		if sm.longer {
			cu := sm.convPos(u)
			if l := set.PartialTail(conv2[:cu]); l > 0 {
				hold = min(hold, sm.source(cu-l))
			}
		}
		hold = rm.startAtOrBefore(hold)
	}

	size, pos := 0, 0
	plainLen := func(from, to int) int {
		to = min(to, hold)
		if from >= to {
			return 0
		}
		return rm.convLen(from, to)
	}
	for _, m := range marks {
		size += plainLen(pos, m.Start) + len(redact.Mark)
		pos = m.End
	}
	size += plainLen(pos, len(raw))
	text := make([]byte, 0, size)
	defer clear(text[:cap(text)])
	appendPlain := func(from, to int) {
		to = min(to, hold)
		if from < to {
			text = rm.appendConv(text, raw, from, to)
		}
	}
	pos = 0
	for _, m := range marks {
		appendPlain(pos, m.Start)
		text = append(text, redact.Mark...)
		pos = m.End
	}
	appendPlain(pos, len(raw))

	end := len(text)
	if end > maxAnswerOutput {
		end = maxAnswerOutput
		for end > 0 && !utf8.RuneStart(text[end]) {
			end--
		}
		cut = true
	}
	return append(make([]byte, 0, end), text[:end]...), len(marks), cut
}

// joinMarks sorts marks by start and joins those that overlap; adjacent
// ones stay apart.
func joinMarks(marks []redact.Span) []redact.Span {
	slices.SortFunc(marks, func(a, b redact.Span) int { return a.Start - b.Start })
	var out []redact.Span
	for _, m := range marks {
		if k := len(out); k > 0 && m.Start < out[k-1].End {
			out[k-1].End = max(out[k-1].End, m.End)
			continue
		}
		out = append(out, m)
	}
	return out
}

// runeMap relates positions in b to its characters as utf8.DecodeRune
// reads them (an invalid byte is a character of one byte), and to b as
// UTF-8, where each invalid byte is U+FFFD, two bytes longer.
type runeMap struct {
	n       int
	starts  []uint64 // a bit per position in b, and len(b): a character starts there
	invalid []int    // positions of invalid bytes, ascending
}

func newRuneMap(b []byte) runeMap {
	rm := runeMap{n: len(b), starts: make([]uint64, len(b)/64+1)}
	for i := 0; i < len(b); {
		rm.starts[i>>6] |= 1 << (i & 63)
		c, w := utf8.DecodeRune(b[i:])
		if c == utf8.RuneError && w == 1 {
			rm.invalid = append(rm.invalid, i)
		}
		i += w
	}
	rm.starts[len(b)>>6] |= 1 << (len(b) & 63)
	return rm
}

// clear clears what the map says of b: where its characters start and
// which bytes are not UTF-8.
func (rm runeMap) clear() {
	clear(rm.starts)
	clear(rm.invalid)
}

func (rm runeMap) isStart(i int) bool { return rm.starts[i>>6]>>(i&63)&1 == 1 }

// startAtOrBefore and startAtOrAfter move i to a character's start.
func (rm runeMap) startAtOrBefore(i int) int {
	i = min(max(i, 0), rm.n)
	for !rm.isStart(i) {
		i--
	}
	return i
}

func (rm runeMap) startAtOrAfter(i int) int {
	i = min(max(i, 0), rm.n)
	for !rm.isStart(i) {
		i++
	}
	return i
}

// invalidBefore is how many invalid bytes are before position i of b.
func (rm runeMap) invalidBefore(i int) int {
	k, _ := slices.BinarySearch(rm.invalid, i)
	return k
}

// convLen is the length of b[from:to] as UTF-8; from and to are
// characters' starts.
func (rm runeMap) convLen(from, to int) int {
	return to - from + 2*(rm.invalidBefore(to)-rm.invalidBefore(from))
}

// source is the start of the character of b that the byte at position c
// of b as UTF-8 comes from.
func (rm runeMap) source(c int) int {
	// The last invalid byte whose U+FFFD starts at or before c.
	k := sort.Search(len(rm.invalid), func(k int) bool { return rm.invalid[k]+2*k > c }) - 1
	if k < 0 {
		return rm.startAtOrBefore(c)
	}
	if at := rm.invalid[k] + 2*k; c < at+utf8.RuneLen(utf8.RuneError) {
		return rm.invalid[k]
	}
	return rm.startAtOrBefore(c - 2*(k+1))
}

// sourceEnd is the end of the character of b that the byte before
// position e (> 0) of b as UTF-8 comes from.
func (rm runeMap) sourceEnd(e int) int {
	return rm.startAtOrAfter(rm.source(e-1) + 1)
}

// convert is b as UTF-8, in a buffer of exactly its size.
func (rm runeMap) convert(b []byte) []byte {
	return rm.appendConv(make([]byte, 0, rm.convLen(0, len(b))), b, 0, len(b))
}

// appendConv appends b[from:to] as UTF-8 to dst.
func (rm runeMap) appendConv(dst, b []byte, from, to int) []byte {
	for i := from; i < to; {
		c, w := utf8.DecodeRune(b[i:to])
		if c == utf8.RuneError && w == 1 {
			dst = utf8.AppendRune(dst, utf8.RuneError)
		} else {
			dst = append(dst, b[i:i+w]...)
		}
		i += w
	}
	return dst
}

// subpartMap relates positions in b to b as UTF-8 where each maximal
// ill-formed subpart (Unicode §3.9) is one U+FFFD: its every byte is an
// invalid byte of rm, a character of its own there.
type subpartMap struct {
	rm     runeMap
	n      int
	start  []int // each subpart's start in b, ascending
	end    []int // and its end
	shift  []int // len(start)+1: how much longer the text is than b before each subpart (and after the last)
	longer bool  // a subpart is longer than one byte
}

func newSubpartMap(b []byte, rm runeMap) subpartMap {
	sm := subpartMap{rm: rm, n: len(b)}
	// Only a subpart longer than a byte makes another text: none, and
	// nothing is built.
	count := 0
	for k := 0; k < len(rm.invalid); count++ {
		i := rm.invalid[k]
		n := redact.IllFormedSubpart(b[i:])
		sm.longer = sm.longer || n > 1
		for k < len(rm.invalid) && rm.invalid[k] < i+n {
			k++
		}
	}
	if !sm.longer {
		return sm
	}
	sm.start, sm.end, sm.shift = make([]int, 0, count), make([]int, 0, count), make([]int, 1, count+1)
	for k := 0; k < len(rm.invalid); {
		i := rm.invalid[k]
		n := redact.IllFormedSubpart(b[i:])
		sm.start = append(sm.start, i)
		sm.end = append(sm.end, i+n)
		sm.shift = append(sm.shift, sm.shift[len(sm.shift)-1]+utf8.RuneLen(utf8.RuneError)-n)
		for k < len(rm.invalid) && rm.invalid[k] < i+n {
			k++
		}
	}
	return sm
}

// clear clears where b's subparts are.
func (sm subpartMap) clear() {
	clear(sm.start)
	clear(sm.end)
	clear(sm.shift)
}

// convPos is the position in the text of position i of b, a
// character's start outside any subpart, or a subpart's start.
func (sm subpartMap) convPos(i int) int {
	k, _ := slices.BinarySearch(sm.start, i)
	return i + sm.shift[k]
}

// unitAt is the subpart whose U+FFFD holds the text's byte c, or -1, and
// the number of subparts that start before c.
func (sm subpartMap) unitAt(c int) (int, int) {
	k := sort.Search(len(sm.start), func(k int) bool { return sm.start[k]+sm.shift[k] > c })
	if k > 0 && c < sm.start[k-1]+sm.shift[k-1]+utf8.RuneLen(utf8.RuneError) {
		return k - 1, k
	}
	return -1, k
}

// source is the start of the character or subpart of b that the text's
// byte c comes from.
func (sm subpartMap) source(c int) int {
	u, k := sm.unitAt(c)
	if u >= 0 {
		return sm.start[u]
	}
	return sm.rm.startAtOrBefore(c - sm.shift[k])
}

// sourceEnd is the end of the character or subpart of b that the text's
// byte before e (> 0) comes from.
func (sm subpartMap) sourceEnd(e int) int {
	u, k := sm.unitAt(e - 1)
	if u >= 0 {
		return sm.end[u]
	}
	return sm.rm.startAtOrAfter(e - sm.shift[k])
}

// convert is the text, in a buffer of exactly its size.
func (sm subpartMap) convert(b []byte) []byte {
	out := make([]byte, 0, len(b)+sm.shift[len(sm.shift)-1])
	pos := 0
	for k, s := range sm.start {
		out = append(out, b[pos:s]...)
		out = utf8.AppendRune(out, utf8.RuneError)
		pos = sm.end[k]
	}
	return append(out, b[pos:]...)
}

// unfinishedRune is where a UTF-8 sequence that b ends before finishing
// starts (its lead byte is in the last three), len(b) for none.
func unfinishedRune(b []byte) int {
	for i := len(b) - 1; i >= 0 && i > len(b)-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				return i
			}
			return len(b)
		}
	}
	return len(b)
}

// done ends the lease, making the slot unusable for why in the same step
// when why is not nil.
func (ss *serviceSlots) done(lease *runslots.Lease, r *runstart.Run, startErr, why error) (runstart.EndResult, error) {
	return leaseDone(lease, r, startErr, why)
}

// prepareRun is startRun's part before the launch: reserveRun, then
// armRun with no secret. ok false: o says why, and nothing is left
// taken, held or open. ok true: the caller owns the lease, the hold, the
// program, the spec's password and one count of ss.runs (launch ends
// them all).
func (ss *serviceSlots) prepareRun(ctx context.Context, h holder, program string, args []string) (pr preparedRun, o runOutcome, ok bool) {
	rr, o, ok := ss.reserveRun(ctx, h, program)
	if !ok {
		return preparedRun{}, o, false
	}
	return ss.armRun(h, rr, args, nil, runSecret{}, o)
}

// reservedRun is a run reserveRun made: its slot taken, its program held
// and hashed, the service held. Nothing of the runner's password has
// been read and no logon attempt is marked yet (armRun does both).
type reservedRun struct {
	lease *runslots.Lease
	// path and sha are the program's resolved path and SHA-256, as held
	// (prog.Path, prog.SHA256): item.run's program and sha256.
	path, sha string
	prog      *runs.Program
	launcher  string
	vol       uint32
	idx       uint64
	gen       string
	// cwd, when set, is the run's member folder (toolRuns.Run): its share
	// is checked when the run is armed.
	cwd *memberCwd
}

// runSecret is the secret a run is armed with (AGENT-PLAN §4.9 "The
// secret"): its way (runstart.WayNone for none), its variable (WayEnv,
// WayFile) and its value, which the caller owns and clears after launch.
// For WayFile the value is written to the run's secret/ folder as
// secretFileName, and its path is put in the variable.
type runSecret struct {
	way   runstart.Way
	name  string
	value []byte
}

// secretFileName is the file a WayFile secret is written to, in the
// run's secret/ folder (chosen; not in the spec).
const secretFileName = "secret"

// reserveRun is the part of a run made before the vault is asked for
// its value (AGENT-PLAN §4.9: the slot is reserved before item.run is
// sent): under the read lock, the program held and hashed (refused for a
// batch file), the launcher there, a free slot taken (runslots.ErrNoFreeSlot
// when none is), the service held, and one count of ss.runs. ok false: o
// says why, and nothing is left taken, held or open. ok true: the caller
// ends it with armRun or releaseRun.
func (ss *serviceSlots) reserveRun(ctx context.Context, h holder, program string) (rr reservedRun, o runOutcome, ok bool) {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	if ss.slots == nil || ss.pws == nil {
		o.Err = errors.New("the service holds no run slots: " + ss.why)
		return
	}
	if ctx.Err() != nil || ss.runCtx.Err() != nil {
		o.Stopped, o.Err = true, errors.New("the service is stopping")
		return
	}
	// Held after a run account was found not denied scheduled tasks: the
	// hold this start latched, then the one kept in the store, read at
	// every run, so a slot busy when the hold began is held too.
	if why, held := ss.taskHeld(); held {
		o.Err = errors.New(why)
		return
	}
	p, err := runs.Prepare(program, "")
	if err != nil {
		o.Err = fmt.Errorf("the program: %w", err)
		return
	}
	vol, idx, batch := p.Image()
	if batch {
		p.Close()
		o.Err = errors.New("a batch file is not run here")
		return
	}
	launcher, err := launcherPath()
	if err == nil {
		_, err = os.Stat(launcher)
	}
	if err != nil {
		p.Close()
		o.Err = fmt.Errorf("the launcher: %w", err)
		return
	}
	lease, err := ss.slots.Take(false)
	if err != nil {
		p.Close()
		o.Err = noSlot(ss.slots, err)
		return
	}
	h.Hold()
	o.Slot = lease.Slot()
	ss.runs.Add(1)
	return reservedRun{lease: lease, path: p.Path, sha: p.SHA256, prog: p, launcher: launcher, vol: vol, idx: idx, gen: ss.gen}, o, true
}

// errTwoRunning and errSlotOutOfUse say why no slot was free
// (AGENT-PLAN §11 "Two programs running" and "A run slot out of use"):
// both slots in use, or one or both out of use.
var (
	errTwoRunning   = errors.New("both run slots are in use")
	errSlotOutOfUse = errors.New("no run slot can be used: a slot is out of use")
)

// errShareInProgress: a share command holds the slots.
var errShareInProgress = errors.New("a shared folder of this pairing is being changed; run it again once that ends")

// shareHoldRuns holds the run slots for a share op (runslots'
// HoldForShare), its refusal as a runBusyError.
func (ss *serviceSlots) shareHoldRuns() (func(), error) {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	if ss.slots == nil {
		return nil, &runBusyError{why: ss.why}
	}
	release, err := ss.slots.HoldForShare()
	var busy *runslots.ShareBusyError
	if errors.As(err, &busy) {
		return nil, &runBusyError{live: busy.Live}
	}
	if err != nil {
		return nil, &runBusyError{}
	}
	return release, nil
}

// noSlot adds to Take's error why no slot was free, when none was.
func noSlot(sl *runslots.Slots, err error) error {
	if errors.Is(err, runslots.ErrHeldForShare) {
		return errors.Join(errShareInProgress, err)
	}
	if !errors.Is(err, runslots.ErrNoFreeSlot) {
		return err
	}
	for _, st := range sl.Status() {
		if st.State == runslots.OutOfUse {
			return errors.Join(errSlotOutOfUse, err)
		}
	}
	return errors.Join(errTwoRunning, err)
}

// releaseRun gives back a run reserveRun made that is not armed (the
// vault did not answer with a value): the program, the slot (Done, with
// no logon made), the count of ss.runs and, after answerKept, the hold.
// It returns Done's error.
func (ss *serviceSlots) releaseRun(h holder, rr reservedRun) error {
	defer ss.runs.Done()
	defer time.AfterFunc(answerKept, h.Release)
	rr.prog.Close()
	_, err := ss.done(rr.lease, nil, nil, nil)
	return err
}

// armRun is the part of a run made once its value is there: under the
// read lock, the run's spec (runSpec: the runner's stored password,
// after its logon attempt is marked) with sec, its argv's {secret_file}
// arguments replaced for WayFile. o is reserveRun's outcome. It owns rr:
// ok false ends it (o says why); ok true hands it on in pr, for launch.
//
// A panic inside it (armGuard) gives back what reserveRun took for the
// run, the count of ss.runs and the hold, unless its refusal already
// had, closes the program, clears the runner's password (runSpec opens
// it last, so a panic before arm has it leaves none open), removes a
// secret file written and the logon attempt mark it began; the lease is left taken (what the run left is
// not known: the service's next start tidies the slot). The panic then
// goes on to the caller.
func (ss *serviceSlots) armRun(h holder, rr reservedRun, args []string, env []runs.Var, sec runSecret, o runOutcome) (pr preparedRun, _ runOutcome, ok bool) {
	g := &armGuard{}
	returned := false
	defer func() {
		if !returned {
			ss.abandonArming(h, rr, g)
		}
	}()
	pr, o, ok = ss.arm(h, rr, args, env, sec, o, g)
	returned = true
	return pr, o, ok
}

// armGuard is what arm has taken or made so far, for abandonArming.
type armGuard struct {
	gaveBack bool   // arm's refusal gave back the count and the hold
	secret   bool   // the secret's file was written
	password []byte // the runner's password, as runSpec read it
	// marked: runSpec began this run's logon attempt mark and has not
	// ended it. No logon is made while arming, so it goes again.
	marked bool
}

// abandonArming is armRun's cleanup when arm did not return (a panic):
// see armRun.
func (ss *serviceSlots) abandonArming(h holder, rr reservedRun, g *armGuard) {
	// Each step is deferred, so each runs however the ones before it go
	// (a deferred call runs even after an earlier one panicked): a second
	// panic in the file work must not keep the count (ss.runs.Wait would
	// hang), the hold, the program's handle or the attempt mark. They run
	// in the order written below, last to first.
	defer func() {
		if !g.gaveBack {
			g.gaveBack = true
			ss.runs.Done()
			time.AfterFunc(answerKept, h.Release)
		}
	}()
	defer ss.log.Error("a run was interrupted while it was armed; its slot stays taken until the service's next start", "slot", rr.lease.Slot())
	defer func() {
		if g.marked {
			// Only the mark this arming began: an older one may be a logon's.
			g.marked = false
			if err := ss.endChecked(rr.gen, rr.lease.Slot(), ""); err != nil {
				ss.log.Warn("an interrupted run's logon attempt mark could not be cleared", "slot", rr.lease.Slot(), "err", err)
			}
		}
	}()
	defer rr.prog.Close()
	defer func() {
		if g.secret {
			if err := removeSecret(rr.lease.Folders); err != nil {
				ss.log.Warn("an interrupted run's secret file could not be removed; the slot's tidy removes it", "slot", rr.lease.Slot(), "err", err)
			}
		}
	}()
	clear(g.password)
}

// removeSecret is runfolders.Run's RemoveSecret; a variable so a test can
// make it panic.
var removeSecret = (*runfolders.Run).RemoveSecret

// armHook, when set, is called by arm just before it hands the armed run
// on, and by a git command's start just before its starter; a test
// panics there.
var armHook func(*runstart.Spec)

// arm is armRun's body; g records what it took and made.
func (ss *serviceSlots) arm(h holder, rr reservedRun, args []string, env []runs.Var, sec runSecret, o runOutcome, g *armGuard) (pr preparedRun, _ runOutcome, ok bool) {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	fail := func(err error) (preparedRun, runOutcome, bool) {
		rr.prog.Close()
		o.Err = err
		// Marked before it is done, so a panic between the two cannot
		// have abandonArming give them back again.
		g.gaveBack = true
		ss.runs.Done()
		time.AfterFunc(answerKept, h.Release)
		return preparedRun{}, o, false
	}
	// Before anything of the start is made: a share command may hold the
	// slots since the reservation. The value is wiped by the caller, as
	// on any refused start.
	if err := rr.lease.Arm(); err != nil {
		_, derr := ss.done(rr.lease, nil, nil, nil)
		if errors.Is(err, runslots.ErrHeldForShare) {
			err = errors.Join(errShareInProgress, err)
		}
		return fail(errors.Join(err, derr))
	}
	// A member folder's share, read now: armed, the run holds off any
	// share command until its end (runslots), so the record read is the
	// one the run starts under.
	var within, shared string
	if rr.cwd != nil {
		var err error
		if within, shared, err = ss.shareFor(rr.cwd); err != nil {
			_, derr := ss.done(rr.lease, nil, nil, nil)
			return fail(errors.Join(err, derr))
		}
	}
	var secretPath string
	if sec.way == runstart.WayFile {
		path, err := rr.lease.Folders.WriteSecret(secretFileName, sec.value)
		if err != nil {
			_, derr := ss.done(rr.lease, nil, nil, nil)
			return fail(errors.Join(fmt.Errorf("the secret's file: %w", err), derr))
		}
		secretPath, g.secret = path, true
		args = runs.SubstituteSecretFile(args, path)
	}
	spec, slotBad, err := ss.runSpec(rr.lease, rr.launcher, rr.prog.Path, args, rr.vol, rr.idx, rr.gen, &g.marked)
	g.password = spec.Password
	if err != nil {
		if slotBad {
			// Done's error is the slot's out-of-use reason, err: once.
			_, derr := ss.done(rr.lease, nil, nil, err)
			if derr == nil {
				derr = err
			}
			return fail(derr)
		}
		_, derr := ss.done(rr.lease, nil, nil, nil)
		return fail(errors.Join(err, derr))
	}
	// AGENT-PLAN §4.9's order: the service's own variables and the
	// operator's --run-env (runSpec), then the request's env, then the
	// secret's variable. A request name equal to an operator's is
	// refused before the send (toolRuns.Run).
	for _, v := range env {
		spec.Env = append(spec.Env, v.Name+"="+v.Value)
	}
	switch sec.way {
	case runstart.WayEnv:
		spec.Way, spec.SecretName, spec.Value = runstart.WayEnv, sec.name, sec.value
	case runstart.WayStdin:
		spec.Way, spec.Value = runstart.WayStdin, sec.value
	case runstart.WayFile:
		spec.Way = runstart.WayFile
		spec.Env = append(spec.Env, sec.name+"="+secretPath)
	}
	if rr.cwd != nil {
		// / separates elements on Windows as \ does (VAULT-MESSAGING
		// §10.11): the launcher, which takes \ only, is given \; the
		// vault was sent the path as the agent wrote it.
		spec.Cwd = strings.ReplaceAll(rr.cwd.path, "/", `\`)
		spec.CwdWithin, spec.CwdEntry, spec.CwdShared, spec.ReadOnly = within, rr.cwd.entry.Path, shared, !rr.cwd.entry.Write
	}
	if armHook != nil {
		armHook(&spec)
	}
	return preparedRun{lease: rr.lease, spec: spec, gen: rr.gen, prog: rr.prog, shared: shared}, o, true
}

// endChecked removes slot's attempt mark of generation gen. If that fails
// it reads the mark back: gone, nil; still there, or not readable, why
// the slot is unusable, after cause (when not empty).
func (ss *serviceSlots) endChecked(gen string, slot int, cause string) error {
	err := endAttempt(ss.pws, gen, slot)
	if err == nil {
		return nil
	}
	ss.log.Warn("an attempt mark could not be cleared", "slot", slot, "err", err)
	sep := ""
	if cause != "" {
		sep = ", and "
	}
	switch m, _, merr := markOf(ss.pws, gen, slot); {
	case merr == nil && m == runslots.NotTried:
		return nil
	case merr == nil:
		return fmt.Errorf("%s%sits logon attempt mark could not be cleared, so it is not tried again until an administrator stores a new pair", cause, sep)
	default:
		return fmt.Errorf("%s%sthe removal of its logon attempt mark is unconfirmed; if the mark remains, it is not tried again until an administrator stores a new pair", cause, sep)
	}
}

// logonOutcome reads the run's logon (LogonUser's error number and error,
// through Spec.AfterLogon): it removes the slot's attempt mark once the
// logon's answer is known, and marks a lasting refusal refused. It
// returns why the slot is unusable after the run, nil when it is not.
func (ss *serviceSlots) logonOutcome(gen string, slot int, name string, code uint32, err error) error {
	if err == nil {
		return ss.endChecked(gen, slot, "")
	}
	le := &runner.LogonError{Name: name, Code: windows.Errno(code)}
	cause := strings.TrimSuffix(le.Error(), ".")
	if !le.Lasting() {
		if why := ss.endChecked(gen, slot, cause); why != nil {
			return why
		}
		return fmt.Errorf("%s; it is tried again at the service's next start", cause)
	}
	reason := cause + fmt.Sprintf("; an administrator stores a new pair (vettid-agent install --repair --name %s)", ss.n)
	if rerr := ss.pws.Refuse(gen, slot, reason); rerr != nil {
		// The attempt mark stays, so it is not tried again either.
		ss.log.Warn("a refused runner password could not be marked", "slot", slot, "err", rerr)
	}
	ss.log.Warn("a runner password was refused at a run", "slot", slot)
	return errors.New(reason)
}

// runSpec is the run's runstart.Spec for lease: the slot's runner and
// its stored password of generation gen (refused if the stored pair is
// another: it takes effect at the next start), whose attempt mark is
// written before it is opened; the launcher; an environment the service
// builds with the run's own profile folders (§3 (a)); and the run's work
// folder as its current directory. slotBad says a refusal is the slot's
// own (its runner, its mark, its password), so the slot goes unusable.
func (ss *serviceSlots) runSpec(lease *runslots.Lease, launcher, program string, args []string, vol uint32, idx uint64, gen string, marked *bool) (spec runstart.Spec, slotBad bool, err error) {
	slot := lease.Slot()
	sealed, ok, err := ss.pws.Load()
	switch {
	case err != nil || !ok:
		return runstart.Spec{}, false, fmt.Errorf("the runner passwords: %v (stored %v)", err, ok)
	case gen == "" || sealed.Generation != gen:
		return runstart.Spec{}, false, errors.New("the runner passwords were stored again since the service started; they take effect at its next start")
	}
	name, err := runner.Name(ss.n, slot)
	if err != nil {
		return runstart.Spec{}, true, err
	}
	sid, ok, err := localSID(ss.n, slot)
	if err != nil || !ok {
		return runstart.Spec{}, true, fmt.Errorf("slot %d's runner account: %v (there %v)", slot, err, ok)
	}
	switch mark, why, err := ss.pws.MarkOf(gen, slot); {
	case err != nil:
		return runstart.Spec{}, true, err
	case mark == runslots.Refused:
		return runstart.Spec{}, true, errors.New(why)
	case mark == runslots.Attempted:
		return runstart.Spec{}, true, errAttemptLeft
	}
	if err := ss.pws.Begin(gen, slot); err != nil {
		return runstart.Spec{}, true, fmt.Errorf("its logon attempt cannot be recorded, so it is not tried: %w", err)
	}
	*marked = true
	f := lease.Folders
	env := serviceRunEnv(f.Path, os.Getenv("SystemRoot"), os.Getenv("SystemDrive"), ss.run)
	cmd := []string{windows.EscapeArg(program)}
	for _, a := range args {
		cmd = append(cmd, windows.EscapeArg(a))
	}
	s := runstart.Spec{
		Slot: slot, RunnerName: name, RunnerSID: sid.String(), ServiceSID: ss.service,
		Launcher: launcher, LauncherDir: filepath.Dir(launcher), Env: env,
		Program: program, CmdLine: strings.Join(cmd, " "), Cwd: f.Path(runfolders.Work), CwdWithin: f.Path(runfolders.Work),
		ImageVolume: vol, ImageIndex: idx, Way: runstart.WayNone,
		Folders: f, Record: ss.slots.Records(), Log: ss.log,
	}
	// The password is opened last, and returned at once: nothing between
	// can panic with it open and out of the caller's reach.
	pw, err := sealed.Open(slot)
	if err != nil {
		// No logon was made: the mark goes (or says why it stays).
		*marked = false
		if why := ss.endChecked(gen, slot, err.Error()); why != nil {
			return runstart.Spec{}, true, why
		}
		return runstart.Spec{}, true, err
	}
	s.Password = pw
	return s, false, nil
}

// outputRead is what a run's output came to.
type outputRead struct {
	b         []byte
	truncated bool
}

// readOutput reads r to its end, keeping at most maxRunOutput: what comes
// after it is read and dropped, and says truncated. A read that fails
// before the end keeps what it read and says truncated too, so a cut
// output is never taken for the whole of it. What it reads may hold the
// value, so it goes only into buffers of its own, never grown or pooled:
// the one it returns (the caller clears it) and the drain's, cleared.
func readOutput(r io.Reader) outputRead {
	buf := make([]byte, maxRunOutput)
	n := 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if err == io.EOF {
			return outputRead{buf[:n], false}
		}
		if err != nil {
			return outputRead{buf[:n], true}
		}
	}
	drain := make([]byte, 32<<10)
	defer clear(drain)
	more := false
	for {
		m, err := r.Read(drain)
		more = more || m > 0
		if err == io.EOF {
			return outputRead{buf, more}
		}
		if err != nil {
			return outputRead{buf, true}
		}
	}
}

// discardOutput clears a reader's result that will not be used (a
// refused start's): received within wait, or, when its reader has not
// ended by then, as soon as it does.
func discardOutput(done <-chan outputRead, wait time.Duration) {
	select {
	case rd := <-done:
		clear(rd.b)
	case <-time.After(wait):
		go func() {
			rd := <-done
			clear(rd.b)
		}()
	}
}

// awaitOutput waits up to wait for the reader's result (done); past it,
// cut closes the output under the reader, and what it had read so far is
// kept, truncated.
func awaitOutput(done <-chan outputRead, cut func(), wait time.Duration) outputRead {
	select {
	case rd := <-done:
		return rd
	case <-time.After(wait):
		cut()
		rd := <-done
		rd.truncated = true
		return rd
	}
}

// apply copies how the run's wait ended into the outcome.
func (o *runOutcome) apply(w waitResult) {
	o.Exited, o.Exit, o.TimedOut, o.Stopped, o.WaitErr = w.exited, w.exit, w.timedOut, w.stopped, w.err
}

// waitResult is how a run's wait ended.
type waitResult struct {
	exited   bool
	exit     uint32
	timedOut bool
	stopped  bool
	err      error
}

// waitRun waits on a run (wait, its Run.Wait) a step at a time, until the
// program exits, the wait fails, ctx or stop ends, or deadline (the run's
// Run.Deadline) passes. Each wait is at most what is left until the
// deadline: with none left, it looks once (a wait of 0) and times out.
func waitRun(ctx, stop context.Context, wait func(time.Duration) (uint32, error), step time.Duration, deadline time.Time) waitResult {
	for {
		left := max(time.Until(deadline), 0)
		exit, err := wait(min(step, left))
		switch {
		case err == nil:
			return waitResult{exited: true, exit: exit}
		case !errors.Is(err, runstart.ErrNotExited):
			return waitResult{err: err}
		case ctx.Err() != nil || stop.Err() != nil:
			return waitResult{stopped: true}
		case !time.Now().Before(deadline):
			return waitResult{timedOut: true}
		}
	}
}

// shareFor is the share a member-folder cwd starts under (AGENT-PLAN
// §4.9 "A run in a member folder, Windows", steps 4 and 5): the finished
// share of this pairing that holds c.path, element by element with case
// kept, the drive letter aside. None is cwd_not_allowed, the
// working-folder text, or TextCwdCase when one holds it but for case. A
// record that can't be read, or in which two shares hold it (share never
// writes one), is run_failed, TextSharesUnreadable; the log says which.
// For a read-only entry, a share with write is TextCwdReadOnly. within is
// the deeper of the entry and the shared folder (both hold c.path, so one
// holds the other): the launcher's held folder must be in it.
func (ss *serviceSlots) shareFor(c *memberCwd) (within, shared string, err error) {
	rs, err := share.Load(ss.dir)
	if err != nil {
		return "", "", sharesUnreadable("shares_unreadable", fmt.Errorf("the record of shared folders: %w", err))
	}
	exact, folded := -1, false
	for i, r := range rs {
		switch {
		case !r.Usable() || !launcher.InFolder(c.path, r.Folder):
		case !launcher.InFolderExact(c.path, r.Folder):
			folded = true
		case exact >= 0:
			return "", "", sharesUnreadable("shares_overlap", fmt.Errorf("the record of shared folders: both %q and %q hold %q", rs[exact].Folder, r.Folder, c.path))
		default:
			exact = i
		}
	}
	switch {
	case exact < 0 && folded:
		return "", "", &cwdRefused{text: TextCwdCase, cause: "share_case", err: fmt.Errorf("%q is in a finished share of this pairing only if case is ignored", c.path)}
	case exact < 0:
		return "", "", cwdNotShared("not_shared", fmt.Errorf("%q is in no finished share of this pairing", c.path))
	}
	r := rs[exact]
	if !c.entry.Write && r.Write {
		return "", "", &cwdRefused{text: fmt.Sprintf(TextCwdReadOnly, c.entry.Path, r.Folder, ss.n), cause: "share_writable"}
	}
	within = c.entry.Path
	if len(r.Folder) > len(within) {
		within = r.Folder
	}
	return within, r.Folder, nil
}

// judgeShare is shareFor before the vault is asked, with nothing held:
// it only spares asking for a run that would be refused; the reading
// once the run is armed decides.
func (ss *serviceSlots) judgeShare(c *memberCwd) error {
	_, _, err := ss.shareFor(c)
	return err
}

// sharesUnreadable is the refusal of a run whose record of shared
// folders can't be read or contradicts itself.
func sharesUnreadable(cause string, err error) *cwdRefused {
	return &cwdRefused{code: runs.CodeRunFailed, text: TextSharesUnreadable, cause: cause, err: err}
}

// cwdStepRefused is err, a start's refusal, with AGENT-PLAN §4.9's code
// and text when the run's cwd is a member folder and the refusal is the
// folder's (steps 6 and 7): the launcher could not open it or refused
// its path (run_failed, TextCwdNotOpenable), its final path is outside
// the entry or the share (the working-folder text) or in one only if
// case is ignored (TextCwdCase), or the program's token may write in a
// read-only one (TextCwdReadOnly). Otherwise err, so a run in work/
// keeps its "could not be started safely" text.
func (ss *serviceSlots) cwdStepRefused(pr preparedRun, re *runstart.Error, err error) error {
	if pr.shared == "" || re == nil || re.Started {
		return err
	}
	switch re.Step {
	case launcher.StepCwd:
		return &cwdRefused{code: runs.CodeRunFailed, text: TextCwdNotOpenable, cause: "step_" + re.Step, err: err}
	case runstart.StepCwdOutside:
		return cwdNotShared("step_"+re.Step, err)
	case runstart.StepCwdCase:
		return &cwdRefused{text: TextCwdCase, cause: "step_" + re.Step, err: err}
	case runstart.StepReadOnlyWrite:
		return &cwdRefused{text: fmt.Sprintf(TextCwdReadOnly, pr.spec.CwdEntry, pr.shared, ss.n), cause: "step_" + re.Step, err: err}
	}
	return err
}
