//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
	"github.com/vettid/vettid-agent/internal/state"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

// serviceSlots is the service's run slots and the runner passwords they
// need (AGENT-PLAN A3.10c): opened at the service's start, before any
// client is served. Its lock is taken for reading by its calls (the
// runners op, status, the tick, and a run while it is set up, not across
// its wait), which go on side by side, each store having its own lock;
// for writing only by Close, after stopRuns has ended every run.
type serviceSlots struct {
	n, dir, service string
	log             *slog.Logger

	mu sync.RWMutex
	// pws is the runner passwords' store; nil if it could not be opened.
	pws *runslots.Passwords
	// slots is nil only when the slots themselves could not be opened
	// (why says so): the live query then answers an error. Otherwise a
	// slot with no usable password is out of use, with the reason.
	slots *runslots.Slots
	why   string
	// gitWhy, set at the start, is why git transfers are refused: the
	// runners' stat entries could not be given (gitStatRunners).
	gitWhy string
	// stateRefused says the state folder's check refused it (openSlots):
	// the service then stops before it reports itself running.
	stateRefused bool
	// gen is the password generation checked at the start (tryPasswords):
	// a run uses only it, and a pair stored since takes effect at the
	// next start.
	gen string
	// runCtx ends with stopRuns (the service's stop), which also waits
	// for every run (runs) to end before the slots close.
	runCtx    context.Context
	runCancel context.CancelFunc
	runs      sync.WaitGroup
	// memberMu guards memberCtx: the context the member's runs are
	// started under (memberRunCtx), within runCtx. abortMemberRuns ends
	// it, and the runs under it, when the member is found to be an
	// administrator; runs asked for after get a new one. memberClosed is
	// closed, after such an abort, once the member's link is closed and
	// what it kept cleared (memberRun).
	memberMu     sync.Mutex
	memberCtx    context.Context
	memberCancel context.CancelCauseFunc
	memberClosed chan struct{}
	// held is the task hold this start latched (holdTasks), set before
	// it is written to the store: a write that fails still holds runs.
	heldMu sync.Mutex
	held   string
	// run is the run configuration's settings (loadRunSettings), set at
	// the start before any client is served, and not changed after.
	run runSettings
}

// taskHoldOf holds runs (holdTasks) when err is a start refused because
// slot's run account is not denied scheduled tasks, and answers the
// hold's reason; nil for any other error. A run account found not denied
// holds every run, not only this one; folders that could not be read
// refuse this start only, since whether an entry is missing is not
// known. A run's start and a git command's share it.
func (ss *serviceSlots) taskHoldOf(err error, slot int) error {
	var re *runstart.Error
	if errors.As(err, &re) && re.Step == runstart.StepTaskDeny && errors.Is(re.Err, taskdeny.ErrMissing) {
		return ss.holdTasks(re.Err, slot)
	}
	return nil
}

// holdTasks holds runs after one was refused because a run account was
// not denied scheduled tasks (AGENT-SEPARATE-ACCOUNT §3). The hold is
// latched in memory first, then kept in the runner passwords' store, so
// a restart keeps it; install --repair or --upgrade ends it
// (clearTaskHold), once the service's own check of the entries passes.
// Every other slot is put out of use now. It returns why, for the refused run's slot. A hold
// that can't be written is logged; this start still holds runs by its
// latch.
func (ss *serviceSlots) holdTasks(cause error, slot int) error {
	// (chosen; not in the spec) The text names the ways out this release
	// has.
	why := fmt.Sprintf("runs are held: a run was refused because a run account is not denied scheduled tasks (%s); runs stay held until an administrator runs vettid-agent install --repair --name %s, which restores the entries, or removes this pairing and installs it again", taskdeny.Detail(cause), ss.n)
	ss.heldMu.Lock()
	ss.held = why
	ss.heldMu.Unlock()
	if err := ss.pws.HoldTasks(why); err != nil && !errors.Is(err, runfolders.ErrNotDurable) {
		ss.log.Warn("runs could not be kept held across a restart", "err", err)
	}
	reason := errors.New(why)
	for other := 1; other <= runslots.Count; other++ {
		if other == slot {
			continue
		}
		if err := ss.slots.Unusable(other, reason); err != nil {
			ss.log.Warn("a slot could not be put out of use for the hold", "slot", other, "err", err)
		}
	}
	return reason
}

// serviceProgramDir is the folder the service's program is in, the
// pairing's program folder; a variable so a test can give its own.
var serviceProgramDir = func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Dir(exe), nil
}

// upgradeHeld says whether an upgrade's hold on runs is there
// (channel.UpgradeHoldName, in the program folder, which only an
// administrator can change), and why; one whose presence can't be read
// counts as there.
func upgradeHeld(n string) (string, bool) {
	pd, err := serviceProgramDir()
	if err == nil {
		_, err = os.Lstat(filepath.Join(pd, channel.UpgradeHoldName))
	}
	switch {
	case err == nil:
		return fmt.Sprintf("runs are held: an upgrade or repair of this pairing is under way or stopped part way; runs stay held until an administrator runs vettid-agent install --repair --name %s (or the upgrade again) and it finishes", n), true
	case errors.Is(err, os.ErrNotExist):
		return "", false
	}
	return "runs are held: whether an upgrade or repair of this pairing is under way could not be read: " + err.Error(), true
}

// taskHeld says whether runs are held, and why: by an upgrade's hold, by
// this start's latch, or by the hold kept in the store.
func (ss *serviceSlots) taskHeld() (string, bool) {
	if why, held := upgradeHeld(ss.n); held {
		return why, true
	}
	ss.heldMu.Lock()
	why := ss.held
	ss.heldMu.Unlock()
	if why != "" {
		return why, true
	}
	return ss.pws.TaskHold()
}

// flushPasswords is Passwords.Flush; a variable so a test can make it fail.
var flushPasswords = (*runslots.Passwords).Flush

// errAttemptLeft is why a slot whose attempt mark is left is not used,
// at the start and at a run alike.
var errAttemptLeft = errors.New("an earlier logon with its stored password has no known answer, so it is not tried again; an administrator stores a new pair")

// setRunsEntries is runfolders.SetRunsEntries; a variable so a test can
// make it fail.
var setRunsEntries = runfolders.SetRunsEntries

// removeRunsEntries is runfolders.RemoveRunsEntries; a variable so a test
// can make it fail.
var removeRunsEntries = runfolders.RemoveRunsEntries

// checkLogon is runner.CheckLogon; a variable so a test can answer for
// the runner account.
var checkLogon = runner.CheckLogon

// endAttempt is runslots.Passwords.End; a variable so a test can make the
// attempt mark's removal fail.
var endAttempt = (*runslots.Passwords).End

// markOf is runslots.Passwords.MarkOf, for the read back after a failed
// End; a variable so a test can make that read fail.
var markOf = (*runslots.Passwords).MarkOf

// openSlots opens pairing n's run slots and runner passwords in its
// state directory dir (service is the service's SID): passwords in
// dir\runners, records in dir\records (as the elevated sweep reads them),
// run folders in dir\runs (chosen; not in the spec).
//
// The slots are always opened, so the crash records are resolved and the
// start pass runs (runslots.Open) whatever the passwords' state; a slot
// with no usable password is then kept out of use with the reason.
//
// Each stored password is tried once by a batch logon, and only after
// its attempt mark is written (runslots.Passwords.Begin); a password
// already marked refused, or whose attempt was left unanswered, is not
// tried. A wrong password (and an unknown refusal) is marked refused and
// its slot unusable until a new pair is stored; the account's own state
// (locked out, disabled, expired) keeps the slot out of use for this
// start only. So the service never retries a password against the
// account's lockout; and once one password of the pair is refused, the
// others are marked refused untried.
func openSlots(n, dir, service string, log *slog.Logger) *serviceSlots {
	ss := &serviceSlots{n: n, dir: dir, service: service, log: log}
	ss.runCtx, ss.runCancel = context.WithCancel(context.Background())
	// The state folder first, by the state package's own creation and
	// check (its private list): on a first start it does not exist yet.
	// A folder the check refuses holds nothing of the service's: no
	// password store, no slots, no logon and no recovery under it.
	if err := state.MakeDir(dir); err != nil {
		// Logged without the error's text, which names the folder.
		log.Warn("the state folder is refused")
		ss.why = "the state folder is refused: " + err.Error()
		ss.stateRefused = true
		return ss
	}
	unusable := map[int]error{}
	setAll := func(reason string) {
		for slot := 1; slot <= runslots.Count; slot++ {
			unusable[slot] = errors.New(reason)
		}
	}
	pws, err := runslots.OpenPasswords(filepath.Join(dir, "runners"), service)
	if err != nil {
		log.Warn("the runner passwords' folder cannot be opened", "err", err)
		setAll("the runner passwords cannot be read: " + err.Error())
	} else {
		ss.pws = pws
		// Held runs stay held across a restart: no logon is tried. An
		// upgrade's hold first: its new passwords may not be stored yet.
		if why, held := upgradeHeld(n); held {
			setAll(why)
		} else if why, held := pws.TaskHold(); held {
			setAll(why)
		} else {
			ss.tryPasswords(unusable, setAll)
		}
	}
	runs := filepath.Join(dir, "runs")
	// While git transfers are on: the runners' stat entries on runs and
	// runs\<n>, runs made owned by the service and judged
	// (SetRunsEntries). While they are off, runs is made and left as
	// before them; only stat entries an earlier start set are removed,
	// and a failure to remove them refuses nothing.
	var runners [runslots.Count]string
	if gitStatEntries {
		if err := runfolders.MakeRunsFolder(runs, service); err != nil {
			ss.why = "the run folders' folder cannot be made: " + err.Error()
			return ss
		}
		runners, ss.gitWhy = gitStatRunners(n, dir)
		if ss.gitWhy != "" {
			log.Warn("git transfers are refused", "why", ss.gitWhy)
		}
		var withEntry []string
		for _, r := range runners {
			if r != "" && !slices.Contains(withEntry, r) {
				withEntry = append(withEntry, r)
			}
		}
		if err := setRunsEntries(runs, service, withEntry); err != nil {
			ss.why = "the run folders' folder: " + err.Error()
			log.Warn("run slots not opened", "err", err)
			return ss
		}
	} else {
		if err := os.Mkdir(runs, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			ss.why = "the run folders' folder cannot be made: " + err.Error()
			return ss
		}
		if err := removeRunsEntries(runs); err != nil {
			log.Warn("the runners' stat entries on the run folders' folder were not removed", "err", err)
		}
	}
	s, err := runslots.Open(runslots.Config{RunsDir: runs, RecordsDir: filepath.Join(dir, "records"), ServiceSID: service, Runners: runners, Log: log})
	if err != nil {
		ss.why = "the run slots cannot be opened: " + err.Error()
		log.Warn("run slots not opened", "err", err)
		return ss
	}
	for slot := 1; slot <= runslots.Count; slot++ {
		reason, ok := unusable[slot]
		if !ok {
			continue
		}
		if err := s.Unusable(slot, reason); err != nil {
			// A slot that cannot be kept out of use must not be used: no
			// slots at all.
			log.Warn("a slot could not be kept out of use", "slot", slot, "err", err)
			s.Close()
			ss.why = fmt.Sprintf("slot %d could not be kept out of use: %v", slot, err)
			return ss
		}
	}
	ss.slots = s
	return ss
}

// tryPasswords tries each slot's stored password once, as openSlots
// says, recording in unusable each slot that cannot take a run.
func (ss *serviceSlots) tryPasswords(unusable map[int]error, setAll func(string)) {
	sealed, ok, err := ss.pws.Load()
	switch {
	case err != nil:
		setAll("the runner passwords cannot be read: " + err.Error())
		return
	case !ok:
		setAll("no runner passwords are stored yet")
		return
	}
	gen := sealed.Generation
	ss.gen = gen
	// A pair with one password refused is stale as a whole (the passwords
	// are stored and changed together): once one is refused, or left with
	// no known answer, or its mark can't be read, the rest are not tried,
	// at this start or a later one, so no other account takes a wrong
	// password toward its lockout (chosen; not in the spec).
	refused := 0
	for slot := 1; slot <= runslots.Count; slot++ {
		if m, _, err := ss.pws.MarkOf(gen, slot); err != nil || m != runslots.NotTried {
			refused = slot
			break
		}
	}
	for slot := 1; slot <= runslots.Count; slot++ {
		mark, why, err := ss.pws.MarkOf(gen, slot)
		switch {
		case err != nil:
			unusable[slot] = err
			continue
		case mark == runslots.Refused:
			unusable[slot] = errors.New(why)
			continue
		case mark == runslots.Attempted:
			unusable[slot] = errAttemptLeft
			continue
		case refused != 0:
			reason := fmt.Sprintf("not tried, since slot %d's password of the same pair was refused or has no known answer; an administrator stores a new pair (vettid-agent install --repair --name %s)", refused, ss.n)
			if err := ss.pws.Refuse(gen, slot, reason); err != nil {
				ss.log.Warn("an untried runner password could not be marked refused", "slot", slot, "err", err)
			}
			unusable[slot] = errors.New(reason)
			continue
		}
		if err := ss.pws.Begin(gen, slot); err != nil {
			unusable[slot] = fmt.Errorf("its logon attempt cannot be recorded, so it is not tried: %w", err)
			continue
		}
		pw, err := sealed.Open(slot)
		if err != nil {
			// No logon was made: the attempt mark goes.
			_ = ss.pws.End(gen, slot)
			unusable[slot] = err
			continue
		}
		lerr := checkLogon(ss.n, slot, pw)
		clear(pw)
		var le *runner.LogonError
		switch {
		case lerr == nil:
			// A mark left (read back by endChecked) makes the slot
			// unusable now: it would count as refused at the next start.
			if why := ss.endChecked(gen, slot, ""); why != nil {
				unusable[slot] = why
			}
		case errors.As(lerr, &le) && !le.Lasting():
			cause := strings.TrimSuffix(lerr.Error(), ".")
			if why := ss.endChecked(gen, slot, cause); why != nil {
				unusable[slot] = why
				break
			}
			unusable[slot] = fmt.Errorf("%s; it is tried again at the service's next start", cause)
		default:
			reason := strings.TrimSuffix(strings.TrimSpace(lerr.Error()), ".") + fmt.Sprintf("; an administrator stores a new pair (vettid-agent install --repair --name %s)", ss.n)
			if err := ss.pws.Refuse(gen, slot, reason); err != nil {
				// The attempt mark stays, so it is not tried again either.
				ss.log.Warn("a refused runner password could not be marked", "slot", slot, "err", err)
			}
			unusable[slot] = errors.New(reason)
			ss.log.Warn("a runner password was refused", "slot", slot)
			refused = slot
		}
	}
}

// memberRunCtx is the context a link's runs are started under: it ends
// with the service's stop (runCtx), or earlier with abortMemberRuns.
func (ss *serviceSlots) memberRunCtx() context.Context {
	ctx, _ := ss.memberRun()
	return ctx
}

// memberRun is memberRunCtx, and the channel closed once the link is
// closed after abortMemberRuns ended that context (its returned func).
func (ss *serviceSlots) memberRun() (context.Context, <-chan struct{}) {
	ss.memberMu.Lock()
	defer ss.memberMu.Unlock()
	if ss.memberCtx == nil {
		parent := ss.runCtx
		if parent == nil {
			parent = context.Background()
		}
		ss.memberCtx, ss.memberCancel = context.WithCancelCause(parent)
		ss.memberClosed = make(chan struct{})
	}
	return ss.memberCtx, ss.memberClosed
}

// abortMemberRuns ends every run started under memberRunCtx so far, as
// the service's stop does: each program's process tree is ended and its
// slot cleaned up by launch, and its output not shown. Runs asked for
// after it get a new context. Called when the member is found to be an
// administrator (chosen; not in the spec). The func it returns is
// called once the member's link is closed and what it kept cleared: the
// runs it ended log their end only then (AGENT-SEPARATE-ACCOUNT §3
// "Logs").
func (ss *serviceSlots) abortMemberRuns() (linkClosed func()) {
	ss.memberMu.Lock()
	cancel, closed := ss.memberCancel, ss.memberClosed
	ss.memberCtx, ss.memberCancel, ss.memberClosed = nil, nil, nil
	ss.memberMu.Unlock()
	if cancel != nil {
		cancel(errMemberRunsAborted)
	}
	return sync.OnceFunc(func() {
		if closed != nil {
			close(closed)
		}
	})
}

// errMemberRunsAborted is the cause abortMemberRuns ends the member's
// run context with. A context keeps its first cause: if the service's
// stop ended it first, the cause is the stop's, and an abort after that
// changes nothing.
var errMemberRunsAborted = errors.New("the member's runs were aborted")

// ownStop says a run under ctx was stopped by ctx's own end: ctx has
// ended, and either the member's abort ended it first, or the service's
// run context still runs. So a service stop that begins after the
// abort, while the run is being ended, keeps the run the abort's; one
// that came first does not become it (chosen; not in the spec). The
// abort's line can still be lost then: nothing waits for the run's
// goroutine before the service's Event Log closes, and no wait is added
// that the stop could not bound.
func (ss *serviceSlots) ownStop(ctx context.Context) bool {
	return ctx.Err() != nil && (errors.Is(context.Cause(ctx), errMemberRunsAborted) || ss.runCtx.Err() == nil)
}

// stopRuns ends every run in flight (their jobs are ended by Done) and
// waits until each has; no run starts after it.
func (ss *serviceSlots) stopRuns() {
	ss.runCancel()
	// A run being set up under the read lock has counted itself in runs
	// by the time the write lock is had; one set up after sees runCtx
	// ended and does not start.
	ss.mu.Lock()
	ss.mu.Unlock()
	ss.runs.Wait()
}

// Close ends the runs in flight (stopRuns), then releases the slots and
// the passwords' store.
func (ss *serviceSlots) Close() {
	ss.stopRuns()
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ss.slots != nil {
		ss.slots.Close()
		ss.slots = nil
	}
	if ss.pws != nil {
		ss.pws.Close()
		ss.pws = nil
	}
}

// setRunners stores the runners op's passwords as one new generation
// (the host's SetRunners). They take effect at the service's next start.
func (ss *serviceSlots) setRunners(pws [][]byte) error {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	if ss.pws == nil {
		return errors.New("the runner passwords' folder could not be opened at the service's start")
	}
	err := ss.pws.Set(pws)
	if errors.Is(err, runfolders.ErrNotDurable) {
		return fmt.Errorf("%w: %w", errRunnersMaybeStored, err)
	}
	return err
}

// clearTaskHold checks that each run account has its deny entries on
// the two scheduled-task folders, by this service's own check (the one
// each run makes), whether or not a hold is kept in the store; then ends
// that hold (the host's ClearTaskHold) and says whether there was one.
// This start's latch is kept: the hold ends at the next start.
func (ss *serviceSlots) clearTaskHold() (bool, error) {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	if ss.pws == nil {
		return false, errors.New("the runner passwords' folder could not be opened at the service's start")
	}
	_, held := ss.pws.TaskHold()
	for slot := 1; slot <= runslots.Count; slot++ {
		sid, ok, err := localSID(ss.n, slot)
		switch {
		case err != nil:
			return held, fmt.Errorf("slot %d's run account could not be looked up: %w", slot, err)
		case !ok:
			return held, fmt.Errorf("slot %d's run account is not there", slot)
		}
		if err := taskDenyCheck(sid); err != nil {
			return held, fmt.Errorf("slot %d's run account is not denied scheduled tasks (%s)", slot, taskdeny.Detail(err))
		}
	}
	if !held {
		return false, nil
	}
	if err := ss.pws.ClearTaskHold(); err != nil {
		return true, fmt.Errorf("the hold could not be ended: %w", err)
	}
	return true, nil
}

// taskDenyCheck is taskdeny.Check; a variable so a test can answer for
// the folders.
var taskDenyCheck = taskdeny.Check

// runnersStored reports whether a generation of runner passwords is in the
// store (the host's RunnersStored), whatever this start loaded. It is
// flushed first, under the host's runners lock: stored only once that
// succeeds, an error (not known) while it fails.
func (ss *serviceSlots) runnersStored() (bool, error) {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	if ss.pws == nil {
		return false, errors.New("the runner passwords' folder could not be opened at the service's start")
	}
	_, ok, err := ss.pws.Load()
	if err != nil || !ok {
		return ok, err
	}
	// Stored only once known durable: flushed before every "stored", as
	// a write before a restart may not have been (AGENT-PLAN A5.5). A
	// flush that fails answers not known.
	if err := flushPasswords(ss.pws); err != nil {
		return false, fmt.Errorf("the runner passwords are written, but whether they would outlast a power loss is not known: %w", err)
	}
	return true, nil
}

// lines is what status says of the run slots (the host's SlotLines):
// each slot's state after a Tidy, or why there are none (plain lines;
// chosen, not in the spec: the owner words the status texts).
func (ss *serviceSlots) lines() []string {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	if ss.slots == nil {
		return []string{"Runs: not set up: " + ss.why + "."}
	}
	var out []string
	for _, st := range ss.slots.Tidy() {
		switch st.State {
		case runslots.Free:
			out = append(out, fmt.Sprintf("Run slot %d: free.", st.Slot))
		case runslots.InUse:
			out = append(out, fmt.Sprintf("Run slot %d: in use.", st.Slot))
		default:
			out = append(out, fmt.Sprintf("Run slot %d: out of use: %s.", st.Slot, strings.TrimSuffix(st.Reason, ".")))
		}
	}
	return out
}

// tidyEvery is how often the service retries what keeps a slot out of
// use, while one is (chosen).
const tidyEvery = time.Minute

// startTick retries what keeps each out-of-use slot out of use, every
// every while a slot is, until ctx ends or the returned stop is called;
// stop waits for it to end, so the slots can be closed after it.
func (ss *serviceSlots) startTick(ctx context.Context, every time.Duration) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				ss.tidyIfOutOfUse()
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func (ss *serviceSlots) tidyIfOutOfUse() {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	if ss.slots == nil {
		return
	}
	for _, st := range ss.slots.Status() {
		if st.State == runslots.OutOfUse {
			ss.slots.Tidy()
			return
		}
	}
}
