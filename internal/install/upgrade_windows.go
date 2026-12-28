//go:build windows

package install

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
)

// UpgradeOptions is what Upgrade needs: the pairing's name, and the new
// program (the launcher is beside it).
type UpgradeOptions struct {
	Name    string
	Program string
	// SendRunners hands the run accounts' new passwords to the service,
	// asking it to end a hold on runs once its own check passes.
	SendRunners func(n string, pws [][]byte) (string, error)
	// CheckMember is the member's checks, as for Install the caller's
	// (nil: CheckMember).
	CheckMember func(Member) error
	// Say, if not nil, is given a line to show before a step that may
	// take a while (the question for a domain controller).
	Say func(string)

	// repair: Repair's run, with no program files (Program is unused).
	repair bool
}

// RepairOptions is what Repair needs: the pairing's name, and as for
// Upgrade the hand-over and the member's checks.
type RepairOptions struct {
	Name string
	// Program is the program the repair runs from: it must be the
	// installed one, so that a repair never pairs an installed program
	// with another version's checks and hand-over.
	Program     string
	SendRunners func(n string, pws [][]byte) (string, error)
	CheckMember func(Member) error
	// Say: as for Upgrade.
	Say func(string)
}

// Upgraded is what Upgrade did.
type Upgraded struct {
	Service    string
	ProgramDir string
	// Replaced lists the files put in place.
	Replaced []string
	// Answered is the service's answer to a hand-over that passed (it
	// says whether the service ended a hold it kept).
	Answered string
	// Later lists the old files Windows removes at the next restart (in
	// use, by a member's stub still running the old program).
	Later []string
	// Ended counts the run accounts' processes ended.
	Ended int
	// Recorded: the record of the run accounts' SIDs was written now (an
	// install from before it).
	Recorded bool
	// Shortcuts are the Start menu shortcuts written again.
	Shortcuts []string
	// Regranted: a repair gave the service's account back its one right,
	// SeAssignPrimaryTokenPrivilege, which had been taken off.
	Regranted bool
	// Note says what else the person should know.
	Note string
	// Member is the member account's name, once read, for Refusal.
	Member string
}

// The upgrade's outcomes other than success. Each wraps the inner error,
// which stays matchable.
var (
	// ErrUpgradeStopped: the upgrade stopped before it changed anything,
	// or put back what it changed; the connector is as it was.
	ErrUpgradeStopped = errors.New("the connector was not upgraded")
	// ErrUpgradeHalf: the upgrade changed the program files and could not
	// put them all back, or could not confirm the service stopped to do
	// so; the service's start stays disabled and runs stay held. The
	// error names what is where.
	ErrUpgradeHalf = errors.New("the connector's upgrade failed part way")
	// ErrUpgradeNoStart: the new program did not start as the service; the
	// old files were put back, and the connector is as it was.
	ErrUpgradeNoStart = errors.New("the new program does not start as the connector's service")
	// ErrUpgradeRunsHeld: the new program is in place and starts, but the
	// run accounts' new passwords or scheduled-task entries are not, or
	// the service kept a hold: runs stay held until upgrade is run again.
	ErrUpgradeRunsHeld = errors.New("the connector was upgraded, but its runs stay held")
	// ErrUpgradeUnknown: the service's answer to the hand-over was lost or
	// uncertain, so whether it holds the new passwords is not known; runs
	// stay held until upgrade is run again.
	ErrUpgradeUnknown = errors.New("the connector was upgraded, but whether the service holds the run accounts' new passwords is not known")
)

// The repair's outcomes other than success, as the upgrade's.
var (
	// ErrRepairStopped: the repair stopped before it changed anything,
	// or changed only what it set back; the connector is as it was.
	ErrRepairStopped = errors.New("the connector was not repaired")
	// ErrRepairHalf: the service did not start and could not be confirmed
	// stopped; its start stays disabled and runs stay held.
	ErrRepairHalf = errors.New("the connector's repair failed part way")
	// ErrRepairNoStart: the service did not start; the connector is as it
	// was.
	ErrRepairNoStart = errors.New("the connector's program does not start as its service")
	// ErrRepairRunsHeld: the run accounts' new passwords or entries are
	// not in place, or the service kept a hold: runs stay held.
	ErrRepairRunsHeld = errors.New("the connector's runs stay held")
	// ErrRepairUnknown: the service's answer to the hand-over was lost or
	// uncertain; runs stay held.
	ErrRepairUnknown = errors.New("whether the service holds the run accounts' new passwords is not known")
)

// outcomes are the errors one run of upgradeLocked returns: the
// upgrade's or the repair's.
type outcomes struct{ stopped, half, noStart, runsHeld, unknown error }

var (
	upgradeOutcomes = outcomes{ErrUpgradeStopped, ErrUpgradeHalf, ErrUpgradeNoStart, ErrUpgradeRunsHeld, ErrUpgradeUnknown}
	repairOutcomes  = outcomes{ErrRepairStopped, ErrRepairHalf, ErrRepairNoStart, ErrRepairRunsHeld, ErrRepairUnknown}
)

// ErrTasksStillHeld: the runner passwords were stored, but the service
// kept its hold on runs: its own check of the run accounts' scheduled-task
// entries did not pass.
var ErrTasksStillHeld = errors.New("runs stay held")

// Test seams for the upgrade, the real calls outside tests.
var (
	memberLookup   = lookupMember
	readConfig     = channel.ReadServiceConfig
	runnerProblems = func(name string) ([]string, error) {
		r, err := runner.Check(name)
		if err != nil {
			return nil, err
		}
		return r.Problems(), nil
	}
	recordRead  = readSIDRecord
	recordWrite = writeSIDRecord
	// programFileSDDL is the access the new program files are written
	// with, and holdSDDL the upgrade's hold's.
	programFileSDDL    = ownedByAdministrators
	holdSDDL           = "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;BU)"
	runnerNewPassword  = runner.SetNewPassword
	holdWrite          = writeHold
	holdUpdate         = updateHold
	holdRead           = readHold
	serviceDisabledNow = realServiceDisabledNow
	// sourceCheck checks the folder the new program is read from.
	sourceCheck = func(dir string) error { return adminOnlyFolders(dir) }
)

// Upgrade replaces pairing o.Name's program files with o.Program and the
// launcher beside it, the state staying (AGENT-PLAN A5.5): `install
// --upgrade`. Under the install lock, in this order:
//
//  1. checks, with nothing changed if one fails: the service is the one
//     install makes, its configuration reads and its member passes the
//     member checks again (for a repair, a domain member's own token
//     too, by the installed program; for an upgrade, a domain controller
//     answering for a domain member's domain), the program folder and the folders above it
//     are ones only an administrator can change, the run accounts are as
//     specified with the SIDs install recorded, and the new program and
//     launcher are read, without following a link, from a folder only an
//     administrator can change;
//  2. the upgrade's hold on runs written (channel.UpgradeHoldSuffix): the
//     service starts no run while it is there, across restarts;
//  3. the service's start disabled (so the member's agent can't start it
//     part way), the service stopped and confirmed stopped, and the run
//     accounts' processes ended;
//  4. each file written beside the old one and renamed over it, the old
//     one kept; the files in place and the folder's lists checked again;
//     then a domain member's own token checked by the new program, a
//     refusal putting the old files back (CheckMemberToken);
//  5. the start set back to on demand and the new program started as the
//     service: if it doesn't run, it is stopped, the old files are put
//     back (ErrUpgradeNoStart), and nothing else has changed; once it
//     runs, the old files are removed;
//  6. each run account given a new password, signed on as a batch job
//     with it, and its scheduled-task entries walked again with that
//     logon's token (the lead's call a1);
//  7. the new pair handed to the running service with the entries
//     restored (it ends a hold of its own only on its own check of them),
//     and the service stopped; the new pair takes effect at its next
//     start;
//  8. the upgrade's hold removed.
//
// A stop at 1 to 4 puts back what was changed and removes the hold
// (ErrUpgradeStopped); one that can't put the files back keeps the start
// disabled and the hold (ErrUpgradeHalf). A failure at 6 or 7 keeps the
// hold (ErrUpgradeRunsHeld; ErrUpgradeUnknown for a lost answer). An
// install from before the record of the run accounts' SIDs gets it at 1,
// once its run accounts pass the other checks.
func Upgrade(o UpgradeOptions) (Upgraded, error) {
	defer beginNotes()()
	oc := upgradeOutcomes
	if o.repair {
		oc = repairOutcomes
	}
	u := Upgraded{Service: channel.ServiceName(o.Name)}
	stop := func(format string, a ...any) (Upgraded, error) {
		return u, fmt.Errorf("%w: "+format, append([]any{oc.stopped}, a...)...)
	}
	if !channel.ValidName(o.Name) {
		return stop("%q is not a pairing's name", o.Name)
	}
	pf, err := knownFolder(windows.FOLDERID_ProgramFiles)
	if err != nil {
		return stop("the Program Files folder: %v", err)
	}
	u.ProgramDir = filepath.Join(pf, "VettID", o.Name)
	cfg, err := configPath(o.Name)
	if err != nil {
		return stop("the configuration file's path: %v", err)
	}
	// An install is there to upgrade: the lock's folder is not made.
	unlock, err := installLock(filepath.Dir(filepath.Dir(cfg)), false)
	if err != nil {
		return stop("%v", err)
	}
	err = upgradeLocked(o, cfg, &u)
	if err == nil {
		// The Start menu's shortcuts, both written again: a failure is
		// only said, the upgrade having passed.
		put, serr := refreshShortcuts(o.Name, u.ProgramDir)
		u.Shortcuts = put
		switch {
		case errors.Is(serr, errShortcutUnchecked):
			u.Note = joinNote(u.Note, fmt.Sprintf("A Start menu shortcut was written again, but the check that only an administrator can change it failed (%v).", serr))
		case programsRefusal(serr):
			// (chosen; not in the spec)
			// A repair runs only from the installed program.
			u.Note = joinNote(u.Note, "The Start menu shortcuts were not written again. "+programsGuidance(serr)+" Then write them again from the installed program, "+filepath.Join(u.ProgramDir, programName)+", with vettid-agent install --repair --name "+o.Name+". A repair gives the run accounts new passwords and ends runs in progress.")
		case serr != nil:
			u.Note = joinNote(u.Note, fmt.Sprintf("The Start menu shortcuts could not be written again (%v).", serr))
		}
	}
	if uerr := unlock(false); uerr != nil {
		u.Note = joinNote(u.Note, fmt.Sprintf("The install lock could not be released (%v).", uerr))
	}
	return u, err
}

// Repair gives pairing o.Name's run accounts a new pair of passwords and
// walks their scheduled-task entries again, the program files staying
// (AGENT-PLAN A5.5 part 7b): `install --repair`, the way out of a hold on
// runs. It is Upgrade's run without its files: the checks, the hold, the
// stop and sweep, the service started as it is, the new pair, the
// hand-over with the entries restored (the service ends a hold of its own
// only on its own check of them), and the hold removed. Its outcomes are
// the upgrade's, as ErrRepair*.
func Repair(o RepairOptions) (Upgraded, error) {
	return Upgrade(UpgradeOptions{Name: o.Name, Program: o.Program, SendRunners: o.SendRunners, CheckMember: o.CheckMember, Say: o.Say, repair: true})
}

func upgradeLocked(o UpgradeOptions, cfg string, u *Upgraded) (err error) {
	n := o.Name
	oc := upgradeOutcomes
	if o.repair {
		oc = repairOutcomes
	}
	stop := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{oc.stopped}, a...)...)
	}
	what := "upgrade"
	if o.repair {
		what = "repair"
	}

	// 1. The checks.
	exists, err := serviceExists(u.Service)
	switch {
	case err != nil:
		return stop("whether the service %s is there could not be read: %w", u.Service, err)
	case !exists:
		return stop("the service %s is not there: the pairing is not installed", u.Service)
	}
	if err := serviceCheck(u.Service, n); err != nil {
		return stop("the service %s is not as install makes it (%w), so nothing was touched", u.Service, err)
	}
	c, err := readConfig(n)
	if err != nil {
		return stop("the configuration file could not be read: %w", err)
	}
	m, err := memberLookup(c.Member)
	if errors.Is(err, errMemberNotNamed) {
		// A domain's SID Windows gave no name for: off the domain's
		// network that is what it answers, so the account may well be
		// there. Asked as before an upgrade; otherwise not checked.
		u.Member = c.Member
		um := Member{Name: c.Member, SID: c.Member}
		if aerr := askBeforeUpgrade(um, o.Say); aerr != nil {
			return stop("the member account %s: %w", c.Member, &memberRefused{aerr})
		}
		return stop("the member account %s: %w", c.Member, &memberRefused{fmt.Errorf("%w: Windows gave no name for its SID", ErrNotChecked)})
	}
	if errors.Is(err, ErrNotUser) {
		// Shown in install's words, named by its SID.
		u.Member = c.Member
		return stop("the member account %s: %w", c.Member, &memberRefused{err})
	}
	if err != nil {
		return stop("the member account %s could not be looked up: %w", c.Member, err)
	}
	u.Member = m.Name
	check := o.CheckMember
	if check == nil {
		check = CheckMember
	}
	if err := check(m); err != nil {
		return stop("the member account %s (%s) no longer passes install's checks: %w", m.Name, m.SID, &memberRefused{err})
	}
	// An upgrade for a domain member asks first whether a domain
	// controller answers for its domain: off the domain's network the
	// token check at step 4 could only refuse, after the service was
	// stopped and its runs ended.
	if !o.repair {
		if err := askBeforeUpgrade(m, o.Say); err != nil {
			return stop("the member account %s (%s) could not be checked: %w", m.Name, m.SID, &memberRefused{err})
		}
	}
	vettidPF := filepath.Dir(u.ProgramDir)
	for _, d := range []string{vettidPF, u.ProgramDir} {
		if err := notLink(d); err != nil {
			return stop("the program folder: %w", err)
		}
	}
	if err := adminOnlyAncestors(filepath.Dir(vettidPF)); err != nil {
		return stop("a folder above the program: %w", err)
	}
	if err := adminOnlyFolders(u.ProgramDir); err != nil {
		return stop("the program folder: %w", err)
	}
	// A domain member's own token, checked by the installed program, in
	// the folder just checked: here for a repair, which runs from that
	// program; for an upgrade, by the new program once it is in place
	// (step 4), with the old files put back if it refuses.
	if o.repair {
		note, err := checkMemberToken(m, filepath.Join(u.ProgramDir, programName))
		u.Note = joinNote(u.Note, note)
		if err != nil {
			return stop("the member account %s (%s) no longer passes install's checks: %w", m.Name, m.SID, &memberRefused{err})
		}
	}
	sids := map[int]*windows.SID{}
	for slot := 1; slot <= runner.Slots; slot++ {
		name, err := runner.Name(n, slot)
		if err != nil {
			return stop("%w", err)
		}
		sid, ok, err := runnerLocalSID(n, slot)
		switch {
		case err != nil:
			return stop("the run account %s could not be looked up: %w", name, err)
		case !ok:
			return stop("the run account %s is not there", name)
		}
		sids[slot] = sid
		p, err := runnerProblems(name)
		if err != nil {
			return stop("the run account %s could not be checked: %w", name, err)
		}
		if len(p) > 0 {
			return stop("the run account %s is not as install makes it: %s", name, strings.Join(p, "; "))
		}
	}
	var files map[string][]byte
	if !o.repair {
		if files, err = newFiles(o.Program, u.ProgramDir); err != nil {
			return stop("%w", err)
		}
	} else if err := repairChecks(o.Program, u.ProgramDir, filepath.Join(u.ProgramDir, channel.UpgradeHoldName)); err != nil {
		return stop("%w", err)
	}
	if o.SendRunners == nil {
		return stop("no way to hand the service the new passwords")
	}
	// A record missing (an install from before it) is written once the
	// hold is there: the checks change nothing.
	needRecord := false
	switch err := checkSIDRecord(u.ProgramDir, sids); {
	case errors.Is(err, errNoRecord):
		needRecord = true
	case err != nil:
		return stop("%w", err)
	}

	// The start as found, before anything changes it: kept in the hold
	// this attempt writes, so a later attempt that takes the hold over
	// sets it back as the first one found it.
	wasDisabled, err := serviceDisabledNow(u.Service)
	if err != nil {
		return stop("the service's start could not be read (%w)", err)
	}

	// 2. The hold on runs, in the program folder: written by this attempt,
	// or kept from an earlier one that stopped part way. It is removed on
	// success; on a stop that changed nothing (or put it all back), only
	// if this attempt wrote it.
	hold := filepath.Join(u.ProgramDir, channel.UpgradeHoldName)
	created, st, err := holdWrite(hold, holdState{startDisabled: wasDisabled})
	if err != nil {
		return stop("the upgrade's hold on runs %s: %w", hold, err)
	}
	keepHold := true
	defer func() {
		if keepHold {
			return
		}
		if herr := removeIfThere(hold); herr != nil {
			err = errors.Join(err, fmt.Errorf("%w: the upgrade's hold on runs %s could not be removed, so runs stay held: %w", oc.runsHeld, hold, herr))
		}
	}()
	release := func(e error) error {
		if created {
			keepHold = false
		}
		return e
	}
	if needRecord {
		if err := recordWrite(u.ProgramDir, sids); err != nil {
			return release(stop("writing the record of the run accounts' SIDs: %w", err))
		}
		u.Recorded = true
	}

	// 3. The service not to be started part way, stopped, and the runs'
	// processes ended. Its start is set to on demand at 5, and as the
	// upgrade returns: on success; on a failure, as it was found (one an
	// earlier attempt left disabled stays so); never when the files are
	// left half.
	if err := serviceDisable(u.Service); err != nil {
		return release(stop("the service's start could not be disabled (%w)", err))
	}
	// A start the first attempt found disabled (this one, or the one
	// whose hold this takes over, as its hold says) was disabled by
	// someone else: it is disabled again on success too. One disabled
	// only by an earlier attempt is set to on demand. The first recorded
	// start wins: a hold taken over keeps its own, whatever this attempt
	// read.
	restoreDisabled := st.startDisabled
	// On a failure, the start is set back as this attempt found it when
	// it wrote the hold; with a hold taken over, as the hold says, kept
	// disabled while the files may be of two versions.
	failDisabled := wasDisabled
	if !created {
		failDisabled = st.startDisabled || st.filesChanging
	}
	keepDisabled, disabled, startSet := false, true, false
	enable := func() error {
		if !disabled {
			return nil
		}
		if _, err := serviceEnable(u.Service); err != nil {
			return fmt.Errorf("the service's start, disabled for the %s, could not be set back to on demand, so the agent can't start it (%w)", what, err)
		}
		disabled = false
		return nil
	}
	// On a failure, the start is set back as found; one that can't be
	// keeps the hold, so runs stay held while the start is not as found.
	defer func() {
		if keepDisabled || startSet {
			return
		}
		var serr error
		if failDisabled {
			if !disabled {
				if derr := serviceDisable(u.Service); derr != nil {
					serr = fmt.Errorf("the service's start, disabled before this %s, could not be disabled again: %w", what, derr)
				}
			}
		} else {
			serr = enable()
		}
		if serr != nil {
			keepHold = true
			err = errors.Join(err, fmt.Errorf("%w: %w", oc.runsHeld, serr))
		}
	}()
	if err := serviceStopConfirm(u.Service); err != nil {
		return release(stop("the service could not be confirmed stopped (%w)", err))
	}
	ended, err := sweepRunners(u.Service, sids)
	u.Ended = ended
	if err != nil {
		return release(stop("the run accounts' processes could not all be confirmed ended (%w)", err))
	}

	// A repair gives the service's account back its one right if it was
	// taken off (without it the service manager refuses the start, error
	// 1297), reads it back, and stops unless the account then holds that
	// right only. A right this repair gave is taken off again if the
	// repair then fails.
	if o.repair {
		svcSID, serr := windows.StringToSid(channel.ServiceSID(u.Service))
		if serr != nil {
			return release(stop("the service account's SID: %w", serr))
		}
		gave, gerr := serviceGrant(svcSID)
		if gerr != nil {
			if !gave {
				return release(stop("the service account's right %s: %w", assignPrimaryToken, gerr))
			}
			// A right this repair gave (or may have: an add that failed
			// part way), taken off again; if it can't be, the hold
			// stays, whoever wrote it (fail closed).
			uncertain := errors.Is(gerr, errGrantUncertain)
			gaveWhat := "gave"
			if uncertain {
				gaveWhat = "may have given"
			}
			if uerr := serviceGrantUndo(svcSID); uerr != nil {
				u.Regranted = !uncertain
				return fmt.Errorf("%w: the service account's right %s: %w; and the right this repair %s it could not be taken off again (%v)", oc.runsHeld, assignPrimaryToken, gerr, gaveWhat, uerr)
			}
			return release(stop("the service account's right %s: %w; the right this repair %s it was taken off again", assignPrimaryToken, gerr, gaveWhat))
		}
		if gave {
			u.Regranted = true
			defer func() {
				if err == nil {
					return
				}
				if uerr := serviceGrantUndo(svcSID); uerr != nil {
					// The hold stays, whoever wrote it (fail closed).
					keepHold = true
					err = fmt.Errorf("%w: %w; and the right %s this repair gave the service's account could not be taken off again (%v)", oc.runsHeld, err, assignPrimaryToken, uerr)
				} else {
					u.Regranted = false
				}
			}()
		}
	}

	// 4. The files, then what is in place checked again. The hold marks
	// them as changing first, until an upgrade has both new files in
	// place and running: a repair refuses while it does, since the files
	// may be of two versions.
	if !o.repair {
		st.filesChanging = true
		if err := holdUpdate(hold, st); err != nil {
			return release(stop("marking the files as changing in the upgrade's hold %s: %w", hold, err))
		}
	}
	swapped, notes, err := swapFiles(u.ProgramDir, files)
	for _, n := range notes {
		u.Note = joinNote(u.Note, n)
	}
	if err == nil {
		err = checkPlaced(u.ProgramDir, files)
	}
	if err == nil && !o.repair {
		// The new program, in place and checked, checks a domain
		// member's own token; a refusal puts the old files back.
		note, cerr := checkMemberToken(m, filepath.Join(u.ProgramDir, programName))
		u.Note = joinNote(u.Note, note)
		if cerr != nil {
			err = fmt.Errorf("the member account %s (%s) no longer passes install's checks: %w", m.Name, m.SID, &memberRefused{cerr})
		}
	}
	putBack := func(why error, outcome error) error {
		if o.repair {
			// No file was changed.
			return release(fmt.Errorf("%w: %w", outcome, why))
		}
		if rerr := unswap(u.ProgramDir, swapped); rerr != nil {
			keepDisabled = true
			return fmt.Errorf("%w: %w; and putting the old files back failed, so the files named may be the new or the old version: %v", oc.half, why, rerr)
		}
		return release(fmt.Errorf("%w: %w; the old files were put back", outcome, why))
	}
	if err != nil {
		return putBack(err, oc.stopped)
	}
	prog := "the new program"
	if o.repair {
		prog = "the connector's program"
	}

	// 5. The new program's first start; the old files are kept until it
	// runs.
	if err := enable(); err != nil {
		return putBack(err, oc.stopped)
	}
	in := &Installed{Service: u.Service, ProgramDir: u.ProgramDir, Program: filepath.Join(u.ProgramDir, programName), Config: cfg}
	if err := serviceStart(in, 0); err != nil {
		if o.repair && errors.Is(err, errIncompatiblePrivilege) {
			// The repair read the account's right back: the next to
			// check is the other privilege the service requires.
			err = fmt.Errorf("%w (Windows error 1297: when this repair read it back, the service's account held %s, so the next to check is the other privilege the service requires, \"Bypass traverse checking\" (SeChangeNotifyPrivilege), which Windows gives through groups such as Everyone: an administrator checks that policy in Local Security Policy)", err, assignPrimaryToken)
		}
		var keep *keepError
		if errors.As(err, &keep) {
			// It may still run the new files: they are not swapped back.
			keepDisabled = true
			if derr := serviceDisable(u.Service); derr != nil {
				err = errors.Join(err, derr)
			}
			return fmt.Errorf("%w: %s did not start as the service, and it could not be confirmed stopped: %w", oc.half, prog, err)
		}
		if derr := serviceDisable(u.Service); derr != nil {
			keepDisabled = true
			return fmt.Errorf("%w: %s did not start as the service (%w), and the start could not be disabled again: %v", oc.half, prog, err, derr)
		}
		disabled = true
		return putBack(err, oc.noStart)
	}
	for _, name := range swapped {
		u.Replaced = append(u.Replaced, filepath.Join(u.ProgramDir, strings.TrimPrefix(name, "+")))
	}
	later, notes := dropOld(u.ProgramDir, swapped)
	u.Later = later
	for _, n := range notes {
		u.Note = joinNote(u.Note, n)
	}
	if !o.repair {
		// Both new files are in place and run: the mark is cleared. One
		// that stays only makes a repair refuse until an upgrade is run.
		st.filesChanging = false
		if herr := holdUpdate(hold, st); herr != nil {
			u.Note = joinNote(u.Note, fmt.Sprintf("The upgrade's hold could not be updated (%v): until it is removed, a repair refuses and asks for the upgrade to be run again.", herr))
		}
	}

	// From here the service runs the new program: it is stopped as the
	// upgrade returns, and the hold stays unless all of 6 and 7 pass.
	defer func() {
		if serr := serviceStop(u.Service); serr != nil {
			u.Note = joinNote(u.Note, fmt.Sprintf("The service could not be stopped after the hand-over (%v); it stops itself when idle, and what was stored takes effect when it next starts.", serr))
		}
	}()
	held := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{oc.runsHeld}, a...)...)
	}

	// 6. New passwords, and the entries walked again with each new
	// logon's token.
	var pws [][]byte
	defer func() {
		for _, pw := range pws {
			clear(pw)
		}
	}()
	for slot := 1; slot <= runner.Slots; slot++ {
		name, _ := runner.Name(n, slot)
		pw, err := runnerNewPassword(n, slot, sids[slot])
		if err != nil {
			return held("a new password for the run account %s: %w", name, err)
		}
		pws = append(pws, pw)
		tok, err := runnerToken(n, slot, pw)
		if err != nil {
			return held("the run account %s could not sign in as a batch job with its new password, as each run does (a policy of this computer may deny it): %w", name, err)
		}
		err = taskDenyAdd(sids[slot], tok)
		tok.Close()
		if err != nil {
			return held("the scheduled-task deny entries for the run account %s: %w", name, err)
		}
	}

	// 7. The hand-over. A lost or uncertain answer is not known: the old
	// pair is stored too, so asking whether a pair is stored proves
	// nothing.
	answer, err := o.SendRunners(n, pws)
	switch {
	case errors.Is(err, ErrHandOverNoAnswer):
		return fmt.Errorf("%w: %w", oc.unknown, err)
	case errors.Is(err, ErrTasksStillHeld):
		return held("the service stored the new passwords but kept its hold on runs: %w", err)
	case err != nil:
		return held("the service did not store the new passwords: %w", err)
	}
	// A failure's answer is in its error; this one is printed.
	u.Answered = answer

	// 8. The start set (on demand, or disabled again when someone else
	// had disabled it), then the hold removed: a start that can't be set,
	// or a hold that stays, is a failure and runs stay held.
	startSet = true
	if restoreDisabled {
		if derr := serviceDisable(u.Service); derr != nil {
			return held("the service's start, disabled before this %s, could not be disabled again: %w", what, derr)
		}
		disabled = true
		was := "was"
		if st.defaulted {
			was = "may have been (the upgrade's hold could not be read as written)"
		}
		u.Note = joinNote(u.Note, fmt.Sprintf("The service's start %s disabled before this %s, so it is disabled again: the agent can't start the connector until an administrator sets its start to on demand (sc.exe config %s start= demand).", was, what, u.Service))
	} else if eerr := enable(); eerr != nil {
		return held("%w", eerr)
	}
	if herr := removeIfThere(hold); herr != nil {
		return held("the upgrade's hold on runs %s could not be removed: %w", hold, herr)
	}
	return nil
}

// holdState is what the upgrade's hold keeps for a later attempt that
// takes it over: whether the first attempt found the service's start
// disabled, and whether the program files are being changed.
type holdState struct {
	startDisabled, filesChanging bool
	// defaulted: the hold was not in a form the writer makes, so both
	// are taken as yes.
	defaulted bool
}

const (
	holdCap           = 4096
	holdFirstLine     = "an upgrade of this pairing is under way"
	holdStartDisabled = "start found disabled: "
	holdFilesChanging = "files changing: "
)

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func (h holdState) bytes() []byte {
	return []byte(holdFirstLine + "\n" + holdStartDisabled + yesNo(h.startDisabled) + "\n" + holdFilesChanging + yesNo(h.filesChanging) + "\n")
}

// parseHold reads a hold's state. Only the exact forms the writer makes
// are read as written; anything else (a line missing, torn, repeated or
// added, a value other than yes or no, an older hold of the first line
// only) counts as yes for both: a start kept disabled, and files that may
// be of two versions.
func parseHold(b []byte) holdState {
	for _, st := range []holdState{{}, {startDisabled: true}, {filesChanging: true}, {startDisabled: true, filesChanging: true}} {
		if bytes.Equal(b, st.bytes()) {
			return st
		}
	}
	return holdState{startDisabled: true, filesChanging: true, defaulted: true}
}

// writeHold writes the upgrade's hold with st and says it did, or finds
// one kept from an earlier upgrade that stopped part way (then checked as
// the record is) and returns its state.
func writeHold(path string, st holdState) (bool, holdState, error) {
	err := writeNewWithAccess(path, st.bytes(), holdSDDL)
	if !errors.Is(err, windows.ERROR_FILE_EXISTS) {
		return err == nil, st, err
	}
	prior, there, err := readHold(path)
	if err == nil && !there {
		err = fmt.Errorf("%s: %w", path, os.ErrNotExist)
	}
	return false, prior, err
}

// readHold reads the hold at path, if it is there, by a handle that is not
// a link, after checking that only an administrator can change it.
func readHold(path string) (holdState, bool, error) {
	h, err := openNoLink(path)
	if errors.Is(err, os.ErrNotExist) {
		return holdState{}, false, nil
	}
	if err != nil {
		return holdState{}, false, err
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	if err := adminOnlyFile(h); err != nil {
		return holdState{}, true, err
	}
	// One byte over the cap is read, so an oversized hold is not read as
	// its first part.
	b, err := io.ReadAll(io.LimitReader(f, holdCap+1))
	if err != nil {
		return holdState{}, true, err
	}
	return parseHold(b), true, nil
}

// updateHold replaces the hold's state: written whole beside it, then
// moved over it.
func updateHold(path string, st holdState) error {
	next := path + "-next"
	if err := removeIfThere(next); err != nil {
		return err
	}
	if err := writeNewWithAccess(next, st.bytes(), holdSDDL); err != nil {
		return err
	}
	if err := renameOver(next, path); err != nil {
		return withCleanup(err, removeIfThere(next))
	}
	return nil
}

// realServiceDisabledNow says whether the service's start is disabled.
func realServiceDisabledNow(name string) (bool, error) {
	var disabled bool
	err := openService(name, windows.SERVICE_QUERY_CONFIG, func(h windows.Handle) error {
		c, err := (&mgr.Service{Name: name, Handle: h}).Config()
		if err != nil {
			return fmt.Errorf("reading its configuration: %w", err)
		}
		disabled = c.StartType == mgr.StartDisabled
		return nil
	})
	return disabled, err
}

// errMemberNotNamed: Windows gave no name for a member's SID that is not
// one of this computer's (a domain's, maybe out of reach).
var errMemberNotNamed = errors.New("Windows gave no name for the member's SID")

// lookupMember names the account of sid s.
func lookupMember(s string) (Member, error) {
	sid, err := windows.StringToSid(s)
	if err != nil {
		return Member{}, err
	}
	acct, domain, typ, err := sid.LookupAccount("")
	if errors.Is(err, windows.ERROR_NONE_MAPPED) {
		// Only for one of this computer's SIDs is "no name" an answer.
		if local, lerr := localAccountDomain(); lerr == nil && inDomain(sid, local) {
			return Member{}, fmt.Errorf("%w: no account has the SID %s", ErrNotUser, s)
		}
		return Member{}, fmt.Errorf("%w: %s", errMemberNotNamed, s)
	}
	if err != nil {
		return Member{}, err
	}
	if typ != windows.SidTypeUser {
		return Member{}, fmt.Errorf("%w: %s\\%s is of type %d", ErrNotUser, domain, acct, typ)
	}
	return Member{Name: domain + `\` + acct, SID: s}, nil
}

// newFiles reads the new program and its launcher, each by a handle that
// is not a link, from a folder only an administrator can change
// (sourceCheck, as install's program folder is checked). The program must
// not be the installed one, and a launcher installed must have a new one
// beside the program: the two are one version (chosen; not in the spec).
func newFiles(program, dir string) (map[string][]byte, error) {
	src, err := filepath.Abs(program)
	if err != nil {
		return nil, err
	}
	srcDir := filepath.Dir(src)
	if strings.EqualFold(filepath.Clean(srcDir), filepath.Clean(dir)) {
		return nil, fmt.Errorf("%s is the installed program: run the new version's vettid-agent", src)
	}
	if err := sourceCheck(srcDir); err != nil {
		return nil, fmt.Errorf("the new program's folder %s must be one only an administrator can change, so that what is read from it is what an administrator put there: %w", srcDir, err)
	}
	b, err := readNoLink(src)
	if err != nil {
		return nil, fmt.Errorf("reading the program %s: %w", src, err)
	}
	files := map[string][]byte{programName: b}
	l, err := readNoLink(filepath.Join(srcDir, launcherName))
	switch {
	case err == nil:
		files[launcherName] = l
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("reading the launcher: %w", err)
	default:
		if _, err := os.Lstat(filepath.Join(dir, launcherName)); err == nil {
			return nil, fmt.Errorf("the launcher is not beside %s, and the installed one would be left at the old version", src)
		}
	}
	return files, nil
}

// openNoLink opens path to read, refusing a link (a reparse point) or a
// folder.
func openNoLink(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return 0, fmt.Errorf("%s: %w", path, os.ErrNotExist)
	}
	if err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s is a link or a folder, not a plain file", path)
	}
	return h, nil
}

// readNoLink reads the plain file path through openNoLink's handle.
func readNoLink(path string) ([]byte, error) {
	h, err := openNoLink(path)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	return io.ReadAll(f)
}

// checkPlaced checks what swapFiles put in dir: each file reads back as
// written, and the folder and what is in it are still ones only an
// administrator can change.
func checkPlaced(dir string, files map[string][]byte) error {
	for name, want := range files {
		got, err := readNoLink(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("reading back %s: %w", name, err)
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("%s does not read back as written", filepath.Join(dir, name))
		}
	}
	if err := adminOnlyFolders(dir); err != nil {
		return fmt.Errorf("the program folder after the files were put in: %w", err)
	}
	return nil
}

// swapFiles puts each file in dir: written as <name>.new with access
// only for administrators, the old one renamed to <name>.old, the new one
// renamed in. It returns the names swapped, the one that failed not among
// them (put back by swapFiles itself). Leftovers of an earlier upgrade
// stopped part way are dealt with first.
func swapFiles(dir string, files map[string][]byte) (swapped, notes []string, err error) {
	// Program first, then launcher: a fixed order for the tests and for
	// what an error names.
	for _, name := range []string{programName, launcherName} {
		b, ok := files[name]
		if !ok {
			continue
		}
		cur := filepath.Join(dir, name)
		nw, old := cur+".new", cur+".old"
		note, err := settleLeftovers(cur, nw, old)
		if note != "" {
			notes = append(notes, note)
		}
		if err != nil {
			return swapped, notes, err
		}
		if err := writeNewWithAccess(nw, b, programFileSDDL); err != nil {
			return swapped, notes, fmt.Errorf("writing %s: %w", nw, err)
		}
		had := true
		if err := rename(cur, old); errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			had = false
		} else if err != nil {
			return swapped, notes, withCleanup(fmt.Errorf("moving %s aside: %w", cur, err), removeIfThere(nw))
		}
		// Recorded before the new one goes in: from here unswap puts the
		// old one back (or, for a launcher new to this install, removes
		// what is there), and a put-back that fails counts as half.
		if !had {
			name = "+" + name
		}
		swapped = append(swapped, name)
		if err := rename(nw, cur); err != nil {
			return swapped, notes, withCleanup(fmt.Errorf("putting %s in place: %w", cur, err), removeIfThere(nw))
		}
	}
	return swapped, notes, nil
}

// settleLeftovers finishes what an earlier upgrade stopped part way left:
// an old file with no current one is put back, then any .new removed and
// any .old removed, or, if it is in use (a stub of an older version still
// running), moved aside under a fresh name and removed at the next
// restart.
func settleLeftovers(cur, nw, old string) (note string, err error) {
	if _, err := os.Lstat(cur); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Lstat(old); err == nil {
			if err := rename(old, cur); err != nil {
				return "", fmt.Errorf("putting back %s, left by an earlier upgrade: %w", old, err)
			}
		}
	}
	if err := removeIfThere(nw); err != nil {
		return "", fmt.Errorf("removing %s, left by an earlier upgrade: %w", nw, err)
	}
	aside, err := removeOrAside(old)
	switch {
	case errors.Is(err, errNotScheduled):
		return notScheduledNote(aside, err), nil
	case err != nil:
		return "", fmt.Errorf("removing %s, left by an earlier upgrade: %w", old, err)
	}
	return "", nil
}

// removeOrAside removes an old file; one that can't be removed now (in
// use) is moved aside under a fresh name, which is then scheduled for
// removal at the next restart, so the old file's own name is free at
// once and a restart never removes what a later upgrade puts there. It
// returns the name moved aside to, or "" when the file is gone.
func removeOrAside(old string) (string, error) {
	err := removeIfThere(old)
	if err == nil {
		return "", nil
	}
	var r [4]byte
	if _, rerr := rand.Read(r[:]); rerr != nil {
		return "", err
	}
	aside := old + "-" + hex.EncodeToString(r[:])
	if merr := rename(old, aside); merr != nil {
		return "", fmt.Errorf("%w; and moving it aside: %w", err, merr)
	}
	if serr := scheduleRemoval(aside); serr != nil {
		return aside, &notScheduledError{serr}
	}
	return aside, nil
}

// errNotScheduled: removeOrAside moved the file aside, but its removal at
// the next restart could not be set (a *notScheduledError, with why).
var errNotScheduled = errors.New("moved aside, but its removal at the next restart could not be set")

type notScheduledError struct{ cause error }

// notScheduledNote names a file moved aside whose removal at the next
// restart could not be set.
func notScheduledNote(aside string, err error) string {
	var ns *notScheduledError
	cause := err
	if errors.As(err, &ns) {
		cause = ns.cause
	}
	return fmt.Sprintf("%s, an old version, is in use: it was moved aside, but Windows could not be set to remove it at the next restart (%v). Uninstall removes it, or an administrator deletes it once it is no longer in use.", aside, cause)
}

func (e *notScheduledError) Error() string        { return errNotScheduled.Error() + ": " + e.cause.Error() }
func (e *notScheduledError) Is(target error) bool { return target == errNotScheduled }
func (e *notScheduledError) Unwrap() error        { return e.cause }

// scheduleRemoval is removeAtRestart; a test replaces it.
var scheduleRemoval = removeAtRestart

// unswap puts back the files swapFiles replaced, last first.
func unswap(dir string, swapped []string) error {
	var errs []error
	for i := len(swapped) - 1; i >= 0; i-- {
		name, added := strings.CutPrefix(swapped[i], "+")
		cur := filepath.Join(dir, name)
		if added {
			errs = append(errs, removeIfThere(cur))
			continue
		}
		if err := renameOver(cur+".old", cur); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w (the old file is %s.old)", cur, err, cur))
		}
	}
	return errors.Join(errs...)
}

// dropOld removes the old files once the new ones run; one in use (a
// stub of the old version still running) is moved aside and removed at
// the next restart, and the name it was moved to returned in later. One
// moved aside whose removal could not be set is named in a note instead.
func dropOld(dir string, swapped []string) (later, notes []string) {
	for _, s := range swapped {
		if strings.HasPrefix(s, "+") {
			continue
		}
		old := filepath.Join(dir, s) + ".old"
		aside, err := removeOrAside(old)
		switch {
		case err == nil && aside != "":
			later = append(later, aside)
		case errors.Is(err, errNotScheduled):
			notes = append(notes, notScheduledNote(aside, err))
		}
		// One that can be neither removed nor moved aside is settled by
		// the next upgrade (settleLeftovers) or by uninstall.
	}
	return later, notes
}

// repairChecks are the repair's own checks, before the hold: it runs from
// the installed program; it finds no upgrade stopped while it changed the
// files (the hold's mark), whose files may be of two versions, which the
// upgrade settles; and no old file left in the program folder.
func repairChecks(program, dir, hold string) error {
	installed := filepath.Join(dir, programName)
	src, err := filepath.Abs(program)
	if err != nil || !strings.EqualFold(filepath.Clean(src), installed) {
		return fmt.Errorf("the repair runs from the installed program, %s, not %s", installed, program)
	}
	st, there, err := holdRead(hold)
	switch {
	case err != nil:
		return fmt.Errorf("the upgrade's hold on runs %s could not be read: %w", hold, err)
	case there && st.filesChanging:
		return errors.New("an upgrade stopped part way while it changed the program files, so they may be of two versions: run the upgrade again")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("the program folder could not be read: %w", err)
	}
	for _, e := range entries {
		switch n := e.Name(); {
		case strings.HasSuffix(n, ".old"):
			return fmt.Errorf("%s, left by an earlier upgrade, was in use and could not be removed: remove it after a restart, then run the repair again", filepath.Join(dir, n))
		case strings.HasSuffix(n, ".new"):
			return fmt.Errorf("%s, left by an earlier upgrade, is in the program folder: run the upgrade again, which settles it", filepath.Join(dir, n))
		}
	}
	return nil
}

// renameHook, for tests, runs after each rename that succeeds.
var renameHook = func(from, to string) {}

// refreshShortcuts is RefreshShortcuts (a test seam).
var refreshShortcuts = RefreshShortcuts

// rename renames from to to, which must not be there, written through.
func rename(from, to string) error {
	err := move(from, to, 0)
	if err == nil {
		renameHook(from, to)
	}
	return err
}

// renameOver is rename, replacing to.
func renameOver(from, to string) error { return move(from, to, windows.MOVEFILE_REPLACE_EXISTING) }

func move(from, to string, flags uint32) error {
	f, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	t, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(f, t, flags|windows.MOVEFILE_WRITE_THROUGH)
}

// serviceGrant gives the service's account sid its one right,
// assignPrimaryToken, if it holds no right, and reads it back: gave says
// it gave it (even when the read-back then fails). An account that holds
// other rights is refused, as is a read-back other than that one right.
var serviceGrant = func(sid *windows.SID) (gave bool, err error) {
	have, err := lsaRights(sid)
	if err != nil {
		return false, fmt.Errorf("its rights could not be read: %w", err)
	}
	switch {
	case slices.Equal(have, []string{assignPrimaryToken}):
		return false, nil
	case len(have) != 0:
		return false, fmt.Errorf("it holds %s, not %s only: an administrator takes the others off", strings.Join(have, ", "), assignPrimaryToken)
	}
	// An add that failed before it wrote (the policy could not be
	// opened) gave nothing. Any other may have given it: counted as
	// given (errGrantUncertain), so it is taken off again.
	if err := lsaAddRights(sid, []string{assignPrimaryToken}); err != nil {
		if errors.Is(err, runner.ErrRightsNotWritten) {
			return false, fmt.Errorf("it could not be given: %w", err)
		}
		return true, fmt.Errorf("%w (the add failed: %w)", errGrantUncertain, err)
	}
	have, err = lsaRights(sid)
	if err != nil {
		return true, fmt.Errorf("it was given, but could not be read back: %w", err)
	}
	if !slices.Equal(have, []string{assignPrimaryToken}) {
		return true, fmt.Errorf("it was given, but read back as [%s]", strings.Join(have, ", "))
	}
	return true, nil
}

// errGrantUncertain: the add of the right failed after it may have
// written it.
var errGrantUncertain = errors.New("it may have been given")

// serviceGrantUndo takes the right serviceGrant gave off again, and no
// other: a right someone else added stays, for the next repair to
// refuse.
var serviceGrantUndo = func(sid *windows.SID) error { return lsaRemoveRights(sid, []string{assignPrimaryToken}) }

// The LSA policy's rights of an account (test seams).
var (
	lsaRights       = runner.Rights
	lsaAddRights    = runner.AddRights
	lsaRemoveRights = runner.RemoveRights
)

// errIncompatiblePrivilege is ERROR_INCOMPATIBLE_SERVICE_PRIVILEGE (1297):
// the service control manager refuses the start of a service whose
// account lacks a privilege of its required-privileges list.
const errIncompatiblePrivilege = windows.Errno(1297)
