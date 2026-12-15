//go:build windows

package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
)

// UpgradeOptions is what Upgrade needs: the pairing's name, and the new
// program (the launcher is beside it).
type UpgradeOptions struct {
	Name    string
	Program string
	// SendRunners hands the run accounts' new passwords to the service,
	// asking it to end a hold on runs once its own check passes;
	// RunnersStored asks whether a pair is stored (as for Install).
	SendRunners   func(n string, pws [][]byte) (string, error)
	RunnersStored func(n string) (bool, error)
	// CheckMember is the member's checks, as for Install the caller's
	// (nil: CheckMember).
	CheckMember func(Member) error
}

// Upgraded is what Upgrade did.
type Upgraded struct {
	Service    string
	ProgramDir string
	// Replaced lists the files put in place.
	Replaced []string
	// Later lists the old files Windows removes at the next restart (in
	// use, by a member's stub still running the old program).
	Later []string
	// Ended counts the run accounts' processes ended.
	Ended int
	// Recorded: the record of the run accounts' SIDs was written now (an
	// install from before it).
	Recorded bool
	// Note says what else the person should know.
	Note string
}

// ErrUpgradeStopped: the upgrade stopped before it changed anything, or
// put back what it changed; the connector is as it was.
var ErrUpgradeStopped = errors.New("the connector was not upgraded")

// ErrUpgradeHalf: the upgrade changed the program files and could not
// put them all back; the error names what is where.
var ErrUpgradeHalf = errors.New("the connector's upgrade failed part way")

// ErrUpgradeRunsHeld: the program files were replaced, but the run
// accounts' new passwords or scheduled-task entries are not in place, so
// runs stay held until upgrade is run again; the error says which step.
var ErrUpgradeRunsHeld = errors.New("the connector was upgraded, but its runs stay held")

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
	// with.
	programFileSDDL   = ownedByAdministrators
	runnerNewPassword = runner.SetNewPassword
)

// Upgrade replaces pairing o.Name's program files with o.Program and the
// launcher beside it, the state staying (AGENT-PLAN A5.5): `install
// --upgrade`. Under the install lock, in this order:
//
//  1. checks, with nothing changed if one fails: the service is the one
//     install makes, its configuration reads and its member passes
//     CheckMember again, the program folder and the folders above it are
//     ones only an administrator can change, and the run accounts are as
//     specified;
//  2. the service's start disabled (so the member's agent can't start it
//     part way), the service stopped, confirmed stopped, and the run
//     accounts' processes ended; its start is set back to on demand
//     before 5, or as the upgrade returns if it stops before;
//  3. each file written beside the old one and renamed over it, the old
//     one kept until the end; if one fails, those replaced are put back
//     (ErrUpgradeStopped), or, if that fails too, named (ErrUpgradeHalf);
//  4. each run account given a new password, signed on as a batch job
//     with it, and its scheduled-task entries walked again with that
//     logon's token (the lead's call a1);
//  5. the service started, handed the new pair with the entries restored
//     (it ends a hold on runs only on its own check of them), and
//     stopped; the new pair takes effect at its next start.
//
// A run account whose name has another SID than install recorded is
// refused at 1; an install from before the record gets it there, once
// its run accounts pass the other checks. A failure at 4 or 5 keeps the
// new files, with runs held (ErrUpgradeRunsHeld): the service has no
// password the accounts accept, or its hold stays.
func Upgrade(o UpgradeOptions) (Upgraded, error) {
	u := Upgraded{Service: channel.ServiceName(o.Name)}
	stop := func(format string, a ...any) (Upgraded, error) {
		return u, fmt.Errorf("%w: %s", ErrUpgradeStopped, fmt.Sprintf(format, a...))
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
	err = upgradeLocked(o, &u)
	if uerr := unlock(false); uerr != nil && err == nil {
		err = fmt.Errorf("%w: the install lock: %v", ErrUpgradeHalf, uerr)
	}
	return u, err
}

func upgradeLocked(o UpgradeOptions, u *Upgraded) (err error) {
	n := o.Name
	stop := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrUpgradeStopped, fmt.Sprintf(format, a...))
	}

	// 1. The checks.
	exists, err := serviceExists(u.Service)
	switch {
	case err != nil:
		return stop("whether the service %s is there could not be read: %v", u.Service, err)
	case !exists:
		return stop("the service %s is not there: the pairing is not installed", u.Service)
	}
	if err := serviceCheck(u.Service, n); err != nil {
		return stop("the service %s is not as install makes it (%v), so nothing was touched", u.Service, err)
	}
	c, err := readConfig(n)
	if err != nil {
		return stop("the configuration file could not be read: %v", err)
	}
	m, err := memberLookup(c.Member)
	if err != nil {
		return stop("the member account %s could not be looked up: %v", c.Member, err)
	}
	check := o.CheckMember
	if check == nil {
		check = CheckMember
	}
	if err := check(m); err != nil {
		return stop("the member account %s (%s) no longer passes install's checks: %v", m.Name, m.SID, err)
	}
	vettidPF := filepath.Dir(u.ProgramDir)
	for _, d := range []string{vettidPF, u.ProgramDir} {
		if err := notLink(d); err != nil {
			return stop("the program folder: %v", err)
		}
	}
	if err := adminOnlyAncestors(filepath.Dir(vettidPF)); err != nil {
		return stop("a folder above the program: %v", err)
	}
	if err := adminOnlyFolders(u.ProgramDir); err != nil {
		return stop("the program folder: %v", err)
	}
	sids := map[int]*windows.SID{}
	for slot := 1; slot <= runner.Slots; slot++ {
		name, err := runner.Name(n, slot)
		if err != nil {
			return stop("%v", err)
		}
		sid, ok, err := runnerLocalSID(n, slot)
		switch {
		case err != nil:
			return stop("the run account %s could not be looked up: %v", name, err)
		case !ok:
			return stop("the run account %s is not there", name)
		}
		sids[slot] = sid
		p, err := runnerProblems(name)
		if err != nil {
			return stop("the run account %s could not be checked: %v", name, err)
		}
		if len(p) > 0 {
			return stop("the run account %s is not as install makes it: %s", name, strings.Join(p, "; "))
		}
	}
	switch err := checkSIDRecord(u.ProgramDir, sids); {
	case errors.Is(err, errNoRecord):
		if err := recordWrite(u.ProgramDir, sids); err != nil {
			return stop("writing the record of the run accounts' SIDs: %v", err)
		}
		u.Recorded = true
	case err != nil:
		return stop("%v", err)
	}
	files, err := newFiles(o.Program, u.ProgramDir)
	if err != nil {
		return stop("%v", err)
	}

	// 2. The service not to be started part way, stopped, and the runs'
	// processes ended.
	if err := serviceDisable(u.Service); err != nil {
		return stop("the service's start could not be disabled (%v)", err)
	}
	disabled := true
	enable := func() error {
		if !disabled {
			return nil
		}
		if _, err := serviceEnable(u.Service); err != nil {
			return fmt.Errorf("the service's start, disabled for the upgrade, could not be set back to on demand, so the agent can't start it (%v)", err)
		}
		disabled = false
		return nil
	}
	defer func() {
		if eerr := enable(); eerr != nil {
			if err == nil {
				err = fmt.Errorf("%w: %v", ErrUpgradeRunsHeld, eerr)
			} else {
				err = fmt.Errorf("%w; and %v", err, eerr)
			}
		}
	}()
	if err := serviceStopConfirm(u.Service); err != nil {
		return stop("the service could not be confirmed stopped (%v)", err)
	}
	ended, err := sweepRunners(u.Service, sids)
	u.Ended = ended
	if err != nil {
		return stop("the run accounts' processes could not all be confirmed ended (%v)", err)
	}

	// 3. The files.
	swapped, err := swapFiles(u.ProgramDir, files)
	if err != nil {
		if rerr := unswap(u.ProgramDir, swapped); rerr != nil {
			return fmt.Errorf("%w: %v; and putting the old files back failed: %v", ErrUpgradeHalf, err, rerr)
		}
		return stop("%v; the old files were put back", err)
	}
	for _, name := range swapped {
		u.Replaced = append(u.Replaced, filepath.Join(u.ProgramDir, name))
	}
	u.Later = dropOld(u.ProgramDir, swapped)

	// 4. New passwords, and the entries walked again with each new
	// logon's token.
	held := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrUpgradeRunsHeld, fmt.Sprintf(format, a...))
	}
	in := &Installed{Service: u.Service, ProgramDir: u.ProgramDir, Program: filepath.Join(u.ProgramDir, programName)}
	if in.Config, err = configPath(n); err != nil {
		return held("the configuration file's path: %v", err)
	}
	defer func() {
		for _, pw := range in.runnerPasswords {
			clear(pw)
		}
	}()
	for slot := 1; slot <= runner.Slots; slot++ {
		name, _ := runner.Name(n, slot)
		pw, err := runnerNewPassword(n, slot, sids[slot])
		if err != nil {
			return held("a new password for the run account %s: %v", name, err)
		}
		in.runnerPasswords = append(in.runnerPasswords, pw)
		tok, err := runnerToken(n, slot, pw)
		if err != nil {
			return held("the run account %s could not sign in as a batch job with its new password, as each run does (a policy of this computer may deny it): %v", name, err)
		}
		err = taskDenyAdd(sids[slot], tok)
		tok.Close()
		if err != nil {
			return held("the scheduled-task deny entries for the run account %s: %v", name, err)
		}
	}

	// 5. The hand-over, as install makes it.
	if o.SendRunners == nil {
		return held("no way to hand the service the new passwords")
	}
	if err := enable(); err != nil {
		return held("%v", err)
	}
	if err := serviceStart(in, 0); err != nil {
		return held("starting the service %s: %v", u.Service, err)
	}
	err = handOver(Options{Name: n, SendRunners: o.SendRunners, RunnersStored: o.RunnersStored}, in)
	u.Note = in.Note
	switch {
	case errors.Is(err, ErrTasksStillHeld):
		return held("the service kept its hold on runs: %v", err)
	case err != nil:
		return held("%v", err)
	}
	return nil
}

// lookupMember names the account of sid s.
func lookupMember(s string) (Member, error) {
	sid, err := windows.StringToSid(s)
	if err != nil {
		return Member{}, err
	}
	acct, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return Member{}, err
	}
	return Member{Name: domain + `\` + acct, SID: s}, nil
}

// newFiles reads the new program and its launcher. The program must not be
// the installed one, and a launcher installed must have a new one beside
// the program: the two are one version (chosen; not in the spec).
func newFiles(program, dir string) (map[string][]byte, error) {
	src, err := filepath.Abs(program)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(filepath.Clean(filepath.Dir(src)), filepath.Clean(dir)) {
		return nil, fmt.Errorf("%s is the installed program: run the new version's vettid-agent", src)
	}
	b, err := os.ReadFile(src)
	if err != nil {
		return nil, fmt.Errorf("reading the program %s: %v", src, err)
	}
	files := map[string][]byte{programName: b}
	l, err := os.ReadFile(filepath.Join(filepath.Dir(src), launcherName))
	switch {
	case err == nil:
		files[launcherName] = l
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("reading the launcher: %v", err)
	default:
		if _, err := os.Lstat(filepath.Join(dir, launcherName)); err == nil {
			return nil, fmt.Errorf("the launcher is not beside %s, and the installed one would be left at the old version", src)
		}
	}
	return files, nil
}

// swapFiles puts each file in dir: written as <name>.new with access
// only for administrators, the old one renamed to <name>.old, the new one
// renamed in. It returns the names swapped, the one that failed not among
// them (put back by swapFiles itself). Leftovers of an earlier upgrade
// stopped part way are dealt with first.
func swapFiles(dir string, files map[string][]byte) ([]string, error) {
	var swapped []string
	// Program first, then launcher: a fixed order for the tests and for
	// what an error names.
	for _, name := range []string{programName, launcherName} {
		b, ok := files[name]
		if !ok {
			continue
		}
		cur := filepath.Join(dir, name)
		nw, old := cur+".new", cur+".old"
		if err := settleLeftovers(cur, nw, old); err != nil {
			return swapped, err
		}
		if err := writeNewWithAccess(nw, b, programFileSDDL); err != nil {
			return swapped, fmt.Errorf("writing %s: %v", nw, err)
		}
		had := true
		if err := rename(cur, old); errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			had = false
		} else if err != nil {
			return swapped, withCleanup(fmt.Errorf("moving %s aside: %v", cur, err), removeIfThere(nw))
		}
		if err := rename(nw, cur); err != nil {
			var back error
			if had {
				back = rename(old, cur)
			}
			return swapped, withCleanup(fmt.Errorf("putting %s in place: %v", cur, err), errors.Join(back, removeIfThere(nw)))
		}
		if !had {
			// Nothing to put back: a launcher new to this install.
			name = "+" + name
		}
		swapped = append(swapped, name)
	}
	return swapped, nil
}

// settleLeftovers finishes what an earlier upgrade stopped part way left:
// an old file with no current one is put back, then any .new and .old
// removed.
func settleLeftovers(cur, nw, old string) error {
	if _, err := os.Lstat(cur); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Lstat(old); err == nil {
			if err := rename(old, cur); err != nil {
				return fmt.Errorf("putting back %s, left by an earlier upgrade: %v", old, err)
			}
		}
	}
	for _, p := range []string{nw, old} {
		if err := removeIfThere(p); err != nil {
			return fmt.Errorf("removing %s, left by an earlier upgrade: %v", p, err)
		}
	}
	return nil
}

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
			errs = append(errs, fmt.Errorf("%s: %v (the old file is %s.old)", cur, err, cur))
		}
	}
	return errors.Join(errs...)
}

// dropOld removes the old files once the new ones are in place; one in
// use (a stub of the old version still running) is removed at the next
// restart, and returned.
func dropOld(dir string, swapped []string) []string {
	var later []string
	for _, s := range swapped {
		if strings.HasPrefix(s, "+") {
			continue
		}
		old := filepath.Join(dir, s) + ".old"
		if err := removeIfThere(old); err != nil {
			if removeAtRestart(old) == nil {
				later = append(later, old)
			}
		}
	}
	return later
}

// rename renames from to to, which must not be there, written through.
func rename(from, to string) error { return move(from, to, 0) }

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
