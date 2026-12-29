//go:build windows

package install

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/sweep"
)

// UninstallOptions is what Uninstall needs.
type UninstallOptions struct {
	// Name is the pairing's.
	Name string
	// Forget asks the pairing's service, starting it if it is stopped, to
	// delete the pairing's keys and state (the forget op), and returns
	// its answer: an error unless it answered that it forgot them or held
	// none.
	Forget func(n string) (string, error)
	// KeysOverwrite: if the service can't delete the keys (forget fails,
	// or there is no service), go on anyway, overwriting every file in
	// the state folder as an administrator before removing it (the
	// lead's call, GC #27920). Without it, the uninstall stops there.
	KeysOverwrite bool
	// SharesFound, if set, is given the shared folders that the run
	// accounts were given access to, once they are known and before any
	// entry is taken off, so that they can be shown at once.
	SharesFound func(folders []string)
}

// Uninstalled is what an uninstall did.
type Uninstalled struct {
	Service string
	// Forgot is the service's answer to forget, when it was asked.
	Forgot string
	// Forgotten: the service confirmed it deleted the keys and state (or
	// held none).
	Forgotten bool
	// Disabled: the service's start was set to disabled.
	Disabled bool
	// NotForgotten is why the service did not delete the keys, when it
	// did not and KeysOverwrite went on without it.
	NotForgotten string
	// Overwritten: the state folder's files were overwritten by this
	// uninstall (KeysOverwrite), not wiped by the service.
	Overwritten bool
	// Ended is how many runner processes the sweep ended.
	Ended int
	// Removed names what was removed, in order.
	Removed []string
	// Later names what is removed at the computer's next restart: a file
	// in use (this program, when run from the program folder).
	Later []string
	// Left names what could not be removed, each with why.
	Left []string
	// Notes says what was found and left as it is, which does not make the
	// uninstall fail.
	Notes []string
	// Untouched are the accounts left as they were because no record
	// vouches for them as this install's run accounts, or because the
	// one the record names has another name now (option b, GC #36358).
	// RecordUnread, when set, is why the record was not trusted; the
	// record is then kept, and Left says so.
	Untouched    []UntouchedAccount
	RecordUnread string
	// Unattributed are shared folders where entries of a run account's
	// SID not known, or of an account left as it is, may be left.
	Unattributed []string
}

// UntouchedAccount is an account uninstall left as it was: Name, the run
// account's name; SID, the account's; Now, for a run account the record
// vouches for that has another name now, that name ("" for an account
// under the run account's name that no record vouches for).
type UntouchedAccount struct {
	Name, SID, Now string

	// During: the run account was renamed while this uninstall ran, after
	// its processes were ended and, it may be, its entries on shared
	// folders taken off.
	During bool
	// Changed: while this uninstall ran, the name came to have another
	// SID (Then; "" when no account has the name any more), so which
	// account has it is not known.
	Changed bool
	Then    string
}

// goneSettled is what settleGone found and did for a run account's SID.
type goneSettled struct {
	// There: the SID names an account, Now by name, which is left as it
	// is.
	There bool
	Now   string
	// LookupErr: the SID could not be looked up, so nothing was taken
	// off it.
	LookupErr error
	// The deny entries' and the rights' removal, by the SID, when it
	// names no account.
	DenyErr, RightsErr error
}

// settleGone is the one rule for a run account of this install whose
// name is gone, or which was just removed by its name, used by uninstall
// and by install's undo (AGENT-PLAN A5.5): its SID is looked up. One that
// names no account has its scheduled-task deny entries and its rights
// taken off by the SID, both tried whatever the remover did (each is a
// no-op when there is nothing to take off); one that names an account
// (renamed) is left as it is; a lookup that fails takes nothing off. The
// caller keeps the SID in the record unless both removals succeeded.
func settleGone(sid *windows.SID) goneSettled {
	now, there, err := sidAccount(sid)
	switch {
	case err != nil:
		return goneSettled{LookupErr: err}
	case there:
		return goneSettled{There: true, Now: now}
	}
	return goneSettled{DenyErr: taskDenyRemove(sid), RightsErr: runnerRights(sid)}
}

// ErrAccountsUntouched: the uninstall went through, and nothing it could
// remove was left, but something was left as it was for an administrator
// to deal with: accounts (Uninstalled.Untouched), a record of the run
// accounts that could not be trusted (RecordUnread), or shared folders
// where entries of an unknown SID may be left (Unattributed).
var ErrAccountsUntouched = errors.New("the connector was uninstalled, but what an administrator deals with was left as it was")

// ErrUninstallStopped: the uninstall stopped before removing anything,
// because a step that everything after it relies on did not happen (the
// pairing's keys deleted by its service, the service stopped, the runner
// processes ended, the run accounts as they were when it began). What is
// installed is kept, and running uninstall again tries again.
var ErrUninstallStopped = errors.New("the connector was not uninstalled")

// ErrKeysNotDeleted: the uninstall stopped because the pairing's keys
// could not be confirmed deleted by its service (with
// ErrUninstallStopped); KeysOverwrite goes on instead.
var ErrKeysNotDeleted = errors.New("the pairing's keys were not deleted")

// ErrUninstallLeft: the uninstall went through, but some things could not
// be removed (Uninstalled.Left).
var ErrUninstallLeft = errors.New("the connector was uninstalled, but some of what it made could not be removed")

// Test seams for Uninstall, the real calls outside tests.
var (
	serviceCheck       = realServiceCheck
	serviceEnable      = realServiceEnable
	serviceDisable     = realServiceDisable
	serviceStopConfirm = realServiceStopConfirm
	serviceDelete      = realServiceDelete
	sweepRunners       = realSweepRunners
	serviceRights      = runner.RemoveAllRights
	runnerRights       = runner.RemoveAllRights
	serviceRightsBack  = func(sid *windows.SID) error { return runner.AddRights(sid, []string{assignPrimaryToken}) }
	eventSourceRemove  = eventlog.Remove
	stateRemove        = removeTree
	stateLook          = stateThere
	agentFolderRevoke  = revokeAgentFolderAccess
	profileDelete      = realProfileDelete
	profileWait        = 2 * time.Minute
)

var (
	// sidAccount says whether sid names an account on this computer, and
	// its name if so.
	sidAccount = func(sid *windows.SID) (string, bool, error) {
		acct, dom, _, err := sid.LookupAccount("")
		if errors.Is(err, windows.ERROR_NONE_MAPPED) {
			return "", false, nil
		}
		if err != nil {
			return "", false, err
		}
		if dom != "" {
			acct = dom + `\` + acct
		}
		return acct, true, nil
	}
)

// Uninstall removes what Install made for pairing o.Name, under the
// install lock, in this order (AGENT-PLAN A5.5):
//
//  0. a service of the name is checked to be the one install makes (its
//     program and account), or nothing is touched;
//  1. the pairing's keys and state, deleted by its service (o.Forget),
//     which alone can open them; a service an earlier uninstall disabled
//     is set to start on demand for it;
//  2. the service's start disabled, so the member's agent can't start it
//     again, then the service stopped, and confirmed stopped;
//  3. the runner accounts' processes, ended and confirmed ended (the
//     sweep);
//  4. the state folder, looked up again, removed without following a link
//     (overwritten first if the service did not delete the keys);
//  5. each runner account the record vouches for, by the SID it has, then
//     its rights and scheduled-task deny entries by that SID (an account
//     that stays keeps them); for one gone by its name, what is left of it
//     by the SID recorded; an account the record does not vouch for, or a
//     recorded one under another name, is left as it is (Untouched);
//  6. the service account's rights, then the service, then its event
//     source;
//  7. the service's entry on the agent folder, the run configuration, the
//     configuration file and the program folder;
//  8. the service account's profile, which Windows may hold for a while
//     after the service is deleted.
//
// If 0 to 3 do not happen, nothing more is removed (ErrUninstallStopped;
// with ErrKeysNotDeleted when the keys were the reason): a runner's deny
// entries stay while one of its processes may run, and the state stays
// while its keys are not known to be deleted. From 4 on, a failure is
// reported and the uninstall goes on (ErrUninstallLeft), but a state
// folder that can't be removed, or a service that can't be deleted (its
// grant given back), keeps the service and what it needs to start, so
// that running uninstall again can ask it to forget again. A state folder
// seen only at 4, with no forget, is overwritten only with
// KeysOverwrite; without it the uninstall stops there.
func Uninstall(o UninstallOptions) (Uninstalled, error) {
	u := Uninstalled{Service: channel.ServiceName(o.Name)}
	if !channel.ValidName(o.Name) {
		return u, fmt.Errorf("%w: %q is not a pairing's name", ErrUninstallStopped, o.Name)
	}
	cfg, err := configPath(o.Name)
	if err != nil {
		return u, fmt.Errorf("%w: the configuration file's path: %v", ErrUninstallStopped, err)
	}
	vettidPD := filepath.Dir(filepath.Dir(cfg))
	unlock, err := installLock(vettidPD, true)
	if err != nil {
		return u, fmt.Errorf("%w: %w", ErrUninstallStopped, err)
	}
	// And the share lock: no share command changes a folder of this
	// pairing while its shares' entries are removed.
	sunlock, err := uninstallShareLock(vettidPD)
	if err != nil {
		_ = unlock(true)
		return u, fmt.Errorf("%w: %w", ErrUninstallStopped, err)
	}
	err = uninstallLocked(o, cfg, &u)
	if err == nil {
		// A member-check service an interrupted install left, while the
		// install lock still keeps any install from making one.
		note, rerr := removeLeftCheck()
		if rerr != nil {
			u.Left = append(u.Left, "a member-check service ("+rerr.Error()+")")
		}
		if note != "" {
			u.Notes = append(u.Notes, note)
		}
	}
	_ = sunlock()
	uerr := unlock(true)
	if err != nil {
		return u, err
	}
	if uerr != nil {
		u.Left = append(u.Left, uerr.Error())
	}
	// %ProgramData%\VettID, if nothing else is in it: another install may
	// hold or have made it since, which leaves it.
	if rerr := removeIfThere(vettidPD); rerr != nil && !inUse(rerr) {
		u.Left = append(u.Left, fmt.Sprintf("the folder %s (%v)", vettidPD, rerr))
	}
	if len(u.Left) > 0 {
		return u, ErrUninstallLeft
	}
	if len(u.Untouched) > 0 || u.RecordUnread != "" || len(u.Unattributed) > 0 {
		return u, ErrAccountsUntouched
	}
	return u, nil
}

func uninstallLocked(o UninstallOptions, cfg string, u *Uninstalled) error {
	n := o.Name
	stop := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrUninstallStopped, fmt.Sprintf(format, a...))
	}
	stopKeys := func(format string, a ...any) error {
		return fmt.Errorf("%w: %w: %s", ErrUninstallStopped, ErrKeysNotDeleted, fmt.Sprintf(format, a...))
	}
	agentDir := filepath.Dir(cfg)
	state := filepath.Join(agentDir, n)
	svcSID, err := windows.StringToSid(channel.ServiceSID(u.Service))
	if err != nil {
		return stop("the service's SID: %v", err)
	}
	exists, err := serviceExists(u.Service)
	if err != nil {
		return stop("whether the service %s is there could not be read: %v", u.Service, err)
	}
	hasState, err := stateLook(state)
	if err != nil {
		return stop("%v", err)
	}
	// A service of the name that is not the one install makes (its
	// program or its account differs) is not touched.
	if exists {
		if err := serviceCheck(u.Service, n); err != nil {
			return stop("the service %s is not as install makes it (%v), so nothing was touched", u.Service, err)
		}
	}

	// The run accounts, by the record install wrote as it made each
	// (option b, GC #36358): an account under a run account's name that
	// the record does not vouch for (no record, a record that can't be
	// trusted, one without that slot, or another SID) is left as it is,
	// and so is one the record names that has another name now; one the
	// record names whose SID names no account any more has what is left
	// of it removed by that SID. The SIDs are looked up once, here, and
	// this snapshot is what every later step uses.
	pf, err := knownFolder(windows.FOLDERID_ProgramFiles)
	if err != nil {
		return stop("the Program Files folder: %v", err)
	}
	progDir := filepath.Join(pf, "VettID", n)
	sids, err := runnerSIDs(n)
	if err != nil {
		return stop("%v", err)
	}
	rec, why := uninstallRecord(progDir)
	u.RecordUnread = why
	// ours: by its name, the SID the record has; gone: the record's SID,
	// which names no account now.
	ours, gone := map[int]*windows.SID{}, map[int]*windows.SID{}
	// lookupLeft: a recorded SID could not be looked up, so the record is
	// kept for a later uninstall.
	lookupLeft := false
	// untouchedAt: the accounts left as they are, by slot, for the
	// shares' report.
	untouchedAt := map[int][]UntouchedAccount{}
	defer func() {
		for slot := 1; slot <= runner.Slots; slot++ {
			u.Untouched = append(u.Untouched, untouchedAt[slot]...)
		}
	}()
	for slot := 1; slot <= runner.Slots; slot++ {
		name, _ := runner.Name(n, slot)
		live, r := sids[slot], rec[slot]
		if live != nil && r != nil && live.Equals(r) {
			ours[slot] = live
			continue
		}
		if live != nil {
			untouchedAt[slot] = append(untouchedAt[slot], UntouchedAccount{Name: name, SID: live.String()})
		}
		if r == nil {
			continue
		}
		now, there, err := sidAccount(r)
		switch {
		case err != nil:
			u.Left = append(u.Left, fmt.Sprintf("the run account %s (%s), gone by its name: its SID could not be looked up (%v), so what may be left of it (its processes, rights and scheduled-task deny entries) was not touched, and the record of the run accounts' SIDs is kept; once the SID can be looked up, run uninstall again", name, r, err))
			lookupLeft = true
		case there:
			untouchedAt[slot] = append(untouchedAt[slot], UntouchedAccount{Name: name, SID: r.String(), Now: now})
		default:
			gone[slot] = r
		}
	}

	// 1. The keys, deleted by the service that holds them; with
	// KeysOverwrite, overwritten by this uninstall if it can't. A service
	// an earlier uninstall left disabled is set to start on demand for
	// forget, and disabled again if the uninstall stops here.
	switch {
	case exists:
		enabled, err := serviceEnable(u.Service)
		if err != nil {
			return stop("the service's start could not be enabled for forget (%v)", err)
		}
		answer, err := o.Forget(n)
		u.Forgot = answer
		switch {
		case err == nil:
			u.Forgotten = true
		case !o.KeysOverwrite:
			if enabled {
				if derr := serviceDisable(u.Service); derr != nil {
					return stopKeys("the service could not be confirmed to have deleted the pairing's keys and state (%v); and its start, enabled for forget, could not be disabled again (%v)", err, derr)
				}
			}
			return stopKeys("the service could not be confirmed to have deleted the pairing's keys and state (%v)", err)
		default:
			u.NotForgotten = err.Error()
		}
	case hasState && !o.KeysOverwrite:
		return stopKeys("the state folder %s is there but its service is not, so nothing can delete the pairing's keys in it", state)
	case hasState:
		u.NotForgotten = "its service is not there"
	}

	// 2. The service: not to be started again, and stopped.
	if exists {
		if err := serviceDisable(u.Service); err != nil {
			return stop("the service's start could not be disabled (%v)", err)
		}
		u.Disabled = true
		if err := serviceStopConfirm(u.Service); err != nil {
			return stop("the service could not be confirmed stopped (%v)", err)
		}
	}

	// 3. The runner accounts, by the snapshot's SIDs, and their
	// processes. Looked up again now that the service is stopped, they
	// must be as in the snapshot: an account made, removed or replaced
	// meanwhile stops the uninstall before anything more is removed.
	now, err := runnerSIDs(n)
	if err != nil {
		return stop("%v", err)
	}
	if err := sameSIDs(n, sids, now); err != nil {
		// An account left by its name whose name has another SID now:
		// which account has it is not known, so no command is given.
		for slot, us := range untouchedAt {
			for i := range us {
				if us[i].Now == "" && (now[slot] == nil || now[slot].String() != us[i].SID) {
					us[i].Changed = true
					if now[slot] != nil {
						us[i].Then = now[slot].String()
					}
				}
			}
		}
		return stop("%v", err)
	}
	// The processes of the accounts this install made: those it vouches
	// for, and those gone, by the SID recorded.
	sweep := map[int]*windows.SID{}
	for slot, sid := range ours {
		sweep[slot] = sid
	}
	for slot, sid := range gone {
		sweep[slot] = sid
	}
	if len(sweep) > 0 {
		ended, err := sweepRunners(u.Service, sweep)
		u.Ended = ended
		if err != nil {
			return stop("the run accounts' processes could not all be confirmed ended (%v)", err)
		}
	}

	// From here on, every step is tried, and what fails is named.
	// err's text may name files inside the state folder, which the
	// service's account chose: shown escaped.
	left := func(what string, err error) {
		u.Left = append(u.Left, fmt.Sprintf("%s (%s)", what, displayText(err.Error())))
	}
	done := func(what string) { u.Removed = append(u.Removed, what) }

	// 4. The state folder, looked up again (forget's own start may have
	// made it), while the service is still there: if it can't be removed,
	// the service is kept, so a later uninstall can forget again.
	stateKept := false
	there, err := stateLook(state)
	switch {
	case u.Forgotten || o.KeysOverwrite:
	case err != nil:
		// Not known, with no forget: the keys may be there, so nothing
		// else is removed.
		return stopKeys("%v, and no service deleted the pairing's keys", err)
	case there:
		// Seen only now, with no forget: overwritten only with the flag.
		return stopKeys("the state folder %s is there, and no service deleted the pairing's keys in it", state)
	}

	// The shares' entries, while the run accounts and the record of the
	// shares are still there (chosen; not in the spec): by the SIDs the
	// accounts have, or the ones install recorded for an account already
	// gone.
	shares := removeShares(n, state, progDir, svcSID, rec, ours, o.SharesFound)
	u.Unattributed = shares.Unattributed
	removeState := func() {
		overwrite := !u.Forgotten
		switch err := stateRemove(state, svcSID, overwrite); {
		case err != nil && overwrite:
			left("the state folder "+state+", whose keys may not all be overwritten", err)
			stateKept = true
		case err != nil:
			left("the state folder "+state, err)
			stateKept = true
		default:
			u.Overwritten = overwrite
			done("the state folder " + state)
		}
	}
	// A state folder that may be the only record of a share left waits
	// until it is known whether a run account is left (keepState).
	stateForShares := shares.Keep && there
	switch {
	case stateForShares:
	case err != nil:
		left("the state folder "+state, err)
		stateKept = true
	case there:
		removeState()
	}

	// 5. Each runner: the account, then its deny entries by its SID. An
	// account that can't be removed is kept with them, and the record of
	// the run accounts' SIDs is kept while any account, or entry of one
	// deleted, is left.
	runnerLeft := lookupLeft
	deleted := map[int]bool{}
	for slot := 1; slot <= runner.Slots; slot++ {
		name, _ := runner.Name(n, slot)
		// removed: this uninstall removed the account by its name; else
		// it was gone by its name at the start.
		sid, removed := gone[slot], false
		if sid == nil {
			if sid = ours[slot]; sid == nil {
				continue
			}
			// The account first, then what has its SID: an account that
			// stays keeps every right and deny entry it has.
			switch err := runnerRemove(n, slot, sid); {
			case errors.Is(err, runner.ErrNotMade):
				// Another account took the name meanwhile: it is left as
				// it is and named, and the recorded SID is settled.
				now, lerr := runnerSIDs(n)
				if lerr != nil || now[slot] == nil {
					// Free again, or the run accounts not looked up again
					// (either slot's lookup failing): its rights and deny
					// entries are not taken off now (its entries on shared
					// folders may already be); the record stays, and a
					// rerun settles it.
					why := err
					if lerr != nil {
						why = lerr
					}
					left(fmt.Sprintf("the rights and scheduled-task deny entries of the run account %s (%s): when it was to be deleted, another account had its name, and then the name was free again or the run accounts could not be looked up again, so neither was taken off, and the record of the run accounts' SIDs is kept; run uninstall again", name, sid), why)
					runnerLeft = true
					continue
				}
				untouchedAt[slot] = append(untouchedAt[slot], UntouchedAccount{Name: name, SID: now[slot].String()})
			case err != nil:
				left(fmt.Sprintf("the run account %s (%s), with its rights and scheduled-task deny entries", name, sid), err)
				runnerLeft = true
				continue
			default:
				removed = true
			}
		}
		g := settleGone(sid)
		switch {
		case g.LookupErr != nil && removed:
			left(fmt.Sprintf("the run account %s (%s), with its rights and scheduled-task deny entries: whether it is deleted could not be looked up, so the record of the run accounts' SIDs is kept, and uninstall run again finds out", name, sid), g.LookupErr)
			runnerLeft = true
			continue
		case g.LookupErr != nil:
			left(fmt.Sprintf("the rights and scheduled-task deny entries of the run account %s (%s), already gone: its SID could not be looked up again, so nothing was taken off it, and the record of the run accounts' SIDs is kept; once the SID can be looked up, run uninstall again", name, sid), g.LookupErr)
			runnerLeft = true
			continue
		case g.There:
			// Renamed while this uninstall ran: left as it is.
			untouchedAt[slot] = append(untouchedAt[slot], UntouchedAccount{Name: name, SID: sid.String(), Now: g.Now, During: true})
			continue
		}
		deleted[slot] = true
		gone := "which is deleted; the record of the run accounts' SIDs is kept, so that uninstall run again removes them"
		if removed {
			done("the run account " + name)
		} else {
			gone = "already gone"
		}
		if g.DenyErr != nil {
			left(fmt.Sprintf("the scheduled-task deny entries for the run account %s (%s), %s", name, sid, gone), g.DenyErr)
			runnerLeft = true
		}
		if g.RightsErr != nil {
			left(fmt.Sprintf("the rights of the run account %s (%s), %s", name, sid, gone), g.RightsErr)
			runnerLeft = true
		}
		if g.DenyErr != nil || g.RightsErr != nil {
			continue
		}
		if removed {
			done(fmt.Sprintf("the scheduled-task deny entries for the run account %s", name))
			continue
		}
		// Its name off the hidden list, unless an account has the name
		// now: that one is left as it is. The name is said to stay there
		// only when it does: a replacement seen at the removal's second
		// check came after the name was taken off.
		if sids[slot] != nil {
			// Silent only when the name is known not to be on it.
			switch h, err := runnerHidden(name); {
			case err != nil:
				u.Notes = append(u.Notes, fmt.Sprintf("The name %s may still be on the sign-in screen's list of hidden accounts, which could not be read (%s): an account has that name now, and was left as it is.", name, displayText(err.Error())))
			case h:
				u.Notes = append(u.Notes, fmt.Sprintf("The name %s stays on the sign-in screen's list of hidden accounts: an account has that name now, and was left as it is.", name))
			}
		} else if err := runnerRemove(n, slot, sid); err != nil {
			left(fmt.Sprintf("what is left of the run account %s (%s), already gone", name, sid), err)
			runnerLeft = true
			continue
		}
		done(fmt.Sprintf("what was left of the run account %s (%s), already gone: any scheduled-task deny entries and rights of its SID", name, sid))
	}

	// An account left as it is, for whatever reason, may have entries on
	// any shared folder known (the one rule for the folders named): each
	// is named once.
	for slot := 1; slot <= runner.Slots; slot++ {
		if len(untouchedAt[slot]) > 0 {
			u.Unattributed = slices.Clone(shares.Folders)
			break
		}
	}

	// What is known of each run account now. One gone before this
	// uninstall is gone only if its SID names no account: one that names
	// another account, or can't be looked up, counts as left for what is
	// kept.
	slots := make([]slotGone, runner.Slots)
	accountLeft := runnerLeft
	for slot := 1; slot <= runner.Slots; slot++ {
		g := &slots[slot-1]
		g.Name, _ = runner.Name(n, slot)
		switch sid := shares.SIDs[slot]; {
		case len(untouchedAt[slot]) > 0:
			g.Untouched = untouchedAt[slot]
		case deleted[slot]:
			g.Gone = true
		case sids[slot] != nil:
		case sid == nil:
			g.Gone = true
		default:
			there, err := sidThere(sid)
			switch {
			case err != nil:
				g.Note = fmt.Sprintf("could not be looked up (%v)", err)
			case there:
				g.Note, g.Named = "now names another account", true
			default:
				g.Gone = true
			}
		}
		// One left as it is (by its name, or renamed) keeps nothing: a
		// rerun can't change it.
		if !g.Gone && len(g.Untouched) == 0 {
			accountLeft = true
		}
	}
	if stateForShares {
		if keepState(shares, accountLeft) {
			why := "kept, since it may be the only record of a shared folder whose entries are left, and a run account is left too"
			if !u.Forgotten {
				why += "; the keys in it are not overwritten"
			}
			left("the state folder "+state+", which holds the record of the shared folders", errors.New(why))
			stateKept = true
		} else {
			removeState()
		}
	}
	if stateKept {
		u.Notes = append(u.Notes, runsEntriesNote(accountLeft))
	}
	listKept := shares.Listed && accountLeft && (len(shares.Left) > 0 || shares.Unread != "")
	reportShares(u, shares, slots, stateKept || listKept)
	finishSharesLeft(u, progDir, shares, !accountLeft)
	for _, p := range sharesAsideThere(progDir) {
		if strings.EqualFold(p, shares.SetAside) {
			continue // named above, as moved aside now
		}
		left(p, errors.New("a list of shared folders an earlier uninstall could not read, moved aside and never read again; "+asideAdvice))
	}

	// kept: what the service needs to start again, for a later
	// uninstall's forget: its rights, the service, its event source, the
	// agent folder's entry, its configuration and its program.
	keep := func(why string) {
		left("the service "+u.Service+", its rights, event source, configuration and program", errors.New("kept, disabled, so that uninstall can be run again "+why))
	}
	if stateKept && exists {
		keep("once the state folder can be removed")
		return nil
	}

	// 6. The service account's rights, the service, its event source. A
	// service that can't be deleted gets its grant back, and keeps the
	// rest.
	if err := serviceRights(svcSID); err != nil {
		left("the service account's rights", err)
	}
	if exists {
		if err := serviceDelete(u.Service); err != nil {
			left("the service "+u.Service, err)
			if rerr := serviceRightsBack(svcSID); rerr != nil {
				left("the service account's grant of "+assignPrimaryToken+", taken off before the deletion and not given back, so the service can't start for a later uninstall's forget", rerr)
			}
			keep("once the service can be deleted")
			return nil
		}
		done("the service " + u.Service)
	}
	if there, err := eventSourceExists(u.Service); err != nil {
		left("the event source "+u.Service, err)
	} else if there {
		if err := eventSourceRemove(u.Service); err != nil {
			left("the event source "+u.Service, err)
		} else {
			done("the event source " + u.Service)
		}
	}

	// 7. The agent folder's entry, the run configuration and the
	// configuration, the program.
	if err := agentFolderRevoke(n); err != nil {
		left("the service's entry on the folder "+agentDir, err)
	}
	rc := runConfigPathFor(cfg)
	if _, err := os.Lstat(rc); err == nil {
		if err := os.Remove(rc); err != nil {
			left("the run configuration "+rc, err)
		} else {
			done("the run configuration " + rc)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		left("the run configuration "+rc, err)
	}
	if _, err := os.Lstat(cfg); err == nil {
		if err := os.Remove(cfg); err != nil {
			left("the configuration file "+cfg, err)
		} else {
			done("the configuration file " + cfg)
		}
	}
	if err := removeIfThere(agentDir); err != nil && !inUse(err) {
		left("the folder "+agentDir, err)
	}
	// The record of the run accounts' SIDs, and the program folder with
	// it, are kept only while a rerun can finish something by itself: a
	// share's entries left with a run account a rerun removes, or a run
	// account (or its entries) left by a refusal or a lookup. An account
	// left as it is keeps nothing (the lead's decision 1, GC #36369).
	sharesOpen := len(shares.Left) > 0 || shares.Unread != ""
	removeProgramFolder(n, u, runnerLeft || (accountLeft && sharesOpen))
	// After the program folder: a shortcut left does not keep the
	// upgrade's hold.
	uninstallShortcuts(n, u)

	// 8. The service account's profile.
	if err := profileDelete(u.Service, svcSID, profileWait); err != nil {
		left("the service account's profile", err)
	}
	return nil
}

// stateThere says whether the state folder's name is there (as itself,
// a link included: the removal refuses one).
func stateThere(state string) (bool, error) {
	_, err := os.Lstat(state)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	}
	return false, fmt.Errorf("whether the state folder %s is there could not be read: %v", state, err)
}

// inUse: a folder not removed because something else is in it or holds
// it, which is not this pairing's to remove.
func inUse(err error) bool {
	return errors.Is(err, windows.ERROR_DIR_NOT_EMPTY) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

// removeProgramFolder removes the files the install put in the pairing's
// program folder, then the folder and %ProgramFiles%\VettID if nothing
// else is in them. A file in use (the program running this uninstall)
// and its folder are removed at the next restart.
func removeProgramFolder(n string, u *Uninstalled, keepRecord bool) {
	pf, err := knownFolder(windows.FOLDERID_ProgramFiles)
	if err != nil {
		u.Left = append(u.Left, fmt.Sprintf("the program folder (the Program Files folder: %v)", err))
		return
	}
	dir := filepath.Join(pf, "VettID", n)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return
	}
	// A link in place of the folder, or of VettID above it, is not
	// followed: nothing in it is touched.
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := notLink(d); err != nil {
			u.Left = append(u.Left, fmt.Sprintf("the program folder %s (%v, so nothing in it was touched)", dir, err))
			return
		}
	}
	later := false
	// A list of shares left that a stop left half written goes too.
	// So does a record of the run accounts' SIDs that a stop left half
	// written: the record itself is whole without it.
	names := []string{programName, launcherName, sharesLeftName + ".next", sidRecordName + ".next"}
	if keepRecord {
		// A later uninstall checks the accounts left against it.
		u.Left = append(u.Left, fmt.Sprintf("%s (kept while a run account is left)", filepath.Join(dir, sidRecordName)))
	} else {
		names = append(names, sidRecordName)
	}
	// What an upgrade left: a staged .new, an .old not yet dropped, and
	// an .old moved aside while in use.
	extra, err := upgradeLeftovers(dir)
	if err != nil {
		u.Left = append(u.Left, fmt.Sprintf("the program folder %s (its files could not be listed: %v)", dir, err))
	}
	names = append(names, extra...)
	// An upgrade's hold, kept while anything else is left: the service
	// may still be there to start.
	if hold := filepath.Join(dir, channel.UpgradeHoldName); len(u.Left) > 0 {
		if _, err := os.Lstat(hold); err == nil {
			u.Left = append(u.Left, fmt.Sprintf("%s (an upgrade's hold on runs, kept while the rest is left)", hold))
		}
	} else {
		// With its update's next copy, if a stop left one.
		names = append(names, channel.UpgradeHoldName, channel.UpgradeHoldName+"-next")
	}
	for _, f := range names {
		p := filepath.Join(dir, f)
		err := removeIfThere(p)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			if lerr := removeAtRestart(p); lerr == nil {
				u.Later = append(u.Later, p)
				later = true
				continue
			}
		}
		if err != nil {
			u.Left = append(u.Left, fmt.Sprintf("%s (%v)", p, err))
		}
	}
	// The folder stays with the record kept in it.
	if keepRecord {
		return
	}
	if later {
		if err := removeAtRestart(dir); err != nil {
			u.Left = append(u.Left, fmt.Sprintf("the program folder %s (%v)", dir, err))
		} else {
			u.Later = append(u.Later, dir)
		}
		return
	}
	if err := removeIfThere(dir); err != nil {
		u.Left = append(u.Left, fmt.Sprintf("the program folder %s (%v)", dir, err))
		return
	}
	u.Removed = append(u.Removed, "the program folder "+dir)
	if err := removeIfThere(filepath.Dir(dir)); err != nil && !inUse(err) {
		u.Left = append(u.Left, fmt.Sprintf("the folder %s (%v)", filepath.Dir(dir), err))
	}
}

// upgradeLeftovers lists the files in the program folder dir that an
// upgrade leaves: <file>.new, <file>.old and <file>.old-<8 hex>, for the
// program and the launcher.
func upgradeLeftovers(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if isUpgradeLeftover(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// isUpgradeLeftover says whether name is one of upgradeLeftovers' forms.
func isUpgradeLeftover(name string) bool {
	for _, f := range []string{programName, launcherName} {
		rest, ok := strings.CutPrefix(strings.ToLower(name), strings.ToLower(f))
		if !ok {
			continue
		}
		if rest == ".new" || rest == ".old" {
			return true
		}
		if h, ok := strings.CutPrefix(rest, ".old-"); ok && len(h) == 8 {
			if _, err := hex.DecodeString(h); err == nil {
				return true
			}
		}
	}
	return false
}

// notLink checks that path is a folder and not a link (a reparse point).
func notLink(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	a, err := windows.GetFileAttributes(p)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s is a link", path)
	}
	if a&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("%s is not a folder", path)
	}
	return nil
}

// removeAtRestart has Windows remove path at the next restart.
func removeAtRestart(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

// openService opens the service name for access, for f.
func openService(name string, access uint32, f func(h windows.Handle) error) error {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return fmt.Errorf("the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(scm)
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	h, err := windows.OpenService(scm, p, access)
	if err != nil {
		return fmt.Errorf("opening it: %w", err)
	}
	defer windows.CloseServiceHandle(h)
	return f(h)
}

// realServiceCheck checks that the service runs the program install
// puts in the pairing's program folder, as install writes its command
// line, in its own virtual account.
func realServiceCheck(name, n string) error {
	pf, err := knownFolder(windows.FOLDERID_ProgramFiles)
	if err != nil {
		return fmt.Errorf("the Program Files folder: %w", err)
	}
	want := `"` + filepath.Join(pf, "VettID", n, programName) + `" service --name ` + n
	return openService(name, windows.SERVICE_QUERY_CONFIG, func(h windows.Handle) error {
		s := &mgr.Service{Name: name, Handle: h}
		c, err := s.Config()
		if err != nil {
			return fmt.Errorf("reading its configuration: %w", err)
		}
		if c.BinaryPathName != want {
			return fmt.Errorf("it runs %s, not %s", c.BinaryPathName, want)
		}
		if c.ServiceStartName != `NT SERVICE\`+name {
			return fmt.Errorf("it runs as %s, not NT SERVICE\\%s", c.ServiceStartName, name)
		}
		return nil
	})
}

// setStartType changes only the service's start type.
func setStartType(h windows.Handle, t uint32) error {
	return windows.ChangeServiceConfig(h, windows.SERVICE_NO_CHANGE, t, windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil)
}

// realServiceEnable sets a disabled service to start on demand, as
// install makes it, and says whether it did.
func realServiceEnable(name string) (bool, error) {
	changed := false
	err := openService(name, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_CHANGE_CONFIG, func(h windows.Handle) error {
		s := &mgr.Service{Name: name, Handle: h}
		c, err := s.Config()
		if err != nil {
			return fmt.Errorf("reading its configuration: %w", err)
		}
		if c.StartType != mgr.StartDisabled {
			return nil
		}
		if err := setStartType(h, windows.SERVICE_DEMAND_START); err != nil {
			return err
		}
		changed = true
		return nil
	})
	return changed, err
}

// realServiceDisable sets the service's start to disabled, so nobody
// starts it again (the member may start it, but not change it).
func realServiceDisable(name string) error {
	return openService(name, windows.SERVICE_CHANGE_CONFIG, func(h windows.Handle) error {
		return setStartType(h, windows.SERVICE_DISABLED)
	})
}

// realServiceStopConfirm stops the service and waits until the service
// manager reports it stopped.
func realServiceStopConfirm(name string) error {
	return openService(name, windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS, func(h windows.Handle) error {
		return stopStarted(&mgr.Service{Name: name, Handle: h})
	})
}

// realServiceDelete deletes the service, which the service manager
// finishes once no one holds it open.
func realServiceDelete(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("the service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("opening it: %w", err)
	}
	defer s.Close()
	if err := s.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return err
	}
	return nil
}

// realSweepRunners ends every process of the runner accounts sids (by
// slot), the service being stopped (or gone): none is in a live run. It
// returns how many it ended, and an error unless every one is confirmed
// ended: the sweep could not run with the debug privilege, or a process
// could not be ended, or one could not be identified.
func realSweepRunners(service string, sids map[int]*windows.SID) (int, error) {
	c := sweep.Config{Runners: map[string]int{}, Live: func() (sweep.Live, error) { return stoppedLive(service) }}
	for slot, sid := range sids {
		c.Runners[sid.String()] = slot
	}
	r, err := sweep.Sweep(c)
	if err != nil {
		return 0, err
	}
	var why []string
	if r.NoDebug {
		why = append(why, "the debug privilege, which ending another account's processes needs, could not be enabled")
	}
	if r.LiveErr != "" {
		why = append(why, "the service's state: "+r.LiveErr)
	}
	for _, f := range r.NotEnded {
		why = append(why, fmt.Sprintf("process %d (%s) not ended: %s", f.PID, f.Image, f.Why))
	}
	for _, f := range r.Unsure {
		why = append(why, fmt.Sprintf("process %d (%s) left: %s", f.PID, f.Image, f.Why))
	}
	for _, f := range r.Unidentified {
		why = append(why, fmt.Sprintf("process %d (%s) not identified: %s", f.PID, f.Image, f.Why))
	}
	if len(why) > 0 {
		return len(r.Ended), errors.New(strings.Join(why, "; "))
	}
	return len(r.Ended), nil
}

// stoppedLive is the sweep's live answer at uninstall: nothing is live
// when the service manager reports the service stopped or gone; any
// other state is an error.
func stoppedLive(service string) (sweep.Live, error) {
	m, err := mgr.Connect()
	if err != nil {
		return sweep.Live{}, fmt.Errorf("the service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(service)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return sweep.Live{Stopped: true}, nil
	}
	if err != nil {
		return sweep.Live{}, err
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return sweep.Live{}, err
	}
	if st.State != svc.Stopped {
		return sweep.Live{}, fmt.Errorf("the service is in state %d, not stopped", st.State)
	}
	return sweep.Live{Stopped: true}, nil
}

var procDeleteProfile = windows.NewLazySystemDLL("userenv.dll").NewProc("DeleteProfileW")

// realProfileDelete deletes the service account's profile (its folder
// under ServiceProfiles and its registry entry), trying again for up to
// wait while Windows still holds it after the service stopped. Neither
// there is done.
func realProfileDelete(service string, sid *windows.SID, wait time.Duration) error {
	s, err := windows.UTF16PtrFromString(sid.String())
	if err != nil {
		return err
	}
	deadline := time.Now().Add(wait)
	for {
		r, _, e := procDeleteProfile.Call(uintptr(unsafe.Pointer(s)), 0, 0)
		if r != 0 || errors.Is(e, windows.ERROR_FILE_NOT_FOUND) || errors.Is(e, windows.ERROR_PATH_NOT_FOUND) {
			// What Windows did not count as the profile: the folder
			// without a registry entry, or the entry without a folder.
			left, err := accountLeftovers(service)
			if err != nil {
				return fmt.Errorf("reading it back: %w", err)
			}
			if left == "" {
				return nil
			}
			if time.Now().After(deadline) {
				return errors.New(left + "; running uninstall again after the computer restarts tries again")
			}
		} else if time.Now().After(deadline) {
			return fmt.Errorf("Windows still holds it %v after the service was deleted (%w); running uninstall again after the computer restarts tries again", wait, e)
		}
		time.Sleep(5 * time.Second)
	}
}

// removeTree removes the folder root and everything in it as an
// administrator: each entry opened relative to its open folder, as itself
// (a link is removed, never followed), with the backup and restore
// privileges on this thread only, so lists that name no administrator
// (the service's state) don't stop it. Root itself must be a folder, not
// a link, owned by owner (the pairing's service account, AGENT-PLAN
// A5.5), checked on the handle that removes it; otherwise nothing in it
// is touched.
//
// With overwrite, each file is overwritten with zeros and flushed before
// it is removed; a file with more than one name (a hard link, whose other
// name may be outside the tree) is neither overwritten nor removed, and is
// an error.
func removeTree(root string, owner *windows.SID, overwrite bool) error {
	return withPrivileges(func() error {
		p, err := windows.UTF16PtrFromString(root)
		if err != nil {
			return err
		}
		h, err := windows.CreateFile(p, windows.DELETE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("opening it: %w", err)
		}
		defer windows.CloseHandle(h)
		if err := ownFolder(h, owner); err != nil {
			return fmt.Errorf("%v, so nothing in it was touched", err)
		}
		return removeOpen(h, root, 0, overwrite)
	})
}

// ownFolder checks that h is a folder, not a link, owned by owner.
func ownFolder(h windows.Handle, owner *windows.SID) error {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("it is a link")
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("it is not a folder")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("its owner could not be read: %w", err)
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil {
		return fmt.Errorf("its owner could not be read: %v", err)
	}
	if !o.Equals(owner) {
		return fmt.Errorf("it is owned by %s, not the service's account %s", o, owner)
	}
	return nil
}

// maxDepth bounds how deep removeTree goes (chosen).
const maxDepth = 32

// removeOpen empties h if it is a folder and not a link, then deletes it.
// It goes on past an entry it can't remove (or, with overwrite, can't
// overwrite), and returns them all; a folder left not empty is not
// deleted.
func removeOpen(h windows.Handle, path string, depth int, overwrite bool) error {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		if depth >= maxDepth {
			return fmt.Errorf("%s: more than %d folders deep", path, maxDepth)
		}
		names, err := listOpen(h)
		if err != nil {
			return fmt.Errorf("listing %s: %w", path, err)
		}
		var errs []error
		for _, name := range names {
			cp := filepath.Join(path, name)
			ch, err := openRelative(h, name)
			if err != nil {
				errs = append(errs, fmt.Errorf("opening %s: %w", cp, err))
				continue
			}
			if err := removeOpen(ch, cp, depth+1, overwrite); err != nil {
				errs = append(errs, err)
			}
			windows.CloseHandle(ch)
		}
		if len(errs) > 0 {
			return errors.Join(errs...)
		}
	}
	if overwrite && fi.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
		if fi.NumberOfLinks != 1 {
			return fmt.Errorf("%s has %d names (a hard link), so it is not overwritten", path, fi.NumberOfLinks)
		}
		if err := zeroFile(h, fi.FileAttributes, int64(fi.FileSizeHigh)<<32|int64(fi.FileSizeLow)); err != nil {
			return fmt.Errorf("overwriting %s: %w", path, err)
		}
	}
	// FILE_DISPOSITION_DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE:
	// the name goes at once, a read-only file included.
	flags := uint32(0x1 | 0x2 | 0x10)
	if err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&flags)), 4); err != nil {
		return fmt.Errorf("deleting %s: %w", path, err)
	}
	return nil
}

var procReOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")

// zeroFile writes size zero bytes over the file h (whose attributes are
// attrs) from its start and flushes them. A read-only file has the flag
// taken off first: no privilege lets a write through it. The write goes
// through a handle reopened from h (ReOpenFile), the same file, never a
// name looked up again.
func zeroFile(h windows.Handle, attrs uint32, size int64) error {
	if attrs&windows.FILE_ATTRIBUTE_READONLY != 0 {
		// FILE_BASIC_INFO: four times (0: unchanged), then the attributes.
		var bi struct {
			times [4]int64
			attrs uint32
			_     uint32
		}
		bi.attrs = attrs &^ windows.FILE_ATTRIBUTE_READONLY
		if bi.attrs == 0 {
			bi.attrs = windows.FILE_ATTRIBUTE_NORMAL
		}
		if err := windows.SetFileInformationByHandle(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi))); err != nil {
			return fmt.Errorf("taking off its read-only flag: %w", err)
		}
	}
	r, _, e := procReOpenFile.Call(uintptr(h), uintptr(windows.FILE_WRITE_DATA|windows.SYNCHRONIZE),
		uintptr(windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE), uintptr(windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT))
	if windows.Handle(r) == windows.InvalidHandle {
		return fmt.Errorf("opening it to write: %w", e)
	}
	w := windows.Handle(r)
	defer windows.CloseHandle(w)
	h = w
	buf := make([]byte, 64<<10)
	for left := size; left > 0; {
		n := int64(len(buf))
		if left < n {
			n = left
		}
		var done uint32
		if err := windows.WriteFile(h, buf[:n], &done, nil); err != nil {
			return err
		}
		if done == 0 {
			return errors.New("nothing was written")
		}
		left -= int64(done)
	}
	return windows.FlushFileBuffers(h)
}

// listOpen lists the folder h through a handle reopened from it with the
// list right (an open of the empty name relative to h: the same folder):
// only a folder is opened to be listed.
func listOpen(h windows.Handle) ([]string, error) {
	lh, err := openRelativeAs(h, "", windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE)
	if err != nil {
		return nil, fmt.Errorf("opening it to list: %w", err)
	}
	defer windows.CloseHandle(lh)
	return listFolder(lh)
}

// openRelative opens name in the folder dh as itself, to read its
// attributes, change them and delete it, with backup intent (listing and
// overwriting reopen it).
func openRelative(dh windows.Handle, name string) (windows.Handle, error) {
	return openRelativeAs(dh, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE)
}

// openRelativeAs opens name in the folder dh (dh itself for "") as
// itself, with rights and backup intent.
func openRelativeAs(dh windows.Handle, name string, rights uint32) (windows.Handle, error) {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dh, ObjectName: n}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, rights, &oa, &iosb, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return 0, err
	}
	return h, nil
}

// listFolder reads the names in the folder h, but "." and "..".
func listFolder(h windows.Handle) ([]string, error) {
	var names []string
	buf := make([]uint64, 8192) // 64 KiB, 8-byte aligned
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), 8*len(buf))
	for class := uint32(windows.FileFullDirectoryRestartInfo); ; class = windows.FileFullDirectoryInfo {
		err := windows.GetFileInformationByHandleEx(h, class, &b[0], uint32(len(b)))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		for off := 0; ; {
			// FILE_FULL_DIR_INFO: NextEntryOffset (0), FileNameLength
			// (60), FileName (68).
			next := *(*uint32)(unsafe.Pointer(&b[off]))
			n := *(*uint32)(unsafe.Pointer(&b[off+60]))
			name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&b[off+68])), n/2))
			if name != "." && name != ".." {
				names = append(names, name)
			}
			if next == 0 {
				break
			}
			off += int(next)
		}
	}
}

var procAdjustPrivileges = windows.NewLazySystemDLL("advapi32.dll").NewProc("AdjustTokenPrivileges")

// withPrivileges runs fn on one thread impersonating this process, with
// the backup and restore privileges enabled on that thread's token only
// (the process token is not changed), and reverts before it returns. It
// refuses to run fn if either can't be enabled.
func withPrivileges(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		return fmt.Errorf("impersonating itself: %w", err)
	}
	defer windows.RevertToSelf()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, true, &tok); err != nil {
		return fmt.Errorf("its thread's token: %w", err)
	}
	defer tok.Close()
	for _, name := range []string{"SeBackupPrivilege", "SeRestorePrivilege"} {
		var luid windows.LUID
		p, _ := windows.UTF16PtrFromString(name)
		if err := windows.LookupPrivilegeValue(nil, p, &luid); err != nil {
			return err
		}
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
		// It succeeds without the privilege, and says so only in the last
		// error.
		r, _, e := procAdjustPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
		if r == 0 || errors.Is(e, windows.ERROR_NOT_ALL_ASSIGNED) {
			return fmt.Errorf("the privilege %s: %v", name, e)
		}
	}
	return fn()
}

// runsEntriesNote says what the runs folder in a state folder that is
// left may still hold: entries for the run accounts' SIDs (the read of
// its attributes that git transfers set). Windows never gives a deleted
// account's SID to a new account, so with the accounts deleted they give
// nobody access; a new installation of the pairing removes them when
// its service starts (with git transfers on, its own run accounts'
// entries replace them; with them off, there are none).
func runsEntriesNote(accountLeft bool) string {
	if accountLeft {
		return "The runs folder in the state folder that is left may still have entries for the run accounts, which let them read that folder's attributes only. A run account is left too; running uninstall again removes the rest."
	}
	return "The runs folder in the state folder that is left may still have entries naming the run accounts, which are deleted now: they give nobody access, and a new installation of this pairing removes them when its service starts."
}
