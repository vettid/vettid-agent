//go:build windows

package install

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

// Options is what Install installs.
type Options struct {
	// Name is the pairing's name (channel.ValidName).
	Name string
	// Member is the account it is installed for, as ResolveMember gave it
	// and CheckMember passed it.
	Member Member
	// Program is the vettid-agent program to copy. The launcher is copied
	// from beside it when it is there.
	Program string
	// SendRunners hands pairing n's runner passwords to its running
	// service (the runners op) and returns its answer; nil, the hand-over
	// is skipped (tests of the steps alone).
	SendRunners func(n string, pws [][]byte) (string, error)
	// RunnersStored asks pairing n's running service whether runner
	// passwords are stored (the runners op with none), for a hand-over
	// whose answer was lost (ErrHandOverNoAnswer).
	RunnersStored func(n string) (bool, error)
	// Run is the run path and variables written to the run configuration
	// (runConfigSDDL), checked by the caller as the service checks them.
	Run channel.RunConfig
}

// Installed is what Install made.
type Installed struct {
	// Service is the service's name, vettid-agent-<n>, and ServiceSID its
	// account's SID (NT SERVICE\vettid-agent-<n>).
	Service, ServiceSID string
	// ProgramDir is %ProgramFiles%\VettID\<n>, and Program the program in it.
	ProgramDir, Program string
	// Launcher reports whether the launcher was copied beside the program.
	Launcher bool
	// Config is the pairing's configuration file, and RunConfig its run
	// configuration beside it.
	Config, RunConfig string
	// Runners are the pairing's two runner accounts, slot 1 then 2.
	Runners []string
	// Note is what the install leaves to say, if anything.
	Note string
	// Shortcuts are the Start menu's shortcuts made for pair and forget.
	Shortcuts []string

	// runnerPasswords are the runners' new passwords, slot 1 then 2, for
	// the hand-over to the service; Install wipes them before it returns.
	runnerPasswords [][]byte
}

const (
	programName  = "vettid-agent.exe"
	launcherName = "vettid-agent-launcher.exe"
	// assignPrimaryToken is the one privilege the service's account is
	// granted through the LSA policy (AGENT-PLAN A3.10c, A5.5).
	assignPrimaryToken = "SeAssignPrimaryTokenPrivilege"
)

// The access lists the installer sets.
const (
	// sharedFolderSDDL: %ProgramData%\VettID and its agent folder, when
	// the installer makes them: Administrators and SYSTEM change them,
	// Users read them.
	sharedFolderSDDL = "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"
	// ownedByAdministrators: the program's folders and files: owned by
	// Administrators, whoever runs the installer (the built-in
	// Administrator's own objects are otherwise owned by that account,
	// which the program folder's check refuses), their access list
	// inherited from Program Files.
	ownedByAdministrators = "O:BA"

	// stateFolderRights: the service's account on the agent folder, that
	// folder only: list and read it, and make its own state folder in it
	// (FILE_ADD_SUBDIRECTORY).
	stateFolderRights = 0x1200ad
	// folderChangeRights are the rights over a folder that would let
	// their holder change it or what is in it.
	folderChangeRights = fileAddFile | fileAddSubdirectory | fileWriteEA | fileDeleteChild | fileWriteAttributes |
		windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER

	// A folder's specific rights (winnt.h).
	fileAddFile         = 0x2
	fileAddSubdirectory = 0x4
	fileWriteEA         = 0x10
	fileDeleteChild     = 0x40
	fileWriteAttributes = 0x100
	fileTraverse        = 0x20
)

// configSDDL is the pairing's configuration file's access list:
// Administrators and SYSTEM change it, and the member and the service's
// account read it (AGENT-SEPARATE-ACCOUNT §4, "readable by the member"):
// another user of the computer can't read the channel's name.
func configSDDL(member, service string) string {
	return "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;" + member + ")(A;;FR;;;" + service + ")"
}

// runConfigSDDL is the run configuration's access list: Administrators
// and SYSTEM change it, and only the service's account reads it, so the
// member's agent sees neither the run path nor the variables' values.
func runConfigSDDL(service string) string {
	return "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;" + service + ")"
}

// runConfigPathFor is the run configuration beside configuration file
// cfg (channel.RunConfigPath).
func runConfigPathFor(cfg string) string { return strings.TrimSuffix(cfg, ".json") + ".run.json" }

// serviceSDDL is the service's own access list (the lead's call d):
// Windows' default for a new service without its INTERACTIVE entry, and
// the member, who may start it and query its status, nothing more, so the
// agent can't stop, reconfigure or repoint it (AGENT-PLAN A5.5).
func serviceSDDL(member string) string {
	return "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;SU)(A;;RPLC;;;" + member + ")"
}

// Test seams, the real calls outside tests.
var (
	// knownFolder is Windows' path of a known folder, never one taken from
	// an environment variable.
	// The shared programs folder is not verified, so that one missing is
	// found by checkShortcutsParent's walk, which names the folder.
	knownFolder = func(id *windows.KNOWNFOLDERID) (string, error) {
		flags := uint32(0)
		if id == windows.FOLDERID_CommonPrograms {
			flags = windows.KF_FLAG_DONT_VERIFY
		}
		return windows.KnownFolderPath(id, flags)
	}
	// configPath is pairing n's configuration file.
	configPath = channel.ConfigPath
	// serviceExists reports whether a service of that name exists.
	serviceExists = realServiceExists
	// eventSourceExists reports whether an Event Log source of that name
	// exists in the Application log.
	eventSourceExists = realEventSourceExists
	// accountLeftovers names what the service's account has left
	// from an earlier install: a profile, or rights through LSA.
	accountLeftovers = realAccountLeftovers
	// removeLeftCheck is RemoveMemberCheckService.
	removeLeftCheck = RemoveMemberCheckService
	// checkMemberToken is CheckMemberToken.
	checkMemberToken = CheckMemberToken
	// adminOnlyFolders is the program folder's check (run.AdminOnlyFolders).
	adminOnlyFolders = run.AdminOnlyFolders
	// adminOnlyAncestors is the check of the folders above
	// %ProgramFiles%\VettID (run.AdminOnlyAncestors).
	adminOnlyAncestors = run.AdminOnlyAncestors
	// lockWait is how long an install waits for another's lock.
	lockWait = 5 * time.Minute
	// runnerLocalSID, runnerCreate, runnerRemove and runnerToken are the
	// runner package's: the SID of the local user with slot's runner name,
	// and making, removing and signing on a runner; taskDenyAdd and
	// taskDenyRemove, taskdeny's: a runner's scheduled-task deny entries.
	runnerLocalSID = runner.LocalSID
	runnerCreate   = runner.Create
	runnerRemove   = runner.RemoveMade
	runnerHidden   = runner.Hidden
	taskDenyAdd    = taskdeny.AddFor
	taskDenyRemove = taskdeny.Remove
	runnerToken    = runner.BatchToken
	// handOver hands the started service the runner passwords and stops
	// it.
	handOver = realHandOver
	// serviceStart starts the service and waits for it to run; serviceStop
	// stops it and waits.
	serviceStart = realServiceStart
	serviceStop  = realServiceStop
	// installSteps are the changes Install makes, in order.
	installSteps = realSteps
	// installLock waits for and takes the computer's install lock in the
	// shared folder (making it if create), and returns its release.
	installLock = realInstallLock
)

// taskDenyAddKeeping is install's taskDenyAdd: a failed add leaves what
// it made, for the runner's undo (settleGone).
var taskDenyAddKeeping = taskdeny.AddForKeeping

// Install installs pairing o.Name for o.Member (AGENT-PLAN §6 A5.5): the
// program in %ProgramFiles%\VettID\<n>\, the shared folders under
// %ProgramData%\VettID, the configuration file, the Event Log source, and
// the service vettid-agent-<n> in an account of its own with the one
// privilege it is granted, and the pairing's two run accounts. The
// member's checks (CheckMember) come first, and are the caller's. With
// o.SendRunners, the service is then started once and handed the run
// accounts' passwords, and stopped.
//
// A name with a service, a configuration file, a program folder, an
// event source or a run account of its own already is refused
// (ErrInstalled), and so is a shared folder another account could change
// (ErrSharedFolder): the installer never takes one over. Each change, the
// service's first start included, is undone if a later one fails
// (ErrInstallFailed, naming what could not be undone). Once the service
// runs nothing is undone: a hand-over that fails keeps the install, with
// runs held (ErrRunnersNotStored) or its outcome not known
// (ErrRunnersUnknown), and the Installed returned with the error.
func Install(o Options) (Installed, error) {
	defer beginNotes()()
	if !channel.ValidName(o.Name) {
		return Installed{}, fmt.Errorf("%w: %q is not a pairing's name", ErrInstallFailed, o.Name)
	}
	pf, err := knownFolder(windows.FOLDERID_ProgramFiles)
	if err != nil {
		return Installed{}, fmt.Errorf("%w: the Program Files folder: %v", ErrInstallFailed, err)
	}
	cfg, err := configPath(o.Name)
	if err != nil {
		return Installed{}, fmt.Errorf("%w: the configuration file's path: %v", ErrInstallFailed, err)
	}
	in := Installed{
		Service:    channel.ServiceName(o.Name),
		ProgramDir: filepath.Join(pf, "VettID", o.Name),
		Config:     cfg,
		RunConfig:  runConfigPathFor(cfg),
	}
	in.ServiceSID = channel.ServiceSID(in.Service)
	in.Program = filepath.Join(in.ProgramDir, programName)
	// One install or uninstall at a time: they change the shared agent
	// folder's access list, and each must see what the other made.
	unlock, err := installLock(filepath.Dir(filepath.Dir(cfg)), true)
	if errors.Is(err, ErrSharedFolder) {
		// Its own refusal, with the shared folder's text; a folder that
		// could not be checked gets the install-failed text below.
		return Installed{}, err
	}
	if err != nil {
		return Installed{}, fmt.Errorf("%w: %w", ErrInstallFailed, err)
	}
	defer func() {
		for _, pw := range in.runnerPasswords {
			clear(pw)
		}
	}()
	err = installLocked(o, &in)
	// A failed install removes %ProgramData%\VettID if the lock made it
	// and it is empty. One whose runner passwords were not handed over is
	// installed, and keeps everything.
	kept := errors.Is(err, ErrRunnersNotStored) || errors.Is(err, ErrRunnersUnknown)
	uerr := unlock(err != nil && !kept)
	if kept {
		return in, err
	}
	if err != nil {
		// Nothing installed is reported, but a note (a check service
		// Windows still lists) is kept.
		return Installed{Note: in.Note}, withCleanup(err, uerr)
	}
	return in, nil
}

func installLocked(o Options, in *Installed) error {
	if err := preflight(o.Name, in); err != nil {
		return err
	}
	steps, err := installSteps(o, in)
	if err != nil {
		return err
	}
	if err := runSteps(steps); err != nil {
		return err
	}
	if o.SendRunners == nil {
		return nil
	}
	// The service is running (the last step started it, and made its
	// state folder): past here nothing is undone (the lead's call a, GC
	// #27521). Runs stay held until the passwords are stored, and the
	// error says so.
	return handOver(o, in)
}

// runnerThereText is install's refusal of an account with a run
// account's name (chosen; not in the spec).
func runnerThereText(name, sid string) string {
	return fmt.Sprintf("An account named %s (%s) is on this computer. That is the name of one of this pairing's run accounts, and the connector doesn't take an account over. If it is a run account that an earlier install or uninstall of this pairing left, delete it: net user %s /delete. If it isn't, give it another name. Then run this again.", name, sid, name)
}

// preflight refuses, before anything is changed, a name that is in use
// and a shared folder another account could change.
func preflight(n string, in *Installed) error {
	// A member-check service an interrupted install left is removed.
	note, err := removeLeftCheck()
	in.Note = joinNote(in.Note, note)
	if err != nil {
		return fmt.Errorf("%w: removing a member-check service an earlier install left: %v", ErrInstallFailed, err)
	}
	exists, err := serviceExists(in.Service)
	if err != nil {
		return fmt.Errorf("%w: looking for the service %s: %v", ErrInstallFailed, in.Service, err)
	}
	if exists {
		return fmt.Errorf("%w: the service %s exists", ErrInstalled, in.Service)
	}
	exists, err = eventSourceExists(in.Service)
	if err != nil {
		return fmt.Errorf("%w: looking for the event source %s: %v", ErrInstallFailed, in.Service, err)
	}
	if exists {
		return fmt.Errorf("%w: the event source %s exists", ErrInstalled, in.Service)
	}
	// The service's account comes from the name alone, so a state folder,
	// a profile or a grant left by an earlier install of the name would be
	// the new service's: the state of a pairing made for another member.
	left, err := accountLeftovers(in.Service)
	if err != nil {
		return fmt.Errorf("%w: looking for what an earlier install of the name left: %v", ErrInstallFailed, err)
	}
	if left != "" {
		return fmt.Errorf("%w: %s", ErrInstalled, left)
	}
	// A runner name held by a local user: not this install's to adopt or
	// remove (runner.Create refuses it too, later).
	for slot := 1; slot <= runner.Slots; slot++ {
		name, err := runner.Name(n, slot)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInstallFailed, err)
		}
		sid, exists, err := runnerLocalSID(n, slot)
		if err != nil {
			return fmt.Errorf("%w: looking for the runner account %s: %v", ErrInstallFailed, name, err)
		}
		if exists {
			return fmt.Errorf("%w: %s", ErrRunnerThere, runnerThereText(name, sid.String()))
		}
	}
	state := filepath.Join(filepath.Dir(in.Config), strings.TrimSuffix(filepath.Base(in.Config), ".json"))
	folder, err := shortcutsFolder()
	if errors.Is(err, ErrProgramsMissing) {
		return err
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInstallFailed, err)
	}
	for _, p := range append([]string{in.Config, in.RunConfig, in.ProgramDir, state}, shortcutPaths(n, folder)...) {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%w: %s exists", ErrInstalled, p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: looking for %s: %v", ErrInstallFailed, p, err)
		}
	}
	// The Start menu: the shared programs folder lets no one else add a
	// folder or a file in VettID's place, and a VettID folder already
	// there is one only an administrator can change; refused before any
	// account is made.
	if err := checkShortcutsParent(filepath.Dir(folder)); err != nil {
		if programsRefusal(err) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrInstallFailed, err)
	}
	if _, err := os.Lstat(folder); err == nil {
		h, err := holdShortcuts(folder)
		if err != nil {
			if errors.Is(err, ErrSharedFolder) || programsRefusal(err) {
				return err
			}
			return fmt.Errorf("%w: %v", ErrInstallFailed, err)
		}
		windows.CloseHandle(h)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: looking for %s: %v", ErrInstallFailed, folder, err)
	}
	agentDir := filepath.Dir(in.Config)
	for _, p := range []string{filepath.Dir(agentDir), agentDir} {
		err := checkSharedFolder(p, p == agentDir)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			continue
		}
		if errors.Is(err, ErrSharedFolder) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrInstallFailed, err)
	}
	return nil
}

// checkSharedFolder refuses (ErrSharedFolder) a shared folder that is a
// link, isn't a folder, or can be changed by anyone but Administrators,
// SYSTEM or TrustedInstaller. The agent folder (agent) may also let a
// single service's account make a folder in it: each pairing's service
// makes its state folder there. A folder that doesn't exist is
// os.ErrNotExist.
func checkSharedFolder(path string, agent bool) error {
	refuse := func(why string, a ...any) error {
		return fmt.Errorf("%w: %s %s", ErrSharedFolder, path, fmt.Sprintf(why, a...))
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return refuse("is not a valid path")
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return os.ErrNotExist
	}
	if err != nil && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("%w: %s %w", errFolderUnchecked, path, err)
	}
	if err != nil {
		// An administrator refused: a folder that keeps administrators out.
		return refuse("refuses an administrator: %v", err)
	}
	defer windows.CloseHandle(h)
	return folderRefusal(path, checkFolderHandle(h, agent))
}

// folderRefusal is checkFolderHandle's error for path: a folder that
// could not be read stays errFolderUnchecked (a failure to retry); one
// found unsafe is ErrSharedFolder.
func folderRefusal(path string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errFolderUnchecked):
		return fmt.Errorf("%s %w", path, err)
	}
	return fmt.Errorf("%w: %s %v", ErrSharedFolder, path, err)
}

// errFolderUnchecked: a shared folder could not be opened or read, so it
// was not checked: a failure to retry (ErrInstallFailed's text), not a
// folder found unsafe (ErrSharedFolder's), which tells an administrator to
// remove a folder that may hold live pairings.
var errFolderUnchecked = errors.New("could not be checked")

// checkFolderHandle is checkSharedFolder's check of an opened folder: not
// a link, a folder, and its security descriptor passing
// sharedFolderAccess.
func checkFolderHandle(h windows.Handle, agent bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("%w: %w", errFolderUnchecked, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("is a link or not a folder")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("refuses an administrator its access: %v", err)
	}
	if err != nil {
		return fmt.Errorf("%w (its access): %w", errFolderUnchecked, err)
	}
	return sharedFolderAccess(sd, agent)
}

// sharedFolderAccess is checkSharedFolder's check of the folder's
// security descriptor: admincheck.SharedFolder, which the service also
// applies to the agent folder before it takes a missing run configuration
// as none.
func sharedFolderAccess(sd *windows.SECURITY_DESCRIPTOR, agent bool) error {
	// A descriptor that can't be read was not checked: never the unsafe
	// text, which tells an administrator to remove the folder.
	err := admincheck.SharedFolder(sd, agent)
	if errors.Is(err, admincheck.ErrUnreadable) {
		return fmt.Errorf("%w: %w", errFolderUnchecked, err)
	}
	return err
}

// step is one change Install makes, and how to undo it (nil: nothing).
// A do that fails undoes its own part before it returns.
type step struct {
	what string
	do   func() error
	undo func() error
	// left, if set, names what the step made, once done, where it is
	// listed as left (by what it made, not only by the step).
	left func() string
}

// name is what s made, for the lists of what is left.
func (s step) name() string {
	if s.left != nil {
		return s.left()
	}
	return s.what
}

// runSteps does steps in order. When one fails, those done are undone,
// last first, and the error names the step that failed and anything that
// could not be undone.
func runSteps(steps []step) error {
	for i, s := range steps {
		err := s.do()
		if err == nil {
			continue
		}
		// A step that may have left something running keeps everything:
		// nothing is undone under it, and what is left is named.
		var keep *keepError
		if errors.As(err, &keep) {
			var left []string
			for j := i - 1; j >= 0; j-- {
				if steps[j].undo != nil {
					left = append(left, steps[j].name())
				}
			}
			return fmt.Errorf("%w: %s: %v; nothing was undone, since %s, so these are left: %s", ErrInstallKept, s.what, keep.err, keep.why, strings.Join(left, "; "))
		}
		var left []string
		for j := i - 1; j >= 0; j-- {
			if steps[j].undo == nil {
				continue
			}
			if uerr := steps[j].undo(); uerr != nil {
				left = append(left, fmt.Sprintf("%s (%v)", steps[j].name(), uerr))
			}
		}
		// The member's refusal, from the check of its own token, is the
		// refusal itself once every step before it was undone: as if
		// CheckMember had refused.
		var refused *memberRefused
		if errors.As(err, &refused) && len(left) == 0 {
			return refused.err
		}
		msg := fmt.Sprintf("%s: %v", s.what, err)
		var own *cleanupError
		switch {
		case len(left) > 0:
			msg += "; of the steps done before it, these could not be undone and are left: " + strings.Join(left, "; ")
		case errors.As(err, &own) && i > 0:
			msg += "; the steps done before it were undone"
		case errors.As(err, &own):
		default:
			msg += "; what it had made was undone"
		}
		return fmt.Errorf("%w: %s", ErrInstallFailed, msg)
	}
	return nil
}

// memberRefused marks a step's error as the member's refusal
// (CheckMemberToken).
type memberRefused struct{ err error }

func (e *memberRefused) Error() string { return e.err.Error() }
func (e *memberRefused) Unwrap() error { return e.err }

// MemberRefusal is the member's refusal err carries, from an upgrade's or
// a repair's checks of the member, for Refusal; nil if it carries none.
func MemberRefusal(err error) error {
	var r *memberRefused
	if errors.As(err, &r) {
		return r.err
	}
	return nil
}

// UpgradeErrorText is an upgrade's or a repair's error as shown: a
// refusal of the member in install's words (Refusal), any other error as
// it is. When files are left to put back or runs stay held, the full
// error follows the refusal, so that what is left is named.
func UpgradeErrorText(err error, member string, act Action) string {
	r := MemberRefusal(err)
	switch {
	case r == nil:
		return err.Error()
	case errors.Is(err, ErrUpgradeHalf), errors.Is(err, ErrUpgradeRunsHeld), errors.Is(err, ErrRepairHalf), errors.Is(err, ErrRepairRunsHeld):
		return RefusalFor(r, member, act) + "\n" + err.Error()
	}
	return RefusalFor(r, member, act)
}

// realSteps are Install's changes on this computer.
func realSteps(o Options, in *Installed) ([]step, error) {
	// From a folder only an administrator can change, and by handles that
	// refuse a link, as the upgrade reads them: so that what is installed
	// is what an administrator put there, not a file swapped in by
	// another account between the check and the read.
	src, err := filepath.Abs(o.Program)
	if err != nil {
		return nil, fmt.Errorf("%w: the program %s: %v", ErrInstallFailed, o.Program, err)
	}
	if err := sourceCheck(filepath.Dir(src)); err != nil {
		return nil, fmt.Errorf("%w: the program's folder %s must be one only an administrator can change, so that what is installed is what an administrator put there; copy the installer into such a folder (for example a new folder under %%ProgramFiles%%) and run it from there: %v", ErrInstallFailed, filepath.Dir(src), err)
	}
	o.Program = src
	program, err := readNoLink(o.Program)
	if err != nil {
		return nil, fmt.Errorf("%w: reading the program %s: %v", ErrInstallFailed, o.Program, err)
	}
	launcher, err := readNoLink(filepath.Join(filepath.Dir(o.Program), launcherName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: reading the launcher: %v", ErrInstallFailed, err)
	}
	pipe, err := newPipeName(o.Name)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInstallFailed, err)
	}
	svcSID, err := windows.StringToSid(in.ServiceSID)
	if err != nil {
		return nil, fmt.Errorf("%w: the service's SID: %v", ErrInstallFailed, err)
	}
	vettidPF := filepath.Dir(in.ProgramDir)
	agentDir := filepath.Dir(in.Config)
	vettidPD := filepath.Dir(agentDir)
	var madePF, madeDir, madeAgent bool
	// madeSIDs are the SIDs the runner steps made, for the record.
	madeSIDs := map[int]*windows.SID{}
	var madeFiles []string
	var service windows.Handle

	// removeProgram removes what the program step made, and only that: the
	// files it wrote, then its folder and %ProgramFiles%\VettID if it made
	// them, each only if it is empty.
	removeProgram := func() error {
		var errs []error
		for i := len(madeFiles) - 1; i >= 0; i-- {
			errs = append(errs, removeIfThere(madeFiles[i]))
		}
		if madeDir {
			errs = append(errs, removeIfThere(in.ProgramDir))
		}
		if madePF {
			errs = append(errs, removeIfThere(vettidPF))
		}
		return errors.Join(errs...)
	}
	removeAgent := func() error {
		if !madeAgent {
			return nil
		}
		return removeIfThere(agentDir)
	}

	steps := []step{{
		what: "the program folder " + in.ProgramDir,
		do: func() error {
			var held holds
			defer held.close()
			fail := func(err error) error {
				held.close()
				return withCleanup(err, removeProgram())
			}
			// The folders above %ProgramFiles%\VettID, as they are, before
			// anything is made in them.
			if err := adminOnlyAncestors(filepath.Dir(vettidPF)); err != nil {
				return err
			}
			var err error
			if madePF, err = makeFolder(vettidPF, ownedByAdministrators, false); err != nil {
				return err
			}
			// %ProgramFiles%\VettID, made now or found, must be one only an
			// administrator can change, and is held open so it can't be
			// renamed or replaced while the program goes in.
			h, err := holdFolder(vettidPF, false)
			if err != nil {
				return fail(err)
			}
			held.add(h)
			// The folder is new: a folder of that name, made since the
			// check, is refused and left as it is.
			if madeDir, err = makeFolder(in.ProgramDir, ownedByAdministrators, true); err != nil {
				return fail(err)
			}
			if h, err = holdFolder(in.ProgramDir, false); err != nil {
				return fail(err)
			}
			held.add(h)
			files := map[string][]byte{programName: program}
			if launcher != nil {
				files[launcherName] = launcher
				in.Launcher = true
			}
			for name, b := range files {
				f := filepath.Join(in.ProgramDir, name)
				if err := writeNewWithAccess(f, b, ownedByAdministrators); err != nil {
					return fail(err)
				}
				madeFiles = append(madeFiles, f)
			}
			// The folder, every folder above it and what is in it: only an
			// administrator can change them (AGENT-PLAN A5.5).
			if err := adminOnlyFolders(in.ProgramDir); err != nil {
				return fail(err)
			}
			return nil
		},
		undo: removeProgram,
	}, {
		// A domain member's own token, checked as SYSTEM by the program
		// just put in its administrator-only folder; nothing for a local
		// member, whose groups CheckMember read.
		what: "the check of the member's own token",
		do: func() error {
			note, err := checkMemberToken(o.Member, in.Program)
			in.Note = joinNote(in.Note, note)
			if err != nil {
				return &memberRefused{err}
			}
			return nil
		},
	}, {
		what: "the shared folder " + agentDir,
		do: func() error {
			var held holds
			defer held.close()
			fail := func(err error) error {
				held.close()
				return withCleanup(err, removeAgent())
			}
			// %ProgramData%\VettID was made or found, checked and held by
			// the install lock; it is checked again, and each folder is
			// held open, before anything is made through it.
			h, err := holdFolder(vettidPD, false)
			if err != nil {
				return err
			}
			held.add(h)
			if madeAgent, err = makeFolder(agentDir, sharedFolderSDDL, false); err != nil {
				return fail(err)
			}
			if h, err = holdFolder(agentDir, true); err != nil {
				return fail(err)
			}
			held.add(h)
			if err := setFolderAccess(agentDir, svcSID, windows.GRANT_ACCESS); err != nil {
				return fail(err)
			}
			return nil
		},
		undo: func() error {
			return errors.Join(setFolderAccess(agentDir, svcSID, windows.REVOKE_ACCESS), removeAgent())
		},
	}, {what: "the configuration file " + in.Config,
		do: func() error {
			b, err := json.Marshal(channel.ServiceConfig{Pipe: pipe, Member: o.Member.SID})
			if err != nil {
				return err
			}
			if err := writeNewWithAccess(in.Config, b, configSDDL(o.Member.SID, in.ServiceSID)); err != nil {
				return err
			}
			// Read back as the service reads it.
			if _, err := channel.ReadServiceConfig(o.Name); err != nil {
				return withCleanup(fmt.Errorf("reading it back: %v", err), os.Remove(in.Config))
			}
			return nil
		},
		undo: func() error { return os.Remove(in.Config) },
	}, {what: "the run configuration " + in.RunConfig,
		do: func() error {
			b, err := channel.MarshalRunConfig(o.Run)
			if err != nil {
				return err
			}
			if err := writeNewWithAccess(in.RunConfig, b, runConfigSDDL(in.ServiceSID)); err != nil {
				return err
			}
			// Read back as the service reads it: there, and as written.
			got, err := channel.ReadRunConfig(o.Name)
			if err == nil && (!got.Found || len(got.RunPath) != len(o.Run.RunPath) || len(got.RunEnv) != len(o.Run.RunEnv)) {
				err = errors.New("it is not as written")
			}
			if err != nil {
				return withCleanup(fmt.Errorf("reading it back: %v", err), os.Remove(in.RunConfig))
			}
			return nil
		},
		undo: func() error { return os.Remove(in.RunConfig) },
	}, {
		what: "the event source " + in.Service,
		do: func() error {
			err := eventlog.InstallAsEventCreate(in.Service, eventlog.Error|eventlog.Warning|eventlog.Info)
			if err != nil {
				// Its key may be made before a value fails; it was not there
				// before (preflight), so it is this install's.
				if rerr := eventlog.Remove(in.Service); rerr != nil {
					if exists, xerr := eventSourceExists(in.Service); exists || xerr != nil {
						return withCleanup(err, fmt.Errorf("its registry key may be left: %v", rerr))
					}
				}
			}
			return err
		},
		undo: func() error { return eventlog.Remove(in.Service) },
	}, {
		what: "the service " + in.Service,
		do: func() error {
			var err error
			service, err = createService(o.Name, in.Service, in.Program, o.Member.SID)
			return err
		},
		undo: func() error {
			defer windows.CloseServiceHandle(service)
			return windows.DeleteService(service)
		},
	}, {
		what: "the service account's privilege " + assignPrimaryToken,
		do: func() error {
			if err := runner.AddRights(svcSID, []string{assignPrimaryToken}); err != nil {
				// A grant made before the failure is this install's: the
				// account had none (preflight).
				return withCleanup(err, runner.RemoveAllRights(svcSID))
			}
			return nil
		},
		undo: func() error { return runner.RemoveAllRights(svcSID) },
	}}
	// The runner accounts, after the service's grant: each made, then
	// signed on once by a batch logon with its new password (the logon a
	// run makes), so a right the account holds but a policy of this
	// computer takes away is found now, not at the first run.
	// The record of the run accounts' SIDs, for uninstall, upgrade and
	// repair: written again as each account is made and as each is
	// removed again.
	record := filepath.Join(in.ProgramDir, sidRecordName)
	for slot := 1; slot <= runner.Slots; slot++ {
		name, err := runner.Name(o.Name, slot)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInstallFailed, err)
		}
		in.Runners = append(in.Runners, name)
		// made is the SID Create gave the account: it is removed only
		// while its name still has that SID.
		var made *windows.SID
		// tok is its batch logon's token, from the runner step to the
		// deny step.
		var tok windows.Token
		removeRunner := func() error {
			sid, ok, err := runnerLocalSID(o.Name, slot)
			switch {
			case err != nil:
				return fmt.Errorf("the run account %s could not be looked up to remove it: %w", name, err)
			case made == nil && !ok:
				return nil
			case ok && (made == nil || !sid.Equals(made)):
				return fmt.Errorf("the run account %s now has another SID (%s, not the one made, %v), so it is not this install's to remove", name, sid, made)
			}
			// By the SID made: the remover checks it again itself, just
			// before each change; a name already gone takes only the
			// hidden list's entry off.
			if err := runnerRemove(o.Name, slot, made); err != nil {
				return fmt.Errorf("removing the run account %s: %w", name, err)
			}
			// Then the one rule uninstall uses (settleGone): its deny
			// entries and rights go by its SID only if it names no
			// account. While any may be left, or it names one, the record
			// keeps its SID, so that uninstall takes them off or names it.
			g := settleGone(made)
			// keeps is what the record does for what is left: one the
			// record never named (its write failed) is found by no
			// uninstall.
			_, recorded := madeSIDs[slot]
			keeps := func(then string) string {
				if !recorded {
					return fmt.Sprintf("no record of this install names its SID (the record of the run accounts' SIDs %s could not be written), so an administrator deals with it by hand", record)
				}
				return fmt.Sprintf("the record of the run accounts' SIDs %s keeps its SID, so that uninstall %s", record, then)
			}
			switch {
			case g.LookupErr != nil:
				return fmt.Errorf("the run account %s: whether it is deleted could not be looked up (%v); %s", name, g.LookupErr, keeps("finds out"))
			case g.There:
				return fmt.Errorf("the run account %s (%s) is now named %s, so it was left as it is, with its rights and scheduled-task deny entries; %s", name, made, g.Now, keeps("names it"))
			case g.DenyErr != nil && g.RightsErr != nil:
				return fmt.Errorf("the run account %s is removed, but its scheduled-task deny entries (%v) and its rights (%v) could not all be taken off; %s", name, g.DenyErr, g.RightsErr, keeps("takes them off"))
			case g.DenyErr != nil:
				return fmt.Errorf("the run account %s is removed, but its scheduled-task deny entries could not all be taken off (%v); %s", name, g.DenyErr, keeps("takes them off"))
			case g.RightsErr != nil:
				return fmt.Errorf("the run account %s is removed, but its rights could not all be taken off (%v); %s", name, g.RightsErr, keeps("takes them off"))
			}
			// Off the record once it is gone. One the record never named
			// (its write failed) needs no write.
			if !recorded {
				return nil
			}
			delete(madeSIDs, slot)
			if err := recordWrite(in.ProgramDir, madeSIDs); err != nil {
				return fmt.Errorf("the run account %s is removed, but the record of the run accounts' SIDs %s could not be written again without it: %w", name, record, err)
			}
			return nil
		}
		steps = append(steps, step{
			what: "the runner account " + name,
			do: func() error {
				// A failed Create removes what it made, and makes nothing
				// for a name another account holds.
				acct, pw, err := runnerCreate(o.Name, slot)
				// One it made but could not remove again is left: its own
				// cleanup failed, never "undone".
				if half := (*runner.HalfMadeError)(nil); errors.As(err, &half) {
					if half.Deleted {
						return withCleanup(half.Err, fmt.Errorf("the rights of the run account %s, made and deleted again (%v)", half.Name, half.Remove))
					}
					return withCleanup(half.Err, fmt.Errorf("the run account %s, made but not removed again (%v)", half.Name, half.Remove))
				}
				if err != nil {
					return err
				}
				made = acct.SID
				madeSIDs[slot] = made
				// Recorded at once, so that an install cut off from here
				// on leaves an account an uninstall can tell is this
				// install's (option b, GC #36358).
				if err := recordWrite(in.ProgramDir, madeSIDs); err != nil {
					delete(madeSIDs, slot)
					clear(pw)
					return withCleanup(fmt.Errorf("it was made, but the record of the run accounts' SIDs %s could not be written: %v", record, err), removeRunner())
				}
				// Its logon's token is kept for the deny step's access
				// check, which closes it.
				if tok, err = runnerToken(o.Name, slot, pw); err != nil {
					clear(pw)
					return withCleanup(fmt.Errorf("it was made, but it could not sign in as a batch job, as each run does (a policy of this computer may deny it): %v", err),
						removeRunner())
				}
				in.runnerPasswords = append(in.runnerPasswords, pw)
				return nil
			},
			undo: removeRunner,
		})
		// Scheduled tasks denied to it (AGENT-PLAN A3.10c, A5.5): undone
		// with the account, after it is removed.
		steps = append(steps, step{
			what: "the scheduled-task deny entry for the run account " + name,
			do: func() error {
				// What the account could change is judged with its own
				// logon's token: every group Windows gives a run. One folder
				// may have it when the other refuses: whatever was added is
				// taken off by the runner's undo, after the account.
				err := taskDenyAddKeeping(made, tok)
				if tok != 0 {
					tok.Close()
					tok = 0
				}
				return err
			},
			// Taken off by the runner's undo, after the account: an
			// account whose removal fails keeps them.
			undo: func() error { return nil },
			left: func() string {
				folders, _ := taskdeny.Folders()
				return fmt.Sprintf("the scheduled-task deny entries for the run account %s (%s) on %s and on the task files and folders under them", name, made, strings.Join(folders, " and "))
			},
		})
	}
	// The Start menu's shortcuts for pair and forget, to the program put
	// in place.
	var cuts madeShortcuts
	steps = append(steps, step{
		what: "the Start menu shortcuts",
		do: func() error {
			var err error
			cuts, err = makeShortcuts(o.Name, in.ProgramDir)
			if err != nil {
				return withCleanup(err, removeShortcuts(cuts))
			}
			in.Shortcuts = cuts.files
			return nil
		},
		undo: func() error { return removeShortcuts(cuts) },
	})
	// The service's first start, for the hand-over. A start that fails is
	// undone with the rest; a state folder it made is named, being the
	// service's to open only.
	if o.SendRunners != nil {
		steps = append(steps, step{
			what: "starting the service " + in.Service,
			do: func() error {
				// On the handle the install holds: no reconnect that could
				// fail with the service's state unknown.
				err := serviceStart(in, service)
				// Kept: no later step closes the handle, so it is closed
				// here.
				var keep *keepError
				if errors.As(err, &keep) {
					windows.CloseServiceHandle(service)
				}
				return err
			},
		})
	}
	steps = append(steps, step{
		what: "closing the service",
		do: func() error {
			windows.CloseServiceHandle(service)
			return nil
		},
	})
	return steps, nil
}

// withCleanup is err, with what its own cleanup could not undo named
// after it (nil cleanup: err alone).
func withCleanup(err, cleanup error) error {
	if cleanup == nil {
		return err
	}
	return &cleanupError{err: err, cleanup: cleanup}
}

// keepError is a step's error under which nothing may be undone (why
// says so): runSteps keeps every step done and names them.
type keepError struct {
	err error
	why string
}

func (e *keepError) Error() string { return fmt.Sprintf("%v; %s", e.err, e.why) }

func (e *keepError) Unwrap() error { return e.err }

// cleanupError is an error whose own cleanup failed (withCleanup).
type cleanupError struct{ err, cleanup error }

func (e *cleanupError) Error() string {
	return fmt.Sprintf("%v; and its own part could not all be undone, so it is left: %v", e.err, e.cleanup)
}

func (e *cleanupError) Unwrap() error { return e.err }

// holds are folders held open; close closes each once.
type holds []windows.Handle

func (h *holds) add(x windows.Handle) { *h = append(*h, x) }

func (h *holds) close() {
	for i := len(*h) - 1; i >= 0; i-- {
		windows.CloseHandle((*h)[i])
	}
	*h = nil
}

// removeIfThere removes a file or an empty folder; one already gone is
// not an error.
func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// holdFolder checks a folder as checkSharedFolder does (agent: the agent
// folder's rule) and returns a handle that keeps it open without
// FILE_SHARE_DELETE, so it can't be renamed, removed or replaced by a link
// while the install makes things in it. It asks for FILE_TRAVERSE: a
// handle with only attribute and security rights is not checked against
// sharing, and would block nothing. The check is made on that same handle.
func holdFolder(path string, agent bool) (windows.Handle, error) {
	refuse := func(why string, a ...any) (windows.Handle, error) {
		return 0, fmt.Errorf("%w: %s %s", ErrSharedFolder, path, fmt.Sprintf(why, a...))
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return refuse("is not a valid path")
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|fileTraverse, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// An administrator refused: a folder that keeps administrators out.
		return refuse("refuses an administrator: %v", err)
	}
	if err != nil {
		return 0, fmt.Errorf("%s %w: %w", path, errFolderUnchecked, err)
	}
	if err := folderRefusal(path, checkFolderHandle(h, agent)); err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}

// newPipeName is a new random channel name for pairing n,
// vettid-agent-<n>-<32 hex>.
func newPipeName(n string) (string, error) {
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", fmt.Errorf("a random channel name: %v", err)
	}
	return "vettid-agent-" + n + "-" + hex.EncodeToString(b), nil
}

// makeFolder makes path with the security descriptor sddl and reports
// whether it made it. A folder that exists is left as it is, unless
// mustBeNew, which refuses it.
func makeFolder(path, sddl string, mustBeNew bool) (bool, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return false, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	err = windows.CreateDirectory(p, sa)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) && !mustBeNew {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("making %s: %w", path, err)
	}
	return true, nil
}

// setFolderAccess grants the service's account stateFolderRights on the
// agent folder, that folder only, or revokes what it holds there. The
// folder's other entries, its protection from inheritance and its
// auto-inherit flag are kept. It is written through the folder's own
// handle (SetKernelObjectSecurity), which changes that folder only: the
// folders in it, other pairings' state folders included, which an
// administrator may not be able to open, are left as they are.
func setFolderAccess(path string, sid *windows.SID, mode windows.ACCESS_MODE) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("%s is a link or not a folder", path)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	old, _, err := sd.DACL()
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: stateFolderRights,
		AccessMode:        mode,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}, old)
	if err != nil {
		return err
	}
	nsd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return err
	}
	if err := nsd.SetDACL(acl, true, false); err != nil {
		return err
	}
	keep := windows.SECURITY_DESCRIPTOR_CONTROL(windows.SE_DACL_PROTECTED | windows.SE_DACL_AUTO_INHERITED)
	if err := nsd.SetControl(keep, control&keep); err != nil {
		return err
	}
	return windows.SetKernelObjectSecurity(h, windows.DACL_SECURITY_INFORMATION, nsd)
}

// RevokeAgentFolderAccess removes pairing n's service account's entry
// from the agent folder (%ProgramData%\VettID\agent), changing that
// folder only, for the uninstaller.
func RevokeAgentFolderAccess(n string) error {
	cfg, err := configPath(n)
	if err != nil {
		return err
	}
	// The same lock as installs: no shared folder, nothing to remove.
	unlock, err := installLock(filepath.Dir(filepath.Dir(cfg)), false)
	if errors.Is(err, errNoSharedFolder) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unlock(false)
	return revokeAgentFolderAccess(n)
}

// revokeAgentFolderAccess is RevokeAgentFolderAccess for a caller that
// holds the install lock.
func revokeAgentFolderAccess(n string) error {
	cfg, err := configPath(n)
	if err != nil {
		return err
	}
	sid, err := windows.StringToSid(channel.ServiceSID(channel.ServiceName(n)))
	if err != nil {
		return err
	}
	// No agent folder: nothing to remove.
	err = setFolderAccess(filepath.Dir(cfg), sid, windows.REVOKE_ACCESS)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil
	}
	return err
}

// writeNewWithAccess writes a new file made with the access list sddl,
// refusing one that exists.
func writeNewWithAccess(path string, b []byte, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	_, werr := f.Write(b)
	// Flushed before it is closed: a file moved over another (a record's
	// .next) is then whole on the disk before the move.
	if werr == nil {
		werr = f.Sync()
	}
	if err := errors.Join(werr, f.Close()); err != nil {
		return withCleanup(err, removeIfThere(path))
	}
	return nil
}

// createService creates the service for pairing n (AGENT-PLAN A3.10b,
// A3.10c, A5.5): started on demand, in its own account NT SERVICE\<name>
// with an unrestricted service SID, its program path quoted, its required
// privileges exactly SeChangeNotifyPrivilege and
// SeAssignPrimaryTokenPrivilege, restarted after a crash at most three
// times a minute, and its access list serviceSDDL. On a failure the
// service is deleted again.
func createService(n, name, program, member string) (windows.Handle, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_CREATE_SERVICE)
	if err != nil {
		return 0, fmt.Errorf("the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(m)
	u := func(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
	// The program's path is quoted whatever it holds, so a space in it
	// can't be read as the end of the program's name.
	cmdline := `"` + program + `" service --name ` + n
	h, err := windows.CreateService(m, u(name), u("VettID agent connector ("+n+")"), windows.SERVICE_ALL_ACCESS,
		windows.SERVICE_WIN32_OWN_PROCESS, windows.SERVICE_DEMAND_START, windows.SERVICE_ERROR_NORMAL,
		u(cmdline), nil, nil, nil, u(`NT SERVICE\`+name), nil)
	if err != nil {
		return 0, fmt.Errorf("creating it: %w", err)
	}
	fail := func(what string, err error) (windows.Handle, error) {
		derr := windows.DeleteService(h)
		windows.CloseServiceHandle(h)
		if derr != nil {
			derr = fmt.Errorf("deleting the service: %v", derr)
		}
		return 0, withCleanup(fmt.Errorf("%s: %w", what, err), derr)
	}
	sidType := uint32(windows.SERVICE_SID_TYPE_UNRESTRICTED)
	if err := windows.ChangeServiceConfig2(h, windows.SERVICE_CONFIG_SERVICE_SID_INFO, (*byte)(unsafe.Pointer(&sidType))); err != nil {
		return fail("its SID type", err)
	}
	desc := windows.SERVICE_DESCRIPTION{Description: u("The VettID agent connector for pairing " + n + ", in an account of its own.")}
	if err := windows.ChangeServiceConfig2(h, windows.SERVICE_CONFIG_DESCRIPTION, (*byte)(unsafe.Pointer(&desc))); err != nil {
		return fail("its description", err)
	}
	privs := multiString("SeChangeNotifyPrivilege", assignPrimaryToken)
	rp := struct{ privileges *uint16 }{&privs[0]}
	if err := windows.ChangeServiceConfig2(h, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&rp))); err != nil {
		return fail("its required privileges", err)
	}
	// A crash restarts it, at most three times until a minute passes with
	// no failure: Windows repeats the last action for every failure after
	// the list, so the list ends with none. A refusal of its own (an exit
	// code) is not a crash and is not restarted.
	s := &mgr.Service{Name: name, Handle: h}
	if err := s.SetRecoveryActions(RecoveryActions, RecoveryResetSeconds); err != nil {
		return fail("its recovery actions", err)
	}
	sd, err := windows.SecurityDescriptorFromString(serviceSDDL(member))
	if err != nil {
		return fail("its access list", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fail("its access list", err)
	}
	if err := windows.SetSecurityInfo(h, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fail("its access list", err)
	}
	return h, nil
}

// RecoveryActions and RecoveryResetSeconds are the service's recovery
// settings (chosen; not in the spec).
var RecoveryActions = []mgr.RecoveryAction{
	{Type: mgr.ServiceRestart, Delay: time.Second},
	{Type: mgr.ServiceRestart, Delay: time.Second},
	{Type: mgr.ServiceRestart, Delay: time.Second},
	{Type: mgr.NoAction},
}

// RecoveryResetSeconds: the failure count resets after this long with no
// failure.
const RecoveryResetSeconds = 60

// multiString is names as a REG_MULTI_SZ-style list: each name ended by
// a zero, and one more zero at the end.
func multiString(names ...string) []uint16 {
	var out []uint16
	for _, n := range names {
		out = append(out, utf16.Encode([]rune(n))...)
		out = append(out, 0)
	}
	return append(out, 0)
}

func realServiceExists(name string) (bool, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, err
	}
	defer windows.CloseServiceHandle(m)
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, err
	}
	h, err := windows.OpenService(m, p, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	windows.CloseServiceHandle(h)
	return true, nil
}

func realEventSourceExists(name string) (bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\EventLog\Application\`+name, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	k.Close()
	return true, nil
}

// realAccountLeftovers looks for what service's account has left: its
// profile folder under %SystemRoot%\ServiceProfiles (it can hold the
// account's protected keys), its profile's registry entry, and rights
// through LSA. The account's name can't be looked up once its service
// is gone, so it is taken from the service's name.
func realAccountLeftovers(service string) (string, error) {
	sidText := channel.ServiceSID(service)
	win, err := knownFolder(windows.FOLDERID_Windows)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(win, "ServiceProfiles", service)
	if _, err := os.Lstat(dir); err == nil {
		return "a profile folder of the service's account, " + dir + ", exists", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sidText, registry.QUERY_VALUE)
	if err == nil {
		k.Close()
		return "a profile of the service's account " + sidText + " exists", nil
	}
	if !errors.Is(err, registry.ErrNotExist) {
		return "", err
	}
	sid, err := windows.StringToSid(sidText)
	if err != nil {
		return "", err
	}
	rights, err := runner.Rights(sid)
	if err != nil {
		return "", err
	}
	if len(rights) > 0 {
		return "the service's account " + sidText + " holds rights (" + strings.Join(rights, ", ") + ")", nil
	}
	return "", nil
}

// errNoSharedFolder: the lock was asked not to make %ProgramData%\VettID,
// and it is not there.
var errNoSharedFolder = errors.New("the shared folder is not there")

// lockSDDL is the lock file's: Administrators and SYSTEM only, so no other
// account can open it and keep installs waiting.
const lockSDDL = "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)"

// realInstallLock takes the computer's install lock: the file
// install.lock in %ProgramData%\VettID, made new by one install at a time
// and removed when it is closed; a file of that name made by anything else
// is never opened or removed, only waited for. The folder is made if
// create and absent, and checked and held as a shared folder, so only an
// administrator can make or hold the lock. It waits up to lockWait.
// The release closes the lock and the folder; with remove, it also
// removes the folder if the lock made it and it is empty.
func realInstallLock(dir string, create bool) (func(remove bool) error, error) {
	return lockAt(dir, "install.lock", create, lockWait, func(lockPath string) error {
		return fmt.Errorf("the install lock %s stayed there for %v: another install holds it, or, if none is running, it was left (an administrator may remove it)", lockPath, lockWait)
	})
}

// ErrShareLocked: another share command, or an uninstall, holds the
// computer's share lock.
var ErrShareLocked = errors.New("another share command or an uninstall is running on this computer (for this pairing or another); wait for it to end, then run this one again")

// ShareLock takes the computer's share lock, at once or not at all
// (ErrShareLocked): the file share.lock in %ProgramData%\VettID, made as
// the install lock is (Administrators and SYSTEM only, never through a
// link, in the shared folder checked and held), so one share command
// runs at a time on the computer, for every pairing, and the member's
// agent can't take it first. Windows removes it when the command ends,
// however it ends (chosen; not in the spec).
func ShareLock() (func() error, error) {
	pd, err := knownFolder(windows.FOLDERID_ProgramData)
	if err != nil {
		return nil, fmt.Errorf("the ProgramData folder: %w", err)
	}
	return shareLockAt(filepath.Join(pd, "VettID"))
}

func shareLockAt(dir string) (func() error, error) {
	unlock, err := lockAt(dir, "share.lock", false, 0, func(lockPath string) error {
		return fmt.Errorf("%w (%s is there; if no share command is running, it was left, by a power loss say, and an administrator may delete it)", ErrShareLocked, lockPath)
	})
	if errors.Is(err, errNoSharedFolder) {
		return nil, fmt.Errorf("%s is not there, so no pairing is installed", dir)
	}
	if err != nil {
		return nil, err
	}
	return func() error { return unlock(false) }, nil
}

// lockAt takes the lock file name in dir, made new and removed when it is
// closed, as realInstallLock describes, waiting up to wait for one that is
// held; taken says what a lock still held after the wait is.
func lockAt(dir, name string, create bool, wait time.Duration, taken func(lockPath string) error) (func(remove bool) error, error) {
	lockPath := filepath.Join(dir, name)
	lp, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(lockSDDL)
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	deadline := time.Now().Add(wait)
	for {
		made := false
		if create {
			if made, err = makeFolder(dir, sharedFolderSDDL, false); err != nil {
				return nil, err
			}
		}
		hold, err := holdFolder(dir, false)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			if !create {
				return nil, errNoSharedFolder
			}
			// Removed by an install releasing the lock since it was made:
			// make it again.
			if time.Now().After(deadline) {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(lp, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, 0, sa, windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_DELETE_ON_CLOSE|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err == nil {
			var info windows.ByHandleFileInformation
			if ierr := windows.GetFileInformationByHandle(h, &info); ierr != nil || info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
				windows.CloseHandle(h)
				windows.CloseHandle(hold)
				return nil, fmt.Errorf("the lock %s is a link or not a file", lockPath)
			}
			return func(remove bool) error {
				windows.CloseHandle(h)
				windows.CloseHandle(hold)
				if !remove || !made {
					return nil
				}
				// Not empty, or held by another install: it is in use.
				err := removeIfThere(dir)
				if errors.Is(err, windows.ERROR_DIR_NOT_EMPTY) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
					return nil
				}
				if err != nil {
					return fmt.Errorf("the folder %s: %v", dir, err)
				}
				return nil
			}, nil
		}
		windows.CloseHandle(hold)
		// Held by another install, or being removed as it releases it.
		if !errors.Is(err, windows.ERROR_FILE_EXISTS) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("the lock %s: %v", lockPath, err)
		}
		if !time.Now().Before(deadline) {
			return nil, taken(lockPath)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// serviceWait bounds each wait for the service to start or stop during the
// hand-over (chosen).
var serviceWait = 30 * time.Second

// realServiceStart starts the new service and waits for it to run. One
// already running (the member may start it once it exists) counts as
// started. If it does not run, it is stopped, and a state folder its
// start made is named as left (only SYSTEM and the service can open it;
// an install of the name is refused while it is there).
//
// held is the install's own open handle to the service, used as it is
// and left open (0: the service is opened here, for the re-ask after a
// lost answer, which comes after the install closed its handle).
func realServiceStart(in *Installed, held windows.Handle) error {
	s := &mgr.Service{Name: in.Service, Handle: held}
	if held == 0 {
		m, err := mgr.Connect()
		if err != nil {
			return fmt.Errorf("the service manager: %w", err)
		}
		defer m.Disconnect()
		if s, err = m.OpenService(in.Service); err != nil {
			return fmt.Errorf("opening it: %w", err)
		}
		defer s.Close()
	}
	err := s.Start()
	if errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		err = nil
	}
	if err == nil {
		err = waitService(s, svc.Running)
	}
	if err == nil {
		return nil
	}
	// Undone only once it is known to be stopped: a service that may
	// still run keeps its accounts, files and grants (keepError).
	if serr := stopStarted(s); serr != nil {
		return &keepError{err: err, why: fmt.Sprintf("it could not be confirmed stopped (%v)", serr)}
	}
	state := filepath.Join(filepath.Dir(in.Config), strings.TrimSuffix(filepath.Base(in.Config), ".json"))
	if _, serr := os.Lstat(state); serr == nil {
		return withCleanup(err, fmt.Errorf("its state folder %s, made at its start, which only SYSTEM and the service can open", state))
	}
	return err
}

// stopStarted stops a service whose start failed and confirms it
// stopped: nil only when the service manager reports it so.
func stopStarted(s *mgr.Service) error {
	if st, err := s.Query(); err == nil && st.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("stopping it: %w", err)
	}
	if err := waitService(s, svc.Stopped); err != nil {
		return fmt.Errorf("stopping it: %w", err)
	}
	return nil
}

// realServiceStop stops the service and waits for it.
func realServiceStop(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("the service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil {
		return err
	}
	return waitService(s, svc.Stopped)
}

// realHandOver hands the running service the runner passwords with
// o.SendRunners (the runners op; the service keeps them under its own
// DPAPI) and stops it, so they take effect at its next start: the
// member's agent starts it when it needs it. A refused or undelivered
// hand-over leaves runs held (ErrRunnersNotStored); one written whose
// answer was lost is checked against the store, by the runners op with no
// passwords: stored is done, absent is held, and no answer is
// ErrRunnersUnknown (AGENT-PLAN A5.5, 0.1.32). A service that can't be
// stopped is not an error: it stops itself when idle, and in.Note says
// so, whatever the hand-over's outcome.
func realHandOver(o Options, in *Installed) error {
	err := handOverOutcome(o, in)
	if stopErr := serviceStop(in.Service); stopErr != nil {
		in.Note = joinNote(in.Note, fmt.Sprintf("The service could not be stopped after the hand-over (%v); it stops itself when idle, and what was stored takes effect when it next starts.", stopErr))
	}
	return err
}

func handOverOutcome(o Options, in *Installed) error {
	_, err := o.SendRunners(o.Name, in.runnerPasswords)
	if err == nil || errors.Is(err, ErrTasksStillHeld) {
		// Stored; a hold the service kept is the caller's to report.
		return err
	}
	if !errors.Is(err, ErrHandOverNoAnswer) {
		return fmt.Errorf("%w: handing them over: %w", ErrRunnersNotStored, err)
	}
	var stored bool
	qerr := errors.New("no way to ask it")
	if o.RunnersStored != nil {
		// Asked in the same start, or a new one if it stopped.
		if qerr = serviceStart(in, 0); qerr == nil {
			stored, qerr = o.RunnersStored(o.Name)
		}
		// This install is kept: its state folder is meant to be there,
		// not a part left over by a failed undo.
		var own *cleanupError
		if errors.As(qerr, &own) {
			qerr = own.err
		}
	}
	switch {
	case qerr != nil:
		return fmt.Errorf("%w: handing them over: %w; asking it again: %v", ErrRunnersUnknown, err, qerr)
	case stored:
		in.Note = joinNote(in.Note, fmt.Sprintf("The service's answer to the hand-over was lost or uncertain (%v); asked again, it holds the run accounts' passwords.", err))
		return nil
	}
	return fmt.Errorf("%w: handing them over: %w; asked again, it holds none", ErrRunnersNotStored, err)
}

// joinNote adds b to note a.
func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + " " + b
}

// waitService waits up to serviceWait for s to reach want; a service that
// stops while it is awaited as running is reported with its exit code.
func waitService(s *mgr.Service, want svc.State) error {
	deadline := time.Now().Add(serviceWait)
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if want == svc.Running && st.State == svc.Stopped {
			return fmt.Errorf("it stopped at once (exit code %d, service code %d)", st.Win32ExitCode, st.ServiceSpecificExitCode)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("it did not reach state %d within %v (it is in state %d)", want, serviceWait, st.State)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
