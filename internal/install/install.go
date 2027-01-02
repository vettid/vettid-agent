// Package install holds the installer for the separate-account mode
// (AGENT-PLAN §6 A5.5; AGENT-SEPARATE-ACCOUNT §3): the checks of the
// member the pairing is installed for and of the folder the program goes
// in, which change nothing on the computer, and the install itself
// (Install). They fail closed: a check that can't be made refuses the
// install.
package install

import (
	"errors"
	"fmt"
	"strings"
)

// Member is the account a pairing is installed for: its name as Windows
// gives it back (DOMAIN\user) and its SID.
type Member struct {
	Name string
	SID  string
}

// The refusals of CheckMember.
var (
	// ErrUACOff: User Account Control is off (EnableLUA is 0).
	ErrUACOff = errors.New("User Account Control is off")
	// ErrAdministrator: the member is the built-in Administrator (RID 500)
	// or is in Administrators, directly or through another group.
	ErrAdministrator = errors.New("the member is an administrator")
	// ErrNotChecked: a check could not be made (a registry value, the
	// member's groups); the install is refused, as for an administrator.
	ErrNotChecked = errors.New("a check could not be made")
	// ErrNotUser: the name is not a user account (a group, a computer, a
	// built-in or service account).
	ErrNotUser = errors.New("not a user account")
	// ErrEntraID: the member is an Entra ID account. A token built for it
	// may lack the cloud groups and roles that can be in Administrators,
	// so it is refused (the lead's call, GC #35414). (chosen; not in the
	// spec)
	ErrEntraID = errors.New("an Entra ID account")
	// ErrTokenNotBuilt: the member is a domain account and its own token,
	// which the check needs, could not be built or read: no domain
	// controller reached, the account unknown or disabled, the logon
	// refused by policy... There is no fallback to a lookup by name
	// (owner b, GC #27772). (chosen; not in the spec)
	ErrTokenNotBuilt = errors.New("the member's token could not be built")
	// ErrNotElevated: the installer's own token is not a full elevated
	// one, so User Account Control is not in force for it (off but not yet
	// restarted, or not run as administrator). (chosen; not in the spec)
	ErrNotElevated = errors.New("not run with full elevated rights")
	// ErrPrivileged: the member holds, itself or through a group, a
	// privilege that reaches other accounts' keys (PrivilegesRefused).
	// (chosen; not in the spec)
	ErrPrivileged = errors.New("the member holds a privilege that reaches other accounts' keys")
	// ErrTakeOverGroup: the member is in a local group whose members can
	// take over the computer without being administrators (Hyper-V
	// Administrators, docker-users), itself, through one of its groups, or
	// through a group every account or every signed-in account is in. It
	// comes as a takeOverError, which names the group. (chosen; not in
	// the spec)
	ErrTakeOverGroup = errors.New("the member is in a group that can take over the computer")
	// ErrServiceInAdministrators: Administrators holds a service account
	// (SYSTEM, LOCAL SERVICE, NETWORK SERVICE, an NT SERVICE account...).
	// (chosen; not in the spec)
	ErrServiceInAdministrators = errors.New("Administrators holds a service account")
	// ErrDomainController: this computer is a domain controller, which has
	// no accounts of its own. (chosen; not in the spec)
	ErrDomainController = errors.New("this computer is a domain controller")
	// ErrInstalled: a pairing of this name is installed already, or has
	// left its service, its configuration or its program folder (AGENT-PLAN
	// A5.5: a second install of a name is refused).
	ErrInstalled = errors.New("a pairing of this name is installed")
	// ErrRunnerThere: an account has the name of one of this pairing's
	// run accounts; the installer never takes it over, and its text says
	// how to deal with it (option b, GC #36358; chosen, not in the spec).
	ErrRunnerThere = errors.New("an account has a run account's name")
	// ErrSharedFolder: %ProgramData%\VettID or its agent folder exists
	// and is not one only an administrator can change; the installer
	// never takes it over (the lead's call c).
	ErrSharedFolder = errors.New("the shared folder is not administrator-only")
	// ErrProgramsFolder: Windows' Start menu folder shared by every user
	// (%ProgramData%\Microsoft\Windows\Start Menu\Programs), or a folder
	// above it, lets someone other than an administrator change what is
	// in VettID's place. It holds every program's shortcuts: it is never
	// removed. (chosen; not in the spec)
	ErrProgramsFolder = errors.New("the Start menu's shared programs folder is not administrator-only")
	// ErrProgramsLink: that folder, or a folder above it, is a link or
	// not a folder. (chosen; not in the spec)
	ErrProgramsLink = errors.New("the Start menu's shared programs folder is under a link")
	// ErrProgramsMissing: that folder, or a folder above it, is not
	// there. Windows makes it; the connector doesn't make one in its
	// place. (chosen; not in the spec)
	ErrProgramsMissing = errors.New("the Start menu's shared programs folder is missing")
	// ErrProgramsPlace: a folder above it is somewhere its shortcuts can't
	// be trusted: a name Windows reads as another, a drive that isn't a
	// fixed local one, or a folder someone other than an administrator
	// can change by the program folder's rule. (chosen; not in the spec)
	ErrProgramsPlace = errors.New("the Start menu's shared programs folder is in a place that can't be trusted")
	// errProgramsNotFolder marks ErrProgramsLink for a file where a
	// folder should be.
	errProgramsNotFolder = errors.New("is not a folder")
	// ErrInstallFailed: a step of the install failed; what it made has
	// been undone, or what is left is named.
	ErrInstallFailed = errors.New("the install failed")
	// ErrInstallKept: a step failed with the service perhaps still
	// running, so nothing was undone; what is left is named. It is
	// ErrInstallFailed too.
	ErrInstallKept = fmt.Errorf("%w; what it made is kept", ErrInstallFailed)
	// ErrRunnersNotStored: everything was installed, but the runner
	// accounts' passwords could not be handed to the service, so runs stay
	// off (the lead's call a); nothing is undone.
	ErrRunnersNotStored = errors.New("the runner passwords were not stored")
	// ErrRunnersUnknown: everything was installed, the runner passwords
	// were sent, and whether the service stored them is not known: its
	// answer was lost and it could not be asked again (AGENT-PLAN A5.5,
	// 0.1.32); nothing is undone.
	ErrRunnersUnknown = errors.New("whether the runner passwords were stored is not known")
	// ErrHandOverNoAnswer: the runner passwords were written to the
	// service, but its answer was lost (Options.SendRunners says so).
	ErrHandOverNoAnswer = errors.New("the service's answer was lost")
)

// PrivilegesRefused are the privileges a member may not hold, itself or
// through any of its groups: each lets a program read, replace or act as
// another account's files and processes. (chosen; not in the spec)
var PrivilegesRefused = []string{
	"SeDebugPrivilege",
	"SeBackupPrivilege",
	"SeRestorePrivilege",
	"SeTakeOwnershipPrivilege",
	"SeLoadDriverPrivilege",
	"SeTcbPrivilege",
	"SeImpersonatePrivilege",
	"SeCreateTokenPrivilege",
	"SeAssignPrimaryTokenPrivilege",
	"SeManageVolumePrivilege",
	"SeRelabelPrivilege",
}

// Action is what a refusal stopped: an install, an upgrade or a repair.
type Action int

// done is the act's word for the pairing it was run on: "installed",
// "upgraded" or "repaired".
func (a Action) done() string {
	switch a {
	case ActUpgrade:
		return "upgraded"
	case ActRepair:
		return "repaired"
	}
	return "installed"
}

const (
	ActInstall Action = iota
	ActUpgrade
	ActRepair
)

// takeOverError is ErrTakeOverGroup with what Refusal names: the group as
// Windows names it, how the member is in it, and what an administrator
// takes out of it (the member itself, or the group it is in it through).
type takeOverError struct {
	Group, Detail, What string
	// MSA: What is a Microsoft account's SID, which may be the member's
	// own.
	MSA bool
	// index is the group's place in takeOverList, from 1; how is one of
	// the takeOver... ways: both carried by the check service's verdict.
	index, how int
}

// How a member is in a take-over group.
const (
	takeOverDirectly    = 1 // the member itself
	takeOverThroughOwn  = 2 // one of its own groups
	takeOverThroughSign = 3 // a group every signed-in account is in
	takeOverThroughAll  = 4 // a group every account is in
)

func (e takeOverError) Error() string {
	return fmt.Sprintf("%v: %s (%s)", ErrTakeOverGroup, e.Group, e.Detail)
}
func (e takeOverError) Unwrap() error { return ErrTakeOverGroup }

// takeOverText is the refusal for ErrTakeOverGroup at act. (chosen; not
// in the spec)
func takeOverText(e takeOverError, user string, act Action) string {
	if e.MSA {
		return msaGroupText(e.Group, e.What, "take over the computer", user, act)
	}
	t := user + " is in the group " + e.Group + " on this computer (" + e.Detail + "). Its members can take over the computer, even though they are not administrators, so the connector could not protect its keys from this account."
	if act != ActInstall {
		t += " The pairing was not " + act.done() + "."
	} else {
		t += " It was not installed."
	}
	if e.What != "" {
		t += " An administrator can remove " + e.What + " from " + e.Group + "."
	} else {
		t += " An administrator can find the group through which " + user + " is in " + e.Group + ", and remove it from " + e.Group + "."
	}
	t += " Then sign " + user + " out and in again, and run this again."
	if act == ActInstall {
		t += " Or make a standard account for the agent, and run this again naming it."
	}
	return t
}

// adminGroupError: Administrators holds a group many accounts are in.
// It is ErrAdministrator.
type adminGroupError struct {
	Group, Why string
	// MSA: Group is a Microsoft account's SID, which may be the member's
	// own.
	MSA bool
}

func (e adminGroupError) Error() string {
	if e.MSA {
		return fmt.Sprintf("%v: Administrators holds %s, a Microsoft account", ErrAdministrator, e.Group)
	}
	return fmt.Sprintf("%v: Administrators holds %s, %s", ErrAdministrator, e.Group, e.Why)
}
func (e adminGroupError) Unwrap() error { return ErrAdministrator }

// msaRightError: a refused privilege given to a Microsoft account's SID
// (directly, or through Group, a local group holding it), which may be
// the member's own. It is ErrPrivileged.
type msaRightError struct {
	Right, SID, Group string
}

func (e msaRightError) Error() string {
	if e.SID == "" {
		return fmt.Sprintf("%v: %s, given to a Microsoft account, which may be its own", ErrPrivileged, e.Right)
	}
	if e.Group != "" {
		return fmt.Sprintf("%v: %s, through %s, which holds the Microsoft account %s, which may be its own", ErrPrivileged, e.Right, e.Group, e.SID)
	}
	return fmt.Sprintf("%v: %s, given to the Microsoft account %s, which may be its own", ErrPrivileged, e.Right, e.SID)
}
func (e msaRightError) Unwrap() error { return ErrPrivileged }

// actResult is what a refusal at act left: "It was not installed." or
// "The pairing was not upgraded|repaired."
func actResult(act Action) string {
	if act != ActInstall {
		return "The pairing was not " + act.done() + "."
	}
	return "It was not installed."
}

// msaWayOut is the way out when a Microsoft account's SID that may be
// user's own is the cause: change is what to do if it is ("it can be
// taken out of GROUP", "the right can be taken away"). (chosen; not in
// the spec)
func msaWayOut(user, change string, act Action) string {
	t := " An administrator can check whose it is. If it is " + user + "'s, " + change + "; then sign " + user + " out and in again, and run this again."
	if act == ActInstall {
		return t + " Otherwise make a local standard account that isn't linked to a Microsoft account, and run this again naming it."
	}
	return t + " Otherwise uninstall the connector, and install it for a local standard account that isn't linked to a Microsoft account."
}

// msaRightText is the refusal for msaRightError at act. With no SID (a
// check service's verdict, which doesn't carry it), the group is one of
// this computer's.
func msaRightText(e msaRightError, user string, act Action) string {
	right, change := e.Right, "the right can be taken away"
	switch {
	case e.SID == "":
		right += ", through one of this computer's groups"
		change = "it can be taken out of that group"
	case e.Group != "":
		right += ", through " + e.Group
		change = "it can be taken out of " + e.Group
	}
	who := "A Microsoft account that may be " + user + "'s own, " + e.SID + ","
	if e.SID == "" {
		who = "A Microsoft account that may be " + user + "'s own"
	}
	return who + " holds a right on this computer that lets a program read or replace other accounts' files (" + right + "). If it is " + user + "'s, the connector could not protect its keys. " + actResult(act) + msaWayOut(user, change, act)
}

// msaGroupText is the refusal when the group GROUP holds a Microsoft
// account's SID that may be user's own; can is what its members can do.
func msaGroupText(group, sid, can, user string, act Action) string {
	return "The group " + group + " on this computer holds " + sid + ", a Microsoft account that may be " + user + "'s own. If it is, every program " + user + " runs could " + can + ", and the connector could not protect its keys. " + actResult(act) + msaWayOut(user, "it can be taken out of "+group, act)
}

// adminGroupText is the refusal when Administrators holds a group many
// accounts are in, at act. (chosen; not in the spec)
func adminGroupText(e adminGroupError, user string, act Action) string {
	if e.MSA {
		return msaGroupText("Administrators", e.Group, "get an administrator's rights", user, act)
	}
	return "The group Administrators on this computer holds " + e.Group + ", " + e.Why + ". So every program " + user + " runs could get an administrator's rights, and the connector could not protect its keys. " + actResult(act) + " An administrator can remove " + e.Group + " from Administrators. Then sign " + user + " out and in again, and run this again."
}

// laterText is the text for a refusal at an upgrade or a repair where
// install's names another account to install for, which can't be done
// there; "" for the others, whose text is install's. (chosen; not in the
// spec)
func laterText(err error, user string, act Action) string {
	x := "so the pairing was not " + act.done() + "."
	switch {
	case errors.Is(err, ErrAdministrator):
		return user + " is an administrator on this computer. The connector's own account protects its keys only from a standard account, " + x + " Make " + user + " a standard account again, then sign " + user + " out and in again, and run this again."
	case errors.Is(err, ErrPrivileged):
		return user + " holds a right on this computer that lets a program read or replace other accounts' files (" + detail(err) + "). The connector cannot protect its keys from such an account, " + x + " An administrator can take that right away; then sign " + user + " out and in again, and run this again."
	case errors.Is(err, ErrEntraID):
		return user + " is a work account (Entra ID). The connector can't yet check whether such an account is an administrator on this computer, " + x + " To use the connector on this computer, uninstall it and install it again for a standard local account."
	case errors.Is(err, ErrTokenNotBuilt) && noDomainController(err):
		return user + " is a domain account. To check that it is not an administrator here, the connector asks the domain for the account's groups and rights, and no domain controller could be reached (" + tokenReason(err) + "), " + x + " Connect this computer to the domain's network, and run this again."
	case errors.Is(err, ErrTokenNotBuilt):
		return user + " is a domain account. To check that it is not an administrator here, the connector asks the domain for the account's groups and rights, and Windows refused (" + tokenReason(err) + "), " + x + " A domain administrator can check that the account is enabled, not locked out or expired, and allowed to access this computer from the network; then run this again."
	case errors.Is(err, ErrNotUser):
		return user + " is not a user account on this computer, " + x + " Check that the account the connector was installed for is still there, and run this again."
	case errors.Is(err, ErrUACOff), errors.Is(err, ErrNotElevated), errors.Is(err, ErrServiceInAdministrators), errors.Is(err, ErrDomainController):
		return "" // install's text names no other account
	}
	// ErrNotChecked and any other error, as at an install.
	return "The connector could not check " + user + "'s account (" + detail(err) + "), " + x + " Run this again; if it keeps failing, check that the account exists on this computer."
}

// Refusal is the text the installer shows for a refusal of CheckMember
// (AGENT-PLAN §11, "Administrator member, install stops", GC #15862 a).
// user is the member's name as given. A refusal the plan has no text for
// (ErrNotChecked, ErrNotUser) gets one marked as chosen in the code, not
// in the spec.
func Refusal(err error, user string) string { return RefusalFor(err, user, ActInstall) }

// RefusalFor is Refusal for an install, an upgrade or a repair.
func RefusalFor(err error, user string, act Action) string {
	var to takeOverError
	if errors.As(err, &to) {
		return takeOverText(to, user, act)
	}
	var ag adminGroupError
	if errors.As(err, &ag) {
		return adminGroupText(ag, user, act)
	}
	var mr msaRightError
	if errors.As(err, &mr) {
		return msaRightText(mr, user, act)
	}
	if act != ActInstall {
		if t := laterText(err, user, act); t != "" {
			return t
		}
	}
	switch {
	case errors.Is(err, ErrUACOff):
		return "User Account Control is off on this computer, so every program runs with full rights and the connector cannot protect its keys. Turn it on and run this again."
	case errors.Is(err, ErrAdministrator):
		// For the built-in Administrator the first text is used (§11).
		return user + " is an administrator on this computer. The connector's own account protects its keys only from a standard account, so it cannot be installed for this one. Make a standard account for daily use and the agent, and run this again naming it."
	case errors.Is(err, ErrNotElevated):
		// (chosen; not in the spec)
		// What is required: a full token, given at a User Account Control
		// prompt. SYSTEM never gets one that way, nor does the built-in
		// Administrator unless Admin Approval Mode is on for it (by default
		// its token is not split); a token that isn't Full is refused here.
		return "This must run with an administrator's full rights, given at a User Account Control prompt: in an administrator account, open a prompt with \"Run as administrator\" and run this there. SYSTEM never gets its rights through that prompt, nor, unless Admin Approval Mode is turned on for it, does the built-in Administrator: use another administrator account. If User Account Control was turned on recently, restart the computer first."
	case errors.Is(err, ErrServiceInAdministrators):
		// (chosen; not in the spec)
		return "Administrators on this computer holds a service account (" + detail(err) + "), so a program running as that service has every administrator's rights. The connector refuses to install while it is there. Remove it from Administrators, and run this again."
	case errors.Is(err, ErrDomainController):
		// (chosen; not in the spec)
		return "This computer is a domain controller, which has no accounts of its own, so the connector can't be installed on it for a local standard account. Install it on a workstation or a member server."
	case errors.Is(err, ErrPrivileged):
		// (chosen; not in the spec)
		return user + " holds a right on this computer that lets a program read or replace other accounts' files (" + detail(err) + "). The connector cannot protect its keys from such an account. Name a standard account with no such right, and run this again."
	case errors.Is(err, ErrEntraID):
		// AGENT-PLAN §11 (0.1.51)
		return user + " is a work account (Entra ID). The connector can't yet check whether such an account is an administrator on this computer, so it cannot be installed for this one. Make a local standard account for the agent, and run this again naming it."
	case errors.Is(err, ErrTokenNotBuilt) && noDomainController(err):
		// AGENT-PLAN §11 (0.1.51)
		return user + " is a domain account. To check that it is not an administrator here, the connector asks the domain for the account's groups and rights, and no domain controller could be reached (" + tokenReason(err) + "). It installs only for an account it has checked. Connect this computer to the domain's network, and run this again; or make a local standard account for the agent and name it."
	case errors.Is(err, ErrTokenNotBuilt):
		// AGENT-PLAN §11 (0.1.51)
		return user + " is a domain account. To check that it is not an administrator here, the connector asks the domain for the account's groups and rights, and Windows refused (" + tokenReason(err) + "). It installs only for an account it has checked. A domain administrator can check that the account is enabled, not locked out or expired, and allowed to access this computer from the network; then run this again. Or make a local standard account for the agent and name it."
	case errors.Is(err, ErrRunnerThere):
		// (chosen; not in the spec)
		return detail(err)
	case errors.Is(err, ErrInstalled):
		// (chosen; not in the spec)
		return "A connector of this name is already installed on this computer (" + detail(err) + "). Choose another name, or remove that one first."
	case errors.Is(err, ErrRunnersNotStored):
		// (chosen; not in the spec)
		// Only commands this release has are named, by the program's
		// path, in the lines the install command prints after it.
		return "The connector is installed, but it can't run programs yet: its run accounts' passwords could not be handed to its service (" + detail(err) + "). Runs stay held until they are; this release can't hand them over again."
	case errors.Is(err, ErrRunnersUnknown):
		// (chosen; not in the spec)
		return "The connector is installed, but whether its run accounts' passwords reached its service is not known (" + detail(err) + "). Runs work only if they did."
	case programsRefusal(err):
		return programsGuidance(err) + " Then run this again."
	case errors.Is(err, ErrSharedFolder):
		// (chosen; not in the spec)
		return "The connector's shared folder can be changed by an account that is not an administrator (" + detail(err) + "). The connector doesn't install into it or take it over. An administrator should check who made it, remove it, and run this again."
	case errors.Is(err, ErrInstallKept):
		// (chosen; not in the spec) Running it again is refused while
		// what it made is there.
		return "The connector could not be installed, and what it made is kept, since its service could not be confirmed stopped (" + detail(err) + "). Installing it again is refused while those are there; an administrator removes what the reason in parentheses names."
	case errors.Is(err, ErrInstallFailed):
		// (chosen; not in the spec)
		return "The connector could not be installed (" + detail(err) + "). Run this again; if it keeps failing, the reason in parentheses says which step failed."
	case errors.Is(err, ErrNotUser):
		// (chosen; not in the spec)
		return user + " is not a user account on this computer. Name the standard account the agent runs in, and run this again."
	default:
		// (chosen; not in the spec) ErrNotChecked and any other error. The
		// detail names what could not be checked, never a value.
		return "The connector could not check " + user + "'s account (" + detail(err) + "). It installs only for an account it has checked. Run this again; if it keeps failing, check that the account exists on this computer."
	}
}

// Windows' errors for a token that could not be built, which Refusal
// puts in words.
const (
	errLogonTypeNotGranted = 1385 // ERROR_LOGON_TYPE_NOT_GRANTED
	errAccountDisabled     = 1331 // ERROR_ACCOUNT_DISABLED
	errAccountLockedOut    = 1909 // ERROR_ACCOUNT_LOCKED_OUT
	errAccountExpired      = 1793 // ERROR_ACCOUNT_EXPIRED
	errInvalidLogonHours   = 1328 // ERROR_INVALID_LOGON_HOURS
	errNoSuchUser          = 1317 // ERROR_NO_SUCH_USER
	errNoLogonServers      = 1311 // ERROR_NO_LOGON_SERVERS
	errNoSuchDomain        = 1355 // ERROR_NO_SUCH_DOMAIN
	errNoDCFound           = 1908 // ERROR_DOMAIN_CONTROLLER_NOT_FOUND
)

// windowsError is a Windows error with its code: Windows' message, then
// the code.
// sub and subErr, when sub is not 0, are the substatus of a refused
// logon: the account restriction it was refused for.
type windowsError struct {
	code   uint32
	err    error
	sub    uint32
	subErr error
}

func (e windowsError) Error() string {
	// With no domain controller reached, a substatus says nothing true:
	// it is left out wherever the error is shown.
	if e.sub != 0 && !noDomainController(e) {
		return fmt.Sprintf("%v, error %d (%v, error %d)", e.err, e.code, e.subErr, e.sub)
	}
	return fmt.Sprintf("%v, error %d", e.err, e.code)
}
func (e windowsError) Unwrap() error { return e.err }

// tokenCode is the Windows error code err carries, or 0.
func tokenCode(err error) uint32 {
	var w windowsError
	if errors.As(err, &w) {
		return w.code
	}
	return 0
}

// noDomainController reports whether err says no domain controller was
// reached.
func noDomainController(err error) bool {
	c := tokenCode(err)
	return c == errNoLogonServers || c == errNoSuchDomain || c == errNoDCFound
}

// tokenReason is what Windows said, in words, for a token that could not
// be built; otherwise Windows' message and its code (AGENT-PLAN §11,
// 0.1.51). A substatus Windows gave is the reason when it has words here,
// since it says which restriction refused the logon; which text is shown
// still follows the status (noDomainController).
func tokenReason(err error) string {
	var w windowsError
	// A substatus is the domain controller's reason for refusing; with
	// no controller reached (text A) it says nothing true, and
	// windowsError leaves it out.
	if errors.As(err, &w) && w.sub != 0 && !noDomainController(err) {
		if r := reasonWords(w.sub); r != "" {
			return r
		}
	}
	if r := reasonWords(tokenCode(err)); r != "" {
		return r
	}
	return detail(err)
}

// reasonWords is a Windows error of a refused logon in words, or "".
func reasonWords(code uint32) string {
	switch code {
	case errLogonTypeNotGranted:
		return "the account may not access this computer from the network"
	case errAccountDisabled:
		return "the account is disabled"
	case errAccountLockedOut:
		return "the account is locked out"
	case errAccountExpired:
		return "the account has expired"
	case errInvalidLogonHours:
		return "the account is outside its logon hours"
	case errNoSuchUser:
		return "the account is unknown to the domain"
	}
	return ""
}

// programsRefusal says whether err is a refusal of the Start menu's
// shared programs folder or a folder above it.
func programsRefusal(err error) bool {
	for _, e := range []error{ErrProgramsLink, ErrProgramsFolder, ErrProgramsMissing, ErrProgramsPlace} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// programsGuidance is what a refusal of the Start menu's shared programs
// folder says: which folder, what is wrong with it, and what an
// administrator does; never to remove that folder. (chosen; not in the
// spec)
func programsGuidance(err error) string {
	const keep = "don't remove the Start menu folder, which holds every program's shortcuts."
	switch {
	case errors.Is(err, errProgramsNotFolder):
		return "Windows' Start menu folder shared by every user, or a folder above it, is a file, not a folder (" + detail(err) + "). On Windows as installed, none of them is. An administrator should find out what the file is and why it is there; " + keep
	case errors.Is(err, ErrProgramsLink):
		return "Windows' Start menu folder shared by every user, or a folder above it, is a link or junction (" + detail(err) + "), so the connector's shortcuts could end up somewhere else. On Windows as installed, none of them is. An administrator should find out why the folder named is one; " + keep
	case errors.Is(err, ErrProgramsMissing):
		return "Windows' Start menu folder shared by every user, or a folder above it, is missing (" + detail(err) + "). Windows makes it, and the connector doesn't make one in its place. An administrator should find out why it is missing, and restore it (from a backup, or by repairing Windows)."
	case errors.Is(err, ErrProgramsPlace):
		return "Windows' Start menu folder shared by every user is in a place the connector can't trust (" + detail(err) + "), so it can't be sure that only an administrator can change its shortcuts. On Windows as installed, it isn't. An administrator should find out why Windows has this folder there, and set its place back to Windows' own (%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs, on this computer's own disk); " + keep
	}
	return "Windows' Start menu folder shared by every user, or a folder above it, can be changed by an account that is not an administrator (" + detail(err) + "). An administrator should compare the permissions of the folder named with Windows' own, and set them back if they were changed; " + keep
}

// detail is err's text without the sentinel's own words, for Refusal.
func detail(err error) string {
	if err == nil {
		return "no reason given"
	}
	s := err.Error()
	for _, e := range []error{ErrNotChecked, ErrTokenNotBuilt, ErrPrivileged, ErrServiceInAdministrators, ErrRunnerThere, ErrInstalled, ErrSharedFolder, ErrProgramsFolder, ErrProgramsLink, ErrProgramsMissing, ErrProgramsPlace, ErrInstallKept, ErrInstallFailed, ErrRunnersNotStored, ErrRunnersUnknown} {
		s = strings.TrimPrefix(s, e.Error()+": ")
	}
	return s
}
