// Package install holds the installer's checks for the separate-account
// mode (AGENT-PLAN §6 A5.5; AGENT-SEPARATE-ACCOUNT §3): the member the
// pairing is installed for, and the folder the program goes in. The
// checks change nothing on the computer. They fail closed: a check that
// can't be made refuses the install.
package install

import (
	"errors"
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
	// ErrNotLocal: the member is a domain or Entra ID account, not one of
	// this computer's own. (chosen; not in the spec)
	ErrNotLocal = errors.New("not an account of this computer")
)

// Refusal is the text the installer shows for a refusal of CheckMember
// (AGENT-PLAN §11, "Administrator member, install stops", GC #15862 a).
// user is the member's name as given. A refusal the plan has no text for
// (ErrNotChecked, ErrNotUser) gets one marked as chosen in the code, not
// in the spec.
func Refusal(err error, user string) string {
	switch {
	case errors.Is(err, ErrUACOff):
		return "User Account Control is off on this computer, so every program runs with full rights and the connector cannot protect its keys. Turn it on and run this again."
	case errors.Is(err, ErrAdministrator):
		// For the built-in Administrator the first text is used (§11).
		return user + " is an administrator on this computer. The connector's own account protects its keys only from a standard account, so it cannot be installed for this one. Make a standard account for daily use and the agent, and run this again naming it."
	case errors.Is(err, ErrNotLocal):
		// (chosen; not in the spec)
		return user + " is a domain or work account. The connector can check administrator rights only for an account of this computer, so it cannot be installed for this one. Make a local standard account for the agent, and run this again naming it."
	case errors.Is(err, ErrNotUser):
		// (chosen; not in the spec)
		return user + " is not a user account on this computer. Name the standard account the agent runs in, and run this again."
	default:
		// (chosen; not in the spec) ErrNotChecked and any other error. The
		// detail names what could not be checked, never a value.
		return "The connector could not check " + user + "'s account (" + detail(err) + "). It installs only for an account it has checked. Run this again; if it keeps failing, check that the account exists on this computer."
	}
}

// detail is err's text without the sentinel's own words, for Refusal.
func detail(err error) string {
	if err == nil {
		return "no reason given"
	}
	s := err.Error()
	s = strings.TrimPrefix(s, ErrNotChecked.Error()+": ")
	return s
}
