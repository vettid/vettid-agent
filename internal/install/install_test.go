package install

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// The texts of AGENT-PLAN §11 ("Administrator member, install stops"),
// word for word, with the member's name; the built-in Administrator gets
// the administrator text; a check not made names what, never passes.
func TestRefusal(t *testing.T) {
	uac := "User Account Control is off on this computer, so every program runs with full rights and the connector cannot protect its keys. Turn it on and run this again."
	if got := Refusal(ErrUACOff, "agent"); got != uac {
		t.Errorf("UAC off: %q", got)
	}
	admin := `PC\bob is an administrator on this computer. The connector's own account protects its keys only from a standard account, so it cannot be installed for this one. Make a standard account for daily use and the agent, and run this again naming it.`
	for _, err := range []error{ErrAdministrator, fmt.Errorf("%w: the built-in Administrator", ErrAdministrator), fmt.Errorf("%w: in Administrators", ErrAdministrator)} {
		if got := Refusal(err, `PC\bob`); got != admin {
			t.Errorf("%v: %q", err, got)
		}
	}
	got := Refusal(fmt.Errorf("%w: the account's groups: NetUserGetLocalGroups: 2221", ErrNotChecked), "bob")
	if !strings.HasPrefix(got, "The connector could not check bob's account (the account's groups: NetUserGetLocalGroups: 2221).") ||
		!strings.Contains(got, "It installs only for an account it has checked.") {
		t.Errorf("not checked: %q", got)
	}
	if got := Refusal(errors.New("something else"), "bob"); !strings.Contains(got, "could not check bob's account (something else)") {
		t.Errorf("another error: %q", got)
	}
	if got := Refusal(fmt.Errorf("%w: no account %q", ErrNotUser, "bob"), "bob"); !strings.HasPrefix(got, "bob is not a user account on this computer.") {
		t.Errorf("not a user: %q", got)
	}
	if got := Refusal(fmt.Errorf("%w: DOM\\bob", ErrNotLocal), "DOM\\bob"); !strings.HasPrefix(got, "DOM\\bob is a domain or work account.") || !strings.Contains(got, "local standard account") {
		t.Errorf("not local: %q", got)
	}
	if got := Refusal(fmt.Errorf("%w: this installer's elevation type is 3", ErrNotElevated), "bob"); !strings.HasPrefix(got, "This must be run from a prompt opened with \"Run as administrator\"") {
		t.Errorf("not elevated: %q", got)
	}
	if got := Refusal(fmt.Errorf("%w: SeBackupPrivilege, through S-1-5-32-551", ErrPrivileged), `PC\bob`); !strings.HasPrefix(got, `PC\bob holds a right on this computer that lets a program read or replace other accounts' files (SeBackupPrivilege, through S-1-5-32-551).`) {
		t.Errorf("privileged: %q", got)
	}
}
