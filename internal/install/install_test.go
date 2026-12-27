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
	if got := Refusal(fmt.Errorf("%w: AzureAD\\bob", ErrEntraID), "AzureAD\\bob"); !strings.HasPrefix(got, "AzureAD\\bob is a work account (Entra ID).") || !strings.Contains(got, "local standard account") {
		t.Errorf("Entra ID: %q", got)
	}
	// A token not built: no domain controller reached (1311, 1355, 1908),
	// or Windows refused, with its reason in words where it has one; each
	// text word for word to its end.
	const textA = "It installs only for an account it has checked. Connect this computer to the domain's network, and run this again; or make a local standard account for the agent and name it."
	const textB = "It installs only for an account it has checked. A domain administrator can check that the account is enabled, not locked out or expired, and allowed to access this computer from the network; then run this again. Or make a local standard account for the agent and name it."
	tokenErr := func(code uint32, msg string) error {
		return fmt.Errorf("%w: %w", ErrTokenNotBuilt, windowsError{code: code, err: errors.New(msg)})
	}
	for _, c := range []struct {
		err         error
		first, tail string
	}{
		{tokenErr(1311, "no logon servers"), "and no domain controller could be reached (no logon servers, error 1311).", textA},
		{tokenErr(1355, "no such domain"), "and no domain controller could be reached (no such domain, error 1355).", textA},
		{tokenErr(1908, "no domain controller found"), "and no domain controller could be reached (no domain controller found, error 1908).", textA},
		{tokenErr(1385, "x"), "and Windows refused (the account may not access this computer from the network).", textB},
		{tokenErr(1331, "x"), "and Windows refused (the account is disabled).", textB},
		{tokenErr(1909, "x"), "and Windows refused (the account is locked out).", textB},
		{tokenErr(1793, "x"), "and Windows refused (the account has expired).", textB},
		{tokenErr(1328, "x"), "and Windows refused (the account is outside its logon hours).", textB},
		{tokenErr(1317, "x"), "and Windows refused (the account is unknown to the domain).", textB},
		{tokenErr(5, "Access is denied."), "and Windows refused (Access is denied., error 5).", textB},
		{fmt.Errorf("%w: Windows gave no error code", ErrTokenNotBuilt), "and Windows refused (Windows gave no error code).", textB},
	} {
		got := Refusal(c.err, "DOM\\bob")
		if !strings.HasPrefix(got, "DOM\\bob is a domain account. To check that it is not an administrator here, the connector asks the domain for the account's groups and rights, "+c.first) ||
			!strings.HasSuffix(got, c.first+" "+c.tail) {
			t.Errorf("token not built (%v): %q", c.err, got)
		}
	}
	if got := Refusal(fmt.Errorf("%w: this installer's elevation type is 3", ErrNotElevated), "bob"); got != "This must run with an administrator's full rights, given at a User Account Control prompt: in an administrator account, open a prompt with \"Run as administrator\" and run this there. SYSTEM never gets its rights through that prompt, nor, unless Admin Approval Mode is turned on for it, does the built-in Administrator: use another administrator account. If User Account Control was turned on recently, restart the computer first." {
		t.Errorf("not elevated: %q", got)
	}
	if got := Refusal(fmt.Errorf("%w: SeBackupPrivilege, through S-1-5-32-551", ErrPrivileged), `PC\bob`); !strings.HasPrefix(got, `PC\bob holds a right on this computer that lets a program read or replace other accounts' files (SeBackupPrivilege, through S-1-5-32-551).`) {
		t.Errorf("privileged: %q", got)
	}
}

// The refused privileges, listed here apart from the code.
func TestPrivilegesRefusedList(t *testing.T) {
	want := []string{"SeDebugPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege",
		"SeLoadDriverPrivilege", "SeTcbPrivilege", "SeImpersonatePrivilege", "SeCreateTokenPrivilege",
		"SeAssignPrimaryTokenPrivilege", "SeManageVolumePrivilege", "SeRelabelPrivilege"}
	if len(PrivilegesRefused) != len(want) {
		t.Fatalf("%q", PrivilegesRefused)
	}
	for i, p := range want {
		if PrivilegesRefused[i] != p {
			t.Errorf("%d: %s, want %s", i, PrivilegesRefused[i], p)
		}
	}
}

// The texts of the refusals added with the service accounts, the domain
// controller and the installer's own identity.
func TestRefusalMore(t *testing.T) {
	got := Refusal(fmt.Errorf("%w: NT AUTHORITY\\SYSTEM, S-1-5-18", ErrServiceInAdministrators), "bob")
	if !strings.HasPrefix(got, `Administrators on this computer holds a service account (NT AUTHORITY\SYSTEM, S-1-5-18), so a program running as that service has every administrator's rights.`) {
		t.Errorf("service in Administrators: %q", got)
	}
	if got := Refusal(fmt.Errorf("%w: x", ErrDomainController), "bob"); !strings.HasPrefix(got, "This computer is a domain controller") {
		t.Errorf("domain controller: %q", got)
	}
	if got := Refusal(ErrNotElevated, "bob"); !strings.Contains(got, "SYSTEM never gets its rights through that prompt, nor, unless Admin Approval Mode is turned on for it, does the built-in Administrator: use another administrator account.") {
		t.Errorf("not elevated: %q", got)
	}
}

// Administrators holding a group: its own text at every act.
func TestAdminGroupText(t *testing.T) {
	e := adminGroupError{Group: `NT AUTHORITY\INTERACTIVE`, Why: "which every signed-in account is in"}
	err := fmt.Errorf("x: %w", e)
	lead := `The group Administrators on this computer holds NT AUTHORITY\INTERACTIVE, which every signed-in account is in. So every program PC\agent runs could get an administrator's rights, and the connector could not protect its keys.`
	end := ` An administrator can remove NT AUTHORITY\INTERACTIVE from Administrators. Then sign PC\agent out and in again, and run this again.`
	for _, c := range []struct {
		act    Action
		result string
	}{
		{ActInstall, " It was not installed."},
		{ActUpgrade, " The pairing was not upgraded."},
		{ActRepair, " The pairing was not repaired."},
	} {
		if got, want := RefusalFor(err, `PC\agent`, c.act), lead+c.result+end; got != want {
			t.Errorf("act %v:\n got %s\nwant %s", c.act, got, want)
		}
	}
}
