//go:build windows

package install

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vettid/vettid-agent/internal/runner"
)

// uacKey holds EnableLUA, the setting that turns User Account Control on
// (1) or off (0).
const uacKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`

// Test seams, the real calls outside tests.
var (
	// readEnableLUA reads EnableLUA.
	readEnableLUA = func() (uint64, error) {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, uacKey, registry.QUERY_VALUE)
		if err != nil {
			return 0, err
		}
		defer k.Close()
		v, _, err := k.GetIntegerValue("EnableLUA")
		return v, err
	}
	// isAdministrator reports whether an account is in Administrators,
	// directly or through another group.
	isAdministrator = runner.IsAdministrator
	// localAccountDomain gives the SID of this computer's own accounts.
	localAccountDomain = func() (*windows.SID, error) {
		name, err := windows.ComputerName()
		if err != nil {
			return nil, err
		}
		sid, _, typ, err := windows.LookupSID("", name)
		if err != nil {
			return nil, err
		}
		if typ != windows.SidTypeDomain {
			return nil, fmt.Errorf("%q is of type %d, not the computer's accounts", name, typ)
		}
		return sid, nil
	}
)

// inDomain reports whether sid is an account of domain: domain's
// sub-authorities followed by exactly one more, the account's RID.
func inDomain(sid, domain *windows.SID) bool {
	n, d := sid.SubAuthorityCount(), domain.SubAuthorityCount()
	if n != d+1 || sid.IdentifierAuthority() != domain.IdentifierAuthority() {
		return false
	}
	for i := uint32(0); i < uint32(d); i++ {
		if sid.SubAuthority(i) != domain.SubAuthority(i) {
			return false
		}
	}
	return true
}

// ResolveMember looks up the account name as given (user, DOMAIN\user or
// user@domain) and returns its name as Windows gives it back and its SID.
// It refuses a name that is not a user account (ErrNotUser): a group, a
// built-in or service account, a computer, or no account at all.
func ResolveMember(name string) (Member, error) {
	if name == "" {
		return Member{}, fmt.Errorf("%w: no account named", ErrNotUser)
	}
	sid, _, typ, err := windows.LookupSID("", name)
	if errors.Is(err, windows.ERROR_NONE_MAPPED) {
		return Member{}, fmt.Errorf("%w: no account %q", ErrNotUser, name)
	}
	if err != nil {
		return Member{}, fmt.Errorf("%w: looking up the account: %v", ErrNotChecked, err)
	}
	if typ != windows.SidTypeUser {
		return Member{}, fmt.Errorf("%w: %q is of type %d", ErrNotUser, name, typ)
	}
	acct, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return Member{}, fmt.Errorf("%w: reading the account's name back: %v", ErrNotChecked, err)
	}
	return Member{Name: domain + `\` + acct, SID: sid.String()}, nil
}

// CheckMember refuses to install for m (AGENT-PLAN §6 A5.5, GC #15862 a):
//   - when User Account Control is off (EnableLUA 0): every program then
//     runs with full rights (ErrUACOff); a missing or unreadable EnableLUA
//     is not taken as on (ErrNotChecked; chosen, not in the spec);
//   - when m is the built-in Administrator (RID 500 of the computer's or a
//     domain's accounts) or is in Administrators, directly or through
//     another group (ErrAdministrator): the mode needs a standard member;
//   - when m is not an account of this computer (ErrNotLocal; chosen, not
//     in the spec): a domain or Entra ID account's administrator rights
//     can come through groups the local lookup does not see;
//   - when its groups can't be read (ErrNotChecked).
//
// Other privileged groups (Backup Operators, for example) are not checked:
// the README says the member should be a standard user in no such group.
func CheckMember(m Member) error {
	v, err := readEnableLUA()
	if err != nil {
		return fmt.Errorf("%w: the User Account Control setting (EnableLUA): %v", ErrNotChecked, err)
	}
	if v == 0 {
		return ErrUACOff
	}
	sid, err := windows.StringToSid(m.SID)
	if err != nil {
		return fmt.Errorf("%w: the account's SID: %v", ErrNotChecked, err)
	}
	if builtinAdministrator(sid) {
		return fmt.Errorf("%w: the built-in Administrator", ErrAdministrator)
	}
	// Only an account of this computer: a domain or Entra ID account can
	// hold administrator rights through groups the local group lookup does
	// not see (universal groups, another domain's, Entra ID role claims),
	// so its check could pass an administrator. (chosen; not in the spec)
	local, err := localAccountDomain()
	if err != nil {
		return fmt.Errorf("%w: this computer's accounts: %v", ErrNotChecked, err)
	}
	if !inDomain(sid, local) {
		return fmt.Errorf("%w: %s", ErrNotLocal, m.Name)
	}
	admin, err := isAdministrator(m.Name)
	if err != nil {
		return fmt.Errorf("%w: the account's groups: %v", ErrNotChecked, err)
	}
	if admin {
		return fmt.Errorf("%w: in Administrators", ErrAdministrator)
	}
	return nil
}

// builtinAdministrator reports whether sid is an account domain's RID 500
// (S-1-5-21-<three>-500): the computer's built-in Administrator, or a
// domain's. It keeps its rights whatever its groups say.
func builtinAdministrator(sid *windows.SID) bool {
	n := sid.SubAuthorityCount()
	return sid.IdentifierAuthority() == windows.SECURITY_NT_AUTHORITY && n == 5 &&
		sid.SubAuthority(0) == 21 && sid.SubAuthority(uint32(n-1)) == 500
}
