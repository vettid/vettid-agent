//go:build windows

package install

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vettid/vettid-agent/internal/runner"
)

// uacKey holds EnableLUA, the setting that turns User Account Control on
// (1) or off (0).
const uacKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`

var (
	modnetapi32                   = windows.NewLazySystemDLL("netapi32.dll")
	procNetLocalGroupGetMembers   = modnetapi32.NewProc("NetLocalGroupGetMembers")
	procNetLocalGroupEnum         = modnetapi32.NewProc("NetLocalGroupEnum")
	procNetAPIBufferFree          = modnetapi32.NewProc("NetApiBufferFree")
	modadvapi32                   = windows.NewLazySystemDLL("advapi32.dll")
	procLsaOpenPolicy             = modadvapi32.NewProc("LsaOpenPolicy")
	procLsaQueryInformationPolicy = modadvapi32.NewProc("LsaQueryInformationPolicy")
	procLsaClose                  = modadvapi32.NewProc("LsaClose")
	procLsaFreeMemory             = modadvapi32.NewProc("LsaFreeMemory")
)

const (
	tokenElevationTypeFull         = 2 // TOKEN_ELEVATION_TYPE
	policyViewLocalInformation     = 0x1
	policyAccountDomainInformation = 5 // POLICY_INFORMATION_CLASS
	nerrSuccess                    = 0
)

// Test seams, the real calls outside tests.
var (
	// readEnableLUA reads EnableLUA and its registry type.
	readEnableLUA = func() (uint64, uint32, error) {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, uacKey, registry.QUERY_VALUE)
		if err != nil {
			return 0, 0, err
		}
		defer k.Close()
		return k.GetIntegerValue("EnableLUA")
	}
	// elevationType is this process's TOKEN_ELEVATION_TYPE.
	elevationType = func() (uint32, error) {
		var t, n uint32
		err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), windows.TokenElevationType,
			(*byte)(unsafe.Pointer(&t)), uint32(unsafe.Sizeof(t)), &n)
		return t, err
	}
	// localAccountDomain is the SID of this computer's own accounts.
	localAccountDomain = lsaAccountDomain
	// accountName gives a SID's account name, DOMAIN\user.
	accountName = func(sid *windows.SID) (string, error) {
		acct, domain, _, err := sid.LookupAccount("")
		if err != nil {
			return "", err
		}
		return domain + `\` + acct, nil
	}
	// accountSID gives a name's SID.
	accountSID = func(name string) (*windows.SID, error) {
		sid, _, _, err := windows.LookupSID("", name)
		return sid, err
	}
	// memberGroups is the SIDs of the local groups an account is in,
	// directly or through another group.
	memberGroups = runner.LocalGroups
	// administratorsMembers is the SIDs of Administrators' direct members.
	administratorsMembers = localAdministrators
	// accountRights is the rights the LSA policy gives a SID itself.
	accountRights = runner.Rights
	// localGroups is this computer's local groups and their direct
	// members.
	localGroups = readLocalGroups
	// refuseDomainController refuses on a domain controller.
	refuseDomainController = runner.RefuseDomainController
	// rightHolders is the SIDs the LSA policy gives a right directly.
	rightHolders = runner.RightHolders
	// microsoftLinked reports whether the local user of a name is linked
	// to a Microsoft account.
	microsoftLinked = runner.MicrosoftAccountLinked
)

// implicitGroups are the well-known groups a member's token can hold
// without its being added to them, by how it signed in: their rights are
// the member's too, and one of them in Administrators makes the member an
// administrator once signed in. Everyone (S-1-1-0), LOCAL (S-1-2-0),
// CONSOLE LOGON (S-1-2-1), NETWORK (S-1-5-2), BATCH (S-1-5-3),
// INTERACTIVE (S-1-5-4), REMOTE INTERACTIVE LOGON (S-1-5-14),
// Authenticated Users (S-1-5-11), This Organization (S-1-5-15), NTLM
// Authentication (S-1-5-64-10), Local account (S-1-5-113), Users
// (S-1-5-32-545), DIALUP (S-1-5-1), Terminal Server User (S-1-5-13), This
// Organization Certificate (S-1-5-65-1), the authentication packages'
// groups SChannel (S-1-5-64-14), Digest (S-1-5-64-21), Microsoft
// Account (S-1-5-64-32) and Cloud account (S-1-5-64-36), and the identity's origin a sign-in adds: Authentication
// authority asserted identity (S-1-18-1), Fresh public key identity
// (S-1-18-3), Key trust (S-1-18-4), MFA key property (S-1-18-5),
// Attestation key property (S-1-18-6). An S4U token, built for a network logon, lacks the
// ones of an interactive sign-in (LOCAL, CONSOLE LOGON, INTERACTIVE...):
// they are checked here by this list. Any SID of authority 11 (a
// Microsoft account's, S-1-11-96-...) counts as one too (implicitGroup);
// there is no list of them to read rights for. The account domain's own
// group of every account (RID 513) is added by checkAccount.
var implicitGroups = []string{"S-1-1-0", "S-1-2-0", "S-1-2-1", "S-1-5-2", "S-1-5-3", "S-1-5-4", "S-1-5-14", "S-1-5-11", "S-1-5-15", "S-1-5-64-10", "S-1-5-113", "S-1-5-32-545",
	"S-1-5-1", "S-1-5-13", "S-1-5-65-1", "S-1-5-64-14", "S-1-5-64-21", "S-1-5-64-32", "S-1-5-64-36",
	"S-1-18-1", "S-1-18-3", "S-1-18-4", "S-1-18-5", "S-1-18-6"}

// ridAllAccounts is the RID of an account domain's group of all its
// accounts (None on a workstation, Domain Users on a domain): every local
// account is in the computer's.
const ridAllAccounts = 513

// lsaUnicode is LSA_UNICODE_STRING.
type lsaUnicode struct {
	Length, MaximumLength uint16
	Buffer                *uint16
}

// lsaAccountDomain reads the account domain of this computer from the LSA
// policy (PolicyAccountDomainInformation): the SID its local accounts are
// made under.
func lsaAccountDomain() (*windows.SID, error) {
	var attrs [12]uintptr // LSA_OBJECT_ATTRIBUTES, zeroed
	var policy uintptr
	if st, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs[0])), policyViewLocalInformation, uintptr(unsafe.Pointer(&policy))); uint32(st) != 0 {
		return nil, fmt.Errorf("LsaOpenPolicy: NTSTATUS %#x", uint32(st))
	}
	defer procLsaClose.Call(policy)
	var info *struct {
		Name lsaUnicode
		SID  *windows.SID
	}
	if st, _, _ := procLsaQueryInformationPolicy.Call(policy, policyAccountDomainInformation, uintptr(unsafe.Pointer(&info))); uint32(st) != 0 {
		return nil, fmt.Errorf("LsaQueryInformationPolicy: NTSTATUS %#x", uint32(st))
	}
	defer procLsaFreeMemory.Call(uintptr(unsafe.Pointer(info)))
	if info == nil || info.SID == nil || !info.SID.IsValid() {
		return nil, errors.New("LsaQueryInformationPolicy: no account domain SID")
	}
	return info.SID.Copy()
}

// localAdministrators reads Administrators' direct members by SID
// (NetLocalGroupGetMembers, level 0). The group is named by its SID's
// name, which Windows localizes.
func localAdministrators() ([]*windows.SID, error) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	group, _, _, err := admins.LookupAccount("")
	if err != nil {
		return nil, fmt.Errorf("naming Administrators: %w", err)
	}
	return groupMembers(group)
}

// groupMembers reads a local group's direct members by SID
// (NetLocalGroupGetMembers, level 0).
func groupMembers(group string) ([]*windows.SID, error) {
	g, err := windows.UTF16PtrFromString(group)
	if err != nil {
		return nil, err
	}
	var buf *byte // LOCALGROUP_MEMBERS_INFO_0: one PSID each
	var read, total uint32
	var resume uintptr
	r, _, _ := procNetLocalGroupGetMembers.Call(0, uintptr(unsafe.Pointer(g)), 0, uintptr(unsafe.Pointer(&buf)),
		0xFFFFFFFF, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if buf != nil {
		defer procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	}
	if uint32(r) != nerrSuccess {
		return nil, fmt.Errorf("NetLocalGroupGetMembers %s: %w", group, windows.Errno(r))
	}
	if read != total {
		return nil, fmt.Errorf("NetLocalGroupGetMembers %s: %d of %d read", group, read, total)
	}
	if read == 0 {
		return nil, nil
	}
	var out []*windows.SID
	for _, s := range unsafe.Slice((**windows.SID)(unsafe.Pointer(buf)), read) {
		c, err := s.Copy()
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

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
// built-in or service account, a computer, or no account at all. The SID
// is the member from then on: CheckMember checks the account by it.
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

// CheckMember refuses to install for m (AGENT-PLAN §6 A5.5, GC #15862 a)
// unless User Account Control is in force (checkUAC) and m is a standard
// account of this computer (checkAccount). Every check that can't be
// made refuses (ErrNotChecked).
func CheckMember(m Member) error {
	if err := checkUAC(); err != nil {
		return err
	}
	return checkAccount(m)
}

// checkUAC refuses unless User Account Control is in force: EnableLUA is
// the DWORD 1 (0 is ErrUACOff; a missing value, another type or another
// number is ErrNotChecked), and this installer's own token is a full
// elevated one (ErrNotElevated): EnableLUA set to 1 takes effect only at
// the next restart, and until then the token says what is in force.
// (chosen; not in the spec: all but EnableLUA 0)
func checkUAC() error {
	v, typ, err := readEnableLUA()
	if err != nil {
		return fmt.Errorf("%w: the User Account Control setting (EnableLUA): %v", ErrNotChecked, err)
	}
	if typ != registry.DWORD {
		return fmt.Errorf("%w: the User Account Control setting (EnableLUA) is of registry type %d, not a DWORD", ErrNotChecked, typ)
	}
	switch v {
	case 0:
		return ErrUACOff
	case 1:
	default:
		return fmt.Errorf("%w: the User Account Control setting (EnableLUA) is %d, neither 0 nor 1", ErrNotChecked, v)
	}
	et, err := elevationType()
	if err != nil {
		return fmt.Errorf("%w: this installer's elevation: %v", ErrNotChecked, err)
	}
	if et != tokenElevationTypeFull {
		return fmt.Errorf("%w: this installer's elevation type is %d", ErrNotElevated, et)
	}
	return nil
}

// checkAccount refuses m:
//   - when it is the built-in Administrator (RID 500 of the computer's or
//     a domain's accounts; ErrAdministrator);
//   - when it is an Entra ID account (ErrEntraID; chosen, not in the
//     spec): its token can lack the cloud groups and roles that can be in
//     Administrators, so a token built for it proves nothing yet;
//   - when it is a domain account whose own token can't be built
//     (ErrTokenNotBuilt) or shows it an administrator (checkTokenFacts, in
//     CheckMemberToken, which Install, Upgrade and Repair run):
//     its administrator rights can come through domain groups that a
//     lookup on this computer does not see, so its token, built by
//     Windows from the domain, is checked instead (owner b, GC #27772);
//     nothing falls back to the lookup by name;
//   - when its SID no longer names the account m names, or the other way
//     round (ErrNotChecked): the account was renamed or replaced since it
//     was resolved; checked again after its groups are read;
//   - when Administrators holds a service account (SYSTEM, LOCAL SERVICE,
//     NETWORK SERVICE, an NT SERVICE account...; ErrServiceInAdministrators,
//     naming it; chosen, not in the spec);
//   - when Administrators holds a group a signed-in member's token holds
//     by how it signed in (implicitGroups: INTERACTIVE, CONSOLE LOGON...;
//     ErrAdministrator), or another well-known or built-in group (a
//     BUILTIN group...),
//     or the computer's group of every account (RID 513): every account
//     in it is an administrator, and the member's own group list does not
//     show it (ErrAdministrator);
//   - when m is in Administrators, directly or through another group
//     (ErrAdministrator);
//   - when m, one of its groups, the computer's group of every account, a
//     group its token can hold by how it signed in (implicitGroups), or a
//     local group that holds one of those, holds a privilege of
//     PrivilegesRefused (ErrPrivileged; chosen, not in the spec).
//
// On a domain controller it refuses first (ErrDomainController): there are
// no accounts of the computer's own.
func checkAccount(m Member) error {
	if err := refuseDomainController(); err != nil {
		return fmt.Errorf("%w: %v", ErrDomainController, err)
	}
	sid, err := windows.StringToSid(m.SID)
	if err != nil {
		return fmt.Errorf("%w: the account's SID: %v", ErrNotChecked, err)
	}
	if builtinAdministrator(sid) {
		return fmt.Errorf("%w: the built-in Administrator", ErrAdministrator)
	}
	local, err := localAccountDomain()
	if err != nil {
		return fmt.Errorf("%w: this computer's accounts: %v", ErrNotChecked, err)
	}
	kind := kindLocal
	if !inDomain(sid, local) {
		switch {
		case entraAccount(sid):
			return fmt.Errorf("%w: %s", ErrEntraID, m.Name)
		case domainUser(sid):
			kind = kindDomain
		default:
			return fmt.Errorf("%w: %s is neither an account of this computer nor of a domain", ErrNotChecked, m.Name)
		}
	}
	if err := bound(sid, m.Name); err != nil {
		return err
	}
	everyAccount, err := domainAccount(local, ridAllAccounts)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotChecked, err)
	}
	members, err := administratorsMembers()
	if err != nil {
		return fmt.Errorf("%w: the members of Administrators: %v", ErrNotChecked, err)
	}
	// A domain account is in neither Local account nor this computer's
	// group of every account: for one, they don't count here; its token
	// check would see them if it held them. A local account known not to
	// be linked to a Microsoft account never holds one's SID.
	unlinked := kind == kindLocal && knownUnlinked(m, sid)
	skip := func(s *windows.SID) bool {
		if kind == kindDomain && notADomainAccounts(s, everyAccount) {
			return true
		}
		return unlinked && microsoftAccountSID(s)
	}
	for _, s := range members {
		if s.Equals(sid) {
			return fmt.Errorf("%w: in Administrators", ErrAdministrator)
		}
	}
	// Administrators holding a group many accounts are in: refused once
	// the member is known not to be an administrator itself, whose text
	// is the one that helps then.
	// A group every account of a kind is in is named before a Microsoft
	// account's SID, whose it is not being known.
	var viaGroup error
	viaMSA := false
	for _, s := range members {
		switch {
		case serviceAccount(s):
			entry := s.String()
			if n, err := accountName(s); err == nil {
				entry = n + ", " + entry
			}
			return fmt.Errorf("%w: %s", ErrServiceInAdministrators, entry)
		case skip(s):
		case implicitGroup(s), wellKnownGroup(s), s.Equals(everyAccount):
			if viaGroup == nil || viaMSA && !microsoftAccountSID(s) {
				viaGroup, viaMSA = adminGroupRefusal(s, everyAccount), microsoftAccountSID(s)
			}
		}
	}
	// Windows counts a member of such a group as an indirect member of
	// Administrators: this text comes before its own groups', and before
	// the take-over groups are read. A Microsoft account's SID, which may
	// not be the member's, comes after what is certain: Administrators
	// among its own groups.
	if viaGroup != nil && !viaMSA {
		return viaGroup
	}
	var groups []*windows.SID
	if kind == kindLocal {
		groups, err = memberGroups(m.Name)
		if err != nil {
			return fmt.Errorf("%w: the account's groups: %v", ErrNotChecked, err)
		}
		// The groups were read by name: the name must still be the
		// member's.
		if err := bound(sid, m.Name); err != nil {
			return err
		}
		admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrNotChecked, err)
		}
		for _, g := range groups {
			if g.Equals(admins) {
				return fmt.Errorf("%w: in Administrators", ErrAdministrator)
			}
		}
	}
	if viaGroup != nil {
		return viaGroup
	}
	tgs, err := takeOverGroups()
	if err != nil {
		return fmt.Errorf("%w: the groups that can take over this computer: %v", ErrNotChecked, err)
	}
	tgs = withoutMembers(tgs, skip)
	if kind != kindLocal {
		if err := takeOverRefusal(sid, m.Name, nil, nil, everyAccount, tgs); err != nil {
			return err
		}
		if err := refuseMicrosoftAccountRights(sid, false); err != nil {
			return err
		}
		// Its own token is checked by CheckMemberToken, in a service
		// running as SYSTEM, once the program is in its folder: Install,
		// Upgrade and Repair run it themselves.
		return nil
	}
	holders := append([]*windows.SID{sid, everyAccount}, groups...)
	if err := takeOverRefusal(sid, m.Name, groups, groups, everyAccount, tgs); err != nil {
		return err
	}
	if err := refuseRights(sid, holders, skip); err != nil {
		return err
	}
	return refuseMicrosoftAccountRights(sid, unlinked)
}

// microsoftAccountSID reports whether s is a Microsoft account's SID
// (S-1-11-...).
func microsoftAccountSID(s *windows.SID) bool {
	return s.IdentifierAuthority() == microsoftAccountAuthority
}

// knownUnlinked reports whether the local member m is known not to be
// linked to a Microsoft account: Windows says so for its name, and the
// name still gives its SID afterwards (chosen; not in the spec).
func knownUnlinked(m Member, sid *windows.SID) bool {
	user := m.Name[strings.LastIndex(m.Name, `\`)+1:]
	linked, err := microsoftLinked(user)
	return err == nil && !linked && bound(sid, m.Name) == nil
}

// refuseMicrosoftAccountRights refuses (msaRightError, ErrPrivileged)
// when a refused privilege is given directly to a Microsoft account's
// SID (S-1-11-...), which a token holds once its account signs in with
// that Microsoft account; whose it is can't be read (chosen; not in the
// spec). Only a member known to be a local account that isn't linked to
// one (unlinked, knownUnlinked) is not concerned; a domain member can be
// linked too. No address is read.
//
// A local group holding such a SID that holds a refused privilege is
// refused the same way, with the group named, for a domain member too,
// whose check service would see only a group's right; a local group the
// member itself is in is refused as its own group's right, which is
// certain.
func refuseMicrosoftAccountRights(sid *windows.SID, unlinked bool) error {
	if unlinked {
		return nil
	}
	for _, refused := range PrivilegesRefused {
		holders, err := rightHolders(refused)
		if err != nil {
			return fmt.Errorf("%w: the holders of %s: %v", ErrNotChecked, refused, err)
		}
		for _, h := range holders {
			if microsoftAccountSID(h) {
				return msaRightError{Right: refused, SID: h.String()}
			}
		}
	}
	groups, err := localGroups()
	if err != nil {
		return fmt.Errorf("%w: this computer's groups: %v", ErrNotChecked, err)
	}
	for _, g := range groups {
		var msa *windows.SID
		itself := false
		for _, s := range g.Members {
			switch {
			case s.Equals(sid):
				itself = true
			case msa == nil && microsoftAccountSID(s):
				msa = s
			}
		}
		if msa == nil {
			continue
		}
		rights, err := accountRights(g.SID)
		if err != nil {
			return fmt.Errorf("%w: the rights of %s: %v", ErrNotChecked, g.SID, err)
		}
		for _, r := range rights {
			for _, refused := range PrivilegesRefused {
				if !strings.EqualFold(r, refused) {
					continue
				}
				if itself {
					return fmt.Errorf("%w: %s, through %s", ErrPrivileged, refused, displayName(g.SID))
				}
				return msaRightError{Right: refused, SID: msa.String(), Group: displayName(g.SID)}
			}
		}
	}
	return nil
}

// refuseRights refuses (ErrPrivileged) when the member sid, one of
// holders, one of implicitGroups, or a local group that holds one of
// implicitGroups holds a privilege of PrivilegesRefused in the LSA
// policy: a signed-in member is in such a group by how it signed in,
// which neither its own group list nor an S4U token shows. A local
// group like that which is Administrators is ErrAdministrator.
//
// skip, if not nil, names groups the member is known not to be in: they
// are left out.
func refuseRights(sid *windows.SID, holders []*windows.SID, skip func(*windows.SID) bool) error {
	if skip == nil {
		skip = func(*windows.SID) bool { return false }
	}
	// The groups the member is known to be in: a right through one is
	// certain, and named so before any "may be".
	own := map[string]bool{}
	for _, h := range holders {
		own[h.String()] = true
	}
	for _, s := range implicitGroups {
		g, err := windows.StringToSid(s)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrNotChecked, err)
		}
		if !skip(g) {
			holders = append(holders, g)
		}
	}
	groups, err := localGroups()
	if err != nil {
		return fmt.Errorf("%w: this computer's groups: %v", ErrNotChecked, err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotChecked, err)
	}
	via := map[string]string{}    // a local group: the sign-in group in it
	viaMSA := map[string]string{} // a local group: the Microsoft account's SID in it
	for _, g := range groups {
		for _, m := range g.Members {
			if !implicitGroup(m) || skip(m) {
				continue
			}
			if g.SID.Equals(admins) {
				return adminGroupRefusal(m, nil)
			}
			key := g.SID.String()
			if implicitGroup(g.SID) {
				continue
			}
			_, a := via[key]
			_, b := viaMSA[key]
			if !a && !b {
				holders = append(holders, g.SID)
			}
			switch {
			case microsoftAccountSID(m) && !b:
				viaMSA[key] = m.String()
			case !microsoftAccountSID(m) && !a:
				via[key] = displayName(m)
			}
		}
	}
	for _, h := range holders {
		rights, err := accountRights(h)
		if err != nil {
			return fmt.Errorf("%w: the rights of %s: %v", ErrNotChecked, h, err)
		}
		for _, r := range rights {
			for _, refused := range PrivilegesRefused {
				if strings.EqualFold(r, refused) {
					if h.Equals(sid) {
						return fmt.Errorf("%w: %s", ErrPrivileged, refused)
					}
					if microsoftAccountSID(h) && !own[h.String()] {
						return msaRightError{Right: refused, SID: h.String()}
					}
					// A group every account of a kind is in is named
					// before a Microsoft account's SID.
					if m, ok := via[h.String()]; ok && !own[h.String()] {
						return fmt.Errorf("%w: %s, through %s, which holds %s, a group a signed-in member's token holds", ErrPrivileged, refused, displayName(h), m)
					}
					if m, ok := viaMSA[h.String()]; ok && !own[h.String()] {
						return msaRightError{Right: refused, SID: m, Group: displayName(h)}
					}
					return fmt.Errorf("%w: %s, through %s", ErrPrivileged, refused, displayName(h))
				}
			}
		}
	}
	return nil
}

// checkTokenFacts checks a domain member by its own token (owner b, GC
// #27772): built by an S4U network logon (memberToken), it holds the
// groups the domain and this computer give the account for such a
// logon; what an interactive sign-in adds is checked by implicitGroups
// (refuseRights), and groups that depend on how it signed in are not in
// it. It runs in the check service (MemberCheckCode). It refuses:
//   - when the token is another account's, or holds no group
//     (ErrNotChecked);
//   - when the member, or one of its groups, is a direct member of
//     Administrators, or one of its groups is Administrators, in any
//     state, deny-only included (ErrAdministrator);
//   - when the token, the member, one of its groups or one of
//     implicitGroups holds a privilege of PrivilegesRefused
//     (ErrPrivileged);
//   - when the name no longer gives the member, or the other way round
//     (ErrNotChecked), checked again after the token was built.
//
// members is Administrators' direct members, and tgs the take-over
// groups (takeOverRefusal), read before: a member in one of those, itself
// or through a group of its token, is refused (ErrTakeOverGroup).
func checkTokenFacts(m Member, sid *windows.SID, facts tokenFacts, members []*windows.SID, tgs []takeOverGroup) error {
	if facts.User == nil || !facts.User.Equals(sid) {
		return fmt.Errorf("%w: the token built for %s is another account's (%v)", ErrNotChecked, m.Name, facts.User)
	}
	if len(facts.Groups) == 0 {
		return fmt.Errorf("%w: the token built for %s holds no group", ErrNotChecked, m.Name)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotChecked, err)
	}
	for _, a := range members {
		if a.Equals(sid) {
			return fmt.Errorf("%w: in Administrators", ErrAdministrator)
		}
	}
	holders := []*windows.SID{sid}
	for _, g := range facts.Groups {
		if g.SID == nil || !g.SID.IsValid() {
			return fmt.Errorf("%w: the token built for %s holds a group that can't be read", ErrNotChecked, m.Name)
		}
		if g.SID.Equals(admins) {
			return fmt.Errorf("%w: in Administrators, by its own token", ErrAdministrator)
		}
		for _, a := range members {
			if g.SID.Equals(a) {
				return fmt.Errorf("%w: in Administrators, through %s", ErrAdministrator, g.SID)
			}
		}
		holders = append(holders, g.SID)
	}
	// Local account: counted only if the token holds it (a domain
	// account's doesn't).
	skip := func(s *windows.SID) bool {
		if !notADomainAccounts(s, nil) {
			return false
		}
		for _, h := range holders {
			if h.Equals(s) {
				return false
			}
		}
		return true
	}
	if err := takeOverRefusal(sid, m.Name, holders[1:], holders[1:], nil, withoutMembers(tgs, skip)); err != nil {
		return err
	}
	for _, p := range facts.Privileges {
		for _, refused := range PrivilegesRefused {
			if strings.EqualFold(p, refused) {
				return fmt.Errorf("%w: %s, %w", ErrPrivileged, refused, errInOwnToken)
			}
		}
	}
	if err := refuseRights(sid, holders, skip); err != nil {
		return err
	}
	// The token was built by name: the name must still be the member's.
	return bound(sid, m.Name)
}

// entraAccount reports whether sid is an Entra ID account (S-1-12-1-...).
func entraAccount(sid *windows.SID) bool {
	return sid.IdentifierAuthority() == windows.SidIdentifierAuthority{Value: [6]byte{0, 0, 0, 0, 0, 12}} &&
		sid.SubAuthorityCount() >= 1 && sid.SubAuthority(0) == 1
}

// domainUser reports whether sid has the form of a domain's account,
// S-1-5-21-<three>-<rid>: an account of a domain other than this
// computer's.
func domainUser(sid *windows.SID) bool {
	return sid.IdentifierAuthority() == windows.SECURITY_NT_AUTHORITY && sid.SubAuthorityCount() == 5 &&
		sid.SubAuthority(0) == 21
}

// microsoftAccountAuthority is the identifier authority of a Microsoft
// account's SIDs (S-1-11-...).
var microsoftAccountAuthority = windows.SidIdentifierAuthority{Value: [6]byte{0, 0, 0, 0, 0, 11}}

// implicitGroup reports whether s is one of implicitGroups, or any SID of
// a Microsoft account (S-1-11-...), which a sign-in with one adds.
func implicitGroup(s *windows.SID) bool {
	if s.IdentifierAuthority() == microsoftAccountAuthority {
		return true
	}
	for _, g := range implicitGroups {
		if s.String() == g {
			return true
		}
	}
	return false
}

// bound checks that sid still names the account name names, and name
// still gives sid (ErrNotChecked otherwise): the account was not renamed
// or replaced.
func bound(sid *windows.SID, name string) error {
	now, err := accountName(sid)
	if err != nil {
		return fmt.Errorf("%w: the account's name: %v", ErrNotChecked, err)
	}
	if !strings.EqualFold(now, name) {
		return fmt.Errorf("%w: the account %s is now named %s", ErrNotChecked, name, now)
	}
	back, err := accountSID(now)
	if err != nil {
		return fmt.Errorf("%w: the account's SID: %v", ErrNotChecked, err)
	}
	if !back.Equals(sid) {
		return fmt.Errorf("%w: %s now names another account", ErrNotChecked, now)
	}
	return nil
}

// domainAccount is the SID of an account domain's account rid.
func domainAccount(domain *windows.SID, rid uint32) (*windows.SID, error) {
	return windows.StringToSid(fmt.Sprintf("%s-%d", domain, rid))
}

// serviceAccount reports whether s is a service's account: SYSTEM (18),
// LOCAL SERVICE (19), NETWORK SERVICE (20), or a per-service SID (NT
// SERVICE 80, IIS APPPOOL 82, virtual machines 83, user-mode drivers 84,
// Window Manager 90, font drivers 96).
func serviceAccount(s *windows.SID) bool {
	if s.IdentifierAuthority() != windows.SECURITY_NT_AUTHORITY || s.SubAuthorityCount() < 1 {
		return false
	}
	switch s.SubAuthority(0) {
	case 18, 19, 20, 80, 82, 83, 84, 90, 96:
		return true
	}
	return false
}

// wellKnownGroup reports whether a member of Administrators is a group
// that is not an account of a domain or of Entra ID: a world, local or NT
// authority SID other than S-1-5-21-... (Everyone, INTERACTIVE,
// Authenticated Users, Local account, a BUILTIN group, a service), or any
// other authority. Such a group can take in the member without its group
// list showing it.
func wellKnownGroup(s *windows.SID) bool {
	switch s.IdentifierAuthority() {
	case windows.SECURITY_NT_AUTHORITY:
		return !(s.SubAuthorityCount() >= 1 && s.SubAuthority(0) == 21)
	case windows.SidIdentifierAuthority{Value: [6]byte{0, 0, 0, 0, 0, 12}}: // Entra ID
		return false
	default:
		return true
	}
}

// builtinAdministrator reports whether sid is an account domain's RID 500
// (S-1-5-21-<three>-500): the computer's built-in Administrator, or a
// domain's. It keeps its rights whatever its groups say.
func builtinAdministrator(sid *windows.SID) bool {
	n := sid.SubAuthorityCount()
	return sid.IdentifierAuthority() == windows.SECURITY_NT_AUTHORITY && n == 5 &&
		sid.SubAuthority(0) == 21 && sid.SubAuthority(uint32(n-1)) == 500
}

// takeOverList is the local groups whose members can take over this
// computer without being administrators or holding a privilege of
// PrivilegesRefused: Hyper-V Administrators (by its SID) and docker-users
// (by name, and only as a group of this computer's own accounts, so that
// a domain's group of that name doesn't count). A member in one is
// refused as one in Administrators is (ErrTakeOverGroup). (chosen; not in
// the spec)
// label is its name when Windows' can't be read.
var takeOverList = []struct{ sid, name, label string }{
	{sid: "S-1-5-32-578", label: "Hyper-V Administrators"},
	{name: "docker-users", label: "docker-users"},
}

// takeOverGroup is a take-over group present on this computer: its place
// in takeOverList (from 1), its SID and name as Windows gives them, and
// its direct members.
type takeOverGroup struct {
	Index   int
	SID     *windows.SID
	Name    string
	Members []*windows.SID
	// Absent: found by its SID, but not on this Windows.
	Absent bool
}

// takeOverGroups reads the take-over groups present here; a test seam.
var takeOverGroups = readTakeOverGroups

// sidName is a SID's name, without its domain; a test seam.
var sidName = func(s *windows.SID) (string, error) {
	n, _, _, err := s.LookupAccount("")
	return n, err
}

// localGroupMembers is groupMembers; a test seam.
var localGroupMembers = groupMembers

// noSuchLocalGroup reports whether err says a local group is not there:
// ERROR_NO_SUCH_ALIAS or NERR_GroupNotFound.
func noSuchLocalGroup(err error) bool {
	return errors.Is(err, windows.Errno(1376)) || errors.Is(err, windows.Errno(2220))
}

// readTakeOverGroups reads each group of takeOverList that is on this
// computer, and its direct members. Hyper-V Administrators is found by
// its SID, and always kept: where Windows has no such group (Windows
// Home) it has no members, but a token or a group list holding its SID
// still refuses. docker-users is looked up only among this
// computer's own groups, by its qualified name, so no domain is asked;
// once found there, it counts: a failure to read it after that is an
// error, not an absent group. A group that isn't there is left out.
func readTakeOverGroups() ([]takeOverGroup, error) {
	local, err := localAccountDomain()
	if err != nil {
		return nil, fmt.Errorf("this computer's accounts: %w", err)
	}
	var out []takeOverGroup
	for i, g := range takeOverList {
		var sid *windows.SID
		if g.sid != "" {
			sid, err = windows.StringToSid(g.sid)
			if err != nil {
				return nil, err
			}
		} else {
			_, account, err := localDomainNames()
			if err != nil {
				return nil, fmt.Errorf("this computer's name for its accounts: %w", err)
			}
			s, typ, err := lookupName(account + `\` + g.name)
			switch {
			case errors.Is(err, windows.ERROR_NONE_MAPPED):
				continue
			case err != nil:
				return nil, fmt.Errorf("the group %s: %w", g.name, err)
			case typ != windows.SidTypeAlias || !inDomain(s, local):
				// Not a group of this computer's own: left out.
				continue
			}
			sid = s
		}
		// One found by its SID is kept even where Windows has no such
		// group: a token or a group list holding the SID still refuses;
		// only its members are not read.
		name, err := sidName(sid)
		switch {
		case g.sid != "" && errors.Is(err, windows.ERROR_NONE_MAPPED):
			out = append(out, takeOverGroup{Index: i + 1, SID: sid, Name: g.label, Absent: true})
			continue
		case err != nil:
			return nil, fmt.Errorf("naming the group %s (%s): %w", g.label, sid, err)
		}
		members, err := localGroupMembers(name)
		switch {
		case g.sid != "" && noSuchLocalGroup(err):
			out = append(out, takeOverGroup{Index: i + 1, SID: sid, Name: name, Absent: true})
			continue
		case err != nil:
			return nil, err
		}
		out = append(out, takeOverGroup{Index: i + 1, SID: sid, Name: name, Members: members})
	}
	return out, nil
}

// displayName is s's name for a text: DOMAIN\name, or the name alone for
// one with no domain (Everyone), or the SID if it has no name.
func displayName(s *windows.SID) string {
	if s.IdentifierAuthority() == microsoftAccountAuthority {
		return s.String() // its name is the account's email address
	}
	n, err := accountName(s)
	if err != nil || n == `\` {
		return s.String()
	}
	return strings.TrimPrefix(n, `\`)
}

// takeOverRefusal refuses (takeOverError) when a take-over group of tgs
// holds the member sid itself, one of holders (its own groups), a group
// a signed-in account's token holds by how it signed in, a well-known
// group, or the computer's group of every account; or when in (the
// groups the member is known to be in) holds the take-over group itself.
// name is the member's name, for the text.
func takeOverRefusal(sid *windows.SID, name string, holders, in []*windows.SID, everyAccount *windows.SID, tgs []takeOverGroup) error {
	for _, g := range tgs {
		refuse := func(how int, detail, what string) error {
			return takeOverError{Group: g.Name, Detail: detail, What: what, index: g.Index, how: how}
		}
		for _, s := range g.Members {
			if s.Equals(sid) {
				return refuse(takeOverDirectly, "directly", name)
			}
		}
		for _, s := range g.Members {
			if how, why := takeOverClass(s, everyAccount); how != 0 && !microsoftAccountSID(s) {
				return takeOverThrough(g, how, s, why)
			}
		}
		for _, s := range g.Members {
			for _, h := range holders {
				if s.Equals(h) {
					n := displayName(s)
					return refuse(takeOverThroughOwn, "through "+n, n)
				}
			}
		}
		for _, s := range in {
			if s.Equals(g.SID) {
				return refuse(takeOverThroughOwn, "through one of its groups", "")
			}
		}
	}
	// A Microsoft account's SID, which may not be the member's, comes
	// after all that is certain, in every group.
	for _, g := range tgs {
		for _, s := range g.Members {
			if how, why := takeOverClass(s, everyAccount); how != 0 && microsoftAccountSID(s) {
				return takeOverThrough(g, how, s, why)
			}
		}
	}
	return nil
}

// takeOverThrough is the refusal for take-over group g holding s, a
// group of class how (takeOverClass) with the words why; a Microsoft
// account's SID is named as one that may be the member's own.
func takeOverThrough(g takeOverGroup, how int, s *windows.SID, why string) takeOverError {
	n := displayName(s)
	e := takeOverError{Group: g.Name, Detail: "through " + n + ", " + why, What: n, index: g.Index, how: how}
	if s.IdentifierAuthority() == microsoftAccountAuthority {
		e.Detail, e.MSA = "through "+n, true
	}
	return e
}

// takeOverClass is how a member s of a take-over group takes in every
// account, or every one that signs in a certain way, and the words for
// it; 0 for a member that does neither (an account, a domain's group, a
// service's own account).
func takeOverClass(s *windows.SID, everyAccount *windows.SID) (int, string) {
	switch str := s.String(); {
	case str == "S-1-5-80-0":
		// ALL SERVICES: a group, not a service's account.
		return takeOverThroughSign, "which every service runs in"
	case serviceAccount(s):
		// A service's account is not one the member signs in with;
		// Administrators' own check refuses one there.
		return 0, ""
	case str == "S-1-1-0", str == "S-1-5-11", everyAccount != nil && s.Equals(everyAccount):
		return takeOverThroughAll, "which every account is in"
	case str == "S-1-5-3":
		return takeOverThroughSign, "which an account's scheduled tasks run in"
	case str == "S-1-5-6":
		return takeOverThroughSign, "which an account's services run in"
	case str == "S-1-5-113":
		return takeOverThroughSign, "which every local account is in"
	case str == "S-1-5-114":
		return takeOverThroughSign, "which this computer's own administrators are in"
	case s.IdentifierAuthority() == microsoftAccountAuthority:
		return takeOverThroughSign, "a Microsoft account"
	case str == "S-1-2-0", str == "S-1-5-4":
		// LOCAL, INTERACTIVE.
		return takeOverThroughSign, "which an account signed in at this computer is in"
	case str == "S-1-5-32-545":
		// Users.
		return takeOverThroughAll, "which any account may be in"
	case implicitGroup(s):
		return takeOverThroughSign, "which an account is in after some kinds of sign-in"
	case wellKnownGroup(s):
		return takeOverThroughAll, "which any account may be in"
	}
	return 0, ""
}

// notADomainAccounts reports whether s is a group no domain account is
// in: Local account (S-1-5-113), or this computer's group of every
// account (everyAccount, if not nil).
func notADomainAccounts(s, everyAccount *windows.SID) bool {
	return s.String() == "S-1-5-113" || everyAccount != nil && s.Equals(everyAccount)
}

// withoutMembers is tgs with the members skip names left out.
func withoutMembers(tgs []takeOverGroup, skip func(*windows.SID) bool) []takeOverGroup {
	out := make([]takeOverGroup, len(tgs))
	for i, g := range tgs {
		out[i] = g
		out[i].Members = nil
		for _, s := range g.Members {
			if !skip(s) {
				out[i].Members = append(out[i].Members, s)
			}
		}
	}
	return out
}

// adminGroupRefusal is the refusal for Administrators holding s, a group
// of takeOverClass's kinds.
func adminGroupRefusal(s, everyAccount *windows.SID) error {
	if s.IdentifierAuthority() == microsoftAccountAuthority {
		return adminGroupError{Group: s.String(), MSA: true}
	}
	_, why := takeOverClass(s, everyAccount)
	if why == "" {
		why = "which any account may be in"
	}
	return adminGroupError{Group: displayName(s), Why: why}
}

// localGroup is a local group and its direct members.
type localGroup struct {
	SID     *windows.SID
	Members []*windows.SID
}

// lookupName gives a name's SID and its type; a test seam.
var lookupName = func(name string) (*windows.SID, uint32, error) {
	sid, _, typ, err := windows.LookupSID("", name)
	return sid, typ, err
}

// localGroupSID looks up the name of one of this computer's local groups
// and checks that the SID it gives is one: a local group (an alias) of
// the built-in groups or of this computer's accounts, local. Anything
// else, a domain's group or account of the same name, is an error.
func localGroupSID(name string, local *windows.SID) (*windows.SID, error) {
	builtin, account, err := localDomainNames()
	if err != nil {
		return nil, fmt.Errorf("the group %s: this computer's names for its groups: %w", name, err)
	}
	// Qualified, so that Windows looks only here and asks no domain.
	var sid *windows.SID
	var typ uint32
	for _, d := range []string{builtin, account} {
		if sid, typ, err = lookupName(d + `\` + name); !errors.Is(err, windows.ERROR_NONE_MAPPED) {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the group %s: %w", name, err)
	}
	if typ != windows.SidTypeAlias {
		return nil, fmt.Errorf("the group %s is looked up as %s, of type %d, not a local group", name, sid, typ)
	}
	if !inDomain(sid, builtinDomain32()) && !inDomain(sid, local) {
		return nil, fmt.Errorf("the group %s is looked up as %s, neither a built-in group nor one of this computer's", name, sid)
	}
	return sid, nil
}

// localDomainNames is the names, as this Windows gives them (they are
// translated), of the built-in groups' domain (BUILTIN) and of this
// computer's accounts; a test seam.
var localDomainNames = func() (builtin, account string, err error) {
	if builtin, err = sidName(builtinDomain32()); err != nil {
		return "", "", fmt.Errorf("naming %s: %w", builtinDomain32(), err)
	}
	local, err := localAccountDomain()
	if err != nil {
		return "", "", err
	}
	if account, err = sidName(local); err != nil {
		return "", "", fmt.Errorf("naming %s: %w", local, err)
	}
	return builtin, account, nil
}

// builtinDomain32 is S-1-5-32, the built-in groups' domain.
func builtinDomain32() *windows.SID {
	s, _ := windows.StringToSid("S-1-5-32")
	return s
}

// readLocalGroups reads this computer's local groups (NetLocalGroupEnum,
// level 0) and each one's direct members; any group that can't be read
// is an error. A group's name is looked up as one of the built-in groups,
// then of this computer's own, never a domain's, and the SID it gives is
// checked to be a local group (localGroupSID).
func readLocalGroups() ([]localGroup, error) {
	local, err := localAccountDomain()
	if err != nil {
		return nil, fmt.Errorf("this computer's accounts: %w", err)
	}
	var buf *byte // LOCALGROUP_INFO_0: one name each
	var read, total uint32
	var resume uintptr
	r, _, _ := procNetLocalGroupEnum.Call(0, 0, uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF,
		uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if buf != nil {
		defer procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	}
	if uint32(r) != nerrSuccess {
		return nil, fmt.Errorf("NetLocalGroupEnum: %w", windows.Errno(r))
	}
	if read != total {
		return nil, fmt.Errorf("NetLocalGroupEnum: %d of %d read", read, total)
	}
	if read == 0 {
		return nil, nil
	}
	var out []localGroup
	for _, n := range unsafe.Slice((**uint16)(unsafe.Pointer(buf)), read) {
		name := windows.UTF16PtrToString(n)
		sid, err := localGroupSID(name, local)
		if err != nil {
			return nil, err
		}
		members, err := groupMembers(name)
		if err != nil {
			return nil, err
		}
		out = append(out, localGroup{SID: sid, Members: members})
	}
	return out, nil
}
