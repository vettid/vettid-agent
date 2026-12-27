//go:build windows

package install

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func mustSID(t *testing.T, s string) *windows.SID {
	t.Helper()
	sid, err := windows.StringToSid(s)
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

// fake is the computer the seams describe: by default User Account Control
// in force and std a standard local account with no refused privilege.
type fake struct {
	lua       uint64
	luaType   uint32
	luaErr    error
	elevation uint32
	elevErr   error
	domain    string
	domainErr error
	names     map[string]string // SID -> name
	sids      map[string]string // name -> SID
	admins    []string
	adminsErr error
	groups    []string
	groupsErr error
	rights    map[string][]string
	rightsErr error
	asked     []string // SIDs whose rights were read
	dcErr     error
	onGroups  func()              // called when the groups are read
	local     map[string][]string // local group SID -> its members
	localErr  error
	takeover  []fakeTakeOver // the take-over groups present
	toErr     error
	// linked: the member is linked to a Microsoft account; onLinked, if
	// not nil, runs when that is asked.
	linked     bool
	linkedErr  error
	onLinked   func()
	holdersErr error
}

// fakeTakeOver is a take-over group present on the fake computer.
type fakeTakeOver struct {
	index     int
	sid, name string
	members   []string
}

// hyperV and docker are the two take-over groups, as Windows gives them.
var (
	hyperV = fakeTakeOver{index: 1, sid: "S-1-5-32-578", name: "Hyper-V Administrators"}
	docker = fakeTakeOver{index: 2, sid: "S-1-5-21-1-2-3-1009", name: "docker-users"}
)

// tgsOf is f's take-over groups as takeOverGroups gives them.
func tgsOf(t *testing.T, f *fake) []takeOverGroup {
	t.Helper()
	var out []takeOverGroup
	for _, g := range f.takeover {
		tg := takeOverGroup{Index: g.index, SID: mustSID(t, g.sid), Name: g.name}
		for _, m := range g.members {
			tg.Members = append(tg.Members, mustSID(t, m))
		}
		out = append(out, tg)
	}
	return out
}

var std = Member{Name: `PC\agent`, SID: "S-1-5-21-1-2-3-1001"}

// dom is a domain account.
var dom = Member{Name: `DOM\bob`, SID: "S-1-5-21-7-8-9-1105"}

func install(t *testing.T) *fake {
	t.Helper()
	f := &fake{
		lua: 1, luaType: registry.DWORD, elevation: tokenElevationTypeFull,
		domain: "S-1-5-21-1-2-3",
		names:  map[string]string{std.SID: std.Name, dom.SID: dom.Name},
		sids:   map[string]string{std.Name: std.SID, dom.Name: dom.SID},
		admins: []string{"S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-1000"},
		groups: []string{"S-1-5-32-545"},
		rights: map[string][]string{"S-1-1-0": {"SeChangeNotifyPrivilege", "SeNetworkLogonRight"}, "S-1-5-32-545": {"SeInteractiveLogonRight"}},
		// As Windows makes it: Users holds INTERACTIVE and Authenticated
		// Users.
		local: map[string][]string{"S-1-5-32-545": {"S-1-5-4", "S-1-5-11"}, "S-1-5-32-551": nil},
	}
	oldLUA, oldElev, oldDomain, oldName, oldSID := readEnableLUA, elevationType, localAccountDomain, accountName, accountSID
	oldAdmins, oldGroups, oldRights, oldDC, oldLocal := administratorsMembers, memberGroups, accountRights, refuseDomainController, localGroups
	oldTO, oldLDN := takeOverGroups, localDomainNames
	oldHolders, oldLinked := rightHolders, microsoftLinked
	t.Cleanup(func() {
		rightHolders, microsoftLinked = oldHolders, oldLinked
		localDomainNames = oldLDN
		readEnableLUA, elevationType, localAccountDomain, accountName, accountSID = oldLUA, oldElev, oldDomain, oldName, oldSID
		administratorsMembers, memberGroups, accountRights, refuseDomainController, localGroups = oldAdmins, oldGroups, oldRights, oldDC, oldLocal
		takeOverGroups = oldTO
	})
	localDomainNames = func() (string, string, error) { return "BUILTIN", "PC", nil }
	microsoftLinked = func(string) (bool, error) {
		if f.onLinked != nil {
			f.onLinked()
		}
		// With an error, the flag is no answer, whatever it holds.
		return f.linked, f.linkedErr
	}
	rightHolders = func(right string) ([]*windows.SID, error) {
		var out []*windows.SID
		for h, rs := range f.rights {
			for _, r := range rs {
				if r == right {
					out = append(out, mustSID(t, h))
				}
			}
		}
		return out, f.holdersErr
	}
	takeOverGroups = func() ([]takeOverGroup, error) {
		if f.toErr != nil {
			return nil, f.toErr
		}
		return tgsOf(t, f), nil
	}
	localGroups = func() ([]localGroup, error) {
		var out []localGroup
		for g, ms := range f.local {
			lg := localGroup{SID: mustSID(t, g)}
			for _, m := range ms {
				lg.Members = append(lg.Members, mustSID(t, m))
			}
			out = append(out, lg)
		}
		return out, f.localErr
	}
	refuseDomainController = func() error { return f.dcErr }
	readEnableLUA = func() (uint64, uint32, error) { return f.lua, f.luaType, f.luaErr }
	elevationType = func() (uint32, error) { return f.elevation, f.elevErr }
	localAccountDomain = func() (*windows.SID, error) {
		if f.domainErr != nil {
			return nil, f.domainErr
		}
		return mustSID(t, f.domain), nil
	}
	accountName = func(s *windows.SID) (string, error) {
		n, ok := f.names[s.String()]
		if !ok {
			return "", windows.ERROR_NONE_MAPPED
		}
		return n, nil
	}
	accountSID = func(n string) (*windows.SID, error) {
		s, ok := f.sids[n]
		if !ok {
			return nil, windows.ERROR_NONE_MAPPED
		}
		return mustSID(t, s), nil
	}
	administratorsMembers = func() ([]*windows.SID, error) {
		var out []*windows.SID
		for _, s := range f.admins {
			out = append(out, mustSID(t, s))
		}
		return out, f.adminsErr
	}
	memberGroups = func(n string) ([]*windows.SID, error) {
		if f.onGroups != nil {
			f.onGroups()
		}
		var out []*windows.SID
		for _, s := range f.groups {
			out = append(out, mustSID(t, s))
		}
		return out, f.groupsErr
	}
	accountRights = func(s *windows.SID) ([]string, error) {
		f.asked = append(f.asked, s.String())
		return f.rights[s.String()], f.rightsErr
	}
	return f
}

// User Account Control is in force only for the DWORD 1 and a full
// elevated token; 0 is UAC off; anything else can't be taken as on.
func TestCheckUAC(t *testing.T) {
	for _, c := range []struct {
		name      string
		edit      func(*fake)
		want      error
		inMessage string
	}{
		{"in force", func(*fake) {}, nil, ""},
		{"EnableLUA 0", func(f *fake) { f.lua = 0 }, ErrUACOff, ""},
		{"EnableLUA missing", func(f *fake) { f.luaErr = registry.ErrNotExist }, ErrNotChecked, "EnableLUA"},
		{"EnableLUA a QWORD 1", func(f *fake) { f.luaType = registry.QWORD }, ErrNotChecked, "not a DWORD"},
		{"EnableLUA a string", func(f *fake) { f.luaType = registry.SZ }, ErrNotChecked, "not a DWORD"},
		{"EnableLUA 2", func(f *fake) { f.lua = 2 }, ErrNotChecked, "neither 0 nor 1"},
		{"EnableLUA 0x100000001", func(f *fake) { f.lua = 1<<32 + 1 }, ErrNotChecked, "neither 0 nor 1"},
		{"default token (UAC off, not yet restarted)", func(f *fake) { f.elevation = 1 }, ErrNotElevated, ""},
		{"limited token (not run as administrator)", func(f *fake) { f.elevation = 3 }, ErrNotElevated, ""},
		{"elevation unreadable", func(f *fake) { f.elevErr = windows.ERROR_ACCESS_DENIED }, ErrNotChecked, "elevation"},
	} {
		f := install(t)
		c.edit(f)
		err := checkUAC()
		if c.want == nil && err != nil || c.want != nil && (!errors.Is(err, c.want) || !strings.Contains(err.Error(), c.inMessage)) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		// CheckMember refuses on it before the account is read.
		if c.want != nil {
			administratorsMembers = func() ([]*windows.SID, error) { t.Errorf("%s: account read", c.name); return nil, nil }
			if err := CheckMember(std); !errors.Is(err, c.want) {
				t.Errorf("%s: CheckMember %v", c.name, err)
			}
		}
	}
}

// A standard local account passes; each refusal is its own error; a check
// that can't be made refuses.
func TestCheckAccount(t *testing.T) {
	for _, c := range []struct {
		name      string
		m         Member
		edit      func(*fake)
		want      error
		inMessage string
	}{
		{"standard", std, func(*fake) {}, nil, ""},
		{"others in Administrators: local, domain, Entra ID", std, func(f *fake) {
			f.admins = append(f.admins, "S-1-5-21-1-2-3-1002", "S-1-5-21-9-9-9-512", "S-1-12-1-1-2-3-4")
		}, nil, ""},
		{"a bad SID", Member{Name: std.Name, SID: "x"}, func(*fake) {}, ErrNotChecked, "SID"},
		{"RID 500", Member{Name: `PC\Admin`, SID: "S-1-5-21-1-2-3-500"}, func(f *fake) { f.domainErr = errors.New("domain read") }, ErrAdministrator, "built-in"},
		{"a domain's RID 500", Member{Name: `DOM\Administrator`, SID: "S-1-5-21-7-8-9-500"}, func(*fake) {}, ErrAdministrator, "built-in"},
		// A domain account passes the checks made here without its groups
		// read by name: its own token is checked by CheckMemberToken.
		{"a domain account", dom, func(f *fake) { f.groupsErr = errors.New("groups read") }, nil, ""},
		{"a domain account directly in Administrators", dom, func(f *fake) { f.admins = append(f.admins, dom.SID) }, ErrAdministrator, "in Administrators"},
		{"a domain account renamed", dom, func(f *fake) { f.names[dom.SID] = `DOM\other`; f.sids[`DOM\other`] = dom.SID }, ErrNotChecked, "now named"},
		{"a domain account, Administrators unreadable", dom, func(f *fake) { f.adminsErr = errors.New("NetLocalGroupGetMembers: 5") }, ErrNotChecked, "members of Administrators"},
		{"an Entra ID account", Member{Name: `AzureAD\bob`, SID: "S-1-12-1-1-2-3-4"}, func(*fake) {}, ErrEntraID, ""},
		{"neither local nor a domain's", Member{Name: `X\bob`, SID: "S-1-5-21-7-8-1001"}, func(*fake) {}, ErrNotChecked, "neither"},
		{"INTERACTIVE in Administrators", std, func(f *fake) { f.admins = append(f.admins, "S-1-5-4") }, ErrAdministrator, "which an account signed in at this computer is in"},
		{"CONSOLE LOGON in Administrators, for a domain account", dom, func(f *fake) { f.admins = append(f.admins, "S-1-2-1") }, ErrAdministrator, "which an account is in after some kinds of sign-in"},
		{"domain unreadable", std, func(f *fake) { f.domainErr = windows.ERROR_ACCESS_DENIED }, ErrNotChecked, "this computer's accounts"},
		{"SID unnamed", std, func(f *fake) { delete(f.names, std.SID) }, ErrNotChecked, "name"},
		{"renamed", std, func(f *fake) { f.names[std.SID] = `PC\other`; f.sids[`PC\other`] = std.SID }, ErrNotChecked, "now named"},
		{"name now another account's", std, func(f *fake) { f.sids[std.Name] = "S-1-5-21-1-2-3-1005" }, ErrNotChecked, "another account"},
		{"name case differs", Member{Name: `pc\AGENT`, SID: std.SID}, func(*fake) {}, nil, ""},
		{"directly in Administrators", std, func(f *fake) { f.admins = append(f.admins, std.SID) }, ErrAdministrator, "in Administrators"},
		{"Administrators members unreadable", std, func(f *fake) { f.adminsErr = errors.New("NetLocalGroupGetMembers: 5") }, ErrNotChecked, "members of Administrators"},
		{"in Administrators through a group", std, func(f *fake) { f.groups = append(f.groups, "S-1-5-32-544") }, ErrAdministrator, "in Administrators"},
		{"groups unreadable", std, func(f *fake) { f.groupsErr = errors.New("NetUserGetLocalGroups: 2221") }, ErrNotChecked, "groups"},
		{"holds SeDebugPrivilege", std, func(f *fake) { f.rights[std.SID] = []string{"SeDebugPrivilege"} }, ErrPrivileged, "SeDebugPrivilege"},
		{"Backup Operators' SeBackupPrivilege", std, func(f *fake) {
			f.groups = append(f.groups, "S-1-5-32-551")
			f.rights["S-1-5-32-551"] = []string{"SeBackupPrivilege", "SeRestorePrivilege"}
		}, ErrPrivileged, "SeBackupPrivilege, through S-1-5-32-551"},
		{"Everyone given SeImpersonatePrivilege", std, func(f *fake) { f.rights["S-1-1-0"] = []string{"seimpersonateprivilege"} }, ErrPrivileged, "through S-1-1-0"},
		{"Local account given SeTcbPrivilege", std, func(f *fake) { f.rights["S-1-5-113"] = []string{"SeTcbPrivilege"} }, ErrPrivileged, "SeTcbPrivilege"},
		{"rights unreadable", std, func(f *fake) { f.rightsErr = errors.New("NTSTATUS 0xc0000022") }, ErrNotChecked, "rights"},
		{"a domain controller", std, func(f *fake) { f.dcErr = errors.New("this computer is a domain controller") }, ErrDomainController, ""},
		{"renamed while the groups were read", std, func(f *fake) {
			f.onGroups = func() { f.names[std.SID] = `PC\other`; f.sids[`PC\other`] = std.SID }
		}, ErrNotChecked, "now named"},
		{"name given to another account while the groups were read", std, func(f *fake) {
			f.onGroups = func() { f.sids[std.Name] = "S-1-5-21-1-2-3-1005" }
		}, ErrNotChecked, "another account"},
		{"every account's group given SeDebugPrivilege", std, func(f *fake) { f.rights["S-1-5-21-1-2-3-513"] = []string{"SeDebugPrivilege"} }, ErrPrivileged, "through S-1-5-21-1-2-3-513"},
		{"NTLM Authentication given SeTcbPrivilege", std, func(f *fake) { f.rights["S-1-5-64-10"] = []string{"SeTcbPrivilege"} }, ErrPrivileged, "through S-1-5-64-10"},
		{"INTERACTIVE in Backup Operators", std, func(f *fake) {
			f.local["S-1-5-32-551"] = []string{"S-1-5-4"}
			f.rights["S-1-5-32-551"] = []string{"SeBackupPrivilege"}
		}, ErrPrivileged, "through S-1-5-32-551, which holds S-1-5-4"},
		{"key trust in a local group given SeDebugPrivilege", std, func(f *fake) {
			f.local["S-1-5-21-1-2-3-1010"] = []string{"S-1-5-32-546", "S-1-18-4"}
			f.rights["S-1-5-21-1-2-3-1010"] = []string{"SeDebugPrivilege"}
		}, ErrPrivileged, "which holds S-1-18-4"},
		{"a sign-in group in a local group with no refused right", std, func(f *fake) {
			f.local["S-1-5-32-555"] = []string{"S-1-5-4"}
			f.rights["S-1-5-32-555"] = []string{"SeRemoteInteractiveLogonRight"}
		}, nil, ""},
		{"a local group with a refused right but no sign-in group", std, func(f *fake) {
			f.local["S-1-5-32-551"] = []string{"S-1-5-21-1-2-3-1002"}
			f.rights["S-1-5-32-551"] = []string{"SeBackupPrivilege"}
		}, nil, ""},
		{"Administrators holding a sign-in group, read as a local group", std, func(f *fake) {
			f.local["S-1-5-32-544"] = []string{"S-1-18-1"}
		}, ErrAdministrator, "which an account is in after some kinds of sign-in"},
		{"local groups unreadable", std, func(f *fake) { f.localErr = errors.New("NetLocalGroupEnum: 5") }, ErrNotChecked, "this computer's groups"},
		{"SYSTEM in Administrators", std, func(f *fake) { f.admins = append(f.admins, "S-1-5-18"); f.names["S-1-5-18"] = `NT AUTHORITY\SYSTEM` }, ErrServiceInAdministrators, `NT AUTHORITY\SYSTEM, S-1-5-18`}} {
		f := install(t)
		c.edit(f)
		err := checkAccount(c.m)
		if c.want == nil && err != nil || c.want != nil && (!errors.Is(err, c.want) || !strings.Contains(err.Error(), c.inMessage)) {
			t.Errorf("%s: %v, want %v (%q)", c.name, err, c.want, c.inMessage)
		}
	}
	// Each privilege refused, and the rights of the member, its groups and
	// every implicit group read.
	for _, p := range PrivilegesRefused {
		f := install(t)
		f.rights[std.SID] = []string{"SeShutdownPrivilege", p}
		if err := checkAccount(std); !errors.Is(err, ErrPrivileged) {
			t.Errorf("%s: %v", p, err)
		}
	}
	f := install(t)
	if err := checkAccount(std); err != nil {
		t.Fatal(err)
	}
	for _, s := range append([]string{std.SID, "S-1-5-32-545", "S-1-5-21-1-2-3-513"}, implicitGroups...) {
		found := false
		for _, a := range f.asked {
			found = found || a == s
		}
		if !found {
			t.Errorf("the rights of %s not read (read: %q)", s, f.asked)
		}
	}
}

// A built-in or well-known group in Administrators makes every account in
// it an administrator: refused, whichever it is.
func TestAdministratorsWellKnownMember(t *testing.T) {
	for _, s := range []string{"S-1-1-0", "S-1-2-0", "S-1-5-4", "S-1-5-11", "S-1-5-113", "S-1-5-114", "S-1-5-32-545", "S-1-5-32-551", "S-1-16-12288", "S-1-5-21-1-2-3-513"} {
		f := install(t)
		f.admins = append(f.admins, s)
		if err := checkAccount(std); !errors.Is(err, ErrAdministrator) || !strings.Contains(err.Error(), s) {
			t.Errorf("%s in Administrators: %v", s, err)
		}
	}
}

func TestInDomain(t *testing.T) {
	d := mustSID(t, "S-1-5-21-1-2-3")
	for s, want := range map[string]bool{
		"S-1-5-21-1-2-3-1001":   true,
		"S-1-5-21-1-2-3-500":    true,
		"S-1-5-21-1-2-3":        false, // the domain itself
		"S-1-5-21-1-2-3-1001-7": false,
		"S-1-5-21-1-2-4-1001":   false,
		"S-1-5-21-9-2-3-1001":   false,
		"S-1-12-21-1-2-3-1001":  false, // another authority
		"S-1-5-22-1-2-3-1001":   false,
		"S-1-5-32-545":          false,
	} {
		if got := inDomain(mustSID(t, s), d); got != want {
			t.Errorf("%s: %v, want %v", s, got, want)
		}
	}
}

// RID 500 of an account domain only: not another RID, not a SID of
// another shape.
func TestBuiltinAdministrator(t *testing.T) {
	for s, want := range map[string]bool{
		"S-1-5-21-1-2-3-500":       true,
		"S-1-5-21-111-222-333-500": true,
		"S-1-5-21-1-2-3-501":       false,
		"S-1-5-21-1-2-3-1001":      false,
		"S-1-5-21-1-2-500":         false, // too few sub-authorities
		"S-1-5-21-1-2-3-4-500":     false, // too many
		"S-1-5-32-544":             false,
		"S-1-5-22-1-2-3-500":       false, // not an account domain
		"S-1-12-1-1-2-3-500":       false, // another authority's shape
	} {
		if got := builtinAdministrator(mustSID(t, s)); got != want {
			t.Errorf("%s: %v, want %v", s, got, want)
		}
	}
}

// The account running the test resolves to itself; a group, a well-known
// account and a name with no account are refused as not users.
func TestResolveMember(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	acct, domain, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		t.Fatal(err)
	}
	for _, given := range []string{acct, domain + `\` + acct} {
		m, err := ResolveMember(given)
		if err != nil || m.SID != u.User.Sid.String() || !strings.EqualFold(m.Name, domain+`\`+acct) {
			t.Errorf("%q: %+v, %v", given, m, err)
		}
	}
	for _, bad := range []string{"", "Administrators", "SYSTEM", "Everyone", "vettid-no-such-account-7f3a"} {
		if m, err := ResolveMember(bad); !errors.Is(err, ErrNotUser) {
			t.Errorf("%q: %+v, %v; want ErrNotUser", bad, m, err)
		}
	}
}

// The real reads work on this computer: the LSA account domain is the one
// the computer's name gives, Administrators' members are read, and the
// account check agrees with this process's token about it.
func TestCheckAccountReal(t *testing.T) {
	d, err := lsaAccountDomain()
	if err != nil {
		t.Fatal(err)
	}
	cn, err := windows.ComputerName()
	if err != nil {
		t.Fatal(err)
	}
	if byName, _, typ, err := windows.LookupSID("", cn); err != nil || typ != windows.SidTypeDomain || !byName.Equals(d) {
		t.Errorf("the account domain %s; by the computer's name %v (type %d): %v", d, byName, typ, err)
	}
	members, err := localAdministrators()
	if err != nil || len(members) == 0 {
		t.Fatalf("Administrators' members: %d, %v", len(members), err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	acct, domain, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		t.Fatal(err)
	}
	m, err := ResolveMember(domain + `\` + acct)
	if err != nil {
		t.Fatal(err)
	}
	// Whether the account is an administrator, from the token: the
	// Administrators SID among its groups (deny-only when not elevated).
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	groups, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		t.Fatal(err)
	}
	admin := strings.HasSuffix(m.SID, "-500")
	for _, g := range groups.AllGroups() {
		admin = admin || g.Sid.Equals(admins)
	}
	err = checkAccount(m)
	switch {
	case !inDomain(u.User.Sid, d):
		// Checked further by its own token (CheckMemberToken), or refused.
		if err != nil && !errors.Is(err, ErrEntraID) && !errors.Is(err, ErrAdministrator) && !errors.Is(err, ErrPrivileged) {
			t.Errorf("%s is not a local account: %v", m.Name, err)
		}
	case admin:
		if !errors.Is(err, ErrAdministrator) {
			t.Errorf("%s is an administrator, but: %v", m.Name, err)
		}
	default:
		if err != nil && !errors.Is(err, ErrPrivileged) {
			t.Errorf("%s is a standard user, but: %v", m.Name, err)
		}
	}
	v, typ, lerr := readEnableLUA()
	et, eerr := elevationType()
	t.Logf("EnableLUA %d (type %d, %v), elevation type %d (%v); %s administrator %v: checkAccount %v; checkUAC %v",
		v, typ, lerr, et, eerr, m.Name, admin, err, checkUAC())
}

// ---- With throwaway accounts (CI only: VETTID_AGENT_TEST_OTHER_USER=1 and
// an elevated process). ----

const otherUserEnv = "VETTID_AGENT_TEST_OTHER_USER"

var (
	procNetUserAdd              = modnetapi32.NewProc("NetUserAdd")
	procNetUserDel              = modnetapi32.NewProc("NetUserDel")
	procNetLocalGroupAddMembers = modnetapi32.NewProc("NetLocalGroupAddMembers")
	procNetLocalGroupDelMembers = modnetapi32.NewProc("NetLocalGroupDelMembers")
)

type userInfo1 struct {
	name, password *uint16
	passwordAge    uint32
	priv           uint32
	homeDir        *uint16
	comment        *uint16
	flags          uint32
	scriptPath     *uint16
}

// newStandardUser makes a throwaway standard local user, removed when the
// test ends. Its password exists only in this process.
func newStandardUser(t *testing.T) string {
	t.Helper()
	if os.Getenv(otherUserEnv) != "1" {
		t.Skipf("set %s=1 to make test accounts (CI only)", otherUserEnv)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("%s=1 needs an elevated (administrator) process", otherUserEnv)
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	name := "vinst" + hex.EncodeToString(b)
	pw := make([]byte, 18)
	_, _ = rand.Read(pw)
	n, _ := windows.UTF16PtrFromString(name)
	p, _ := windows.UTF16PtrFromString(base64.RawURLEncoding.EncodeToString(pw) + "Aa1!")
	info := userInfo1{name: n, password: p, priv: 1 /* USER_PRIV_USER */, flags: 0x1 | 0x10000 /* UF_SCRIPT | UF_DONT_EXPIRE_PASSWD */}
	var parm uint32
	if r, _, _ := procNetUserAdd.Call(0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parm))); r != 0 {
		t.Fatalf("NetUserAdd: %d (parameter %d)", r, parm)
	}
	t.Cleanup(func() {
		if r, _, _ := procNetUserDel.Call(0, uintptr(unsafe.Pointer(n))); r != 0 {
			t.Errorf("NetUserDel %s: %d", name, r)
		}
	})
	return name
}

// addToGroup puts member (a SID) in the local group groupSID names, and
// takes it out when the test ends, or at once by the returned call.
func addToGroup(t *testing.T, groupSID string, member *windows.SID) func() {
	t.Helper()
	group, _, _, err := mustSID(t, groupSID).LookupAccount("")
	if err != nil {
		t.Fatal(err)
	}
	g, _ := windows.UTF16PtrFromString(group)
	mem := member // LOCALGROUP_MEMBERS_INFO_0
	if r, _, _ := procNetLocalGroupAddMembers.Call(0, uintptr(unsafe.Pointer(g)), 0, uintptr(unsafe.Pointer(&mem)), 1); r != 0 {
		t.Fatalf("adding %s to %s: %d", member, group, r)
	}
	removed := false
	remove := func() {
		if removed {
			return
		}
		removed = true
		if r, _, _ := procNetLocalGroupDelMembers.Call(0, uintptr(unsafe.Pointer(g)), 0, uintptr(unsafe.Pointer(&mem)), 1); r != 0 {
			t.Errorf("removing %s from %s: %d", member, group, r)
		}
	}
	t.Cleanup(remove)
	return remove
}

// A standard local user passes the account check; it is refused while in
// Backup Operators (SeBackupPrivilege through the group), while
// Administrators holds Local account (S-1-5-113) or Authenticated Users
// (S-1-5-11), and while it is in Administrators itself; and passes again
// after each. CheckMember gives what checkUAC does on this computer.
func TestCheckMemberTestUsers(t *testing.T) {
	name := newStandardUser(t)
	m, err := ResolveMember(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkAccount(m); err != nil {
		t.Fatalf("a standard user: %v", err)
	}
	uac := checkUAC()
	v, typ, _ := readEnableLUA()
	et, _ := elevationType()
	t.Logf("EnableLUA %d (type %d), elevation type %d: checkUAC %v", v, typ, et, uac)
	if err := CheckMember(m); (err == nil) != (uac == nil) || uac != nil && err.Error() != uac.Error() {
		t.Errorf("CheckMember %v, checkUAC %v", err, uac)
	}
	sid := mustSID(t, m.SID)
	for _, c := range []struct {
		name   string
		group  string
		member *windows.SID
		want   error
	}{
		{"in Backup Operators", "S-1-5-32-551", sid, ErrPrivileged},
		{"Local account in Administrators", "S-1-5-32-544", mustSID(t, "S-1-5-113"), ErrAdministrator},
		{"Authenticated Users in Administrators", "S-1-5-32-544", mustSID(t, "S-1-5-11"), ErrAdministrator},
		{"in Administrators", "S-1-5-32-544", sid, ErrAdministrator},
	} {
		remove := addToGroup(t, c.group, c.member)
		err := checkAccount(m)
		remove()
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if err := checkAccount(m); err != nil {
			t.Errorf("after %s was undone: %v", c.name, err)
		}
	}
}

// A service account in Administrators gets its own refusal, naming the
// entry by name and SID, or by SID when it has no name.
func TestServiceInAdministrators(t *testing.T) {
	for _, s := range []string{"S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-80-1-2-3-4-5", "S-1-5-82-1-2-3-4-5", "S-1-5-83-0", "S-1-5-84-0-0-0-0-0", "S-1-5-90-0", "S-1-5-96-0"} {
		f := install(t)
		f.admins = append(f.admins, s)
		err := checkAccount(std)
		if !errors.Is(err, ErrServiceInAdministrators) || !strings.Contains(err.Error(), s) {
			t.Errorf("%s in Administrators: %v", s, err)
		}
	}
	for _, s := range []string{"S-1-5-32-544", "S-1-5-21-1-2-3-1002", "S-1-5-17"} {
		if serviceAccount(mustSID(t, s)) {
			t.Errorf("%s taken as a service account", s)
		}
	}
}

// Every implicit group named in the comment is checked: the logon-type
// groups included.
func TestImplicitGroups(t *testing.T) {
	for _, s := range []string{"S-1-1-0", "S-1-2-0", "S-1-2-1", "S-1-5-2", "S-1-5-3", "S-1-5-4", "S-1-5-14", "S-1-5-11", "S-1-5-15", "S-1-5-64-10", "S-1-5-113", "S-1-5-32-545"} {
		found := false
		for _, g := range implicitGroups {
			found = found || g == s
		}
		if !found {
			t.Errorf("%s is not an implicit group", s)
		}
	}
}

// The sign-in groups added later are checked too: in Administrators, and
// in a local group holding a refused privilege. Any Microsoft account SID
// (S-1-11-...) counts as one.
func TestImplicitGroupsLater(t *testing.T) {
	for _, s := range []string{"S-1-5-1", "S-1-5-13", "S-1-5-65-1", "S-1-5-64-14", "S-1-5-64-21", "S-1-5-64-36", "S-1-11-96-3623454863-58364-18864-2661722203-1597581903-1234567890"} {
		// A linked member: a Microsoft account's SID counts.
		f := install(t)
		f.linked = true
		f.admins = append(f.admins, s)
		var ag adminGroupError
		if err := checkAccount(std); !errors.As(err, &ag) || ag.MSA != strings.HasPrefix(s, "S-1-11-") {
			t.Errorf("%s in Administrators: %v", s, err)
		}
		f = install(t)
		f.linked = true
		f.local["S-1-5-21-1-2-3-1010"] = []string{s}
		f.rights["S-1-5-21-1-2-3-1010"] = []string{"SeDebugPrivilege"}
		if err := checkAccount(std); !errors.Is(err, ErrPrivileged) || !strings.Contains(err.Error(), s) {
			t.Errorf("%s in a local group with SeDebugPrivilege: %v", s, err)
		}
		f = install(t)
		f.linked = true
		f.local["S-1-5-32-544"] = []string{s}
		if err := checkAccount(std); !errors.Is(err, ErrAdministrator) {
			t.Errorf("%s in Administrators, read as a local group: %v", s, err)
		}
	}
	// Their own rights are read, as every listed one's.
	f := install(t)
	if err := checkAccount(std); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"S-1-5-1", "S-1-5-13", "S-1-5-65-1", "S-1-5-64-14", "S-1-5-64-21", "S-1-5-64-36"} {
		found := false
		for _, a := range f.asked {
			found = found || a == s
		}
		if !found {
			t.Errorf("the rights of %s not read", s)
		}
	}
	// A SID of another authority that only looks alike is not one.
	if implicitGroup(mustSID(t, "S-1-12-1-11-96")) || implicitGroup(mustSID(t, "S-1-5-11-96")) {
		t.Error("a non-Microsoft-account SID counted as one")
	}
}

// A local group's name must give a local group: an alias of the built-in
// groups or of this computer's accounts. A domain's group, an account or
// an alias of another domain is refused, as is a failed lookup.
func TestLocalGroupSID(t *testing.T) {
	local := mustSID(t, "S-1-5-21-1-2-3")
	old, oldLDN := lookupName, localDomainNames
	t.Cleanup(func() { lookupName, localDomainNames = old, oldLDN })
	localDomainNames = func() (string, string, error) { return "VORDEFINIERT", "PC", nil }
	for _, c := range []struct {
		name, sid string
		typ       uint32
		err       error
		ok        bool
		inMessage string
	}{
		{"Administrators", "S-1-5-32-544", windows.SidTypeAlias, nil, true, ""},
		{"docker-users", "S-1-5-21-1-2-3-1009", windows.SidTypeAlias, nil, true, ""},
		{"a domain group", "S-1-5-21-7-8-9-1200", windows.SidTypeGroup, nil, false, "not a local group"},
		{"an account", "S-1-5-21-1-2-3-1001", windows.SidTypeUser, nil, false, "not a local group"},
		{"a well-known group", "S-1-5-4", windows.SidTypeWellKnownGroup, nil, false, "not a local group"},
		{"another domain's alias", "S-1-5-21-7-8-9-1201", windows.SidTypeAlias, nil, false, "neither a built-in group nor one of this computer's"},
		{"a deeper built-in SID", "S-1-5-32-544-1", windows.SidTypeAlias, nil, false, "neither"},
		{"not found", "S-1-5-32-544", 0, windows.ERROR_NONE_MAPPED, false, "the group not found"},
	} {
		var asked []string
		lookupName = func(q string) (*windows.SID, uint32, error) {
			asked = append(asked, q)
			if c.err != nil {
				return nil, 0, c.err
			}
			return mustSID(t, c.sid), c.typ, nil
		}
		n := c.name
		if c.err != nil {
			n = "not found"
		}
		sid, err := localGroupSID(n, local)
		switch {
		case c.ok && (err != nil || sid.String() != c.sid):
			t.Errorf("%s: %v, %v", c.name, sid, err)
		case !c.ok && (err == nil || !strings.Contains(err.Error(), c.inMessage)):
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.inMessage)
		}
		// Asked only qualified, as one of this computer's: never a
		// domain's.
		want := []string{`VORDEFINIERT\` + n}
		if c.err != nil {
			want = append(want, `PC\`+n)
		}
		if strings.Join(asked, ";") != strings.Join(want, ";") {
			t.Errorf("%s: asked %q, want %q", c.name, asked, want)
		}
	}
	// Found as one of this computer's groups after the built-in ones.
	lookupName = func(q string) (*windows.SID, uint32, error) {
		if q == `PC\docker-users` {
			return mustSID(t, "S-1-5-21-1-2-3-1009"), windows.SidTypeAlias, nil
		}
		return nil, 0, windows.ERROR_NONE_MAPPED
	}
	if sid, err := localGroupSID("docker-users", local); err != nil || sid.String() != "S-1-5-21-1-2-3-1009" {
		t.Errorf("this computer's group: %v, %v", sid, err)
	}
	// readLocalGroups checks each group it reads that way: a name that
	// gives a domain's group is an error.
	lookupName = func(string) (*windows.SID, uint32, error) {
		return mustSID(t, "S-1-5-21-7-8-9-1200"), windows.SidTypeGroup, nil
	}
	if _, err := readLocalGroups(); err == nil || !strings.Contains(err.Error(), "not a local group") {
		t.Errorf("readLocalGroups with a domain's group: %v", err)
	}
}

// A member in Hyper-V Administrators or docker-users is refused as one in
// Administrators is, whichever way it is in: itself, through one of its
// groups, or through a group every account or every signed-in account is
// in. The text names the group and what to take out of it.
func TestTakeOverGroups(t *testing.T) {
	for _, c := range []struct {
		name         string
		m            Member
		edit         func(*fake)
		detail, what string // "" for no refusal
	}{
		{"none present", std, func(*fake) {}, "", ""},
		{"present, holding others only", std, func(f *fake) {
			hv := hyperV
			hv.members = []string{"S-1-5-21-1-2-3-1002"}
			f.takeover = []fakeTakeOver{hv, docker}
		}, "", ""},
		{"the member in Hyper-V Administrators", std, func(f *fake) {
			hv := hyperV
			hv.members = []string{std.SID}
			f.takeover = []fakeTakeOver{hv}
		}, "directly", std.Name},
		{"the member in docker-users", std, func(f *fake) {
			d := docker
			d.members = []string{std.SID}
			f.takeover = []fakeTakeOver{d}
			f.groups = append(f.groups, docker.sid)
		}, "directly", std.Name},
		{"docker-users among its groups, no member matched", std, func(f *fake) {
			f.takeover = []fakeTakeOver{docker}
			f.groups = append(f.groups, docker.sid)
		}, "through one of its groups", ""},
		{"INTERACTIVE in docker-users", std, func(f *fake) {
			d := docker
			d.members = []string{"S-1-5-4"}
			f.takeover = []fakeTakeOver{d}
			f.names["S-1-5-4"] = `NT AUTHORITY\INTERACTIVE`
		}, `through NT AUTHORITY\INTERACTIVE, which an account signed in at this computer is in`, `NT AUTHORITY\INTERACTIVE`},
		{"a Microsoft account SID in docker-users", std, func(f *fake) {
			f.linked = true
			d := docker
			d.members = []string{"S-1-11-96-1-2-3-4"}
			f.takeover = []fakeTakeOver{d}
		}, "through S-1-11-96-1-2-3-4", "S-1-11-96-1-2-3-4"},
		{"Everyone in Hyper-V Administrators", std, func(f *fake) {
			hv := hyperV
			hv.members = []string{"S-1-1-0"}
			f.takeover = []fakeTakeOver{hv}
			f.names["S-1-1-0"] = `\Everyone`
		}, "through Everyone, which every account is in", "Everyone"},
		{"every account's group in docker-users", std, func(f *fake) {
			d := docker
			d.members = []string{"S-1-5-21-1-2-3-513"}
			f.takeover = []fakeTakeOver{d}
			f.names["S-1-5-21-1-2-3-513"] = `PC\None`
		}, `through PC\None, which every account is in`, `PC\None`},
		{"Backup Operators in docker-users", std, func(f *fake) {
			d := docker
			d.members = []string{"S-1-5-32-551"}
			f.takeover = []fakeTakeOver{d}
			f.names["S-1-5-32-551"] = `BUILTIN\Backup Operators`
		}, `through BUILTIN\Backup Operators, which any account may be in`, `BUILTIN\Backup Operators`},
		{"SERVICE in docker-users", std, func(f *fake) {
			d := docker
			d.members = []string{"S-1-5-6"}
			f.takeover = []fakeTakeOver{d}
			f.names["S-1-5-6"] = `NT AUTHORITY\SERVICE`
		}, `through NT AUTHORITY\SERVICE, which an account's services run in`, `NT AUTHORITY\SERVICE`},
		{"ALL SERVICES in docker-users", std, func(f *fake) {
			d := docker
			d.members = []string{"S-1-5-80-0"}
			f.takeover = []fakeTakeOver{d}
			f.names["S-1-5-80-0"] = `NT SERVICE\ALL SERVICES`
		}, `through NT SERVICE\ALL SERVICES, which every service runs in`, `NT SERVICE\ALL SERVICES`},
		{"BATCH in Hyper-V Administrators", std, func(f *fake) {
			hv := hyperV
			hv.members = []string{"S-1-5-3"}
			f.takeover = []fakeTakeOver{hv}
			f.names["S-1-5-3"] = `NT AUTHORITY\BATCH`
		}, `through NT AUTHORITY\BATCH, which an account's scheduled tasks run in`, `NT AUTHORITY\BATCH`},
		{"a service account in docker-users", std, func(f *fake) {
			d := docker
			d.members = []string{"S-1-5-18", "S-1-5-80-1-2-3-4-5"}
			f.takeover = []fakeTakeOver{d}
		}, "", ""},
		{"a domain member in docker-users, before its token", dom, func(f *fake) {
			d := docker
			d.members = []string{dom.SID}
			f.takeover = []fakeTakeOver{d}
		}, "directly", dom.Name},
		{"a domain member, INTERACTIVE in Hyper-V Administrators", dom, func(f *fake) {
			hv := hyperV
			hv.members = []string{"S-1-5-4"}
			f.takeover = []fakeTakeOver{hv}
		}, "through S-1-5-4, which an account signed in at this computer is in", "S-1-5-4"},
	} {
		f := install(t)
		c.edit(f)
		err := checkAccount(c.m)
		if c.detail == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		var to takeOverError
		if !errors.As(err, &to) || !errors.Is(err, ErrTakeOverGroup) {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if to.Detail != c.detail || to.What != c.what {
			t.Errorf("%s: (%q, %q), want (%q, %q)", c.name, to.Detail, to.What, c.detail, c.what)
		}
	}
	f := install(t)
	f.toErr = errors.New("NetLocalGroupGetMembers: 5")
	if err := checkAccount(std); !errors.Is(err, ErrNotChecked) || !strings.Contains(err.Error(), "take over") {
		t.Errorf("unreadable: %v", err)
	}
}

// The refusal's text names the group, how, and what an administrator
// takes out of it; an upgrade and a repair say so, and don't ask for
// another account.
func TestTakeOverText(t *testing.T) {
	to := takeOverError{Group: "docker-users", Detail: `through DOM\devs`, What: `DOM\devs`}
	head := `DOM\bob is in the group docker-users on this computer (through DOM\devs). Its members can take over the computer, even though they are not administrators, so the connector could not protect its keys from this account.`
	again := ` Then sign DOM\bob out and in again, and run this again.`
	for _, c := range []struct {
		act  Action
		want string
	}{
		{ActInstall, head + ` It was not installed. An administrator can remove DOM\devs from docker-users.` + again + ` Or make a standard account for the agent, and run this again naming it.`},
		{ActUpgrade, head + ` The pairing was not upgraded. An administrator can remove DOM\devs from docker-users.` + again},
		{ActRepair, head + ` The pairing was not repaired. An administrator can remove DOM\devs from docker-users.` + again},
	} {
		if got := RefusalFor(fmt.Errorf("wrapped: %w", to), `DOM\bob`, c.act); got != c.want {
			t.Errorf("%d:\n%s\nwant\n%s", c.act, got, c.want)
		}
	}
	// Nothing named to remove: an administrator finds it.
	to.What = ""
	if got := RefusalFor(to, `DOM\bob`, ActUpgrade); !strings.Contains(got, ` The pairing was not upgraded. An administrator can find the group through which DOM\bob is in docker-users, and remove it from docker-users.`+again) {
		t.Errorf("nothing named: %s", got)
	}
	if Refusal(to, `DOM\bob`) != RefusalFor(to, `DOM\bob`, ActInstall) {
		t.Error("Refusal is not the install's text")
	}
}

// readTakeOverGroups: Hyper-V Administrators by its SID, absent where
// Windows names it but has no such group (Windows Home); docker-users
// looked up only as this computer's own group, and once found there,
// counted: a failure to read it after that is an error.
func TestReadTakeOverGroups(t *testing.T) {
	f := install(t)
	_ = f
	oldL, oldN, oldM := lookupName, sidName, localGroupMembers
	t.Cleanup(func() { lookupName, sidName, localGroupMembers = oldL, oldN, oldM })
	type world struct {
		hvName, dockerName   error // sidName's answer for each
		hvMembers, dkMembers error
		docker               string // what PC\docker-users gives: "" none
		dockerType           uint32
	}
	set := func(w world) *[]string {
		var asked []string
		lookupName = func(q string) (*windows.SID, uint32, error) {
			asked = append(asked, q)
			if q != `PC\docker-users` || w.docker == "" {
				return nil, 0, windows.ERROR_NONE_MAPPED
			}
			return mustSID(t, w.docker), w.dockerType, nil
		}
		sidName = func(s *windows.SID) (string, error) {
			if s.String() == "S-1-5-32-578" {
				return "Hyper-V Administrators", w.hvName
			}
			return "docker-users", w.dockerName
		}
		localGroupMembers = func(g string) ([]*windows.SID, error) {
			if g == "Hyper-V Administrators" {
				return []*windows.SID{mustSID(t, "S-1-5-4")}, w.hvMembers
			}
			return nil, w.dkMembers
		}
		return &asked
	}
	indexes := func(tgs []takeOverGroup) string {
		var s []string
		for _, g := range tgs {
			s = append(s, fmt.Sprint(g.Index))
			if g.Absent {
				s[len(s)-1] += ", absent"
			}
		}
		return strings.Join(s, ",")
	}
	for _, c := range []struct {
		name string
		w    world
		want string // the indexes read, or "error"
	}{
		{"Hyper-V only", world{}, "1"},
		{"both", world{docker: "S-1-5-21-1-2-3-1009", dockerType: windows.SidTypeAlias}, "1,2"},
		{"Windows Home: the SID named, no such group", world{hvMembers: windows.Errno(1376)}, "1, absent"},
		{"no such group, the other code", world{hvMembers: windows.Errno(2220)}, "1, absent"},
		{"Hyper-V's SID not named", world{hvName: windows.ERROR_NONE_MAPPED}, "1, absent"},
		{"Hyper-V's members unreadable", world{hvMembers: windows.Errno(5)}, "error"},
		{"docker-users of another domain", world{docker: "S-1-5-21-7-8-9-1201", dockerType: windows.SidTypeAlias}, "1"},
		{"docker-users an account", world{docker: "S-1-5-21-1-2-3-1009", dockerType: windows.SidTypeUser}, "1"},
		{"docker-users found, then not named", world{docker: "S-1-5-21-1-2-3-1009", dockerType: windows.SidTypeAlias, dockerName: windows.ERROR_NONE_MAPPED}, "error"},
		{"docker-users found, then not there", world{docker: "S-1-5-21-1-2-3-1009", dockerType: windows.SidTypeAlias, dkMembers: windows.Errno(1376)}, "error"},
	} {
		asked := set(c.w)
		tgs, err := readTakeOverGroups()
		got := indexes(tgs)
		if err != nil {
			got = "error"
		}
		if got != c.want {
			t.Errorf("%s: %q (%v), want %q", c.name, got, err, c.want)
		}
		for _, q := range *asked {
			if q != `PC\docker-users` {
				t.Errorf("%s: asked for %q", c.name, q)
			}
		}
	}
	// A lookup that fails otherwise is an error, not an absent group.
	set(world{})
	lookupName = func(string) (*windows.SID, uint32, error) { return nil, 0, windows.ERROR_ACCESS_DENIED }
	if _, err := readTakeOverGroups(); err == nil {
		t.Error("a failed lookup of docker-users was not an error")
	}
}

// At an upgrade or a repair, the texts that would name another account
// to install for say what to do with this one instead.
func TestLaterTexts(t *testing.T) {
	u := `DOM\bob`
	nodc := fmt.Errorf("%w: %w", ErrTokenNotBuilt, windowsError{code: 1311, err: errors.New("no logon servers")})
	refused := fmt.Errorf("%w: %w", ErrTokenNotBuilt, windowsError{code: 1327, err: errors.New("account restriction")})
	for _, c := range []struct {
		err  error
		act  Action
		want string
	}{
		{ErrAdministrator, ActUpgrade, u + ` is an administrator on this computer. The connector's own account protects its keys only from a standard account, so the pairing was not upgraded. Make ` + u + ` a standard account again, then sign ` + u + ` out and in again, and run this again.`},
		{fmt.Errorf("%w: SeBackupPrivilege", ErrPrivileged), ActRepair, u + ` holds a right on this computer that lets a program read or replace other accounts' files (SeBackupPrivilege). The connector cannot protect its keys from such an account, so the pairing was not repaired. An administrator can take that right away; then sign ` + u + ` out and in again, and run this again.`},
		{ErrEntraID, ActUpgrade, u + ` is a work account (Entra ID). The connector can't yet check whether such an account is an administrator on this computer, so the pairing was not upgraded. To use the connector on this computer, uninstall it and install it again for a standard local account.`},
		{nodc, ActUpgrade, u + ` is a domain account. To check that it is not an administrator here, the connector asks the domain for the account's groups and rights, and no domain controller could be reached (no logon servers, error 1311), so the pairing was not upgraded. Connect this computer to the domain's network, and run this again.`},
		{refused, ActRepair, u + ` is a domain account. To check that it is not an administrator here, the connector asks the domain for the account's groups and rights, and Windows refused (`},
		{fmt.Errorf("%w: reading its groups", ErrNotChecked), ActUpgrade, `The connector could not check ` + u + `'s account (reading its groups), so the pairing was not upgraded. Run this again; if it keeps failing, check that the account exists on this computer.`},
		{errors.New("something else"), ActRepair, `The connector could not check ` + u + `'s account (something else), so the pairing was not repaired.`},
		{ErrNotUser, ActUpgrade, u + ` is not a user account on this computer, so the pairing was not upgraded. Check that`},
	} {
		got := RefusalFor(c.err, u, c.act)
		if !strings.HasPrefix(got, c.want) || strings.Contains(got, "naming it") || strings.Contains(got, "name it") || strings.Contains(got, "installs only") {
			t.Errorf("%v at %d:\n%s\nwant\n%s", c.err, c.act, got, c.want)
		}
	}
	if got := RefusalFor(refused, u, ActRepair); !strings.HasSuffix(got, "), so the pairing was not repaired. A domain administrator can check that the account is enabled, not locked out or expired, and allowed to access this computer from the network; then run this again.") {
		t.Errorf("B at a repair: %s", got)
	}
	// Texts that name no other account are install's.
	for _, err := range []error{ErrUACOff, ErrNotElevated, ErrDomainController, fmt.Errorf("%w: S-1-5-18", ErrServiceInAdministrators)} {
		if RefusalFor(err, u, ActUpgrade) != Refusal(err, u) {
			t.Errorf("%v: changed at an upgrade", err)
		}
	}
}

// Where Windows has no Hyper-V Administrators group, its SID in a token
// or in the member's own groups still refuses.
func TestTakeOverHyperVAbsent(t *testing.T) {
	absent := []takeOverGroup{{Index: 1, SID: mustSID(t, "S-1-5-32-578"), Name: "Hyper-V Administrators", Absent: true}}
	f := install(t)
	tf := domFacts(t)
	tf.Groups = append(tf.Groups, tokenGroup{SID: mustSID(t, "S-1-5-32-578"), Attributes: windows.SE_GROUP_ENABLED})
	var to takeOverError
	if err := checkTokenFacts(dom, mustSID(t, dom.SID), tf, nil, absent); !errors.As(err, &to) || to.index != 1 {
		t.Errorf("in the token: %v", err)
	}
	f.takeover = nil
	takeOverGroups = func() ([]takeOverGroup, error) { return absent, nil }
	f.groups = append(f.groups, "S-1-5-32-578")
	if err := checkAccount(std); !errors.As(err, &to) || to.index != 1 {
		t.Errorf("among its groups: %v", err)
	}
}

// lookupMember: "not a user account" only for one of this computer's
// SIDs Windows has no name for, or a name that is not a user's; a
// domain's SID with no name is not taken as gone.
func TestLookupMember(t *testing.T) {
	local, err := lsaAccountDomain()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lookupMember(local.String() + "-99999"); !errors.Is(err, ErrNotUser) {
		t.Errorf("this computer's SID with no account: %v", err)
	}
	if _, err := lookupMember("S-1-5-32-544"); !errors.Is(err, ErrNotUser) || !strings.Contains(err.Error(), "of type") {
		t.Errorf("a group: %v", err)
	}
	if _, err := lookupMember("S-1-5-21-7-8-9-1105"); !errors.Is(err, errMemberNotNamed) || errors.Is(err, ErrNotUser) {
		t.Errorf("a domain's SID with no name: %v", err)
	}
}

// A refused privilege given to a Microsoft account's SID refuses, whose
// ever it is, unless the member is known to be a local account that isn't
// linked to one, its name still giving its SID afterwards; a domain
// member is never known so. No name is read.
func TestMicrosoftAccountRights(t *testing.T) {
	const msa = "S-1-11-96-1-2-3-4-5-6"
	for _, c := range []struct {
		name   string
		member Member
		edit   func(*fake)
		want   error
	}{
		{"a local member, not linked", std, func(f *fake) {}, nil},
		{"a local member, linked", std, func(f *fake) { f.linked = true }, ErrPrivileged},
		{"the link unread", std, func(f *fake) { f.linkedErr = errors.New("no") }, ErrPrivileged},
		{"renamed while asked", std, func(f *fake) {
			f.onLinked = func() { f.sids[std.Name] = "S-1-5-21-1-2-3-1002" }
		}, ErrNotChecked},
		{"a domain member", dom, func(f *fake) {}, ErrPrivileged},
		{"the holders unread", std, func(f *fake) { f.linked = true; f.holdersErr = errors.New("no") }, ErrNotChecked},
	} {
		f := install(t)
		f.rights[msa] = []string{"SeBackupPrivilege"}
		c.edit(f)
		err := checkAccount(c.member)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		var mr msaRightError
		if c.want == ErrPrivileged && (!errors.As(err, &mr) || mr.SID != msa || mr.Right != "SeBackupPrivilege") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// No Microsoft account holds a refused right: a linked member passes.
	f := install(t)
	f.linked = true
	if err := checkAccount(std); err != nil {
		t.Errorf("linked, no Microsoft account holds a right: %v", err)
	}
	// Through a local group that holds the SID.
	for _, linked := range []bool{false, true} {
		f := install(t)
		f.linked = linked
		f.local["S-1-5-21-1-2-3-1010"] = []string{msa}
		f.rights["S-1-5-21-1-2-3-1010"] = []string{"SeDebugPrivilege"}
		var mr msaRightError
		err := checkAccount(std)
		if linked && (!errors.As(err, &mr) || mr.Group == "" || mr.SID != msa) || !linked && err != nil {
			t.Errorf("through a local group, linked %v: %v", linked, err)
		}
	}
}

// A Microsoft account's SID is shown as its SID, never by its name.
func TestDisplayNameMicrosoftAccount(t *testing.T) {
	f := install(t)
	f.names["S-1-11-96-1-2-3-4-5-6"] = `MicrosoftAccount\member@example.com`
	if got := displayName(mustSID(t, "S-1-11-96-1-2-3-4-5-6")); got != "S-1-11-96-1-2-3-4-5-6" {
		t.Errorf("got %q", got)
	}
}

// Local account (S-1-5-113) and this computer's None (RID 513): a domain
// account is in neither, so for a domain member they don't count in the
// installer's check, nor in its token check unless the token holds one.
// A local member is refused as before. In Administrators, in a take-over
// group, and as the holder of a refused right alike.
func TestNotADomainAccounts(t *testing.T) {
	const localAccount, none = "S-1-5-113", "S-1-5-21-1-2-3-513"
	for _, g := range []string{localAccount, none} {
		f := install(t)
		f.admins = append(f.admins, g)
		var ag adminGroupError
		if err := checkAccount(dom); err != nil {
			t.Errorf("%s in Administrators, a domain member: %v", g, err)
		}
		if err := checkAccount(std); !errors.As(err, &ag) {
			t.Errorf("%s in Administrators, a local member: %v", g, err)
		}

		f = install(t)
		d := docker
		d.members = []string{g}
		f.takeover = []fakeTakeOver{d}
		var to takeOverError
		if err := checkAccount(dom); err != nil {
			t.Errorf("%s in docker-users, a domain member: %v", g, err)
		}
		if err := checkAccount(std); !errors.As(err, &to) {
			t.Errorf("%s in docker-users, a local member: %v", g, err)
		}
	}

	// The token check: Local account counts only if the token holds it.
	f := install(t)
	d := docker
	d.members = []string{localAccount}
	f.takeover = []fakeTakeOver{d}
	tgs := tgsOf(t, f)
	var to takeOverError
	tf := domFacts(t)
	if err := checkTokenFacts(dom, mustSID(t, dom.SID), tf, nil, tgs); err != nil {
		t.Errorf("token without Local account, docker-users holds it: %v", err)
	}
	held := domFacts(t)
	held.Groups = append(held.Groups, tokenGroup{SID: mustSID(t, localAccount), Attributes: windows.SE_GROUP_ENABLED})
	if err := checkTokenFacts(dom, mustSID(t, dom.SID), held, nil, tgs); !errors.As(err, &to) {
		t.Errorf("token holding Local account, docker-users holds it: %v", err)
	}
	f.takeover = nil
	f.rights[localAccount] = []string{"SeBackupPrivilege"}
	if err := checkTokenFacts(dom, mustSID(t, dom.SID), tf, nil, nil); err != nil {
		t.Errorf("token without Local account, which holds a right: %v", err)
	}
	if err := checkTokenFacts(dom, mustSID(t, dom.SID), held, nil, nil); !errors.Is(err, ErrPrivileged) {
		t.Errorf("token holding Local account, which holds a right: %v", err)
	}
	if err := checkAccount(std); !errors.Is(err, ErrPrivileged) {
		t.Errorf("a local member, Local account holds a right: %v", err)
	}
	// A local group holding Local account, with a right.
	delete(f.rights, localAccount)
	f.local["S-1-5-21-1-2-3-1050"] = []string{localAccount}
	f.rights["S-1-5-21-1-2-3-1050"] = []string{"SeDebugPrivilege"}
	if err := checkTokenFacts(dom, mustSID(t, dom.SID), tf, nil, nil); err != nil {
		t.Errorf("token without Local account, a group holding it has a right: %v", err)
	}
	if err := checkTokenFacts(dom, mustSID(t, dom.SID), held, nil, nil); !errors.Is(err, ErrPrivileged) {
		t.Errorf("token holding Local account, a group holding it has a right: %v", err)
	}
	// Administrators holding Local account, read as a local group.
	delete(f.local, "S-1-5-21-1-2-3-1050")
	f.local["S-1-5-32-544"] = []string{localAccount}
	if err := checkTokenFacts(dom, mustSID(t, dom.SID), tf, nil, nil); err != nil {
		t.Errorf("token without Local account, Administrators holds it: %v", err)
	}
	var ag adminGroupError
	if err := checkTokenFacts(dom, mustSID(t, dom.SID), held, nil, nil); !errors.As(err, &ag) {
		t.Errorf("token holding Local account, Administrators holds it: %v", err)
	}
}

// Administrators holding a group many accounts are in: its own error,
// with the group and why; a member that is an administrator itself, or
// through its own group, gets that text first.
func TestAdminGroupRefusal(t *testing.T) {
	for _, c := range []struct {
		sid, why string
	}{
		{"S-1-5-4", "which an account signed in at this computer is in"},
		{"S-1-1-0", "which every account is in"},
		{"S-1-5-21-1-2-3-513", "which every account is in"},
		{"S-1-5-3", "which an account's scheduled tasks run in"},
		{"S-1-5-6", "which an account's services run in"},
		{"S-1-5-32-551", "which any account may be in"},
	} {
		f := install(t)
		f.admins = append(f.admins, c.sid)
		var ag adminGroupError
		err := checkAccount(std)
		if !errors.As(err, &ag) || ag.Why != c.why || !errors.Is(err, ErrAdministrator) {
			t.Errorf("%s: %v", c.sid, err)
		}
	}
	f := install(t)
	f.admins = append(f.admins, "S-1-5-4", std.SID)
	var ag adminGroupError
	if err := checkAccount(std); errors.As(err, &ag) || !errors.Is(err, ErrAdministrator) {
		t.Errorf("itself in Administrators too: %v", err)
	}
	// Windows lists Administrators among the groups of a member of such
	// a group (indirect membership): the group text comes first, before
	// its own groups'.
	f = install(t)
	f.admins = append(f.admins, "S-1-5-4")
	f.groups = append(f.groups, "S-1-5-32-544")
	if err := checkAccount(std); !errors.As(err, &ag) {
		t.Errorf("Administrators among its groups too: %v", err)
	}
	f = install(t)
	f.groups = append(f.groups, "S-1-5-32-544")
	if err := checkAccount(std); errors.As(err, &ag) || !errors.Is(err, ErrAdministrator) {
		t.Errorf("through its own group: %v", err)
	}
	f = install(t)
	f.admins = append(f.admins, "S-1-5-4", dom.SID)
	if err := checkAccount(dom); errors.As(err, &ag) || !errors.Is(err, ErrAdministrator) {
		t.Errorf("a domain member itself in Administrators too: %v", err)
	}
}

// A Microsoft account's SID in Administrators or a take-over group: never
// "USER is in"; a local member known not to be linked passes, any other
// is refused with a way out.
func TestMicrosoftAccountInGroups(t *testing.T) {
	const msa = "S-1-11-96-1-2-3-4"
	inDocker := func(f *fake) {
		d := docker
		d.members = []string{msa}
		f.takeover = []fakeTakeOver{d}
	}
	inAdmins := func(f *fake) { f.admins = append(f.admins, msa) }
	for _, place := range []func(*fake){inAdmins, inDocker} {
		f := install(t)
		place(f)
		if err := checkAccount(std); err != nil {
			t.Errorf("a local member not linked: %v", err)
		}
		f.linked = true
		if err := checkAccount(std); err == nil {
			t.Error("a linked local member passed")
		}
		f.linked = false
		f.linkedErr = errors.New("no")
		if err := checkAccount(std); err == nil {
			t.Error("the link unread: passed")
		}
		f.linkedErr = nil
		if err := checkAccount(dom); err == nil {
			t.Error("a domain member passed")
		}
	}
	f := install(t)
	inAdmins(f)
	f.linked = true
	err := checkAccount(std)
	want := `The group Administrators on this computer holds ` + msa + `, a Microsoft account that may be PC\agent's own. If it is, every program PC\agent runs could get an administrator's rights, and the connector could not protect its keys. It was not installed. An administrator can check whose it is. If it is PC\agent's, it can be taken out of Administrators; then sign PC\agent out and in again, and run this again. Otherwise make a local standard account that isn't linked to a Microsoft account, and run this again naming it.`
	if got := RefusalFor(err, std.Name, ActInstall); got != want {
		t.Errorf("Administrators:\n got %s\nwant %s", got, want)
	}
	f = install(t)
	inDocker(f)
	f.linked = true
	err = checkAccount(std)
	want = `The group docker-users on this computer holds ` + msa + `, a Microsoft account that may be PC\agent's own. If it is, every program PC\agent runs could take over the computer, and the connector could not protect its keys. The pairing was not upgraded. An administrator can check whose it is. If it is PC\agent's, it can be taken out of docker-users; then sign PC\agent out and in again, and run this again. Otherwise uninstall the connector, and install it for a local standard account that isn't linked to a Microsoft account.`
	if got := RefusalFor(err, std.Name, ActUpgrade); got != want {
		t.Errorf("docker-users:\n got %s\nwant %s", got, want)
	}
	// From the check service's verdict, as the installer names it.
	f = install(t)
	inDocker(f)
	var to takeOverError
	named := nameTakeOver(takeOverError{index: 2, how: takeOverThroughSign}, dom, mustSID(t, f.domain))
	if !errors.As(named, &to) || !to.MSA || to.What != msa {
		t.Errorf("named from the verdict: %+v", named)
	}
	if got := RefusalFor(named, dom.Name, ActInstall); !strings.HasPrefix(got, "The group docker-users on this computer holds "+msa+", a Microsoft account that may be DOM\\bob's own.") {
		t.Errorf("from the verdict: %s", got)
	}
}

// A right given to a Microsoft account's SID: never "USER holds a right".
func TestMicrosoftAccountRightText(t *testing.T) {
	e := fmt.Errorf("x: %w", msaRightError{Right: "SeBackupPrivilege", SID: "S-1-11-96-1"})
	want := `A Microsoft account that may be PC\agent's own, S-1-11-96-1, holds a right on this computer that lets a program read or replace other accounts' files (SeBackupPrivilege). If it is PC\agent's, the connector could not protect its keys. The pairing was not repaired. An administrator can check whose it is. If it is PC\agent's, the right can be taken away; then sign PC\agent out and in again, and run this again. Otherwise uninstall the connector, and install it for a local standard account that isn't linked to a Microsoft account.`
	if got := RefusalFor(e, `PC\agent`, ActRepair); got != want {
		t.Errorf("repair:\n got %s\nwant %s", got, want)
	}
	e = fmt.Errorf("x: %w", msaRightError{Right: "SeDebugPrivilege", SID: "S-1-11-96-1", Group: `PC\devs`})
	want = `A Microsoft account that may be PC\agent's own, S-1-11-96-1, holds a right on this computer that lets a program read or replace other accounts' files (SeDebugPrivilege, through PC\devs). If it is PC\agent's, the connector could not protect its keys. It was not installed. An administrator can check whose it is. If it is PC\agent's, it can be taken out of PC\devs; then sign PC\agent out and in again, and run this again. Otherwise make a local standard account that isn't linked to a Microsoft account, and run this again naming it.`
	if got := RefusalFor(e, `PC\agent`, ActInstall); got != want {
		t.Errorf("install, through a group:\n got %s\nwant %s", got, want)
	}
}

// A group every account of a kind is in is named before a Microsoft
// account's SID, whatever the order; and Administrators holding one
// refuses before the take-over groups are read.
func TestMicrosoftAccountNamedLast(t *testing.T) {
	const msa = "S-1-11-96-1-2-3-4"
	f := install(t)
	f.linked = true
	f.admins = append(f.admins, msa, "S-1-5-4")
	var ag adminGroupError
	if err := checkAccount(std); !errors.As(err, &ag) || ag.MSA || ag.Group != "S-1-5-4" {
		t.Errorf("Administrators: %v", err)
	}
	f = install(t)
	f.linked = true
	d := docker
	d.members = []string{msa, "S-1-5-4"}
	f.takeover = []fakeTakeOver{d}
	var to takeOverError
	if err := checkAccount(std); !errors.As(err, &to) || to.MSA || to.What != "S-1-5-4" {
		t.Errorf("docker-users: %v", err)
	}
	f = install(t)
	f.linked = true
	f.local["S-1-5-21-1-2-3-1010"] = []string{msa, "S-1-5-4"}
	f.rights["S-1-5-21-1-2-3-1010"] = []string{"SeDebugPrivilege"}
	var mr msaRightError
	if err := checkAccount(std); !errors.Is(err, ErrPrivileged) || errors.As(err, &mr) || !strings.Contains(err.Error(), "which holds S-1-5-4") {
		t.Errorf("a local group with a right: %v", err)
	}
	f = install(t)
	f.admins = append(f.admins, "S-1-5-4")
	f.toErr = errors.New("unreadable")
	if err := checkAccount(std); !errors.As(err, &ag) {
		t.Errorf("Administrators' group, take-over groups unreadable: %v", err)
	}
}

// The words for each kind of group: a sign-in only some accounts make is
// not "every signed-in account".
func TestGroupWords(t *testing.T) {
	for _, c := range []struct{ sid, why string }{
		{"S-1-5-4", "which an account signed in at this computer is in"},
		{"S-1-2-0", "which an account signed in at this computer is in"},
		{"S-1-5-32-545", "which any account may be in"},
		{"S-1-5-14", "which an account is in after some kinds of sign-in"},
		{"S-1-5-1", "which an account is in after some kinds of sign-in"},
		{"S-1-2-1", "which an account is in after some kinds of sign-in"},
		{"S-1-5-2", "which an account is in after some kinds of sign-in"},
		{"S-1-18-1", "which an account is in after some kinds of sign-in"},
		{"S-1-5-113", "which every local account is in"},
		{"S-1-5-114", "which this computer's own administrators are in"},
		{"S-1-1-0", "which every account is in"},
	} {
		f := install(t)
		f.admins = append(f.admins, c.sid)
		var ag adminGroupError
		if err := checkAccount(std); !errors.As(err, &ag) || ag.Why != c.why {
			t.Errorf("%s in Administrators: %v", c.sid, err)
		}
	}
}

// The order for a local member: itself in Administrators; Administrators
// holding a group many accounts are in; Administrators among its own
// groups; and only then the take-over groups.
func TestRefusalOrder(t *testing.T) {
	inDocker := func(f *fake) {
		d := docker
		d.members = []string{std.SID}
		f.takeover = []fakeTakeOver{d}
	}
	var ag adminGroupError
	var to takeOverError
	f := install(t)
	inDocker(f)
	f.admins = append(f.admins, "S-1-5-4")
	if err := checkAccount(std); !errors.As(err, &ag) {
		t.Errorf("group in Administrators and in docker-users: %v", err)
	}
	f = install(t)
	inDocker(f)
	f.groups = append(f.groups, "S-1-5-32-544")
	if err := checkAccount(std); errors.As(err, &ag) || errors.As(err, &to) || !errors.Is(err, ErrAdministrator) {
		t.Errorf("Administrators among its groups and in docker-users: %v", err)
	}
	f = install(t)
	inDocker(f)
	f.admins = append(f.admins, std.SID, "S-1-5-4")
	if err := checkAccount(std); errors.As(err, &ag) || errors.As(err, &to) || !errors.Is(err, ErrAdministrator) {
		t.Errorf("itself in Administrators: %v", err)
	}
}

// knownUnlinked: Windows says "not linked" for the name, and the name
// still gives the member's SID afterwards; otherwise not known.
func TestKnownUnlinked(t *testing.T) {
	sid := mustSID(t, std.SID)
	f := install(t)
	if !knownUnlinked(std, sid) {
		t.Error("not linked: not known")
	}
	f.linked = true
	if knownUnlinked(std, sid) {
		t.Error("linked: known unlinked")
	}
	f.linked, f.linkedErr = false, errors.New("no")
	if knownUnlinked(std, sid) {
		t.Error("unread: known unlinked")
	}
	f.linkedErr = nil
	f.onLinked = func() { f.sids[std.Name] = "S-1-5-21-1-2-3-1002" }
	if knownUnlinked(std, sid) {
		t.Error("the name gives another SID afterwards: known unlinked")
	}
}

// A local group holding a Microsoft account's SID and a refused right:
// a domain member is refused by the installer's first check with the
// SID and the group named, at install, upgrade and repair; one that is
// itself in that group is refused for that, which is certain.
func TestMicrosoftAccountGroupRightDomain(t *testing.T) {
	const msa = "S-1-11-96-1-2-3-4"
	const backup = "S-1-5-32-551"
	for _, act := range []Action{ActInstall, ActUpgrade, ActRepair} {
		f := install(t)
		f.local[backup] = []string{msa}
		f.rights[backup] = []string{"SeBackupPrivilege"}
		err := checkAccount(dom)
		var mr msaRightError
		if !errors.As(err, &mr) || mr.SID != msa || mr.Group == "" {
			t.Fatalf("%v: %v", act, err)
		}
		text := RefusalFor(err, dom.Name, act)
		if !strings.HasPrefix(text, `A Microsoft account that may be DOM\bob's own, `+msa+`, holds a right`) || !strings.Contains(text, "(SeBackupPrivilege, through ") || strings.Contains(text, `DOM\bob holds`) {
			t.Errorf("%v: %s", act, text)
		}
		if !strings.Contains(text, actResult(act)) {
			t.Errorf("%v: no result: %s", act, text)
		}
	}
	f := install(t)
	f.local[backup] = []string{msa, dom.SID}
	f.rights[backup] = []string{"SeBackupPrivilege"}
	var mr msaRightError
	if err := checkAccount(dom); errors.As(err, &mr) || !errors.Is(err, ErrPrivileged) {
		t.Errorf("itself in the group: %v", err)
	}
	// A linked local member in the group through its own groups: the
	// certain reason.
	f = install(t)
	f.linked = true
	f.groups = append(f.groups, backup)
	f.local[backup] = []string{msa}
	f.rights[backup] = []string{"SeBackupPrivilege"}
	if err := checkAccount(std); errors.As(err, &mr) || !errors.Is(err, ErrPrivileged) || !strings.Contains(err.Error(), "through ") {
		t.Errorf("a local member in the group: %v", err)
	}
}

// What is certain comes first: a member in a take-over group directly or
// through its own groups, or Administrators among its own groups, is
// named before a Microsoft account's SID that may be its own, in any
// group.
func TestCertainBeforeMicrosoftAccount(t *testing.T) {
	const msa = "S-1-11-96-1-2-3-4"
	var to takeOverError
	f := install(t)
	f.linked = true
	hv := hyperV
	hv.members = []string{msa}
	d := docker
	d.members = []string{std.SID}
	f.takeover = []fakeTakeOver{hv, d}
	if err := checkAccount(std); !errors.As(err, &to) || to.MSA || to.how != takeOverDirectly {
		t.Errorf("directly in docker-users, Hyper-V holds a Microsoft account: %v", err)
	}
	f = install(t)
	f.linked = true
	d.members = []string{msa, "S-1-5-21-1-2-3-1050"}
	f.takeover = []fakeTakeOver{d}
	f.groups = append(f.groups, "S-1-5-21-1-2-3-1050")
	if err := checkAccount(std); !errors.As(err, &to) || to.MSA || to.how != takeOverThroughOwn {
		t.Errorf("through its own group: %v", err)
	}
	f = install(t)
	f.linked = true
	f.admins = append(f.admins, msa)
	f.groups = append(f.groups, "S-1-5-32-544")
	var ag adminGroupError
	if err := checkAccount(std); errors.As(err, &ag) || !errors.Is(err, ErrAdministrator) {
		t.Errorf("Administrators among its groups, Administrators holds a Microsoft account: %v", err)
	}
}

// A check service's verdict of a right through a Microsoft account's SID
// says "may be", never "USER holds".
func TestMicrosoftAccountRightVerdict(t *testing.T) {
	err := msaRightError{Right: "SeDebugPrivilege", SID: "S-1-11-96-1", Group: `BUILTIN\Backup Operators`}
	code := verdictCode(err)
	if code != codePrivilegeBase|privilegeMicrosoftAccount|uint32(refusedPrivilege(err)+1) {
		t.Fatalf("code %#x", code)
	}
	back := verdictError(code)
	var mr msaRightError
	if !errors.As(back, &mr) || mr.Right != "SeDebugPrivilege" {
		t.Fatalf("back as %v", back)
	}
	want := `A Microsoft account that may be DOM\bob's own holds a right on this computer that lets a program read or replace other accounts' files (SeDebugPrivilege, through one of this computer's groups). If it is DOM\bob's, the connector could not protect its keys. It was not installed. An administrator can check whose it is. If it is DOM\bob's, it can be taken out of that group; then sign DOM\bob out and in again, and run this again. Otherwise make a local standard account that isn't linked to a Microsoft account, and run this again naming it.`
	if got := RefusalFor(back, dom.Name, ActInstall); got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
}
