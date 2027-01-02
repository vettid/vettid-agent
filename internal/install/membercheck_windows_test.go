//go:build windows

package install

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// domFacts is a standard domain member's token: Domain Users, Users,
// Everyone, Authenticated Users, NETWORK.
func domFacts(t *testing.T) tokenFacts {
	t.Helper()
	f := tokenFacts{User: mustSID(t, dom.SID), Privileges: []string{"SeChangeNotifyPrivilege"}}
	for _, s := range []string{"S-1-5-21-7-8-9-513", "S-1-5-32-545", "S-1-1-0", "S-1-5-11", "S-1-5-2"} {
		f.Groups = append(f.Groups, tokenGroup{SID: mustSID(t, s), Attributes: windows.SE_GROUP_ENABLED})
	}
	return f
}

// A domain member's token: each refusal is its own error, and a standard
// one passes.
func TestCheckTokenFacts(t *testing.T) {
	const denyOnly = windows.SE_GROUP_USE_FOR_DENY_ONLY
	for _, c := range []struct {
		name      string
		edit      func(*fake, *tokenFacts)
		want      error
		inMessage string
	}{
		{"standard", func(*fake, *tokenFacts) {}, nil, ""},
		{"another account's token", func(_ *fake, tf *tokenFacts) { tf.User = mustSID(t, "S-1-5-21-7-8-9-1106") }, ErrNotChecked, "another account's"},
		{"no user", func(_ *fake, tf *tokenFacts) { tf.User = nil }, ErrNotChecked, "another account's"},
		{"no groups", func(_ *fake, tf *tokenFacts) { tf.Groups = nil }, ErrNotChecked, "holds no group"},
		{"a group unreadable", func(_ *fake, tf *tokenFacts) { tf.Groups = append(tf.Groups, tokenGroup{}) }, ErrNotChecked, "can't be read"},
		{"Administrators, enabled", func(_ *fake, tf *tokenFacts) {
			tf.Groups = append(tf.Groups, tokenGroup{SID: mustSID(t, "S-1-5-32-544"), Attributes: windows.SE_GROUP_ENABLED})
		}, ErrAdministrator, "by its own token"},
		{"Administrators, deny-only", func(_ *fake, tf *tokenFacts) {
			tf.Groups = append(tf.Groups, tokenGroup{SID: mustSID(t, "S-1-5-32-544"), Attributes: denyOnly})
		}, ErrAdministrator, "by its own token"},
		{"the member itself in Administrators", func(f *fake, _ *tokenFacts) { f.admins = append(f.admins, dom.SID) }, ErrAdministrator, "in Administrators"},
		{"a domain group in Administrators", func(f *fake, tf *tokenFacts) {
			f.admins = append(f.admins, "S-1-5-21-7-8-9-1200")
			tf.Groups = append(tf.Groups, tokenGroup{SID: mustSID(t, "S-1-5-21-7-8-9-1200"), Attributes: windows.SE_GROUP_ENABLED})
		}, ErrAdministrator, "through S-1-5-21-7-8-9-1200"},
		{"a deny-only group in Administrators", func(f *fake, tf *tokenFacts) {
			f.admins = append(f.admins, "S-1-5-21-7-8-9-1200")
			tf.Groups = append(tf.Groups, tokenGroup{SID: mustSID(t, "S-1-5-21-7-8-9-1200"), Attributes: denyOnly})
		}, ErrAdministrator, "through S-1-5-21-7-8-9-1200"},
		{"SeDebugPrivilege in the token", func(_ *fake, tf *tokenFacts) { tf.Privileges = append(tf.Privileges, "SeDebugPrivilege") }, ErrPrivileged, "in its own token"},
		{"a token group given SeBackupPrivilege", func(f *fake, tf *tokenFacts) {
			tf.Groups = append(tf.Groups, tokenGroup{SID: mustSID(t, "S-1-5-21-7-8-9-1300")})
			f.rights["S-1-5-21-7-8-9-1300"] = []string{"SeBackupPrivilege"}
		}, ErrPrivileged, "through S-1-5-21-7-8-9-1300"},
		{"INTERACTIVE given SeTcbPrivilege (not in an S4U token)", func(f *fake, _ *tokenFacts) { f.rights["S-1-5-4"] = []string{"SeTcbPrivilege"} }, ErrPrivileged, "through S-1-5-4"},
		{"INTERACTIVE in a local group given SeBackupPrivilege (not in an S4U token)", func(f *fake, _ *tokenFacts) {
			f.local["S-1-5-32-551"] = []string{"S-1-5-4"}
			f.rights["S-1-5-32-551"] = []string{"SeBackupPrivilege"}
		}, ErrPrivileged, "through S-1-5-32-551, which holds S-1-5-4"},
		{"the member given SeImpersonatePrivilege", func(f *fake, _ *tokenFacts) { f.rights[dom.SID] = []string{"SeImpersonatePrivilege"} }, ErrPrivileged, "SeImpersonatePrivilege"},
		{"rights unreadable", func(f *fake, _ *tokenFacts) { f.rightsErr = errors.New("NTSTATUS 0xc0000022") }, ErrNotChecked, "rights"},
		{"renamed meanwhile", func(f *fake, _ *tokenFacts) { f.names[dom.SID] = `DOM\other`; f.sids[`DOM\other`] = dom.SID }, ErrNotChecked, "now named"},
	} {
		f := install(t)
		tf := domFacts(t)
		c.edit(f, &tf)
		var members []*windows.SID
		for _, s := range f.admins {
			members = append(members, mustSID(t, s))
		}
		err := checkTokenFacts(dom, mustSID(t, dom.SID), tf, members, tgsOf(t, f))
		if c.want == nil && err != nil || c.want != nil && (!errors.Is(err, c.want) || !strings.Contains(err.Error(), c.inMessage)) {
			t.Errorf("%s: %v, want %v (%q)", c.name, err, c.want, c.inMessage)
		}
	}
}

// fakeToken puts tf (or err) behind memberToken, recording what was asked.
func fakeToken(t *testing.T, tf tokenFacts, err error) *[]string {
	t.Helper()
	old := memberToken
	t.Cleanup(func() { memberToken = old })
	var asked []string
	memberToken = func(name string, kind accountKind) (tokenFacts, error) {
		asked = append(asked, name+" "+kind.String())
		return tf, err
	}
	return &asked
}

// The check as the service runs it: the member by its SID only, each
// verdict its exit code.
func TestMemberCheckCode(t *testing.T) {
	f := install(t)
	asked := fakeToken(t, domFacts(t), nil)
	if got := MemberCheckCode(dom.SID); got != codePassed {
		t.Errorf("standard: %#x", got)
	}
	if strings.Join(*asked, ";") != `DOM\bob a domain account` {
		t.Errorf("token asked for %q", *asked)
	}
	// A local account's token is built by MSV1_0 (the CI tests use it).
	*asked = nil
	tf := domFacts(t)
	tf.User = mustSID(t, std.SID)
	fakeToken(t, tf, nil)
	asked = fakeToken(t, tf, nil)
	MemberCheckCode(std.SID)
	if strings.Join(*asked, ";") != `PC\agent a local account` {
		t.Errorf("local: token asked for %q", *asked)
	}

	asked = fakeToken(t, domFacts(t), nil)
	for _, c := range []struct {
		name string
		sid  string
		edit func()
		want uint32
	}{
		{"not a SID", "x", func() {}, codeNotChecked},
		{"Entra ID, before any logon", "S-1-12-1-1-2-3-4", func() {}, codeEntraID},
		{"neither local nor a domain's", "S-1-5-21-7-8-1001", func() {}, codeNotChecked},
		{"name unreadable", dom.SID, func() { delete(f.names, dom.SID) }, codeNotChecked},
		{"Administrators unreadable", dom.SID, func() { f.adminsErr = errors.New("5") }, codeNotChecked},
		{"in Administrators", dom.SID, func() { f.admins = append(f.admins, dom.SID) }, codeAdministrator},
		{"no logon server", dom.SID, func() { fakeToken(t, tokenFacts{}, errors.Join(errors.New("the S4U logon"), windows.Errno(1311))) }, codeTokenBase | 1311},
		{"no Windows code", dom.SID, func() { fakeToken(t, tokenFacts{}, errors.New("odd")) }, codeTokenUnknown},
		{"privileged", dom.SID, func() {
			tf := domFacts(t)
			tf.Privileges = []string{"SeBackupPrivilege"}
			fakeToken(t, tf, nil)
		}, codePrivilegeBase | 2},
		{"a domain group of its token in docker-users", dom.SID, func() {
			d := docker
			d.members = []string{"S-1-5-21-7-8-9-513"}
			f.takeover = []fakeTakeOver{d}
		}, codeTakeOverBase | 2<<8 | takeOverThroughOwn},
		{"itself in Hyper-V Administrators", dom.SID, func() {
			hv := hyperV
			hv.members = []string{dom.SID}
			f.takeover = []fakeTakeOver{hv}
		}, codeTakeOverBase | 1<<8 | takeOverDirectly},
		{"take-over groups unreadable", dom.SID, func() { f.toErr = errors.New("5") }, codeNotChecked},
		{"a right through a group of its token", dom.SID, func() {
			f.rights["S-1-5-21-7-8-9-513"] = []string{"SeBackupPrivilege"}
		}, codePrivilegeBase | privilegeThroughGroup | 2},
	} {
		f = install(t)
		asked = fakeToken(t, domFacts(t), nil)
		c.edit()
		if got := MemberCheckCode(c.sid); got != c.want {
			t.Errorf("%s: %#x, want %#x", c.name, got, c.want)
		}
		if c.want == codeEntraID && len(*asked) != 0 {
			t.Errorf("%s: a token was asked for: %q", c.name, *asked)
		}
	}
}

// Each verdict code maps back to its refusal; anything else is
// ErrNotChecked, and 0 is never a pass.
func TestVerdictError(t *testing.T) {
	for _, c := range []struct {
		code uint32
		want error
		in   string
	}{
		{codePassed, nil, ""},
		{codeAdministrator, ErrAdministrator, ""},
		{codePrivileged, ErrPrivileged, ""},
		{codePrivilegeBase | 1, ErrPrivileged, "SeDebugPrivilege, in its own token"},
		{codePrivilegeBase | privilegeThroughGroup | 2, ErrPrivileged, "SeBackupPrivilege, through one of its groups"},
		{codePrivilegeBase | privilegeThroughGroup, ErrNotChecked, "no verdict"},
		{codePrivilegeBase | privilegeOwnRight | 1, ErrPrivileged, "SeDebugPrivilege"},
		{codePrivilegeBase | 0x400 | 1, ErrNotChecked, "no verdict"},
		{codePrivilegeBase | 0x400 | 1, ErrNotChecked, "no verdict"},
		{codePrivilegeBase | 11, ErrPrivileged, "SeRelabelPrivilege, in its own token"},
		{codePrivilegeBase | 12, ErrNotChecked, "no verdict"},
		{codePrivilegeBase, ErrNotChecked, "no verdict"},
		{codeTimeLimit, ErrNotChecked, "its own time limit (1m40s)"},
		{codeEntraID, ErrEntraID, ""},
		{codeTokenUnknown, ErrTokenNotBuilt, ""},
		{codeTokenBase | 1311, ErrTokenNotBuilt, windows.Errno(1311).Error()},
		{codeNotChecked, ErrNotChecked, ""},
		{0, ErrNotChecked, "no verdict"},
		{1, ErrNotChecked, "no verdict"},
		{uint32(windows.ERROR_OPERATION_ABORTED), ErrNotChecked, "no verdict"},
	} {
		err := verdictError(c.code)
		if c.want == nil && err != nil || c.want != nil && (!errors.Is(err, c.want) || !strings.Contains(err.Error(), c.in)) {
			t.Errorf("%#x: %v, want %v", c.code, err, c.want)
		}
	}
	for _, err := range []error{nil, ErrAdministrator, ErrPrivileged, ErrEntraID, ErrNotChecked, ErrTokenNotBuilt} {
		if back := verdictError(verdictCode(err)); (err == nil) != (back == nil) || err != nil && !errors.Is(back, err) {
			t.Errorf("%v: back as %v", err, back)
		}
	}
	// A domain member's refused privilege is named, as for a local one,
	// in each form the checks give it.
	for _, p := range PrivilegesRefused {
		for _, c := range []struct {
			err  error
			want string
		}{
			{fmt.Errorf("%w: %s, %w", ErrPrivileged, p, errInOwnToken), p + ", in its own token"},
			{fmt.Errorf("%w: %s, through S-1-5-32-551", ErrPrivileged, p), p + ", through one of its groups"},
			{fmt.Errorf("%w: %s", ErrPrivileged, p), p},
		} {
			back := verdictError(verdictCode(c.err))
			if !errors.Is(back, ErrPrivileged) || detail(back) != c.want {
				t.Errorf("%v: back as %v", c.err, back)
			}
		}
	}
}

// The installer's side: a local member needs no check service, an Entra
// ID member is refused without one, a domain member gets its verdict,
// and a check that can't run refuses.
func TestCheckMemberToken(t *testing.T) {
	f := install(t)
	old := memberCheckRun
	t.Cleanup(func() { memberCheckRun = old })
	var ran []string
	code, runNote, runErr := uint32(codePassed), "", error(nil)
	memberCheckRun = func(program, sid string) (uint32, string, error) {
		ran = append(ran, program+" "+sid)
		return code, runNote, runErr
	}
	ck := func(m Member, program string) error {
		_, err := CheckMemberToken(m, program)
		return err
	}
	if err := ck(std, `C:\P\vettid-agent.exe`); err != nil || len(ran) != 0 {
		t.Errorf("local: %v, ran %q", err, ran)
	}
	if err := ck(Member{Name: `AzureAD\bob`, SID: "S-1-12-1-1-2-3-4"}, `C:\P\vettid-agent.exe`); !errors.Is(err, ErrEntraID) || len(ran) != 0 {
		t.Errorf("Entra ID: %v, ran %q", err, ran)
	}
	if err := ck(dom, `C:\P\vettid-agent.exe`); err != nil || strings.Join(ran, ";") != `C:\P\vettid-agent.exe `+dom.SID {
		t.Errorf("domain: %v, ran %q", err, ran)
	}
	code = codeAdministrator
	if err := ck(dom, "p"); !errors.Is(err, ErrAdministrator) {
		t.Errorf("administrator: %v", err)
	}
	code = 0
	if err := ck(dom, "p"); !errors.Is(err, ErrNotChecked) {
		t.Errorf("code 0: %v", err)
	}
	// A take-over verdict is named as this computer names the group.
	hv := hyperV
	hv.name = "Hyper-V-Administratoren"
	f.takeover = []fakeTakeOver{hv}
	code = codeTakeOverBase | 1<<8 | takeOverDirectly
	var to takeOverError
	if err := ck(dom, "p"); !errors.As(err, &to) || to.Group != "Hyper-V-Administratoren" || to.What != dom.Name {
		t.Errorf("take-over: %+v, %v", to, err)
	}
	f.takeover = nil
	code, runErr = codePassed, errors.New("the check did not end within 2m0s")
	if err := ck(dom, "p"); !errors.Is(err, ErrNotChecked) || !strings.Contains(err.Error(), "did not end") {
		t.Errorf("timed out: %v", err)
	}
	runErr = nil
	// A check service still listed after it was deleted: a note, the
	// verdict standing.
	runNote = "still listed"
	if note, err := CheckMemberToken(dom, "p"); err != nil || note != "still listed" {
		t.Errorf("still listed: %q, %v", note, err)
	}
	code = codePrivilegeBase | 2
	if note, err := CheckMemberToken(dom, "p"); !errors.Is(err, ErrPrivileged) || note != "still listed" {
		t.Errorf("a refusal with a note: %q, %v", note, err)
	}
	code, runNote = codePassed, ""
	f.names[dom.SID] = `DOM\other`
	f.sids[`DOM\other`] = dom.SID
	if err := ck(dom, "p"); !errors.Is(err, ErrNotChecked) || !strings.Contains(err.Error(), "now named") {
		t.Errorf("renamed during the check: %v", err)
	}
	f.domainErr = errors.New("domain read")
	if err := ck(dom, "p"); !errors.Is(err, ErrNotChecked) {
		t.Errorf("domain unreadable: %v", err)
	}
}

// A member refused by its token check: once every step before it is
// undone, the refusal itself, not a failed install.
func TestRunStepsMemberRefused(t *testing.T) {
	undone := 0
	refusal := func() error { return &memberRefused{ErrAdministrator} }
	steps := []step{{what: "a", do: func() error { return nil }, undo: func() error { undone++; return nil }}, {what: "check", do: refusal}}
	err := runSteps(steps)
	if !errors.Is(err, ErrAdministrator) || errors.Is(err, ErrInstallFailed) || undone != 1 {
		t.Errorf("undone: %v (undone %d)", err, undone)
	}
	if got := Refusal(err, `DOM\bob`); !strings.HasPrefix(got, `DOM\bob is an administrator on this computer.`) {
		t.Errorf("text: %q", got)
	}
	steps[0].undo = func() error { return errors.New("stuck") }
	err = runSteps(steps)
	if !errors.Is(err, ErrInstallFailed) || !strings.Contains(err.Error(), "could not be undone") {
		t.Errorf("not undone: %v", err)
	}
}

// A real S4U logon by MSV1_0 for the account running the test: the token
// read is the account's, with its groups and privileges named.
func TestS4UTokenLocal(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	d, err := lsaAccountDomain()
	if err != nil {
		t.Fatal(err)
	}
	if !inDomain(u.User.Sid, d) {
		t.Skip("not a local account")
	}
	name, err := accountName(u.User.Sid)
	if err != nil {
		t.Fatal(err)
	}
	f, err := s4uTokenFacts(name, kindLocal)
	if err != nil {
		t.Fatalf("S4U logon for %s: %v", name, err)
	}
	if !f.User.Equals(u.User.Sid) {
		t.Errorf("the token is %s's, not %s's", f.User, u.User.Sid)
	}
	everyone := false
	for _, g := range f.Groups {
		everyone = everyone || g.SID.String() == "S-1-1-0"
	}
	if !everyone || len(f.Privileges) == 0 {
		t.Errorf("groups %d (Everyone %v), privileges %q", len(f.Groups), everyone, f.Privileges)
	}
	for _, p := range f.Privileges {
		if !strings.HasPrefix(p, "Se") {
			t.Errorf("privilege named %q", p)
		}
	}
	// An account that doesn't exist: refused by the logon.
	if _, err := s4uTokenFacts(strings.Split(name, `\`)[0]+`\no-such-account-vettid`, kindLocal); err == nil {
		t.Error("a token for no account")
	}
	if _, err := s4uTokenFacts("no-backslash", kindLocal); err == nil {
		t.Error("a name without a domain")
	}
}

// On this computer as it is (Windows 11 Pro here, Windows Server in CI),
// no local group that holds a sign-in group holds a refused privilege:
// the check refuses no ordinary computer.
func TestLocalGroupsWithSignInGroupsReal(t *testing.T) {
	groups, err := readLocalGroups()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) == 0 {
		t.Fatal("no local group read")
	}
	type pair struct{ g, m *windows.SID }
	var with []pair
	users := false
	for _, g := range groups {
		for _, m := range g.Members {
			if implicitGroup(m) {
				with = append(with, pair{g.SID, m})
				users = users || g.SID.String() == "S-1-5-32-545"
			}
		}
	}
	if !users {
		t.Error("Users holds no sign-in group: its members were not read")
	}
	for _, p := range with {
		rights, err := accountRights(p.g)
		if err != nil && strings.Contains(err.Error(), "0xc0000022") {
			t.Skipf("reading rights needs an administrator (CI's elevated step): %v", err)
		}
		if err != nil {
			t.Fatalf("the rights of %s: %v", p.g, err)
		}
		t.Logf("%s holds %s; its rights: %v", p.g, p.m, rights)
		for _, r := range rights {
			for _, refused := range PrivilegesRefused {
				if strings.EqualFold(r, refused) {
					t.Errorf("%s, which holds %s, holds %s", p.g, p.m, r)
				}
			}
		}
	}
}

// The check's command line: the program quoted, member-check, the SID
// and nothing else; a leftover's is read back only in that exact form.
func TestCheckCommandLine(t *testing.T) {
	const p = `C:\Program Files\VettID\work\vettid-agent.exe`
	const sid = "S-1-5-21-7-8-9-1105"
	line := checkCommandLine(p, sid)
	if want := `"` + p + `" member-check --sid ` + sid; line != want {
		t.Errorf("%s, want %s", line, want)
	}
	if gp, gs, ok := parseCheckCommandLine(line); !ok || gp != p || gs != sid {
		t.Errorf("read back: %q %q %v", gp, gs, ok)
	}
	for _, bad := range []string{
		p + ` member-check --sid ` + sid,
		`"` + p + ` member-check --sid ` + sid,
		`"" member-check --sid ` + sid,
		`"` + p + `" service --name work`,
		`"` + p + `" member-check --sid x`,
		`"` + p + `" member-check --sid ` + sid + ` --test-hold 1m`,
		`"` + p + `" member-check --sid ` + sid + ` "x"`,
		`"` + p + `" member-check  --sid ` + sid,
	} {
		if gp, gs, ok := parseCheckCommandLine(bad); ok && checkCommandLine(gp, gs) == bad {
			t.Errorf("%s taken for a check's", bad)
		}
	}
	// A leftover's program: an installed connector's only.
	pf, err := knownFolder(windows.FOLDERID_ProgramFiles)
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{
		pf + `\VettID\work\vettid-agent.exe`:        true,
		pf + `\VETTID\work\VETTID-AGENT.EXE`:        true,
		pf + `\VettID\work\other.exe`:               false,
		pf + `\VettID\COM1\vettid-agent.exe`:        false,
		pf + `\VettID\vettid-agent.exe`:             false,
		pf + `\Other\work\vettid-agent.exe`:         false,
		`C:\Users\bob\Downloads\vettid-agent.exe`:   false,
		`vettid-agent.exe`:                          false,
		pf + `\VettID\work\sub\..\vettid-agent.exe`: false,
	} {
		if got := leftoverProgramOK(p); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}

// A process that doesn't end within the bound is an error, never taken
// as ended; one that ends is not.
func TestEndProcessNotEnded(t *testing.T) {
	cmd := exec.Command(`C:\Windows\System32\PING.EXE`, "-n", "30", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	old := memberCheckSettle
	t.Cleanup(func() { memberCheckSettle = old })
	memberCheckSettle = time.Second
	// Without the right to end it, the process goes on.
	p, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	err = endProcess(p)
	windows.CloseHandle(p)
	if err == nil || !strings.Contains(err.Error(), "did not end within 1s") {
		t.Errorf("not ended: %v", err)
	}
	p, err = windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(p)
	if err := endProcess(p); err != nil {
		t.Errorf("ended: %v", err)
	}
}

// A refused logon's substatus crosses the check service: the reason names
// the restriction it gives, while the text shown (A or B) still follows
// the status, so a substatus never makes a refusal read as "no domain
// controller". A substatus Windows has no error for is not carried.
func TestLogonSubstatus(t *testing.T) {
	const restriction, disabled, noLogonServers = 1327, 1331, 1311
	refused := func(le logonError) error { return fmt.Errorf("%w: %w", ErrTokenNotBuilt, le) }
	for _, c := range []struct {
		name     string
		le       logonError
		code     uint32
		text, in string // words of the text shown, and of its reason
	}{
		{"restriction, disabled", logonError{pkg: "Kerberos", status: restriction, sub: disabled},
			codeTokenSubBase | restriction<<12 | disabled, "and Windows refused", "(the account is disabled)"},
		{"no logon servers, disabled", logonError{pkg: "Kerberos", status: noLogonServers, sub: disabled},
			codeTokenSubBase | noLogonServers<<12 | disabled, "no domain controller could be reached", ", error 1311)"},
		{"restriction, a substatus saying no logon servers", logonError{pkg: "Kerberos", status: restriction, sub: noLogonServers},
			codeTokenSubBase | restriction<<12 | noLogonServers, "and Windows refused", "error 1311"},
		{"a substatus with no Windows error", logonError{pkg: "Kerberos", status: restriction, rawSub: 0xC0FFFFFF},
			codeTokenBase | restriction, "and Windows refused", "error 1327"},
		{"a substatus too large for the code", logonError{pkg: "Kerberos", status: restriction, sub: 0x1000},
			codeTokenBase | restriction, "and Windows refused", "error 1327"},
		// A status above 0xFFF is carried whole, the substatus dropped; it
		// is never cut to another error (8453 & 0xFFF would be 261).
		{"a status above 0xFFF, with a substatus", logonError{pkg: "Kerberos", status: 8453, sub: disabled},
			codeTokenBase | 8453, "and Windows refused", "error 8453"},
		{"no logon servers, a substatus above 0xFFF", logonError{pkg: "Kerberos", status: noLogonServers, sub: 0x2000},
			codeTokenBase | noLogonServers, "no domain controller could be reached", "error 1311"},
		{"a status that cut to 12 bits would read as 1311", logonError{pkg: "Kerberos", status: 0x1000 | noLogonServers, sub: disabled},
			codeTokenBase | 0x1000 | noLogonServers, "and Windows refused", "error 5407"},
	} {
		code := verdictCode(refused(c.le))
		if code != c.code {
			t.Errorf("%s: code %#x, want %#x", c.name, code, c.code)
			continue
		}
		back := verdictError(code)
		if !errors.Is(back, ErrTokenNotBuilt) {
			t.Errorf("%s: back as %v", c.name, back)
			continue
		}
		text := Refusal(back, dom.Name)
		if !strings.Contains(text, c.text) || !strings.Contains(text, c.in) {
			t.Errorf("%s: %q, want %q and %q", c.name, text, c.text, c.in)
		}
		if c.text == "no domain controller could be reached" && strings.Contains(text, "1331") {
			t.Errorf("%s: the substatus with no controller reached: %q", c.name, text)
		}
	}
	// Codes of the substatus form with a part missing are no verdict.
	for _, code := range []uint32{codeTokenSubBase, codeTokenSubBase | disabled, codeTokenSubBase | restriction<<12} {
		if err := verdictError(code); !errors.Is(err, ErrNotChecked) || !strings.Contains(err.Error(), "no verdict") {
			t.Errorf("%#x: %v", code, err)
		}
	}
	// Windows' own mapping: STATUS_ACCOUNT_RESTRICTION with
	// STATUS_ACCOUNT_DISABLED; and a substatus it has no error for.
	le := newLogonError("Kerberos", 0xC000006E, 0xC0000072)
	if le.status != restriction || le.sub != disabled || !strings.Contains(le.Error(), windows.Errno(disabled).Error()) {
		t.Errorf("mapped: %+v, %v", le, le)
	}
	le = newLogonError("Kerberos", 0xC000006E, 0xC0FFFFFF)
	if le.sub != 0 || le.rawSub != 0xC0FFFFFF || !strings.Contains(le.Error(), "0xc0ffffff") {
		t.Errorf("unmapped: %+v, %v", le, le)
	}
	if le = newLogonError("Kerberos", 0xC000006E, 0); le.sub != 0 || le.rawSub != 0 {
		t.Errorf("none: %+v", le)
	}
}

// A domain member's token: in a take-over group through a group of its
// token, or itself; and the verdict crosses the service and is named
// again by the installer.
func TestTakeOverToken(t *testing.T) {
	for _, c := range []struct {
		name   string
		edit   func(*fake, *tokenFacts)
		detail string
	}{
		{"through a domain group", func(f *fake, tf *tokenFacts) {
			hv := hyperV
			hv.members = []string{"S-1-5-21-7-8-9-1200"}
			f.takeover = []fakeTakeOver{hv}
			f.names["S-1-5-21-7-8-9-1200"] = `DOM\devs`
			tf.Groups = append(tf.Groups, tokenGroup{SID: mustSID(t, "S-1-5-21-7-8-9-1200"), Attributes: windows.SE_GROUP_ENABLED})
		}, `through DOM\devs`},
		{"the alias in its token, no member matched", func(f *fake, tf *tokenFacts) {
			f.takeover = []fakeTakeOver{docker}
			tf.Groups = append(tf.Groups, tokenGroup{SID: mustSID(t, docker.sid), Attributes: windows.SE_GROUP_ENABLED})
		}, "through one of its groups"},
		{"itself", func(f *fake, _ *tokenFacts) {
			d := docker
			d.members = []string{dom.SID}
			f.takeover = []fakeTakeOver{d}
		}, "directly"},
	} {
		f := install(t)
		tf := domFacts(t)
		c.edit(f, &tf)
		err := checkTokenFacts(dom, mustSID(t, dom.SID), tf, nil, tgsOf(t, f))
		var to takeOverError
		if !errors.As(err, &to) || to.Detail != c.detail {
			t.Errorf("%s: %v", c.name, err)
		}
		// Across the service and back.
		back := verdictError(verdictCode(err))
		var bto takeOverError
		if !errors.As(back, &bto) || bto.index != to.index || bto.how != to.how {
			t.Errorf("%s: back as %v", c.name, back)
		}
	}

	// The installer names the group as Windows does. Through one of the
	// member's groups, it names none: which one is not known here, and an
	// account in the group is not a group to remove.
	f := install(t)
	hv := hyperV
	hv.name = "Hyper-V-Administratoren"
	hv.members = []string{"S-1-5-21-7-8-9-1200", "S-1-5-21-7-8-9-1105"}
	f.takeover = []fakeTakeOver{hv}
	f.names["S-1-5-21-7-8-9-1200"] = `DOM\devs`
	f.names["S-1-5-21-7-8-9-1105"] = `DOM\carol`
	local := mustSID(t, "S-1-5-21-1-2-3")
	err := nameTakeOver(verdictError(codeTakeOverBase|1<<8|takeOverThroughOwn), dom, local)
	var to takeOverError
	if !errors.As(err, &to) || to.Group != "Hyper-V-Administratoren" || to.Detail != "through one of its groups" || to.What != "" {
		t.Errorf("through its groups: %+v (%v)", to, err)
	}
	if strings.Contains(RefusalFor(err, dom.Name, ActUpgrade), "carol") || strings.Contains(RefusalFor(err, dom.Name, ActUpgrade), "devs") {
		t.Errorf("names another account or group: %s", RefusalFor(err, dom.Name, ActUpgrade))
	}
	// A group every signed-in account is in: named when it is the only
	// one of its kind in the group.
	hv.members = []string{"S-1-5-21-7-8-9-1105", "S-1-5-4"}
	f.takeover = []fakeTakeOver{hv}
	f.names["S-1-5-4"] = `NT AUTHORITY\INTERACTIVE`
	err = nameTakeOver(verdictError(codeTakeOverBase|1<<8|takeOverThroughSign), dom, local)
	if !errors.As(err, &to) || to.Detail != `through NT AUTHORITY\INTERACTIVE, which an account signed in at this computer is in` || to.What != `NT AUTHORITY\INTERACTIVE` {
		t.Errorf("one sign-in group: %+v", to)
	}
	hv.members = append(hv.members, "S-1-5-2")
	f.takeover = []fakeTakeOver{hv}
	err = nameTakeOver(verdictError(codeTakeOverBase|1<<8|takeOverThroughSign), dom, local)
	if !errors.As(err, &to) || to.Detail != "through a group that accounts are in by how they sign in or run" || to.What != "" {
		t.Errorf("two sign-in groups: %+v", to)
	}
	err = nameTakeOver(verdictError(codeTakeOverBase|2<<8|takeOverDirectly), dom, local)
	if !errors.As(err, &to) || to.Group != "docker-users" || to.What != dom.Name {
		t.Errorf("directly, docker-users not present: %+v", to)
	}
	// Codes outside the list are no verdict.
	for _, code := range []uint32{codeTakeOverBase, codeTakeOverBase | 3<<8 | 1, codeTakeOverBase | 1<<8, codeTakeOverBase | 1<<8 | 5} {
		if err := verdictError(code); !errors.Is(err, ErrNotChecked) {
			t.Errorf("%#x: %v", code, err)
		}
	}
}

// statusSeq makes serviceStatus answer with states, one per call, the
// last one again once they run out.
func statusSeq(t *testing.T, states ...windows.SERVICE_STATUS_PROCESS) *int {
	t.Helper()
	old := serviceStatus
	t.Cleanup(func() { serviceStatus = old })
	calls := 0
	serviceStatus = func(windows.Handle) (windows.SERVICE_STATUS_PROCESS, error) {
		i := min(calls, len(states)-1)
		calls++
		return states[i], nil
	}
	return &calls
}

// A process is taken as the check's only while the service is running or
// paused with that process: a stopping or starting service's process ID
// may be reused, so it is not taken.
func TestOpenCheckProcessStates(t *testing.T) {
	self := windows.GetCurrentProcessId()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		state uint32
		pid   uint32
		taken bool
	}{
		{windows.SERVICE_RUNNING, self, true},
		{windows.SERVICE_PAUSED, self, true},
		{windows.SERVICE_RUNNING, self + 4, false},
		{windows.SERVICE_STOP_PENDING, self, false},
		{windows.SERVICE_START_PENDING, self, false},
		{windows.SERVICE_PAUSE_PENDING, self, false},
		{windows.SERVICE_CONTINUE_PENDING, self, false},
		{windows.SERVICE_STOPPED, self, false},
	} {
		statusSeq(t, windows.SERVICE_STATUS_PROCESS{CurrentState: c.state, ProcessId: c.pid})
		p, err := openCheckProcess(0, self, exe)
		if err != nil || (p != 0) != c.taken {
			t.Errorf("state %d, pid %d: %v, %v", c.state, c.pid, p, err)
		}
		if p != 0 {
			windows.CloseHandle(p)
		}
	}
}

// A verdict is taken only before the installer's deadline, read after
// the status, and only from a check whose process was held.
func TestAwaitVerdict(t *testing.T) {
	stopped := windows.SERVICE_STATUS_PROCESS{CurrentState: windows.SERVICE_STOPPED,
		Win32ExitCode: uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR), ServiceSpecificExitCode: codePassed}
	oldRel := releaseCheck
	t.Cleanup(func() { releaseCheck = oldRel })
	released := 0
	releaseCheck = func(windows.Handle, *windows.SERVICE_STATUS) error { released++; return nil }

	// Past the deadline when the verdict is read: not taken.
	statusSeq(t, stopped)
	held := windows.Handle(1) // held; not touched here
	if code, err := awaitVerdict(0, "", time.Now().Add(-time.Millisecond), &held); err == nil || code != 0 || !strings.Contains(err.Error(), "did not end within") {
		t.Errorf("past the deadline: %#x, %v", code, err)
	}
	// Within it: taken.
	if code, err := awaitVerdict(0, "", time.Now().Add(time.Minute), &held); err != nil || code != codePassed {
		t.Errorf("within the deadline: %#x, %v", code, err)
	}
	// Stopped before its process was held: never a verdict.
	var none windows.Handle
	if code, err := awaitVerdict(0, "", time.Now().Add(time.Minute), &none); err == nil || code != 0 || !strings.Contains(err.Error(), "before its process was held") {
		t.Errorf("not held: %#x, %v", code, err)
	}
	// Running as this process: held, told it may answer, then its verdict.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	running := windows.SERVICE_STATUS_PROCESS{CurrentState: windows.SERVICE_RUNNING, ProcessId: windows.GetCurrentProcessId()}
	statusSeq(t, running, running, stopped)
	var p windows.Handle
	code, err := awaitVerdict(0, exe, time.Now().Add(time.Minute), &p)
	if p != 0 {
		windows.CloseHandle(p)
	}
	if err != nil || code != codePassed || p == 0 || released != 1 {
		t.Errorf("held: %#x, %v, held %v, released %d", code, err, p, released)
	}
}

// A service running or paused with no process ID is not taken as one
// whose process has ended.
func TestFindCheckProcessNoPID(t *testing.T) {
	old := memberCheckSettle
	t.Cleanup(func() { memberCheckSettle = old })
	memberCheckSettle = 300 * time.Millisecond
	for _, state := range []uint32{windows.SERVICE_RUNNING, windows.SERVICE_PAUSED} {
		statusSeq(t, windows.SERVICE_STATUS_PROCESS{CurrentState: state})
		if p, err := findCheckProcess(0, ""); p != 0 || err == nil || !strings.Contains(err.Error(), "no process ID") {
			t.Errorf("state %d: %v, %v", state, p, err)
		}
	}
	statusSeq(t, windows.SERVICE_STATUS_PROCESS{CurrentState: windows.SERVICE_STOPPED})
	if p, err := findCheckProcess(0, ""); p != 0 || err != nil {
		t.Errorf("stopped: %v, %v", p, err)
	}
}

// A check service an earlier run already marked for deletion is not
// waited for again, and the note says only what was seen.
func TestEndAndDeleteMarked(t *testing.T) {
	oldDel, oldExists, oldSettle := deleteCheckService, serviceExists, memberCheckSettle
	t.Cleanup(func() { deleteCheckService, serviceExists, memberCheckSettle = oldDel, oldExists, oldSettle })
	memberCheckSettle = 30 * time.Second
	statusSeq(t, windows.SERVICE_STATUS_PROCESS{CurrentState: windows.SERVICE_STOPPED})
	deleteCheckService = func(windows.Handle) error { return windows.ERROR_SERVICE_MARKED_FOR_DELETE }
	serviceExists = func(string) (bool, error) { return true, nil }
	start := time.Now()
	note, err := endAndDelete(0, "VettIDMemberCheck-0123456789abcdef", "", 0)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("waited %s", took)
	}
	want := "The member-check service VettIDMemberCheck-0123456789abcdef is marked for deletion, but Windows still lists it; it goes once nothing holds it open, or at the next restart."
	if err != nil || note != want {
		t.Errorf("note %q, %v", note, err)
	}
	serviceExists = func(string) (bool, error) { return false, nil }
	if note, err := endAndDelete(0, "VettIDMemberCheck-0123456789abcdef", "", 0); err != nil || note != "" {
		t.Errorf("gone: %q, %v", note, err)
	}
}

// A check service still listed is named once per operation, however
// often the leftovers are removed in it; another one is still named, and
// a new operation names it again. Outside one, every call names it.
func TestLeftoverNotedOnce(t *testing.T) {
	oldLeft, oldRemove := checkServicesLeft, removeLeftCheckService
	t.Cleanup(func() { checkServicesLeft, removeLeftCheckService = oldLeft, oldRemove })
	end := beginNotes()
	left := []string{"VettIDMemberCheck-test-a"}
	checkServicesLeft = func() ([]string, error) { return left, nil }
	removeLeftCheckService = func(n string) (string, error) { return "still listed: " + n + ".", nil }
	if note, err := RemoveMemberCheckService(); err != nil || note != "still listed: VettIDMemberCheck-test-a." {
		t.Fatalf("first: %q, %v", note, err)
	}
	if note, err := RemoveMemberCheckService(); err != nil || note != "" {
		t.Errorf("second: %q, %v", note, err)
	}
	left = append(left, "VettIDMemberCheck-test-b")
	if note, err := RemoveMemberCheckService(); err != nil || note != "still listed: VettIDMemberCheck-test-b." {
		t.Errorf("another: %q, %v", note, err)
	}
	end()
	end = beginNotes()
	if note, err := RemoveMemberCheckService(); err != nil || note != "still listed: VettIDMemberCheck-test-a. still listed: VettIDMemberCheck-test-b." {
		t.Errorf("a new operation: %q, %v", note, err)
	}
	end()
	for i := 0; i < 2; i++ {
		if note, err := RemoveMemberCheckService(); err != nil || note != "still listed: VettIDMemberCheck-test-a. still listed: VettIDMemberCheck-test-b." {
			t.Errorf("outside an operation, call %d: %q, %v", i, note, err)
		}
	}
}

// MemberCheckServicesLeft keeps Windows' error, wrapped, whether opening
// the service manager or listing fails: status tells access denied apart
// by it. It picks the check services out of the list, whatever the case.
func TestMemberCheckServicesLeftErrors(t *testing.T) {
	oldOpen, oldList := scmOpenList, scmList
	t.Cleanup(func() { scmOpenList, scmList = oldOpen, oldList })
	scmOpenList = func() (windows.Handle, error) { return 0, windows.ERROR_ACCESS_DENIED }
	if _, err := MemberCheckServicesLeft(); !errors.Is(err, windows.ERROR_ACCESS_DENIED) || !strings.HasPrefix(err.Error(), "the service manager: ") {
		t.Errorf("open: %v", err)
	}
	scmOpenList = func() (windows.Handle, error) { return 0, nil }
	scmList = func(windows.Handle) ([]string, error) { return nil, windows.ERROR_ACCESS_DENIED }
	if _, err := MemberCheckServicesLeft(); !errors.Is(err, windows.ERROR_ACCESS_DENIED) || !strings.HasPrefix(err.Error(), "listing the services: ") {
		t.Errorf("list: %v", err)
	}
	scmList = func(windows.Handle) ([]string, error) {
		return []string{"Spooler", "VETTID-AGENT-MEMBER-CHECK-0123", "vettid-agent-member-check-abcd", "vettid-agent-x"}, nil
	}
	if left, err := MemberCheckServicesLeft(); err != nil || strings.Join(left, ",") != "VETTID-AGENT-MEMBER-CHECK-0123,vettid-agent-member-check-abcd" {
		t.Errorf("list: %v %v", left, err)
	}
}
