//go:build windows

package runner

import (
	"os/user"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The Microsoft account a signed-in user is linked to is the name Windows
// gives its token's S-1-11 SID. Neither name is printed.
func TestInternetPrincipalMatchesToken(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	name := u.Username[strings.LastIndex(u.Username, `\`)+1:]
	p, err := InternetPrincipal(name)
	if err != nil {
		t.Skipf("not a local user here: %v", err)
	}
	if p == "" {
		t.Skip("not a Microsoft account here")
	}
	groups := windows.GetCurrentProcessToken()
	tg, err := groups.GetTokenGroups()
	if err != nil {
		t.Fatal(err)
	}
	ms := windows.SidIdentifierAuthority{Value: [6]byte{0, 0, 0, 0, 0, 11}}
	found := 0
	for _, g := range tg.AllGroups() {
		if g.Sid.IdentifierAuthority() != ms {
			continue
		}
		acct, _, _, err := g.Sid.LookupAccount("")
		if err == nil && strings.EqualFold(acct, p) {
			found++
		}
	}
	if found != 1 {
		t.Errorf("the token's Microsoft account SIDs named as its principal: %d, want 1", found)
	}
}

// RightHolders reads who is given a right; Administrators holds
// SeBackupPrivilege on every Windows.
func TestRightHoldersReal(t *testing.T) {
	hs, err := RightHolders("SeBackupPrivilege")
	if err != nil {
		if !windows.GetCurrentProcessToken().IsElevated() {
			t.Skipf("needs elevation: %v", err)
		}
		t.Fatal(err)
	}
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	for _, h := range hs {
		if h.Equals(admins) {
			return
		}
	}
	t.Errorf("Administrators not among %d holders", len(hs))
}
