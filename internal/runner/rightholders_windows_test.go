//go:build windows

package runner

import (
	"os/user"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// MicrosoftAccountLinked answers for the signed-in user's own SID; a
// linked user's token holds a Microsoft account's SID. No address is read.
func TestMicrosoftAccountLinkedReal(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	me, err := windows.StringToSid(u.Uid)
	if err != nil {
		t.Fatal(err)
	}
	name := u.Username[strings.LastIndex(u.Username, `\`)+1:]
	linked, err := MicrosoftAccountLinked(name)
	if err != nil {
		t.Skipf("not a local user here: %v", err)
	}
	// The name still gives this user's SID.
	if now, _, _, err := windows.LookupSID("", u.Username); err != nil || !now.Equals(me) {
		t.Fatalf("the name gives %v (%v), not %v", now, err, me)
	}
	if !linked {
		t.Logf("not linked")
		return
	}
	tg, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		t.Fatal(err)
	}
	ms := windows.SidIdentifierAuthority{Value: [6]byte{0, 0, 0, 0, 0, 11}}
	for _, g := range tg.AllGroups() {
		if g.Sid.IdentifierAuthority() == ms {
			t.Logf("linked; the token holds a Microsoft account's SID")
			return
		}
	}
	t.Errorf("linked, but the token holds no Microsoft account's SID")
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
