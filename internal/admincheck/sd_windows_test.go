//go:build windows

package admincheck

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
)

// The rights of internal/run's walk: any change for the object itself, only
// what replaces it for a folder above.
const (
	ownRights    = 0x2 | 0x4 | 0x40 | 0x10 | 0x100 | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER
	parentRights = 0x40 | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER
)

// A service SID like the connector's own (NT SERVICE\vettid-agent-x).
var serviceSID = channel.ServiceSID("vettid-agent-x")

func sd(t *testing.T, sddl string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	d, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("%s: %v", sddl, err)
	}
	return d
}

func TestTrustedInstallerSID(t *testing.T) {
	if got := channel.ServiceSID("TrustedInstaller"); got != TrustedInstallerSID {
		t.Fatalf("%s, want %s", got, TrustedInstallerSID)
	}
}

func TestAdminOnly(t *testing.T) {
	const admins = "(A;;FA;;;BA)(A;;FA;;;SY)"
	for _, c := range []struct {
		name, sddl string
		rights     uint32
		want       string // "" passes; otherwise a part of the refusal
	}{
		{"admins, users read", "O:BAD:P" + admins + "(A;;0x1200a9;;;BU)", ownRights, ""},
		{"owned by SYSTEM", "O:SYD:P" + admins, ownRights, ""},
		{"owned by TrustedInstaller", "O:" + TrustedInstallerSID + "D:P(A;;FA;;;" + TrustedInstallerSID + ")" + admins + "(A;;0x1200a9;;;BU)", ownRights, ""},
		{"users may add a file", "O:BAD:P" + admins + "(A;;0x2;;;BU)", ownRights, "can be changed by S-1-5-32-545"},
		{"users may add a folder, checked as a parent", "O:BAD:P" + admins + "(A;;0x6;;;BU)", parentRights, ""},
		{"users may delete a child, as a parent", "O:BAD:P" + admins + "(A;;0x40;;;BU)", parentRights, "can be changed by S-1-5-32-545"},
		{"generic all to users", "O:BAD:P" + admins + "(A;;GA;;;BU)", parentRights, "can be changed by S-1-5-32-545"},
		{"generic write to authenticated users", "O:BAD:P" + admins + "(A;;GW;;;AU)", ownRights, "can be changed by S-1-5-11"},
		{"modify for the member's interactive logon", "O:BAD:P" + admins + "(A;;0x1301bf;;;IU)", ownRights, "can be changed by S-1-5-4"},
		{"the service's own SID is not exempt", "O:BAD:P" + admins + "(A;;FA;;;" + serviceSID + ")", ownRights, "can be changed by " + serviceSID},
		{"an inherit-only entry doesn't count here", "O:BAD:P" + admins + "(A;OICIIO;FA;;;BU)", ownRights, ""},
		{"a deny entry is skipped", "O:BAD:P(D;;FA;;;BU)" + admins, ownRights, ""},
		{"owned by a user", "O:S-1-5-21-1-2-3-1001D:P" + admins, parentRights, "is owned by S-1-5-21-1-2-3-1001"},
		{"owned by a user, OWNER RIGHTS read only", "O:S-1-5-21-1-2-3-1001D:P" + admins + "(A;;0x1200a9;;;OW)", ownRights, ""},
		{"owned by a user, OWNER RIGHTS inherit-only", "O:S-1-5-21-1-2-3-1001D:P" + admins + "(A;OICIIO;0x1200a9;;;OW)", ownRights, "is owned by"},
		{"owned by a user, OWNER RIGHTS may change the access", "O:S-1-5-21-1-2-3-1001D:P" + admins + "(A;;WD;;;OW)", ownRights, "can be changed by S-1-3-4"},
		{"no access list", "O:BAD:NO_ACCESS_CONTROL", ownRights, "has no access list"},
		{"an empty access list", "O:BAD:P", ownRights, ""},
		{"a conditional entry", "O:BAD:P" + admins + "(XA;;FA;;;WD;(WIN://SYSAPPID Contains \"x\"))", ownRights, "doesn't know"},
		{"an object entry", "O:BAD:P" + admins + "(OA;;CC;bf967aba-0de6-11d0-a285-00aa003049e2;;BU)", ownRights, "doesn't know"},
	} {
		err := AdminOnly(sd(t, c.sddl), c.rights)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// The OWNER RIGHTS rule asks for an entry that limits the owner. The
// owner rule is checked after the entries, so an OWNER RIGHTS entry that
// grants WRITE_DAC is refused even when the rights checked leave it out.
func TestAdminOnlyOwnerRightsWithoutTheCheckedRights(t *testing.T) {
	d := sd(t, "O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;WD;;;OW)")
	if err := AdminOnly(d, 0x2); err == nil || !strings.Contains(err.Error(), "OWNER RIGHTS") {
		t.Fatalf("%v", err)
	}
}
