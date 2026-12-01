//go:build windows

package admincheck

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The rights of internal/run's walk.
const (
	ownRights    = ChangeRights
	parentRights = ReplaceRights
)

// A service SID of the connector's form (NT SERVICE\<name>, S-1-5-80-...).
const serviceSID = "S-1-5-80-1271035375-2958424543-3290713473-3466393013-1528346127"

func sd(t *testing.T, sddl string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	d, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("%s: %v", sddl, err)
	}
	return d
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
		{"owned by a user, locked by OWNER RIGHTS (no exception)", "O:S-1-5-21-1-2-3-1001D:P" + admins + "(A;;0x1200a9;;;OW)", ownRights, "is owned by S-1-5-21-1-2-3-1001"},
		{"owned by a user, OWNER RIGHTS inherit-only", "O:S-1-5-21-1-2-3-1001D:P" + admins + "(A;OICIIO;0x1200a9;;;OW)", ownRights, "is owned by"},
		{"owned by an administrator, OWNER RIGHTS may change the access", "O:BAD:P" + admins + "(A;;WD;;;OW)", ownRights, "can be changed by S-1-3-4"},
		{"no access list", "O:BAD:NO_ACCESS_CONTROL", ownRights, "has no access list"},
		{"no access list present", "O:BA", ownRights, "has no access list"},
		{"users may add a folder (0x4 alone)", "O:BAD:P" + admins + "(A;;0x4;;;BU)", ownRights, "can be changed by S-1-5-32-545"},
		{"users may take ownership, as a parent", "O:BAD:P" + admins + "(A;;WO;;;BU)", parentRights, "can be changed by S-1-5-32-545"},
		{"users may delete it, as a parent", "O:BAD:P" + admins + "(A;;SD;;;BU)", parentRights, "can be changed by S-1-5-32-545"},
		{"users may write extended attributes", "O:BAD:P" + admins + "(A;;0x10;;;BU)", ownRights, "can be changed by S-1-5-32-545"},
		{"users may write attributes", "O:BAD:P" + admins + "(A;;0x100;;;BU)", ownRights, "can be changed by S-1-5-32-545"},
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

// Beside a program (the owner's a, Ground Control #21737, and the lead's
// ruling, #21816): BA, SY, TI, LOCAL SERVICE, NETWORK SERVICE and a single
// Windows service not in the refused set may own a file or hold change
// rights in it; any user or group, ALL SERVICES, a refused service (ours,
// another pairing's connector), a SID under 80 of another shape, or an
// unknown SID refuses. With no refused set (the services couldn't be
// listed) every service SID refuses. The strict check (the program and its
// folders) takes none of the added ones.
func TestBesideProgram(t *testing.T) {
	const own = "S-1-5-80-1-2-3-4-5"
	const other = "S-1-5-80-3893474178-2562712516-324399186-2343250756-2176344804"
	// NT SERVICE\vettid-agent-x (channel.ServiceSID; admincheck can't
	// import channel, which imports it).
	const pairing = "S-1-5-80-2016873172-1994208115-311791448-4116578699-4223417879"
	const admins = "(A;;FA;;;BA)(A;;FA;;;SY)"
	beside := BesideProgram(map[string]bool{own: true, pairing: true})
	for _, sid := range []string{"BA", "SY", TrustedInstallerSID, "LS", "NS", other} {
		if err := AdminOnlyAllowing(sd(t, "O:"+sid+"D:P"+admins), ownRights, beside); err != nil {
			t.Errorf("owner %s: %v", sid, err)
		}
		if err := AdminOnlyAllowing(sd(t, "O:BAD:P"+admins+"(A;;0xd0156;;;"+sid+")"), ownRights, beside); err != nil {
			t.Errorf("a change entry for %s: %v", sid, err)
		}
	}
	for _, sid := range []string{own, pairing, "S-1-5-80-0", "S-1-5-80-1-2-3-4", "S-1-5-80-1-2-3-4-5-6",
		"S-1-5-21-1-2-3-1001", "BU", "AU", "WD", "IU", "S-1-5-99-1", "S-1-5-81-1-2-3-4-5"} {
		if err := AdminOnlyAllowing(sd(t, "O:"+sid+"D:P"+admins), ownRights, beside); err == nil || !strings.Contains(err.Error(), "is owned by") {
			t.Errorf("owner %s: %v", sid, err)
		}
		if err := AdminOnlyAllowing(sd(t, "O:BAD:P"+admins+"(A;;0x2;;;"+sid+")"), ownRights, beside); err == nil || !strings.Contains(err.Error(), "can be changed by") {
			t.Errorf("a change entry for %s: %v", sid, err)
		}
	}
	closed := BesideProgram(nil)
	for _, sid := range []string{other, TrustedInstallerSID, "LS", "NS"} {
		err := AdminOnlyAllowing(sd(t, "O:BAD:P"+admins+"(A;;0x2;;;"+sid+")"), ownRights, closed)
		if (sid == other) != (err != nil) {
			t.Errorf("no refused set, a change entry for %s: %v", sid, err)
		}
	}
	for _, sid := range []string{"LS", "NS", other} {
		if err := AdminOnly(sd(t, "O:"+sid+"D:P"+admins), ownRights); err == nil {
			t.Errorf("the strict check took owner %s", sid)
		}
		if err := AdminOnly(sd(t, "O:BAD:P"+admins+"(A;;0x2;;;"+sid+")"), parentRights|ownRights); err == nil {
			t.Errorf("the strict check took a change entry for %s", sid)
		}
	}
}
