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

// Beside a program only, an owner that is another Windows service passes
// (the owner's a, Ground Control #21680); the connector's own service, a
// changeable entry, and the strict check (the program and its folders)
// still refuse.
func TestAdminOnlyOwnedByOtherService(t *testing.T) {
	const own = "S-1-5-80-1-2-3-4-5"
	const other = "S-1-5-80-3893474178-2562712516-324399186-2343250756-2176344804"
	const admins = "(A;;FA;;;BA)(A;;FA;;;SY)"
	beside := OtherService(own)
	if err := AdminOnlyOwnedBy(sd(t, "O:"+other+"D:P"+admins+"(A;;0x1200a9;;;BU)"), ownRights, beside); err != nil {
		t.Errorf("a file owned by another service: %v", err)
	}
	if err := AdminOnlyOwnedBy(sd(t, "O:"+own+"D:P"+admins), ownRights, beside); err == nil || !strings.Contains(err.Error(), "is owned by "+own) {
		t.Errorf("a file owned by the connector's own service: %v", err)
	}
	if err := AdminOnlyOwnedBy(sd(t, "O:"+other+"D:P"+admins+"(A;;0x2;;;BU)"), ownRights, beside); err == nil || !strings.Contains(err.Error(), "can be changed by S-1-5-32-545") {
		t.Errorf("a service-owned file Users may change: %v", err)
	}
	if err := AdminOnlyOwnedBy(sd(t, "O:S-1-5-21-1-2-3-1001D:P"+admins), ownRights, beside); err == nil || !strings.Contains(err.Error(), "is owned by") {
		t.Errorf("a file owned by a user: %v", err)
	}
	// The program and its folders get the strict check: no service owner.
	if err := AdminOnly(sd(t, "O:"+other+"D:P"+admins), ownRights); err == nil || !strings.Contains(err.Error(), "is owned by "+other) {
		t.Errorf("the strict check took a service owner: %v", err)
	}
}

// Beside a program, a file another service owns may give that same
// service change rights (the owner's a, Ground Control #21715); a
// different service, ours, or anyone else still refuses, and the strict
// check is unchanged.
func TestAdminOnlyOwningServiceEntry(t *testing.T) {
	const own = "S-1-5-80-1-2-3-4-5"
	const other = "S-1-5-80-3893474178-2562712516-324399186-2343250756-2176344804"
	const third = "S-1-5-80-9-8-7-6-5"
	const admins = "(A;;FA;;;BA)(A;;FA;;;SY)"
	beside := OtherService(own)
	if err := AdminOnlyOwnedBy(sd(t, "O:"+other+"D:P"+admins+"(A;;0xd0156;;;"+other+")"), ownRights, beside); err != nil {
		t.Errorf("the owning service's own change entry: %v", err)
	}
	if err := AdminOnlyOwnedBy(sd(t, "O:"+other+"D:P"+admins+"(A;;0x2;;;"+third+")"), ownRights, beside); err == nil || !strings.Contains(err.Error(), "can be changed by "+third) {
		t.Errorf("a different service's change entry: %v", err)
	}
	if err := AdminOnlyOwnedBy(sd(t, "O:"+other+"D:P"+admins+"(A;;0x2;;;"+own+")"), ownRights, beside); err == nil || !strings.Contains(err.Error(), "can be changed by "+own) {
		t.Errorf("our own service's change entry: %v", err)
	}
	// Strict: the program and its folders take neither the owner nor its entry.
	if err := AdminOnly(sd(t, "O:BAD:P"+admins+"(A;;0x2;;;"+other+")"), ownRights); err == nil || !strings.Contains(err.Error(), "can be changed by "+other) {
		t.Errorf("the strict check took a service's entry: %v", err)
	}
}
