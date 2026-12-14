//go:build windows

package taskdeny

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

const runnerSID = "S-1-5-21-1-2-3-2001"

// The folders' real lists (System32\Tasks, Tasks), as Windows 11 has
// them, with the deny entry in each place it may be.
const (
	sys32 = "(A;OICIIO;FA;;;CO)(A;CI;FW;;;AU)(A;CI;FA;;;SY)(A;OI;0x1f019f;;;SY)(A;CI;FW;;;LS)(A;CI;FW;;;NS)(A;OI;0x1f019f;;;BA)(A;CI;FA;;;BA)"
	tasks = "(A;OICIIO;GA;;;CO)(A;;0x1200ab;;;AU)(A;OICIIO;GA;;;SY)(A;;FA;;;SY)(A;OICIIO;GA;;;BA)(A;;FA;;;BA)"
)

// A deny entry passes only explicit, for the account, denying all of
// Mask, on the folder and its subfolders, before every allow entry.
func TestDenies(t *testing.T) {
	sid, _ := windows.StringToSid(runnerSID)
	for _, c := range []struct {
		name, dacl string
		ok         bool
	}{
		{"System32\\Tasks, denied", "D:PAI(D;CI;0x40116;;;" + runnerSID + ")" + sys32, true},
		{"Tasks, denied", "D:PAI(D;CI;0x40116;;;" + runnerSID + ")" + tasks, true},
		{"more rights denied", "D:PAI(D;OICI;FA;;;" + runnerSID + ")" + sys32, true},
		{"after another account's deny", "D:PAI(D;CI;0x40116;;;S-1-5-21-1-2-3-2002)(D;CI;0x40116;;;" + runnerSID + ")" + sys32, true},
		{"none", "D:PAI" + sys32, false},
		{"another account's only", "D:PAI(D;CI;0x40116;;;S-1-5-21-1-2-3-2002)" + sys32, false},
		{"after an allow", "D:PAI(A;CI;FW;;;AU)(D;CI;0x40116;;;" + runnerSID + ")", false},
		{"not WRITE_DAC", "D:PAI(D;CI;0x116;;;" + runnerSID + ")" + sys32, false},
		{"not adding folders", "D:PAI(D;CI;0x40112;;;" + runnerSID + ")" + sys32, false},
		{"the folder only", "D:PAI(D;;0x40116;;;" + runnerSID + ")" + sys32, false},
		{"its subfolders only", "D:PAI(D;CIIO;0x40116;;;" + runnerSID + ")" + sys32, false},
		{"inherited", "D:AI(D;CIID;0x40116;;;" + runnerSID + ")" + sys32, false},
		{"no list", "D:NO_ACCESS_CONTROL", false},
	} {
		sd, err := windows.SecurityDescriptorFromString("O:SYG:SY" + c.dacl)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err := denies(sd, sid); (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok %v", c.name, err, c.ok)
		}
	}
}

// The folders are named from the Windows folder.
func TestFolders(t *testing.T) {
	f, err := Folders()
	if err != nil {
		t.Fatal(err)
	}
	root := os.Getenv("SystemRoot")
	if len(f) != 2 || !strings.EqualFold(f[0], root+`\System32\Tasks`) || !strings.EqualFold(f[1], root+`\Tasks`) {
		t.Errorf("%q", f)
	}
}

// Check reads the real folders: an account that has no entry is
// ErrMissing (the folders are readable to an authenticated user).
func TestCheckUndenied(t *testing.T) {
	sid, _ := windows.StringToSid(runnerSID)
	if err := Check(sid); !errors.Is(err, ErrMissing) {
		t.Errorf("%v", err)
	}
}

// Add, Check, Remove on the real folders, for a throwaway SID that no
// account has: the other entries and the protection are as before, and
// Add twice adds one entry. Elevated, CI only: it changes Windows' task
// folders.
func TestAddRemove(t *testing.T) {
	if os.Getenv("VETTID_AGENT_TEST_OTHER_USER") != "1" {
		t.Skip("set VETTID_AGENT_TEST_OTHER_USER=1 to change the task folders (CI only)")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("needs an elevated process")
	}
	sid, _ := windows.StringToSid("S-1-5-21-424242-424242-424242-4242")
	folders, err := Folders()
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]string{}
	for _, f := range folders {
		sd, err := windows.GetNamedSecurityInfo(f, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		before[f] = sd.String()
		t.Logf("%s: %s", f, sd)
	}
	t.Cleanup(func() { _ = Remove(sid) })
	for i := 0; i < 2; i++ {
		if err := Add(sid); err != nil {
			t.Fatalf("Add %d: %v", i+1, err)
		}
	}
	if err := Check(sid); err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, f := range folders {
		if n, err := entries(f, sid); err != nil || n != 1 {
			t.Errorf("%s: %d entries, %v", f, n, err)
		}
	}
	if err := Remove(sid); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := Check(sid); !errors.Is(err, ErrMissing) {
		t.Errorf("Check after Remove: %v", err)
	}
	for _, f := range folders {
		sd, err := windows.GetNamedSecurityInfo(f, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		if sd.String() != before[f] {
			t.Errorf("%s changed: %s, was %s", f, sd, before[f])
		}
	}
}

// drop takes away a deny entry (and an allow entry) for the SID on a
// folder this user owns, leaving the list as it was, protected or not;
// with none there, it changes nothing.
func TestDrop(t *testing.T) {
	sid, err := windows.StringToSid("S-1-5-21-424242-424242-424242-4243")
	if err != nil {
		t.Fatal(err)
	}
	for _, protected := range []bool{false, true} {
		dir := t.TempDir()
		if protected {
			sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)")
			if err != nil {
				t.Fatal(err)
			}
			dacl, _, _ := sd.DACL()
			if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
				t.Fatal(err)
			}
		}
		sddl := func() string {
			sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
			if err != nil {
				t.Fatal(err)
			}
			// The list only; Windows marks a list it writes auto-inherited
			// (AI), which changes no entry.
			s := sd.String()
			if i := strings.Index(s, "D:"); i >= 0 {
				s = s[i:]
			}
			return strings.Replace(strings.Replace(s, "D:PAI", "D:P", 1), "D:AI", "D:", 1)
		}
		before := sddl()
		if err := drop(dir, sid); err != nil || sddl() != before {
			t.Errorf("protected %v, nothing to drop: %v\n%s\n%s", protected, err, before, sddl())
		}
		// The allow entry first: a grant takes back a deny's rights.
		for _, mode := range []windows.ACCESS_MODE{windows.GRANT_ACCESS, windows.DENY_ACCESS} {
			if err := change(dir, windows.EXPLICIT_ACCESS{AccessPermissions: Mask, AccessMode: mode, Inheritance: windows.SUB_CONTAINERS_ONLY_INHERIT, Trustee: trustee(sid)}); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := entries(dir, sid); err != nil || n != 2 {
			t.Fatalf("protected %v, after adding: %d entries, %v\n%s", protected, n, err, sddl())
		}
		if err := drop(dir, sid); err != nil {
			t.Fatalf("protected %v: drop: %v", protected, err)
		}
		if n, err := entries(dir, sid); err != nil || n != 0 || sddl() != before {
			t.Errorf("protected %v, after drop: %d entries, %v\nbefore %s\nafter  %s", protected, n, err, before, sddl())
		}
	}
}
