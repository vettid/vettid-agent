//go:build windows

package share

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// Test accounts: SIDs of accounts no computer has (the entries name them
// by SID, so no account is needed), and the member is this process's
// user, so the test can still reach what it made.
var (
	testRunner1 = "S-1-5-21-1000000001-1000000002-1000000003-2001"
	testRunner2 = "S-1-5-21-1000000001-1000000002-1000000003-2002"
)

func testAccounts(t *testing.T) Accounts {
	t.Helper()
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	a, err := ParseAccounts([]string{testRunner1, testRunner2}, u.User.Sid.String())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// realTemp is a new folder whose path is its final path (the temporary
// folder may sit under a short name or a link).
func realTemp(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	p, err := filepath.EvalSymlinks(d)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	final, err := finalPath(windows.Handle(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	return final
}

func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
}

func hold(t *testing.T, path string) *Folder {
	t.Helper()
	f, err := Hold(path, nil)
	if err != nil {
		t.Fatalf("Hold(%s): %v", path, err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// sddl is path's list as SDDL.
func sddl(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

func TestDrivePath(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\`: true, `C:\a`: true, `c:\a\b c\d`: true, `Z:\x`: true,
		`C:`: false, `C:a`: false, `C:\a\`: false, `C:/a`: false, `C:\a/b`: false, `C:\a\\b`: false,
		`C:\a\..\b`: false, `C:\.\a`: false, `\\server\share\a`: false, `\\?\C:\a`: false, `1:\a`: false, `a`: false, ``: false,
	} {
		if got := drivePath(p); got != want {
			t.Errorf("drivePath(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestWithin(t *testing.T) {
	for _, c := range []struct {
		p, dir string
		want   bool
	}{
		{`C:\ProgramData\VettID`, `C:\ProgramData\VettID`, true},
		{`C:\ProgramData\vettid\agent`, `C:\ProgramData\VettID`, true},
		{`C:\ProgramData\VettID2`, `C:\ProgramData\VettID`, false},
		{`C:\ProgramData`, `C:\ProgramData\VettID`, false},
		{`D:\ProgramData\VettID`, `C:\ProgramData\VettID`, false},
	} {
		if got := within(c.p, c.dir); got != c.want {
			t.Errorf("within(%q, %q) = %v", c.p, c.dir, got)
		}
	}
}

// The service's check, by form: not a drive path, a root, or a connector
// folder, above one or inside one, is refused.
func TestCheckFolder(t *testing.T) {
	own := []string{`C:\ProgramData\VettID`}
	if err := CheckFolder(`C:\Projects\app`, own); err != nil {
		t.Errorf("a plain folder: %v", err)
	}
	for p, want := range map[string]error{`C:\`: ErrDriveRoot, `C:\a\`: ErrNotDrivePath, `\\s\x\y`: ErrNotDrivePath} {
		if err := CheckFolder(p, own); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", p, err, want)
		}
	}
	for _, p := range []string{`C:\ProgramData\VettID`, `C:\ProgramData`, `C:\ProgramData\VettID\agent\x`, `c:\programdata\vettid`} {
		var ce *ConnectorError
		if err := CheckFolder(p, own); !errors.As(err, &ce) {
			t.Errorf("%s: %v, want the connector's folder", p, err)
		}
	}
}

// Hold refuses a link, a file, a drive's root, a path whose final path
// differs (a folder above it is a junction), and the connector's folders,
// a folder above one and one inside; it takes a plain folder, its path
// the final path.
func TestHoldRefusals(t *testing.T) {
	base := realTemp(t)
	plain := filepath.Join(base, "plain")
	if err := os.MkdirAll(filepath.Join(plain, "inner"), 0o700); err != nil {
		t.Fatal(err)
	}
	f := hold(t, plain)
	if f.Path != plain {
		t.Errorf("Path %q, want %q", f.Path, plain)
	}
	// Case is the folder's, not the request's, but a request in another
	// case still matches.
	if g, err := Hold(strings.ToUpper(plain[:1])+plain[1:], nil); err != nil {
		t.Errorf("another case: %v", err)
	} else {
		g.Close()
	}

	link := filepath.Join(base, "link")
	junction(t, link, plain)
	if _, err := Hold(link, nil); !errors.Is(err, ErrLink) {
		t.Errorf("a junction: %v", err)
	}
	var pe *PathError
	if _, err := Hold(filepath.Join(link, "inner"), nil); !errors.As(err, &pe) || !strings.EqualFold(pe.Final, filepath.Join(plain, "inner")) {
		t.Errorf("under a junction: %v", err)
	}
	file := filepath.Join(base, "file.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Hold(file, nil); !errors.Is(err, ErrNotFolder) {
		t.Errorf("a file: %v", err)
	}
	if _, err := Hold(os.Getenv("SystemDrive")+`\`, nil); !errors.Is(err, ErrDriveRoot) {
		t.Errorf("a drive's root: %v", err)
	}
	if _, err := Hold(plain+`\`, nil); !errors.Is(err, ErrNotDrivePath) {
		t.Errorf("a trailing backslash: %v", err)
	}
	if _, err := Hold(filepath.Join(base, "missing"), nil); err == nil {
		t.Error("a missing folder was held")
	}
	for _, own := range []string{plain, base, filepath.Join(plain, "inner")} {
		var ce *ConnectorError
		g, err := Hold(plain, []string{own})
		if !errors.As(err, &ce) {
			t.Errorf("own %s: %v", own, err)
		}
		if g != nil {
			g.Close()
		}
	}
}

// While held, neither the folder nor a folder above it can be renamed or
// swapped for a junction.
func TestHoldPinsThePath(t *testing.T) {
	base := realTemp(t)
	parent := filepath.Join(base, "parent")
	folder := filepath.Join(parent, "folder")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	f := hold(t, folder)
	if err := os.Rename(folder, folder+"-moved"); err == nil {
		t.Error("the held folder was renamed")
	}
	if err := os.Rename(parent, parent+"-moved"); err == nil {
		t.Error("a folder above the held one was renamed")
	}
	_ = f
}

// Read-only: two read entries and two deny entries for the runners, the
// OWNER RIGHTS entry and the member's inherit-only entry; with write, two
// modify entries and the member's. Each mode replaces the other's
// entries, other entries and the protection stay, and Remove takes
// exactly the share's entries out.
func TestApplyAndRemove(t *testing.T) {
	a := testAccounts(t)
	dir := filepath.Join(realTemp(t), "shared")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// An entry of the member's own, which the share leaves alone.
	other := windows.EXPLICIT_ACCESS{AccessPermissions: 0x1200A9, AccessMode: windows.GRANT_ACCESS, Inheritance: windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(mustSID(t, "S-1-5-32-545"))}}
	addEntries(t, dir, other)
	before := sddl(t, dir)
	f := hold(t, dir)
	for _, write := range []bool{false, true, false} {
		if err := f.Apply(a, write); err != nil {
			t.Fatalf("Apply(write %v): %v", write, err)
		}
		if got, err := f.Entries(a); err != nil || got != Want(write) {
			t.Errorf("Apply(write %v): %s %v", write, got, err)
		}
		if !strings.Contains(sddl(t, dir), "(A;;0x1200a9;;;BU)") {
			t.Errorf("Apply(write %v) took another entry away: %s", write, sddl(t, dir))
		}
	}
	if err := f.Remove(a); err != nil {
		t.Fatal(err)
	}
	if after := sddl(t, dir); after != before {
		t.Errorf("after Remove:\n%s\nbefore the share:\n%s", after, before)
	}
}

// The inheritable entries reach what is already inside, and a junction
// inside, but never the junction's target (measured: Windows does not
// follow it).
func TestApplyReachesInsideButNotThroughAJunction(t *testing.T) {
	a := testAccounts(t)
	base := realTemp(t)
	dir := filepath.Join(base, "shared")
	target := filepath.Join(base, "target")
	for _, d := range []string{filepath.Join(dir, "sub"), target} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	inside := filepath.Join(dir, "sub", "a.txt")
	outside := filepath.Join(target, "b.txt")
	for _, p := range []string{inside, outside} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	junction(t, filepath.Join(dir, "j"), target)
	f := hold(t, dir)
	if err := f.Apply(a, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, "sub"), inside, filepath.Join(dir, "j")} {
		if s := sddl(t, p); !strings.Contains(s, testRunner1) || !strings.Contains(s, "ID;") {
			t.Errorf("%s did not inherit the share's entries: %s", p, s)
		}
	}
	for _, p := range []string{target, outside} {
		if s := sddl(t, p); strings.Contains(s, testRunner1) || strings.Contains(s, testRunner2) {
			t.Errorf("%s, behind a junction inside, got the share's entries: %s", p, s)
		}
	}
}

// OtherWrite names an entry above the folder that gives a runner's group
// write, as inherited, and one on the folder as explicit; not the share's
// own entries, and not an entry for an account a runner doesn't hold.
func TestOtherWrite(t *testing.T) {
	a := testAccounts(t)
	base := filepath.Join(realTemp(t), "above")
	dir := filepath.Join(base, "shared")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f := hold(t, dir)
	if err := f.Apply(a, true); err != nil {
		t.Fatal(err)
	}
	if got, err := f.OtherWrite(a); err != nil || len(got) != 0 {
		t.Errorf("only the share's entries: %v %v", got, err)
	}
	modify := func(sid string, inh uint32) windows.EXPLICIT_ACCESS {
		return windows.EXPLICIT_ACCESS{AccessPermissions: WriteMask, AccessMode: windows.GRANT_ACCESS, Inheritance: inh,
			Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(mustSID(t, sid))}}
	}
	// Authenticated Users above (inherited), BATCH on the folder
	// (explicit), and Backup Operators, which a runner doesn't hold.
	addEntries(t, base, modify("S-1-5-11", windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT))
	addEntriesHeld(t, f, modify("S-1-5-3", windows.NO_INHERITANCE), modify("S-1-5-32-551", windows.NO_INHERITANCE))
	got, err := f.OtherWrite(a)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(got, "; ")
	if len(got) != 2 || !strings.Contains(all, "(inherited)") || !strings.Contains(all, "(explicit)") || strings.Contains(all, "Backup") {
		t.Errorf("OtherWrite: %q", got)
	}
}

func mustSID(t *testing.T, s string) *windows.SID {
	t.Helper()
	sid, err := windows.StringToSid(s)
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

// addEntries adds e to path's list, by name (Windows carries it inside).
func addEntries(t *testing.T, path string, e ...windows.EXPLICIT_ACCESS) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, _ := sd.DACL()
	n, err := windows.ACLFromEntries(e, acl)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, n, nil); err != nil {
		t.Fatal(err)
	}
}

// addEntriesHeld adds e to the held folder's list, through its handle.
func addEntriesHeld(t *testing.T, f *Folder, e ...windows.EXPLICIT_ACCESS) {
	t.Helper()
	sd, acl, err := f.list()
	if err != nil {
		t.Fatal(err)
	}
	n, err := windows.ACLFromEntries(e, acl)
	if err != nil {
		t.Fatal(err)
	}
	if err := setList(f.h, sd, n); err != nil {
		t.Fatal(err)
	}
}
