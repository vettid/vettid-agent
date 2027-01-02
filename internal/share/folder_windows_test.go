//go:build windows

package share

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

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
// sddl is path's owner, group and list as stored, read through a handle
// (GetNamedSecurityInfo converts a list not marked auto-inherited
// against its folder's list as it is now, which can show a list that
// did not change as changed).
func sddl(t *testing.T, path string) string {
	t.Helper()
	return rawSD(t, path).String()
}

// rawSD reads path's security descriptor as stored, not following a link.
func rawSD(t *testing.T, path string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer windows.CloseHandle(h)
	sd, err := readSD(h)
	if err != nil {
		t.Fatalf("reading %s's access: %v", path, err)
	}
	return sd
}

// entriesOf is path's list as stored.
func entriesOf(t *testing.T, path string) []ace {
	t.Helper()
	acl, _, err := rawSD(t, path).DACL()
	if err != nil || acl == nil {
		t.Fatalf("%s's list: %v", path, err)
	}
	es, err := aces(acl)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestDrivePath(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\`: true, `C:\a`: true, `c:\a\b c\d`: true, `Z:\x`: true,
		`C:`: false, `C:a`: false, `C:\a\`: false, `C:/a`: false, `C:\a/b`: false, `C:\a\\b`: false,
		`C:\dir:stream`: false, `C:\a\b:c`: false, `C::\a`: false,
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
// entries; other entries, the same member and OWNER RIGHTS entries set by
// hand, and the protection stay; and Remove takes exactly the share's
// entries out, of the folder and of what is inside.
// A removal given one run account's SID only takes that one's entries
// off, and the member's, and leaves the other's as they are, on the folder
// and inside it; given the other then, it takes the rest off.
func TestRemoveOneRunnerKnown(t *testing.T) {
	a := testAccounts(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	child := filepath.Join(dir, "a.txt")
	writeFile(t, child)
	f := hold(t, dir)
	if _, err := f.Apply(a, true); err != nil {
		t.Fatal(err)
	}
	one := a
	one.Runners[1] = nil
	if _, err := f.Remove(one); err != nil {
		t.Fatalf("Remove, slot 2 not known: %v", err)
	}
	for _, p := range []string{dir, child} {
		if s := sddl(t, p); strings.Contains(s, testRunner1) || !strings.Contains(s, testRunner2) {
			t.Errorf("%s after Remove of slot 1 only: %s", p, s)
		}
	}
	two := a
	two.Runners[0] = nil
	if _, err := f.Remove(two); err != nil {
		t.Fatalf("Remove, slot 1 not known: %v", err)
	}
	for _, p := range []string{dir, child} {
		if s := sddl(t, p); strings.Contains(s, testRunner1) || strings.Contains(s, testRunner2) {
			t.Errorf("%s after both: %s", p, s)
		}
	}
}

func TestApplyAndRemove(t *testing.T) {
	a := testAccounts(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	grant := func(sid *windows.SID, mask uint32, inh uint32) windows.EXPLICIT_ACCESS {
		return windows.EXPLICIT_ACCESS{AccessPermissions: windows.ACCESS_MASK(mask), AccessMode: windows.GRANT_ACCESS, Inheritance: inh,
			Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(sid)}}
	}
	// An entry of the member's own, and member and OWNER RIGHTS entries
	// like the share's as Windows' permission editor writes them, set by
	// hand: the share leaves them.
	addEntries(t, dir, grant(mustSID(t, "S-1-5-32-545"), 0x1200A9, windows.NO_INHERITANCE),
		grant(a.Member, 0x1F01FF, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT|windows.INHERIT_ONLY),
		grant(mustSID(t, ownerRightsSID), ReadMask, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT))
	// Made after them, so it inherits them as it is made.
	mkdirs(t, filepath.Join(dir, "sub"))
	child := filepath.Join(dir, "sub", "a.txt")
	writeFile(t, child)
	before, beforeChild := sddl(t, dir), sddl(t, child)
	f := hold(t, dir)
	for _, write := range []bool{false, true, false, false} {
		if _, err := f.Apply(a, write); err != nil {
			t.Fatalf("Apply(write %v): %v", write, err)
		}
		if got, err := f.Entries(a); err != nil || got != Want(write) {
			t.Errorf("Apply(write %v): %s %v", write, got, err)
		}
		if !strings.Contains(sddl(t, dir), "(A;;0x1200a9;;;BU)") {
			t.Errorf("Apply(write %v) took another entry away: %s", write, sddl(t, dir))
		}
		if s := sddl(t, child); !strings.Contains(s, testRunner1) {
			t.Errorf("Apply(write %v): a file inside did not inherit: %s", write, s)
		}
	}
	if _, err := f.Remove(a); err != nil {
		t.Fatal(err)
	}
	if after := sddl(t, dir); after != before {
		t.Errorf("after Remove:\n%s\nbefore the share:\n%s", after, before)
	}
	if after := sddl(t, child); after != beforeChild {
		t.Errorf("a file inside, after Remove:\n%s\nbefore the share:\n%s", after, beforeChild)
	}
	if _, err := f.Remove(a); err != nil {
		t.Fatalf("Remove again: %v", err)
	}
	if after := sddl(t, dir); after != before {
		t.Errorf("after a second Remove:\n%s\nbefore the share:\n%s", after, before)
	}
}

// The inheritable entries reach what is already inside, and a junction
// inside (as itself), but never the junction's target.
func TestApplyReachesInsideButNotThroughAJunction(t *testing.T) {
	a := testAccounts(t)
	base := realTemp(t)
	dir := filepath.Join(base, "shared")
	target := filepath.Join(base, "target")
	for _, d := range []string{filepath.Join(dir, "sub"), target} {
		mkdirs(t, d)
	}
	inside := filepath.Join(dir, "sub", "a.txt")
	outside := filepath.Join(target, "b.txt")
	for _, p := range []string{inside, outside} {
		writeFile(t, p)
	}
	junction(t, filepath.Join(dir, "j"), target)
	was := map[string]string{target: sddl(t, target), outside: sddl(t, outside)}
	f := hold(t, dir)
	if _, err := f.Apply(a, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, "sub"), inside, filepath.Join(dir, "j")} {
		if s := sddl(t, p); !strings.Contains(s, testRunner1) || !strings.Contains(s, "ID;") {
			t.Errorf("%s did not inherit the share's entries: %s", p, s)
		}
	}
	for p, s := range was {
		if got := sddl(t, p); got != s {
			t.Errorf("%s, behind a junction inside, changed:\n%s\nwas:\n%s", p, got, s)
		}
	}
}

// A folder swapped for a junction between the listing and the open is
// changed as the junction, never through it: the target's list, and its
// file's, stay byte for byte. A folder the walk is inside can't be
// renamed (it is held without delete sharing), at any depth.
func TestWalkRaceJunction(t *testing.T) {
	a := testAccounts(t)
	base := realTemp(t)
	dir := filepath.Join(base, "shared")
	target := filepath.Join(base, "target")
	for _, d := range []string{filepath.Join(dir, "a"), filepath.Join(dir, "b", "deep"), target} {
		mkdirs(t, d)
	}
	outside := filepath.Join(target, "b.txt")
	writeFile(t, outside)
	bytesOf := func(p string) string {
		t.Helper()
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return string(unsafe.Slice((*byte)(unsafe.Pointer(sd)), sd.Length()))
	}
	was := map[string]string{target: bytesOf(target), outside: bytesOf(outside)}
	swap := func(p string) error {
		if err := os.Rename(p, p+"-moved"); err != nil {
			return err
		}
		junction(t, p, target)
		return nil
	}
	var swapped, heldRenamed []string
	t.Cleanup(func() { walkHook = nil })
	walkHook = func(rel string) {
		switch rel {
		case "a": // level 1: swapped between the listing and the open
			if err := swap(filepath.Join(dir, "a")); err == nil {
				swapped = append(swapped, rel)
			}
		case `b\deep`: // level 2, while the walk holds b
			if os.Rename(filepath.Join(dir, "b"), filepath.Join(dir, "b-moved")) == nil {
				heldRenamed = append(heldRenamed, "b")
			}
			if err := swap(filepath.Join(dir, "b", "deep")); err == nil {
				swapped = append(swapped, rel)
			}
		}
	}
	f := hold(t, dir)
	if _, err := f.Apply(a, true); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	walkHook = nil
	if len(swapped) != 2 {
		t.Fatalf("the test swapped %v, want a and b\\deep", swapped)
	}
	if len(heldRenamed) > 0 {
		t.Errorf("a folder the walk was inside was renamed: %v", heldRenamed)
	}
	for p, s := range was {
		if got := bytesOf(p); got != s {
			t.Errorf("%s, swapped in mid-walk, changed: %s", p, sddl(t, p))
		}
	}
	for _, j := range []string{filepath.Join(dir, "a"), filepath.Join(dir, "b", "deep")} {
		if s := sddl(t, j); !strings.Contains(s, testRunner1) {
			t.Errorf("the junction %s itself did not inherit: %s", j, s)
		}
	}
}

// accountsOwning is testAccounts with the member the owner of path (a
// file an elevated process makes is owned by Administrators).
func accountsOwning(t *testing.T, path string) Accounts {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	o, _, _ := sd.Owner()
	a, err := ParseAccounts([]string{testRunner1, testRunner2}, o.String())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// A file with a second name the member owns gets the entries, and loses
// them on Remove, and is counted with its path; one owned by another
// account stops the walk, which changes nothing of it.
func TestWalkLinked(t *testing.T) {
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	one := filepath.Join(dir, "one.txt")
	writeFile(t, one)
	if err := os.Link(one, filepath.Join(dir, "two.txt")); err != nil {
		t.Fatal(err)
	}
	a := accountsOwning(t, one)
	f := hold(t, dir)
	res, err := f.Apply(a, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.Linked != 2 || len(res.LinkedPaths) != 2 || res.LinkedPaths[0] != "one.txt" {
		t.Errorf("Apply: %+v, want both names counted", res)
	}
	if s := sddl(t, one); !strings.Contains(s, testRunner1) {
		t.Errorf("the linked file did not inherit: %s", s)
	}
	if _, err := f.Remove(a); err != nil {
		t.Fatal(err)
	}
	if s := sddl(t, one); strings.Contains(s, testRunner1) {
		t.Errorf("Remove left the share's entries on the linked file: %s", s)
	}
	// Another owner: here the member is someone else.
	b, err := ParseAccounts([]string{testRunner1, testRunner2}, "S-1-5-21-1000000001-1000000002-1000000003-2003")
	if err != nil {
		t.Fatal(err)
	}
	before := sddl(t, one)
	var le *LinkedError
	if _, err := f.Apply(b, true); !errors.As(err, &le) {
		t.Errorf("Apply with a linked file the member doesn't own: %v", err)
	}
	if after := sddl(t, one); after != before {
		t.Errorf("the linked file changed: %s", after)
	}
	if _, err := f.Remove(b); !errors.As(err, &le) {
		t.Errorf("Remove with a linked file the member doesn't own: %v", err)
	}
}

// An access list with an entry of a kind not known is refused; a
// conditional allow entry is read, and OtherWrite names it.
func TestEntryKinds(t *testing.T) {
	sid := mustSID(t, "S-1-1-0")
	unknown := newACE(false, 0, ReadMask, sid)
	unknown[0] = 0x11 // a mandatory label, which belongs in a SACL
	acl, err := buildACL([][]byte{newACE(false, 0, ReadMask, sid), unknown})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aces(acl); !errors.Is(err, errUnknownEntry) {
		t.Errorf("an unknown kind: %v", err)
	}
	a := testAccounts(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	sd, err := windows.SecurityDescriptorFromString("D:(XA;;FA;;;WD;(Member_of {SID(WD)}))(A;OICI;FA;;;" + a.Member.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	cond, _, _ := sd.DACL()
	es, err := aces(cond)
	if err != nil || len(es) != 2 || es[0].typ != 9 || es[0].sid.String() != "S-1-1-0" {
		t.Fatalf("a conditional entry: %+v %v", es, err)
	}
	if err := writeList(f.h, cond, false, false); err != nil {
		t.Fatal(err)
	}
	if got, err := f.OtherWrite(a); err != nil || len(got) != 1 || !strings.Contains(got[0], "(explicit)") {
		t.Errorf("OtherWrite with a conditional entry: %q %v", got, err)
	}
}

// OtherWrite names an entry above the folder that gives a runner's group
// write, as inherited, and one on the folder as explicit; not the share's
// own entries, and not an entry for an account a runner doesn't hold.
func TestOtherWrite(t *testing.T) {
	a := testAccounts(t)
	base := filepath.Join(realTemp(t), "above")
	dir := filepath.Join(base, "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	if _, err := f.Apply(a, true); err != nil {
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
	// LOCAL, CONSOLE LOGON and NTLM Authentication: each named.
	for _, sid := range []string{"S-1-2-0", "S-1-2-1", "S-1-5-64-10"} {
		addEntriesHeld(t, f, modify(sid, windows.NO_INHERITANCE))
		got, err := f.OtherWrite(a)
		if err != nil || len(got) != 3 {
			t.Errorf("a write entry for %s: %q %v", sid, got, err)
		}
		if _, err := f.Apply(a, true); err != nil { // drops it again
			t.Fatal(err)
		}
		f.dropEntriesFor(t, sid)
	}
}

// dropEntriesFor takes every explicit entry for sid off the held folder's
// list.
func (f *Folder) dropEntriesFor(t *testing.T, sid string) {
	t.Helper()
	sd, err := readSD(f.h)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, _ := sd.DACL()
	es, err := aces(acl)
	if err != nil {
		t.Fatal(err)
	}
	var keep [][]byte
	for _, e := range es {
		if e.sid.String() != sid || e.inherited() {
			keep = append(keep, e.raw)
		}
	}
	n, err := buildACL(keep)
	if err != nil {
		t.Fatal(err)
	}
	prot, _ := protected(sd)
	if err := writeList(f.h, n, prot, autoInherited(sd)); err != nil {
		t.Fatal(err)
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
	sd, err := readSD(f.h)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, _ := sd.DACL()
	prot, _ := protected(sd)
	n, err := windows.ACLFromEntries(e, acl)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeList(f.h, n, prot, autoInherited(sd)); err != nil {
		t.Fatal(err)
	}
}

// mkdirs makes path and the folders above it that are not there, each
// with a list that inherits (os.Mkdir gives a new folder a protected
// list of its own), as a program's folders get.
func mkdirs(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err == nil {
		return
	}
	mkdirs(t, filepath.Dir(path))
	p, _ := windows.UTF16PtrFromString(path)
	if err := windows.CreateDirectory(p, nil); err != nil {
		t.Fatalf("making %s: %v", path, err)
	}
}

// writeFile makes the file path holding "x", with a list that inherits.
func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := makeFile(path); err != nil {
		t.Fatalf("making %s: %v", path, err)
	}
}

func makeFile(path string) error {
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, nil, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	_, err = windows.Write(h, []byte("x"))
	return err
}

// A folder inside that is a reparse point but not a link (a cloud
// placeholder folder, say; here a third party's tag) stops the walk in
// every mode: it is neither skipped as a link nor entered.
func TestWalkSpecialFolder(t *testing.T) {
	// A third party's tag, and one with the name-surrogate bit that anyone
	// may choose: only a junction and a directory symlink count as links.
	for _, tag := range []uint32{0x00000777, 0x20000777} {
		walkSpecialFolder(t, tag)
	}
}

func walkSpecialFolder(t *testing.T, tag uint32) {
	a := testAccounts(t)
	dir := filepath.Join(realTemp(t), "shared")
	special := filepath.Join(dir, "cloud")
	mkdirs(t, special)
	setThirdPartyReparse(t, special, tag) // Windows sets it only on an empty folder
	f := hold(t, dir)
	defer f.Close()
	for name, do := range map[string]func() (WalkResult, error){
		"write":     func() (WalkResult, error) { return f.Apply(a, true) },
		"read-only": func() (WalkResult, error) { return f.Apply(a, false) },
		"remove":    func() (WalkResult, error) { return f.Remove(a) },
	} {
		if _, err := do(); err == nil || !strings.Contains(err.Error(), "special folder") {
			t.Errorf("%s: %v, want the walk stopped at the special folder", name, err)
		}
	}
}

// setThirdPartyReparse gives the empty folder p a reparse
// point with a tag that is neither Microsoft's nor a name surrogate.
func setThirdPartyReparse(t *testing.T, p string, tag uint32) {
	t.Helper()
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	// REPARSE_GUID_DATA_BUFFER: tag, data length, reserved, GUID, data.
	buf := make([]byte, 24+4)
	binary.LittleEndian.PutUint32(buf, tag)
	buf[4] = 4
	copy(buf[8:24], []byte("vettid-test-tag!"))
	var n uint32
	if err := windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &buf[0], uint32(len(buf)), nil, 0, &n, nil); err != nil {
		t.Fatalf("setting a reparse point: %v", err)
	}
	// Taken off again, so the temporary folder can be removed.
	t.Cleanup(func() {
		h, err := windows.CreateFile(u, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return
		}
		defer windows.CloseHandle(h)
		del := make([]byte, 24) // REPARSE_GUID_DATA_BUFFER header, no data
		copy(del, buf[:4])
		copy(del[8:24], buf[8:24])
		var n uint32
		_ = windows.DeviceIoControl(h, windows.FSCTL_DELETE_REPARSE_POINT, &del[0], uint32(len(del)), nil, 0, &n, nil)
	})
}

// A file inside held open by another program without sharing (a log, a
// mailbox) doesn't stop the walk: a file is opened with no right that
// takes part in sharing checks.
func TestWalkFileHeldOpen(t *testing.T) {
	a := testAccounts(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	p := filepath.Join(dir, "busy.log")
	writeFile(t, p)
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	f := hold(t, dir)
	if _, err := f.Apply(a, false); err != nil {
		t.Fatalf("Apply with a file held open: %v", err)
	}
	if _, err := f.Remove(a); err != nil {
		t.Fatalf("Remove with a file held open: %v", err)
	}
}

// A share marks the folder's list auto-inherited, so a file made in it
// afterwards inherits the share's entries as inherited ones (Windows
// copies them as the file's own otherwise), and a switch from read-only
// to --write leaves it no deny entry.
func TestApplyMarksAutoInherited(t *testing.T) {
	a := testAccounts(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	// Not marked, as a folder a program made with a list of its own.
	sd, err := readSD(f.h)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, _ := sd.DACL()
	if err := writeList(f.h, acl, false, false); err != nil {
		t.Fatal(err)
	}
	if autoInherited(rawSD(t, dir)) {
		t.Fatal("the folder is still marked")
	}
	if _, err := f.Apply(a, false); err != nil {
		t.Fatal(err)
	}
	if !autoInherited(rawSD(t, dir)) {
		t.Errorf("the share did not mark the folder: %s", sddl(t, dir))
	}
	later := filepath.Join(dir, "later.txt")
	writeFile(t, later)
	for _, e := range entriesOf(t, later) {
		if !e.inherited() {
			t.Errorf("a file made after the share has its own entry for %s: %s", e.sid, sddl(t, later))
		}
	}
	if _, err := f.Apply(a, true); err != nil {
		t.Fatal(err)
	}
	for _, e := range entriesOf(t, later) {
		if denyKind(e.typ) && a.runner(e.sid) {
			t.Errorf("after the switch to --write the file still denies a runner: %s", sddl(t, later))
		}
	}
}

// A revert that fails after the walk is an error, so the share is not
// confirmed.
func TestRevertFailureIsAnError(t *testing.T) {
	a := testAccounts(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	defer f.Close()
	saved := revertToSelf
	t.Cleanup(func() { revertToSelf = saved })
	revertToSelf = func() error {
		if err := saved(); err != nil {
			return err
		}
		return windows.ERROR_ACCESS_DENIED
	}
	for name, do := range map[string]func() (WalkResult, error){
		"write":     func() (WalkResult, error) { return f.Apply(a, true) },
		"read-only": func() (WalkResult, error) { return f.Apply(a, false) },
		"remove":    func() (WalkResult, error) { return f.Remove(a) },
	} {
		if _, err := do(); err == nil || !strings.Contains(err.Error(), "could not stop using") {
			t.Errorf("%s: %v, want the failed revert", name, err)
		}
	}
}

// setLink makes the empty folder p, in place, a mount point (a junction)
// or, with symlink, a directory symlink to target.
func setLink(p, target string, symlink bool) error {
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	sub := windows.StringToUTF16(`\??\` + target)
	pr := windows.StringToUTF16(target)
	tag, extra := uint32(windows.IO_REPARSE_TAG_MOUNT_POINT), 0
	if symlink {
		tag, extra = windows.IO_REPARSE_TAG_SYMLINK, 4 // Flags: 0, an absolute target
	}
	dataLen := 8 + extra + 2*(len(sub)+len(pr))
	b := make([]byte, 8+dataLen)
	binary.LittleEndian.PutUint32(b[0:], tag)
	binary.LittleEndian.PutUint16(b[4:], uint16(dataLen))
	binary.LittleEndian.PutUint16(b[10:], uint16(2*(len(sub)-1)))
	binary.LittleEndian.PutUint16(b[12:], uint16(2*len(sub)))
	binary.LittleEndian.PutUint16(b[14:], uint16(2*(len(pr)-1)))
	off := 16 + extra
	for _, c := range append(sub, pr...) {
		binary.LittleEndian.PutUint16(b[off:], c)
		off += 2
	}
	var n uint32
	return windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &b[0], uint32(len(b)), nil, 0, &n, nil)
}

// heldFolderMadeALink: in the walk, inside S\d, d's file is deleted and d
// made a link to T in place; the walk stops, and T and T\x.txt are
// unchanged, byte for byte.
func heldFolderMadeALink(t *testing.T, symlink bool) {
	a := testAccounts(t)
	for _, write := range []bool{false, true} {
		base := realTemp(t)
		S, T := filepath.Join(base, "S"), filepath.Join(base, "T")
		mkdirs(t, filepath.Join(S, "d"))
		mkdirs(t, T)
		writeFile(t, filepath.Join(S, "d", "x.txt"))
		tx := filepath.Join(T, "x.txt")
		writeFile(t, tx)
		was := map[string]string{T: sddl(t, T), tx: sddl(t, tx)}
		var swapErr error
		byPath := ""
		t.Cleanup(func() { walkHook = nil })
		walkHook = func(rel string) {
			if rel != `d\x.txt` {
				return
			}
			if swapErr = os.Remove(filepath.Join(S, "d", "x.txt")); swapErr == nil {
				swapErr = setLink(filepath.Join(S, "d"), T, symlink)
			}
			if swapErr != nil {
				return
			}
			// The control: the link works by path (followed), with d
			// still held by the walk.
			p, _ := windows.UTF16PtrFromString(filepath.Join(S, "d", "x.txt"))
			h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
			if err != nil {
				byPath = "not opened: " + err.Error()
				return
			}
			byPath, err = finalPath(h)
			windows.CloseHandle(h)
			if err != nil {
				byPath = "no final path: " + err.Error()
			}
		}
		f := hold(t, S)
		_, err := f.Apply(a, write)
		walkHook = nil
		f.Close()
		if swapErr != nil {
			t.Fatalf("making the held d a link: %v", swapErr)
		}
		if !strings.EqualFold(byPath, tx) {
			t.Fatalf("write %v: by path, S\\d\\x.txt reached %q, not %s: the link is not a working one", write, byPath, tx)
		}
		if err == nil || !errors.Is(err, windows.STATUS_REPARSE_POINT_NOT_RESOLVED) {
			t.Errorf("write %v: %v, want the walk stopped at d", write, err)
		}
		for p, s := range was {
			if got := sddl(t, p); got != s {
				t.Errorf("write %v: %s changed: %s", write, p, got)
			}
		}
	}
}

// A held folder made a junction in place: nothing outside is reached.
func TestWalkHeldFolderMadeAJunction(t *testing.T) { heldFolderMadeALink(t, false) }

// aclOf is path's list as stored, its bytes and protection, read through
// a handle.
func aclOf(t *testing.T, path string) string {
	t.Helper()
	sd := rawSD(t, path)
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	prot, _ := protected(sd)
	return fmt.Sprintf("%v %x", prot, aclBytes(acl))
}

// Read-only: an item inside with an allow entry of its own, a protected
// file and a protected folder get the runners' deny entries first; an
// item with nothing of its own gets none. --write takes them away, and a
// removal leaves each list as it was before the share; a protected list
// keeps its entries marked inherited throughout.
func TestReadOnlyDeniesItemsWithTheirOwnEntries(t *testing.T) {
	a := testAccounts(t)
	me := a.Member.String()
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	defer f.Close()
	// Marked auto-inherited first, so what is made in it inherits as
	// inherited entries, not copies of its own.
	sd, err := readSD(f.h)
	if err != nil {
		t.Fatal(err)
	}
	topACL, _, _ := sd.DACL()
	if err := writeList(f.h, topACL, false, true); err != nil {
		t.Fatal(err)
	}
	plain, own, prot, protDir := filepath.Join(dir, "plain.txt"), filepath.Join(dir, "own.txt"), filepath.Join(dir, "prot.txt"), filepath.Join(dir, "protdir")
	for _, p := range []string{plain, own, prot} {
		writeFile(t, p)
	}
	mkdirs(t, protDir)
	addEntries(t, own, windows.EXPLICIT_ACCESS{AccessPermissions: 0x1301bf, AccessMode: windows.GRANT_ACCESS, Inheritance: windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(mustSID(t, "S-1-5-11"))}})
	setList := func(p, s string) {
		t.Helper()
		d, err := windows.SecurityDescriptorFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		acl, _, _ := d.DACL()
		u, _ := windows.UTF16PtrFromString(p)
		h, err := windows.CreateFile(u, windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(h)
		if err := writeList(h, acl, true, false); err != nil {
			t.Fatal(err)
		}
	}
	// A protected list with an entry marked inherited (kept as it is).
	setList(prot, "D:P(A;;FA;;;"+me+")(A;ID;FA;;;SY)")
	setList(protDir, "D:P(A;OICI;FA;;;"+me+")")
	before := map[string]string{}
	for _, p := range []string{plain, own, prot, protDir} {
		before[p] = aclOf(t, p)
	}
	denies := func(p string) (n int, first bool) {
		es := entriesOf(t, p)
		for i, e := range es {
			if denyKind(e.typ) && !e.inherited() && a.runner(e.sid) && e.mask == DenyMask {
				n++
				if i < 2 {
					first = true
				}
			}
		}
		return
	}
	if _, err := f.Apply(a, false); err != nil {
		t.Fatalf("read-only: %v", err)
	}
	for _, p := range []string{own, prot, protDir} {
		if n, first := denies(p); n != 2 || !first {
			t.Errorf("read-only: %s has %d deny entries of its own (first %v): %s", filepath.Base(p), n, first, sddl(t, p))
		}
	}
	if n, _ := denies(plain); n != 0 {
		t.Errorf("read-only: plain.txt has deny entries of its own: %s", sddl(t, plain))
	}
	for _, e := range entriesOf(t, protDir) {
		if denyKind(e.typ) && a.runner(e.sid) && e.flags != oiciFlags {
			t.Errorf("the protected folder's deny entry is not inheritable: %s", sddl(t, protDir))
		}
	}
	if s := sddl(t, prot); !strings.Contains(s, "(A;ID;FA;;;SY)") {
		t.Errorf("read-only: the protected list lost its entry marked inherited: %s", s)
	}
	if _, err := f.Apply(a, true); err != nil {
		t.Fatalf("--write: %v", err)
	}
	for _, p := range []string{plain, own, prot, protDir} {
		if n, _ := denies(p); n != 0 {
			t.Errorf("--write: %s still has deny entries of its own: %s", filepath.Base(p), sddl(t, p))
		}
	}
	if _, err := f.Remove(a); err != nil {
		t.Fatalf("remove: %v", err)
	}
	for p, s := range before {
		if got := aclOf(t, p); got != s {
			t.Errorf("remove: %s's list is not as it was before the share: %s", filepath.Base(p), sddl(t, p))
		}
	}
}

// A name renamed after the listing (by the member's own programs, say)
// is changed under its new name; one that keeps changing stops the walk.
func TestWalkRenamedInTheWalk(t *testing.T) {
	a := testAccounts(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	defer f.Close()
	if _, err := f.Apply(a, true); err != nil {
		t.Fatal(err)
	}
	z, y := filepath.Join(dir, "z.txt"), filepath.Join(dir, "y.txt")
	writeFile(t, z)
	// A runner's own entry, which every mode takes out.
	addEntries(t, z, windows.EXPLICIT_ACCESS{AccessPermissions: WriteMask, AccessMode: windows.GRANT_ACCESS, Inheritance: windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(a.Runners[0])}})
	renamed := false
	t.Cleanup(func() { walkHook = nil })
	walkHook = func(rel string) {
		if rel == "z.txt" && !renamed {
			if err := os.Rename(z, y); err != nil {
				t.Errorf("renaming in the walk: %v", err)
			}
			renamed = true
		}
	}
	if _, err := f.Apply(a, false); err != nil {
		t.Fatalf("read-only: %v", err)
	}
	walkHook = nil
	if !renamed {
		t.Fatal("the test did not rename")
	}
	for _, e := range entriesOf(t, y) {
		if !e.inherited() && a.runner(e.sid) && !denyKind(e.typ) {
			t.Errorf("y.txt, renamed in the walk, keeps the runner's own entry: %s", sddl(t, y))
		}
	}
	// Renamed back and forth on every listing: the walk stops.
	walkHook = func(rel string) {
		switch rel {
		case "y.txt":
			os.Rename(y, z)
		case "z.txt":
			os.Rename(z, y)
		}
	}
	if _, err := f.Apply(a, true); err == nil || !strings.Contains(err.Error(), "keep changing") {
		t.Errorf("names that keep changing: %v, want the walk stopped", err)
	}
}

// A shared folder owned by one of the pairing's run accounts is refused
// in every mode, before anything is written. (The run account here is
// this process's user, made the folder's owner: an elevated process's
// new folders are owned by Administrators.)
func TestRunnerOwnedFolderRefused(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	a, err := ParseAccounts([]string{u.User.Sid.String(), testRunner2}, "S-1-5-21-1000000001-1000000002-1000000003-3001")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, u.User.Sid, nil, nil, nil); err != nil {
		t.Fatalf("making this user the folder's owner: %v", err)
	}
	f := hold(t, dir)
	defer f.Close()
	was := aclOf(t, dir)
	for name, do := range map[string]func() (WalkResult, error){
		"write":     func() (WalkResult, error) { return f.Apply(a, true) },
		"read-only": func() (WalkResult, error) { return f.Apply(a, false) },
		"remove":    func() (WalkResult, error) { return f.Remove(a) },
	} {
		var ro *RunnerOwnedError
		if _, err := do(); !errors.As(err, &ro) {
			t.Errorf("%s: %v, want RunnerOwnedError", name, err)
		}
		if got := aclOf(t, dir); got != was {
			t.Errorf("%s: the list changed: %s", name, sddl(t, dir))
		}
	}
}

// Two pairings, A and B, share one folder (the same member): every
// command for A, with B read-only or --write, and in both orders,
// succeeds, and leaves B's entries, the member's and OWNER RIGHTS right
// on the folder and on a file inside. A look-alike deny entry for an
// account that is not a run account keeps nothing.
func TestTwoPairingsOneFolder(t *testing.T) {
	A := testAccounts(t)
	B, err := ParseAccounts([]string{"S-1-5-21-1000000001-1000000002-1000000003-3001", "S-1-5-21-1000000001-1000000002-1000000003-3002"}, A.Member.String())
	if err != nil {
		t.Fatal(err)
	}
	saved := otherRunner
	t.Cleanup(func() { otherRunner = saved })
	otherRunner = func(s *windows.SID, _ Accounts) (bool, error) { return A.runner(s) || B.runner(s), nil }
	// What a file inside inherits for pairing x in mode write: its
	// runners' read or modify entries, and with read-only their deny
	// entries and OWNER RIGHTS.
	inherits := func(t *testing.T, p string, x Accounts, write bool) {
		t.Helper()
		var allow, deny int
		ow := false
		for _, e := range entriesOf(t, p) {
			if !e.inherited() {
				continue
			}
			switch {
			case x.runner(e.sid) && denyKind(e.typ) && e.mask == DenyMask:
				deny++
			case x.runner(e.sid) && allowKind(e.typ) && (e.mask == ReadMask && !write || e.mask == WriteMask && write):
				allow++
			case e.sid.String() == ownerRightsSID:
				ow = true
			}
		}
		if allow != 2 || (deny == 2) == write || (!write && !ow) {
			t.Errorf("%s: inherits %d allow, %d deny, OWNER RIGHTS %v for the pairing (write %v): %s", filepath.Base(p), allow, deny, ow, write, sddl(t, p))
		}
	}
	for _, bWrite := range []bool{false, true} {
		for _, bFirst := range []bool{true, false} {
			for _, aCmd := range []string{"write", "read-only", "remove"} {
				name := fmt.Sprintf("B write %v, B first %v, A %s", bWrite, bFirst, aCmd)
				dir := filepath.Join(realTemp(t), "shared")
				mkdirs(t, dir)
				f := hold(t, dir)
				file := filepath.Join(dir, "f.txt")
				writeFile(t, file)
				apply := func(x Accounts, w bool) {
					t.Helper()
					if _, err := f.Apply(x, w); err != nil {
						t.Fatalf("%s: Apply: %v", name, err)
					}
				}
				if bFirst {
					apply(B, bWrite)
					apply(A, false)
				} else {
					apply(A, false)
					apply(B, bWrite)
				}
				var aErr error
				switch aCmd {
				case "write":
					_, aErr = f.Apply(A, true)
				case "read-only":
					_, aErr = f.Apply(A, false)
				case "remove":
					_, aErr = f.Remove(A)
				}
				if aErr != nil {
					t.Errorf("%s: %v", name, aErr)
				}
				gotB, err := f.Entries(B)
				if err != nil {
					t.Fatal(err)
				}
				wantB := Want(bWrite)
				if !gotB.holds(wantB) || !gotB.Member || (!bWrite && !gotB.OwnerRights) {
					t.Errorf("%s: B's entries on the folder: %s, want %s", name, gotB, wantB)
				}
				inherits(t, file, B, bWrite)
				if aCmd != "remove" {
					inherits(t, file, A, aCmd == "write")
				} else {
					for _, e := range entriesOf(t, file) {
						if A.runner(e.sid) {
							t.Errorf("%s: f.txt keeps an entry for A's runner: %s", name, sddl(t, file))
						}
					}
				}
				f.Close()
			}
		}
	}
	// A look-alike: a deny entry of the share's form for an account that
	// is not a run account doesn't keep OWNER RIGHTS or the member's entry.
	otherRunner = func(s *windows.SID, _ Accounts) (bool, error) { return A.runner(s), nil }
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	defer f.Close()
	if _, err := f.Apply(A, false); err != nil {
		t.Fatal(err)
	}
	addEntriesHeld(t, f, windows.EXPLICIT_ACCESS{AccessPermissions: DenyMask, AccessMode: windows.DENY_ACCESS, Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(mustSID(t, "S-1-5-21-1000000001-1000000002-1000000003-4001"))}})
	if _, err := f.Remove(A); err != nil {
		t.Fatalf("remove with a look-alike: %v", err)
	}
	if got, _ := f.Entries(A); got.OwnerRights || got.Member {
		t.Errorf("a look-alike kept the share's entries: %s", got)
	}
}

// protectAsIs protects path's list as it is stored, its entries marked
// inherited kept so (as a program writing the list unconverted does).
func protectAsIs(t *testing.T, path string) {
	t.Helper()
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	sd, err := readSD(h)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, _ := sd.DACL()
	if err := writeSecurity(h, nil, acl, true, false); err != nil {
		t.Fatal(err)
	}
}

// A runner's entry marked inherited on a protected list goes too: under
// --write then a removal, and from read-only to --write; the list's other
// entries marked inherited stay.
func TestRunnerEntriesMarkedInheritedGo(t *testing.T) {
	a := testAccounts(t)
	runnerIn := func(s string) bool {
		return strings.Contains(s, testRunner1) || strings.Contains(s, testRunner2)
	}
	for _, c := range []struct {
		name  string
		first bool // the first mode: --write or read-only
		then  func(f *Folder) (WalkResult, error)
	}{
		{"--write, then --remove", true, func(f *Folder) (WalkResult, error) { return f.Remove(a) }},
		{"read-only, then --write", false, func(f *Folder) (WalkResult, error) { return f.Apply(a, true) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(realTemp(t), "shared")
			mkdirs(t, dir)
			f := hold(t, dir)
			defer f.Close()
			if _, err := f.Apply(a, c.first); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, "prot.txt")
			writeFile(t, p)
			protectAsIs(t, p)
			before := sddl(t, p)
			if !runnerIn(before) || !strings.Contains(before, "P(") {
				t.Fatalf("not as wanted before: %s", before)
			}
			if _, err := c.then(f); err != nil {
				t.Fatal(err)
			}
			after := sddl(t, p)
			if c.first {
				if runnerIn(after) {
					t.Errorf("a runner's entry is left: %s", after)
				}
			} else if strings.Contains(after, "(D;") {
				t.Errorf("a deny entry is left under --write: %s", after)
			}
			for _, ace := range strings.SplitAfter(before, ")") {
				if strings.Contains(ace, ";ID;") && !runnerIn(ace) && !strings.Contains(after, ace) {
					t.Errorf("%s was not kept: %s", ace, after)
				}
			}
		})
	}
}

// Two pairings of different members on one folder: a share is refused
// in both modes with the list unchanged; a removal is never refused, and
// leaves the other pairing's entries.
func TestTwoMembersOneFolder(t *testing.T) {
	A := testAccounts(t)
	B, err := ParseAccounts([]string{"S-1-5-21-1000000001-1000000002-1000000003-3001", "S-1-5-21-1000000001-1000000002-1000000003-3002"}, "S-1-5-21-1000000001-1000000002-1000000003-3999")
	if err != nil {
		t.Fatal(err)
	}
	saved := otherRunner
	t.Cleanup(func() { otherRunner = saved })
	otherRunner = func(s *windows.SID, _ Accounts) (bool, error) { return A.runner(s) || B.runner(s), nil }
	for _, bWrite := range []bool{false, true} {
		dir := filepath.Join(realTemp(t), "shared")
		mkdirs(t, dir)
		f := hold(t, dir)
		if _, err := f.Apply(B, bWrite); err != nil {
			t.Fatal(err)
		}
		was := aclOf(t, dir)
		for _, w := range []bool{false, true} {
			var om *OtherMemberError
			if _, err := f.Apply(A, w); !errors.As(err, &om) {
				t.Errorf("B write %v: A write %v: %v, want OtherMemberError", bWrite, w, err)
			}
			if got := aclOf(t, dir); got != was {
				t.Errorf("B write %v: A write %v: the list changed: %s", bWrite, w, sddl(t, dir))
			}
		}
		if _, err := f.Remove(A); err != nil {
			t.Errorf("B write %v: removing A: %v", bWrite, err)
		}
		if got, _ := f.Entries(B); !got.holds(Want(bWrite)) {
			t.Errorf("B write %v: B's entries after A's removal: %s", bWrite, got)
		}
		f.Close()
	}
}

// A failing lookup of whether an entry is another pairing's stops the
// change, with the list unchanged.
func TestOtherRunnerLookupFails(t *testing.T) {
	A := testAccounts(t)
	B, err := ParseAccounts([]string{"S-1-5-21-1000000001-1000000002-1000000003-3001", "S-1-5-21-1000000001-1000000002-1000000003-3002"}, A.Member.String())
	if err != nil {
		t.Fatal(err)
	}
	saved := otherRunner
	t.Cleanup(func() { otherRunner = saved })
	otherRunner = func(s *windows.SID, _ Accounts) (bool, error) { return A.runner(s) || B.runner(s), nil }
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	defer f.Close()
	if _, err := f.Apply(B, false); err != nil {
		t.Fatal(err)
	}
	was := aclOf(t, dir)
	otherRunner = func(*windows.SID, Accounts) (bool, error) { return false, windows.ERROR_ACCESS_DENIED }
	for name, do := range map[string]func() (WalkResult, error){
		"write":     func() (WalkResult, error) { return f.Apply(A, true) },
		"read-only": func() (WalkResult, error) { return f.Apply(A, false) },
		"remove":    func() (WalkResult, error) { return f.Remove(A) },
	} {
		if _, err := do(); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Errorf("%s: %v, want the lookup's error", name, err)
		}
		if got := aclOf(t, dir); got != was {
			t.Errorf("%s: the list changed: %s", name, sddl(t, dir))
		}
	}
}

// sameMachine: the same authority and subauthorities but the last.
func TestSameMachine(t *testing.T) {
	r, _ := windows.StringToSid(testRunner1)
	for s, want := range map[string]bool{
		"S-1-5-21-1000000001-1000000002-1000000003-3001": true,
		"S-1-5-21-1000000001-1000000002-1000000004-2001": false,
		"S-1-5-21-1000000001-1000000002-2001":            false,
		"S-1-5-32-544":                                   false,
		"S-1-1-0":                                        false,
	} {
		sid, _ := windows.StringToSid(s)
		if got := sameMachine(sid, r); got != want {
			t.Errorf("%s: %v, want %v", s, got, want)
		}
	}
}

// One member, two pairings, a folder whose list holds explicit entries of
// the member entry's form for Administrators, SYSTEM and CREATOR OWNER
// (inheritance turned off, its entries kept): both shares go through.
// Another member with an Entra SID is still refused.
func TestOneMemberWithWindowsEntriesOfTheForm(t *testing.T) {
	A := testAccounts(t)
	B, err := ParseAccounts([]string{"S-1-5-21-1000000001-1000000002-1000000003-3001", "S-1-5-21-1000000001-1000000002-1000000003-3002"}, A.Member.String())
	if err != nil {
		t.Fatal(err)
	}
	saved := otherRunner
	t.Cleanup(func() { otherRunner = saved })
	otherRunner = func(s *windows.SID, _ Accounts) (bool, error) { return A.runner(s) || B.runner(s), nil }
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	me := A.Member.String()
	setProtectedList(t, dir, "D:P(A;OICI;FA;;;"+me+")(A;OICIIO;GA;;;BA)(A;OICIIO;GA;;;SY)(A;OICIIO;GA;;;CO)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	f := hold(t, dir)
	defer f.Close()
	for _, x := range []Accounts{A, B} {
		for _, w := range []bool{false, true} {
			if _, err := f.Apply(x, w); err != nil {
				t.Errorf("one member, write %v: %v", w, err)
			}
		}
	}
	C, err := ParseAccounts([]string{"S-1-5-21-1000000001-1000000002-1000000003-4001", "S-1-5-21-1000000001-1000000002-1000000003-4002"}, "S-1-12-1-1111111111-2222222222-3333333333-4444444444")
	if err != nil {
		t.Fatal(err)
	}
	otherRunner = func(s *windows.SID, _ Accounts) (bool, error) { return A.runner(s) || B.runner(s) || C.runner(s), nil }
	var om *OtherMemberError
	if _, err := f.Apply(C, false); !errors.As(err, &om) {
		t.Errorf("an Entra member: %v, want OtherMemberError", err)
	}
}

// A folder shared already for a member whose SID is an Entra ID one
// (S-1-12-1-...): another member's share is refused, as for a local
// member.
func TestOtherEntraMemberRefused(t *testing.T) {
	A := testAccounts(t)
	E, err := ParseAccounts([]string{"S-1-5-21-1000000001-1000000002-1000000003-5001", "S-1-5-21-1000000001-1000000002-1000000003-5002"}, "S-1-12-1-1111111111-2222222222-3333333333-4444444444")
	if err != nil {
		t.Fatal(err)
	}
	saved := otherRunner
	t.Cleanup(func() { otherRunner = saved })
	otherRunner = func(s *windows.SID, _ Accounts) (bool, error) { return A.runner(s) || E.runner(s), nil }
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	defer f.Close()
	if _, err := f.Apply(E, false); err != nil {
		t.Fatalf("the Entra member's share: %v", err)
	}
	var om *OtherMemberError
	for _, w := range []bool{false, true} {
		if _, err := f.Apply(A, w); !errors.As(err, &om) {
			t.Errorf("another member after an Entra one, write %v: %v, want OtherMemberError", w, err)
		}
	}
}

// setProtectedList gives path the protected list s, as this process.
func setProtectedList(t *testing.T, path, s string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(s)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

// A folder closed twice closes its handle once: a handle opened in
// between, which may get the same number, still works afterwards.
func TestFolderCloseTwice(t *testing.T) {
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f, err := Hold(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(ev)
	if err := f.Close(); err != nil {
		t.Errorf("the second close: %v", err)
	}
	if err := windows.SetEvent(ev); err != nil {
		t.Errorf("a handle opened between the closes no longer works: %v", err)
	}
}

// A file of the member's with two names inside the folder, in a folder
// listed again (a name gone between its listing and its open): each
// name is counted and named once.
func TestLinkedCountedOnce(t *testing.T) {
	a := testAccounts(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	x := filepath.Join(dir, "x")
	if err := os.WriteFile(x, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(x, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, a.Member, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(x, filepath.Join(dir, "y")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "z"), []byte("z"), 0o600); err != nil {
		t.Fatal(err)
	}
	gone := false
	t.Cleanup(func() { walkHook = nil })
	walkHook = func(rel string) {
		if rel == "z" && !gone {
			gone = os.Remove(filepath.Join(dir, "z")) == nil
		}
	}
	f := hold(t, dir)
	res, err := f.Apply(a, false)
	walkHook = nil
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !gone {
		t.Fatal("z was not removed mid-walk, so the folder was not listed again")
	}
	if res.Linked != 2 || len(res.LinkedPaths) != 2 || res.LinkedPaths[0] == res.LinkedPaths[1] {
		t.Errorf("linked %d, paths %q; want x and y, once each", res.Linked, res.LinkedPaths)
	}
}

// Hold with a revert that fails: an error naming it, the folder's handle
// closed (it can be renamed), and with an open that fails too, both
// errors kept.
func TestHoldRevertFailure(t *testing.T) {
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	saved := revertToSelf
	t.Cleanup(func() { revertToSelf = saved })
	revertToSelf = func() error {
		if err := saved(); err != nil {
			return err
		}
		return windows.ERROR_ACCESS_DENIED
	}
	if f, err := Hold(dir, nil); err == nil || !strings.Contains(err.Error(), "could not stop using") {
		if f != nil {
			f.Close()
		}
		t.Fatalf("Hold: %v, want the failed revert", err)
	}
	if err := os.Rename(dir, dir+"-moved"); err != nil {
		t.Errorf("the folder's handle was kept: %v", err)
	}
	_, err := Hold(filepath.Join(filepath.Dir(dir), "missing"), nil)
	if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || !strings.Contains(err.Error(), "could not stop using") {
		t.Errorf("Hold of a missing folder: %v, want both errors", err)
	}
}

// A thread whose revert fails is never the caller's: after it, the
// calling thread holds no impersonation token.
func TestRevertFailureNotOnCallersThread(t *testing.T) {
	saved := revertToSelf
	t.Cleanup(func() { revertToSelf = saved })
	revertToSelf = func() error { return windows.ERROR_ACCESS_DENIED } // left impersonating
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := withPrivileges(func(windows.Token) error { return nil }); err == nil {
		t.Fatal("no error for the failed revert")
	}
	var tok windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok)
	if err == nil {
		tok.Close()
		t.Fatal("the calling thread is impersonating")
	}
	if !errors.Is(err, windows.ERROR_NO_TOKEN) {
		t.Errorf("OpenThreadToken: %v", err)
	}
}
