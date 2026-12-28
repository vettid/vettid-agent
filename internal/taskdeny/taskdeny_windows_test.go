//go:build windows

package taskdeny

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runner"
)

const runnerSID = "S-1-5-21-1-2-3-2001"

// The folders' real lists (System32\Tasks, Tasks), as Windows 11 has
// them, with the deny entry in each place it may be.
const (
	sys32 = "(A;OICIIO;FA;;;CO)(A;CI;FW;;;AU)(A;CI;FA;;;SY)(A;OI;0x1f019f;;;SY)(A;CI;FW;;;LS)(A;CI;FW;;;NS)(A;OI;0x1f019f;;;BA)(A;CI;FA;;;BA)"
	tasks = "(A;OICIIO;GA;;;CO)(A;;0x1200ab;;;AU)(A;OICIIO;GA;;;SY)(A;;FA;;;SY)(A;OICIIO;GA;;;BA)(A;;FA;;;BA)"
)

// A deny entry passes only explicit, for the account, denying all of
// Mask, on the folder and all its subfolders, before every entry that
// can allow (plain, object or callback).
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
		{"after an object allow", "D:PAI(OA;CI;FW;;;AU)(D;CI;0x40116;;;" + runnerSID + ")" + sys32, false},
		{"after a callback allow", "D:PAI(XA;CI;FW;;;AU;(Member_of {SID(AU)}))(D;CI;0x40116;;;" + runnerSID + ")" + sys32, false},
		{"not WRITE_DAC", "D:PAI(D;CI;0x116;;;" + runnerSID + ")" + sys32, false},
		{"not adding folders", "D:PAI(D;CI;0x40112;;;" + runnerSID + ")" + sys32, false},
		{"the folder only", "D:PAI(D;;0x40116;;;" + runnerSID + ")" + sys32, false},
		{"its subfolders only", "D:PAI(D;CIIO;0x40116;;;" + runnerSID + ")" + sys32, false},
		{"one level only", "D:PAI(D;CINP;0x40116;;;" + runnerSID + ")" + sys32, false},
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
// ErrMissing (the folders are readable to an authenticated user), and
// Detail drops ErrMissing's own words.
func TestCheckUndenied(t *testing.T) {
	sid, _ := windows.StringToSid(runnerSID)
	err := Check(sid)
	if !errors.Is(err, ErrMissing) {
		t.Fatalf("%v", err)
	}
	if d := Detail(err); strings.Contains(d, ErrMissing.Error()) || !strings.Contains(d, "has no deny entry for it") {
		t.Errorf("Detail: %q", d)
	}
}

// localGuest is this computer's Guest account (RID 501), a local
// account no test signs in as: a stand-in run account for Authz. The
// test is skipped when this user is not a local account.
func localGuest(t *testing.T) *windows.SID {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	s := u.User.Sid.String()
	parts := strings.Split(s, "-")
	if len(parts) != 8 || parts[3] != "21" {
		t.Skipf("this user %s is not a local account", s)
	}
	_, dom, _, err := u.User.Sid.LookupAccount("")
	host, _ := os.Hostname()
	if err != nil || !strings.EqualFold(dom, host) {
		t.Skipf("this user's domain %q is not this computer %q (%v)", dom, host, err)
	}
	g, err := windows.StringToSid(strings.Join(parts[:7], "-") + "-501")
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// listOf is path's list, as SDDL, without the auto-inherited mark
// Windows adds to a list it writes (it changes no entry).
func listOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	s := sd.String()
	if i := strings.Index(s, "D:"); i >= 0 {
		s = s[i:]
	}
	return strings.Replace(strings.Replace(s, "D:PAI", "D:P", 1), "D:AI", "D:", 1)
}

// On a tree this user owns, with a local account (Guest) able to write
// to it: Authz says it can change the folder and the file; Add's entries
// stop that; taking them off puts the lists back as they were, and an
// entry of another layout for the account is left (and counted).
func TestOwnEntries(t *testing.T) {
	guest := localGuest(t)
	root := t.TempDir()
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FW;;;" + guest.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(sub, "task")
	if err := os.WriteFile(file, []byte("<Task/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	ac, err := newRunnerAccess(guest)
	if err != nil {
		t.Fatal(err)
	}
	defer ac.close()
	items := []target{{path: sub, dir: true}, {path: file}}
	before := map[string]string{}
	for _, it := range items {
		before[it.path] = listOf(t, it.path)
		if can, err := ac.canChange(it.path); err != nil || !can {
			t.Fatalf("%s before: can change %v, %v", it.path, can, err)
		}
	}
	for _, it := range items {
		if err := addOwn(it, guest); err != nil {
			t.Fatalf("addOwn %s: %v", it.path, err)
		}
	}
	for _, it := range items {
		if can, err := ac.canChange(it.path); err != nil || can {
			t.Errorf("%s denied: can change %v, %v\n%s", it.path, can, err, listOf(t, it.path))
		}
	}
	for _, it := range items {
		if left, err := dropOwn(it, guest); err != nil || left != 0 {
			t.Errorf("dropOwn %s: %d left, %v", it.path, left, err)
		}
		if got := listOf(t, it.path); got != before[it.path] {
			t.Errorf("%s after dropOwn:\n%s\nwas\n%s", it.path, got, before[it.path])
		}
		if can, err := ac.canChange(it.path); err != nil || !can {
			t.Errorf("%s after dropOwn: can change %v, %v", it.path, can, err)
		}
	}
	// An entry for the account that Add does not make is not removed.
	if err := addOwn(target{path: file, top: true}, guest); err != nil {
		t.Fatal(err)
	}
	if left, err := dropOwn(target{path: file}, guest); err != nil || left != 1 {
		t.Errorf("another layout: %d left, %v", left, err)
	}
}

// A NULL list (anyone may do anything) is refused before any write, and
// left as it was.
func TestNullListRefused(t *testing.T) {
	guest := localGuest(t)
	file := filepath.Join(t.TempDir(), "task")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(file, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	before := listOf(t, file)
	if _, err := readSD(file, false); err == nil || !strings.Contains(err.Error(), "NULL") {
		t.Errorf("readSD: %v", err)
	}
	if err := addOwn(target{path: file}, guest); err == nil {
		t.Error("addOwn on a NULL list: no error")
	}
	if got := listOf(t, file); got != before {
		t.Errorf("changed: %s, was %s", got, before)
	}
}

// walk lists files and folders under the root, and a junction as
// itself, never what it points to.
func TestWalk(t *testing.T) {
	root := t.TempDir()
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "elsewhere"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a", "b", "task"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/d", "/c", "mklink", "/J", filepath.Join(root, "j"), other).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	got, err := walk(root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, it := range got {
		rel, _ := filepath.Rel(root, it.path)
		if it.dir {
			rel += `\`
		}
		names = append(names, rel)
	}
	want := `a\ a\b\ a\b\task j\`
	if strings.Join(names, " ") != want {
		t.Errorf("walk: %q, want %q", strings.Join(names, " "), want)
	}
}

// tree makes a disposable task root with dacl (SDDL, %G for the
// account), a subfolder and a task file in it, and returns the root and
// every path's list.
func tree(t *testing.T, dacl string, guest *windows.SID) (string, map[string]string) {
	t.Helper()
	root := t.TempDir()
	sd, err := windows.SecurityDescriptorFromString(strings.ReplaceAll(dacl, "%G", guest.String()))
	if err != nil {
		t.Fatal(err)
	}
	d, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, d, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "Microsoft", "Windows"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Microsoft", "Windows", "task"), []byte("<Task/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	lists := map[string]string{root: listOf(t, root)}
	under, err := walk(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range under {
		lists[it.path] = listOf(t, it.path)
	}
	return root, lists
}

// Add and Remove on disposable roots: a root where the account may write
// is denied, with the files under it, passes checkTreeIn, and is as
// before after Remove; a root whose list also lets it delete is refused,
// and nothing is left changed.
func TestAddToRoots(t *testing.T) {
	guest := localGuest(t)
	unchanged := func(lists map[string]string) {
		t.Helper()
		for p, was := range lists {
			if got := listOf(t, p); got != was {
				t.Errorf("%s: %s, was %s", p, got, was)
			}
		}
	}
	root, lists := tree(t, "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FW;;;%G)", guest)
	if err := checkTreeIn(guest, []string{root}); !errors.Is(err, ErrMissing) {
		t.Errorf("checkTreeIn before: %v", err)
	}
	if n, err := countIn(guest, []string{root}); err != nil || n != 0 {
		t.Errorf("countIn before: %d, %v", n, err)
	}
	if err := addTo(guest, 0, []string{root}, false); err != nil {
		t.Fatalf("addTo: %v", err)
	}
	// The root, and each file and folder under it its list lets the
	// account change.
	if n, err := countIn(guest, []string{root}); err != nil || n < 2 {
		t.Errorf("countIn after: %d, %v", n, err)
	}
	if err := checkTreeIn(guest, []string{root}); err != nil {
		t.Errorf("checkTreeIn after: %v", err)
	}
	if n, err := entries(filepath.Join(root, "Microsoft", "Windows", "task"), guest); err != nil || n != 1 {
		t.Errorf("the task file: %d entries, %v", n, err)
	}
	if err := removeFrom(guest, []string{root}); err != nil {
		t.Errorf("removeFrom: %v", err)
	}
	if n, err := countIn(guest, []string{root}); err != nil || n != 0 {
		t.Errorf("countIn after removeFrom: %d, %v", n, err)
	}
	unchanged(lists)

	root, lists = tree(t, "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FW;;;%G)(A;;SD;;;%G)", guest)
	if err := addTo(guest, 0, []string{root}, false); err == nil || !strings.Contains(err.Error(), "could still change the task folder") {
		t.Errorf("addTo, a root it may delete: %v", err)
	}
	unchanged(lists)

	// Keeping: what it made stays, so an account that stays keeps it;
	// Remove takes it off by the SID.
	root, lists = tree(t, "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FW;;;%G)(A;;SD;;;%G)", guest)
	if err := addTo(guest, 0, []string{root}, true); err == nil || !strings.Contains(err.Error(), "the entries already made stay, for the undo") {
		t.Errorf("addTo keeping, a root it may delete: %v", err)
	}
	if n, err := entries(root, guest); err != nil || n == 0 {
		t.Errorf("the root after a refused add, keeping: %d entries for the account, %v", n, err)
	}
	// Again: the top entry is there already, so it is refused before
	// making one, and says nothing of entries made.
	if err := addTo(guest, 0, []string{root}, true); err == nil || !strings.Contains(err.Error(), "could still change the task folder") || strings.Contains(err.Error(), "already made") {
		t.Errorf("addTo keeping, refused before any entry: %v", err)
	}
	if err := removeFrom(guest, []string{root}); err != nil {
		t.Errorf("removeFrom: %v", err)
	}
	unchanged(lists)
}

// Add, Check, CheckTree, Remove on the real task trees, for a real run
// account made for the test: every list is as before afterwards, and
// Add twice changes nothing more. Elevated, CI only: it changes Windows'
// task folders and makes an account.
func TestAddRemove(t *testing.T) {
	if os.Getenv("VETTID_AGENT_TEST_OTHER_USER") != "1" {
		t.Skip("set VETTID_AGENT_TEST_OTHER_USER=1 to change the task folders (CI only)")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("needs an elevated process")
	}
	b := make([]byte, 4)
	rand.Read(b)
	n := "td" + hex.EncodeToString(b)
	acct, pw, err := runner.Create(n, 1)
	if err != nil {
		t.Fatal(err)
	}
	clear(pw)
	t.Cleanup(func() {
		if err := runner.Remove(n, 1); err != nil {
			t.Errorf("runner.Remove: %v", err)
		}
	})
	sid := acct.SID
	folders, err := Folders()
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]string{}
	for _, f := range folders {
		before[f] = listOf(t, f)
		under, err := walk(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range under {
			before[it.path] = listOf(t, it.path)
		}
	}
	if err := CheckTree(sid); !errors.Is(err, ErrMissing) {
		t.Errorf("CheckTree before Add: %v", err)
	}
	t.Cleanup(func() { _ = Remove(sid) })
	for i := 0; i < 2; i++ {
		if err := Add(sid); err != nil {
			t.Fatalf("Add %d: %v", i+1, err)
		}
	}
	if err := CheckTree(sid); err != nil {
		t.Fatalf("CheckTree: %v", err)
	}
	items := 0
	for path := range before {
		n, err := entries(path, sid)
		if err != nil {
			t.Fatal(err)
		}
		top := path == folders[0] || path == folders[1]
		switch {
		case top && n != 1, n > 1:
			t.Errorf("%s: %d entries", path, n)
		case !top && n == 1:
			items++
		}
	}
	t.Logf("%d items under the task folders had entries of their own; %d walked", items, len(before)-2)
	if err := Remove(sid); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := Check(sid); !errors.Is(err, ErrMissing) {
		t.Errorf("Check after Remove: %v", err)
	}
	for path, was := range before {
		if got := listOf(t, path); got != was {
			t.Errorf("%s changed: %s, was %s", path, got, was)
		}
	}
}

// An item whose list is NULL after Add (set so by something else) holds
// no entry of ours: Remove passes over it, and it keeps nothing.
func TestRemoveNullListItem(t *testing.T) {
	guest := localGuest(t)
	root, _ := tree(t, "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FW;;;%G)", guest)
	if err := addTo(guest, 0, []string{root}, false); err != nil {
		t.Fatalf("addTo: %v", err)
	}
	task := filepath.Join(root, "Microsoft", "Windows", "task")
	if err := windows.SetNamedSecurityInfo(task, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	// The list is NULL, not merely empty: the case removal passes over.
	sd, err := windows.GetNamedSecurityInfo(task, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if dacl, _, err := sd.DACL(); dacl != nil || err != nil {
		t.Fatalf("the task's list is not NULL: %v, %v", dacl, err)
	}
	if err := removeFrom(guest, []string{root}); err != nil {
		t.Errorf("removeFrom: %v", err)
	}
	for _, p := range []string{root, filepath.Join(root, "Microsoft")} {
		if n, err := denyEntries(p, guest); err != nil || n != 0 {
			t.Errorf("%s after removeFrom: %d deny entries, %v", p, n, err)
		}
	}
}
