//go:build windows

package run

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
)

// serviceRulesOn sets serviceRules with the real check for one test.
func serviceRulesOn(t *testing.T) {
	t.Helper()
	old := serviceRules.Load()
	UseServiceRules()
	t.Cleanup(func() { serviceRules.Store(old) })
}

// What the bug was: the token check judges the connector's own user, which
// under the service is the service, not the member. The service rule reads
// the descriptor only, so a folder the member owns is refused even by a
// process (this test) that the token check would also refuse; and System32,
// which only TrustedInstaller and administrators can change, passes.
func TestServiceRulesOnDisk(t *testing.T) {
	serviceRulesOn(t)
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckRunPaths([]string{sys}); err != nil {
		t.Errorf("System32: %v", err)
	}
	if err := programUnchangeable(filepath.Join(sys, "cmd.exe")); err != nil {
		t.Errorf("System32's cmd.exe (every batch run's): %v", err)
	}
	if err := programUnchangeable(filepath.Join(sys, "where.exe")); err != nil {
		t.Errorf("System32's where.exe: %v", err)
		// Every System32 file the rule refuses, with its whole descriptor,
		// so that one run shows what the image holds.
		entries, _ := os.ReadDir(sys)
		for _, e := range entries {
			p := filepath.Join(sys, e.Name())
			if e.IsDir() && e.Type()&os.ModeSymlink == 0 && e.Type()&os.ModeIrregular == 0 {
				continue
			}
			if err := adminOnlyCheck(p, false, admincheck.BesideProgram(refusedServices(""))); err != nil {
				sd, _ := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
					windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
				t.Logf("refused beside the program: %s: %v; %v", p, err, sd)
			}
		}
	}
	own := t.TempDir()
	if _, err := CheckRunPaths([]string{own}); err == nil || !(strings.Contains(err.Error(), "is owned by") || strings.Contains(err.Error(), "can be changed by")) {
		t.Errorf("the member's own folder: %v", err)
	}
	// A file planted beside a program, owned by the member (this test's
	// user), is refused.
	planted := filepath.Join(own, "helper.dll")
	if err := os.WriteFile(planted, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Elevated, the file is owned by Administrators and refused for the
	// user's own entry the temporary folder passes down instead.
	if err := folderEntries(own); err == nil || !strings.Contains(err.Error(), planted+", beside the program, ") ||
		!(strings.Contains(err.Error(), "is owned by") || strings.Contains(err.Error(), "can be changed by")) {
		t.Errorf("a member's file beside the program: %v", err)
	}
	// C:\Users\Public lets INTERACTIVE, SERVICE and BATCH add files.
	public := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users", "Public")
	if _, err := os.Stat(public); err == nil {
		if _, err := CheckRunPaths([]string{public}); err == nil || !strings.Contains(err.Error(), "can be changed by") {
			t.Errorf("%s: %v", public, err)
		}
	}
}

// AdminOnlyFolders on disk, with the service rules off: Program Files and
// System32 pass, a folder this test's user owns is refused, and so is a
// folder under it, through the parent rule.
func TestAdminOnlyFoldersOnDisk(t *testing.T) {
	if serviceRules.Load() {
		t.Fatal("the service rules are on before the test")
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		t.Fatal("no ProgramFiles")
	}
	t.Logf("System32, strictly: %v", AdminOnlyFolders(sys))
	for _, ok := range []string{pf} {
		if err := AdminOnlyFolders(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	// By its full name: a CI runner's temporary folder may hold a short
	// name (RUNNER~1), which AdminOnlyFolders refuses.
	own, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := AdminOnlyFolders(own); err == nil || !strings.HasPrefix(err.Error(), own+" ") ||
		!(strings.Contains(err.Error(), "is owned by") || strings.Contains(err.Error(), "can be changed by")) {
		t.Errorf("the user's own folder: %v", err)
	}
	sub := filepath.Join(own, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := AdminOnlyFolders(sub); err == nil || !strings.Contains(err.Error(), sub+" ") && !strings.Contains(err.Error(), "its folder "+own+" ") {
		t.Errorf("a folder under the user's own: %v", err)
	}
	if serviceRules.Load() {
		t.Fatal("AdminOnlyFolders turned the service rules on")
	}
}

// A folder made only for administrators (owner Administrators, full access
// for Administrators and SYSTEM, read and execute for Users) passes, and a
// program file in it too. Making it needs an elevated administrator (the
// owner Administrators): CI's runner is one; elsewhere the test skips.
func TestServiceRulesAdminFolder(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		// The step that runs the tests elevated sets this: a skip there
		// would hide that the case never ran.
		if os.Getenv("VETTID_AGENT_TEST_ELEVATED") == "1" {
			t.Fatal("VETTID_AGENT_TEST_ELEVATED is set, and this process isn't elevated")
		}
		t.Skip("needs an elevated administrator (CI's Windows runner)")
	}
	serviceRulesOn(t)
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	root := os.Getenv("SystemDrive") + `\`
	dir, err := os.MkdirTemp(root, "vettid-runpath-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	set := func(p, sddl string) {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		owner, _, err := sd.Owner()
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			owner, nil, dacl, nil); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	const adminOnly = "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"
	prog := filepath.Join(dir, "tool.exe")
	if err := os.WriteFile(prog, []byte("MZ"), 0o755); err != nil {
		t.Fatal(err)
	}
	set(dir, adminOnly)
	set(prog, adminOnly)
	if _, err := CheckRunPaths([]string{dir}); err != nil {
		t.Errorf("an administrator-only folder: %v", err)
	}
	if err := programUnchangeable(prog); err != nil {
		t.Errorf("a program in it: %v", err)
	}
	// A file in it that Users may change is refused beside the program.
	other := filepath.Join(dir, "helper.dll")
	if err := os.WriteFile(other, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	set(other, "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1301bf;;;BU)")
	if err := programUnchangeable(prog); err == nil || !strings.Contains(err.Error(), "beside the program, can be changed by S-1-5-32-545") {
		t.Errorf("a changeable file beside the program: %v", err)
	}
	set(other, adminOnly)
	// A junction beside the program (to System32, which passes on its own)
	// is refused as a reparse point.
	junction := filepath.Join(dir, "linked")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, sys).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if err := programUnchangeable(prog); err == nil || !strings.Contains(err.Error(), "reparse point") {
		t.Errorf("a junction beside the program: %v", err)
	}
	if err := os.Remove(junction); err != nil {
		t.Fatal(err)
	}
	if err := programUnchangeable(prog); err != nil {
		t.Errorf("the folder after the junction went: %v", err)
	}
	// The install folder's check is strict: the folder passes as it is, but
	// a file in it that LOCAL SERVICE may change, which a program's folder
	// allows (admincheck.BesideProgram), is refused.
	if err := AdminOnlyFolders(dir); err != nil {
		t.Errorf("an administrator-only install folder: %v", err)
	}
	set(other, "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;LS)")
	if err := programUnchangeable(prog); err != nil {
		t.Errorf("a file LOCAL SERVICE may change, beside a program: %v", err)
	}
	if err := AdminOnlyFolders(dir); err == nil || !strings.Contains(err.Error(), other+", in the folder, ") {
		t.Errorf("a file LOCAL SERVICE may change, in an install folder: %v", err)
	}
	set(other, adminOnly)
	// The same folder letting Users add a file is refused.
	set(dir, "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200af;;;BU)")
	if _, err := CheckRunPaths([]string{dir}); err == nil || !strings.Contains(err.Error(), "S-1-5-32-545") {
		t.Errorf("a folder Users can add to: %v", err)
	}
}

// The token check refuses under a service SID without the service rules,
// and steps aside once they are set.
func TestServiceTokenGuard(t *testing.T) {
	old := processUser
	t.Cleanup(func() { processUser = old })
	processUser = func() (string, error) { return "S-1-5-80-1-2-3-4-5", nil }
	if _, err := writable(t.TempDir(), false); err == nil || !strings.Contains(err.Error(), "runs as a service") {
		t.Fatalf("a service SID without the rules: %v", err)
	}
	serviceRulesOn(t)
	if err := serviceTokenGuard(); err != nil {
		t.Fatalf("with the rules: %v", err)
	}
	serviceRules.Store(false)
	processUser = func() (string, error) { return "S-1-5-21-1-2-3-1001", nil }
	if err := serviceTokenGuard(); err != nil {
		t.Fatalf("a user: %v", err)
	}
}

// Under the service rules a batch file that fails the check is refused,
// whatever the (service's) symbolic-link capability says.
func TestServiceRulesBatchNoFallback(t *testing.T) {
	old, oldCheck := symlinkCapable, checkProgram
	t.Cleanup(func() { symlinkCapable, checkProgram = old, oldCheck })
	symlinkCapable = func() (bool, error) { return false, nil }
	checkProgram = func(string) error { return errors.New("can be changed by S-1-5-11") }
	serviceRulesOn(t)
	if err := batchMayRun(`C:\x\t.cmd`); !errors.Is(err, ErrProgramNotFound) || !strings.Contains(err.Error(), "S-1-5-11") {
		t.Fatalf("%v", err)
	}
	serviceRules.Store(false)
	if err := batchMayRun(`C:\x\t.cmd`); err != nil {
		t.Fatalf("same-account mode, not capable: %v", err)
	}
}

// What folderEntries does with each kind of entry, without elevation: a
// junction is refused, a plain subfolder (the member's own) is skipped, a
// missing folder and one over the cap are refused.
func TestFolderEntriesKinds(t *testing.T) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	withJunction := t.TempDir()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(withJunction, "linked"), sys).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if err := folderEntries(withJunction); err == nil || !strings.Contains(err.Error(), "is a junction") {
		t.Errorf("a junction: %v", err)
	}
	withFolder := t.TempDir()
	if err := os.Mkdir(filepath.Join(withFolder, "plugins"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := folderEntries(withFolder); err != nil {
		t.Errorf("a plain subfolder only: %v", err)
	}
	if err := folderEntries(filepath.Join(withFolder, "missing")); err == nil || !strings.Contains(err.Error(), "can't be") {
		t.Errorf("a missing folder: %v", err)
	}
	old := maxFolderEntries
	t.Cleanup(func() { maxFolderEntries = old })
	maxFolderEntries = 1
	full := t.TempDir()
	for _, n := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(full, n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := folderEntries(full); err == nil || !strings.Contains(err.Error(), "more than 1 entries") {
		t.Errorf("over the cap: %v", err)
	}
}

// The check beside the program needs the connector's own account; if it
// can't be read the folder is refused.
func TestFolderEntriesOwnAccountUnreadable(t *testing.T) {
	old := processUser
	t.Cleanup(func() { processUser = old })
	processUser = func() (string, error) { return "", errors.New("no token") }
	if err := folderEntries(t.TempDir()); err == nil || !strings.Contains(err.Error(), "account can't be read") {
		t.Fatalf("%v", err)
	}
}

// The skip for the system directory (the owner's a, Ground Control
// #21760) matches only that directory, by identity: another case of its
// name is the same directory; a subfolder, SysWOW64, the Windows folder and
// a junction to it are not.
func TestIsSystemDir(t *testing.T) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{sys, strings.ToUpper(sys), strings.ToLower(sys)} {
		if ok, err := isSystemDir(d); err != nil || !ok {
			t.Errorf("%s: %v %v", d, ok, err)
		}
	}
	others := []string{filepath.Join(sys, "drivers"), filepath.Dir(sys), filepath.Join(filepath.Dir(sys), "SysWOW64")}
	for _, d := range others {
		if _, err := os.Stat(d); err != nil {
			continue
		}
		if ok, err := isSystemDir(d); err != nil || ok {
			t.Errorf("%s matched: %v %v", d, ok, err)
		}
	}
	junction := filepath.Join(t.TempDir(), "sys")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, sys).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if ok, err := isSystemDir(junction); ok || err == nil || !strings.Contains(err.Error(), "reparse point") {
		t.Errorf("a junction to the system directory: %v %v", ok, err)
	}
	// System32's files beside a program there aren't checked one by one.
	if err := folderEntries(sys); err != nil {
		t.Errorf("System32: %v", err)
	}
}

// Elsewhere a file beside the program whose descriptor can't be read is
// refused, not skipped.
func TestFolderEntriesUnreadable(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "locked.dll")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// OWNER RIGHTS denied READ_CONTROL: not even the owner (this user) can
	// read the descriptor. It keeps DELETE and WRITE_DAC, so the access can
	// be put back before the temporary folder's removal.
	setDACL(t, f, "D:P(D;;RC;;;OW)(A;;WDSD;;;OW)(A;;FA;;;SY)")
	if err := folderEntries(dir); err == nil || !strings.Contains(err.Error(), f+", beside the program, can't be checked") {
		t.Fatalf("%v", err)
	}
}

// setDACL gives p the protected access list of sddl, and when the test
// ends puts back one that grants this user full access, so that the
// temporary folder can be removed.
func setDACL(t *testing.T, p, sddl string) {
	t.Helper()
	apply := func(sddl string) error {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return err
		}
		// Through a handle opened for WRITE_DAC alone (NtCreateFile;
		// CreateFile would add SYNCHRONIZE and FILE_READ_ATTRIBUTES), and
		// set as it is (SetKernelObjectSecurity): the descriptor itself
		// may not be readable.
		name, err := windows.NewNTUnicodeString(`\??\` + p)
		if err != nil {
			return err
		}
		oa := windows.OBJECT_ATTRIBUTES{ObjectName: name, Attributes: windows.OBJ_CASE_INSENSITIVE}
		oa.Length = uint32(unsafe.Sizeof(oa))
		var h windows.Handle
		var iosb windows.IO_STATUS_BLOCK
		if err := windows.NtCreateFile(&h, windows.WRITE_DAC, &oa, &iosb, nil, 0,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
			windows.FILE_OPEN_REPARSE_POINT, 0, 0); err != nil {
			return err
		}
		defer windows.CloseHandle(h)
		return windows.SetKernelObjectSecurity(h, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, sd)
	}
	me := currentUser(t).String()
	t.Cleanup(func() {
		if err := apply("D:P(A;;FA;;;" + me + ")"); err != nil {
			t.Errorf("%s: the access couldn't be put back: %v", p, err)
		}
	})
	if err := apply(sddl); err != nil {
		t.Fatalf("%s: %v", p, err)
	}
}

// currentUser is this process's user SID.
func currentUser(t *testing.T) *windows.SID {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid
}

// A file beside the program that Users may only write data into (0x2,
// FILE_WRITE_DATA) is refused. Elevated, the file is given to
// Administrators, so the entry is what refuses; as a standard user the
// file stays this user's, and its owner refuses first.
func TestFolderEntriesUsersWriteData(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "helper.dll")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	elevated := windows.GetCurrentProcessToken().IsElevated()
	if elevated {
		ba, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(f, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, ba, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	// This user may read it, so that the descriptor can be read.
	setDACL(t, f, "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x2;;;BU)(A;;0x1200a9;;;"+currentUser(t).String()+")")
	want := "is owned by " + currentUser(t).String()
	if elevated {
		want = "can be changed by S-1-5-32-545 (access 0x2)"
	}
	if err := folderEntries(dir); err == nil || !strings.Contains(err.Error(), f+", beside the program, "+want) {
		t.Fatalf("%v, want %q", err, want)
	}
}

// A file beside the program owned by a user (this one) is refused, though
// its access list is an administrator's.
func TestFolderEntriesUserOwned(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "helper.dll")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	me := currentUser(t)
	if err := windows.SetNamedSecurityInfo(f, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, me, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	setDACL(t, f, "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;BU)")
	if err := folderEntries(dir); err == nil || !strings.Contains(err.Error(), f+", beside the program, is owned by "+me.String()) {
		t.Fatalf("%v", err)
	}
}

// Under a service SID without the separate-account rules, a pinned program
// is refused before its path rules run, and a batch file before any check.
func TestServiceTokenGuardPinnedAndBatch(t *testing.T) {
	oldUser, oldPlain, oldCheck, oldSym := processUser, checkPlain, checkProgram, symlinkCapable
	t.Cleanup(func() { processUser, checkPlain, checkProgram, symlinkCapable = oldUser, oldPlain, oldCheck, oldSym })
	processUser = func() (string, error) { return "S-1-5-80-1-2-3-4-5", nil }
	checkPlain = func(string) error {
		t.Error("the path rules ran for a pinned program under a service token")
		return nil
	}
	checkProgram = func(string) error { return nil }
	symlinkCapable = func() (bool, error) { return false, nil }
	const prog = `C:\x\tool.exe`
	if _, err := checked(prog, prog); !errors.Is(err, ErrProgramNotFound) || !strings.Contains(err.Error(), "runs as a service") {
		t.Errorf("a pinned program: %v", err)
	}
	if _, err := checked(prog, ""); !errors.Is(err, ErrProgramNotFound) || !strings.Contains(err.Error(), "runs as a service") {
		t.Errorf("a program not pinned: %v", err)
	}
	if err := batchMayRun(`C:\x\t.cmd`); !errors.Is(err, ErrProgramNotFound) || !strings.Contains(err.Error(), "runs as a service") {
		t.Errorf("a batch file: %v", err)
	}
	processUser = func() (string, error) { return "S-1-5-21-1-2-3-1001", nil }
	if p, err := checked(prog, ""); err != nil || p != prog {
		t.Errorf("a user: %q %v", p, err)
	}
}

// Beside the program, every installed vettid-agent-* service's SID is
// refused with the connector's own; if the service names can't be read,
// nil (every service SID refused).
func TestRefusedServices(t *testing.T) {
	old := serviceNames
	t.Cleanup(func() { serviceNames = old })
	serviceNames = func() ([]string, error) { return []string{"vettid-agent-work", "VETTID-AGENT-home", "Spooler"}, nil }
	got := refusedServices("S-1-5-80-1-2-3-4-5")
	for _, n := range []string{"vettid-agent-work", "vettid-agent-home"} {
		if !got[channel.ServiceSID(n)] {
			t.Errorf("%s isn't refused", n)
		}
	}
	if !got["S-1-5-80-1-2-3-4-5"] || got[channel.ServiceSID("Spooler")] || len(got) != 3 {
		t.Errorf("%v", got)
	}
	serviceNames = func() ([]string, error) { return nil, errors.New("access denied") }
	if got := refusedServices("S-1-5-80-1-2-3-4-5"); got != nil {
		t.Errorf("reading failed: %v", got)
	}
	// The real service keys, as this user: they are read, and hold a
	// service every Windows has.
	names, err := registryServiceNames()
	if err != nil || len(names) == 0 {
		t.Fatalf("the service keys: %d names, %v", len(names), err)
	}
	found := false
	for _, n := range names {
		found = found || strings.EqualFold(n, "Tcpip")
	}
	if !found {
		t.Errorf("Tcpip isn't among %d service keys", len(names))
	}
}

// The SIDs of the separate-account rule beside a program: the connector's
// own service SID (processUser) and a listed vettid-agent-* service's SID
// are refused, another service's SID passes, and with the service names
// unreadable every service SID is refused.
var (
	besideOwn    = channel.ServiceSID("vettid-agent-me")
	besideListed = channel.ServiceSID("vettid-agent-x")
	besideOther  = channel.ServiceSID("SomeOtherSvc")
)

// fakeBesideServices makes this process's account besideOwn and the
// installed service names vettid-agent-x and Spooler (failing: unreadable)
// for one test. Our own name is not listed, so only own refuses it.
func fakeBesideServices(t *testing.T, failing bool) {
	t.Helper()
	oldUser, oldNames := processUser, serviceNames
	t.Cleanup(func() { processUser, serviceNames = oldUser, oldNames })
	processUser = func() (string, error) { return besideOwn, nil }
	serviceNames = func() ([]string, error) {
		if failing {
			return nil, errors.New("access denied")
		}
		return []string{"vettid-agent-x", "Spooler"}, nil
	}
}

// Without elevation: descriptors made in memory, so the owner can be any
// SID, checked with the set folderEntries builds. The last cases show the
// first ones would fail with an empty own SID or an empty refused set.
func TestBesideProgramServiceSIDs(t *testing.T) {
	check := func(refused map[string]bool, sddl string) error {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		return admincheck.AdminOnlyAllowing(sd, dirRights, admincheck.BesideProgram(refused))
	}
	owned := func(sid string) string { return "O:" + sid + "D:P(A;;FA;;;BA)(A;;FA;;;SY)" }
	changeable := func(sid string) string { return "O:BAD:P(A;;FA;;;BA)(A;;0x1301bf;;;" + sid + ")" }
	for _, c := range []struct {
		name    string
		failing bool
		sid     string
		pass    bool
	}{
		{"our own service", false, besideOwn, false},
		{"a listed vettid-agent service", false, besideListed, false},
		{"another service", false, besideOther, true},
		{"another service, the names unreadable", true, besideOther, false},
	} {
		fakeBesideServices(t, c.failing)
		own, err := processUser()
		if err != nil {
			t.Fatal(err)
		}
		refused := refusedServices(own)
		for kind, sddl := range map[string]string{"owned by": owned(c.sid), "changeable by": changeable(c.sid)} {
			err := check(refused, sddl)
			if c.pass && err != nil {
				t.Errorf("%s %s: %v", kind, c.name, err)
			}
			if !c.pass && (err == nil || !strings.Contains(err.Error(), c.sid)) {
				t.Errorf("%s %s: %v", kind, c.name, err)
			}
		}
	}
	// The cases above tell the real set from the wrong ones: an empty own
	// SID passes our own service, an empty set the listed connector.
	fakeBesideServices(t, false)
	if err := check(refusedServices(""), changeable(besideOwn)); err != nil {
		t.Errorf("an empty own SID refused our own service: %v", err)
	}
	if err := check(map[string]bool{}, changeable(besideListed)); err != nil {
		t.Errorf("an empty set refused the listed connector: %v", err)
	}
}

// On disk, through folderEntries itself: a program and a file beside it,
// both owned by Administrators (setting a service SID as the owner needs
// SeRestorePrivilege), the file changeable by one service SID. Giving the
// files to Administrators needs an elevated administrator: CI's runner
// (VETTID_AGENT_TEST_ELEVATED=1); elsewhere the test skips.
func TestFolderEntriesServiceSIDs(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		if os.Getenv("VETTID_AGENT_TEST_ELEVATED") == "1" {
			t.Fatal("VETTID_AGENT_TEST_ELEVATED is set, and this process isn't elevated")
		}
		t.Skip("needs an elevated administrator (CI's Windows runner)")
	}
	set := func(p, sddl string) {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		owner, _, err := sd.Owner()
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			owner, nil, dacl, nil); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	dir := t.TempDir()
	prog := filepath.Join(dir, "tool.exe")
	other := filepath.Join(dir, "helper.dll")
	for _, p := range []string{prog, other} {
		if err := os.WriteFile(p, []byte("MZ"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	set(prog, "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;BU)")
	for _, c := range []struct {
		name    string
		failing bool
		sid     string
		pass    bool
	}{
		{"our own service", false, besideOwn, false},
		{"a listed vettid-agent service", false, besideListed, false},
		{"another service", false, besideOther, true},
		{"another service, the names unreadable", true, besideOther, false},
	} {
		fakeBesideServices(t, c.failing)
		set(other, "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1301bf;;;"+c.sid+")")
		err := folderEntries(dir)
		if c.pass && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.pass && (err == nil || !strings.Contains(err.Error(), other+", beside the program, can be changed by "+c.sid)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// The two reads of the service keys must hold the same names; order and
// case don't matter.
func TestSameNames(t *testing.T) {
	for _, c := range []struct {
		a, b []string
		want bool
	}{
		{[]string{"Tcpip", "vettid-agent-a"}, []string{"VETTID-AGENT-A", "tcpip"}, true},
		{[]string{"Tcpip", "vettid-agent-a"}, []string{"Tcpip"}, false},
		{[]string{"Tcpip", "vettid-agent-a"}, []string{"Tcpip", "vettid-agent-b"}, false},
		{[]string{"a", "a"}, []string{"a", "b"}, false},
		{nil, nil, true},
	} {
		if got := sameNames(c.a, c.b); got != c.want {
			t.Errorf("sameNames(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// TestAdminOnlyTreeInstallerNames: through the walk, on NTFS, with the
// five installer names skipped: a folder etc\hosts is checked and a
// foreign file in it refused; a junction etc\services is checked and
// refused; a file etc\networks held open with no sharing is passed by
// (never opened); a missing etc\protocols and a plain etc\mtab pass.
func TestAdminOnlyTreeInstallerNames(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(tmp, "Git")
	etc := filepath.Join(root, "etc")
	if err := os.MkdirAll(filepath.Join(etc, "hosts"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(tmp, "elsewhere")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(etc, "services"), target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	for _, f := range []string{filepath.Join("hosts", "foreign"), "mtab", "networks"} {
		if err := os.WriteFile(filepath.Join(etc, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	u, _ := windows.UTF16PtrFromString(filepath.Join(etc, "networks"))
	h, err := windows.CreateFile(u, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	names := map[string]bool{"hosts": true, "mtab": true, "networks": true, "protocols": true, "services": true}
	skip := func(rel string) bool { return filepath.Dir(rel) == "etc" && names[filepath.Base(rel)] }

	old := adminOnlyAt
	t.Cleanup(func() { adminOnlyAt = old })
	checked := map[string]bool{}
	// The foreign file and any reparse point are refused; the rest pass.
	adminOnlyAt = func(p string, parent bool) error {
		if parent {
			return nil
		}
		checked[p] = true
		if filepath.Base(p) == "foreign" {
			return errors.New("is owned by S-1-5-21-1")
		}
		if fi, err := os.Lstat(p); err != nil || fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return errors.New("is a reparse point")
		}
		return nil
	}
	err = AdminOnlyTree(context.Background(), root, skip)
	var te *TreeError
	if !errors.As(err, &te) || te.Count != 2 {
		t.Fatalf("AdminOnlyTree: %v; want etc\\hosts\\foreign and etc\\services refused", err)
	}
	for _, p := range []string{filepath.Join(etc, "hosts"), filepath.Join(etc, "hosts", "foreign"), filepath.Join(etc, "services")} {
		if !checked[p] {
			t.Errorf("%s was not checked", p)
		}
	}
	for _, p := range []string{filepath.Join(etc, "networks"), filepath.Join(etc, "mtab"), filepath.Join(target)} {
		if checked[p] {
			t.Errorf("%s was checked", p)
		}
	}
}
