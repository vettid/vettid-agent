//go:build windows

package run

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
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
	if err := programUnchangeable(filepath.Join(sys, "where.exe")); err != nil {
		t.Errorf("System32's where.exe: %v", err)
	}
	own := t.TempDir()
	if _, err := CheckRunPaths([]string{own}); err == nil || !(strings.Contains(err.Error(), "is owned by") || strings.Contains(err.Error(), "can be changed by")) {
		t.Errorf("the member's own folder: %v", err)
	}
	// C:\Users\Public lets INTERACTIVE, SERVICE and BATCH add files.
	public := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users", "Public")
	if _, err := os.Stat(public); err == nil {
		if _, err := CheckRunPaths([]string{public}); err == nil || !strings.Contains(err.Error(), "can be changed by") {
			t.Errorf("%s: %v", public, err)
		}
	}
}

// A folder made only for administrators (owner Administrators, full access
// for Administrators and SYSTEM, read and execute for Users) passes, and a
// program file in it too. Making it needs an elevated administrator (the
// owner Administrators): CI's runner is one; elsewhere the test skips.
func TestServiceRulesAdminFolder(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated administrator (CI's Windows runner)")
	}
	serviceRulesOn(t)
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
	// The same folder letting Users add a file is refused.
	set(dir, "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200af;;;BU)")
	if _, err := CheckRunPaths([]string{dir}); err == nil || !strings.Contains(err.Error(), "S-1-5-32-545") {
		t.Errorf("a folder Users can add to: %v", err)
	}
}
