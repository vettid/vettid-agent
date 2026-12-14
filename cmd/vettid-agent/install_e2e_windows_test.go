//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/channel"
	installer "github.com/vettid/vettid-agent/internal/install"
	runpkg "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runner"
)

// The installer for real (AGENT-PLAN §6 A5.5), for a throwaway standard
// member: what it makes is read back, a second install of the name is
// refused, the service starts with the privileges it was given, and the
// member may start and query it but not stop or reconfigure it. The
// member checks are faked here: CI's runner account is the built-in
// Administrator, whose token User Account Control doesn't split, so the
// installer's own check refuses it (internal/install tests them). What
// was made is removed afterwards, as the uninstaller (a later part) will.
// CI only.
func TestInstallEndToEnd(t *testing.T) {
	requireElevated(t)
	bin := os.Getenv(serviceBinaryEnv)
	if bin == "" {
		t.Fatalf("%s names the vettid-agent binary to install", serviceBinaryEnv)
	}
	// The program and the launcher under the names the installer copies.
	src := t.TempDir()
	copyFile(t, bin, filepath.Join(src, "vettid-agent.exe"))
	if lb := os.Getenv(launcherBinaryEnv); lb != "" {
		copyFile(t, lb, filepath.Join(src, "vettid-agent-launcher.exe"))
	}
	member := newE2EUser(t)
	n := "inst" + randomHex(4)
	name := channel.ServiceName(n)
	svcSID := channel.ServiceSID(name)

	oldR, oldC, oldP := installResolve, installCheck, installProgram
	t.Cleanup(func() { installResolve, installCheck, installProgram = oldR, oldC, oldP })
	installCheck = func(installer.Member) error { return nil }
	installProgram = func() (string, error) { return filepath.Join(src, "vettid-agent.exe"), nil }

	rc, out, errOut := runAs(t, nil, "install", "--name", n, "--member", member.name, "--yes")
	t.Cleanup(func() { uninstallForTest(t, n) })
	if rc != 0 {
		t.Fatalf("install: exit %d\nstdout %s\nstderr %s", rc, out, errOut)
	}
	t.Logf("install said:\n%s", out)
	if !strings.Contains(out, member.sid.String()) {
		t.Errorf("the output doesn't name the member's SID: %q", out)
	}

	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		t.Fatalf("the service: %v", err)
	}
	defer s.Close()
	pf, _ := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	dir := filepath.Join(pf, "VettID", n)
	prog := filepath.Join(dir, "vettid-agent.exe")

	t.Run("the service's configuration", func(t *testing.T) {
		c, err := s.Config()
		if err != nil {
			t.Fatal(err)
		}
		if want := `"` + prog + `" service --name ` + n; c.BinaryPathName != want {
			t.Errorf("ImagePath %q, want %q", c.BinaryPathName, want)
		}
		if c.ServiceStartName != `NT SERVICE\`+name || c.StartType != mgr.StartManual || c.SidType != windows.SERVICE_SID_TYPE_UNRESTRICTED {
			t.Errorf("account %q, start %d, SID type %d", c.ServiceStartName, c.StartType, c.SidType)
		}
		privs := requiredPrivileges(t, s.Handle)
		slices.Sort(privs)
		if want := []string{"SeAssignPrimaryTokenPrivilege", "SeChangeNotifyPrivilege"}; !slices.Equal(privs, want) {
			t.Errorf("required privileges %v, want %v", privs, want)
		}
		// Three restarts a second apart, then nothing, the count reset
		// after a minute with no failure.
		ra, err := s.RecoveryActions()
		if err != nil || len(ra) != 4 {
			t.Fatalf("recovery actions %+v, %v", ra, err)
		}
		for i, a := range ra {
			want := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: time.Second}
			if i == 3 {
				want = mgr.RecoveryAction{Type: mgr.NoAction}
			}
			if a != want {
				t.Errorf("recovery action %d: %+v, want %+v", i, a, want)
			}
		}
		if reset, err := s.ResetPeriod(); err != nil || reset != 60 {
			t.Errorf("reset period %d, %v", reset, err)
		}
	})

	t.Run("one LSA grant", func(t *testing.T) {
		sid, _ := windows.StringToSid(svcSID)
		rights, err := runner.Rights(sid)
		if err != nil || !slices.Equal(rights, []string{"SeAssignPrimaryTokenPrivilege"}) {
			t.Errorf("the service account's rights: %v, %v", rights, err)
		}
	})

	t.Run("the service's access list", func(t *testing.T) {
		sd, err := windows.GetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s", sd.String())
		acl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		masks := map[string]uint32{}
		for i := uint32(0); i < uint32(acl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(acl, i, &ace); err != nil {
				t.Fatal(err)
			}
			if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
				t.Errorf("entry %d is of type %d", i, ace.Header.AceType)
			}
			masks[(*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()] |= uint32(ace.Mask)
		}
		if m := masks[member.sid.String()]; m != windows.SERVICE_START|windows.SERVICE_QUERY_STATUS {
			t.Errorf("the member's rights %#x, want start and query status only", m)
		}
		if _, ok := masks["S-1-5-4"]; ok {
			t.Error("INTERACTIVE has an entry")
		}
	})

	t.Run("the files", func(t *testing.T) {
		if err := runpkg.AdminOnlyFolders(dir); err != nil {
			t.Errorf("the program folder: %v", err)
		}
		if _, err := os.Stat(prog); err != nil {
			t.Error(err)
		}
		c, err := channel.ReadServiceConfig(n)
		if err != nil || c.Member != member.sid.String() {
			t.Errorf("the configuration: %+v, %v", c, err)
		}
		cfg, _ := channel.ConfigPath(n)
		// The configuration: the member and the service's account read
		// it; Users have no entry.
		csd, err := windows.GetNamedSecurityInfo(cfg, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil || !strings.HasPrefix(csd.String(), "O:BAD:P") || strings.Contains(csd.String(), ";;;BU)") ||
			!strings.Contains(csd.String(), ";;;"+member.sid.String()+")") || !strings.Contains(csd.String(), ";;;"+svcSID+")") {
			t.Errorf("the configuration's access: %v, %v", csd, err)
		}
		// The shared folders: owned by Administrators, protected, with
		// Administrators' and SYSTEM's full entries and Users' read; the
		// agent folder also gives the service's account its entry, on that
		// folder only.
		for _, d := range []string{filepath.Dir(filepath.Dir(cfg)), filepath.Dir(cfg)} {
			sd, err := windows.GetNamedSecurityInfo(d, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
			if err != nil {
				t.Fatalf("%s: %v", d, err)
			}
			s := sd.String()
			t.Logf("%s: %s", d, s)
			for _, e := range []string{"O:BAD:P", "(A;OICI;FA;;;BA)", "(A;OICI;FA;;;SY)", "(A;OICI;0x1200a9;;;BU)"} {
				if !strings.Contains(s, e) {
					t.Errorf("%s lacks %s: %s", d, e, s)
				}
			}
		}
		sd, err := windows.GetNamedSecurityInfo(filepath.Dir(cfg), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil || !strings.Contains(sd.String(), "(A;;0x1200ad;;;"+svcSID+")") {
			t.Errorf("the agent folder gives the service's account nothing: %v, %v", sd, err)
		}
		// The event source.
		if out, err := exec.Command("reg", "query", `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\`+name).CombinedOutput(); err != nil {
			t.Errorf("the event source: %v: %s", err, out)
		}
	})

	t.Run("a second install of the name is refused", func(t *testing.T) {
		rc, _, errOut := runAs(t, nil, "install", "--name", n, "--member", member.name, "--yes")
		if rc != 1 || !strings.Contains(errOut, "already installed") || !strings.Contains(errOut, "the service "+name+" exists") {
			t.Errorf("exit %d, stderr %q", rc, errOut)
		}
		if _, err := os.Stat(prog); err != nil {
			t.Errorf("the first install's program: %v", err)
		}
	})

	t.Run("the member may start and query it, not stop or change it", func(t *testing.T) {
		member.as(t, func() {
			scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
			if err != nil {
				t.Errorf("the service manager: %v", err)
				return
			}
			defer windows.CloseServiceHandle(scm)
			p, _ := windows.UTF16PtrFromString(name)
			for _, c := range []struct {
				access uint32
				ok     bool
			}{
				{windows.SERVICE_START | windows.SERVICE_QUERY_STATUS, true},
				{windows.SERVICE_STOP, false},
				{windows.SERVICE_CHANGE_CONFIG, false},
				{windows.SERVICE_QUERY_CONFIG, false},
				{windows.WRITE_DAC, false},
				{windows.DELETE, false},
			} {
				h, err := windows.OpenService(scm, p, c.access)
				if err == nil {
					windows.CloseServiceHandle(h)
				}
				if (err == nil) != c.ok || (!c.ok && !errors.Is(err, windows.ERROR_ACCESS_DENIED)) {
					t.Errorf("access %#x: %v, want allowed %v", c.access, err, c.ok)
				}
			}
		})
	})

	t.Run("it starts with its privileges", func(t *testing.T) {
		if err := s.Start(); err != nil {
			t.Fatalf("start: %v", err)
		}
		for end := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			st, err := s.Query()
			if err != nil {
				t.Fatal(err)
			}
			if st.State == svc.Running {
				break
			}
			if st.State == svc.Stopped || time.Now().After(end) {
				t.Fatalf("state %d, exit %d, its own code %d", st.State, st.Win32ExitCode, st.ServiceSpecificExitCode)
			}
		}
		if _, err := s.Control(svc.Stop); err != nil {
			t.Errorf("stop: %v", err)
		}
	})

	// The first pairing's service made its state folder in the agent
	// folder when it started; the agent folder's entry for the second
	// pairings' accounts are added beside it, and the first's is kept.
	t.Run("two more pairings install beside the first, at once", func(t *testing.T) {
		cfg, _ := channel.ConfigPath(n)
		if _, err := os.Lstat(filepath.Join(filepath.Dir(cfg), n)); err != nil {
			t.Logf("the first pairing's state folder: %v", err)
		}
		// Two more, at once: the install lock keeps each from losing the
		// other's entry.
		names := []string{"inst" + randomHex(4), "inst" + randomHex(4)}
		errs := make(chan error, len(names))
		for _, nn := range names {
			t.Cleanup(func() { uninstallForTest(t, nn) })
			go func() {
				_, err := installer.Install(installer.Options{Name: nn, Member: installer.Member{Name: member.name, SID: member.sid.String()},
					Program: filepath.Join(src, "vettid-agent.exe")})
				errs <- err
			}()
		}
		for range names {
			if err := <-errs; err != nil {
				t.Errorf("install: %v", err)
			}
		}
		sd, err := windows.GetNamedSecurityInfo(filepath.Dir(cfg), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		for _, sid := range []string{svcSID, channel.ServiceSID(channel.ServiceName(names[0])), channel.ServiceSID(channel.ServiceName(names[1]))} {
			if !strings.Contains(sd.String(), ";;;"+sid+")") {
				t.Errorf("the agent folder has no entry for %s: %s", sid, sd.String())
			}
		}
	})

	// Program Files holds other programs' folders and links: one beside
	// VettID doesn't stop an install.
	t.Run("a link beside VettID in Program Files does not stop it", func(t *testing.T) {
		pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
		if err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(pf, "vtest"+randomHex(4))
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, t.TempDir()).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v: %s", err, out)
		}
		t.Cleanup(func() { os.Remove(link) })
		nn := "inst" + randomHex(4)
		t.Cleanup(func() { uninstallForTest(t, nn) })
		if _, err := installer.Install(installer.Options{Name: nn, Member: installer.Member{Name: member.name, SID: member.sid.String()},
			Program: filepath.Join(src, "vettid-agent.exe")}); err != nil {
			t.Errorf("install: %v", err)
		}
	})
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

// requiredPrivileges reads a service's required-privileges list.
func requiredPrivileges(t *testing.T, h windows.Handle) []string {
	t.Helper()
	var need uint32
	_ = windows.QueryServiceConfig2(h, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, nil, 0, &need)
	buf := make([]byte, need+8)
	if err := windows.QueryServiceConfig2(h, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &buf[0], uint32(len(buf)), &need); err != nil {
		t.Fatalf("required privileges: %v", err)
	}
	p := *(**uint16)(unsafe.Pointer(&buf[0]))
	var out []string
	for p != nil && *p != 0 {
		s := windows.UTF16PtrToString(p)
		out = append(out, s)
		p = (*uint16)(unsafe.Add(unsafe.Pointer(p), 2*(len(windows.StringToUTF16(s)))))
	}
	return out
}

// uninstallForTest removes what an install of pairing n made: the
// service (its LSA grant first), the event source, the configuration
// file, the program folder, the service's entry on the agent folder, its
// state folder and its account's profile. Each failure is reported.
func uninstallForTest(t *testing.T, n string) {
	name := channel.ServiceName(n)
	svcSID := channel.ServiceSID(name)
	if m, err := mgr.Connect(); err == nil {
		if s, err := m.OpenService(name); err == nil {
			if st, err := s.Query(); err == nil && st.State != svc.Stopped {
				_, _ = s.Control(svc.Stop)
				for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
					if st, err := s.Query(); err != nil || st.State == svc.Stopped {
						break
					}
				}
			}
			if sid, err := windows.StringToSid(svcSID); err == nil {
				if err := runner.RemoveAllRights(sid); err != nil {
					t.Errorf("removing the service account's rights: %v", err)
				}
			}
			if err := s.Delete(); err != nil {
				t.Errorf("deleting the service: %v", err)
			}
			s.Close()
		}
		m.Disconnect()
	}
	if out, err := exec.Command("reg", "delete", `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\`+name, "/f").CombinedOutput(); err != nil && !strings.Contains(string(out), "unable to find") {
		t.Logf("the event source: %v: %s", err, out)
	}
	cfg, _ := channel.ConfigPath(n)
	if err := os.Remove(cfg); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the configuration file: %v", err)
	}
	agentDir := filepath.Dir(cfg)
	if err := installer.RevokeAgentFolderAccess(n); err != nil {
		t.Errorf("the agent folder's entry: %v", err)
	}
	state := filepath.Join(agentDir, n)
	if _, err := os.Stat(state); err == nil {
		_ = exec.Command("takeown", "/f", state, "/r", "/d", "y").Run()
		_ = exec.Command("icacls", state, "/reset", "/t").Run()
		if err := os.RemoveAll(state); err != nil {
			t.Errorf("the state folder: %v", err)
		}
	}
	pf, _ := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err := os.RemoveAll(filepath.Join(pf, "VettID", n)); err != nil {
		t.Errorf("the program folder: %v", err)
	}
	sp, _ := windows.UTF16PtrFromString(svcSID)
	_, _, _ = procDeleteProfileE2E.Call(uintptr(unsafe.Pointer(sp)), 0, 0)
}
