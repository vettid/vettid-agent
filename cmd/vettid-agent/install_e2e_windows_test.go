//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
	"github.com/vettid/vettid-agent/internal/share"
	"github.com/vettid/vettid-agent/internal/taskdeny"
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
	// From a folder others can change, install is refused before it
	// changes anything.
	installProgram = func() (string, error) { return filepath.Join(src, "vettid-agent.exe"), nil }
	if rc, _, errOut := runAs(t, nil, "install", "--name", n, "--member", member.name, "--yes"); rc != 1 || !strings.Contains(errOut, "only an administrator can change") {
		t.Errorf("an install from %s: exit %d, stderr %q", src, rc, errOut)
	}
	if pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err != nil {
		t.Fatal(err)
	} else if _, err := os.Lstat(filepath.Join(pf, "VettID", n)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused install left its program folder: %v", err)
	}
	installSrc := stageAdminOnly(t, src)
	installProgram = func() (string, error) { return filepath.Join(installSrc, "vettid-agent.exe"), nil }

	// A run path and a run variable: the service started at the hand-over
	// reads and checks them, so a refused one fails the install.
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		t.Fatal(err)
	}
	rc, out, errOut := runAs(t, nil, "install", "--name", n, "--member", member.name, "--yes",
		"--run-path", filepath.Join(win, "System32"), "--run-env", "VETTID_E2E="+e2eSetting)
	t.Cleanup(func() { uninstallForTest(t, n) })
	if rc != 0 {
		t.Fatalf("install: exit %d\nstdout %s\nstderr %s", rc, out, errOut)
	}
	t.Logf("install said:\n%s", out)
	if strings.Contains(out+errOut, e2eSetting) || !strings.Contains(out, "the run variables VETTID_E2E (values not shown)") {
		t.Errorf("install's output on the run configuration: %q", out)
	}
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
	// Closed early by the uninstall subtest: a service is deleted only
	// once no one holds it open.
	sOpen := true
	defer func() {
		if sOpen {
			s.Close()
		}
	}()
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
		// The run configuration: Administrators and SYSTEM change it, and
		// only the service's account reads it; not the member, not Users.
		rc, err := channel.ReadRunConfig(n)
		if err != nil || len(rc.RunPath) != 1 || len(rc.RunEnv) != 1 || rc.RunEnv[0].Name != "VETTID_E2E" || rc.RunEnv[0].Value != e2eSetting {
			t.Errorf("the run configuration: %v, %v", rc.Names(), err)
		}
		rcPath, _ := channel.RunConfigPath(n)
		rsd, err := windows.GetNamedSecurityInfo(rcPath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil || rsd.String() != "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;"+svcSID+")" {
			t.Errorf("the run configuration's access: %v, %v", rsd, err)
		}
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

	programs, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, 0)
	if err != nil {
		t.Fatal(err)
	}
	cuts := filepath.Join(programs, "VettID")
	pairLink, forgetLink := filepath.Join(cuts, "Pair "+n+".lnk"), filepath.Join(cuts, "Forget "+n+".lnk")
	t.Run("the Start menu shortcuts", func(t *testing.T) {
		if !strings.Contains(out, "Made the Start menu shortcuts in "+cuts+`: "Pair `+n+`" and "Forget `+n+`".`) {
			t.Errorf("install doesn't name the shortcuts: %q", out)
		}
		// The folder: owned by Administrators, protected, Users read it.
		sd, err := windows.GetNamedSecurityInfo(cuts, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range []string{"O:BAD:P", "(A;OICI;FA;;;BA)", "(A;OICI;FA;;;SY)", "(A;OICI;0x1200a9;;;BU)"} {
			if !strings.Contains(sd.String(), e) {
				t.Errorf("%s lacks %s: %s", cuts, e, sd.String())
			}
		}
		// Windows' own: the programs folder and each above it, which
		// install checked.
		for d := programs; ; d = filepath.Dir(d) {
			if psd, err := windows.GetNamedSecurityInfo(d, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION); err == nil {
				t.Logf("%s (Windows' own): %s", d, psd.String())
			} else {
				t.Logf("%s: %v", d, err)
			}
			if filepath.Dir(d) == d {
				break
			}
		}
		for link, cmd := range map[string]string{pairLink: "pair", forgetLink: "forget"} {
			target, args := shellLink(t, link)
			if !strings.EqualFold(target, prog) || args != cmd+" --name "+n+" --wait-key" {
				t.Errorf("%s: the shell reads %q %q", link, target, args)
			}
			b, err := os.ReadFile(link)
			if err != nil || len(b) < 24 || binary.LittleEndian.Uint32(b[20:])&0x2000 == 0 {
				t.Errorf("%s does not run as an administrator: %v", link, err)
			}
			if err == nil && binary.LittleEndian.Uint32(b[20:])&0x40000 == 0 {
				t.Errorf("%s may be searched for when its target is missing (no ForceNoLinkTrack)", link)
			}
			// The file's own list, protected from the folder's.
			lsd, err := windows.GetNamedSecurityInfo(link, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
			if err != nil {
				t.Fatal(err)
			}
			if got := lsd.String(); got != "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;BU)" {
				t.Errorf("%s's list: %s", link, got)
			}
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
	// The run accounts: made, as specified, and their passwords handed to
	// the service, which was stopped again: from its next start it holds
	// both slots, and the elevated status reads the accounts back.
	t.Run("the run accounts and their passwords", func(t *testing.T) {
		r1, _ := runner.Name(n, 1)
		r2, _ := runner.Name(n, 2)
		if !strings.Contains(out, "Made the run accounts "+r1+" and "+r2+".") {
			t.Errorf("install's output: %q", out)
		}
		for _, r := range []string{r1, r2} {
			rep, err := runner.Check(r)
			if err != nil || len(rep.Problems()) > 0 {
				t.Errorf("%s: %+v, %v", r, rep.Problems(), err)
			}
		}
		// Each is denied scheduled tasks: both task folders, and every task
		// file and folder under them it could change.
		for slot := 1; slot <= runner.Slots; slot++ {
			sid, ok, err := runner.LocalSID(n, slot)
			if err != nil || !ok {
				t.Fatalf("slot %d's SID: %v %v", slot, ok, err)
			}
			if err := taskdeny.CheckTree(sid); err != nil {
				t.Errorf("slot %d not denied scheduled tasks: %v", slot, err)
			}
		}
		// Started by an earlier subtest or not, any start after the
		// hand-over holds both slots.
		stopService(t, s)
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		defer stopService(t, s)
		waitRunning(t, s)
		rc, sout, serr := runAs(t, nil, "status", "--name", n)
		for _, want := range []string{"Run slot 1: free.", "Run slot 2: free."} {
			if !strings.Contains(sout, want) {
				t.Errorf("status lacks %q: exit %d\nstdout %s\nstderr %s", want, rc, sout, serr)
			}
		}
		// The run configuration's line goes to an elevated administrator
		// only, proven as pair proves it: with User Account Control off,
		// every process of the member's is elevated, so no one is shown it.
		const runLine = "Run variables: VETTID_E2E (values not shown)."
		if uac := channel.UACInForce(); strings.Contains(sout, runLine) != uac {
			t.Errorf("status, User Account Control in force %v: the run line shown %v\n%s", uac, !uac, sout)
		}
		// The member is never shown it.
		if _, mout, _ := runAs(t, member, "status", "--name", n); strings.Contains(mout, "Run variables:") || strings.Contains(mout, "Run path:") {
			t.Errorf("the member's status shows the run configuration: %s", mout)
		}
		if strings.Contains(sout+serr, e2eSetting) {
			t.Errorf("status shows the run variable's value: %s", sout)
		}
		if strings.Contains(sout, "is not as installed") {
			t.Errorf("status: %s", sout)
		}
		// A run account changed after install is named, with exit 1.
		sid, ok, err := runner.LocalSID(n, 2)
		if err != nil || !ok {
			t.Fatalf("slot 2's SID: %v %v", ok, err)
		}
		if err := runner.AddRights(sid, []string{"SeInteractiveLogonRight"}); err != nil {
			t.Fatal(err)
		}
		rc, sout, _ = runAs(t, nil, "status", "--name", n)
		if rc != 1 || !strings.Contains(sout, "Run account "+r2+" (slot 2) is not as installed: its account rights are ") {
			t.Errorf("status after a change: exit %d\n%s", rc, sout)
		}
		// One whose scheduled-task deny entry is taken off is named too;
		// then it is put back.
		sid1, ok, err := runner.LocalSID(n, 1)
		if err != nil || !ok {
			t.Fatalf("slot 1's SID: %v %v", ok, err)
		}
		if err := taskdeny.Remove(sid1); err != nil {
			t.Fatal(err)
		}
		rc, sout, _ = runAs(t, nil, "status", "--name", n)
		if err := taskdeny.Add(sid1); err != nil {
			t.Errorf("putting slot 1's deny entries back: %v", err)
		}
		if rc != 1 || !strings.Contains(sout, "Run account "+r1+" (slot 1) is not as installed: it is not denied scheduled tasks (") {
			t.Errorf("status without the deny: exit %d\n%s", rc, sout)
		}
	})

	// A run configuration that someone other than the service may read
	// refuses the start, with its code; the status names the cause. Its
	// list is put back after.
	t.Run("a refused run configuration refuses the start", func(t *testing.T) {
		rcPath, _ := channel.RunConfigPath(n)
		stopService(t, s)
		installed := "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;" + svcSID + ")"
		setSecurity(t, rcPath, installed+"(A;;FR;;;BU)")
		defer setSecurity(t, rcPath, installed)
		if err := s.Start(); err != nil {
			t.Fatalf("start: %v", err)
		}
		var st svc.Status
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			var err error
			if st, err = s.Query(); err != nil {
				t.Fatal(err)
			}
			if st.State == svc.Stopped {
				break
			}
		}
		if st.State != svc.Stopped || st.Win32ExitCode != uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) || st.ServiceSpecificExitCode != codeRunConfig {
			t.Fatalf("state %d, exit %d (service %d), want stopped with code %d", st.State, st.Win32ExitCode, st.ServiceSpecificExitCode, codeRunConfig)
		}
		rc, _, errOut := runAs(t, nil, "status", "--name", n)
		if rc != 1 || !strings.Contains(errOut, serviceRefusalText(codeRunConfig)) || strings.Contains(errOut, e2eSetting) {
			t.Fatalf("status: exit %d, stderr %q", rc, errOut)
		}
		t.Logf("status, the run configuration refused: %s", errOut)
	})

	// A first start that fails (the program is not a service) is undone
	// with the rest: no service, run account, configuration or program
	// folder is left.
	t.Run("a failed first start is undone", func(t *testing.T) {
		bad := t.TempDir()
		copyFile(t, filepath.Join(os.Getenv("SystemRoot"), "System32", "whoami.exe"), filepath.Join(bad, "vettid-agent.exe"))
		nn := "inst" + randomHex(4)
		t.Cleanup(func() { uninstallForTest(t, nn) })
		_, err := installer.Install(installer.Options{Name: nn, Member: installer.Member{Name: member.name, SID: member.sid.String()},
			Program: filepath.Join(stageAdminOnly(t, bad), "vettid-agent.exe"), SendRunners: func(string, [][]byte) (string, error) { return "", nil }})
		if !errors.Is(err, installer.ErrInstallFailed) || !strings.Contains(err.Error(), "starting the service ") {
			t.Fatalf("Install: %v", err)
		}
		t.Logf("install said: %v", err)
		if strings.Contains(err.Error(), "could not be undone") {
			t.Errorf("something was left: %v", err)
		}
		if ss, err := m.OpenService(channel.ServiceName(nn)); err == nil {
			ss.Close()
			t.Error("the service is left")
		}
		for slot := 1; slot <= runner.Slots; slot++ {
			if _, ok, err := runner.LocalSID(nn, slot); err != nil || ok {
				t.Errorf("the run account of slot %d: %v %v", slot, ok, err)
			}
		}
		cfg, _ := channel.ConfigPath(nn)
		rcPath, _ := channel.RunConfigPath(nn)
		pf, _ := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
		for _, p := range []string{cfg, rcPath, filepath.Join(pf, "VettID", nn)} {
			if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s: %v", p, err)
			}
		}
	})

	// A hand-over the service stored, whose answer was lost: the install
	// asks the real service again, which says they are stored, so the
	// install is done and its note says what happened.
	t.Run("a lost answer, stored, is asked again", func(t *testing.T) {
		nn := "inst" + randomHex(4)
		t.Cleanup(func() { uninstallForTest(t, nn) })
		lost := func(n string, pws [][]byte) (string, error) {
			if _, err := sendRunners(n, pws); err != nil {
				return "", err
			}
			return "", fmt.Errorf("%w: its answer, dropped by the test", installer.ErrHandOverNoAnswer)
		}
		in, err := installer.Install(installer.Options{Name: nn, Member: installer.Member{Name: member.name, SID: member.sid.String()},
			Program: filepath.Join(installSrc, "vettid-agent.exe"), SendRunners: lost, RunnersStored: queryRunners})
		if err != nil || !strings.Contains(in.Note, "dropped by the test); asked again, it holds the run accounts' passwords") {
			t.Fatalf("Install: %+v, %v", in, err)
		}
		t.Logf("its note: %s", in.Note)
	})
	// A hand-over that fails after the service's first start: the install
	// is kept and says so; runs stay off; the state folder the service
	// made is its own and SYSTEM's only; the service is stopped.
	t.Run("a failed hand-over keeps the install, runs off", func(t *testing.T) {
		nn := "inst" + randomHex(4)
		t.Cleanup(func() { uninstallForTest(t, nn) })
		in, err := installer.Install(installer.Options{Name: nn, Member: installer.Member{Name: member.name, SID: member.sid.String()},
			Program:     filepath.Join(installSrc, "vettid-agent.exe"),
			SendRunners: func(string, [][]byte) (string, error) { return "", errors.New("made to fail") }})
		if !errors.Is(err, installer.ErrRunnersNotStored) || !strings.Contains(err.Error(), "made to fail") || in.Service == "" {
			t.Fatalf("Install: %+v, %v", in, err)
		}
		ss, err := m.OpenService(in.Service)
		if err != nil {
			t.Fatalf("the service: %v", err)
		}
		defer ss.Close()
		if st, err := ss.Query(); err != nil || st.State != svc.Stopped {
			t.Errorf("the service is %+v, %v", st, err)
		}
		for slot := 1; slot <= runner.Slots; slot++ {
			if _, ok, err := runner.LocalSID(nn, slot); err != nil || !ok {
				t.Errorf("the run account of slot %d: %v %v", slot, ok, err)
			}
		}
		cfg, _ := channel.ConfigPath(nn)
		state := filepath.Join(filepath.Dir(cfg), nn)
		sd, err := securityWithBackup(t, state)
		if err != nil {
			t.Fatalf("the state folder: %v", err)
		}
		t.Logf("the state folder: %s", sd)
		if c, _, _ := sd.Control(); c&windows.SE_DACL_PROTECTED == 0 {
			t.Errorf("the state folder's list is not protected: %s", sd)
		}
		acl, _, err := sd.DACL()
		if err != nil || acl == nil {
			t.Fatalf("the state folder's list: %v", err)
		}
		own := channel.ServiceSID(in.Service)
		for i := uint32(0); i < uint32(acl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(acl, i, &ace); err != nil {
				t.Fatal(err)
			}
			if sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String(); sid != "S-1-5-18" && sid != own {
				t.Errorf("the state folder gives %s an entry: %s", sid, sd)
			}
		}
		// Started again, it holds no passwords: runs are out of use,
		// plainly, not a fault.
		if err := ss.Start(); err != nil {
			t.Fatal(err)
		}
		defer stopService(t, ss)
		waitRunning(t, ss)
		_, sout, _ := runAs(t, nil, "status", "--name", nn)
		if !strings.Contains(sout, "no runner passwords are stored yet") {
			t.Errorf("status: %s", sout)
		}
	})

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
					Program: filepath.Join(installSrc, "vettid-agent.exe")})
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
			Program: filepath.Join(installSrc, "vettid-agent.exe")}); err != nil {
			t.Errorf("install: %v", err)
		}
	})

	// The upgrade: refused while a run account is not as install makes it
	// (an earlier subtest gave slot 2 a logon right), with nothing
	// changed; then, with that undone and slot 1's scheduled-task entries
	// taken off, it replaces the program, gives the run accounts new
	// passwords the service then signs in with, and puts the entries back.
	t.Run("upgrade replaces the program and restores the entries", func(t *testing.T) {
		rec, err := os.ReadFile(filepath.Join(dir, "runners.sid"))
		if err != nil {
			t.Fatalf("the record of the run accounts' SIDs: %v", err)
		}
		sids := map[int]*windows.SID{}
		for slot := 1; slot <= runner.Slots; slot++ {
			sid, ok, err := runner.LocalSID(n, slot)
			if err != nil || !ok {
				t.Fatalf("slot %d's SID: %v %v", slot, ok, err)
			}
			sids[slot] = sid
			if !strings.Contains(string(rec), fmt.Sprintf("%d %s\n", slot, sid)) {
				t.Errorf("the record lacks slot %d's SID %s: %q", slot, sid, rec)
			}
		}
		before, err := os.Stat(prog)
		if err != nil {
			t.Fatal(err)
		}
		// The new version, in a folder only administrators can change.
		staged := stageAdminOnly(t, src)
		oldProg := installProgram
		installProgram = func() (string, error) { return filepath.Join(staged, "vettid-agent.exe"), nil }
		defer func() { installProgram = oldProg }()
		rc, out, errOut := runAs(t, nil, "install", "--upgrade", "--name", n)
		if rc != 1 || !strings.Contains(out, "was not upgraded") || !strings.Contains(errOut, "SeInteractiveLogonRight") {
			t.Errorf("with a run account changed: exit %d\nstdout %s\nstderr %s", rc, out, errOut)
		}
		if after, err := os.Stat(prog); err != nil || !after.ModTime().Equal(before.ModTime()) {
			t.Errorf("the program was changed by a refused upgrade: %v", err)
		}
		rights, err := runner.Rights(sids[2])
		if err != nil {
			t.Fatal(err)
		}
		var keep []string
		for _, r := range rights {
			if r != "SeInteractiveLogonRight" {
				keep = append(keep, r)
			}
		}
		if err := runner.RemoveAllRights(sids[2]); err != nil {
			t.Fatal(err)
		}
		if err := runner.AddRights(sids[2], keep); err != nil {
			t.Fatal(err)
		}
		// From a folder the test's account can change: refused.
		installProgram = func() (string, error) { return filepath.Join(src, "vettid-agent.exe"), nil }
		rc, out, errOut = runAs(t, nil, "install", "--upgrade", "--name", n)
		if rc != 1 || !strings.Contains(errOut, "must be one only an administrator can change") {
			t.Errorf("from a folder others can change: exit %d\nstdout %s\nstderr %s", rc, out, errOut)
		}
		installProgram = func() (string, error) { return filepath.Join(staged, "vettid-agent.exe"), nil }
		if e2eTaskHold != nil {
			// A hold the service kept in its store, across a restart.
			e2eTaskHold(t, s, n, sids)
		} else if err := taskdeny.Remove(sids[1]); err != nil {
			t.Fatal(err)
		}
		rc, out, errOut = runAs(t, nil, "install", "--upgrade", "--name", n)
		if rc != 0 || !strings.Contains(out, "Upgraded pairing "+n+".") || !strings.Contains(out, "Replaced "+prog+".") {
			t.Fatalf("upgrade: exit %d\nstdout %s\nstderr %s", rc, out, errOut)
		}
		for slot, sid := range sids {
			if err := taskdeny.CheckTree(sid); err != nil {
				t.Errorf("slot %d after the upgrade: %v", slot, err)
			}
		}
		if err := runpkg.AdminOnlyFolders(dir); err != nil {
			t.Errorf("the program folder after the upgrade: %v", err)
		}
		for _, f := range []string{prog + ".old", prog + ".new", filepath.Join(dir, channel.UpgradeHoldName)} {
			if _, err := os.Lstat(f); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s is left: %v", f, err)
			}
		}
		// The repair, the way out of a hold: from the installed program,
		// no file changing.
		installProgram = func() (string, error) { return prog, nil }
		if e2eTaskHold != nil {
			e2eTaskHold(t, s, n, sids)
		} else if err := taskdeny.Remove(sids[2]); err != nil {
			t.Fatal(err)
		}
		before, err = os.Stat(prog)
		if err != nil {
			t.Fatal(err)
		}
		// The repair writes both shortcuts again, whatever is there: one
		// removed, and one whose item ID list (what Windows launches by)
		// was changed while its text was kept.
		forgetWas, err := os.ReadFile(forgetLink)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(pairLink); err != nil {
			t.Fatal(err)
		}
		tampered := append([]byte(nil), forgetWas...)
		tampered[0x4c+2+8] ^= 0xff // in the first item, the computer's class
		if err := os.WriteFile(forgetLink, tampered, 0o644); err != nil {
			t.Fatal(err)
		}
		rc, out, errOut = runAs(t, nil, "install", "--repair", "--name", n)
		if rc != 0 || !strings.Contains(out, "Repaired pairing "+n+".") {
			t.Fatalf("repair: exit %d\nstdout %s\nstderr %s", rc, out, errOut)
		}
		for _, l := range []string{pairLink, forgetLink} {
			if !strings.Contains(out, "Wrote the Start menu shortcut "+l+" again.") {
				t.Errorf("the repair's shortcuts: %q", out)
			}
		}
		if target, _ := shellLink(t, pairLink); !strings.EqualFold(target, prog) {
			t.Errorf("the shortcut written again reads %q", target)
		}
		// The byte changed is in the item ID list's first item (the
		// computer's class, which holds no file times): it is as install
		// wrote it again. The rest of the list may differ, by the program
		// file's times.
		const at = 0x4c + 2 + 8
		if b, err := os.ReadFile(forgetLink); err != nil || len(b) <= at || b[at] != forgetWas[at] || bytes.Equal(b, tampered) {
			t.Errorf("the tampered shortcut was not written again: %v", err)
		} else if !bytes.Equal(b, forgetWas) {
			n := 0
			for i := range min(len(b), len(forgetWas)) {
				if b[i] != forgetWas[i] {
					n++
				}
			}
			t.Logf("written again; it is %d bytes long (install's %d), and %d of the bytes both have differ (the program file's times)", len(b), len(forgetWas), n)
		}
		if after, err := os.Stat(prog); err != nil || !after.ModTime().Equal(before.ModTime()) {
			t.Errorf("the program was changed by the repair: %v", err)
		}
		for slot, sid := range sids {
			if err := taskdeny.CheckTree(sid); err != nil {
				t.Errorf("slot %d after the repair: %v", slot, err)
			}
		}
		if _, err := os.Lstat(filepath.Join(dir, channel.UpgradeHoldName)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the hold is left after the repair: %v", err)
		}
		// The service signs in with the new pair at its start.
		stopService(t, s)
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		waitRunning(t, s)
		rc, sout, serr := runAs(t, nil, "status", "--name", n)
		for _, want := range []string{"Run slot 1: free.", "Run slot 2: free."} {
			if !strings.Contains(sout, want) {
				t.Errorf("status after the upgrade lacks %q: exit %d\nstdout %s\nstderr %s", want, rc, sout, serr)
			}
		}
		stopService(t, s)
	})

	// Last: the uninstaller removes everything the install made. The
	// service is left stopped and disabled first, as an uninstall that
	// stopped after its forget leaves it: this one sets it to start on
	// demand for its forget, which starts it.
	// Without its grant the service manager refuses the start at once
	// (1297, measured; no event in the System log), and status, run by the
	// member, names the missing grant; the repair gives it back, read
	// back, and the service starts.
	t.Run("a missing grant is named by status and given back by the repair", func(t *testing.T) {
		sid, _ := windows.StringToSid(svcSID)
		if err := runner.RemoveAllRights(sid); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if r, _ := runner.Rights(sid); len(r) == 0 {
				runner.AddRights(sid, []string{"SeAssignPrimaryTokenPrivilege"})
			}
		})
		if err := s.Start(); !errors.Is(err, errIncompatiblePrivilege) {
			t.Errorf("start without the grant: %v, measured error 1297", err)
		}
		// The member can't read the account's rights: "most likely".
		want := "the connector service can't start: Windows refuses it because its account lacks a privilege the service requires (Windows error 1297), most likely the right \"Replace a process level token\" (SeAssignPrimaryTokenPrivilege), which install gave it"
		rc, out, errOut := runAs(t, member, "status", "--name", n)
		if rc == 0 || !strings.Contains(errOut, want) || !strings.Contains(errOut, "install --repair --name "+n) {
			t.Errorf("status as the member: exit %d\nstdout %s\nstderr %s", rc, out, errOut)
		}
		// An elevated administrator's reads them: the one missing.
		want = "the connector service can't start: Windows refuses it because its account no longer holds the right \"Replace a process level token\" (SeAssignPrimaryTokenPrivilege, Windows error 1297), which install gave it"
		rc, out, errOut = runAs(t, nil, "status", "--name", n)
		if rc == 0 || !strings.Contains(errOut, want) || !strings.Contains(errOut, "install --repair --name "+n) {
			t.Errorf("status as an elevated administrator: exit %d\nstdout %s\nstderr %s", rc, out, errOut)
		}
		oldProg := installProgram
		installProgram = func() (string, error) { return prog, nil }
		defer func() { installProgram = oldProg }()
		rc, out, errOut = runAs(t, nil, "install", "--repair", "--name", n)
		if rc != 0 || !strings.Contains(out, "Gave the service's account back its right") {
			t.Fatalf("repair: exit %d\nstdout %s\nstderr %s", rc, out, errOut)
		}
		if r, err := runner.Rights(sid); err != nil || !slices.Equal(r, []string{"SeAssignPrimaryTokenPrivilege"}) {
			t.Errorf("the service account's rights after the repair: %v, %v", r, err)
		}
		if err := s.Start(); err != nil {
			t.Fatalf("start after the repair: %v", err)
		}
		waitRunning(t, s)
		stopService(t, s)
	})

	t.Run("uninstall removes it all", func(t *testing.T) {
		var sids []*windows.SID
		for slot := 1; slot <= runner.Slots; slot++ {
			sid, ok, err := runner.LocalSID(n, slot)
			if err != nil || !ok {
				t.Fatalf("slot %d's SID: %v %v", slot, ok, err)
			}
			sids = append(sids, sid)
		}
		// Two folders shared, one with write, before the uninstall: their
		// entries are removed by it (AGENT-SEPARATE-ACCOUNT §6).
		accounts := share.Accounts{Runners: [2]*windows.SID{sids[0], sids[1]}, Member: member.sid}
		// The third holds a file another handle keeps an oplock on, never
		// answering its break; the fourth a file open with no sharing.
		// Neither holds the uninstall up: each is tried a few times, then
		// named as left.
		// By the real path: share refuses another (a short 8.3 name, on
		// CI's runner).
		top, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		// The fifth's oplock is let go one second after its break begins:
		// a retry then finds it free, and the folder is done.
		shared := []string{filepath.Join(top, "shared read"), filepath.Join(top, "shared write"),
			filepath.Join(top, "shared oplocked"), filepath.Join(top, "shared open"), filepath.Join(top, "shared oplock let go")}
		held := map[string]bool{shared[2]: true, shared[3]: true}
		entries := func(d string) share.Found {
			t.Helper()
			own, err := share.OwnFolders()
			if err != nil {
				t.Fatal(err)
			}
			f, err := share.Hold(d, own)
			if err != nil {
				t.Fatalf("holding %s: %v", d, err)
			}
			defer f.Close()
			got, err := f.Entries(accounts)
			if err != nil {
				t.Fatalf("the entries of %s: %v", d, err)
			}
			return got
		}
		for i, d := range shared {
			if err := os.MkdirAll(filepath.Join(d, "inside"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, "inside", "held.txt"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			args := []string{"share", "--name", n, d}
			if i == 1 {
				args = []string{"share", "--name", n, "--write", d}
			}
			if rc, out, errOut := runAs(t, nil, args...); rc != 0 {
				t.Fatalf("share %s: exit %d\nstdout %s\nstderr %s", d, rc, out, errOut)
			}
			if got := entries(d); got.Runners == 0 {
				t.Fatalf("%s after share: %s", d, got)
			}
		}
		releaseOplock := holdOplock(t, filepath.Join(shared[2], "inside", "held.txt"), 0)
		defer releaseOplock()
		letGo := holdOplock(t, filepath.Join(shared[4], "inside", "held.txt"), time.Second)
		defer letGo()
		closeOpen := openUnshared(t, filepath.Join(shared[3], "inside", "held.txt"))
		defer closeOpen()
		stopService(t, s)
		if err := windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_DISABLED, windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil); err != nil {
			t.Fatalf("disabling it: %v", err)
		}
		// The test's own handle is closed, as the service is deleted only
		// once no one holds it open (and its account's profile only after).
		s.Close()
		sOpen = false
		began := time.Now()
		rc, uout, uerr := runAs(t, nil, "uninstall", "--name", n, "--yes")
		t.Logf("uninstall: exit %d in %v\nstdout %s\nstderr %s", rc, time.Since(began), uout, uerr)
		releaseOplock()
		closeOpen()
		// The held folders' lines are taken out before what is left is
		// counted below.
		var rest []string
		for _, l := range strings.SplitAfter(uerr, "\n") {
			isHeld := false
			for d := range held {
				isHeld = isHeld || strings.HasPrefix(l, "  the shared folder "+d+" (")
			}
			if !isHeld {
				rest = append(rest, l)
			}
		}
		if !strings.Contains(uerr, "  the shared folder "+shared[2]+" (") || !strings.Contains(uerr, "oplock") {
			t.Errorf("the folder with an oplock held is not named as left")
		}
		t.Logf("the folder with a file open with no sharing: left %v, done %v", strings.Contains(uerr, "  the shared folder "+shared[3]+" ("),
			strings.Contains(uout, "the shared folder entries on "+shared[3]))
		rc0 := rc
		if rc == 1 && len(rest) < len(strings.SplitAfter(uerr, "\n")) && strings.Count(strings.Join(rest, ""), "\n  ") == 0 {
			// Only held folders are left (the header line ends in ":").
			rc0 = 0
		}
		uerr = strings.Join(rest, "")
		rc = rc0
		// Never paired: the service has nothing to forget. Everything is
		// removed, but for the service account's profile, which Windows may
		// hold for a while after the service is deleted: then that alone
		// is named as left.
		profileLeft := rc == 1 && strings.Count(uerr, "\n  ") == 1 && strings.Contains(uerr, "  the service account's profile (")
		if (rc != 0 && !profileLeft) || !strings.Contains(uout, "The service answered: Nothing to forget") {
			t.Errorf("uninstall: exit %d", rc)
		}
		if profileLeft {
			// Measured on CI's image: its hive stays loaded, and it was
			// still held more than 10 minutes after the service was
			// deleted, so it is reported, not waited for.
			_, err := exec.Command("reg", "query", `HKU\`+svcSID).CombinedOutput()
			t.Logf("the profile is left; its hive is loaded: %v", err == nil)
		}
		for _, d := range shared {
			if held[d] {
				continue
			}
			if !strings.Contains(uout, "the shared folder entries on "+d) {
				t.Errorf("uninstall does not name %s as done", d)
			}
			if got := entries(d); got.Runners != 0 || got.OwnerRights {
				t.Errorf("%s after uninstall: %s", d, got)
			}
		}
		if ss, err := m.OpenService(name); err == nil {
			ss.Close()
			t.Error("the service is left")
		} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			t.Errorf("the service: %v", err)
		}
		for i, sid := range sids {
			if _, ok, err := runner.LocalSID(n, i+1); err != nil || ok {
				t.Errorf("the run account of slot %d: %v %v", i+1, ok, err)
			}
			if err := taskdeny.Check(sid); !errors.Is(err, taskdeny.ErrMissing) {
				t.Errorf("slot %d's top deny entries: %v", i+1, err)
			}
		}
		sid, _ := windows.StringToSid(svcSID)
		if rights, err := runner.Rights(sid); err != nil || len(rights) > 0 {
			t.Errorf("the service account's rights: %v, %v", rights, err)
		}
		if out, err := exec.Command("reg", "query", `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\`+name).CombinedOutput(); err == nil {
			t.Errorf("the event source is left: %s", out)
		}
		cfg, _ := channel.ConfigPath(n)
		rcPath, _ := channel.RunConfigPath(n)
		gone := []string{cfg, rcPath, dir, filepath.Join(filepath.Dir(cfg), n), pairLink, forgetLink}
		if !profileLeft {
			if out, err := exec.Command("reg", "query", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+svcSID).CombinedOutput(); err == nil {
				t.Errorf("the service account's profile is left, and uninstall did not say so: %s", out)
			}
			win, _ := windows.GetSystemWindowsDirectory()
			gone = append(gone, filepath.Join(win, "ServiceProfiles", name))
		}
		for _, p := range gone {
			if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s is left: %v", p, err)
			}
		}
		if sd, err := windows.GetNamedSecurityInfo(filepath.Dir(cfg), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION); err == nil &&
			strings.Contains(sd.String(), ";;;"+svcSID+")") {
			t.Errorf("the agent folder keeps an entry for the service's account: %s", sd.String())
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
// state folder, its account's profile and the two run accounts. Each failure is reported.
// e2eSetting is the run variable's value in the install test: it is
// never printed.
const e2eSetting = "e2e-setting-value"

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
	// The run accounts: random names, so they are this test's.
	for slot := 1; slot <= runner.Slots; slot++ {
		// Its scheduled-task deny entries first, by the account's SID.
		if sid, ok, err := runner.LocalSID(n, slot); err != nil {
			t.Errorf("the run account of slot %d: %v", slot, err)
		} else if ok {
			if err := taskdeny.Remove(sid); err != nil {
				t.Errorf("the run account of slot %d's deny entries: %v", slot, err)
			}
		}
		if err := runner.Remove(n, slot); err != nil {
			t.Errorf("the run account of slot %d: %v", slot, err)
		}
	}
	if out, err := exec.Command("reg", "delete", `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\`+name, "/f").CombinedOutput(); err != nil && !strings.Contains(string(out), "unable to find") {
		t.Logf("the event source: %v: %s", err, out)
	}
	cfg, _ := channel.ConfigPath(n)
	if rcPath, _ := channel.RunConfigPath(n); rcPath != "" {
		if err := os.Remove(rcPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the run configuration: %v", err)
		}
	}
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

// e2eTaskHold, set by the runtest build's test file, makes the service
// hold runs for a missing deny entry and checks the hold is kept across a
// restart, before the upgrade ends it.
var e2eTaskHold func(t *testing.T, s *mgr.Service, n string, sids map[int]*windows.SID)

// waitRunning waits up to 30 seconds for s to run.
func waitRunning(t *testing.T, s *mgr.Service) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		st, err := s.Query()
		if err != nil {
			t.Fatal(err)
		}
		if st.State == svc.Running {
			return
		}
		if st.State == svc.Stopped {
			t.Fatalf("it stopped: %+v", st)
		}
	}
	t.Fatal("it did not start within 30 seconds")
}

// stopService stops s and waits up to 30 seconds for it.
func stopService(t *testing.T, s *mgr.Service) {
	t.Helper()
	if st, err := s.Query(); err != nil || st.State == svc.Stopped {
		return
	}
	_, _ = s.Control(svc.Stop)
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if st, err := s.Query(); err != nil || st.State == svc.Stopped {
			return
		}
	}
	t.Errorf("%s did not stop", s.Name)
}

// shellLink is a shortcut's target and arguments as Windows' own shell
// reads them (WScript.Shell).
func shellLink(t *testing.T, path string) (target, args string) {
	t.Helper()
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	script := `$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:LNK); "$($s.TargetPath)|$($s.Arguments)"`
	cmd := exec.Command(filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Env = append(os.Environ(), "LNK="+path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("reading %s with the shell: %v: %s", path, err, out)
	}
	target, args, _ = strings.Cut(strings.TrimSpace(string(out)), "|")
	return target, args
}

// stageAdminOnly copies the program and the launcher from src into a new
// folder under Program Files that only administrators can change, as an
// installer's source must be, and returns the folder.
func stageAdminOnly(t *testing.T, src string) string {
	t.Helper()
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(pf, "vtest-src-"+randomHex(4))
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := windows.UTF16PtrFromString(staged)
	if err := windows.CreateDirectory(sp, &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(staged) })
	fsd, err := windows.SecurityDescriptorFromString("O:BA")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"vettid-agent.exe", "vettid-agent-launcher.exe"} {
		b, err := os.ReadFile(filepath.Join(src, f))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		fp, _ := windows.UTF16PtrFromString(filepath.Join(staged, f))
		h, err := windows.CreateFile(fp, windows.GENERIC_WRITE, 0, &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: fsd},
			windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			t.Fatal(err)
		}
		fh := os.NewFile(uintptr(h), f)
		if _, err := fh.Write(b); err != nil {
			t.Fatal(err)
		}
		fh.Close()
	}
	if err := runpkg.AdminOnlyFolders(staged); err != nil {
		t.Fatalf("the staged folder: %v", err)
	}
	return staged
}

// holdOplock takes a batch oplock on path, from a handle of its own, and
// never answers its break; with after set, it closes the handle that
// long after the break begins. The returned func closes it (once).
func holdOplock(t *testing.T, path string, after time.Duration) func() {
	t.Helper()
	u, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	ov := &windows.Overlapped{HEvent: ev}
	const fsctlRequestBatchOplock = 0x00090008
	if err := windows.DeviceIoControl(h, fsctlRequestBatchOplock, nil, 0, nil, 0, nil, ov); err != windows.ERROR_IO_PENDING {
		t.Fatalf("the oplock was not granted: %v", err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			windows.CloseHandle(h)
			_ = ov
		})
	}
	if after > 0 {
		go func() {
			// The event is set when the break begins (the oplock's request
			// completes); it stays open until the test's end.
			if ev, err := windows.WaitForSingleObject(ev, windows.INFINITE); err == nil && ev == windows.WAIT_OBJECT_0 {
				time.Sleep(after)
				release()
			}
		}()
	}
	t.Cleanup(func() {
		release()
		windows.CloseHandle(ev)
	})
	return release
}

// openUnshared opens path for read and write with no sharing; the
// returned func closes it (once).
func openUnshared(t *testing.T, path string) func() {
	t.Helper()
	u, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(u, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	return func() { once.Do(func() { windows.CloseHandle(h) }) }
}
