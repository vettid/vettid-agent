//go:build windows

package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/channel"
	installer "github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

// serviceBinaryEnv names the vettid-agent binary the end-to-end test
// installs as a service; the CI step builds it.
const serviceBinaryEnv = "VETTID_AGENT_TEST_SERVICE_BINARY"

// launcherBinaryEnv names the launcher the CI step builds, installed
// beside the service.
const launcherBinaryEnv = "VETTID_AGENT_TEST_LAUNCHER_BINARY"

// e2eRuns, set by the runtest build's test file, is the end-to-end check
// of a real run and the stop rule (it needs the runtest build's test
// operation); nil in other builds.
var e2eRuns func(t *testing.T, in *installed)

var (
	procLsaOpenPolicyE2E          = windows.NewLazySystemDLL("advapi32.dll").NewProc("LsaOpenPolicy")
	procLsaCloseE2E               = windows.NewLazySystemDLL("advapi32.dll").NewProc("LsaClose")
	procLsaAddAccountRightsE2E    = windows.NewLazySystemDLL("advapi32.dll").NewProc("LsaAddAccountRights")
	procLsaRemoveAccountRightsE2E = windows.NewLazySystemDLL("advapi32.dll").NewProc("LsaRemoveAccountRights")
)

// lsaUnicodeE2E is LSA_UNICODE_STRING.
type lsaUnicodeE2E struct {
	Length, MaximumLength uint16
	Buffer                *uint16
}

// lsaRightE2E grants (add) or removes an account right of sid.
func lsaRightE2E(sid *windows.SID, right string, add bool) error {
	var attrs [12]uintptr // LSA_OBJECT_ATTRIBUTES, zeroed
	var policy uintptr
	if st, _, _ := procLsaOpenPolicyE2E.Call(0, uintptr(unsafe.Pointer(&attrs[0])), 0x00000800|0x00000010, uintptr(unsafe.Pointer(&policy))); st != 0 {
		return fmt.Errorf("LsaOpenPolicy: NTSTATUS %#x", st)
	}
	defer procLsaCloseE2E.Call(policy)
	u, _ := windows.UTF16FromString(right)
	r := lsaUnicodeE2E{Length: uint16(2 * (len(u) - 1)), MaximumLength: uint16(2 * len(u)), Buffer: &u[0]}
	var st uintptr
	if add {
		st, _, _ = procLsaAddAccountRightsE2E.Call(policy, uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&r)), 1)
	} else {
		st, _, _ = procLsaRemoveAccountRightsE2E.Call(policy, uintptr(unsafe.Pointer(sid)), 0, uintptr(unsafe.Pointer(&r)), 1)
	}
	if st != 0 {
		return fmt.Errorf("LSA account right %s: NTSTATUS %#x", right, st)
	}
	return nil
}

var (
	modnetapi32e2e              = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserAddE2E           = modnetapi32e2e.NewProc("NetUserAdd")
	procNetUserDelE2E           = modnetapi32e2e.NewProc("NetUserDel")
	procNetLocalGroupAddMembers = modnetapi32e2e.NewProc("NetLocalGroupAddMembers")
	procNetLocalGroupDelMembers = modnetapi32e2e.NewProc("NetLocalGroupDelMembers")
	procLogonUserE2E            = windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")
	procImpersonateE2E          = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateLoggedOnUser")
	procDeleteProfileE2E        = windows.NewLazySystemDLL("userenv.dll").NewProc("DeleteProfileW")
)

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// e2eUser is a throwaway standard local user, logged on (interactive
// logon, no profile loaded); removed when the test ends.
type e2eUser struct {
	name  string
	sid   *windows.SID
	token windows.Token
}

func newE2EUser(t *testing.T) *e2eUser {
	t.Helper()
	name := "vtest" + randomHex(4)
	pw := make([]byte, 18)
	_, _ = rand.Read(pw)
	pass := base64.RawURLEncoding.EncodeToString(pw) + "Aa1!"
	n, _ := windows.UTF16PtrFromString(name)
	p, _ := windows.UTF16PtrFromString(pass)
	info := struct {
		name, password *uint16
		passwordAge    uint32
		priv           uint32
		homeDir        *uint16
		comment        *uint16
		flags          uint32
		scriptPath     *uint16
	}{name: n, password: p, priv: 1, flags: 0x1 | 0x10000}
	var parm uint32
	if r, _, _ := procNetUserAddE2E.Call(0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parm))); r != 0 {
		t.Fatalf("NetUserAdd: %d (parameter %d)", r, parm)
	}
	u := &e2eUser{name: name}
	t.Cleanup(func() {
		if u.token != 0 {
			u.token.Close()
		}
		if r, _, _ := procNetUserDelE2E.Call(0, uintptr(unsafe.Pointer(n))); r != 0 {
			t.Errorf("NetUserDel %s: %d", name, r)
		}
		if u.sid != nil {
			sp, _ := windows.UTF16PtrFromString(u.sid.String())
			_, _, _ = procDeleteProfileE2E.Call(uintptr(unsafe.Pointer(sp)), 0, 0)
		}
	})
	dot, _ := windows.UTF16PtrFromString(".")
	if r, _, e := procLogonUserE2E.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(p)),
		2 /* LOGON32_LOGON_INTERACTIVE */, 0, uintptr(unsafe.Pointer(&u.token))); r == 0 {
		t.Fatalf("LogonUser: %v", e)
	}
	tu, err := u.token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if u.sid, err = tu.User.Sid.Copy(); err != nil {
		t.Fatal(err)
	}
	return u
}

// as runs f on a thread impersonating u.
func (u *e2eUser) as(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if r, _, e := procImpersonateE2E.Call(uintptr(u.token)); r == 0 {
			runtime.UnlockOSThread()
			t.Errorf("ImpersonateLoggedOnUser: %v", e)
			return
		}
		defer func() {
			if windows.RevertToSelf() == nil {
				runtime.UnlockOSThread()
			}
		}()
		f()
	}()
	<-done
}

// runAs runs vettid-agent's command line in this process as u (or as
// this process, the elevated administrator, if u is nil).
func runAs(t *testing.T, u *e2eUser, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	rc := 0
	f := func() { rc = run(args, &out, &errOut) }
	if u == nil {
		f()
	} else {
		u.as(t, f)
	}
	return rc, out.String(), errOut.String()
}

func setSecurity(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _ := sd.Owner()
	dacl, _, _ := sd.DACL()
	si := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if owner != nil {
		si |= windows.OWNER_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, si, owner, nil, dacl, nil); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// installed is one pairing's connector service as the test installs it,
// the way the installer will (A5.5).
type installed struct {
	n, name, sid string
	member       *e2eUser
	svc          *mgr.Service
	stateDir     string
}

func (in *installed) query(t *testing.T) windows.SERVICE_STATUS_PROCESS {
	t.Helper()
	var ss windows.SERVICE_STATUS_PROCESS
	var need uint32
	if err := windows.QueryServiceStatusEx(in.svc.Handle, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&ss)), uint32(unsafe.Sizeof(ss)), &need); err != nil {
		t.Fatal(err)
	}
	return ss
}

func (in *installed) waitState(t *testing.T, state uint32, within time.Duration) windows.SERVICE_STATUS_PROCESS {
	t.Helper()
	for end := time.Now().Add(within); ; time.Sleep(200 * time.Millisecond) {
		ss := in.query(t)
		if ss.CurrentState == state {
			return ss
		}
		if time.Now().After(end) {
			t.Fatalf("the service is in state %d after %v, want %d (exit %d, service exit %d)",
				ss.CurrentState, within, state, ss.Win32ExitCode, ss.ServiceSpecificExitCode)
		}
	}
}

func (in *installed) stop(t *testing.T) {
	t.Helper()
	if ss := in.query(t); ss.CurrentState == windows.SERVICE_STOPPED {
		return
	}
	if _, err := in.svc.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		t.Fatalf("stop: %v", err)
	}
	in.waitState(t, windows.SERVICE_STOPPED, 30*time.Second)
}

func install(t *testing.T, m *mgr.Mgr) *installed {
	t.Helper()
	bin := os.Getenv(serviceBinaryEnv)
	if bin == "" {
		t.Fatalf("%s names the vettid-agent binary to install", serviceBinaryEnv)
	}
	in := &installed{n: "e2e" + randomHex(4)}
	in.name = channel.ServiceName(in.n)
	in.sid = channel.ServiceSID(in.name)
	in.member = newE2EUser(t)

	// The program, in an administrator-only folder.
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(pf, "VettID-test-"+in.n)
	if err := os.Mkdir(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(binDir) })
	exe := filepath.Join(binDir, "vettid-agent.exe")
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		t.Fatal(err)
	}
	// The launcher beside it, as the installer places it, when the CI step
	// built one.
	if lb := os.Getenv(launcherBinaryEnv); lb != "" {
		b, err := os.ReadFile(lb)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "vettid-agent-launcher.exe"), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// The configuration: the pipe's name, the member, a short idle stop.
	pipe := "vettid-agent-" + in.n + "-" + randomHex(16)
	cfg, err := channel.ConfigPath(in.n)
	if err != nil {
		t.Fatal(err)
	}
	agentDir := filepath.Dir(cfg)
	if _, err := os.Stat(agentDir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(agentDir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(agentDir); os.Remove(filepath.Dir(agentDir)) })
	}
	// The agent folder: administrators and SYSTEM change it, Users read
	// it, and the service's account may also make its state folder in it.
	// The VettID folder above it as install makes it: administrators and
	// SYSTEM change it, Users read it.
	setSecurity(t, filepath.Dir(agentDir), "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)")
	setSecurity(t, agentDir, "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;;0x1200ad;;;"+in.sid+")")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`{"pipe":%q,"member":%q,"idle_stop_seconds":10}`, pipe, in.member.sid.String())), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(cfg) })
	setSecurity(t, cfg, "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;BU)")
	in.stateDir = filepath.Join(agentDir, in.n)
	t.Cleanup(func() {
		// The state folder is the service's own; an administrator takes it
		// to remove it.
		if _, err := os.Stat(in.stateDir); err == nil || !errors.Is(err, os.ErrNotExist) {
			_ = exec.Command("takeown", "/f", in.stateDir, "/r", "/d", "y").Run()
			_ = exec.Command("icacls", in.stateDir, "/reset", "/t").Run()
			if err := os.RemoveAll(in.stateDir); err != nil {
				t.Errorf("removing %s: %v", in.stateDir, err)
			}
		}
	})

	if err := eventlog.InstallAsEventCreate(in.name, eventlog.Error|eventlog.Warning|eventlog.Info); err != nil {
		t.Fatalf("the event source: %v", err)
	}
	t.Cleanup(func() { _ = eventlog.Remove(in.name) })

	s, err := m.CreateService(in.name, exe, mgr.Config{
		DisplayName:      in.name,
		StartType:        mgr.StartManual,
		ServiceStartName: `NT SERVICE\` + in.name,
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, "service", "--name", in.n)
	if err != nil {
		t.Fatalf("CreateService: %v", err)
	}
	in.svc = s
	t.Cleanup(func() {
		in.stop(t)
		if err := s.Delete(); err != nil {
			t.Errorf("deleting %s: %v", in.name, err)
		}
		s.Close()
		sp, _ := windows.UTF16PtrFromString(in.sid)
		_, _, _ = procDeleteProfileE2E.Call(uintptr(unsafe.Pointer(sp)), 0, 0)
	})
	// The service's privileges, as the installer sets them (AGENT-PLAN
	// A3.10c): SeAssignPrimaryToken granted to its account (an LSA right,
	// removed at uninstall) and the required-privileges list cut to it and
	// ChangeNotify.
	svcSID, err := windows.StringToSid(in.sid)
	if err != nil {
		t.Fatal(err)
	}
	if err := lsaRightE2E(svcSID, "SeAssignPrimaryTokenPrivilege", true); err != nil {
		t.Fatalf("granting SeAssignPrimaryTokenPrivilege: %v", err)
	}
	t.Cleanup(func() {
		if err := lsaRightE2E(svcSID, "SeAssignPrimaryTokenPrivilege", false); err != nil {
			t.Errorf("removing SeAssignPrimaryTokenPrivilege: %v", err)
		}
	})
	privs := utf16.Encode([]rune("SeChangeNotifyPrivilege\x00SeAssignPrimaryTokenPrivilege\x00\x00"))
	rp := struct{ privileges *uint16 }{&privs[0]}
	if err := windows.ChangeServiceConfig2(s.Handle, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&rp))); err != nil {
		t.Fatalf("required privileges: %v", err)
	}
	// Crash restart, at most three times a minute; a refusal of its own
	// (a code) is not a crash and is not restarted.
	if err := s.SetRecoveryActions(installer.RecoveryActions, installer.RecoveryResetSeconds); err != nil {
		t.Fatalf("recovery actions: %v", err)
	}
	// The service's own access list: Windows' default, plus the member,
	// who may start it and query it (on-demand start).
	sd, err := windows.SecurityDescriptorFromString("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;LCRPRC;;;" + in.member.sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatalf("the service's access list: %v", err)
	}
	return in
}

// The connector as a real service per pairing, end to end (AGENT-PLAN
// A3.10b's Windows tests, the parts that need no vault): started on
// demand by the member, the account's self-check, the state folder and
// the process out of the member's reach, other users refused, the idle
// stop, crash restart, and a squatted channel name or an account in
// Administrators refusing to start, with status saying why. CI only.
func TestServiceEndToEnd(t *testing.T) {
	requireElevated(t)
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	in := install(t, m)
	other := newE2EUser(t)

	t.Run("another user can't start it", func(t *testing.T) {
		rc, _, errOut := runAs(t, other, "status", "--name", in.n)
		if rc != 1 || !strings.Contains(errOut, "Access is denied") {
			t.Fatalf("exit %d, stderr %q", rc, errOut)
		}
		if ss := in.query(t); ss.CurrentState != windows.SERVICE_STOPPED {
			t.Fatalf("state %d", ss.CurrentState)
		}
		t.Logf("another user: %s", errOut)
	})

	var pid uint32
	// The pair the first start's runners op sends, before the runner
	// accounts exist; every later output is checked for it too.
	first := [][]byte{[]byte("First-start-test-1!"), []byte("First-start-test-2!")}
	t.Run("started on demand by the member", func(t *testing.T) {
		rc, out, errOut := runAs(t, in.member, "status", "--name", in.n)
		if rc != 0 || !strings.Contains(out, "Not paired") {
			t.Fatalf("exit %d, stdout %q, stderr %q", rc, out, errOut)
		}
		ss := in.waitState(t, windows.SERVICE_RUNNING, 10*time.Second)
		pid = ss.ProcessId
		t.Logf("status as the member: %s(service pid %d)", out, pid)
		// The very first start: the state folder did not exist before it,
		// and the slots are open all the same, each out of use.
		for slot := 1; slot <= 2; slot++ {
			if want := fmt.Sprintf("Run slot %d: out of use: no runner passwords are stored yet.", slot); !strings.Contains(out, want) {
				t.Errorf("the first start's status has no %q", want)
			}
		}
		// An installer that starts the service and then sends the pair: on
		// this first start the op is taken.
		answer, err := sendRunners(in.n, first)
		noCredential(t, "the first start's runners op", answer, err, first)
		if err != nil {
			t.Fatalf("sendRunners on the first start: %v", err)
		}
	})

	t.Run("the member's tools: not paired, from the service", func(t *testing.T) {
		// Standard input stays open until the answers are in, as an MCP
		// client keeps it.
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		go func() { _, _ = io.WriteString(inW, msgInit+"\n"+msgCall+"\n") }()
		got := make(chan string, 1)
		go func() {
			sc := bufio.NewScanner(outR)
			var lines []string
			for sc.Scan() {
				lines = append(lines, sc.Text())
				if len(lines) == 2 {
					inW.Close()
				}
			}
			got <- strings.Join(lines, "\n")
		}()
		var errOut bytes.Buffer
		rc := 0
		old := mcpIn
		mcpIn = inR
		in.member.as(t, func() { rc = run([]string{"mcp", "--name", in.n}, outW, &errOut) })
		mcpIn = old
		outW.Close()
		out := <-got
		if rc != 0 || !strings.Contains(out, codeNotPaired) {
			t.Fatalf("exit %d, stdout %q, stderr %q", rc, out, errOut.String())
		}
	})

	t.Run("another user is refused at the channel", func(t *testing.T) {
		rc, _, errOut := runAs(t, other, "status", "--name", in.n)
		if rc != 1 || !strings.Contains(errOut, mcp.TextAccessDenied) {
			t.Fatalf("exit %d, stderr %q", rc, errOut)
		}
	})

	t.Run("an elevated administrator gets status", func(t *testing.T) {
		rc, out, errOut := runAs(t, nil, "status", "--name", in.n)
		if rc != 0 || !strings.Contains(out, "Not paired") {
			t.Fatalf("exit %d, stdout %q, stderr %q", rc, out, errOut)
		}
	})

	t.Run("the member can't reach the state folder or the process", func(t *testing.T) {
		if pid == 0 {
			t.Fatal("no service process (the on-demand start failed)")
		}
		if _, err := os.Stat(in.stateDir); err != nil {
			t.Fatalf("the service made no state folder: %v", err)
		}
		var readErr, openErr error
		var limited error
		in.member.as(t, func() {
			_, readErr = os.ReadDir(in.stateDir)
			var h windows.Handle
			h, openErr = windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_INFORMATION, false, pid)
			if openErr == nil {
				windows.CloseHandle(h)
			}
			h, limited = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
			if limited == nil {
				windows.CloseHandle(h)
			}
		})
		if !errors.Is(readErr, windows.ERROR_ACCESS_DENIED) {
			t.Fatalf("the member listing the state folder: %v, want access denied", readErr)
		}
		if !errors.Is(openErr, windows.ERROR_ACCESS_DENIED) {
			t.Fatalf("the member opening the service's process to read it: %v, want access denied", openErr)
		}
		t.Logf("the member: state folder %v; process (read) %v; process (query limited) %v", readErr, openErr, limited)
		// The folder's access list grants only the service's account, so
		// even this elevated administrator may be refused its owner and
		// access list (Windows 11 refuses; the windows-2025 runner allows
		// it): recorded, then read with the backup privilege, as an
		// administrator reads a folder that isn't theirs.
		_, plainErr := windows.GetNamedSecurityInfo(in.stateDir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		t.Logf("an elevated administrator reading the state folder's security without the backup privilege: %v", plainErr)
		sd, err := securityWithBackup(t, in.stateDir)
		if err != nil {
			t.Fatal(err)
		}
		owner, _, _ := sd.Owner()
		if owner == nil || owner.String() != in.sid {
			t.Fatalf("the state folder's owner is %v, want the service's account %s", owner, in.sid)
		}
		t.Logf("the state folder: %s", sd.String())
	})

	t.Run("it stops when idle", func(t *testing.T) {
		ss := in.waitState(t, windows.SERVICE_STOPPED, 45*time.Second)
		if ss.Win32ExitCode != 0 {
			t.Fatalf("stopped with %d (service %d)", ss.Win32ExitCode, ss.ServiceSpecificExitCode)
		}
	})

	t.Run("a crash restarts it", func(t *testing.T) {
		if rc, _, errOut := runAs(t, in.member, "status", "--name", in.n); rc != 0 {
			t.Fatalf("status: %d %q", rc, errOut)
		}
		ss := in.waitState(t, windows.SERVICE_RUNNING, 10*time.Second)
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, ss.ProcessId)
		if err != nil {
			t.Fatal(err)
		}
		err = windows.TerminateProcess(h, 7)
		windows.CloseHandle(h)
		if err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			ss2 := in.query(t)
			if ss2.CurrentState == windows.SERVICE_RUNNING && ss2.ProcessId != ss.ProcessId {
				t.Logf("restarted: pid %d after %d", ss2.ProcessId, ss.ProcessId)
				break
			}
			if time.Now().After(end) {
				t.Fatalf("not restarted: state %d pid %d", ss2.CurrentState, ss2.ProcessId)
			}
		}
		in.stop(t)
	})

	t.Run("runner passwords and the run slots", func(t *testing.T) {
		in.stop(t)
		// A later start with no runner accounts: the records folder now
		// exists, but with no record or key mark in it runs in separate
		// accounts are still not set up, and the elevated status says
		// nothing of them and exits 0.
		startByMember(t, in)
		rc, out, errOut := runAs(t, nil, "status", "--name", in.n)
		noCredential(t, "status without runner accounts", out+errOut, nil, first)
		if rc != 0 || strings.Contains(out, "has no runner account") || strings.Contains(out, "Runner processes") {
			t.Fatalf("elevated status without runner accounts: exit %d, stdout %q, stderr %q", rc, out, errOut)
		}
		in.stop(t)
		var pws [][]byte
		for slot := 1; slot <= runner.Slots; slot++ {
			acct, pw, err := runner.Create(in.n, slot)
			if err != nil {
				t.Fatalf("runner.Create(%d): %v", slot, err)
			}
			pws = append(pws, pw)
			t.Cleanup(func() {
				if err := runner.Remove(in.n, slot); err != nil {
					t.Errorf("runner.Remove(%d): %v", slot, err)
				}
			})
			// Denied scheduled tasks, as install does: a run checks it first.
			if err := taskdeny.Add(acct.SID); err != nil {
				t.Fatalf("taskdeny.Add(%d): %v", slot, err)
			}
			t.Cleanup(func() {
				if err := taskdeny.Remove(acct.SID); err != nil {
					t.Errorf("taskdeny.Remove(%d): %v", slot, err)
				}
			})
		}
		defer func() {
			for _, pw := range pws {
				clear(pw)
			}
		}()
		startByMember(t, in)
		answer, err := sendRunners(in.n, pws)
		noCredential(t, "the runners op", answer, err, pws)
		if err != nil {
			t.Fatalf("sendRunners: %v", err)
		}
		// The passwords' folder: SYSTEM and the service only, no
		// Administrators entry, so even this elevated administrator can't
		// read a sealed password without the backup privilege.
		dir := filepath.Join(in.stateDir, "runners")
		sd, err := securityWithBackup(t, dir)
		if err != nil {
			t.Fatal(err)
		}
		// The list pinned as a literal, compared whole.
		_, dacl, _ := strings.Cut(sd.String(), "D:")
		if want := "P(A;OICI;FA;;;SY)(A;OICI;FA;;;" + in.sid + ")"; dacl != want {
			t.Errorf("the passwords' folder's list: D:%s, want D:%s", dacl, want)
		}
		// Opened without FILE_FLAG_BACKUP_SEMANTICS (which Go's own open
		// passes, so a token holding the backup privilege reads anything):
		// only the file's list decides.
		p, _ := windows.UTF16PtrFromString(filepath.Join(dir, "passwords"))
		h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err == nil {
			windows.CloseHandle(h)
		}
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Errorf("an elevated administrator opening the sealed passwords: %v, want access denied", err)
		}
		// From the service's next start, it holds both slots; the elevated
		// status's sweep reads the service's own slots.
		in.stop(t)
		startByMember(t, in)
		rc, out, errOut = runAs(t, nil, "status", "--name", in.n)
		noCredential(t, "status", out+errOut, nil, pws)
		for _, want := range []string{"Run slot 1: free.", "Run slot 2: free.", "Runner processes (elevated sweep):"} {
			if !strings.Contains(out, want) {
				t.Errorf("status with the passwords has no %q", want)
			}
		}
		if rc != 0 || strings.Contains(out, "could not be read from the service") {
			t.Errorf("status with the passwords: exit %d, stdout %q, stderr %q", rc, out, errOut)
		}
		t.Logf("status with the passwords: %s", out)

		// A stored password the runner refuses: tried once, its slot
		// unusable and said so, and never tried again at the next start.
		wrong := [][]byte{pws[0], []byte("Not-the-runner-password-9!")}
		answer, err = sendRunners(in.n, wrong)
		noCredential(t, "the second runners op", answer, err, append(wrong, pws[1]))
		if err != nil {
			t.Fatalf("sendRunners: %v", err)
		}
		name2, _ := runner.Name(in.n, 2)
		before := badPasswordCount(t, name2)
		in.stop(t)
		startByMember(t, in)
		_, out, _ = runAs(t, nil, "status", "--name", in.n)
		noCredential(t, "status", out, nil, append(wrong, pws[1]))
		if !strings.Contains(out, "Run slot 1: free.") || !strings.Contains(out, "Run slot 2: out of use:") ||
			!strings.Contains(out, "refused its stored password (a wrong password); an administrator stores a new pair (vettid-agent install --repair --name "+in.n+").") {
			t.Errorf("status with slot 2's password refused: %q", out)
		}
		name1, _ := runner.Name(in.n, 1)
		before1 := badPasswordCount(t, name1)
		after1 := badPasswordCount(t, name2)
		in.stop(t)
		startByMember(t, in)
		_, out, _ = runAs(t, nil, "status", "--name", in.n)
		noCredential(t, "status", out, nil, append(wrong, pws[1]))
		// The pair is stale as a whole: slot 1 is not tried either.
		if !strings.Contains(out, "refused its stored password") ||
			!strings.Contains(out, "Run slot 1: out of use: not tried, since slot 2's password of the same pair was refused or has no known answer") {
			t.Errorf("status after another start: %q", out)
		}
		if n := badPasswordCount(t, name1); n != before1 {
			t.Errorf("slot 1's runner's bad password count: %d, then %d; want no attempt", before1, n)
		}
		after2 := badPasswordCount(t, name2)
		if after1 != before+1 || after2 != after1 {
			t.Errorf("slot 2's runner's bad password count: %d, then %d, then %d; want one attempt only", before, after1, after2)
		}
		t.Logf("status with slot 2's password refused: %s", out)
		in.stop(t)
	})

	if e2eRuns != nil {
		t.Run("a real run and the stop rule", func(t *testing.T) { e2eRuns(t, in) })
	}

	t.Run("a squatted channel name stops it from starting", func(t *testing.T) {
		in.stop(t)
		pipe, err := channel.ReadPipe(in.n)
		if err != nil {
			t.Fatal(err)
		}
		// The squatter lets everyone in, as a hostile one would.
		sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;WD)")
		if err != nil {
			t.Fatal(err)
		}
		sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		var h windows.Handle
		other.as(t, func() {
			p, _ := windows.UTF16PtrFromString(channel.PipePath(pipe))
			h, err = windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_TYPE_BYTE, 1, 4096, 4096, 0, sa)
		})
		if err != nil {
			t.Fatalf("the squatter's pipe: %v", err)
		}
		defer windows.CloseHandle(h)
		// Started by the service manager (at boot, or by an earlier stub),
		// the service finds its name taken and stops with its code.
		if err := in.svc.Start(); err != nil {
			t.Fatalf("start: %v", err)
		}
		ss := in.waitState(t, windows.SERVICE_STOPPED, 30*time.Second)
		if ss.Win32ExitCode != uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) || ss.ServiceSpecificExitCode != codePipeTaken {
			t.Fatalf("stopped with %d (service %d), want code %d", ss.Win32ExitCode, ss.ServiceSpecificExitCode, codePipeTaken)
		}
		// The member's status reaches the squatter's pipe, refuses it by
		// its owner, and says the service's reason.
		rc, _, errOut := runAs(t, in.member, "status", "--name", in.n)
		if rc != 1 || !strings.Contains(errOut, serviceRefusalText(codePipeTaken)) {
			t.Fatalf("exit %d, stderr %q", rc, errOut)
		}
		t.Logf("status, squatted: %s", errOut)
	})

	t.Run("an account in Administrators refuses to run", func(t *testing.T) {
		in.stop(t)
		admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		group, _, _, err := admins.LookupAccount("")
		if err != nil {
			t.Fatal(err)
		}
		sid, err := windows.StringToSid(in.sid)
		if err != nil {
			t.Fatal(err)
		}
		g, _ := windows.UTF16PtrFromString(group)
		mem := struct{ sid *windows.SID }{sid}
		if r, _, _ := procNetLocalGroupAddMembers.Call(0, uintptr(unsafe.Pointer(g)), 0, uintptr(unsafe.Pointer(&mem)), 1); r != 0 {
			t.Fatalf("adding the service's account to Administrators: %d", r)
		}
		defer func() {
			if r, _, _ := procNetLocalGroupDelMembers.Call(0, uintptr(unsafe.Pointer(g)), 0, uintptr(unsafe.Pointer(&mem)), 1); r != 0 {
				t.Errorf("removing it: %d", r)
			}
		}()
		rc, _, errOut := runAs(t, in.member, "status", "--name", in.n)
		if rc != 1 || !strings.Contains(errOut, serviceRefusalText(104)) {
			t.Fatalf("exit %d, stderr %q", rc, errOut)
		}
		t.Logf("status, account in Administrators: %s", errOut)
	})

	t.Run("the Event Log", func(t *testing.T) {
		out, err := exec.Command("wevtutil", "qe", "Application", "/q:*[System[Provider[@Name='"+in.name+"']]]", "/f:text", "/rd:true", "/c:50").CombinedOutput()
		if err != nil {
			t.Fatalf("wevtutil: %v: %s", err, out)
		}
		text := string(out)
		// "in_force": the service's own account read EnableLUA and the
		// elevation flags (the runner has UAC on).
		for _, want := range []string{"pairing " + in.n + ": started", "stopped: idle", "user account control status=in_force",
			"the service refuses to run: " + serviceRefusalText(codePipeTaken), "the service refuses to run: " + serviceRefusalText(104)} {
			if !strings.Contains(text, want) {
				t.Errorf("the Event Log has no %q", want)
			}
		}
		pipe, _ := channel.ReadPipe(in.n)
		// The registration for the display's state works under the real
		// service manager and account.
		for _, never := range []string{in.member.sid.String(), in.sid, pipe, in.stateDir, "the display's state can't be followed"} {
			if never != "" && strings.Contains(text, never) {
				t.Errorf("the Event Log holds %q", never)
			}
		}
		t.Logf("the Event Log:\n%s", text)
	})

	t.Run("a refused state folder stops it from starting", func(t *testing.T) {
		in.stop(t)
		// An administrator takes the state folder: its owner is no longer
		// the service's account, so the state package's check refuses it,
		// and the service stops before it reports itself running.
		if out, err := exec.Command("takeown", "/f", in.stateDir).CombinedOutput(); err != nil {
			t.Fatalf("takeown: %v: %s", err, out)
		}
		if err := in.svc.Start(); err != nil {
			t.Fatalf("start: %v", err)
		}
		ss := in.waitState(t, windows.SERVICE_STOPPED, 30*time.Second)
		if ss.Win32ExitCode != uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) || ss.ServiceSpecificExitCode != codeChannel {
			t.Fatalf("stopped with %d (service %d), want code %d", ss.Win32ExitCode, ss.ServiceSpecificExitCode, codeChannel)
		}
		rc, _, errOut := runAs(t, in.member, "status", "--name", in.n)
		if rc != 1 || !strings.Contains(errOut, serviceRefusalText(codeChannel)) {
			t.Fatalf("status: exit %d, stderr %q", rc, errOut)
		}
	})

}

// noCredential fails the test, printing neither value, if what an
// operation answered (answer, err) holds any of pws: it says only which
// one. Called before anything prints the answer or the error.
func noCredential(t *testing.T, what, answer string, err error, pws [][]byte) {
	t.Helper()
	text := answer
	if err != nil {
		text += err.Error()
	}
	for i, pw := range pws {
		if len(pw) > 0 && strings.Contains(text, string(pw)) {
			t.Fatalf("%s: its answer or error holds password %d of the test's", what, i+1)
		}
	}
}

// startByMember starts the service on demand, as the member's status
// does, and waits until it runs.
func startByMember(t *testing.T, in *installed) {
	t.Helper()
	// A fixed diagnostic: this status may come after the runners op, so
	// its output is not printed.
	if rc, out, errOut := runAs(t, in.member, "status", "--name", in.n); rc != 0 {
		t.Fatalf("status as the member: exit %d (%d bytes of stdout, %d of stderr, not printed)", rc, len(out), len(errOut))
	}
	in.waitState(t, windows.SERVICE_RUNNING, 10*time.Second)
}

var procNetUserGetInfoE2E = modnetapi32e2e.NewProc("NetUserGetInfo")

// userInfo2 is USER_INFO_2, up to its bad password count.
type userInfo2 struct {
	name, password                 *uint16
	passwordAge, priv              uint32
	homeDir, comment               *uint16
	flags                          uint32
	scriptPath                     *uint16
	authFlags                      uint32
	fullName, usrComment, parms    *uint16
	workstations                   *uint16
	lastLogon, lastLogoff, expires uint32
	maxStorage, unitsPerWeek       uint32
	logonHours                     *byte
	badPwCount, numLogons          uint32
}

// badPasswordCount is the local user name's count of logons refused for
// a wrong password.
func badPasswordCount(t *testing.T, name string) uint32 {
	t.Helper()
	n, _ := windows.UTF16PtrFromString(name)
	var buf *userInfo2
	if r, _, _ := procNetUserGetInfoE2E.Call(0, uintptr(unsafe.Pointer(n)), 2, uintptr(unsafe.Pointer(&buf))); r != 0 {
		t.Fatalf("NetUserGetInfo(%s): %d", name, r)
	}
	defer windows.NetApiBufferFree((*byte)(unsafe.Pointer(buf)))
	return buf.badPwCount
}

// securityWithBackup reads path's owner and access list with this
// process's backup privilege enabled (FILE_FLAG_BACKUP_SEMANTICS), and
// leaves the privilege as it found it.
func securityWithBackup(t *testing.T, path string) (*windows.SECURITY_DESCRIPTOR, error) {
	t.Helper()
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return nil, err
	}
	defer tok.Close()
	var luid windows.LUID
	name, _ := windows.UTF16PtrFromString("SeBackupPrivilege")
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		return nil, err
	}
	on := windows.Tokenprivileges{PrivilegeCount: 1}
	on.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	var before windows.Tokenprivileges
	var n uint32
	// The result is judged by the open below: AdjustTokenPrivileges can
	// report ERROR_NOT_ALL_ASSIGNED whatever it did.
	adjErr := windows.AdjustTokenPrivileges(tok, false, &on, uint32(unsafe.Sizeof(before)), &before, &n)
	defer func() { _ = windows.AdjustTokenPrivileges(tok, false, &before, 0, nil, nil) }()
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, fmt.Errorf("opening %s with the backup privilege: %w (enabling it: %v)", path, err, adjErr)
	}
	defer windows.CloseHandle(h)
	return windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
}
