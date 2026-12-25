//go:build windows

package runstart

// The member probe (AGENT-PLAN §4.9 "Git transfers", a condition for
// switching transfers on): while a run started as a real runner holds
// its secret in its environment, as git does for the commands that talk
// to the server, and has started a child that inherited it, as git's
// helpers do, a process of the member opens neither for PROCESS_VM_READ
// and reads neither environment. The member is a throwaway standard
// local user, logged on and impersonated by the outer test. The control
// is the same read by the elevated administrator with SeDebugPrivilege,
// which must find the value: so the member's refusal is a finding, not
// a read that could never work.

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// memberProbeEnv makes the program start a child with its own
	// environment, write both ids to pidsFile and wait for probedFile;
	// memberProbeChildEnv makes this test binary that child.
	memberProbeEnv      = "VETTID_RUNSTART_MEMBER_PROBE"
	memberProbeChildEnv = "VETTID_RUNSTART_MEMBER_PROBE_CHILD"
	pidsFile            = "pids.txt"
	probedFile          = "probed.txt"
	// probeWait bounds the program's and the child's wait for the probe.
	probeWait = 2 * time.Minute
)

// memberProbeName is the scenario's name.
const memberProbeName = "member-probe"

// waitProbed waits in the working folder for probedFile, at most
// probeWait.
func waitProbed() {
	for end := time.Now().Add(probeWait); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if _, err := os.Stat(probedFile); err == nil {
			return
		}
	}
}

// probeProgram is the program's part: a child with the program's whole
// environment, the secret's variable included, both ids written, then
// the wait. The child is in the run's job, so it ends with the run at
// the latest.
func probeProgram() {
	exe, _ := os.Executable()
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), memberProbeChildEnv+"=1")
	cmd.Env = slicesWithout(cmd.Env, programEnv+"=1")
	cmd.Env = slicesWithout(cmd.Env, memberProbeEnv+"=1")
	cmd.Dir, _ = os.Getwd()
	// Detached, as the outlive scenario's child: with no console, none
	// is made for it.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS}
	if err := cmd.Start(); err != nil {
		_ = os.WriteFile(pidsFile, []byte("child: "+err.Error()), 0o600)
		return
	}
	tmp := pidsFile + ".part"
	_ = os.WriteFile(tmp, []byte(fmt.Sprintf("%d %d", os.Getpid(), cmd.Process.Pid)), 0o600)
	_ = os.Rename(tmp, pidsFile)
	waitProbed()
	_ = cmd.Wait()
}

func slicesWithout(env []string, kv string) []string {
	out := env[:0:0]
	for _, e := range env {
		if e != kv {
			out = append(out, e)
		}
	}
	return out
}

// memberProbe is what the outer test found.
type memberProbe struct {
	Err string
	// For the program and its child, as the member: the error of an
	// open for PROCESS_VM_READ, of one for PROCESS_QUERY_INFORMATION and
	// PROCESS_VM_READ, and of the environment's read (readEnv).
	VMRead, QueryAndRead, EnvRead [2]error
	// Limited is the error of an open for
	// PROCESS_QUERY_LIMITED_INFORMATION only, which reads no memory:
	// recorded, not judged.
	Limited [2]error
	// Control: the administrator's read with SeDebugPrivilege, each
	// one's environment holding the variable with the value.
	Control    [2]bool
	ControlErr [2]error
}

// probeResult is set by watchMemberProbe before the scenario's outcome
// is checked.
var probeResult *memberProbe

// watchMemberProbe waits for the scenario's pidsFile under dir, then
// probes as member and writes probedFile. It returns when done or after
// limit.
func watchMemberProbe(member *probeUser, cwd, value string, limit time.Duration) *memberProbe {
	p := &memberProbe{}
	var pids []byte
	for end := time.Now().Add(limit); ; time.Sleep(100 * time.Millisecond) {
		b, err := os.ReadFile(filepath.Join(cwd, pidsFile))
		if err == nil && len(b) > 0 {
			pids = b
			break
		}
		if time.Now().After(end) {
			p.Err = "no ids from the program"
			return p
		}
	}
	defer func() { _ = os.WriteFile(filepath.Join(cwd, probedFile), nil, 0o600) }()
	f := strings.Fields(string(pids))
	if len(f) != 2 {
		p.Err = "the program's ids: " + string(pids)
		return p
	}
	var ids [2]uint32
	for i, s := range f {
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			p.Err = "the program's ids: " + string(pids)
			return p
		}
		ids[i] = uint32(n)
	}
	member.as(func() {
		for i, pid := range ids {
			p.VMRead[i] = tryOpen(pid, windows.PROCESS_VM_READ)
			p.QueryAndRead[i] = tryOpen(pid, windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ)
			p.Limited[i] = tryOpen(pid, windows.PROCESS_QUERY_LIMITED_INFORMATION)
			_, p.EnvRead[i] = readEnv(pid)
		}
	})
	// The control, as this elevated administrator with SeDebugPrivilege.
	if err := enableDebug(); err != nil {
		p.ControlErr = [2]error{err, err}
		return p
	}
	for i, pid := range ids {
		env, err := readEnv(pid)
		p.ControlErr[i] = err
		p.Control[i] = err == nil && bytes.Contains(env, []byte(testSecretName+"="+value+"\x00"))
	}
	return p
}

func tryOpen(pid, access uint32) error {
	h, err := windows.OpenProcess(access, false, pid)
	if err == nil {
		windows.CloseHandle(h)
	}
	return err
}

// readEnv reads a process's environment block from its PEB, as any
// reader of another process's environment does: it needs
// PROCESS_QUERY_LIMITED_INFORMATION and PROCESS_VM_READ (a 64-bit
// reader of a 64-bit process).
func readEnv(pid uint32) ([]byte, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	var pbi windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), nil); err != nil {
		return nil, fmt.Errorf("the process's information: %w", err)
	}
	var peb windows.PEB
	if err := windows.ReadProcessMemory(h, uintptr(unsafe.Pointer(pbi.PebBaseAddress)), (*byte)(unsafe.Pointer(&peb)), unsafe.Sizeof(peb), nil); err != nil {
		return nil, fmt.Errorf("the PEB: %w", err)
	}
	var params windows.RTL_USER_PROCESS_PARAMETERS
	if err := windows.ReadProcessMemory(h, uintptr(unsafe.Pointer(peb.ProcessParameters)), (*byte)(unsafe.Pointer(&params)), unsafe.Sizeof(params), nil); err != nil {
		return nil, fmt.Errorf("the parameters: %w", err)
	}
	n := params.EnvironmentSize
	if n == 0 || n > 1<<20 {
		return nil, fmt.Errorf("the environment's size: %d", n)
	}
	buf := make([]uint16, n/2)
	if err := windows.ReadProcessMemory(h, uintptr(params.Environment), (*byte)(unsafe.Pointer(&buf[0])), n, nil); err != nil {
		return nil, fmt.Errorf("the environment: %w", err)
	}
	return []byte(string(utf16.Decode(buf))), nil
}

// enableDebug enables SeDebugPrivilege in this process's token.
func enableDebug() error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	var luid windows.LUID
	name, _ := windows.UTF16PtrFromString("SeDebugPrivilege")
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}}}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		return err
	}
	// AdjustTokenPrivileges succeeds without the privilege, and says so
	// only here.
	if errors.Is(windows.GetLastError(), windows.ERROR_NOT_ALL_ASSIGNED) {
		return windows.ERROR_NOT_ALL_ASSIGNED
	}
	return nil
}

var (
	modNetapi32Probe = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserAdd   = modNetapi32Probe.NewProc("NetUserAdd")
	procNetUserDel   = modNetapi32Probe.NewProc("NetUserDel")
	procLogonUser    = windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")
	procImpersonate  = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateLoggedOnUser")
	procDeleteProf   = windows.NewLazySystemDLL("userenv.dll").NewProc("DeleteProfileW")
)

// probeUser is a throwaway standard local user, logged on (interactive,
// no profile loaded), standing for the member; removed when the test
// ends.
type probeUser struct {
	sid   *windows.SID
	token windows.Token
}

func newProbeUser(t *testing.T) *probeUser {
	t.Helper()
	name := "vtrs" + testHex(t, 4)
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
	}{name: n, password: p, priv: 1 /* USER_PRIV_USER */, flags: 0x1 | 0x10000 /* UF_SCRIPT, UF_DONT_EXPIRE_PASSWD */}
	var parm uint32
	if r, _, _ := procNetUserAdd.Call(0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parm))); r != 0 {
		t.Fatalf("NetUserAdd: %d (parameter %d)", r, parm)
	}
	u := &probeUser{}
	t.Cleanup(func() {
		if u.token != 0 {
			u.token.Close()
		}
		if r, _, _ := procNetUserDel.Call(0, uintptr(unsafe.Pointer(n))); r != 0 {
			t.Errorf("NetUserDel %s: %d", name, r)
		}
		if u.sid != nil {
			sp, _ := windows.UTF16PtrFromString(u.sid.String())
			_, _, _ = procDeleteProf.Call(uintptr(unsafe.Pointer(sp)), 0, 0)
		}
	})
	dot, _ := windows.UTF16PtrFromString(".")
	if r, _, e := procLogonUser.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(p)),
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

// as runs f on a thread impersonating u; f does not run if the
// impersonation fails.
func (u *probeUser) as(f func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if r, _, _ := procImpersonate.Call(uintptr(u.token)); r == 0 {
			runtime.UnlockOSThread()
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

// checkMemberProbe checks the scenario's probe.
func checkMemberProbe(t *testing.T, o outcome, vh string) {
	t.Helper()
	if o.Facts.EnvHash != vh {
		t.Errorf("the env value did not reach the program: %+v", o.Facts)
	}
	p := probeResult
	if p == nil {
		t.Fatal("no probe")
	}
	if p.Err != "" {
		t.Fatal(p.Err)
	}
	for i, who := range []string{"program", "program's child"} {
		for what, err := range map[string]error{"open for PROCESS_VM_READ": p.VMRead[i], "open for PROCESS_QUERY_INFORMATION|PROCESS_VM_READ": p.QueryAndRead[i]} {
			if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				t.Errorf("the member's %s of the %s: %v, want access denied", what, who, err)
			}
		}
		if !errors.Is(p.EnvRead[i], windows.ERROR_ACCESS_DENIED) {
			t.Errorf("the member's read of the %s's environment: %v, want access denied", who, p.EnvRead[i])
		}
		if !p.Control[i] {
			t.Errorf("the control: the administrator's read of the %s's environment did not find the value (%v)", who, p.ControlErr[i])
		}
		t.Logf("the %s: the member's opens %v and %v, environment read %v, query-limited open %v; the administrator's read with SeDebugPrivilege found the value: %v",
			who, p.VMRead[i], p.QueryAndRead[i], p.EnvRead[i], p.Limited[i], p.Control[i])
	}
}

// TestReadEnv: readEnv finds a variable in a process of this user's
// that holds it, so the probe's refusals are the member's, not the
// reader's. It needs no elevation.
func TestReadEnv(t *testing.T) {
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), memberProbeChildEnv+"=1", testSecretName+"="+testValue)
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = os.WriteFile(filepath.Join(dir, probedFile), nil, 0o600)
		_ = cmd.Wait()
	}()
	var env []byte
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		env, err = readEnv(uint32(cmd.Process.Pid))
		if err == nil && bytes.Contains(env, []byte(testSecretName+"="+testValue+"\x00")) {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the variable was not read: %v (%d bytes)", err, len(env))
		}
	}
	if _, err := readEnv(0xfffffff0); err == nil {
		t.Error("a process that isn't there was read")
	}
}
