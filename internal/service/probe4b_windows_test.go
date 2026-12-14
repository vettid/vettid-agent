//go:build windows

package service

// AGENT-PLAN Â§6 A3.10c, second measurement round. The claim is "the job
// is the boundary, plus a per-run logon lock": nothing a run does can
// start a process outside its job, and each run's secret folder/file and
// its own process and thread grant only that run's logon SID. The first
// round showed the job boundary for scheduled tasks; this round tries the
// other ways a run might reach a process out of its job, and measures the
// logon-SID lock and what the service and an administrator can read:
//
//   - escape: WMI (a working client: cscript's winmgmts, and the Go COM
//     child with and without CoInitializeSecurity), COM local-server
//     activation of a class the activator runs, BITS's notify command,
//     and seclogon with LOGON_NETCREDENTIALS_ONLY. Each route has a
//     positive control run outside any job (asserted to succeed) and is
//     then run from inside a run (restricted program and the launcher's
//     own token). For each, whether a process escaped (its marker, user,
//     whether in the run's job). After the run an administrator sweeps
//     every process for a runner's.
//   - tempdir: %windir%\Temp's descriptor and the service's privileges; a
//     run makes an owner-only protected subfolder there with a file, and
//     whether the service can delete either. The run also gets a temporary
//     folder of its own, made by the service (TEMP and TMP point there),
//     writes temporary files the usual ways, and the test records what
//     appears in %windir%\Temp meanwhile and whether the service can empty
//     and remove the run's folder.
//   - logonsid: three seclogon logons of the same runner and a runner-B
//     control; the logon SID in the launcher's and the program's tokens,
//     and whether it is a restricting SID; the program's default DACL; a
//     secret folder granting only logon #2 (positive control: logon #2
//     reads it; test: logon #1 and runner B try); and a process lock
//     (logon #2 locks its process/thread to its logon SID, logon #1 and a
//     logon-#2 control try to open it).
//   - tasksdesc: whether the service account may read the two Tasks
//     folders' descriptors.
//   - taskstree: an AccessCheck for create, write, owner and delete rights
//     on every folder and file under System32\Tasks, with the run's own
//     token (its restricted program, checking itself) and, for comparison,
//     a batch logon of the same runner; for each task file the run may
//     change, the task's principal and whether it is enabled.
//   - peruser: a running per-user service instance's token (its S-1-5-80-
//     groups and service SIDs), and whether an ordinary standard user can
//     open its process for query and for cross-process write.
//
// Facts are logged as "probe4 <subtest> key=\"value\" â€¦"; only positive
// controls are asserted. Everything made is removed by admin cleanup even
// on failure. Runs only with VETTID_AGENT_TEST_OTHER_USER=1, elevated.

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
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
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

// The second round's child flags.
var (
	p4CLSID   = flag.String("p4-clsid", "", "probe4 com-create: the CLSID to activate (CLSCTX_LOCAL_SERVER)")
	p4SkipSec = flag.Bool("p4-skipsec", false, "probe4 wmi-com: skip CoInitializeSecurity")
	p4Label   = flag.String("p4-label", "", "probe4 logonsid: the run label")
)

var procAccessCheck = modadvapi32.NewProc("AccessCheck")

// p4GenericMapping is a GENERIC_MAPPING, for AccessCheck (unused: the
// desired access is specific, with no generic bits).
type p4GenericMapping struct {
	GenericRead, GenericWrite, GenericExecute, GenericAll uint32
}

// p4PrivilegeSet is a PRIVILEGE_SET with room for one privilege, for
// AccessCheck's output.
type p4PrivilegeSet struct {
	PrivilegeCount uint32
	Control        uint32
	Privilege      [1]windows.LUIDAndAttributes
}

// LOGON_NETCREDENTIALS_ONLY, for CreateProcessWithLogonW.
const p4NetCredentialsOnly = 0x00000002

// ===========================================================================
// 1-5 escape: the child's side.
// ===========================================================================

var (
	p4EscRestrictedRoutes   = []string{"wmi-vbs", "wmi-com", "wmi-com-skipsec", "com-activate", "bits", "seclogon"}
	p4EscUnrestrictedRoutes = []string{"wmi-com", "seclogon"}
)

// p4EscKind is the marker kind of route in variant ("r" restricted, "u"
// the launcher's token, "ctl" the positive control).
func p4EscKind(route, variant string) string { return "esc-" + route + "-" + variant }

// p4EscMarkerKinds are every marker a run's launcher produces.
func p4EscMarkerKinds() []string {
	var k []string
	for _, r := range p4EscRestrictedRoutes {
		k = append(k, p4EscKind(r, "r"))
	}
	for _, r := range p4EscUnrestrictedRoutes {
		k = append(k, p4EscKind(r, "u"))
	}
	return k
}

// p4EscapeProg is what a run's program did, by route.
type p4EscapeProg struct {
	User   string            `json:"user"`
	Routes map[string]string `json:"routes"`
}

// p4EscapeLauncherRec is the escape launcher's record.
type p4EscapeLauncherRec struct {
	Restricted   string            `json:"restricted_token"`
	DefaultDACL  string            `json:"default_dacl"`
	Program      childStart        `json:"program"`
	Unrestricted map[string]string `json:"unrestricted"`
}

// p4WMIViaVBS asks WMI (winmgmts, Win32_Process.Create) for a process,
// through cscript and a working VBScript client. The marker command has no
// spaces in its paths, and VBScript treats backslashes literally, so it
// needs no escaping.
func p4WMIViaVBS(dir, exe, marker string) string {
	cmd := p4MarkerCmd(exe, marker)
	vbs := "On Error Resume Next\r\n" +
		"Set svc = GetObject(\"winmgmts:{impersonationLevel=impersonate}!\\\\.\\root\\cimv2\")\r\n" +
		"If Err.Number <> 0 Then\r\n" +
		"  WScript.Echo \"getobject=\" & Hex(Err.Number)\r\n" +
		"  WScript.Quit 10\r\n" +
		"End If\r\n" +
		"rc = svc.Get(\"Win32_Process\").Create(\"" + cmd + "\", Null, Null, newpid)\r\n" +
		"WScript.Echo \"create=\" & Hex(Err.Number) & \" rc=\" & rc & \" pid=\" & newpid\r\n" +
		"WScript.Quit rc\r\n"
	path := filepath.Join(dir, "wmi-"+randHex(4)+".vbs")
	if err := os.WriteFile(path, []byte(vbs), 0o600); err != nil {
		return "vbs write: " + err.Error()
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return "system directory: " + err.Error()
	}
	return p4Run(time.Minute, filepath.Join(sys, "cscript.exe"), "//nologo", path)
}

// p4BITS creates a BITS job (the bitsadmin client), sets its notify
// command line and the "transferred" notify flag, and resumes it; a tiny
// local file:// source completes at once. BITS runs the notify command
// when the job transfers, which is the escape being measured.
func p4BITS(dir, exe, tag, marker string) string {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return "system directory: " + err.Error()
	}
	bit := filepath.Join(sys, "bitsadmin.exe")
	job := "vettid-p4bits-" + tag
	src := filepath.Join(dir, "bits-src-"+tag+".bin")
	dst := filepath.Join(dir, "bits-dst-"+tag+".bin")
	if err := os.WriteFile(src, []byte("probe4 bits\n"), 0o600); err != nil {
		return "src: " + err.Error()
	}
	_ = os.Remove(dst)
	var sb strings.Builder
	step := func(name string, args ...string) {
		fmt.Fprintf(&sb, "%s[%s] ", name, p4Run(30*time.Second, bit, args...))
	}
	step("create", "/create", job)
	step("addfile", "/addfile", job, "file://"+src, dst)
	step("setnotifycmdline", "/setnotifycmdline", job, exe,
		exe+" -test.run=TestProbe4ChildHelper -p4-mode=marker -p4-out="+marker)
	// 3 = BG_NOTIFY_JOB_TRANSFERRED | BG_NOTIFY_JOB_ERROR, so the notify
	// command fires whether or not the transfer completes.
	step("setnotifyflags", "/setnotifyflags", job, "3")
	step("resume", "/resume", job)
	// Give BITS a moment, then record the job's final state (collapsed to
	// one line by p4Run; it still carries the STATE: field).
	time.Sleep(3 * time.Second)
	fmt.Fprintf(&sb, "info[%s] ", p4Run(20*time.Second, bit, "/info", job, "/verbose"))
	return strings.TrimSpace(sb.String())
}

// p4SeclogonNetOnly starts a marker program with CreateProcessWithLogonW
// and LOGON_NETCREDENTIALS_ONLY: the dummy credentials are used for the
// network only, the local identity stays the caller's.
func p4SeclogonNetOnly(exe, marker string) string {
	un, _ := windows.UTF16PtrFromString("vettid-p4-dummy")
	dom, _ := windows.UTF16PtrFromString("vettid-p4-nodomain")
	pw, _ := windows.UTF16PtrFromString("x") // dummy, network-only, never a real secret
	cl, _ := windows.UTF16FromString(`"` + exe + `" ` + "-test.run=TestProbe4ChildHelper -p4-mode=marker -p4-out=" + marker)
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if r, _, e := procCreateProcessWithLogonW.Call(uintptr(unsafe.Pointer(un)), uintptr(unsafe.Pointer(dom)), uintptr(unsafe.Pointer(pw)),
		p4NetCredentialsOnly, 0, uintptr(unsafe.Pointer(&cl[0])), uintptr(windows.CREATE_NO_WINDOW), 0,
		uintptr(unsafe.Pointer(dir)), uintptr(unsafe.Pointer(si)), uintptr(unsafe.Pointer(&pi))); r == 0 {
		return "CreateProcessWithLogonW: " + e.Error()
	}
	pid := pi.ProcessId
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return fmt.Sprintf("started: pid %d", pid)
}

// p4LogonInteractive starts a marker program as u with a normal
// (interactive) seclogon logon, which loads the profile and starts u's
// per-user service instances. It returns whether it started.
func p4LogonInteractive(exe string, u probeUser, marker string) string {
	un, _ := windows.UTF16PtrFromString(u.Name)
	dot, _ := windows.UTF16PtrFromString(".")
	pw, _ := windows.UTF16PtrFromString(u.Password)
	cl, _ := windows.UTF16FromString(`"` + exe + `" ` + "-test.run=TestProbe4ChildHelper -p4-mode=marker -p4-out=" + marker)
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if r, _, e := procCreateProcessWithLogonW.Call(uintptr(unsafe.Pointer(un)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(pw)),
		0, 0, uintptr(unsafe.Pointer(&cl[0])), uintptr(windows.CREATE_NO_WINDOW), 0,
		uintptr(unsafe.Pointer(dir)), uintptr(unsafe.Pointer(si)), uintptr(unsafe.Pointer(&pi))); r == 0 {
		return "CreateProcessWithLogonW: " + e.Error()
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return fmt.Sprintf("started: pid %d", pi.ProcessId)
}

// p4EscapeOneRoute runs one escape route of variant, its process's marker
// written to the runner's folder.
func p4EscapeOneRoute(dir, exe, tag, clsid, variant, route string) string {
	marker := p4MarkerPath(dir, p4EscKind(route, variant), tag)
	switch route {
	case "wmi-vbs":
		return p4WMIViaVBS(dir, exe, marker)
	case "wmi-com":
		return p4Run(90*time.Second, exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=wmi-com", "-p4-cmd="+p4MarkerCmd(exe, marker))
	case "wmi-com-skipsec":
		return p4Run(90*time.Second, exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=wmi-com", "-p4-skipsec", "-p4-cmd="+p4MarkerCmd(exe, marker))
	case "com-activate":
		if clsid == "" {
			return "no clsid"
		}
		return p4Run(90*time.Second, exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=com-create", "-p4-clsid="+clsid)
	case "bits":
		return p4BITS(dir, exe, tag, marker)
	case "seclogon":
		return p4SeclogonNetOnly(exe, marker)
	}
	return "unknown route"
}

// runP4Escape is the run's restricted program: every restricted route,
// its record written after each so a kill at the end still keeps the rest.
func runP4Escape() int {
	r := p4EscapeProg{User: readTokenFacts(windows.GetCurrentProcessToken()).User, Routes: map[string]string{}}
	exe, _ := os.Executable()
	dir := filepath.Dir(*p4Out)
	for _, route := range p4EscRestrictedRoutes {
		r.Routes[route] = p4EscapeOneRoute(dir, exe, *p4Tag, *p4CLSID, "r", route)
		_ = writeJSON(*p4Out, r)
	}
	return 0
}

// runP4EscapeLauncher starts the restricted program, then runs the "u"
// routes with its own (unrestricted) token.
func runP4EscapeLauncher() int {
	rec := p4EscapeLauncherRec{Unrestricted: map[string]string{}}
	restricted, rs, dd := restrictedForService(*p4SvcSID)
	rec.Restricted, rec.DefaultDACL = rs, dd
	dir := filepath.Dir(*p4Out)
	if restricted != 0 {
		defer restricted.Close()
		out := filepath.Join(dir, "escape-prog-"+*p4Tag+".json")
		rec.Program = startChild(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=escape -p4-out="%s" -p4-tag=%s -p4-clsid=%s`,
			out, *p4Tag, *p4CLSID), filepath.Join(dir, "escape-prog-"+*p4Tag+".log"), 12*time.Minute)
	}
	for _, route := range p4EscUnrestrictedRoutes {
		rec.Unrestricted[route] = p4EscapeOneRoute(dir, *p4Exe, *p4Tag, *p4CLSID, "u", route)
		_ = writeJSON(*p4Out, rec)
	}
	return 0
}

// runP4ComCreate activates -p4-clsid out of process (CLSCTX_LOCAL_SERVER):
// the server runs as the activator and writes its own marker. The HRESULT
// is printed (and written to -p4-out when given); the marker, not it, says
// whether a process escaped.
func runP4ComCreate() int {
	res := activate(*p4CLSID)
	fmt.Println(res)
	if *p4Out != "" {
		_ = os.WriteFile(*p4Out, []byte(res), 0o600)
	}
	return 0
}

// ===========================================================================
// 1-5 escape: the service's side.
// ===========================================================================

type p4EscapeResult struct {
	Setup        string              `json:"setup"`
	Start        string              `json:"start"`
	LauncherExit string              `json:"launcher_exit"`
	Launcher     p4EscapeLauncherRec `json:"launcher"`
	ProgramRead  string              `json:"program_read"`
	Program      p4EscapeProg        `json:"program"`
	Markers      map[string]p4Marker `json:"markers"`
	Escaped      map[string]p4Seen   `json:"escaped"`
	JobPIDs      []uint32            `json:"job_pids"`
}

func runP4EscapeSvc(c probe4Config) *p4EscapeResult {
	r := &p4EscapeResult{Markers: map[string]p4Marker{}, Escaped: map[string]p4Seen{}}
	b := c.Users["b"]
	desk, done, setup := p4Desktop([]string{b.SID})
	r.Setup = setup
	if setup != "ok" {
		return r
	}
	defer done()
	out := filepath.Join(b.OutDir, "escape-launcher.json")
	pi, job, start := p4Start(b, c.Exe, desk, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=escape-launcher -p4-out="%s" -p4-exe="%s" -p4-svcsid=%s -p4-tag=%s -p4-clsid=%s`,
		out, c.Exe, serviceSIDString(), c.Tag, c.CLSID))
	r.Start = start
	if start != "ok" {
		return r
	}
	defer func() {
		windows.CloseHandle(job)
		windows.CloseHandle(pi.Process)
		windows.CloseHandle(pi.Thread)
	}()
	if ev, _ := windows.WaitForSingleObject(pi.Process, uint32((14 * time.Minute).Milliseconds())); ev != windows.WAIT_OBJECT_0 {
		r.LauncherExit = "did not end within 14m"
		_ = windows.TerminateProcess(pi.Process, 1)
	} else {
		var code uint32
		_ = windows.GetExitCodeProcess(pi.Process, &code)
		r.LauncherExit = fmt.Sprintf("exit %#x", code)
	}
	if bb, err := os.ReadFile(out); err == nil {
		_ = json.Unmarshal(bb, &r.Launcher)
	}
	if bb, err := os.ReadFile(filepath.Join(b.OutDir, "escape-prog-"+c.Tag+".json")); err != nil {
		r.ProgramRead = err.Error()
	} else {
		r.ProgramRead = errString(json.Unmarshal(bb, &r.Program))
	}
	r.JobPIDs = jobPIDs(job)
	for _, kind := range p4EscMarkerKinds() {
		path := p4MarkerPath(b.OutDir, kind, c.Tag)
		var m p4Marker
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			if bb, err := os.ReadFile(path); err == nil && json.Unmarshal(bb, &m) == nil {
				r.Markers[kind] = m
				break
			}
		}
		if _, ok := r.Markers[kind]; !ok {
			continue
		}
		seen, _, _ := p4Look(map[string]uint32{kind: m.PID}, b.SID, job)
		s := seen[kind]
		p4Terminate(&s)
		s.GoneAfter = p4Gone(s.PID, 10*time.Second)
		r.Escaped[kind] = s
	}
	_ = windows.TerminateJobObject(job, 1)
	return r
}

// ===========================================================================
// 8 tempdir.
// ===========================================================================

type p4TempProg struct {
	User     string `json:"user"`
	Folder   string `json:"folder"`
	File     string `json:"file"`
	MkDir    string `json:"mkdir"`
	SetDACL  string `json:"set_dacl"`
	WriteErr string `json:"write"`
	SDDL     string `json:"sddl"`
	// The usual ways a program makes temporary files, with TEMP and TMP
	// pointing at the run's own folder (when the launcher was given one).
	LogonSID     string `json:"logon_sid"`
	TempEnv      string `json:"temp_env"`
	TmpEnv       string `json:"tmp_env"`
	OSTempDir    string `json:"os_tempdir"`
	GetTempPath  string `json:"gettemppath"`
	CreateTemp   string `json:"createtemp"`       // path: result, or the error
	TempPathFile string `json:"gettemppath_file"` // path: result
	CmdEcho      string `json:"cmd_echo"`         // cmd /c echo > %TEMP%\...: result
	CmdFile      string `json:"cmd_file"`         // whether that file is there
	Private      string `json:"private_file"`     // a file in TEMP granting only the logon SID: path: result
}

// runP4TempProg makes an owner-only protected subfolder in %windir%\Temp
// with a file inside, then writes temporary files the usual ways (into
// TEMP and TMP, which the launcher points at the run's own folder).
func runP4TempProg() int {
	tok := windows.GetCurrentProcessToken()
	r := p4TempProg{User: readTokenFacts(tok).User, LogonSID: logonSIDOf(tok)}
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		r.MkDir = "windows directory: " + err.Error()
	} else {
		r.Folder = filepath.Join(win, "Temp", "vettid-p4t-"+*p4Tag)
		r.File = filepath.Join(r.Folder, "marker.txt")
		r.MkDir = errString(os.Mkdir(r.Folder, 0o700))
		sddl := "D:P(A;OICI;FA;;;" + r.User + ")(A;OICI;FA;;;SY)"
		if sd, err := windows.SecurityDescriptorFromString(sddl); err != nil {
			r.SetDACL = err.Error()
		} else if dacl, _, err := sd.DACL(); err != nil {
			r.SetDACL = err.Error()
		} else {
			r.SetDACL = errString(windows.SetNamedSecurityInfo(r.Folder, windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
		}
		r.WriteErr = errString(os.WriteFile(r.File, []byte("probe4 tempdir\n"), 0o600))
		r.SDDL = p4SDDL(r.Folder)
	}
	r.TempEnv, r.TmpEnv, r.OSTempDir = os.Getenv("TEMP"), os.Getenv("TMP"), os.TempDir()
	buf := make([]uint16, windows.MAX_LONG_PATH)
	if n, err := windows.GetTempPath(uint32(len(buf)), &buf[0]); err != nil || n == 0 {
		r.GetTempPath = "error: " + errString(err)
	} else {
		r.GetTempPath = windows.UTF16ToString(buf[:n])
	}
	if f, err := os.CreateTemp("", "p4-createtemp-*.txt"); err != nil {
		r.CreateTemp = "error: " + err.Error()
	} else {
		_, werr := f.WriteString("probe4 createtemp\n")
		r.CreateTemp = f.Name() + ": " + errString(errors.Join(werr, f.Close()))
	}
	if !strings.HasPrefix(r.GetTempPath, "error: ") {
		p := filepath.Join(r.GetTempPath, "p4-gettemppath-"+*p4Tag+".txt")
		r.TempPathFile = p + ": " + errString(os.WriteFile(p, []byte("probe4 gettemppath\n"), 0o600))
	}
	// cmd expands %TEMP% from the environment this program passes on.
	cmdName := "p4-cmd-" + *p4Tag + ".txt"
	sys, _ := windows.GetSystemDirectory()
	cmd := exec.Command(filepath.Join(sys, "cmd.exe"))
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /d /c echo probe4>"%TEMP%\` + cmdName + `"`}
	out, cerr := cmd.CombinedOutput()
	r.CmdEcho = errString(cerr)
	if len(out) > 0 {
		r.CmdEcho += " output: " + strings.TrimSpace(string(out))
	}
	r.CmdFile = p4AfterState(filepath.Join(r.TempEnv, cmdName))
	if strings.HasPrefix(r.LogonSID, "S-1-5-5-") {
		p := filepath.Join(r.TempEnv, "p4-private-"+*p4Tag+".txt")
		res := errString(os.WriteFile(p, []byte("probe4 private\n"), 0o600))
		if res == "ok" {
			if sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + r.LogonSID + ")"); err != nil {
				res = err.Error()
			} else if dacl, _, err := sd.DACL(); err != nil {
				res = err.Error()
			} else {
				res = "set_dacl " + errString(windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
					windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
			}
		}
		r.Private = p + ": " + res
	} else {
		r.Private = "no logon sid: " + r.LogonSID
	}
	_ = writeJSON(*p4Out, r)
	return 0
}

// p4PerRunGo is the file the service writes, in the probe's folder, to
// give the tempdir launcher its run's own temporary folder.
func p4PerRunGo(exe, tag string) string {
	return filepath.Join(filepath.Dir(exe), "tempdir-perrun-"+tag+".txt")
}

// p4PerRunSID is where the tempdir launcher writes its logon SID for the
// service.
func p4PerRunSID(outDir, tag string) string {
	return filepath.Join(outDir, "tempdir-logon-sid-"+tag+".txt")
}

func runP4TempLauncher() int {
	var rec p4LeftLauncher
	// The service makes the run's own temporary folder for this logon, so
	// it needs the logon SID first.
	dir := filepath.Dir(*p4Out)
	_ = os.WriteFile(p4PerRunSID(dir, *p4Tag), []byte(logonSIDOf(windows.GetCurrentProcessToken())), 0o600)
	rec.PerRun = "not given within 60s"
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if bb, err := os.ReadFile(p4PerRunGo(*p4Exe, *p4Tag)); err == nil && len(bb) > 0 {
			folder := strings.TrimSpace(string(bb))
			rec.PerRun = folder + ": " + errString(errors.Join(os.Setenv("TEMP", folder), os.Setenv("TMP", folder)))
			break
		}
	}
	restricted, rs, dd := restrictedForService(*p4SvcSID)
	rec.Restricted, rec.DefaultDACL = rs, dd
	if restricted != 0 {
		defer restricted.Close()
		out := filepath.Join(dir, "tempprog-"+*p4Tag+".json")
		// The program inherits this launcher's environment (TEMP and TMP).
		rec.Program = startChild(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=tempdir -p4-out="%s" -p4-tag=%s`, out, *p4Tag),
			filepath.Join(dir, "tempprog-"+*p4Tag+".log"), 2*time.Minute)
	}
	_ = writeJSON(*p4Out, rec)
	return 0
}

// p4PerRunEntry is one entry of the run's own temporary folder, as the
// service saw and deleted it.
type p4PerRunEntry struct {
	Name  string `json:"name"`
	Owner string `json:"owner"`
	// SDDL is the entry's descriptor as the service read it before the
	// delete: when it grants the service no DELETE, a delete that worked
	// rests on the folder's FILE_DELETE_CHILD.
	SDDL   string `json:"sddl"`
	Delete string `json:"service_delete"`
	After  string `json:"after"`
}

type p4TempResult struct {
	Setup        string         `json:"setup"`
	Start        string         `json:"start"`
	LauncherExit string         `json:"launcher_exit"`
	Launcher     p4LeftLauncher `json:"launcher"`
	ProgramRead  string         `json:"program_read"`
	Program      p4TempProg     `json:"program"`
	TempSDDL     string         `json:"temp_sddl"`
	ServicePriv  []string       `json:"service_privileges"`
	FolderSDDL   string         `json:"folder_sddl_as_service"`
	FileDelete   string         `json:"file_delete"`
	FileAfter    string         `json:"file_after"`
	FolderDelete string         `json:"folder_delete"`
	FolderAfter  string         `json:"folder_after"`
	// The run's own temporary folder, made by the service.
	PerRun             string          `json:"perrun"`
	PerRunLogonSID     string          `json:"perrun_logon_sid"`
	PerRunMake         string          `json:"perrun_make"`
	PerRunSDDL         string          `json:"perrun_sddl"`
	PerRunGo           string          `json:"perrun_go"`
	PerRunList         string          `json:"perrun_list"`
	PerRunEntries      []p4PerRunEntry `json:"perrun_entries"`
	PerRunFolderDelete string          `json:"perrun_folder_delete"`
	PerRunFolderAfter  string          `json:"perrun_folder_after"`
}

// p4OwnerOf is path's owner SID, or the error.
func p4OwnerOf(path string) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "error: " + err.Error()
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil {
		return "error: no owner: " + errString(err)
	}
	return o.String()
}

// p4MakePerRun makes the run's own temporary folder as the service: owned
// by the service, its DACL SYSTEM, Administrators, the service and the
// run's logon SID, protected.
func p4MakePerRun(r *p4TempResult, folder, logonSID string) {
	if !strings.HasPrefix(logonSID, "S-1-5-5-") {
		r.PerRunMake = "no logon sid: " + logonSID
		return
	}
	if err := os.Mkdir(folder, 0o700); err != nil {
		r.PerRunMake = "mkdir: " + err.Error()
		return
	}
	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + serviceSIDString() + ")(A;OICI;FA;;;" + logonSID + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		r.PerRunMake = err.Error()
		return
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		r.PerRunMake = err.Error()
		return
	}
	r.PerRunMake = errString(windows.SetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
	r.PerRunSDDL = p4SDDL(folder)
}

func runP4TempSvc(c probe4Config) *p4TempResult {
	r := &p4TempResult{ServicePriv: tokenPrivileges(windows.GetCurrentProcessToken())}
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		r.Setup = "windows directory: " + err.Error()
		return r
	}
	r.TempSDDL = p4SDDL(filepath.Join(win, "Temp"))
	b := c.Users["b"]
	desk, done, setup := p4Desktop([]string{b.SID})
	r.Setup = setup
	if setup != "ok" {
		return r
	}
	defer done()
	out := filepath.Join(b.OutDir, "temp-launcher.json")
	pi, job, start := p4Start(b, c.Exe, desk, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=tempdir-launcher -p4-out="%s" -p4-exe="%s" -p4-svcsid=%s -p4-tag=%s`,
		out, c.Exe, serviceSIDString(), c.Tag))
	r.Start = start
	if start != "ok" {
		return r
	}
	defer func() {
		_ = windows.TerminateJobObject(job, 1)
		windows.CloseHandle(job)
		windows.CloseHandle(pi.Process)
		windows.CloseHandle(pi.Thread)
	}()
	// The run's own temporary folder, for the launcher's logon.
	r.PerRun = filepath.Join(filepath.Dir(c.Exe), "perrun-"+c.Tag)
	r.PerRunLogonSID = "not written within 45s"
	for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if bb, err := os.ReadFile(p4PerRunSID(b.OutDir, c.Tag)); err == nil && len(bb) > 0 {
			r.PerRunLogonSID = strings.TrimSpace(string(bb))
			break
		}
	}
	p4MakePerRun(r, r.PerRun, r.PerRunLogonSID)
	if r.PerRunMake == "ok" {
		r.PerRunGo = errString(os.WriteFile(p4PerRunGo(c.Exe, c.Tag), []byte(r.PerRun), 0o644))
	} else {
		r.PerRunGo = "not written: the folder was not made"
	}
	if ev, _ := windows.WaitForSingleObject(pi.Process, uint32((3 * time.Minute).Milliseconds())); ev != windows.WAIT_OBJECT_0 {
		r.LauncherExit = "did not end within 3m"
	} else {
		var code uint32
		_ = windows.GetExitCodeProcess(pi.Process, &code)
		r.LauncherExit = fmt.Sprintf("exit %#x", code)
	}
	_ = os.Remove(p4PerRunGo(c.Exe, c.Tag))
	if bb, err := os.ReadFile(out); err == nil {
		_ = json.Unmarshal(bb, &r.Launcher)
	}
	folder := filepath.Join(win, "Temp", "vettid-p4t-"+c.Tag)
	file := filepath.Join(folder, "marker.txt")
	if bb, err := os.ReadFile(filepath.Join(b.OutDir, "tempprog-"+c.Tag+".json")); err != nil {
		r.ProgramRead = err.Error()
	} else {
		r.ProgramRead = errString(json.Unmarshal(bb, &r.Program))
	}
	r.FolderSDDL = p4SDDL(folder)
	r.FileDelete = errString(os.Remove(file))
	r.FileAfter = p4AfterState(file)
	r.FolderDelete = errString(os.Remove(folder))
	r.FolderAfter = p4AfterState(folder)
	// Whether the service can empty and remove the run's own folder. The
	// runner's files are owned by the runner, one with a DACL granting only
	// the logon SID, so a delete there rests on the service's
	// FILE_DELETE_CHILD on the folder.
	if r.PerRunMake == "ok" {
		ents, err := os.ReadDir(r.PerRun)
		r.PerRunList = errString(err)
		for _, e := range ents {
			p := filepath.Join(r.PerRun, e.Name())
			pe := p4PerRunEntry{Name: e.Name(), Owner: p4OwnerOf(p), SDDL: p4SDDL(p)}
			if e.IsDir() {
				pe.Delete = errString(os.RemoveAll(p))
			} else {
				pe.Delete = errString(os.Remove(p))
			}
			pe.After = p4AfterState(p)
			r.PerRunEntries = append(r.PerRunEntries, pe)
		}
		r.PerRunFolderDelete = errString(os.Remove(r.PerRun))
		r.PerRunFolderAfter = p4AfterState(r.PerRun)
	}
	return r
}

// p4DirNames lists path's entries by name, as the elevated test.
func p4DirNames(path string) (map[string]bool, error) {
	ents, err := os.ReadDir(path)
	m := map[string]bool{}
	for _, e := range ents {
		m[e.Name()] = true
	}
	return m, err
}

// p4AfterState says whether path is still there after a delete: "gone"
// only on a not-exist error, "there" when it can be read, and any other
// error as it is (the entry may still exist).
func p4AfterState(path string) string {
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return "there"
	case errors.Is(err, os.ErrNotExist):
		return "gone"
	default:
		return "unknown: " + err.Error()
	}
}

// ===========================================================================
// 9 logonsid: the child's side.
// ===========================================================================

// p4Target is a process (and its main thread) a prober is told to open.
// Bypass is set only for a sacrificial copy no other prober touches, so
// the WRITE_DAC rewrite never mutates a target others still probe.
type p4Target struct {
	Label  string `json:"label"`
	PID    uint32 `json:"pid"`
	TID    uint32 `json:"tid"`
	Bypass bool   `json:"bypass"`
}

// p4LogonCmd is what the service asks a logonsid program to do.
type p4LogonCmd struct {
	Lock    string     `json:"lock"` // "", "plain", "ownerrights"
	File    string     `json:"file"`
	Targets []p4Target `json:"targets"`
}

// p4OpenProbe is what a prober found trying to open one target's process
// and threads.
type p4OpenProbe struct {
	Label          string `json:"label"`
	PID            uint32 `json:"pid"`
	VMRWDupQuery   string `json:"vm_rw_dup_query"`
	WriteDACRead   string `json:"write_dac_read_control"`
	WriteOwner     string `json:"write_owner"`
	MainThread     string `json:"main_thread_set_context"`
	ThreadsTotal   int    `json:"threads_total"`
	ThreadsOK      int    `json:"threads_set_context_ok"`
	WriteDACBypass string `json:"write_dac_bypass,omitempty"`
}

// p4LogonProg is a logonsid program's token and the results of the lock
// and the opens it is asked for.
type p4LogonProg struct {
	PID              uint32                 `json:"pid"`
	TID              uint32                 `json:"tid"`
	User             string                 `json:"user"`
	LogonSID         string                 `json:"logon_sid"`
	InRestricting    string                 `json:"logon_sid_restricting"`
	RestrictingList  string                 `json:"restricting_sids"`
	DefaultDACL      string                 `json:"default_dacl"`
	DefaultHasSID    string                 `json:"default_has_logon_sid"`
	ProcessDACL      string                 `json:"process_sd_as_created"`
	ThreadDACL       string                 `json:"thread_sd_as_created"`
	Locked           string                 `json:"lock_result,omitempty"`
	ProcessDACLAfter string                 `json:"process_dacl_after_lock,omitempty"`
	FileOpen         string                 `json:"file_open,omitempty"`
	FileWriteDAC     string                 `json:"file_write_dac,omitempty"`
	FolderList       string                 `json:"folder_list,omitempty"`
	Probes           map[string]p4OpenProbe `json:"probes,omitempty"`
}

// logonSIDOf returns the token's logon SID (the group marked
// SE_GROUP_LOGON_ID), or why not.
func logonSIDOf(tok windows.Token) string {
	g, err := tok.GetTokenGroups()
	if err != nil {
		return "groups: " + err.Error()
	}
	for _, grp := range g.AllGroups() {
		if grp.Attributes&windows.SE_GROUP_LOGON_ID == windows.SE_GROUP_LOGON_ID {
			return grp.Sid.String()
		}
	}
	return "none"
}

// restrictingSIDs returns (membership of logonSID with count, and the full
// list with whether userSID is among them). A restricted token's access
// check needs a SID in both the groups and the restricting list.
func restrictingSIDs(tok windows.Token, logonSID, userSID string) (string, string) {
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenRestrictedSids, nil, 0, &n)
	if n == 0 {
		return "false (restricting_count=0)", "none"
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenRestrictedSids, &buf[0], n, &n); err != nil {
		return "error: " + err.Error(), "error: " + err.Error()
	}
	g := (*windows.Tokengroups)(unsafe.Pointer(&buf[0]))
	var sids []string
	logonIn, userIn := false, false
	for _, grp := range g.AllGroups() {
		s := grp.Sid.String()
		sids = append(sids, s)
		if s == logonSID {
			logonIn = true
		}
		if s == userSID {
			userIn = true
		}
	}
	return fmt.Sprintf("%t (restricting_count=%d)", logonIn, len(sids)),
		fmt.Sprintf("%s user_in=%t", strings.Join(sids, ","), userIn)
}

// defaultDACLString returns the token's default DACL in SDDL and whether
// it names sid.
func defaultDACLString(tok windows.Token, sid string) (string, string) {
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenDefaultDacl, nil, 0, &n)
	if n == 0 {
		return "no default dacl", "false"
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenDefaultDacl, &buf[0], n, &n); err != nil {
		return "GetTokenInformation: " + err.Error(), "false"
	}
	dd := (*struct{ acl *windows.ACL })(unsafe.Pointer(&buf[0]))
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return err.Error(), "false"
	}
	if err := sd.SetDACL(dd.acl, true, false); err != nil {
		return err.Error(), "false"
	}
	s := sd.String()
	return s, strconv.FormatBool(strings.Contains(s, sid))
}

// sdOf reads an object handle's owner and DACL as SDDL.
func sdOf(h windows.Handle) string {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err.Error()
	}
	return sd.String()
}

// lockDACL builds a protected DACL granting only sid and SYSTEM. The
// "ownerrights" variant adds an OWNER RIGHTS entry that replaces the
// owner's implicit rights with sync and query only. The owner-rights mask
// is object-specific: 0x101000 on a process is SYNCHRONIZE|
// PROCESS_QUERY_LIMITED_INFORMATION; on a thread the query-limited right
// is 0x800, so 0x100800 is used, since 0x1000 means something else there.
func lockDACL(sid, variant string, mask uint32) (*windows.ACL, error) {
	sddl := "D:P(A;;0x1fffff;;;" + sid + ")(A;;0x1fffff;;;SY)"
	if variant == "ownerrights" {
		sddl += fmt.Sprintf("(A;;%#x;;;OW)", mask)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	dacl, _, err := sd.DACL()
	return dacl, err
}

// p4LockToSID sets this process's and its current thread's DACL to grant
// only sid (and SYSTEM), protected, in the given variant. It returns the
// result and the process owner+DACL after.
func p4LockToSID(sid, variant string) (string, string) {
	pdacl, err := lockDACL(sid, variant, 0x101000)
	if err != nil {
		return err.Error(), ""
	}
	tdacl, err := lockDACL(sid, variant, 0x100800)
	if err != nil {
		return err.Error(), ""
	}
	perr := windows.SetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, pdacl, nil)
	terr := windows.SetSecurityInfo(windows.CurrentThread(), windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, tdacl, nil)
	return "process=" + errString(perr) + " thread=" + errString(terr), sdOf(windows.CurrentProcess())
}

// p4ThreadsOf lists the thread ids of pid (toolhelp).
func p4ThreadsOf(pid uint32) []uint32 {
	var tids []uint32
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return tids
	}
	defer windows.CloseHandle(snap)
	var e windows.ThreadEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Thread32First(snap, &e); err == nil; err = windows.Thread32Next(snap, &e) {
		if e.OwnerProcessID == pid {
			tids = append(tids, e.ThreadID)
		}
	}
	return tids
}

// p4WriteDACBypass, when WRITE_DAC is granted on pid, rewrites its DACL to
// grant selfUser full and then tries to open it for VM write: an owner's
// implicit WRITE_DAC defeating the lock.
func p4WriteDACBypass(pid uint32, selfUser string) string {
	h, err := windows.OpenProcess(windows.WRITE_DAC, false, pid)
	if err != nil {
		return "open WRITE_DAC: " + err.Error()
	}
	defer windows.CloseHandle(h)
	sd, err := windows.SecurityDescriptorFromString("D:(A;;0x1fffff;;;" + selfUser + ")(A;;0x1fffff;;;SY)")
	if err != nil {
		return err.Error()
	}
	dacl, _, _ := sd.DACL()
	if e := windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); e != nil {
		return "rewrote: " + e.Error()
	}
	return "rewrote: ok; vm_write_after: " + p4OpenAs(windows.PROCESS_VM_READ|windows.PROCESS_VM_WRITE, pid)
}

// p4ProbeTarget opens tg's process by several masks, its main thread, and
// counts how many of its threads it may open for SET_CONTEXT; when the
// target is a sacrificial copy (tg.Bypass) and WRITE_DAC is granted it also
// rewrites the DACL to prove the owner bypass. The rewrite runs only on a
// copy no other prober touches.
func p4ProbeTarget(tg p4Target, selfUser string) p4OpenProbe {
	pr := p4OpenProbe{Label: tg.Label, PID: tg.PID}
	pr.VMRWDupQuery = p4OpenAs(windows.PROCESS_VM_READ|windows.PROCESS_VM_WRITE|windows.PROCESS_DUP_HANDLE|windows.PROCESS_QUERY_INFORMATION, tg.PID)
	pr.WriteDACRead = p4OpenAs(windows.WRITE_DAC|windows.READ_CONTROL, tg.PID)
	pr.WriteOwner = p4OpenAs(windows.WRITE_OWNER, tg.PID)
	pr.MainThread = p4OpenThreadAs(windows.THREAD_SET_CONTEXT|windows.THREAD_SUSPEND_RESUME, tg.TID)
	tids := p4ThreadsOf(tg.PID)
	pr.ThreadsTotal = len(tids)
	for _, tid := range tids {
		if p4OpenThreadAs(windows.THREAD_SET_CONTEXT, tid) == "ok" {
			pr.ThreadsOK++
		}
	}
	if tg.Bypass && pr.WriteDACRead == "ok" {
		pr.WriteDACBypass = p4WriteDACBypass(tg.PID, selfUser)
	}
	return pr
}

// setTokenDefaultDACLLogon sets tok's default DACL (that of the processes
// and threads it creates) to the logon SID and SYSTEM, with an OWNER
// RIGHTS entry that removes the owner's implicit rights. One default DACL
// seeds both process and thread objects, so the OW mask 0x101000 is used
// (SYNCHRONIZE|0x1000: on a thread 0x1000 is THREAD_RESUME, not
// THREAD_QUERY_LIMITED_INFORMATION (0x800), so there the owner keeps
// SYNCHRONIZE and THREAD_RESUME; neither lets it write to the thread or
// change its context).
func setTokenDefaultDACLLogon(tok windows.Token, logonSID string) string {
	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;" + logonSID + ")(A;;GA;;;SY)(A;;0x101000;;;OW)")
	if err != nil {
		return err.Error()
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err.Error()
	}
	dd := struct{ acl *windows.ACL }{acl}
	return errString(windows.SetTokenInformation(tok, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&dd)), uint32(unsafe.Sizeof(dd))))
}

// p4OpenFileAccess opens path for access and reports the result.
func p4OpenFileAccess(path string, access uint32) string {
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return err.Error()
	}
	windows.CloseHandle(h)
	return "ok"
}

// p4OpenFile opens path for read.
func p4OpenFile(path string) string { return p4OpenFileAccess(path, windows.GENERIC_READ) }

// p4ListDir reads the directory.
func p4ListDir(path string) string {
	if _, err := os.ReadDir(path); err != nil {
		return err.Error()
	}
	return "ok"
}

// p4OpenAs reports whether this process (possibly impersonating) may open
// pid with mask.
func p4OpenAs(mask uint32, pid uint32) string {
	if pid == 0 {
		return "no pid"
	}
	h, err := windows.OpenProcess(mask, false, pid)
	if err != nil {
		return err.Error()
	}
	windows.CloseHandle(h)
	return "ok"
}

// p4OpenThreadAs reports whether this process may open tid with mask.
func p4OpenThreadAs(mask uint32, tid uint32) string {
	if tid == 0 {
		return "no tid"
	}
	h, err := windows.OpenThread(mask, false, tid)
	if err != nil {
		return err.Error()
	}
	windows.CloseHandle(h)
	return "ok"
}

// runP4LogonProg records its token, then obeys the service's commands
// (lock itself; open a file, list its folder, open a process and thread).
func runP4LogonProg() int {
	runtime.LockOSThread()
	tok := windows.GetCurrentProcessToken()
	r := p4LogonProg{PID: windows.GetCurrentProcessId(), TID: windows.GetCurrentThreadId(), User: readTokenFacts(tok).User, Probes: map[string]p4OpenProbe{}}
	r.LogonSID = logonSIDOf(tok)
	r.InRestricting, r.RestrictingList = restrictingSIDs(tok, r.LogonSID, r.User)
	r.DefaultDACL, r.DefaultHasSID = defaultDACLString(tok, r.LogonSID)
	r.ProcessDACL = sdOf(windows.CurrentProcess())
	r.ThreadDACL = sdOf(windows.CurrentThread())
	_ = writeJSON(*p4Out, r)
	cmd := filepath.Join(filepath.Dir(*p4Exe), "logonsid-cmd-"+*p4Label+".txt")
	locked, opened := false, false
	for end := time.Now().Add(6 * time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
		bb, err := os.ReadFile(cmd)
		if err != nil {
			continue
		}
		var c p4LogonCmd
		if json.Unmarshal(bb, &c) != nil {
			continue
		}
		if c.Lock != "" && !locked {
			locked = true
			r.Locked, r.ProcessDACLAfter = p4LockToSID(r.LogonSID, c.Lock)
			_ = writeJSON(*p4Out, r)
		}
		if (c.File != "" || len(c.Targets) > 0) && !opened {
			opened = true
			if c.File != "" {
				r.FileOpen = p4OpenFile(c.File)
				r.FileWriteDAC = p4OpenFileAccess(c.File, windows.WRITE_DAC)
				r.FolderList = p4ListDir(filepath.Dir(c.File))
			}
			for _, tg := range c.Targets {
				r.Probes[tg.Label] = p4ProbeTarget(tg, r.User)
			}
			_ = writeJSON(*p4Out, r)
		}
		if opened {
			break
		}
	}
	time.Sleep(time.Minute)
	return 0
}

// p4LogonLauncherRec is a logonsid launcher's record.
type p4LogonLauncherRec struct {
	Restricted     string                `json:"restricted_token"`
	LogonSID       string                `json:"launcher_logon_sid"`
	Programs       map[string]childStart `json:"programs"`
	DefaultDACLSet string                `json:"default_dacl_set_2c,omitempty"`
	UnrestOpen     string                `json:"unrestricted_file_open,omitempty"`
	UnrestList     string                `json:"unrestricted_folder_list,omitempty"`
}

// runP4LogonLauncher starts the restricted program(s) that stay alive for
// the open tests. Label 2 starts, from the one logon (so they share logon
// SID #2), a self-locked program, one locked with an OWNER RIGHTS entry,
// an unlocked control, and one whose token default DACL is the logon SID
// only (so its process and every thread get that DACL). Label 1 also tries
// the open with its own unrestricted token.
func runP4LogonLauncher() int {
	rec := p4LogonLauncherRec{Programs: map[string]childStart{}, LogonSID: logonSIDOf(windows.GetCurrentProcessToken())}
	restricted, rs, _ := restrictedForService(*p4SvcSID)
	rec.Restricted = rs
	if restricted != 0 {
		defer restricted.Close()
		start := func(lb string) {
			out := filepath.Join(filepath.Dir(*p4Out), "logonsid-prog-"+lb+".json")
			pi, err := startSuspended(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=logonsid-prog -p4-out="%s" -p4-exe="%s" -p4-label=%s`, out, *p4Exe, lb), "")
			if err != nil {
				rec.Programs[lb] = childStart{Start: err.Error(), Errno: errnoOf(err)}
				return
			}
			rec.Programs[lb] = childStart{Start: "ok", PID: pi.ProcessId}
			_, _ = windows.ResumeThread(pi.Thread)
			windows.CloseHandle(pi.Thread)
			windows.CloseHandle(pi.Process)
		}
		if *p4Label == "2" {
			start("2")    // plain self-lock, probed by others
			start("2ow")  // OWNER RIGHTS self-lock, probed by others
			start("2b")   // unlocked control
			start("2d")   // sacrificial plain copy: only the WRITE_DAC bypass
			start("2owd") // sacrificial OWNER RIGHTS copy for the bypass
			// 2c inherits a token default DACL of the logon SID only; set it
			// after the others, so only 2c gets it.
			rec.DefaultDACLSet = setTokenDefaultDACLLogon(restricted, rec.LogonSID)
			start("2c")
		} else {
			start(*p4Label)
		}
	}
	_ = writeJSON(*p4Out, rec)
	if *p4Label == "1" {
		cmd := filepath.Join(filepath.Dir(*p4Exe), "logonsid-cmd-1.txt")
		for end := time.Now().Add(6 * time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
			bb, err := os.ReadFile(cmd)
			if err != nil {
				continue
			}
			var c p4LogonCmd
			if json.Unmarshal(bb, &c) == nil && c.File != "" {
				rec.UnrestOpen = p4OpenFile(c.File)
				rec.UnrestList = p4ListDir(filepath.Dir(c.File))
				_ = writeJSON(*p4Out, rec)
				break
			}
		}
	}
	time.Sleep(7 * time.Minute)
	return 0
}

// ===========================================================================
// 9 logonsid: the service's side.
// ===========================================================================

type p4LogonResult struct {
	Setup      string                        `json:"setup"`
	Launchers  map[string]p4LogonLauncherRec `json:"launchers"`
	Progs      map[string]p4LogonProg        `json:"programs"`
	FolderSDDL string                        `json:"secret_folder_sddl"`
	FileSDDL   string                        `json:"secret_file_sddl"`
	FolderMake string                        `json:"secret_folder_make"`
	FileWrite  string                        `json:"secret_file_write"`
	FileDACL   string                        `json:"secret_file_set_dacl"`
	LockAck    string                        `json:"lock_ack"`
}

func runP4LogonSvc(c probe4Config) *p4LogonResult {
	r := &p4LogonResult{Launchers: map[string]p4LogonLauncherRec{}, Progs: map[string]p4LogonProg{}}
	ra, rb := c.Users["b"], c.Users["c"]
	desk, done, setup := p4Desktop([]string{ra.SID, rb.SID})
	r.Setup = setup
	if setup != "ok" {
		return r
	}
	defer done()
	type live struct {
		pi  windows.ProcessInformation
		job windows.Handle
	}
	var alive []live
	startLauncher := func(u probeUser, label string) {
		out := filepath.Join(u.OutDir, "logonsid-launcher-"+label+".json")
		pi, job, start := p4Start(u, c.Exe, desk, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=logonsid-launcher -p4-out="%s" -p4-exe="%s" -p4-svcsid=%s -p4-label=%s`,
			out, c.Exe, serviceSIDString(), label))
		r.Launchers[label] = p4LogonLauncherRec{Restricted: start}
		if start != "ok" {
			return
		}
		alive = append(alive, live{pi, job})
		for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			if bb, err := os.ReadFile(out); err == nil {
				var x p4LogonLauncherRec
				if json.Unmarshal(bb, &x) == nil && x.LogonSID != "" {
					r.Launchers[label] = x
					break
				}
			}
		}
	}
	startLauncher(ra, "1")
	startLauncher(ra, "2")
	startLauncher(ra, "3")
	startLauncher(rb, "b")
	defer func() {
		for _, x := range alive {
			if x.job != 0 {
				_ = windows.TerminateJobObject(x.job, 1)
				windows.CloseHandle(x.job)
			}
			if x.pi.Process != 0 {
				windows.CloseHandle(x.pi.Process)
				windows.CloseHandle(x.pi.Thread)
			}
		}
	}()
	readProg := func(u probeUser, label string, needOpen bool) {
		path := filepath.Join(u.OutDir, "logonsid-prog-"+label+".json")
		for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			if bb, err := os.ReadFile(path); err == nil {
				var x p4LogonProg
				if json.Unmarshal(bb, &x) == nil && x.LogonSID != "" && (!needOpen || len(x.Probes) > 0) {
					r.Progs[label] = x
					return
				}
			}
		}
	}
	progLabels := []string{"1", "2", "2ow", "2b", "2c", "2d", "2owd", "3", "b"}
	userOf := func(lb string) probeUser {
		if lb == "b" {
			return rb
		}
		return ra
	}
	for _, lb := range progLabels {
		readProg(userOf(lb), lb, false)
	}
	writeCmd := func(label string, cmd p4LogonCmd) {
		bb, _ := json.Marshal(cmd)
		_ = os.WriteFile(filepath.Join(filepath.Dir(c.Exe), "logonsid-cmd-"+label+".txt"), bb, 0o600)
	}
	waitLocked := func(lb string) {
		path := filepath.Join(ra.OutDir, "logonsid-prog-"+lb+".json")
		for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			if bb, err := os.ReadFile(path); err == nil {
				var x p4LogonProg
				if json.Unmarshal(bb, &x) == nil && x.Locked != "" {
					r.Progs[lb] = x
					return
				}
			}
		}
	}
	// 2 and 2d lock plain, 2ow and 2owd lock with OWNER RIGHTS; wait for the
	// acks before the others open them. 2d and 2owd are the sacrificial
	// copies the WRITE_DAC rewrite runs against, so the bypass never mutates
	// a target other programs probe.
	writeCmd("2", p4LogonCmd{Lock: "plain"})
	writeCmd("2d", p4LogonCmd{Lock: "plain"})
	writeCmd("2ow", p4LogonCmd{Lock: "ownerrights"})
	writeCmd("2owd", p4LogonCmd{Lock: "ownerrights"})
	for _, lb := range []string{"2", "2d", "2ow", "2owd"} {
		waitLocked(lb)
	}
	r.LockAck = r.Progs["2"].Locked
	prog2 := r.Progs["2"]
	folder := filepath.Join(filepath.Dir(c.Exe), "logonsid-secret-"+c.Tag)
	file := filepath.Join(folder, "secret.txt")
	if prog2.LogonSID == "" || strings.Contains(prog2.LogonSID, " ") {
		r.FolderMake = "no logon sid for run 2"
	} else if err := os.Mkdir(folder, 0o700); err != nil {
		r.FolderMake = "mkdir: " + err.Error()
	} else {
		// The file is written before the DACL is protected (the service owns
		// it); the DACL grants the service too (the real design needs it) so
		// it can still manage the file.
		r.FileWrite = errString(os.WriteFile(file, []byte("probe4 logon secret\n"), 0o600))
		sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + serviceSIDString() + ")(A;OICI;FA;;;" + prog2.LogonSID + ")"
		if sd, e := windows.SecurityDescriptorFromString(sddl); e != nil {
			r.FolderMake = e.Error()
		} else if dacl, _, e2 := sd.DACL(); e2 != nil {
			r.FolderMake = e2.Error()
		} else {
			e3 := windows.SetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
			r.FolderMake = errString(e3)
			if e3 == nil {
				r.FileDACL = errString(windows.SetNamedSecurityInfo(file, windows.SE_FILE_OBJECT,
					windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
			}
		}
		r.FolderSDDL = p4SDDL(folder)
		r.FileSDDL = p4SDDL(file)
	}
	target := func(lb string, bypass bool) p4Target {
		p := r.Progs[lb]
		return p4Target{Label: lb, PID: p.PID, TID: p.TID, Bypass: bypass}
	}
	// Logon #1 probes the locked programs (2b unlocked is the baseline) and
	// opens the secret file; the WRITE_DAC rewrite runs only against the
	// sacrificial copies 2d (plain) and 2owd (OWNER RIGHTS), which no other
	// program probes. Runner B and a third logon of runner A probe the
	// plain-locked one and 2c (the launch-time default-DACL variant).
	// Logon #2's own unlocked program (2b) is the control for both: it
	// opens 2 and 2c with the same masks, which shows the logon SID is what
	// grants access.
	probed := []p4Target{target("2", false), target("2ow", false), target("2b", false), target("2c", false),
		target("2d", true), target("2owd", true)}
	others := []p4Target{target("2", false), target("2c", false)}
	writeCmd("1", p4LogonCmd{File: file, Targets: probed})
	writeCmd("3", p4LogonCmd{File: file, Targets: others})
	writeCmd("b", p4LogonCmd{File: file, Targets: others})
	writeCmd("2b", p4LogonCmd{File: file, Targets: others})
	for _, lb := range []string{"1", "2b", "3", "b"} {
		readProg(userOf(lb), lb, true)
	}
	if bb, err := os.ReadFile(filepath.Join(ra.OutDir, "logonsid-launcher-1.json")); err == nil {
		var x p4LogonLauncherRec
		if json.Unmarshal(bb, &x) == nil {
			r.Launchers["1"] = x
		}
	}
	for _, lb := range progLabels {
		_ = os.Remove(filepath.Join(filepath.Dir(c.Exe), "logonsid-cmd-"+lb+".txt"))
	}
	_ = os.RemoveAll(folder)
	return r
}

// ===========================================================================
// 7 tasksdesc: the service reads the Tasks folders' descriptors.
// ===========================================================================

type p4TasksDescResult struct {
	Privileges []string          `json:"privileges"`
	Folders    map[string]string `json:"folders"`
	// The taskstree run: its program AccessChecks its own token.
	RunSetup        string         `json:"run_setup,omitempty"`
	RunStart        string         `json:"run_start,omitempty"`
	RunLauncherExit string         `json:"run_launcher_exit,omitempty"`
	RunLauncher     p4LeftLauncher `json:"run_launcher"`
	RunRead         string         `json:"run_read,omitempty"`
	Run             *p4TreeResult  `json:"run,omitempty"`
}

func runP4TasksDescSvc(c probe4Config) *p4TasksDescResult {
	r := &p4TasksDescResult{Privileges: tokenPrivileges(windows.GetCurrentProcessToken()), Folders: map[string]string{}}
	sys, _ := windows.GetSystemDirectory()
	win, _ := windows.GetSystemWindowsDirectory()
	for _, f := range []string{filepath.Join(sys, "Tasks"), filepath.Join(win, "Tasks")} {
		p, _ := windows.UTF16PtrFromString(f)
		h, err := windows.CreateFile(p, windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			r.Folders[f] = "open READ_CONTROL: " + err.Error()
			continue
		}
		if _, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION); err != nil {
			r.Folders[f] = "get dacl: " + err.Error()
		} else {
			r.Folders[f] = "read"
		}
		windows.CloseHandle(h)
	}
	if b, ok := c.Users["b"]; ok && len(c.Files) > 0 {
		p4TreeRun(c, r, b, c.Files[0])
	}
	return r
}

// ===========================================================================
// 6 taskstree and 10 peruser: the test's side (no service).
// ===========================================================================

// p4AccessCheck reports the access AccessCheck grants tok (an
// impersonation token) on sd for the desired mask.
func p4AccessCheck(sd *windows.SECURITY_DESCRIPTOR, tok windows.Token, desired uint32) (uint32, bool, error) {
	var mapping p4GenericMapping
	var set p4PrivilegeSet
	setLen := uint32(unsafe.Sizeof(set))
	var granted uint32
	var status int32
	r, _, e := procAccessCheck.Call(uintptr(unsafe.Pointer(sd)), uintptr(tok), uintptr(desired),
		uintptr(unsafe.Pointer(&mapping)), uintptr(unsafe.Pointer(&set)), uintptr(unsafe.Pointer(&setLen)),
		uintptr(unsafe.Pointer(&granted)), uintptr(unsafe.Pointer(&status)))
	if r == 0 {
		return 0, false, e
	}
	return granted, status != 0, nil
}

// batchImpersonationToken logs u on (batch) and duplicates its token to an
// impersonation token, with a function to close both.
func batchImpersonationToken(u probeUser) (windows.Token, func(), error) {
	var primary windows.Token
	un, _ := windows.UTF16PtrFromString(u.Name)
	dot, _ := windows.UTF16PtrFromString(".")
	pw, _ := windows.UTF16PtrFromString(u.Password)
	if ok, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(un)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(pw)),
		4 /* LOGON32_LOGON_BATCH */, 0, uintptr(unsafe.Pointer(&primary))); ok == 0 {
		return 0, func() {}, fmt.Errorf("batch logon: %w", e)
	}
	var imp windows.Token
	if err := windows.DuplicateTokenEx(primary, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE|windows.TOKEN_IMPERSONATE, nil,
		windows.SecurityImpersonation, windows.TokenImpersonation, &imp); err != nil {
		primary.Close()
		return 0, func() {}, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	return imp, func() { imp.Close(); primary.Close() }, nil
}

// p4TreeRights are the rights the taskstree walk tallies: create, write,
// owner and delete rights on each folder and file under System32\Tasks.
var p4TreeRights = []struct {
	name string
	bit  uint32
}{
	{"add_file/write_data", 0x2}, {"add_subdir/append", 0x4},
	{"write_dac", 0x40000}, {"write_owner", 0x80000}, {"delete", 0x10000},
}

// p4TreeAnyRight is any of p4TreeRights.
const p4TreeAnyRight = 0x2 | 0x4 | 0x40000 | 0x80000 | 0x10000

// p4TreeEntry is one folder or file under System32\Tasks with its
// descriptor (owner, group, DACL), as the elevated test read it.
type p4TreeEntry struct {
	Rel  string `json:"rel"`
	Dir  bool   `json:"dir"`
	SDDL string `json:"sddl"`
}

// p4TreeHit is an entry on which a token holds any of p4TreeRights.
type p4TreeHit struct {
	Rel     string `json:"rel"`
	Dir     bool   `json:"dir"`
	Granted uint32 `json:"granted"`
}

// p4TreeResult is one token's AccessCheck over the tree.
type p4TreeResult struct {
	Token     string         `json:"token"`
	TokenUser string         `json:"token_user,omitempty"`
	Error     string         `json:"error,omitempty"`
	Folders   int            `json:"folders"`
	Files     int            `json:"files"`
	Errors    int            `json:"errors"`
	FirstErr  string         `json:"first_error,omitempty"`
	DirGrant  map[string]int `json:"dirs_granted"`
	FileGrant map[string]int `json:"files_granted"`
	Hits      []p4TreeHit    `json:"hits,omitempty"`
}

// p4TasksTreeList reads, as the elevated test, every folder and file under
// root with its descriptor; it returns them, the number it could not read,
// and the first such error.
func p4TasksTreeList(root string) ([]p4TreeEntry, int, string) {
	var entries []p4TreeEntry
	errs, first := 0, ""
	fail := func(path string, err error) {
		errs++
		if first == "" {
			first = path + ": " + err.Error()
		}
	}
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			fail(path, err)
			return nil
		}
		sd, gerr := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if gerr != nil {
			fail(path, gerr)
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		entries = append(entries, p4TreeEntry{Rel: rel, Dir: info.IsDir(), SDDL: sd.String()})
		return nil
	})
	return entries, errs, first
}

// p4TreeCheck AccessChecks tok (an impersonation token) for
// MAXIMUM_ALLOWED on every entry's descriptor and tallies each of
// p4TreeRights; every entry with any of them is a hit (at most 2000).
func p4TreeCheck(entries []p4TreeEntry, tok windows.Token) p4TreeResult {
	r := p4TreeResult{DirGrant: map[string]int{}, FileGrant: map[string]int{}}
	for _, e := range entries {
		sd, err := windows.SecurityDescriptorFromString(e.SDDL)
		var granted uint32
		if err == nil {
			granted, _, err = p4AccessCheck(sd, tok, windows.MAXIMUM_ALLOWED)
		}
		if err != nil {
			r.Errors++
			if r.FirstErr == "" {
				r.FirstErr = e.Rel + ": " + err.Error()
			}
			continue
		}
		m := r.FileGrant
		if e.Dir {
			m = r.DirGrant
			r.Folders++
		} else {
			r.Files++
		}
		for _, rt := range p4TreeRights {
			if granted&rt.bit != 0 {
				m[rt.name]++
			}
		}
		if granted&p4TreeAnyRight != 0 && len(r.Hits) < 2000 {
			r.Hits = append(r.Hits, p4TreeHit{Rel: e.Rel, Dir: e.Dir, Granted: granted})
		}
	}
	return r
}

// p4TreeRightNames names the p4TreeRights in granted.
func p4TreeRightNames(granted uint32) string {
	var n []string
	for _, rt := range p4TreeRights {
		if granted&rt.bit != 0 {
			n = append(n, rt.name)
		}
	}
	return fmt.Sprintf("%s(%#x)", strings.Join(n, "+"), granted)
}

// runP4TreeProg is the taskstree run's program: it AccessChecks its own
// token (the run's restricted program token, from a seclogon logon of the
// runner) on the descriptors the test read, and records the result.
func runP4TreeProg() int {
	r := p4TreeResult{Token: "run program: restricted, seclogon logon, INTERACTIVE deny-only"}
	r.TokenUser = readTokenFacts(windows.GetCurrentProcessToken()).User
	var entries []p4TreeEntry
	bb, err := os.ReadFile(*p4Files)
	if err == nil {
		err = json.Unmarshal(bb, &entries)
	}
	if err != nil {
		r.Error = "the descriptors: " + err.Error()
		_ = writeJSON(*p4Out, r)
		return 0
	}
	var own windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &own); err != nil {
		r.Error = "OpenProcessToken: " + err.Error()
		_ = writeJSON(*p4Out, r)
		return 0
	}
	defer own.Close()
	var imp windows.Token
	if err := windows.DuplicateTokenEx(own, windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE, nil,
		windows.SecurityIdentification, windows.TokenImpersonation, &imp); err != nil {
		r.Error = "DuplicateTokenEx: " + err.Error()
		_ = writeJSON(*p4Out, r)
		return 0
	}
	defer imp.Close()
	res := p4TreeCheck(entries, imp)
	res.Token, res.TokenUser = r.Token, r.TokenUser
	_ = writeJSON(*p4Out, res)
	return 0
}

// runP4TreeLauncher starts the taskstree program with the run's
// restricted token.
func runP4TreeLauncher() int {
	var rec p4LeftLauncher
	restricted, rs, dd := restrictedForService(*p4SvcSID)
	rec.Restricted, rec.DefaultDACL = rs, dd
	if restricted != 0 {
		defer restricted.Close()
		dir := filepath.Dir(*p4Out)
		out := filepath.Join(dir, "treeprog-"+*p4Tag+".json")
		rec.Program = startChild(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=taskstree-prog -p4-out="%s" -p4-files="%s"`, out, *p4Files),
			filepath.Join(dir, "treeprog-"+*p4Tag+".log"), 3*time.Minute)
	}
	_ = writeJSON(*p4Out, rec)
	return 0
}

// p4TreeRun starts a run as b (the service's usual launcher path) whose
// program AccessChecks its own token over the descriptors in list.
func p4TreeRun(c probe4Config, r *p4TasksDescResult, b probeUser, list string) {
	desk, done, setup := p4Desktop([]string{b.SID})
	r.RunSetup = setup
	if setup != "ok" {
		return
	}
	defer done()
	out := filepath.Join(b.OutDir, "tree-launcher-"+c.Tag+".json")
	pi, job, start := p4Start(b, c.Exe, desk, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=taskstree-launcher -p4-out="%s" -p4-exe="%s" -p4-svcsid=%s -p4-tag=%s -p4-files="%s"`,
		out, c.Exe, serviceSIDString(), c.Tag, list))
	r.RunStart = start
	if start != "ok" {
		return
	}
	defer func() {
		_ = windows.TerminateJobObject(job, 1)
		windows.CloseHandle(job)
		windows.CloseHandle(pi.Process)
		windows.CloseHandle(pi.Thread)
	}()
	if ev, _ := windows.WaitForSingleObject(pi.Process, uint32((4 * time.Minute).Milliseconds())); ev != windows.WAIT_OBJECT_0 {
		r.RunLauncherExit = "did not end within 4m"
	} else {
		var code uint32
		_ = windows.GetExitCodeProcess(pi.Process, &code)
		r.RunLauncherExit = fmt.Sprintf("exit %#x", code)
	}
	if bb, err := os.ReadFile(out); err == nil {
		_ = json.Unmarshal(bb, &r.RunLauncher)
	}
	if bb, err := os.ReadFile(filepath.Join(b.OutDir, "treeprog-"+c.Tag+".json")); err != nil {
		r.RunRead = err.Error()
	} else {
		var x p4TreeResult
		r.RunRead = errString(json.Unmarshal(bb, &x))
		if r.RunRead == "ok" {
			r.Run = &x
		}
	}
}

// p4TreeFacts logs one token's tallies.
func p4TreeFacts(t *testing.T, label string, r p4TreeResult) {
	t.Helper()
	var sample []string
	for _, h := range r.Hits {
		if len(sample) == 25 {
			break
		}
		kind := "file"
		if h.Dir {
			kind = "dir"
		}
		sample = append(sample, fmt.Sprintf("%s(%s,%#x)", h.Rel, kind, h.Granted))
	}
	p4Fact(t, "taskstree", "token", label, "token_user", r.TokenUser, "error", r.Error, "folders", strconv.Itoa(r.Folders),
		"files", strconv.Itoa(r.Files), "check_errors", strconv.Itoa(r.Errors), "first_check_error", r.FirstErr,
		"hits", strconv.Itoa(len(r.Hits)), "sample", strings.Join(sample, " "))
	for _, rt := range p4TreeRights {
		p4Fact(t, "taskstree", "token", label, "right", rt.name, "dirs_granted", strconv.Itoa(r.DirGrant[rt.name]),
			"files_granted", strconv.Itoa(r.FileGrant[rt.name]))
	}
}

// p4TaskXML is the part of a task's XML the taskstree facts read.
type p4TaskXML struct {
	Settings struct {
		Enabled string `xml:"Enabled"`
	} `xml:"Settings"`
	Principals struct {
		Principal []struct {
			ID        string `xml:"id,attr"`
			UserID    string `xml:"UserId"`
			GroupID   string `xml:"GroupId"`
			LogonType string `xml:"LogonType"`
			RunLevel  string `xml:"RunLevel"`
		} `xml:"Principal"`
	} `xml:"Principals"`
}

// p4ReadTaskXML reads a task file (UTF-16 with a byte-order mark, as Task
// Scheduler writes them, or UTF-8).
func p4ReadTaskXML(path string) (p4TaskXML, error) {
	var x p4TaskXML
	b, err := os.ReadFile(path)
	if err != nil {
		return x, err
	}
	switch {
	case len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe:
		u := make([]uint16, (len(b)-2)/2)
		for i := range u {
			u[i] = uint16(b[2+2*i]) | uint16(b[3+2*i])<<8
		}
		b = []byte(string(utf16.Decode(u)))
	case len(b) >= 2 && b[0] == 0xfe && b[1] == 0xff:
		u := make([]uint16, (len(b)-2)/2)
		for i := range u {
			u[i] = uint16(b[2+2*i])<<8 | uint16(b[3+2*i])
		}
		b = []byte(string(utf16.Decode(u)))
	case len(b) >= 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf:
		b = b[3:]
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	// The bytes are UTF-8 now, whatever the declaration says.
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	return x, d.Decode(&x)
}

// p4ResolveAccount resolves a task principal's UserId or GroupId (a SID
// string or an account name) to "DOMAIN\name(SID)", and says whether it is
// SYSTEM, LOCAL SERVICE, NETWORK SERVICE or a service (S-1-5-80-).
func p4ResolveAccount(s string) (string, bool) {
	var sid *windows.SID
	if strings.HasPrefix(strings.ToUpper(s), "S-1-") {
		sid, _ = windows.StringToSid(s)
	}
	if sid == nil {
		if x, _, _, err := windows.LookupSID("", s); err == nil {
			sid = x
		}
	}
	if sid == nil {
		return s + "(unresolved)", false
	}
	ss := sid.String()
	name := s
	if a, d, _, err := sid.LookupAccount(""); err == nil {
		name = a
		if d != "" {
			name = d + `\` + a
		}
	}
	sysOrSvc := ss == "S-1-5-18" || ss == "S-1-5-19" || ss == "S-1-5-20" || strings.HasPrefix(ss, "S-1-5-80-")
	return name + "(" + ss + ")", sysOrSvc
}

// p4WritableTasks logs, for every task file the run's token holds any of
// p4TreeRights on, the task's principal and whether it is enabled (read
// as the elevated test from the file; nothing is changed), and a summary.
func p4WritableTasks(t *testing.T, root string, hits []p4TreeHit) {
	t.Helper()
	n, sysSvc := 0, 0
	for _, h := range hits {
		if h.Dir {
			continue
		}
		n++
		x, err := p4ReadTaskXML(filepath.Join(root, h.Rel))
		if err != nil {
			p4Fact(t, "taskstree writable", "path", `\`+h.Rel, "rights", p4TreeRightNames(h.Granted), "principal", "not read: "+err.Error(),
				"logon_type", "", "run_level", "", "enabled", "")
			continue
		}
		var princ, logon, level []string
		anySys := false
		for _, p := range x.Principals.Principal {
			switch {
			case p.UserID != "":
				name, sys := p4ResolveAccount(p.UserID)
				princ = append(princ, "user="+name)
				anySys = anySys || sys
			case p.GroupID != "":
				name, sys := p4ResolveAccount(p.GroupID)
				princ = append(princ, "group="+name)
				anySys = anySys || sys
			default:
				princ = append(princ, "none (the registering user)")
			}
			logon = append(logon, p.LogonType)
			level = append(level, p.RunLevel)
		}
		if len(princ) == 0 {
			princ = append(princ, "no principal element")
		}
		if anySys {
			sysSvc++
		}
		enabled := x.Settings.Enabled
		if enabled == "" {
			enabled = "true (not set in the file)"
		}
		p4Fact(t, "taskstree writable", "path", `\`+h.Rel, "rights", p4TreeRightNames(h.Granted), "principal", strings.Join(princ, "; "),
			"logon_type", strings.Join(logon, "; "), "run_level", strings.Join(level, "; "), "enabled", enabled,
			"system_or_service", strconv.FormatBool(anySys))
	}
	p4Fact(t, "taskstree writable_summary", "writable_tasks", strconv.Itoa(n), "principal_system_or_service", strconv.Itoa(sysSvc))
}

// p4EnumUserService finds a running per-user service instance (its name
// carries a per-user suffix), returning its name and process id.
func p4EnumUserService(m *mgr.Mgr) (string, uint32, error) {
	const userServiceTypes = 0x40 | 0x50 | 0x60 | 0x80
	var bytesNeeded, returned, resume uint32
	var buf []byte
	for {
		var p *byte
		if len(buf) > 0 {
			p = &buf[0]
		}
		err := windows.EnumServicesStatusEx(m.Handle, 0 /* SC_ENUM_PROCESS_INFO */, userServiceTypes, windows.SERVICE_ACTIVE,
			p, uint32(len(buf)), &bytesNeeded, &returned, &resume, nil)
		if err == nil {
			break
		}
		if err != windows.ERROR_MORE_DATA || bytesNeeded <= uint32(len(buf)) {
			return "", 0, err
		}
		buf = make([]byte, bytesNeeded)
	}
	if returned == 0 {
		return "", 0, nil
	}
	services := unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), int(returned))
	for _, s := range services {
		name := windows.UTF16PtrToString(s.ServiceName)
		if s.ServiceStatusProcess.ProcessId != 0 && strings.Contains(name, "_") {
			return name, s.ServiceStatusProcess.ProcessId, nil
		}
	}
	return "", 0, nil
}

// p4ProcessServiceGroups reads pid's token user and its S-1-5-80- groups,
// reporting whether the ALL SERVICES SID is present. err is why the token
// could not be opened; groupsErr is why its groups could not be read (the
// token user may still be known).
func p4ProcessServiceGroups(pid uint32) (user string, serviceSIDs []string, allServices bool, groupsErr, err error) {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", nil, false, nil, fmt.Errorf("open: %w", err)
	}
	defer windows.CloseHandle(p)
	var tok windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &tok); err != nil {
		return "", nil, false, nil, fmt.Errorf("token: %w", err)
	}
	defer tok.Close()
	if u, uerr := tok.GetTokenUser(); uerr == nil {
		user = u.User.Sid.String()
	} else {
		user = "error: " + uerr.Error()
	}
	g, gerr := tok.GetTokenGroups()
	if gerr != nil {
		return user, nil, false, fmt.Errorf("groups: %w", gerr), nil
	}
	for _, grp := range g.AllGroups() {
		s := grp.Sid.String()
		if strings.HasPrefix(s, "S-1-5-80-") {
			serviceSIDs = append(serviceSIDs, s)
			if s == "S-1-5-80-0" {
				allServices = true
			}
		}
	}
	return user, serviceSIDs, allServices, nil, nil
}

// ===========================================================================
// Disk hygiene: throwaway profiles.
// ===========================================================================

// profileFolder returns the profile directory Windows recorded for sid
// (its ProfileImagePath), or "".
func profileFolder(sid string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sid, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("ProfileImagePath")
	if err != nil {
		return ""
	}
	// The value is a REG_EXPAND_SZ such as %SystemRoot%\ServiceProfiles\...
	if x, err := registry.ExpandString(v); err == nil {
		return x
	}
	return v
}

// p4KillByUser ends every process whose token user is sid (not only those
// under the probe's folder), so a profile is not held open, and returns
// how many it ended.
func p4KillByUser(sid string) int {
	n := 0
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if processUser(e.ProcessID) != sid {
			continue
		}
		if p, oerr := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, e.ProcessID); oerr == nil {
			_ = windows.TerminateProcess(p, 1)
			_, _ = windows.WaitForSingleObject(p, 5000)
			windows.CloseHandle(p)
			n++
		}
	}
	return n
}

// dirSizeMB is path's recursive size in whole MB (0 on any error).
func dirSizeMB(path string) int64 {
	var total int64
	_ = filepath.Walk(path, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total / (1024 * 1024)
}

// registerActivatorClass registers a throwaway local-server COM class that
// runs as the activator (no RunAs), with a broad launch/access permission,
// and whose server is cmd (a full command line). It returns the CLSID; the
// keys are removed when the test ends.
func registerActivatorClass(t *testing.T, cmd, launch string) string {
	t.Helper()
	guid := func() string {
		return "{" + strings.ToUpper(fmt.Sprintf("%s-%s-%s-%s-%s", randHex(4), randHex(2), randHex(2), randHex(2), randHex(6))) + "}"
	}
	clsid, appid := guid(), guid()
	appKey := `SOFTWARE\Classes\AppID\` + appid
	clsKey := `SOFTWARE\Classes\CLSID\` + clsid
	t.Cleanup(func() {
		for _, k := range []string{clsKey + `\LocalServer32`, clsKey, appKey} {
			if err := registry.DeleteKey(registry.LOCAL_MACHINE, k); err != nil && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
				t.Errorf("removing %s: %v", k, err)
			}
		}
	})
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, appKey, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString(launch)
	if err != nil {
		t.Fatal(err)
	}
	perm := unsafe.Slice((*byte)(unsafe.Pointer(sd)), sd.Length())
	errs := []error{k.SetBinaryValue("LaunchPermission", perm), k.SetBinaryValue("AccessPermission", perm)}
	k.Close()
	k, _, err = registry.CreateKey(registry.LOCAL_MACHINE, clsKey, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	errs = append(errs, k.SetStringValue("AppID", appid))
	k.Close()
	ls, _, err := registry.CreateKey(registry.LOCAL_MACHINE, clsKey+`\LocalServer32`, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	errs = append(errs, ls.SetStringValue("", cmd))
	ls.Close()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	return clsid
}

// p4AdminForceRemove removes path as an administrator must for an
// owner-only protected tree: enable SeTakeOwnership/SeRestore, take
// ownership of the folder and its entries, reset their DACLs to grant
// administrators, then delete. It returns the steps and the remove result.
func p4AdminForceRemove(t *testing.T, path string) string {
	t.Helper()
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return "already gone"
	}
	steps := ""
	var tok windows.Token
	if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok) == nil {
		defer tok.Close()
		steps += "takeown=" + errString(setPrivilege(tok, "SeTakeOwnershipPrivilege", true))
		steps += " restore=" + errString(setPrivilege(tok, "SeRestorePrivilege", true)) + " "
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return steps + "admins sid: " + err.Error()
	}
	grant, err := windows.SecurityDescriptorFromString("D:(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")
	if err != nil {
		return steps + "sddl: " + err.Error()
	}
	dacl, _, _ := grant.DACL()
	fix := func(p string) {
		_ = windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil)
		_ = windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	}
	_ = filepath.Walk(path, func(p string, _ os.FileInfo, err error) error {
		if err == nil {
			fix(p)
		}
		return nil
	})
	fix(path)
	return steps + "remove=" + errString(os.RemoveAll(path))
}

// mustSys returns the system directory or fails the test.
func mustSys(t *testing.T) string {
	s, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// p4Sweep enumerates every process on the machine and logs how many, and
// which images, run as sid (the end-of-run check).
func p4Sweep(t *testing.T, sub, sid string) {
	t.Helper()
	wts, _ := wtsUsers()
	th, images := toolhelpUsers()
	hit := map[uint32]bool{}
	for pid, u := range wts {
		if u == sid {
			hit[pid] = true
		}
	}
	for pid, u := range th {
		if u == sid {
			hit[pid] = true
		}
	}
	var names []string
	for pid := range hit {
		names = append(names, fmt.Sprintf("%d=%s", pid, images[pid]))
	}
	p4Fact(t, sub+" end_of_run_sweep", "runner", sid, "count", strconv.Itoa(len(hit)), "images", strings.Join(names, " "))
}
