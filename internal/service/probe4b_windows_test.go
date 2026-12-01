//go:build windows

package service

// AGENT-PLAN §6 A3.10c, second measurement round. The claim is "the job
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
//     whether the service can delete either.
//   - logonsid: three seclogon logons of the same runner and a runner-B
//     control; the logon SID in the launcher's and the program's tokens,
//     and whether it is a restricting SID; the program's default DACL; a
//     secret folder granting only logon #2 (positive control: logon #2
//     reads it; test: logon #1 and runner B try); and a process lock
//     (logon #2 locks its process/thread to its logon SID, logon #1 and a
//     logon-#2 control try to open it).
//   - tasksdesc: whether the service account may read the two Tasks
//     folders' descriptors.
//   - taskstree: an AccessCheck with a runner's token for create/write on
//     every folder and file under System32\Tasks.
//   - peruser: a running per-user service instance's token (its S-1-5-80-
//     groups and service SIDs), and whether an ordinary standard user can
//     open its process for query and for cross-process write.
//
// Facts are logged as "probe4 <subtest> key=\"value\" …"; only positive
// controls are asserted. Everything made is removed by admin cleanup even
// on failure. Runs only with VETTID_AGENT_TEST_OTHER_USER=1, elevated.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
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
	step("setnotifyflags", "/setnotifyflags", job, "1") // BG_NOTIFY_JOB_TRANSFERRED
	step("resume", "/resume", job)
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

// p4EscapeRoutes runs every escape route of variant, each process's marker
// written to the runner's folder.
func p4EscapeRoutes(dir, exe, tag, clsid, variant string, routes []string) map[string]string {
	out := map[string]string{}
	for _, route := range routes {
		marker := p4MarkerPath(dir, p4EscKind(route, variant), tag)
		switch route {
		case "wmi-vbs":
			out[route] = p4WMIViaVBS(dir, exe, marker)
		case "wmi-com":
			out[route] = p4Run(90*time.Second, exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=wmi-com", "-p4-cmd="+p4MarkerCmd(exe, marker))
		case "wmi-com-skipsec":
			out[route] = p4Run(90*time.Second, exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=wmi-com", "-p4-skipsec", "-p4-cmd="+p4MarkerCmd(exe, marker))
		case "com-activate":
			if clsid == "" {
				out[route] = "no clsid"
			} else {
				out[route] = p4Run(90*time.Second, exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=com-create", "-p4-clsid="+clsid)
			}
		case "bits":
			out[route] = p4BITS(dir, exe, tag, marker)
		case "seclogon":
			out[route] = p4SeclogonNetOnly(exe, marker)
		}
	}
	return out
}

// runP4Escape is the run's restricted program: every restricted route.
func runP4Escape() int {
	r := p4EscapeProg{User: readTokenFacts(windows.GetCurrentProcessToken()).User}
	exe, _ := os.Executable()
	dir := filepath.Dir(*p4Out)
	r.Routes = p4EscapeRoutes(dir, exe, *p4Tag, *p4CLSID, "r", p4EscRestrictedRoutes)
	if writeJSON(*p4Out, r) != nil {
		return 5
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
			out, *p4Tag, *p4CLSID), filepath.Join(dir, "escape-prog-"+*p4Tag+".log"), 4*time.Minute)
	}
	rec.Unrestricted = p4EscapeRoutes(dir, *p4Exe, *p4Tag, *p4CLSID, "u", p4EscUnrestrictedRoutes)
	_ = writeJSON(*p4Out, rec)
	return 0
}

// runP4ComCreate activates -p4-clsid out of process (CLSCTX_LOCAL_SERVER):
// the server runs as the activator and writes its own marker. The HRESULT
// is printed; the marker, not it, says whether a process escaped.
func runP4ComCreate() int {
	fmt.Println(activate(*p4CLSID))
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
	if ev, _ := windows.WaitForSingleObject(pi.Process, uint32((7 * time.Minute).Milliseconds())); ev != windows.WAIT_OBJECT_0 {
		r.LauncherExit = "did not end within 7m"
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
}

// runP4TempProg makes an owner-only protected subfolder in %windir%\Temp
// with a file inside.
func runP4TempProg() int {
	r := p4TempProg{User: readTokenFacts(windows.GetCurrentProcessToken()).User}
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		r.MkDir = "windows directory: " + err.Error()
		_ = writeJSON(*p4Out, r)
		return 0
	}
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
	_ = writeJSON(*p4Out, r)
	return 0
}

func runP4TempLauncher() int {
	var rec p4LeftLauncher
	restricted, rs, dd := restrictedForService(*p4SvcSID)
	rec.Restricted, rec.DefaultDACL = rs, dd
	if restricted != 0 {
		defer restricted.Close()
		dir := filepath.Dir(*p4Out)
		out := filepath.Join(dir, "tempprog-"+*p4Tag+".json")
		rec.Program = startChild(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=tempdir -p4-out="%s" -p4-tag=%s`, out, *p4Tag),
			filepath.Join(dir, "tempprog-"+*p4Tag+".log"), 2*time.Minute)
	}
	_ = writeJSON(*p4Out, rec)
	return 0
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
	if ev, _ := windows.WaitForSingleObject(pi.Process, uint32((3 * time.Minute).Milliseconds())); ev != windows.WAIT_OBJECT_0 {
		r.LauncherExit = "did not end within 3m"
	} else {
		var code uint32
		_ = windows.GetExitCodeProcess(pi.Process, &code)
		r.LauncherExit = fmt.Sprintf("exit %#x", code)
	}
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
	if _, err := os.Stat(file); err != nil {
		r.FileAfter = "gone"
	} else {
		r.FileAfter = "there"
	}
	r.FolderDelete = errString(os.Remove(folder))
	if _, err := os.Stat(folder); err != nil {
		r.FolderAfter = "gone"
	} else {
		r.FolderAfter = "there"
	}
	return r
}

// ===========================================================================
// 9 logonsid: the child's side.
// ===========================================================================

// p4LogonCmd is what the service asks a logonsid program to do.
type p4LogonCmd struct {
	Lock bool   `json:"lock"`
	File string `json:"file"`
	PID  uint32 `json:"pid"`
	TID  uint32 `json:"tid"`
}

// p4LogonProg is a logonsid program's token and the results of the lock
// and the opens it is asked for.
type p4LogonProg struct {
	PID              uint32 `json:"pid"`
	TID              uint32 `json:"tid"`
	User             string `json:"user"`
	LogonSID         string `json:"logon_sid"`
	InRestricting    string `json:"logon_sid_in_restricting"`
	DefaultDACL      string `json:"default_dacl"`
	DefaultHasSID    string `json:"default_has_logon_sid"`
	ProcessDACL      string `json:"process_dacl_as_created"`
	Locked           string `json:"lock_result,omitempty"`
	ProcessDACLAfter string `json:"process_dacl_after_lock,omitempty"`
	FileOpen         string `json:"file_open,omitempty"`
	FolderList       string `json:"folder_list,omitempty"`
	ProcOpen         string `json:"proc_open,omitempty"`
	ThreadOpen       string `json:"thread_open,omitempty"`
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

// inRestrictingSIDs reports whether sid is among tok's restricting SIDs.
func inRestrictingSIDs(tok windows.Token, sid string) string {
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenRestrictedSids, nil, 0, &n)
	if n == 0 {
		return "false (no restricting sids)"
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenRestrictedSids, &buf[0], n, &n); err != nil {
		return "error: " + err.Error()
	}
	g := (*windows.Tokengroups)(unsafe.Pointer(&buf[0]))
	for _, grp := range g.AllGroups() {
		if grp.Sid.String() == sid {
			return "true"
		}
	}
	return "false"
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

// p4LockToSID sets this process's and its current thread's DACL to grant
// only sid (and SYSTEM), protected, and returns the result and the
// process DACL after.
func p4LockToSID(sid string) (string, string) {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;0x1fffff;;;" + sid + ")(A;;0x1fffff;;;SY)")
	if err != nil {
		return err.Error(), ""
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err.Error(), ""
	}
	perr := windows.SetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	terr := windows.SetSecurityInfo(windows.CurrentThread(), windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	after := "?"
	if psd, e := windows.GetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION); e == nil {
		after = psd.String()
	}
	return "process=" + errString(perr) + " thread=" + errString(terr), after
}

// p4OpenFile opens path for read.
func p4OpenFile(path string) string {
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return err.Error()
	}
	windows.CloseHandle(h)
	return "ok"
}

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
	r := p4LogonProg{PID: windows.GetCurrentProcessId(), TID: windows.GetCurrentThreadId(), User: readTokenFacts(tok).User}
	r.LogonSID = logonSIDOf(tok)
	r.InRestricting = inRestrictingSIDs(tok, r.LogonSID)
	r.DefaultDACL, r.DefaultHasSID = defaultDACLString(tok, r.LogonSID)
	if psd, e := windows.GetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION); e == nil {
		r.ProcessDACL = psd.String()
	} else {
		r.ProcessDACL = e.Error()
	}
	_ = writeJSON(*p4Out, r)
	cmd := filepath.Join(filepath.Dir(*p4Exe), "logonsid-cmd-"+*p4Label+".txt")
	locked, opened := false, false
	for end := time.Now().Add(4 * time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
		bb, err := os.ReadFile(cmd)
		if err != nil {
			continue
		}
		var c p4LogonCmd
		if json.Unmarshal(bb, &c) != nil {
			continue
		}
		if c.Lock && !locked {
			locked = true
			r.Locked, r.ProcessDACLAfter = p4LockToSID(r.LogonSID)
			_ = writeJSON(*p4Out, r)
		}
		if c.File != "" && !opened {
			opened = true
			r.FileOpen = p4OpenFile(c.File)
			r.FolderList = p4ListDir(filepath.Dir(c.File))
			r.ProcOpen = p4OpenAs(windows.PROCESS_VM_READ|windows.PROCESS_VM_WRITE|windows.PROCESS_DUP_HANDLE|windows.PROCESS_QUERY_INFORMATION, c.PID)
			r.ThreadOpen = p4OpenThreadAs(windows.THREAD_SET_CONTEXT|windows.THREAD_SUSPEND_RESUME, c.TID)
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
	Restricted string                `json:"restricted_token"`
	LogonSID   string                `json:"launcher_logon_sid"`
	Programs   map[string]childStart `json:"programs"`
	UnrestOpen string                `json:"unrestricted_file_open,omitempty"`
	UnrestList string                `json:"unrestricted_folder_list,omitempty"`
}

// runP4LogonLauncher starts the restricted program(s) that stay alive for
// the open tests. Label 2 starts two programs from the one logon (so they
// share logon SID #2), for a positive control. Label 1 also tries the
// open with its own unrestricted token.
func runP4LogonLauncher() int {
	rec := p4LogonLauncherRec{Programs: map[string]childStart{}, LogonSID: logonSIDOf(windows.GetCurrentProcessToken())}
	restricted, rs, _ := restrictedForService(*p4SvcSID)
	rec.Restricted = rs
	labels := []string{*p4Label}
	if *p4Label == "2" {
		labels = []string{"2", "2b"}
	}
	if restricted != 0 {
		defer restricted.Close()
		for _, lb := range labels {
			out := filepath.Join(filepath.Dir(*p4Out), "logonsid-prog-"+lb+".json")
			pi, err := startSuspended(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=logonsid-prog -p4-out="%s" -p4-exe="%s" -p4-label=%s`, out, *p4Exe, lb), "")
			if err != nil {
				rec.Programs[lb] = childStart{Start: err.Error(), Errno: errnoOf(err)}
				continue
			}
			rec.Programs[lb] = childStart{Start: "ok", PID: pi.ProcessId}
			_, _ = windows.ResumeThread(pi.Thread)
			windows.CloseHandle(pi.Thread)
			windows.CloseHandle(pi.Process)
		}
	}
	_ = writeJSON(*p4Out, rec)
	if *p4Label == "1" {
		cmd := filepath.Join(filepath.Dir(*p4Exe), "logonsid-cmd-1.txt")
		for end := time.Now().Add(4 * time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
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
	time.Sleep(5 * time.Minute)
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
	FolderMake string                        `json:"secret_folder_make"`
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
		for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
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
		for end := time.Now().Add(90 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			if bb, err := os.ReadFile(path); err == nil {
				var x p4LogonProg
				if json.Unmarshal(bb, &x) == nil && x.LogonSID != "" && (!needOpen || x.FileOpen != "") {
					r.Progs[label] = x
					return
				}
			}
		}
	}
	readProg(ra, "1", false)
	readProg(ra, "2", false)
	readProg(ra, "2b", false)
	readProg(ra, "3", false)
	readProg(rb, "b", false)
	writeCmd := func(label string, cmd p4LogonCmd) {
		bb, _ := json.Marshal(cmd)
		_ = os.WriteFile(filepath.Join(filepath.Dir(c.Exe), "logonsid-cmd-"+label+".txt"), bb, 0o600)
	}
	// Program 2 locks itself; wait for the ack before the others open it.
	writeCmd("2", p4LogonCmd{Lock: true})
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if bb, err := os.ReadFile(filepath.Join(ra.OutDir, "logonsid-prog-2.json")); err == nil {
			var x p4LogonProg
			if json.Unmarshal(bb, &x) == nil && x.Locked != "" {
				r.Progs["2"] = x
				r.LockAck = x.Locked
				break
			}
		}
	}
	prog2 := r.Progs["2"]
	folder := filepath.Join(filepath.Dir(c.Exe), "logonsid-secret-"+c.Tag)
	file := filepath.Join(folder, "secret.txt")
	if prog2.LogonSID == "" || strings.Contains(prog2.LogonSID, " ") {
		r.FolderMake = "no logon sid for run 2"
	} else if err := os.Mkdir(folder, 0o700); err != nil {
		r.FolderMake = "mkdir: " + err.Error()
	} else {
		sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + prog2.LogonSID + ")"
		if sd, e := windows.SecurityDescriptorFromString(sddl); e != nil {
			r.FolderMake = e.Error()
		} else if dacl, _, e2 := sd.DACL(); e2 != nil {
			r.FolderMake = e2.Error()
		} else {
			r.FolderMake = errString(windows.SetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
		}
		_ = os.WriteFile(file, []byte("probe4 logon secret\n"), 0o600)
		r.FolderSDDL = p4SDDL(folder)
	}
	open := p4LogonCmd{File: file, PID: prog2.PID, TID: prog2.TID}
	for _, lb := range []string{"1", "2", "2b", "3", "b"} {
		writeCmd(lb, open)
	}
	readProg(ra, "1", true)
	readProg(ra, "2", true)
	readProg(ra, "2b", true)
	readProg(ra, "3", true)
	readProg(rb, "b", true)
	if bb, err := os.ReadFile(filepath.Join(ra.OutDir, "logonsid-launcher-1.json")); err == nil {
		var x p4LogonLauncherRec
		if json.Unmarshal(bb, &x) == nil {
			r.Launchers["1"] = x
		}
	}
	for _, lb := range []string{"1", "2", "2b", "3", "b"} {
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
}

func runP4TasksDescSvc(_ probe4Config) *p4TasksDescResult {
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

// p4TasksTree walks System32\Tasks and, for each folder and file,
// AccessChecks tok (the runner's impersonation token) for the rights that
// would let a runner plant or change a task; it logs any entry it can
// create in or write, capped.
func p4TasksTree(t *testing.T, tok windows.Token) {
	t.Helper()
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(sys, "Tasks")
	const fileAddFile, fileAddSubdir, fileWriteData, writeDAC = 0x2, 0x4, 0x2, 0x40000
	folders, files, canFolders, canFiles, walkErrs := 0, 0, 0, 0, 0
	var sample []string
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			walkErrs++
			return nil
		}
		sd, gerr := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if gerr != nil {
			walkErrs++
			return nil
		}
		var desired uint32
		if info.IsDir() {
			folders++
			desired = fileAddFile | fileAddSubdir
		} else {
			files++
			desired = fileWriteData | writeDAC
		}
		granted, status, aerr := p4AccessCheck(sd, tok, desired)
		if aerr != nil {
			walkErrs++
			return nil
		}
		if status {
			if info.IsDir() {
				canFolders++
			} else {
				canFiles++
			}
			if len(sample) < 25 {
				rel, _ := filepath.Rel(root, path)
				kind := "file"
				if info.IsDir() {
					kind = "dir"
				}
				sample = append(sample, fmt.Sprintf("%s(%s,%#x)", rel, kind, granted))
			}
		}
		return nil
	})
	p4Fact(t, "taskstree", "root", root, "folders", strconv.Itoa(folders), "files", strconv.Itoa(files),
		"walk_errors", strconv.Itoa(walkErrs), "runner_can_create_in_folders", strconv.Itoa(canFolders),
		"runner_can_write_files", strconv.Itoa(canFiles), "sample", strings.Join(sample, " "))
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
// reporting whether the ALL SERVICES SID is present.
func p4ProcessServiceGroups(pid uint32) (user string, serviceSIDs []string, allServices bool, err error) {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", nil, false, fmt.Errorf("open: %w", err)
	}
	defer windows.CloseHandle(p)
	var tok windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &tok); err != nil {
		return "", nil, false, fmt.Errorf("token: %w", err)
	}
	defer tok.Close()
	if u, err := tok.GetTokenUser(); err == nil {
		user = u.User.Sid.String()
	}
	g, err := tok.GetTokenGroups()
	if err != nil {
		return user, nil, false, fmt.Errorf("groups: %w", err)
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
	return user, serviceSIDs, allServices, nil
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
	return v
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
	p4Fact(t, sub, "end_of_run_sweep", "runner", sid, "count", strconv.Itoa(len(hit)), "images", strings.Join(names, " "))
}
