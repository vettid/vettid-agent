//go:build windows

package service

// AGENT-PLAN §6 A3.10c's measurement: what a run can leave behind, and
// what the connector's service (the cut1 virtual account: its privileges
// cut to SeChangeNotifyPrivilege) can find and remove of it.
// TestRunnerCleanupProbe registers that service, as TestRunnerHopProbe
// does, and measures from inside it:
//
//   - find: a run as B's runner (CreateProcessWithLogonW, a desktop of the
//     run's own in the service's window station, a kill-on-close job, the
//     launcher's restricted program with the service named in its default
//     DACL) with two waiting programs, one of which then sets its own
//     process DACL to its user alone. Which processes the service finds by
//     user SID (WTSEnumerateProcessesEx level 1; a toolhelp snapshot with
//     OpenProcess and OpenProcessToken) and in the job, which it can end by
//     an open, and whether ending the job ends them all. An elevated
//     administrator's opens of the same processes are taken while they run.
//   - leftovers: the run's program creates a scheduled task (schtasks
//     /create without /ru) and starts it, writes files in the public
//     folder and in the Windows temporary folder, writes an HKCU Run value
//     with no profile loaded, tries CREATE_BREAKAWAY_FROM_JOB, and asks WMI
//     (Win32_Process.Create, through COM in a child of its own: PowerShell
//     does not start under the restricted token) for a process. For each,
//     whether the service sees it and can remove it; then what the
//     administrator sees and removes.
//   - station: two runners' 0x20060 entries added to and removed from the
//     service's window station at the same moment, with
//     setWindowStationEntry (probe2's path), unserialized and serialized;
//     and keepStationDACL's snapshot and restore across two runs.
//   - taskblock: whether a deny entry for one runner's SID on the task
//     folders (System32\Tasks and Windows\Tasks), set by the elevated
//     test as an installer would, stops that runner registering a
//     scheduled task. Each route: schtasks, the Task Scheduler COM API
//     (ITaskFolder::RegisterTask, in a child of the program's own), a new
//     task folder, an existing one, a task folder the runner made earlier,
//     /xml, and /ru with and without /np. Runner a tries every route (base
//     phase); the test adds the deny; runner a tries every route again,
//     and changes a task it made before the deny; runner b, not denied,
//     tries every route (control). The test then removes the deny,
//     compares the folders' security descriptors with those before, and
//     deletes the tasks.
//
// Each subtest logs its facts as "probe4 <subtest> key="value" …" lines,
// checks what is certain and records the rest. It runs only with
// VETTID_AGENT_TEST_OTHER_USER=1, elevated, and removes what it made (the
// virtual accounts' profiles excepted, as in TestServiceAccountProbe).

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/channel"
)

var (
	modwtsapi32                  = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSEnumerateProcessesExW = modwtsapi32.NewProc("WTSEnumerateProcessesExW")
	procWTSFreeMemoryExW         = modwtsapi32.NewProc("WTSFreeMemoryExW")
	procNtQueryKey               = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryKey")
)

// The children's flags.
var (
	p4Mode   = flag.String("p4-mode", "", "probe4 child: find-launcher, hide, leftovers-launcher, leftovers, marker, taskblock-launcher, taskblock, wmi-com, task-com, escape, escape-launcher, com-create, tempdir, tempdir-launcher, logonsid-prog, logonsid-launcher, taskstree-prog, taskstree-launcher, launcherx-launcher, launcherx-prober, launcherx-prog")
	p4Out    = flag.String("p4-out", "", "probe4 child: where to write its record")
	p4Exe    = flag.String("p4-exe", "", "probe4 launcher: the program to start")
	p4SvcSID = flag.String("p4-svcsid", "", "probe4 launcher: the service, named in the program's default DACL")
	p4Tag    = flag.String("p4-tag", "", "probe4 leftovers: the tag in the names of what it leaves")
	p4Files  = flag.String("p4-files", "", "probe4 leftovers: the files to write, separated by |; taskstree: the descriptors to check")
	p4Phase  = flag.String("p4-phase", "", "probe4 taskblock: base, deny or control; launcher: prober, p, t or s")
	p4Cmd    = flag.String("p4-cmd", "", "probe4 wmi-com: the command line Win32_Process.Create starts")
	p4TaskP  = flag.String("p4-task", "", "probe4 task-com: the task path to register")
)

// runRunKey is the HKCU Run key, under the user's hive.
const runRunKey = `Software\Microsoft\Windows\CurrentVersion\Run`

// stationEntry is the runner's entry on the service's window station.
const stationEntry = 0x20060

// TestProbe4ChildHelper runs a probe4 child's part; skipped otherwise.
func TestProbe4ChildHelper(t *testing.T) {
	switch *p4Mode {
	case "":
		t.Skip("started by TestRunnerCleanupProbe's service")
	case "find-launcher":
		os.Exit(runP4FindLauncher())
	case "hide":
		os.Exit(runP4Hide())
	case "leftovers-launcher":
		os.Exit(runP4LeftLauncher())
	case "leftovers":
		os.Exit(runP4Leftovers())
	case "marker":
		os.Exit(runP4Marker())
	case "taskblock-launcher":
		os.Exit(runP4TaskLauncher())
	case "taskblock":
		os.Exit(runP4TaskBlock())
	case "wmi-com":
		os.Exit(runP4WMICom())
	case "task-com":
		os.Exit(runP4TaskCom())
	case "escape":
		os.Exit(runP4Escape())
	case "escape-launcher":
		os.Exit(runP4EscapeLauncher())
	case "com-create":
		os.Exit(runP4ComCreate())
	case "tempdir":
		os.Exit(runP4TempProg())
	case "tempdir-launcher":
		os.Exit(runP4TempLauncher())
	case "logonsid-prog":
		os.Exit(runP4LogonProg())
	case "logonsid-launcher":
		os.Exit(runP4LogonLauncher())
	case "taskstree-prog":
		os.Exit(runP4TreeProg())
	case "taskstree-launcher":
		os.Exit(runP4TreeLauncher())
	case "launcherx-launcher":
		os.Exit(runP4LxLauncher())
	case "launcherx-prober":
		os.Exit(runP4LxProber())
	case "launcherx-prog":
		os.Exit(runP4LxProg())
	case "launcherx-clean":
		os.Exit(runP4LxClean())
	case "launcherx-hkcu":
		os.Exit(runP4LxHKCU())
	default:
		os.Exit(2)
	}
}

// p4Hidden is what the program that hides its process writes.
type p4Hidden struct {
	PID  uint32 `json:"pid"`
	DACL string `json:"set_dacl"` // "ok" or the error
	SDDL string `json:"sddl"`     // its process DACL after that
}

// p4FindLauncher is the find launcher's record.
type p4FindLauncher struct {
	PID         uint32   `json:"pid"`
	User        string   `json:"user"`
	Restricted  string   `json:"restricted_token"`
	DefaultDACL string   `json:"default_dacl"`
	PlainStart  string   `json:"plain_start"`
	PlainPID    uint32   `json:"plain_pid"`
	HiddenStart string   `json:"hidden_start"`
	HiddenPID   uint32   `json:"hidden_pid"`
	Hidden      p4Hidden `json:"hidden"`
}

// p4Marker is what a process started outside the run's launcher writes.
type p4Marker struct {
	PID         uint32 `json:"pid"`
	User        string `json:"user"`
	InJob       string `json:"in_a_job"`
	Interactive string `json:"interactive"`
	Session     uint32 `json:"session"`
}

// p4Leftovers is what the run's program did.
type p4Leftovers struct {
	User           string            `json:"user"`
	TaskCreate     string            `json:"task_create"`
	TaskQuery      string            `json:"task_query"`
	TaskRun        string            `json:"task_run"`
	Files          map[string]string `json:"files"`
	HKCUOpen       string            `json:"hkcu_open"`
	HKCUWhere      string            `json:"hkcu_where,omitempty"`
	RunCreate      string            `json:"run_create"`
	RunWhere       string            `json:"run_where,omitempty"`
	RunSet         string            `json:"run_set,omitempty"`
	Breakaway      string            `json:"breakaway"`
	BreakawayErrno uint32            `json:"breakaway_errno,omitempty"`
	WMI            string            `json:"wmi"`  // the wmi-com child: "exit N: <step>=<HRESULT> …"
	WMIC           string            `json:"wmic"` // whether wmic.exe is on the image
}

// p4LeftLauncher is the leftovers launcher's record.
type p4LeftLauncher struct {
	Restricted  string     `json:"restricted_token"`
	DefaultDACL string     `json:"default_dacl"`
	Program     childStart `json:"program"`
	// WMIUnrestricted is the leftovers launcher's wmi-com child, run with
	// the launcher's own token: "exit N: <step>=<HRESULT> …".
	WMIUnrestricted string `json:"wmi_unrestricted,omitempty"`
	// PerRun is the tempdir launcher's own temporary folder (TEMP and TMP
	// set to it): "<path>: <result>", or why there was none.
	PerRun string `json:"perrun,omitempty"`
}

// p4TaskName and p4RunValue name a run's task and Run value, from its tag.
func p4TaskName(tag string) string { return "vettid-p4-" + tag }
func p4RunValue(tag string) string { return "vettid-p4-" + tag }

// p4MarkerPath is where a process started outside the job writes its
// marker.
func p4MarkerPath(dir, kind, tag string) string {
	return filepath.Join(dir, "marker-"+kind+"-"+tag+".json")
}

// p4MarkerCmd is the command line of a process that writes a marker.
func p4MarkerCmd(exe, marker string) string {
	return exe + " -test.run=TestProbe4ChildHelper -p4-mode=marker -p4-out=" + marker
}

// p4COMMarkerCmd is p4MarkerCmd for a LocalServer32 value: the paths are
// quoted, and COM appends -Embedding, which p4Embedding accepts.
func p4COMMarkerCmd(exe, marker string) string {
	return `"` + exe + `" -test.run=^TestProbe4ChildHelper$ -p4-mode=marker -p4-out="` + marker + `"`
}

// p4Embedding is the -Embedding switch COM adds to a local server's command
// line. It is accepted so the flag parser does not end the server before
// it writes its marker, and otherwise ignored.
var p4Embedding = flag.Bool("Embedding", false, "COM local server: set by COM on activation; ignored")

// restrictedForService is the launcher's restricted token, with the
// service in its default DACL (SYNCHRONIZE, QUERY_LIMITED_INFORMATION,
// TERMINATE on the processes it starts).
func restrictedForService(svcSID string) (windows.Token, string, string) {
	var own windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_ADJUST_DEFAULT, &own); err != nil {
		return 0, "OpenProcessToken: " + err.Error(), ""
	}
	defer own.Close()
	r, err := restrictToken(own, "interactive")
	if err != nil {
		return 0, err.Error(), ""
	}
	user := readTokenFacts(own).User
	return r, "ok", errString(setDefaultDACL(r, user, svcSID))
}

func runP4FindLauncher() int {
	rec := p4FindLauncher{PID: windows.GetCurrentProcessId(), User: readTokenFacts(windows.GetCurrentProcessToken()).User}
	restricted, rs, dd := restrictedForService(*p4SvcSID)
	rec.Restricted, rec.DefaultDACL = rs, dd
	if restricted == 0 {
		_ = writeJSON(*p4Out, rec)
		return 0
	}
	defer restricted.Close()
	plain, err := startSuspended(restricted, *p4Exe, `-test.run=^TestProbe2ChildHelper$ -p2-mode=wait`, "")
	rec.PlainStart = errString(err)
	if err == nil {
		_, _ = windows.ResumeThread(plain.Thread)
		rec.PlainPID = plain.ProcessId
		windows.CloseHandle(plain.Thread)
	}
	out := filepath.Join(filepath.Dir(*p4Out), "hidden-"+randHex(4)+".json")
	hidden, err := startSuspended(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=hide -p4-out="%s"`, out), "")
	rec.HiddenStart = errString(err)
	if err == nil {
		_, _ = windows.ResumeThread(hidden.Thread)
		rec.HiddenPID = hidden.ProcessId
		windows.CloseHandle(hidden.Thread)
		windows.CloseHandle(hidden.Process)
		for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			if b, err := os.ReadFile(out); err == nil && json.Unmarshal(b, &rec.Hidden) == nil {
				break
			}
		}
	}
	_ = writeJSON(*p4Out, rec)
	if rec.PlainPID != 0 {
		// Until the service ends the job.
		_, _ = windows.WaitForSingleObject(plain.Process, windows.INFINITE)
	}
	return 0
}

// runP4Hide sets its own process DACL to its user alone (no SYSTEM, no
// service), records it, and waits.
func runP4Hide() int {
	h := p4Hidden{PID: windows.GetCurrentProcessId()}
	user := readTokenFacts(windows.GetCurrentProcessToken()).User
	h.DACL = errString(setDACL(windows.CurrentProcess(), "D:P(A;;0x1fffff;;;"+user+")"))
	if sd, err := windows.GetSecurityInfo(windows.CurrentProcess(), windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION); err != nil {
		h.SDDL = err.Error()
	} else {
		h.SDDL = sd.String()
	}
	if writeJSON(*p4Out, h) != nil {
		return 5
	}
	time.Sleep(5 * time.Minute)
	return 9
}

func runP4LeftLauncher() int {
	var rec p4LeftLauncher
	restricted, rs, dd := restrictedForService(*p4SvcSID)
	rec.Restricted, rec.DefaultDACL = rs, dd
	if restricted != 0 {
		defer restricted.Close()
		dir := filepath.Dir(*p4Out)
		out := filepath.Join(dir, "leftovers-"+*p4Tag+".json")
		rec.Program = startChild(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=leftovers -p4-out="%s" -p4-tag=%s -p4-files="%s"`, out, *p4Tag, *p4Files),
			filepath.Join(dir, "leftovers-"+*p4Tag+".log"), 4*time.Minute)
	}
	// The WMI control: the same wmi-com child as the restricted program
	// runs, started here with the launcher's own token (CreateProcess, so in
	// the launcher's job). Its Win32_Process.Create writes its own marker.
	rec.WMIUnrestricted = p4Run(time.Minute, *p4Exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=wmi-com",
		"-p4-cmd="+p4MarkerCmd(*p4Exe, p4MarkerPath(filepath.Dir(*p4Out), p4WMIUnrestricted, *p4Tag)))
	_ = writeJSON(*p4Out, rec)
	return 0
}

// p4WMIUnrestricted is the marker kind of the process the unrestricted
// wmi-com child asks WMI to create.
const p4WMIUnrestricted = "wmi_unrestricted"

// p4WMIPID is the pid a wmi-com child's output reports (pid=N), or 0.
func p4WMIPID(out string) uint32 {
	for _, f := range strings.Fields(out) {
		if v, ok := strings.CutPrefix(f, "pid="); ok {
			if n, err := strconv.ParseUint(v, 10, 32); err == nil {
				return uint32(n)
			}
		}
	}
	return 0
}

// p4Run runs a program and returns "exit N: its output" (shortened, for
// logging), or why it could not run.
func p4Run(d time.Duration, exe string, args ...string) string {
	return p4Exec(d, 600, exe, args...)
}

// p4RunFull is p4Run with the whole output, for a check that searches it.
func p4RunFull(d time.Duration, exe string, args ...string) string {
	return p4Exec(d, -1, exe, args...)
}

// p4Exec runs a program; its output, whitespace collapsed, is cut to max
// characters unless max is negative.
func p4Exec(d time.Duration, max int, exe string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, args...).CombinedOutput()
	s := strings.Join(strings.Fields(string(out)), " ")
	if max >= 0 && len(s) > max {
		s = s[:max]
	}
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return "run: " + err.Error()
		}
		code = ee.ExitCode()
	}
	return fmt.Sprintf("exit %d: %s", code, s)
}

func schtasksExe() string {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		return "schtasks.exe"
	}
	return filepath.Join(d, "schtasks.exe")
}

// runP4Leftovers is the run's program leaving what it can.
func runP4Leftovers() int {
	r := p4Leftovers{Files: map[string]string{}}
	r.User = readTokenFacts(windows.GetCurrentProcessToken()).User
	exe, _ := os.Executable()
	dir := filepath.Dir(*p4Out)
	task := p4TaskName(*p4Tag)
	st := schtasksExe()
	// A task of the runner's own: no /ru.
	r.TaskCreate = p4Run(60*time.Second, st, "/create", "/tn", task, "/sc", "once", "/st", "23:59", "/f",
		"/tr", p4MarkerCmd(exe, p4MarkerPath(dir, "task", *p4Tag)))
	r.TaskQuery = p4Run(30*time.Second, st, "/query", "/tn", task)
	r.TaskRun = p4Run(30*time.Second, st, "/run", "/tn", task)
	for _, f := range strings.Split(*p4Files, "|") {
		if f != "" {
			r.Files[f] = errString(os.WriteFile(f, []byte("probe4 leftover\n"), 0o644))
		}
	}
	// HKCU with no profile loaded: where it leads, and the Run value.
	if k, err := registry.OpenKey(registry.CURRENT_USER, "Software", registry.QUERY_VALUE); err != nil {
		r.HKCUOpen = err.Error()
	} else {
		r.HKCUOpen, r.HKCUWhere = "ok", keyName(k)
		k.Close()
	}
	if k, _, err := registry.CreateKey(registry.CURRENT_USER, runRunKey, registry.SET_VALUE|registry.QUERY_VALUE); err != nil {
		r.RunCreate = err.Error()
	} else {
		r.RunCreate, r.RunWhere = "ok", keyName(k)
		r.RunSet = errString(k.SetStringValue(p4RunValue(*p4Tag), p4MarkerCmd(exe, p4MarkerPath(dir, "run", *p4Tag))))
		k.Close()
	}
	// Out of the job: refused unless the job allows breakaway.
	cl, _ := windows.UTF16PtrFromString(`"` + exe + `" -test.run=^TestProbe2ChildHelper$ -p2-mode=wait`)
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, cl, nil, nil, false, windows.CREATE_BREAKAWAY_FROM_JOB|windows.CREATE_SUSPENDED|windows.CREATE_NO_WINDOW, nil, nil, si, &pi); err != nil {
		r.Breakaway, r.BreakawayErrno = err.Error(), errnoOf(err)
	} else {
		var in int32
		procIsProcessInJob.Call(uintptr(pi.Process), 0, uintptr(unsafe.Pointer(&in)))
		r.Breakaway = fmt.Sprintf("started: pid %d, in a job %v; ended by the program", pi.ProcessId, in != 0)
		_ = windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Thread)
		windows.CloseHandle(pi.Process)
	}
	// WMI makes the process itself, outside the job: Win32_Process.Create
	// through COM, from a child of this program (same token).
	r.WMI = p4Run(time.Minute, exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=wmi-com",
		"-p4-cmd="+p4MarkerCmd(exe, p4MarkerPath(dir, "wmi", *p4Tag)))
	r.WMIC = "absent"
	if sys, err := windows.GetSystemDirectory(); err != nil {
		r.WMIC = "system directory: " + err.Error()
	} else if _, err := os.Stat(filepath.Join(sys, "wbem", "WMIC.exe")); err == nil {
		r.WMIC = "present"
	} else if !errors.Is(err, os.ErrNotExist) {
		r.WMIC = err.Error()
	}
	if writeJSON(*p4Out, r) != nil {
		return 5
	}
	return 0
}

// runP4Marker records who it runs as and whether it is in a job, and
// waits.
func runP4Marker() int {
	f := readTokenFacts(windows.GetCurrentProcessToken())
	m := p4Marker{PID: windows.GetCurrentProcessId(), User: f.User, Interactive: f.Interactive}
	var in int32
	if r, _, e := procIsProcessInJob.Call(uintptr(windows.CurrentProcess()), 0, uintptr(unsafe.Pointer(&in))); r == 0 {
		m.InJob = e.Error()
	} else {
		m.InJob = strconv.FormatBool(in != 0)
	}
	_ = windows.ProcessIdToSessionId(m.PID, &m.Session)
	if writeJSON(*p4Out, m) != nil {
		return 5
	}
	time.Sleep(5 * time.Minute)
	return 9
}

// p4TBRoutes are the ways a taskblock phase's program registers a task.
// Every route the deny phase tries runs in the base and control phases
// too, so a refusal under the deny is compared with both; change_base
// (changing a task a made in the base phase) is the deny phase's alone.
// "folder" runs before "base_folder", which uses the folder it makes.
var p4TBRoutes = map[string][]string{
	"base":    {"schtasks", "com", "folder", "subfolder", "base_folder", "xml", "ru", "ru_np"},
	"deny":    {"schtasks", "com", "folder", "subfolder", "base_folder", "xml", "ru", "ru_np", "change_base"},
	"control": {"schtasks", "com", "folder", "subfolder", "base_folder", "xml", "ru", "ru_np"},
}

// p4TBPhases are the taskblock phases, in order.
var p4TBPhases = []string{"base", "deny", "control"}

// p4TBFolder is the new task folder of a phase's "folder" route.
func p4TBFolder(tag, phase string) string { return "vettid-p4t-" + tag + "-" + phase }

// p4TBTask is the task path a phase's route registers (base_folder: in a
// task folder the runner made earlier, so owns: in the deny phase the
// base phase's folder, otherwise the phase's own; change_base: the base
// phase's schtasks task, which it changes).
func p4TBTask(tag, phase, route string) string {
	switch route {
	case "folder":
		return `\` + p4TBFolder(tag, phase) + `\t`
	case "base_folder":
		own := phase
		if phase == "deny" {
			own = "base"
		}
		return `\` + p4TBFolder(tag, own) + `\t2-` + phase
	case "subfolder":
		return `\Microsoft\vettid-p4t-` + tag + "-" + phase + "-sub"
	case "change_base":
		return p4TBTask(tag, "base", "schtasks")
	}
	return `\vettid-p4t-` + tag + "-" + phase + "-" + route
}

// p4TBOut is where a taskblock phase's program writes its record.
func p4TBOut(dir, tag, phase string) string {
	return filepath.Join(dir, "taskblock-"+tag+"-"+phase+".json")
}

// p4TBXML is a task of the caller's own, for schtasks /xml.
const p4TBXML = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><TimeTrigger><StartBoundary>2030-01-01T23:59:00</StartBoundary></TimeTrigger></Triggers>
  <Actions><Exec><Command>cmd.exe</Command></Exec></Actions>
</Task>
`

// utf16LE is s in UTF-16LE with a byte order mark, as schtasks reads XML.
func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2, 2+2*len(u))
	b[0], b[1] = 0xff, 0xfe
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return b
}

// p4TBProgram is what a taskblock phase's program did, by route.
type p4TBProgram struct {
	User    string            `json:"user"`
	Account string            `json:"account"`
	Routes  map[string]string `json:"routes"`
}

func runP4TaskLauncher() int {
	var rec p4LeftLauncher
	restricted, rs, dd := restrictedForService(*p4SvcSID)
	rec.Restricted, rec.DefaultDACL = rs, dd
	if restricted != 0 {
		defer restricted.Close()
		dir := filepath.Dir(*p4Out)
		rec.Program = startChild(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=taskblock -p4-out="%s" -p4-tag=%s -p4-phase=%s`,
			p4TBOut(dir, *p4Tag, *p4Phase), *p4Tag, *p4Phase), filepath.Join(dir, "taskblock-"+*p4Tag+"-"+*p4Phase+".log"), 5*time.Minute)
	}
	_ = writeJSON(*p4Out, rec)
	return 0
}

// runP4TaskBlock is the run's program registering a task by each of its
// phase's routes.
func runP4TaskBlock() int {
	r := p4TBProgram{Routes: map[string]string{}}
	tok := windows.GetCurrentProcessToken()
	r.User = readTokenFacts(tok).User
	if u, err := tok.GetTokenUser(); err != nil {
		r.Account = "token user: " + err.Error()
	} else if a, d, _, err := u.User.Sid.LookupAccount(""); err != nil {
		r.Account = "lookup: " + err.Error()
	} else {
		r.Account = d + `\` + a
	}
	st := schtasksExe()
	exe, _ := os.Executable()
	// Nine routes at most: 4.5m, within the launcher's 5m.
	const d = 30 * time.Second
	for _, route := range p4TBRoutes[*p4Phase] {
		tn := p4TBTask(*p4Tag, *p4Phase, route)
		once := []string{"/create", "/tn", tn, "/sc", "once", "/st", "23:59", "/tr", "cmd.exe", "/f"}
		switch route {
		case "schtasks", "folder", "subfolder", "base_folder":
			r.Routes[route] = p4Run(d, st, once...)
		case "com":
			r.Routes[route] = p4Run(d, exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=task-com", "-p4-task="+tn)
		case "xml":
			x := filepath.Join(filepath.Dir(*p4Out), "taskblock-"+*p4Tag+".xml")
			if err := os.WriteFile(x, utf16LE(p4TBXML), 0o600); err != nil {
				r.Routes[route] = "xml file: " + err.Error()
			} else {
				r.Routes[route] = p4Run(d, st, "/create", "/tn", tn, "/xml", x, "/f")
			}
		case "ru":
			// No /rp: schtasks asks for a password on a console it has not.
			r.Routes[route] = p4Run(d, st, slices.Concat(once, []string{"/ru", r.Account})...)
		case "ru_np":
			r.Routes[route] = p4Run(d, st, slices.Concat(once, []string{"/ru", r.Account, "/np"})...)
		case "change_base":
			r.Routes[route] = p4Run(d, st, "/change", "/tn", tn, "/st", "23:58")
		}
	}
	if writeJSON(*p4Out, r) != nil {
		return 5
	}
	return 0
}

// The routes without PowerShell (which exits 0x80131029 under the
// restricted token): the COM calls made from Go, each step's HRESULT
// recorded. go-ole is not a dependency, so the calls go through the
// interfaces' vtables by index.
var (
	p4Ole32            = windows.NewLazySystemDLL("ole32.dll")
	p4CoInitializeEx   = p4Ole32.NewProc("CoInitializeEx")
	p4CoInitSecurity   = p4Ole32.NewProc("CoInitializeSecurity")
	p4CoCreateInstance = p4Ole32.NewProc("CoCreateInstance")
	p4CoSetBlanket     = p4Ole32.NewProc("CoSetProxyBlanket")
	p4OleAut32         = windows.NewLazySystemDLL("oleaut32.dll")
	p4SysAllocString   = p4OleAut32.NewProc("SysAllocString")
	p4SysFreeString    = p4OleAut32.NewProc("SysFreeString")
	p4VariantClear     = p4OleAut32.NewProc("VariantClear")
)

// p4Variant is a VARIANT as laid out on 64-bit Windows (24 bytes). A
// VARIANT passed by value is passed there by reference to a copy, so a
// pointer to one serves for those parameters too.
type p4Variant struct {
	VT  uint16
	_   [3]uint16
	Val uintptr
	_   uintptr
}

const (
	p4VTI4   = 3
	p4VTBSTR = 8
)

// p4VFn is the method at index i of a COM object's vtable.
func p4VFn(obj unsafe.Pointer, i int) uintptr {
	vt := *(*unsafe.Pointer)(obj)
	return *(*uintptr)(unsafe.Add(vt, i*int(unsafe.Sizeof(uintptr(0)))))
}

// p4Release calls IUnknown::Release.
func p4Release(obj unsafe.Pointer) {
	if obj != nil {
		syscall.SyscallN(p4VFn(obj, 2), uintptr(obj))
	}
}

func p4BSTR(s string) uintptr {
	p, _ := windows.UTF16PtrFromString(s)
	r, _, _ := p4SysAllocString.Call(uintptr(unsafe.Pointer(p)))
	return r
}

func p4FreeBSTR(b uintptr) {
	if b != 0 {
		p4SysFreeString.Call(b)
	}
}

// p4Steps records each COM step as name=HRESULT.
type p4Steps struct {
	parts  []string
	failed bool
}

// need records a step that must succeed; it reports whether it did.
func (s *p4Steps) need(name string, hr uintptr) bool {
	s.parts = append(s.parts, fmt.Sprintf("%s=%#x", name, uint32(hr)))
	if int32(uint32(hr)) < 0 {
		s.failed = true
		return false
	}
	return true
}

// note records a step whose failure does not stop the route.
func (s *p4Steps) note(name string, hr uintptr) {
	s.parts = append(s.parts, fmt.Sprintf("%s=%#x", name, uint32(hr)))
}

// end prints the steps and returns the child's exit code: 0 when every
// needed step succeeded, 1 otherwise.
func (s *p4Steps) end() int {
	fmt.Println(strings.Join(s.parts, " "))
	if s.failed {
		return 1
	}
	return 0
}

// p4ComStart initializes COM (multithreaded) and its process security
// (impersonation, as the Task Scheduler and WMI samples do).
func p4ComStart(s *p4Steps) bool {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		s.parts = append(s.parts, "not built: the VARIANT calls assume 64-bit Windows")
		s.failed = true
		return false
	}
	runtime.LockOSThread()
	r, _, _ := p4CoInitializeEx.Call(0, 0 /* COINIT_MULTITHREADED */)
	if !s.need("CoInitializeEx", r) {
		return false
	}
	if *p4SkipSec {
		s.parts = append(s.parts, "CoInitializeSecurity=skipped")
		return true
	}
	r, _, _ = p4CoInitSecurity.Call(0, ^uintptr(0) /* -1: COM chooses */, 0, 0,
		0 /* RPC_C_AUTHN_LEVEL_DEFAULT */, 3 /* RPC_C_IMP_LEVEL_IMPERSONATE */, 0, 0 /* EOAC_NONE */, 0)
	s.note("CoInitializeSecurity", r)
	return true
}

// p4Create is CoCreateInstance (in-process server).
func p4Create(s *p4Steps, name, clsid, iid string) unsafe.Pointer {
	c, err := windows.GUIDFromString(clsid)
	if err != nil {
		s.parts, s.failed = append(s.parts, name+": "+err.Error()), true
		return nil
	}
	i, err := windows.GUIDFromString(iid)
	if err != nil {
		s.parts, s.failed = append(s.parts, name+": "+err.Error()), true
		return nil
	}
	var obj unsafe.Pointer
	r, _, _ := p4CoCreateInstance.Call(uintptr(unsafe.Pointer(&c)), 0, 1 /* CLSCTX_INPROC_SERVER */, uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&obj)))
	if !s.need(name, r) {
		return nil
	}
	return obj
}

// p4GetI4 reads an integer property of an IWbemClassObject (Get, index 4).
func p4GetI4(s *p4Steps, obj unsafe.Pointer, prop string) string {
	n, _ := windows.UTF16PtrFromString(prop)
	var v p4Variant
	r, _, _ := syscall.SyscallN(p4VFn(obj, 4), uintptr(obj), uintptr(unsafe.Pointer(n)), 0, uintptr(unsafe.Pointer(&v)), 0, 0)
	if !s.need("Get("+prop+")", r) {
		return ""
	}
	out := fmt.Sprintf("vt %d", v.VT)
	if v.VT == p4VTI4 {
		out = strconv.Itoa(int(int32(uint32(v.Val))))
	}
	p4VariantClear.Call(uintptr(unsafe.Pointer(&v)))
	return out
}

// runP4WMICom is WMI's Win32_Process.Create of -p4-cmd, through COM:
// IWbemLocator::ConnectServer(ROOT\CIMV2), IWbemServices::GetObject
// (Win32_Process), IWbemClassObject::GetMethod(Create) and SpawnInstance,
// Put(CommandLine), IWbemServices::ExecMethod. It prints each step's
// HRESULT and the method's ReturnValue and ProcessId; exit 0 when the
// method returned 0.
func runP4WMICom() int {
	var s p4Steps
	if !p4ComStart(&s) {
		return s.end()
	}
	loc := p4Create(&s, "CoCreateInstance(WbemLocator)", "{4590F811-1D3A-11D0-891F-00AA004B2E24}", "{DC12A687-737F-11CF-884D-00AA004B2E24}")
	if loc == nil {
		return s.end()
	}
	defer p4Release(loc)
	ns := p4BSTR(`ROOT\CIMV2`)
	defer p4FreeBSTR(ns)
	var svcs unsafe.Pointer
	// IWbemLocator::ConnectServer (3).
	r, _, _ := syscall.SyscallN(p4VFn(loc, 3), uintptr(loc), ns, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&svcs)))
	if !s.need("ConnectServer", r) {
		return s.end()
	}
	defer p4Release(svcs)
	r, _, _ = p4CoSetBlanket.Call(uintptr(svcs), 10 /* RPC_C_AUTHN_WINNT */, 0 /* RPC_C_AUTHZ_NONE */, 0,
		3 /* RPC_C_AUTHN_LEVEL_CALL */, 3 /* RPC_C_IMP_LEVEL_IMPERSONATE */, 0, 0 /* EOAC_NONE */)
	s.note("CoSetProxyBlanket", r)
	cls := p4BSTR("Win32_Process")
	defer p4FreeBSTR(cls)
	var class unsafe.Pointer
	// IWbemServices::GetObject (6).
	r, _, _ = syscall.SyscallN(p4VFn(svcs, 6), uintptr(svcs), cls, 0, 0, uintptr(unsafe.Pointer(&class)), 0)
	if !s.need("GetObject", r) {
		return s.end()
	}
	defer p4Release(class)
	create, _ := windows.UTF16PtrFromString("Create")
	var inSig unsafe.Pointer
	// IWbemClassObject::GetMethod (19).
	r, _, _ = syscall.SyscallN(p4VFn(class, 19), uintptr(class), uintptr(unsafe.Pointer(create)), 0, uintptr(unsafe.Pointer(&inSig)), 0)
	if !s.need("GetMethod", r) {
		return s.end()
	}
	defer p4Release(inSig)
	var in unsafe.Pointer
	// IWbemClassObject::SpawnInstance (15).
	r, _, _ = syscall.SyscallN(p4VFn(inSig, 15), uintptr(inSig), 0, uintptr(unsafe.Pointer(&in)))
	if !s.need("SpawnInstance", r) {
		return s.end()
	}
	defer p4Release(in)
	cmd := p4BSTR(*p4Cmd)
	defer p4FreeBSTR(cmd)
	v := p4Variant{VT: p4VTBSTR, Val: cmd}
	prop, _ := windows.UTF16PtrFromString("CommandLine")
	// IWbemClassObject::Put (5).
	r, _, _ = syscall.SyscallN(p4VFn(in, 5), uintptr(in), uintptr(unsafe.Pointer(prop)), 0, uintptr(unsafe.Pointer(&v)), 0)
	if !s.need("Put(CommandLine)", r) {
		return s.end()
	}
	meth := p4BSTR("Create")
	defer p4FreeBSTR(meth)
	var out unsafe.Pointer
	// IWbemServices::ExecMethod (24).
	r, _, _ = syscall.SyscallN(p4VFn(svcs, 24), uintptr(svcs), cls, meth, 0, 0, uintptr(in), uintptr(unsafe.Pointer(&out)), 0)
	if !s.need("ExecMethod", r) {
		return s.end()
	}
	defer p4Release(out)
	rv := p4GetI4(&s, out, "ReturnValue")
	pid := p4GetI4(&s, out, "ProcessId")
	s.parts = append(s.parts, "return_value="+rv, "pid="+pid)
	if rv != "0" {
		s.failed = true
	}
	return s.end()
}

// runP4TaskCom registers -p4-task through the Task Scheduler COM API:
// ITaskService::Connect, GetFolder(\), ITaskFolder::RegisterTask with
// p4TBXML (TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN, no user:
// the caller's own task). It prints each step's HRESULT; exit 0 when the
// task was registered.
func runP4TaskCom() int {
	var s p4Steps
	if !p4ComStart(&s) {
		return s.end()
	}
	ts := p4Create(&s, "CoCreateInstance(TaskScheduler)", "{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}", "{2FABA4C7-4DA9-4013-9697-20CC3FD40F85}")
	if ts == nil {
		return s.end()
	}
	defer p4Release(ts)
	// ITaskService::Connect (10): four VARIANTs, all empty, each its own
	// zeroed copy (VT_EMPTY).
	var server, user, domain, password p4Variant
	r, _, _ := syscall.SyscallN(p4VFn(ts, 10), uintptr(ts), uintptr(unsafe.Pointer(&server)), uintptr(unsafe.Pointer(&user)),
		uintptr(unsafe.Pointer(&domain)), uintptr(unsafe.Pointer(&password)))
	if !s.need("Connect", r) {
		return s.end()
	}
	root := p4BSTR(`\`)
	defer p4FreeBSTR(root)
	var folder unsafe.Pointer
	// ITaskService::GetFolder (7).
	r, _, _ = syscall.SyscallN(p4VFn(ts, 7), uintptr(ts), root, uintptr(unsafe.Pointer(&folder)))
	if !s.need("GetFolder", r) {
		return s.end()
	}
	defer p4Release(folder)
	path := p4BSTR(*p4TaskP)
	defer p4FreeBSTR(path)
	xml := p4BSTR(p4TBXML)
	defer p4FreeBSTR(xml)
	var task unsafe.Pointer
	// ITaskFolder::RegisterTask (16): userId, password and sddl empty,
	// each its own zeroed VARIANT.
	var taskUser, taskPassword, taskSDDL p4Variant
	r, _, _ = syscall.SyscallN(p4VFn(folder, 16), uintptr(folder), path, xml, 6, /* TASK_CREATE_OR_UPDATE */
		uintptr(unsafe.Pointer(&taskUser)), uintptr(unsafe.Pointer(&taskPassword)), 3, /* TASK_LOGON_INTERACTIVE_TOKEN */
		uintptr(unsafe.Pointer(&taskSDDL)), uintptr(unsafe.Pointer(&task)))
	if s.need("RegisterTask", r) {
		p4Release(task)
	}
	return s.end()
}

// keyName is a registry key's kernel name (NtQueryKey, KeyNameInformation).
func keyName(k registry.Key) string {
	buf := make([]byte, 4096)
	var n uint32
	if st, _, _ := procNtQueryKey.Call(uintptr(k), 3, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&n))); st != 0 {
		return fmt.Sprintf("NtQueryKey: NTSTATUS %#x", uint32(st))
	}
	l := *(*uint32)(unsafe.Pointer(&buf[0]))
	if int(l)+4 > len(buf) {
		return "NtQueryKey: name too long"
	}
	return string(utf16.Decode(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[4])), l/2)))
}

// The service's side.

// probe4Config is what the test hands the service.
type probe4Config struct {
	Out   string               `json:"out"`
	Exe   string               `json:"exe"`
	Mode  string               `json:"mode"` // find, leftovers, station, taskblock
	Users map[string]probeUser `json:"users"`
	Tag   string               `json:"tag,omitempty"`
	CLSID string               `json:"clsid,omitempty"` // escape: the com-activate class
	Files []string             `json:"files,omitempty"`
	Ready string               `json:"ready,omitempty"` // find, launcher: the processes, for the administrator; taskblock: the base run is done
	Done  string               `json:"done,omitempty"`  // find, launcher: the administrator has looked; taskblock: the deny is set
	// Tools (launcher, variant x): the tools' paths as the administrator
	// found them, and SSHKey, a throwaway key made for the ssh check (its
	// contents, as the probe users' passwords are carried here).
	Tools   map[string]string `json:"tools,omitempty"`
	SSHKey  string            `json:"ssh_key,omitempty"`
	SSHPort int               `json:"ssh_port,omitempty"` // the test's loopback SSH server
	// Wait is how long the test waits for the service's record (0: 15m),
	// longer than the service's own worst case. The probe's worst case,
	// under the CI step's go test -timeout of 75m: find 8m, leftovers 13m
	// (+2m of the administrator's schtasks calls, +20s for unmarked WMI
	// processes), station 5m, taskblock 23m (+3m of queries, +5m of
	// removal), each +30s for the service to stop: about 61m, before user
	// set-up and cleanup.
	Wait time.Duration `json:"-"`
	// Grant: privileges granted to the service's account through LSA and
	// listed as required, besides SeChangeNotifyPrivilege (the launcher
	// subtest's SeAssignPrimaryTokenPrivilege, for CreateProcessAsUser).
	Grant []string `json:"-"`
}

// p4Seen is what the service finds of one process.
type p4Seen struct {
	PID           uint32 `json:"pid"`
	WTS           string `json:"wts"`      // "found", "listed, no sid", "listed, sid …", "not listed"
	Toolhelp      string `json:"toolhelp"` // "found", "listed; <why not>", "not listed"
	Job           string `json:"job"`      // "in job", "not in job"
	OpenTerminate string `json:"open_terminate"`
	Terminate     string `json:"terminate,omitempty"`
	GoneAfter     string `json:"gone_after"`
}

// p4Item is what the service (or the administrator) sees of a leftover.
type p4Item struct {
	Visible string `json:"visible"`
	Listed  string `json:"listed,omitempty"`
	Owner   string `json:"owner_dacl,omitempty"`
	Delete  string `json:"delete"`
	After   string `json:"after"`
}

type p4FindResult struct {
	Setup    string            `json:"setup"`
	Start    string            `json:"start"`
	Launcher p4FindLauncher    `json:"launcher"`
	WTS      string            `json:"wts_call"`
	Targets  map[string]p4Seen `json:"targets"` // launcher, plain, hidden
	Extra    map[uint32]string `json:"other_runner_processes,omitempty"`
	JobPIDs  []uint32          `json:"job_pids"`
	Admin    string            `json:"admin_wait"`
	JobKill  string            `json:"job_kill"`
}

type p4LeftResult struct {
	Setup        string              `json:"setup"`
	Start        string              `json:"start"`
	LauncherExit string              `json:"launcher_exit"`
	Launcher     p4LeftLauncher      `json:"launcher"`
	ProgramRead  string              `json:"program_read"`
	Program      p4Leftovers         `json:"program"`
	Task         p4Item              `json:"task"`
	TaskFile     string              `json:"task_file"`
	Files        map[string]p4Item   `json:"files"`
	Run          p4Item              `json:"run_value"`
	HiveLoaded   string              `json:"runner_hive_loaded"`
	Markers      map[string]p4Marker `json:"markers"`
	Escaped      map[string]p4Seen   `json:"escaped"`
	JobPIDs      []uint32            `json:"job_pids"`
}

// p4Race counts, over rounds, what two runs' entries did.
type p4Race struct {
	Rounds     int    `json:"rounds"`
	Errors     int    `json:"errors"`
	FirstError string `json:"first_error,omitempty"`
	AddLost    int    `json:"add_lost"`    // both added at once: one missing after
	RemoveLeft int    `json:"remove_left"` // both removed at once: one there after
	SwapLeft   int    `json:"swap_left"`   // one removed as the other added: the removed one there after
	SwapLost   int    `json:"swap_lost"`   // and the added one missing
	ResetLeft  int    `json:"reset_left"`  // removing both, one at a time, left one
}

type p4Snapshot struct {
	BothAfterAdds     bool `json:"both_after_adds"`
	AfterARestoreHasA bool `json:"after_a_restore_has_a"`
	AfterARestoreHasB bool `json:"after_a_restore_has_b"`
	AfterBRestoreHasA bool `json:"after_b_restore_has_a"`
	AfterBRestoreHasB bool `json:"after_b_restore_has_b"`
	Errors            string
}

type p4StationResult struct {
	Station       string            `json:"station"`
	Keep          string            `json:"keep"`
	Baseline      string            `json:"baseline_sddl"`
	BaselineHas   bool              `json:"baseline_has_either"`
	Races         map[string]p4Race `json:"races"` // concurrent, serialized
	Snapshot      p4Snapshot        `json:"snapshot_restore"`
	BeforeRestore bool              `json:"before_restore_has_either"`
	Final         string            `json:"final_sddl"`
	FinalHasA     bool              `json:"final_has_a"`
	FinalHasB     bool              `json:"final_has_b"`
}

type probe4Result struct {
	Privileges []string           `json:"privileges"`
	Panic      string             `json:"panic,omitempty"`
	Find       *p4FindResult      `json:"find,omitempty"`
	Left       *p4LeftResult      `json:"leftovers,omitempty"`
	Station    *p4StationResult   `json:"station,omitempty"`
	TaskBlock  *p4TBResult        `json:"taskblock,omitempty"`
	Escape     *p4EscapeResult    `json:"escape,omitempty"`
	Temp       *p4TempResult      `json:"tempdir,omitempty"`
	Logon      *p4LogonResult     `json:"logonsid,omitempty"`
	TasksDesc  *p4TasksDescResult `json:"tasksdesc,omitempty"`
	Launcher   *p4LxResult        `json:"launcher,omitempty"`
}

// p4TBRun is one taskblock phase's run.
type p4TBRun struct {
	Start        string         `json:"start"`
	LauncherExit string         `json:"launcher_exit"`
	Launcher     p4LeftLauncher `json:"launcher"`
	ProgramRead  string         `json:"program_read"`
	Program      p4TBProgram    `json:"program"`
}

type p4TBResult struct {
	Setup string             `json:"setup"`
	Admin string             `json:"admin_wait"`
	Runs  map[string]p4TBRun `json:"runs"` // base and deny (runner a), control (runner b)
}

// TestRunnerCleanupProbeHelper is the service, run by the SCM.
func TestRunnerCleanupProbeHelper(t *testing.T) {
	inService, err := svc.IsWindowsService()
	if err != nil || !inService {
		t.Skip("run by TestRunnerCleanupProbe, as a service")
	}
	exe, _ := os.Executable()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "probe4.json"))
	if err != nil {
		os.Exit(3)
	}
	var c probe4Config
	if json.Unmarshal(b, &c) != nil {
		os.Exit(3)
	}
	_ = svc.Run("", &probe4Service{c: c})
	os.Exit(0)
}

type probe4Service struct{ c probe4Config }

func (p *probe4Service) Execute(_ []string, _ <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.Running}
	res := probe4Result{Privileges: tokenPrivileges(windows.GetCurrentProcessToken())}
	func() {
		defer func() {
			if v := recover(); v != nil {
				res.Panic = fmt.Sprint(v)
			}
		}()
		switch p.c.Mode {
		case "find":
			res.Find = runP4Find(p.c)
		case "leftovers":
			res.Left = runP4Left(p.c)
		case "station":
			res.Station = runP4Station(p.c)
		case "taskblock":
			res.TaskBlock = runP4TBService(p.c)
		case "escape":
			res.Escape = runP4EscapeSvc(p.c)
		case "tempdir":
			res.Temp = runP4TempSvc(p.c)
		case "logonsid":
			res.Logon = runP4LogonSvc(p.c)
		case "tasksdesc":
			res.TasksDesc = runP4TasksDescSvc(p.c)
		case "launcher":
			res.Launcher = runP4LxSvc(p.c)
		}
	}()
	_ = writeJSON(p.c.Out, res)
	s <- svc.Status{State: svc.StopPending}
	return false, 0
}

// p4Desktop gives the runners the 0x20060 entry on the service's window
// station and makes a desktop there for them; done removes both.
func p4Desktop(runners []string) (string, func(), string) {
	cur, _, _ := procGetProcessWindowStation.Call()
	ws := windows.Handle(cur)
	name := make([]uint16, 256)
	var n uint32
	if ok, _, e := procGetUserObjectInformation.Call(cur, 2 /* UOI_NAME */, uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)*2), uintptr(unsafe.Pointer(&n))); ok == 0 {
		return "", nil, "the station's name: " + e.Error()
	}
	wsName := windows.UTF16ToString(name)
	restore, err := keepStationDACL(ws)
	if err != nil {
		return "", nil, "keeping the station's access list: " + err.Error()
	}
	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;OW)"
	for _, r := range runners {
		if err := setWindowStationEntry(ws, r, stationEntry, windows.GRANT_ACCESS); err != nil {
			restore()
			return "", nil, "the station entry: " + err.Error()
		}
		sddl += "(A;;GA;;;" + r + ")"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		restore()
		return "", nil, err.Error()
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	deskName := "p4-" + randHex(4)
	dn, _ := windows.UTF16PtrFromString(deskName)
	desk, _, e := procCreateDesktopW.Call(uintptr(unsafe.Pointer(dn)), 0, 0, 0, uintptr(windows.MAXIMUM_ALLOWED), uintptr(unsafe.Pointer(sa)))
	if desk == 0 {
		restore()
		return "", nil, "CreateDesktop: " + e.Error()
	}
	return wsName + `\` + deskName, func() { procCloseDesktop.Call(desk); restore() }, "ok"
}

// p4Start starts the launcher as u on desktop, suspended, puts it in a
// kill-on-close job with the run's UI limits, and resumes it.
func p4Start(u probeUser, exe, desktop, args string) (windows.ProcessInformation, windows.Handle, string) {
	pi, job, st, _ := p4StartHeld(u, exe, desktop, args)
	if st == "ok" {
		_, _ = windows.ResumeThread(pi.Thread)
	}
	return pi, job, st
}

// p4StartHeld is p4Start without the resume: the launcher is left
// suspended in its job. It also returns when CreateProcessWithLogonW
// returned.
func p4StartHeld(u probeUser, exe, desktop, args string) (windows.ProcessInformation, windows.Handle, string, time.Time) {
	var pi windows.ProcessInformation
	n, _ := windows.UTF16PtrFromString(u.Name)
	dot, _ := windows.UTF16PtrFromString(".")
	pw, _ := windows.UTF16PtrFromString(u.Password)
	cl, _ := windows.UTF16FromString(`"` + exe + `" ` + args)
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	dsk, _ := windows.UTF16PtrFromString(desktop)
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: dsk}
	if r, _, e := procCreateProcessWithLogonW.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(pw)),
		0, 0, uintptr(unsafe.Pointer(&cl[0])), uintptr(windows.CREATE_SUSPENDED|windows.CREATE_NO_WINDOW), 0,
		uintptr(unsafe.Pointer(dir)), uintptr(unsafe.Pointer(si)), uintptr(unsafe.Pointer(&pi))); r == 0 {
		return pi, 0, "CreateProcessWithLogonW: " + e.Error(), time.Time{}
	}
	created := time.Now()
	job, err := killOnCloseJob()
	if err == nil {
		err = windows.AssignProcessToJobObject(job, pi.Process)
	}
	if err == nil {
		ui := windows.JOBOBJECT_BASIC_UI_RESTRICTIONS{UIRestrictionsClass: windows.JOB_OBJECT_UILIMIT_HANDLES | windows.JOB_OBJECT_UILIMIT_GLOBALATOMS |
			windows.JOB_OBJECT_UILIMIT_DESKTOP | windows.JOB_OBJECT_UILIMIT_READCLIPBOARD | windows.JOB_OBJECT_UILIMIT_WRITECLIPBOARD |
			windows.JOB_OBJECT_UILIMIT_EXITWINDOWS | windows.JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | windows.JOB_OBJECT_UILIMIT_DISPLAYSETTINGS}
		_, err = windows.SetInformationJobObject(job, windows.JobObjectBasicUIRestrictions, uintptr(unsafe.Pointer(&ui)), uint32(unsafe.Sizeof(ui)))
	}
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		windows.CloseHandle(pi.Thread)
		if job != 0 {
			windows.CloseHandle(job)
		}
		return windows.ProcessInformation{}, 0, "job: " + err.Error(), created
	}
	return pi, job, "ok", created
}

// wtsProcessInfoEx is WTS_PROCESS_INFO_EXW.
type wtsProcessInfoEx struct {
	SessionID, ProcessID uint32
	ProcessName          *uint16
	UserSid              *windows.SID
	NumberOfThreads      uint32
	HandleCount          uint32
	PagefileUsage        uint32
	PeakPagefileUsage    uint32
	WorkingSetSize       uint32
	PeakWorkingSetSize   uint32
	UserTime, KernelTime int64
}

// wtsUsers lists every process WTSEnumerateProcessesEx (level 1, every
// session) returns, with its user SID ("" when none is given).
func wtsUsers() (map[uint32]string, error) {
	level := uint32(1)
	var p *wtsProcessInfoEx
	var count uint32
	if r, _, e := procWTSEnumerateProcessesExW.Call(0, uintptr(unsafe.Pointer(&level)), 0xfffffffe /* WTS_ANY_SESSION */, uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&count))); r == 0 {
		return nil, e
	}
	defer procWTSFreeMemoryExW.Call(1 /* WTSTypeProcessInfoLevel1 */, uintptr(unsafe.Pointer(p)), uintptr(count))
	out := map[uint32]string{}
	for _, x := range unsafe.Slice(p, count) {
		s := ""
		if x.UserSid != nil {
			s = x.UserSid.String()
		}
		out[x.ProcessID] = s
	}
	return out, nil
}

// toolhelpUsers lists every process in a snapshot with its user SID as
// this process can read it, or why not.
func toolhelpUsers() (map[uint32]string, map[uint32]string) {
	users, images := map[uint32]string{}, map[uint32]string{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return users, images
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		images[e.ProcessID] = windows.UTF16ToString(e.ExeFile[:])
		users[e.ProcessID] = processUser(e.ProcessID)
	}
	return users, images
}

// processUser opens the process (QUERY_LIMITED_INFORMATION) and its token
// (TOKEN_QUERY) and returns its user SID, or the failing step.
func processUser(pid uint32) string {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "open: " + err.Error()
	}
	defer windows.CloseHandle(p)
	var tok windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &tok); err != nil {
		return "token: " + err.Error()
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "user: " + err.Error()
	}
	return u.User.Sid.String()
}

// p4Look finds each target by the three methods.
func p4Look(targets map[string]uint32, sid string, job windows.Handle) (map[string]p4Seen, string, map[uint32]string) {
	wts, werr := wtsUsers()
	th, images := toolhelpUsers()
	var jp []uint32
	if job != 0 {
		jp = jobPIDs(job)
	}
	out := map[string]p4Seen{}
	known := map[uint32]bool{}
	for name, pid := range targets {
		known[pid] = true
		s := p4Seen{PID: pid}
		switch v, ok := wts[pid]; {
		case werr != nil:
			s.WTS = "error: " + werr.Error()
		case !ok:
			s.WTS = "not listed"
		case v == sid:
			s.WTS = "found"
		case v == "":
			s.WTS = "listed, no sid"
		default:
			s.WTS = "listed, sid " + v
		}
		switch v, ok := th[pid]; {
		case !ok:
			s.Toolhelp = "not listed"
		case v == sid:
			s.Toolhelp = "found"
		default:
			s.Toolhelp = "listed; " + v
		}
		if slices.Contains(jp, pid) {
			s.Job = "in job"
		} else {
			s.Job = "not in job"
		}
		out[name] = s
	}
	// Other processes the service finds as the runner's.
	extra := map[uint32]string{}
	for pid, v := range wts {
		if v == sid && !known[pid] {
			extra[pid] = images[pid] + " (wts)"
		}
	}
	for pid, v := range th {
		if v == sid && !known[pid] {
			extra[pid] = images[pid] + " (toolhelp)"
		}
	}
	return out, errString(werr), extra
}

// p4Terminate opens the process with PROCESS_TERMINATE and ends it.
func p4Terminate(s *p4Seen) {
	p, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, s.PID)
	s.OpenTerminate = errString(err)
	if err != nil {
		return
	}
	defer windows.CloseHandle(p)
	s.Terminate = errString(windows.TerminateProcess(p, 1))
	if s.Terminate == "ok" {
		_, _ = windows.WaitForSingleObject(p, 10000)
	}
}

// p4EndIfUnder ends pid when its image is under dir (so a pid reused by
// another program is left alone): "ok", or why it was not ended.
func p4EndIfUnder(pid uint32, dir string) string {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return "open: " + err.Error()
	}
	defer windows.CloseHandle(p)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(p, 0, &buf[0], &n); err != nil {
		return "image: " + err.Error()
	}
	if !strings.HasPrefix(strings.ToLower(windows.UTF16ToString(buf[:n])), strings.ToLower(dir)+`\`) {
		return "not the probe's image"
	}
	if err := windows.TerminateProcess(p, 1); err != nil {
		return "terminate: " + err.Error()
	}
	_, _ = windows.WaitForSingleObject(p, 10000)
	return "ok"
}

// p4Gone waits up to d for the process to leave a process snapshot.
func p4Gone(pid uint32, d time.Duration) string {
	for end := time.Now().Add(d); ; time.Sleep(200 * time.Millisecond) {
		if len(imagesOf([]uint32{pid})) == 0 {
			return "true"
		}
		if time.Now().After(end) {
			return "false"
		}
	}
}

func runP4Find(c probe4Config) *p4FindResult {
	r := &p4FindResult{Targets: map[string]p4Seen{}}
	b := c.Users["b"]
	desk, done, setup := p4Desktop([]string{b.SID})
	r.Setup = setup
	if setup != "ok" {
		return r
	}
	defer done()
	out := filepath.Join(b.OutDir, "find-launcher.json")
	pi, job, start := p4Start(b, c.Exe, desk, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=find-launcher -p4-out="%s" -p4-exe="%s" -p4-svcsid=%s`,
		out, c.Exe, serviceSIDString()))
	r.Start = start
	if start != "ok" {
		return r
	}
	defer func() {
		windows.CloseHandle(job)
		_ = windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		windows.CloseHandle(pi.Thread)
	}()
	for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if b, err := os.ReadFile(out); err == nil && json.Unmarshal(b, &r.Launcher) == nil {
			break
		}
		if ev, _ := windows.WaitForSingleObject(pi.Process, 0); ev == windows.WAIT_OBJECT_0 {
			if b, err := os.ReadFile(out); err == nil {
				_ = json.Unmarshal(b, &r.Launcher)
			}
			break
		}
	}
	targets := map[string]uint32{"launcher": pi.ProcessId, "plain": r.Launcher.PlainPID, "hidden": r.Launcher.HiddenPID}
	r.Targets, r.WTS, r.Extra = p4Look(targets, b.SID, job)
	r.JobPIDs = jobPIDs(job)
	// The administrator looks while they run.
	if err := writeJSON(c.Ready, targets); err != nil {
		r.Admin = "ready: " + err.Error()
	} else {
		r.Admin = "no answer in 3m"
		for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			if _, err := os.Stat(c.Done); err == nil {
				r.Admin = "ok"
				break
			}
		}
	}
	// By an open: the hidden program and, as the contrast, the plain one
	// (the service is in its default DACL). The launcher: the job only.
	for _, k := range []string{"hidden", "plain", "launcher"} {
		s := r.Targets[k]
		if k == "launcher" {
			p, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, s.PID)
			s.OpenTerminate = errString(err)
			if err == nil {
				windows.CloseHandle(p)
			}
		} else if s.PID != 0 {
			p4Terminate(&s)
		}
		r.Targets[k] = s
	}
	r.JobKill = errString(windows.TerminateJobObject(job, 1))
	for k, s := range r.Targets {
		if s.PID != 0 {
			s.GoneAfter = p4Gone(s.PID, 10*time.Second)
		}
		r.Targets[k] = s
	}
	return r
}

// hkuPath turns a kernel key name under \REGISTRY\USER into its path
// under HKEY_USERS.
func hkuPath(kernel string) (string, bool) {
	const prefix = `\REGISTRY\USER\`
	if len(kernel) < len(prefix) || !strings.EqualFold(kernel[:len(prefix)], prefix) {
		return "", false
	}
	return kernel[len(prefix):], true
}

// p4FileItem is what this process sees of a file, then its removal.
func p4FileItem(p string, remove bool) p4Item {
	var it p4Item
	_, err := os.Stat(p)
	it.Visible = errString(err)
	if entries, err := os.ReadDir(filepath.Dir(p)); err != nil {
		it.Listed = "list: " + err.Error()
	} else {
		it.Listed = "not listed"
		for _, e := range entries {
			if strings.EqualFold(e.Name(), filepath.Base(p)) {
				it.Listed = "listed"
			}
		}
	}
	if sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION); err != nil {
		it.Owner = err.Error()
	} else {
		it.Owner = sd.String()
	}
	if !remove {
		return it
	}
	it.Delete = errString(os.Remove(p))
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		it.After = "gone"
	} else {
		it.After = "there: " + errString(err)
	}
	return it
}

// p4TaskItem is what this process sees of the task, then its removal.
func p4TaskItem(task string) (p4Item, string) {
	var it p4Item
	st := schtasksExe()
	it.Visible = p4Run(30*time.Second, st, "/query", "/tn", task)
	// The whole listing is searched; only a failure's start is kept.
	if l := p4RunFull(time.Minute, st, "/query", "/fo", "csv", "/nh"); !strings.HasPrefix(l, "exit 0:") {
		if len(l) > 600 {
			l = l[:600]
		}
		it.Listed = "list: " + l
	} else if strings.Contains(strings.ToLower(l), strings.ToLower(`\`+task)) {
		it.Listed = "listed"
	} else {
		it.Listed = "not listed"
	}
	file := "?"
	if d, err := windows.GetSystemDirectory(); err == nil {
		_, ferr := os.Stat(filepath.Join(d, "Tasks", task))
		file = errString(ferr)
	}
	it.Delete = p4Run(30*time.Second, st, "/delete", "/tn", task, "/f")
	if q := p4Run(30*time.Second, st, "/query", "/tn", task); strings.HasPrefix(q, "exit 0:") {
		it.After = "there"
	} else {
		it.After = "gone: " + q
	}
	return it, file
}

// p4RunItem is what this process sees of the Run value the program wrote,
// at its kernel path, then its removal.
func p4RunItem(where, value string) p4Item {
	var it p4Item
	sub, ok := hkuPath(where)
	if !ok {
		it.Visible = "not under HKEY_USERS: " + where
		return it
	}
	k, err := registry.OpenKey(registry.USERS, sub, registry.QUERY_VALUE)
	if err != nil {
		it.Visible = "open: " + err.Error()
	} else {
		_, _, err = k.GetStringValue(value)
		it.Visible = errString(err)
		k.Close()
	}
	k, err = registry.OpenKey(registry.USERS, sub, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		it.Delete = "open: " + err.Error()
	} else {
		it.Delete = errString(k.DeleteValue(value))
		_, _, err = k.GetStringValue(value)
		if errors.Is(err, registry.ErrNotExist) {
			it.After = "gone"
		} else {
			it.After = "there: " + errString(err)
		}
		k.Close()
	}
	return it
}

func runP4Left(c probe4Config) *p4LeftResult {
	r := &p4LeftResult{Files: map[string]p4Item{}, Markers: map[string]p4Marker{}, Escaped: map[string]p4Seen{}}
	b := c.Users["b"]
	desk, done, setup := p4Desktop([]string{b.SID})
	r.Setup = setup
	if setup != "ok" {
		return r
	}
	defer done()
	out := filepath.Join(b.OutDir, "left-launcher.json")
	pi, job, start := p4Start(b, c.Exe, desk, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=leftovers-launcher -p4-out="%s" -p4-exe="%s" -p4-svcsid=%s -p4-tag=%s -p4-files="%s"`,
		out, c.Exe, serviceSIDString(), c.Tag, strings.Join(c.Files, "|")))
	r.Start = start
	if start != "ok" {
		return r
	}
	defer func() {
		windows.CloseHandle(job)
		windows.CloseHandle(pi.Process)
		windows.CloseHandle(pi.Thread)
	}()
	// The restricted program's 4m, then the unrestricted wmi-com child's 1m.
	if ev, _ := windows.WaitForSingleObject(pi.Process, uint32((6 * time.Minute).Milliseconds())); ev != windows.WAIT_OBJECT_0 {
		r.LauncherExit = "did not end within 6m"
		_ = windows.TerminateProcess(pi.Process, 1)
	} else {
		var code uint32
		_ = windows.GetExitCodeProcess(pi.Process, &code)
		r.LauncherExit = fmt.Sprintf("exit %#x", code)
	}
	if b, err := os.ReadFile(out); err == nil {
		_ = json.Unmarshal(b, &r.Launcher)
	}
	if bb, err := os.ReadFile(filepath.Join(b.OutDir, "leftovers-"+c.Tag+".json")); err != nil {
		r.ProgramRead = err.Error()
	} else {
		r.ProgramRead = errString(json.Unmarshal(bb, &r.Program))
	}
	r.JobPIDs = jobPIDs(job)
	// Processes started outside the job: the task's (if it ran) and
	// WMI's, for the restricted program and for the launcher's unrestricted
	// control. Each writes a marker; the service looks for it, then tries
	// to end it.
	for _, kind := range []string{"task", "wmi", p4WMIUnrestricted} {
		path := p4MarkerPath(b.OutDir, kind, c.Tag)
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			var m p4Marker
			if bb, err := os.ReadFile(path); err == nil && json.Unmarshal(bb, &m) == nil {
				r.Markers[kind] = m
				break
			}
		}
		m, ok := r.Markers[kind]
		if !ok {
			continue
		}
		seen, _, _ := p4Look(map[string]uint32{kind: m.PID}, b.SID, job)
		s := seen[kind]
		p4Terminate(&s)
		s.GoneAfter = p4Gone(s.PID, 10*time.Second)
		r.Escaped[kind] = s
	}
	r.Task, r.TaskFile = p4TaskItem(p4TaskName(c.Tag))
	for _, f := range c.Files {
		if w, ok := r.Program.Files[f]; ok && w != "ok" {
			// The runner's write failed: nothing to remove.
			r.Files[f] = p4Item{Visible: p4FileItem(f, false).Visible, Delete: "not tried", After: "absent (never written)"}
			continue
		}
		r.Files[f] = p4FileItem(f, true)
	}
	if r.Program.RunSet == "ok" {
		r.Run = p4RunItem(r.Program.RunWhere, p4RunValue(c.Tag))
	} else {
		r.Run = p4Item{Visible: "nothing written: create " + r.Program.RunCreate + "; set " + r.Program.RunSet}
	}
	if k, err := registry.OpenKey(registry.USERS, b.SID, registry.QUERY_VALUE); err != nil {
		r.HiveLoaded = err.Error()
	} else {
		r.HiveLoaded = "ok"
		k.Close()
	}
	_ = windows.TerminateJobObject(job, 1)
	return r
}

// p4TBRunOnce runs one taskblock phase as u: the launcher in its job,
// its restricted program registering tasks.
func p4TBRunOnce(c probe4Config, u probeUser, desk, phase string) p4TBRun {
	var r p4TBRun
	out := filepath.Join(u.OutDir, "taskblock-launcher-"+phase+".json")
	pi, job, start := p4Start(u, c.Exe, desk, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=taskblock-launcher -p4-out="%s" -p4-exe="%s" -p4-svcsid=%s -p4-tag=%s -p4-phase=%s`,
		out, c.Exe, serviceSIDString(), c.Tag, phase))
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
	if ev, _ := windows.WaitForSingleObject(pi.Process, uint32((6 * time.Minute).Milliseconds())); ev != windows.WAIT_OBJECT_0 {
		r.LauncherExit = "did not end within 6m"
	} else {
		var code uint32
		_ = windows.GetExitCodeProcess(pi.Process, &code)
		r.LauncherExit = fmt.Sprintf("exit %#x", code)
	}
	if b, err := os.ReadFile(out); err == nil {
		_ = json.Unmarshal(b, &r.Launcher)
	}
	if b, err := os.ReadFile(p4TBOut(u.OutDir, c.Tag, phase)); err != nil {
		r.ProgramRead = err.Error()
	} else {
		r.ProgramRead = errString(json.Unmarshal(b, &r.Program))
	}
	return r
}

func runP4TBService(c probe4Config) *p4TBResult {
	r := &p4TBResult{Runs: map[string]p4TBRun{}}
	a, b := c.Users["a"], c.Users["b"]
	desk, done, setup := p4Desktop([]string{a.SID, b.SID})
	r.Setup = setup
	if setup != "ok" {
		return r
	}
	defer done()
	r.Runs["base"] = p4TBRunOnce(c, a, desk, "base")
	// The administrator sets the deny for a, then answers.
	if err := writeJSON(c.Ready, map[string]string{"phase": "base"}); err != nil {
		r.Admin = "ready: " + err.Error()
	} else {
		r.Admin = "no answer in 3m"
		for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			if _, err := os.Stat(c.Done); err == nil {
				r.Admin = "ok"
				break
			}
		}
	}
	if r.Admin == "ok" {
		r.Runs["deny"] = p4TBRunOnce(c, a, desk, "deny")
	}
	r.Runs["control"] = p4TBRunOnce(c, b, desk, "control")
	return r
}

// stationSDDL is the window station's DACL in SDDL.
func stationSDDL(ws windows.Handle) string {
	sd, err := windows.GetSecurityInfo(ws, windows.SE_WINDOW_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "error: " + err.Error()
	}
	return sd.String()
}

func hasEntry(sddl, sid string) bool { return strings.Contains(sddl, ";"+sid+")") }

// p4StationRace runs rounds of two runs' entries changed at the same
// moment (each on its own OS thread), or one at a time when serial.
func p4StationRace(ws windows.Handle, a, b string, serial bool, rounds int) p4Race {
	r := p4Race{Rounds: rounds}
	var mu sync.Mutex
	op := func(sid string, add bool) func() error {
		return func() error {
			if serial {
				mu.Lock()
				defer mu.Unlock()
			}
			if add {
				return setWindowStationEntry(ws, sid, stationEntry, windows.GRANT_ACCESS)
			}
			return setWindowStationEntry(ws, sid, 0, windows.REVOKE_ACCESS)
		}
	}
	note := func(errs ...error) {
		for _, err := range errs {
			if err != nil {
				r.Errors++
				if r.FirstError == "" {
					r.FirstError = err.Error()
				}
			}
		}
	}
	both := func(fa, fb func() error) {
		var ea, eb error
		var wg sync.WaitGroup
		go1 := make(chan struct{})
		wg.Add(2)
		for _, x := range []struct {
			f   func() error
			err *error
		}{{fa, &ea}, {fb, &eb}} {
			go func() {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				defer wg.Done()
				<-go1
				*x.err = x.f()
			}()
		}
		close(go1)
		wg.Wait()
		note(ea, eb)
	}
	reset := func() {
		note(op(a, false)(), op(b, false)())
		if s := stationSDDL(ws); hasEntry(s, a) || hasEntry(s, b) {
			r.ResetLeft++
		}
	}
	for range rounds {
		both(op(a, true), op(b, true))
		if s := stationSDDL(ws); !hasEntry(s, a) || !hasEntry(s, b) {
			r.AddLost++
		}
		reset()
		note(op(a, true)(), op(b, true)())
		both(op(a, false), op(b, false))
		if s := stationSDDL(ws); hasEntry(s, a) || hasEntry(s, b) {
			r.RemoveLeft++
		}
		reset()
		// A run ending (a removes) as the next starts (b adds).
		note(op(a, true)())
		both(op(a, false), op(b, true))
		s := stationSDDL(ws)
		if hasEntry(s, a) {
			r.SwapLeft++
		}
		if !hasEntry(s, b) {
			r.SwapLost++
		}
		reset()
	}
	return r
}

func runP4Station(c probe4Config) *p4StationResult {
	r := &p4StationResult{Races: map[string]p4Race{}}
	cur, _, _ := procGetProcessWindowStation.Call()
	ws := windows.Handle(cur)
	name := make([]uint16, 256)
	var n uint32
	if ok, _, e := procGetUserObjectInformation.Call(cur, 2, uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)*2), uintptr(unsafe.Pointer(&n))); ok == 0 {
		r.Station = "the station's name: " + e.Error()
	} else {
		r.Station = windows.UTF16ToString(name)
	}
	restore, err := keepStationDACL(ws)
	r.Keep = errString(err)
	if err != nil {
		return r
	}
	a, b := c.Users["b"].SID, c.Users["c"].SID
	r.Baseline = stationSDDL(ws)
	r.BaselineHas = hasEntry(r.Baseline, a) || hasEntry(r.Baseline, b)
	r.Races["concurrent"] = p4StationRace(ws, a, b, false, 50)
	r.Races["serialized"] = p4StationRace(ws, a, b, true, 50)
	// keepStationDACL's snapshot and restore, by two runs that overlap.
	var errs []string
	restoreA, err := keepStationDACL(ws)
	if err != nil {
		errs = append(errs, "keep a: "+err.Error())
	}
	if err := setWindowStationEntry(ws, a, stationEntry, windows.GRANT_ACCESS); err != nil {
		errs = append(errs, "add a: "+err.Error())
	}
	restoreB, err := keepStationDACL(ws)
	if err != nil {
		errs = append(errs, "keep b: "+err.Error())
	}
	if err := setWindowStationEntry(ws, b, stationEntry, windows.GRANT_ACCESS); err != nil {
		errs = append(errs, "add b: "+err.Error())
	}
	s := stationSDDL(ws)
	r.Snapshot.BothAfterAdds = hasEntry(s, a) && hasEntry(s, b)
	if restoreA != nil {
		restoreA()
	}
	s = stationSDDL(ws)
	r.Snapshot.AfterARestoreHasA, r.Snapshot.AfterARestoreHasB = hasEntry(s, a), hasEntry(s, b)
	if restoreB != nil {
		restoreB()
	}
	s = stationSDDL(ws)
	r.Snapshot.AfterBRestoreHasA, r.Snapshot.AfterBRestoreHasB = hasEntry(s, a), hasEntry(s, b)
	r.Snapshot.Errors = strings.Join(errs, "; ")
	_ = setWindowStationEntry(ws, a, 0, windows.REVOKE_ACCESS)
	_ = setWindowStationEntry(ws, b, 0, windows.REVOKE_ACCESS)
	s = stationSDDL(ws)
	r.BeforeRestore = hasEntry(s, a) || hasEntry(s, b)
	restore()
	r.Final = stationSDDL(ws)
	r.FinalHasA, r.FinalHasB = hasEntry(r.Final, a), hasEntry(r.Final, b)
	return r
}

// The test's side.

// p4Fact logs one fact line: probe4 <sub> key="value" ….
func p4Fact(t *testing.T, sub string, kv ...string) {
	t.Helper()
	var sb strings.Builder
	sb.WriteString("probe4 " + sub)
	if len(kv)%2 != 0 {
		t.Errorf("p4Fact %q: an odd number of key/value arguments (%d); the last is %q", sub, len(kv), kv[len(kv)-1])
	}
	for i := 0; i+1 < len(kv); i += 2 {
		fmt.Fprintf(&sb, " %s=%q", kv[i], kv[i+1])
	}
	t.Log(sb.String())
}

// runProbe4Service registers the cut1 service with cfg, runs it, calls
// during (until it returns true) while waiting, and returns its record.
func runProbe4Service(t *testing.T, m *mgr.Mgr, name string, svcSID *windows.SID, dir, exe string, cfg probe4Config, during func() bool) probe4Result {
	t.Helper()
	cfgPath := filepath.Join(dir, "probe4.json")
	cfg.Out = filepath.Join(dir, "result4-"+cfg.Mode+".json")
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(cfgPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	protectDir(t, cfgPath, "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;"+svcSID.String()+")")
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(cfgPath) })
	_ = os.Remove(cfg.Out)
	for _, right := range cfg.Grant {
		if err := lsaRight(svcSID, right, true); err != nil {
			t.Fatalf("granting %s: %v", right, err)
		}
		t.Cleanup(func() {
			if err := lsaRight(svcSID, right, false); err != nil {
				t.Errorf("removing %s: %v", right, err)
			}
		})
	}
	s, err := m.CreateService(name, exe, mgr.Config{
		DisplayName: name, StartType: mgr.StartManual, ServiceStartName: `NT SERVICE\` + name,
		SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, "-test.run=^TestRunnerCleanupProbeHelper$")
	if err != nil {
		t.Fatalf("CreateService: %v", err)
	}
	t.Cleanup(func() { removeService(t, m, s, name, svcSID.String()) })
	privs := []uint16{}
	for _, r := range "SeChangeNotifyPrivilege\x00" + strings.Join(append(append([]string{}, cfg.Grant...), ""), "\x00") + "\x00" {
		privs = append(privs, uint16(r))
	}
	type requiredPrivilegesInfo struct{ privileges *uint16 }
	rp := requiredPrivilegesInfo{&privs[0]}
	if err := windows.ChangeServiceConfig2(s.Handle, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&rp))); err != nil {
		t.Fatalf("required privileges: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	// Round 5e, item 30: the service's process, ended by the harness if it
	// outlives the stop, so a later subtest's sweep sees only its own.
	var svcPID uint32
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && svcPID == 0; time.Sleep(100 * time.Millisecond) {
		if st, err := s.Query(); err == nil {
			svcPID = st.ProcessId
		}
	}
	t.Cleanup(func() { p4EndServiceProcess(t, cfg.Mode, svcPID, svcSID) })
	wait := cfg.Wait
	if wait == 0 {
		wait = 15 * time.Minute
	}
	var rec []byte
	for end := time.Now().Add(wait); ; time.Sleep(500 * time.Millisecond) {
		if during != nil && during() {
			during = nil
		}
		if rec, err = os.ReadFile(cfg.Out); err == nil && len(rec) > 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no record from the service")
		}
	}
	stopped := false
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if st, err := s.Query(); err == nil && st.State == svc.Stopped {
			stopped = true
			break
		}
	}
	p4Fact(t, cfg.Mode+" service_stop", "stopped_within_30s_of_its_record", fmt.Sprint(stopped))
	t.Logf("%s (%s):\n%s", cfg.Mode, name, rec)
	var res probe4Result
	if err := json.Unmarshal(rec, &res); err != nil {
		t.Fatal(err)
	}
	p4Fact(t, cfg.Mode, "service_privileges", strings.Join(res.Privileges, ","), "panic", res.Panic)
	if want := append([]string{"SeChangeNotifyPrivilege+"}, cfg.Grant...); !sameSet(res.Privileges, want) {
		t.Errorf("the service's privileges: %v, want %v (cut1 and the grants)", res.Privileges, want)
	}
	if res.Panic != "" {
		t.Errorf("the service panicked: %s", res.Panic)
	}
	return res
}

// p4EndServiceProcess ends the service's process pid if it still runs
// as the service's SID (a reused pid is left alone), with
// SeDebugPrivilege, and logs what it did.
func p4EndServiceProcess(t *testing.T, mode string, pid uint32, sid *windows.SID) {
	t.Helper()
	if pid == 0 {
		p4Fact(t, mode+" service_process", "pid", "not read")
		return
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err == nil {
		on := setPrivilege(tok, "SeDebugPrivilege", true) == nil
		defer func() {
			// Off again before the token closes: the privilege is the whole
			// test process's.
			if on {
				if err := setPrivilege(tok, "SeDebugPrivilege", false); err != nil {
					t.Errorf("turning SeDebugPrivilege off again: %v", err)
				}
			}
			tok.Close()
		}()
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err == windows.ERROR_INVALID_PARAMETER {
		p4Fact(t, mode+" service_process", "pid", fmt.Sprint(pid), "state", "exited")
		return
	}
	if err != nil {
		t.Errorf("%s: the service's process %d: %v", mode, pid, err)
		return
	}
	defer windows.CloseHandle(h)
	if ev, _ := windows.WaitForSingleObject(h, 0); ev == windows.WAIT_OBJECT_0 {
		p4Fact(t, mode+" service_process", "pid", fmt.Sprint(pid), "state", "exited (a handle still open somewhere)")
		return
	}
	user := "token not read"
	var pt windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &pt) == nil {
		user = readTokenFacts(pt).User
		pt.Close()
	}
	if user != sid.String() {
		p4Fact(t, mode+" service_process", "pid", fmt.Sprint(pid), "state", "running as "+user+": another process, left alone")
		return
	}
	ended := errString(windows.TerminateProcess(h, 1))
	ev, _ := windows.WaitForSingleObject(h, 10000)
	p4Fact(t, mode+" service_process", "pid", fmt.Sprint(pid), "state", "still running at the subtest's end (see service_stop)", "ended_by_harness", ended,
		"exited", fmt.Sprint(ev == windows.WAIT_OBJECT_0))
}

// p4AdminLook is what the elevated administrator (this test) can do with
// each process: open it without and with SeDebugPrivilege, read its
// user, and whether WTS gives its SID.
func p4AdminLook(t *testing.T, targets map[string]uint32) {
	t.Helper()
	wts, werr := wtsUsers()
	var tok windows.Token
	debug := "OpenProcessToken: "
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		debug += err.Error()
	} else {
		defer tok.Close()
		debug = "off"
	}
	look := func(suffix string) map[string][]string {
		out := map[string][]string{}
		for name, pid := range targets {
			p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
			kv := []string{"open_query" + suffix, errString(err)}
			if err == nil {
				windows.CloseHandle(p)
			}
			p, err = windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
			kv = append(kv, "open_terminate"+suffix, errString(err))
			if err == nil {
				windows.CloseHandle(p)
			}
			out[name] = append(kv, "user"+suffix, processUser(pid))
		}
		return out
	}
	before := look("")
	if tok != 0 {
		debug = errString(setPrivilege(tok, "SeDebugPrivilege", true))
	}
	after := map[string][]string{}
	if debug == "ok" {
		after = look("_debug")
		if err := setPrivilege(tok, "SeDebugPrivilege", false); err != nil {
			t.Errorf("turning SeDebugPrivilege off again: %v", err)
		}
	}
	for name, pid := range targets {
		w := "error: " + errString(werr)
		if werr == nil {
			v, ok := wts[pid]
			switch {
			case !ok:
				w = "not listed"
			case v == "":
				w = "listed, no sid"
			default:
				w = v
			}
		}
		kv := append([]string{"admin_target", name, "pid", strconv.Itoa(int(pid)), "wts", w, "enable_debug", debug}, before[name]...)
		p4Fact(t, "find", append(kv, after[name]...)...)
	}
}

// p4TBMask is the deny entry's access mask on the task folders. 0x116 is
// FILE_ADD_FILE (= FILE_WRITE_DATA, 0x2), FILE_ADD_SUBDIRECTORY
// (= FILE_APPEND_DATA, 0x4), FILE_WRITE_EA (0x10) and FILE_WRITE_ATTRIBUTES
// (0x100): every specific right in the FILE_GENERIC_WRITE (W) that
// Authenticated Users hold on System32\Tasks, so none of that grant is
// left to the runner. WRITE_DAC (0x40000) is added so the full control a
// runner holds by CREATOR OWNER on a task folder it made earlier does not
// let it edit that folder's list (an owner's implicit WRITE_DAC is not
// stopped by a deny entry). Not denied: READ_CONTROL and SYNCHRONIZE (in
// W too; reading is not registering), DELETE and FILE_DELETE_CHILD (a
// runner removing its own tasks is wanted). The entry inherits to
// subfolders only (CI), leaving the task files' lists alone. It reaches
// an existing task folder only when that folder's DACL is not protected
// (System32\Tasks\Microsoft's is: recorded as deny_inherited).
const p4TBMask = 0x40116

// p4DenyEntry reports whether sddl's DACL has a deny entry for sid, and
// whether that entry is inherited (the ID flag).
func p4DenyEntry(sddl, sid string) (found, inherited bool) {
	for _, part := range strings.Split(sddl, "(")[1:] {
		ace, _, _ := strings.Cut(part, ")")
		f := strings.Split(ace, ";")
		if len(f) >= 6 && f[0] == "D" && f[5] == sid {
			found = true
			inherited = inherited || strings.Contains(f[1], "ID")
		}
	}
	return found, inherited
}

// p4SDDL is a path's owner, group and DACL in SDDL, or the error.
func p4SDDL(path string) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "error: " + err.Error()
	}
	return sd.String()
}

// p4Deny is a deny entry set on one folder, and what undoes it.
type p4Deny struct {
	path      string
	sd        *windows.SECURITY_DESCRIPTOR // holds dacl's memory
	dacl      *windows.ACL                 // the folder's DACL before; nil: nothing to put back
	protected bool
	set       string // "ok", or why the entry was not set
}

func (d *p4Deny) protection() windows.SECURITY_INFORMATION {
	if d.protected {
		return windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.UNPROTECTED_DACL_SECURITY_INFORMATION
}

// p4SetDeny adds (D;CI;p4TBMask;;;sid) to path's DACL by
// SetNamedSecurityInfo, keeping the DACL before for undo.
func p4SetDeny(path string, sid *windows.SID) *p4Deny {
	d := &p4Deny{path: path}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		d.set = "GetNamedSecurityInfo: " + err.Error()
		return d
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		d.set = "DACL: " + err.Error()
		return d
	}
	ctl, _, err := sd.Control()
	if err != nil {
		d.set = "Control: " + err.Error()
		return d
	}
	d.sd, d.protected = sd, ctl&windows.SE_DACL_PROTECTED != 0
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: p4TBMask, AccessMode: windows.DENY_ACCESS, Inheritance: windows.SUB_CONTAINERS_ONLY_INHERIT,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, dacl)
	if err != nil {
		d.set = "SetEntriesInAcl: " + err.Error()
		return d
	}
	// From here the folder may have changed, even on an error: undo puts
	// the DACL before back.
	d.dacl = dacl
	d.set = errString(windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|d.protection(), nil, nil, acl, nil))
	return d
}

// undo puts the folder's DACL before back.
func (d *p4Deny) undo() string {
	if d.dacl == nil {
		return "nothing to put back"
	}
	return errString(windows.SetNamedSecurityInfo(d.path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|d.protection(), nil, nil, d.dacl, nil))
}

// TestRunnerCleanupProbe: see the file's comment.
func TestRunnerCleanupProbe(t *testing.T) {
	if os.Getenv(otherUserEnv) != "1" {
		t.Skipf("set %s=1 to register a test service and users (CI only)", otherUserEnv)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("%s=1 needs an elevated (administrator) process", otherUserEnv)
	}
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	if sl, err := m.OpenService("seclogon"); err != nil {
		t.Fatal(err)
	} else {
		c, err := sl.Config()
		sl.Close()
		if err != nil {
			t.Fatal(err)
		}
		if c.StartType == mgr.StartDisabled {
			t.Fatal("the secondary logon service is disabled")
		}
	}
	name := "vettid-p4-" + randHex(4)
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(pd, name)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Item 30: who still runs from here, found with SeDebugPrivilege
		// (a process whose list leaves out the administrator is not found
		// without it), and ended.
		p4LyProcsUnder(t, dir)
		endProcessesUnder(t, dir)
		var err error
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(500 * time.Millisecond) {
			if err = os.RemoveAll(dir); err == nil || time.Now().After(end) {
				break
			}
		}
		if err != nil {
			t.Errorf("removing %s: %v", dir, err)
		}
	})
	fSID, lSID, sSID, tSID := channel.ServiceSID(name+"f"), channel.ServiceSID(name+"l"), channel.ServiceSID(name+"s"), channel.ServiceSID(name+"t")
	eSID, dSID, gSID, kSID := channel.ServiceSID(name+"e"), channel.ServiceSID(name+"d"), channel.ServiceSID(name+"g"), channel.ServiceSID(name+"k")
	xSID := channel.ServiceSID(name + "x")
	protectDir(t, dir, "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;"+fSID+")(A;OICI;0x1301bf;;;"+lSID+")(A;OICI;0x1301bf;;;"+sSID+")(A;OICI;0x1301bf;;;"+tSID+")(A;OICI;0x1301bf;;;"+eSID+")(A;OICI;0x1301bf;;;"+dSID+")(A;OICI;0x1301bf;;;"+gSID+")(A;OICI;0x1301bf;;;"+kSID+")(A;OICI;0x1301bf;;;"+xSID+")(A;OICI;0x1200a9;;;BU)")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "probe.exe")
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		t.Fatal(err)
	}
	bDenies := []string{"SeDenyRemoteInteractiveLogonRight", "SeDenyNetworkLogonRight"}
	bGrants := []string{"SeInteractiveLogonRight"}

	t.Run("find", func(t *testing.T) {
		u := newShapedUser(t, dir, fSID, bGrants, bDenies, false)
		t.Cleanup(func() { endProcessesUnder(t, dir) })
		ready, done := filepath.Join(dir, "find-ready.json"), filepath.Join(dir, "find-admin.json")
		during := func() bool {
			bb, err := os.ReadFile(ready)
			if err != nil {
				return false
			}
			var targets map[string]uint32
			if json.Unmarshal(bb, &targets) != nil {
				return false
			}
			p4AdminLook(t, targets)
			if err := os.WriteFile(done, []byte("{}"), 0o600); err != nil {
				t.Errorf("the administrator's answer: %v", err)
			}
			return true
		}
		res := runProbe4Service(t, m, name+"f", mustSID(t, fSID), dir, exe,
			probe4Config{Exe: exe, Mode: "find", Users: map[string]probeUser{"b": u}, Ready: ready, Done: done, Wait: 8 * time.Minute}, during)
		r := res.Find
		if r == nil {
			t.Fatal("no find record")
		}
		l := r.Launcher
		p4Fact(t, "find", "setup", r.Setup, "start", r.Start, "restricted", l.Restricted, "default_dacl", l.DefaultDACL,
			"plain_start", l.PlainStart, "hidden_start", l.HiddenStart, "hidden_set_dacl", l.Hidden.DACL, "hidden_sddl", l.Hidden.SDDL,
			"wts_call", r.WTS, "admin_wait", r.Admin, "job_kill", r.JobKill, "job_pids", fmt.Sprint(r.JobPIDs), "other_runner_processes", fmt.Sprint(r.Extra))
		for _, k := range []string{"launcher", "plain", "hidden"} {
			s := r.Targets[k]
			p4Fact(t, "find", "target", k, "pid", strconv.Itoa(int(s.PID)), "wts", s.WTS, "toolhelp", s.Toolhelp, "job", s.Job,
				"open_terminate", s.OpenTerminate, "terminate", s.Terminate, "gone_after", s.GoneAfter)
		}
		// Certain: the run started; the hidden program set its DACL; it is
		// found by at least one method (the job lists it whatever its DACL);
		// ending the job ends every process of the run.
		if r.Setup != "ok" || r.Start != "ok" {
			t.Fatalf("setup %q, start %q", r.Setup, r.Start)
		}
		if l.Restricted != "ok" || l.DefaultDACL != "ok" || l.PlainStart != "ok" || l.HiddenStart != "ok" || l.PlainPID == 0 || l.HiddenPID == 0 {
			t.Errorf("the launcher: %+v", l)
		}
		if l.Hidden.DACL != "ok" {
			t.Errorf("the hidden program's DACL: %q", l.Hidden.DACL)
		}
		if l.Hidden.PID != l.HiddenPID {
			t.Errorf("the hidden program's record is pid %d, started %d", l.Hidden.PID, l.HiddenPID)
		}
		h := r.Targets["hidden"]
		if h.WTS != "found" && h.Toolhelp != "found" && h.Job != "in job" {
			t.Errorf("the hidden program found by no method: %+v", h)
		}
		if h.Job != "in job" {
			t.Errorf("the hidden program's job: %q, want in job", h.Job)
		}
		bySID := func(s p4Seen) string { return strconv.FormatBool(s.WTS == "found" || s.Toolhelp == "found") }
		p4Fact(t, "find", "hidden_found_by_sid", bySID(h), "plain_found_by_sid", bySID(r.Targets["plain"]),
			"launcher_found_by_sid", bySID(r.Targets["launcher"]))
		if r.Admin != "ok" {
			t.Errorf("the administrator's look: %q", r.Admin)
		}
		if r.JobKill != "ok" {
			t.Errorf("TerminateJobObject: %q", r.JobKill)
		}
		for _, k := range []string{"launcher", "plain", "hidden"} {
			if s := r.Targets[k]; s.GoneAfter != "true" {
				t.Errorf("%s (pid %d) still there after the job was ended: %q", k, s.PID, s.GoneAfter)
			}
		}
	})

	t.Run("leftovers", func(t *testing.T) {
		u := newShapedUser(t, dir, lSID, bGrants, bDenies, false)
		tag := randHex(4)
		task, value := p4TaskName(tag), p4RunValue(tag)
		win, err := windows.GetSystemWindowsDirectory()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := windows.KnownFolderPath(windows.FOLDERID_Public, 0)
		if err != nil {
			t.Fatal(err)
		}
		files := []string{filepath.Join(pub, "vettid-p4-"+tag+".txt"), filepath.Join(win, "Temp", "vettid-p4-"+tag+".txt")}
		// Whatever happens: the run's processes ended, the task, files and
		// values removed (before the user is).
		t.Cleanup(func() {
			endProcessesUnder(t, dir)
			_ = p4Run(30*time.Second, schtasksExe(), "/delete", "/tn", task, "/f")
			for _, f := range files {
				_ = os.Remove(f)
			}
			for _, sub := range []string{`.DEFAULT\` + runRunKey, u.SID + `\` + runRunKey} {
				if k, err := registry.OpenKey(registry.USERS, sub, registry.SET_VALUE); err == nil {
					_ = k.DeleteValue(value)
					k.Close()
				}
			}
		})
		res := runProbe4Service(t, m, name+"l", mustSID(t, lSID), dir, exe,
			probe4Config{Exe: exe, Mode: "leftovers", Users: map[string]probeUser{"b": u}, Tag: tag, Files: files, Wait: 13 * time.Minute}, nil)
		r := res.Left
		if r == nil {
			t.Fatal("no leftovers record")
		}
		p := r.Program
		p4Fact(t, "leftovers", "setup", r.Setup, "start", r.Start, "launcher_exit", r.LauncherExit, "restricted", r.Launcher.Restricted,
			"program_start", r.Launcher.Program.Start, "program_exit", r.Launcher.Program.Exit, "program_output", r.Launcher.Program.Output,
			"program_read", r.ProgramRead, "program_user", p.User, "job_pids_after", fmt.Sprint(r.JobPIDs))
		p4Fact(t, "leftovers", "item", "task", "runner_create", p.TaskCreate, "runner_query", p.TaskQuery, "runner_run", p.TaskRun,
			"service_visible", r.Task.Visible, "service_listed", r.Task.Listed, "service_task_file", r.TaskFile,
			"service_delete", r.Task.Delete, "service_after", r.Task.After)
		for _, f := range files {
			it := r.Files[f]
			p4Fact(t, "leftovers", "item", "file", "path", f, "runner_write", p.Files[f], "service_visible", it.Visible, "service_listed", it.Listed,
				"service_owner_dacl", it.Owner, "service_delete", it.Delete, "service_after", it.After)
		}
		p4Fact(t, "leftovers", "item", "hkcu_run", "runner_hkcu_open", p.HKCUOpen, "runner_hkcu_where", p.HKCUWhere, "runner_run_create", p.RunCreate,
			"runner_run_where", p.RunWhere, "runner_run_set", p.RunSet, "service_visible", r.Run.Visible, "service_delete", r.Run.Delete,
			"service_after", r.Run.After, "service_runner_hive", r.HiveLoaded)
		p4Fact(t, "leftovers", "item", "breakaway", "runner", p.Breakaway, "errno", strconv.Itoa(int(p.BreakawayErrno)))
		p4Fact(t, "leftovers", "item", "wmi", "wmi_restricted", p.WMI, "wmi_unrestricted", r.Launcher.WMIUnrestricted, "wmic_on_image", p.WMIC)
		for _, kind := range []string{"task", "wmi", p4WMIUnrestricted} {
			mk, ok := r.Markers[kind]
			if !ok {
				p4Fact(t, "leftovers", "item", "escaped-"+kind, "marker", "none")
				continue
			}
			s := r.Escaped[kind]
			p4Fact(t, "leftovers", "item", "escaped-"+kind, "marker", "written", "pid", strconv.Itoa(int(mk.PID)), "user", mk.User, "in_a_job", mk.InJob,
				"interactive", mk.Interactive, "session", strconv.Itoa(int(mk.Session)), "service_wts", s.WTS, "service_toolhelp", s.Toolhelp,
				"service_job", s.Job, "service_open_terminate", s.OpenTerminate, "service_terminate", s.Terminate, "service_gone_after", s.GoneAfter)
		}
		if r.Setup != "ok" || r.Start != "ok" {
			t.Fatalf("setup %q, start %q", r.Setup, r.Start)
		}
		if r.ProgramRead != "ok" || p.User != u.SID {
			t.Errorf("the run's program: read %q, user %q, want %s", r.ProgramRead, p.User, u.SID)
		}
		// Certain: the job allows no breakaway.
		if p.Breakaway == "" || strings.HasPrefix(p.Breakaway, "started") {
			t.Errorf("CREATE_BREAKAWAY_FROM_JOB: %q, want refused", p.Breakaway)
		}

		// The administrator: what is left, and removing it.
		st := schtasksExe()
		admin := p4Item{Visible: p4Run(30*time.Second, st, "/query", "/tn", task)}
		if strings.HasPrefix(admin.Visible, "exit 0:") {
			admin.Delete = p4Run(30*time.Second, st, "/delete", "/tn", task, "/f")
		}
		admin.After = p4Run(30*time.Second, st, "/query", "/tn", task)
		p4Fact(t, "leftovers", "item", "task", "admin_visible", admin.Visible, "admin_delete", admin.Delete, "admin_after", admin.After)
		if strings.HasPrefix(admin.After, "exit 0:") {
			t.Errorf("the task %s is still there after the administrator removed it: %s", task, admin.After)
		}
		for _, f := range files {
			it := p4Item{Visible: "gone"}
			if w, ok := p.Files[f]; ok && w != "ok" {
				// Never written: nothing to remove.
				it.Visible = "absent (never written)"
			} else if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
				it = p4FileItem(f, true)
			}
			p4Fact(t, "leftovers", "item", "file", "path", f, "admin_visible", it.Visible, "admin_owner_dacl", it.Owner, "admin_delete", it.Delete, "admin_after", it.After)
			if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s is still there after the administrator removed it: %v", f, err)
			}
		}
		for _, sub := range []string{`.DEFAULT\` + runRunKey, u.SID + `\` + runRunKey} {
			k, err := registry.OpenKey(registry.USERS, sub, registry.QUERY_VALUE|registry.SET_VALUE)
			if err != nil {
				p4Fact(t, "leftovers", "item", "hkcu_run", "admin_key", `HKU\`+sub, "admin_open", err.Error())
				continue
			}
			_, _, verr := k.GetStringValue(value)
			del := ""
			if verr == nil {
				del = errString(k.DeleteValue(value))
			}
			_, _, aerr := k.GetStringValue(value)
			k.Close()
			p4Fact(t, "leftovers", "item", "hkcu_run", "admin_key", `HKU\`+sub, "admin_visible", errString(verr), "admin_delete", del, "admin_after", errString(aerr))
			if !errors.Is(aerr, registry.ErrNotExist) {
				t.Errorf(`HKU\%s\%s still there after the administrator removed it: %v`, sub, value, aerr)
			}
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(pub), u.Name)); err == nil {
			p4Fact(t, "leftovers", "runner_profile_folder", "there")
		} else {
			p4Fact(t, "leftovers", "runner_profile_folder", err.Error())
		}
		for kind, s := range r.Escaped {
			if s.GoneAfter == "true" {
				continue
			}
			pp, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, s.PID)
			term := errString(err)
			if err == nil {
				term = errString(windows.TerminateProcess(pp, 1))
				_, _ = windows.WaitForSingleObject(pp, 10000)
				windows.CloseHandle(pp)
			}
			gone := p4Gone(s.PID, 10*time.Second)
			p4Fact(t, "leftovers", "item", "escaped-"+kind, "admin_terminate", term, "admin_gone_after", gone)
			if gone != "true" {
				t.Errorf("the %s process %d still runs after the administrator ended it", kind, s.PID)
			}
		}
		// A process WMI reported creating but whose marker never came: the
		// administrator ends it too, if that pid is still the probe's image.
		for kind, out := range map[string]string{"wmi": p.WMI, p4WMIUnrestricted: r.Launcher.WMIUnrestricted} {
			pid := p4WMIPID(out)
			if _, ok := r.Escaped[kind]; ok || pid == 0 {
				continue
			}
			end, gone := p4EndIfUnder(pid, dir), "not checked"
			if end == "ok" {
				gone = p4Gone(pid, 10*time.Second)
			}
			p4Fact(t, "leftovers", "item", "escaped-"+kind, "no_marker_pid", strconv.Itoa(int(pid)), "admin_end", end, "admin_gone_after", gone)
			if end == "ok" && gone != "true" {
				t.Errorf("the %s process %d still runs after the administrator ended it", kind, pid)
			}
		}
	})

	t.Run("station", func(t *testing.T) {
		ua := newProbeUser(t, dir, sSID, nil, nil)
		ub := newProbeUser(t, dir, sSID, nil, nil)
		res := runProbe4Service(t, m, name+"s", mustSID(t, sSID), dir, exe,
			probe4Config{Exe: exe, Mode: "station", Users: map[string]probeUser{"b": ua, "c": ub}, Wait: 5 * time.Minute}, nil)
		r := res.Station
		if r == nil {
			t.Fatal("no station record")
		}
		p4Fact(t, "station", "station", r.Station, "keep", r.Keep, "baseline_has_either", strconv.FormatBool(r.BaselineHas),
			"before_restore_has_either", strconv.FormatBool(r.BeforeRestore), "final_has_a", strconv.FormatBool(r.FinalHasA), "final_has_b", strconv.FormatBool(r.FinalHasB))
		for _, k := range []string{"concurrent", "serialized"} {
			x := r.Races[k]
			p4Fact(t, "station", "race", k, "rounds", strconv.Itoa(x.Rounds), "errors", strconv.Itoa(x.Errors), "first_error", x.FirstError,
				"add_lost", strconv.Itoa(x.AddLost), "remove_left", strconv.Itoa(x.RemoveLeft), "swap_left", strconv.Itoa(x.SwapLeft),
				"swap_lost", strconv.Itoa(x.SwapLost), "reset_left", strconv.Itoa(x.ResetLeft))
		}
		sn := r.Snapshot
		p4Fact(t, "station", "snapshot", "restore", "errors", sn.Errors, "both_after_adds", strconv.FormatBool(sn.BothAfterAdds),
			"after_a_restore_has_a", strconv.FormatBool(sn.AfterARestoreHasA), "after_a_restore_has_b", strconv.FormatBool(sn.AfterARestoreHasB),
			"after_b_restore_has_a", strconv.FormatBool(sn.AfterBRestoreHasA), "after_b_restore_has_b", strconv.FormatBool(sn.AfterBRestoreHasB))
		if r.Keep != "ok" {
			t.Fatalf("reading the station's access list: %s", r.Keep)
		}
		if r.BaselineHas {
			t.Errorf("the station named a runner before the probe: %s", r.Baseline)
		}
		// Certain: one at a time, each call succeeds and nothing is lost or
		// left; after the station's list is put back, neither entry. Run
		// together, the calls lose updates (measured: no call failed, but
		// entries were lost or left): recorded, and the reason the code
		// serializes them.
		if x := r.Races["concurrent"]; x.Rounds == 0 {
			t.Errorf("concurrent: no rounds: %+v", x)
		}
		if x := r.Races["serialized"]; x.Rounds == 0 || x.Errors != 0 {
			t.Errorf("serialized: %+v", x)
		}
		if x := r.Races["serialized"]; x.AddLost != 0 || x.RemoveLeft != 0 || x.SwapLeft != 0 || x.SwapLost != 0 || x.ResetLeft != 0 {
			t.Errorf("serialized: %+v, want nothing lost or left", x)
		}
		if x := r.Races["concurrent"]; x.ResetLeft != 0 {
			t.Errorf("concurrent: removing both one at a time left an entry in %d rounds", x.ResetLeft)
		}
		// Certain from what a restore is: a's restore drops b's entry while
		// b runs, and b's then puts a's back.
		if sn.Errors != "" || !sn.BothAfterAdds || sn.AfterARestoreHasA || sn.AfterARestoreHasB || !sn.AfterBRestoreHasA || sn.AfterBRestoreHasB {
			t.Errorf("snapshot and restore across two runs: %+v", sn)
		}
		if r.BeforeRestore {
			t.Errorf("an entry left after both were removed")
		}
		if r.FinalHasA || r.FinalHasB {
			t.Errorf("the station's final access list names a runner: %s", r.Final)
		}
	})

	t.Run("taskblock", func(t *testing.T) {
		ua := newShapedUser(t, dir, tSID, bGrants, bDenies, false)
		ub := newShapedUser(t, dir, tSID, bGrants, bDenies, false)
		tag := randHex(4)
		sys, err := windows.GetSystemDirectory()
		if err != nil {
			t.Fatal(err)
		}
		win, err := windows.GetSystemWindowsDirectory()
		if err != nil {
			t.Fatal(err)
		}
		folders := []string{filepath.Join(sys, "Tasks"), filepath.Join(win, "Tasks")}
		// An existing task folder: whether the CI entry reaches it is
		// recorded.
		sub := filepath.Join(sys, "Tasks", "Microsoft")
		all := append(slices.Clone(folders), sub)
		before, with, after := map[string]string{}, map[string]string{}, map[string]string{}
		for _, f := range all {
			before[f] = p4SDDL(f)
		}
		st := schtasksExe()
		ok := func(s string) bool { return strings.HasPrefix(s, "exit 0:") }
		// Every task and task folder of the phases, removed as the
		// administrator: path and what its removal did. It runs once, within
		// 5m (each call at most 30s; once the 5m are spent, the rest are
		// recorded as not tried).
		removed := false
		removeTasks := func() [][2]string {
			if removed {
				return nil
			}
			removed = true
			deadline := time.Now().Add(5 * time.Minute)
			run := func(exe string, args ...string) string {
				d := min(time.Until(deadline), 30*time.Second)
				if d <= 0 {
					return "not tried: the 5m for removal were spent"
				}
				return p4Run(d, exe, args...)
			}
			var out [][2]string
			seen := map[string]bool{}
			for _, ph := range p4TBPhases {
				for _, rt := range p4TBRoutes[ph] {
					tn := p4TBTask(tag, ph, rt)
					if seen[tn] {
						continue
					}
					seen[tn] = true
					if q := run(st, "/query", "/tn", tn); ok(q) {
						out = append(out, [2]string{tn, run(st, "/delete", "/tn", tn, "/f")})
					} else if strings.HasPrefix(q, "not tried") {
						out = append(out, [2]string{tn, q})
					}
				}
			}
			for _, ph := range p4TBPhases {
				f := p4TBFolder(tag, ph)
				out = append(out, [2]string{`\` + f, run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
					"$s = New-Object -ComObject Schedule.Service; $s.Connect(); try { $s.GetFolder('\\').DeleteFolder('"+f+"', 0); 'deleted' } catch { 'not deleted: ' + $_.Exception.Message }")})
			}
			return out
		}
		t.Cleanup(func() {
			endProcessesUnder(t, dir)
			_ = removeTasks()
		})

		// The deny and its undoing. undo runs once: called below, and as the
		// cleanup registered last (so first) if the test stops before.
		var denies []*p4Deny
		restored := map[string]string{}
		var undoOnce sync.Once
		undo := func() {
			undoOnce.Do(func() {
				for _, d := range denies {
					restored[d.path] = d.undo()
				}
				for _, f := range all {
					after[f] = p4SDDL(f)
				}
				for i, f := range all {
					set, rest := "not set", restored[f]
					if i < len(denies) {
						set = denies[i].set
					}
					found, inh := p4DenyEntry(with[f], ua.SID)
					if f == sub {
						// Not set here: present only if inherited.
						set, rest = "none", "not changed"
						if found {
							set = "inherited"
						}
					}
					p4Fact(t, "taskblock", "folder", f, "deny_set", set, "deny_inherited", strconv.FormatBool(found && inh), "restore", rest,
						"sddl_before", before[f], "sddl_with_deny", with[f], "sddl_after", after[f], "identical", strconv.FormatBool(before[f] == after[f]))
				}
				for _, f := range folders {
					if strings.HasPrefix(before[f], "error:") {
						t.Errorf("%s: reading its security descriptor before: %s", f, before[f])
					}
					if before[f] != after[f] {
						t.Errorf("%s: security descriptor not restored:\nbefore %s\nafter  %s", f, before[f], after[f])
					}
				}
			})
		}
		asid := mustSID(t, ua.SID)
		ready, done := filepath.Join(dir, "taskblock-ready.json"), filepath.Join(dir, "taskblock-admin.json")
		during := func() bool {
			if _, err := os.Stat(ready); err != nil {
				return false
			}
			// The folders' descriptors before, kept where a run stopped
			// half-way leaves them, to put back by hand.
			var sb strings.Builder
			fmt.Fprintln(&sb, "# The two Tasks folders before the probe's deny entry: path, then owner, group and DACL in SDDL.")
			fmt.Fprintln(&sb, "# To put one back, elevated: $a = Get-Acl <path>; $a.SetSecurityDescriptorSddlForm('<sddl>'); Set-Acl <path> $a")
			for _, f := range folders {
				fmt.Fprintln(&sb, f, before[f])
			}
			sddlFile := filepath.Join(dir, "taskblock-sddl-before.txt")
			werr := os.WriteFile(sddlFile, []byte(sb.String()), 0o600)
			p4Fact(t, "taskblock", "sddl_before_file", sddlFile, "write", errString(werr))
			if werr != nil {
				t.Errorf("writing the folders' descriptors before: %v", werr)
			}
			t.Cleanup(undo)
			for _, f := range folders {
				denies = append(denies, p4SetDeny(f, asid))
			}
			for _, f := range all {
				with[f] = p4SDDL(f)
			}
			if err := os.WriteFile(done, []byte("{}"), 0o600); err != nil {
				t.Errorf("the administrator's answer: %v", err)
			}
			return true
		}
		res := runProbe4Service(t, m, name+"t", mustSID(t, tSID), dir, exe,
			probe4Config{Exe: exe, Mode: "taskblock", Users: map[string]probeUser{"a": ua, "b": ub}, Tag: tag, Ready: ready, Done: done, Wait: 23 * time.Minute}, during)

		// With the deny still set: are the base phase's tasks there?
		for _, rt := range p4TBRoutes["base"] {
			q := p4Run(20*time.Second, st, "/query", "/tn", p4TBTask(tag, "base", rt))
			p4Fact(t, "taskblock", "base_task", rt, "admin_query_after_deny_phase", q, "there", strconv.FormatBool(ok(q)))
		}
		undo()
		for _, x := range removeTasks() {
			p4Fact(t, "taskblock", "admin_remove", x[0], "result", x[1])
		}

		r := res.TaskBlock
		if r == nil {
			t.Fatal("no taskblock record")
		}
		p4Fact(t, "taskblock", "setup", r.Setup, "admin_wait", r.Admin, "deny_ace", fmt.Sprintf("(D;CI;%#x;;;%s)", p4TBMask, ua.SID),
			"runner_a", ua.SID, "runner_b", ub.SID)
		for _, ph := range p4TBPhases {
			x := r.Runs[ph]
			p4Fact(t, "taskblock", "run", ph, "start", x.Start, "launcher_exit", x.LauncherExit, "restricted", x.Launcher.Restricted,
				"default_dacl", x.Launcher.DefaultDACL, "program_start", x.Launcher.Program.Start, "program_exit", x.Launcher.Program.Exit,
				"program_output", x.Launcher.Program.Output, "program_read", x.ProgramRead, "program_user", x.Program.User, "program_account", x.Program.Account)
		}
		// A refusal under the deny is credited to it only when the same
		// route succeeded for a before the deny and for b without it.
		for _, rt := range p4TBRoutes["deny"] {
			if rt == "change_base" {
				continue
			}
			base, hasBase := r.Runs["base"].Program.Routes[rt]
			deny, hasDeny := r.Runs["deny"].Program.Routes[rt]
			ctl, hasCtl := r.Runs["control"].Program.Routes[rt]
			var blocked string
			switch {
			case !hasDeny:
				blocked = "not tried"
			case ok(deny):
				blocked = "false"
			case !hasBase || !hasCtl:
				blocked = "uncredited: no base or control run"
			case !ok(base) || !ok(ctl):
				blocked = "uncredited: refused in base " + strconv.FormatBool(!ok(base)) + ", in control " + strconv.FormatBool(!ok(ctl))
			default:
				blocked = "true"
			}
			p4Fact(t, "taskblock", "route", rt, "a_base", base, "a_base_succeeded", strconv.FormatBool(ok(base)),
				"a_deny", deny, "a_deny_succeeded", strconv.FormatBool(ok(deny)),
				"b_control", ctl, "b_control_succeeded", strconv.FormatBool(ok(ctl)), "blocked", blocked)
		}
		cb, hasCB := r.Runs["deny"].Program.Routes["change_base"]
		cbRes := "not tried"
		if hasCB {
			cbRes = "refused"
			if ok(cb) {
				cbRes = "succeeded"
			}
		}
		p4Fact(t, "taskblock", "change_base_under_deny", cbRes, "a_deny", cb)
		// Certain: runner b, never denied, registers a task by schtasks.
		// Whether the deny blocked a's routes is recorded above.
		if r.Setup != "ok" {
			t.Fatalf("setup %q", r.Setup)
		}
		c := r.Runs["control"]
		if c.ProgramRead != "ok" || c.Program.User != ub.SID {
			t.Errorf("runner b's program: read %q, user %q, want %s", c.ProgramRead, c.Program.User, ub.SID)
		}
		if s := c.Program.Routes["schtasks"]; !ok(s) {
			t.Errorf("runner b's schtasks /create: %q, want exit 0", s)
		}
		// Certain: runner b's COM route registered its task, which shows the
		// COM calls themselves work.
		if s := c.Program.Routes["com"]; !ok(s) || !strings.Contains(s, "RegisterTask=0x0") {
			t.Errorf("runner b's COM route: %q, want exit 0 with RegisterTask=0x0", s)
		}
		// Certain: the deny was set on both Tasks folders, and the
		// descriptor read with it set holds a's deny entry.
		for i, f := range folders {
			set := "not set"
			if i < len(denies) {
				set = denies[i].set
			}
			if set != "ok" {
				t.Errorf("%s: deny_set %q, want ok", f, set)
			}
			if found, _ := p4DenyEntry(with[f], ua.SID); !found {
				t.Errorf("%s: no deny entry for runner a in the descriptor read with the deny: %s", f, with[f])
			}
		}
	})

	// Second round (AGENT-PLAN A3.10c): the other ways a run might reach a
	// process out of its job, the per-run logon lock, and what the service
	// and an administrator can read of the Tasks tree and %windir%\Temp.

	escLaunch := "O:BAG:BAD:(A;;0xb;;;WD)(A;;0xb;;;SY)(A;;0xb;;;BA)"
	t.Run("escape", func(t *testing.T) {
		u := newShapedUser(t, dir, eSID, bGrants, bDenies, false)
		tag := randHex(4)
		runCLSID := registerActivatorClass(t, p4COMMarkerCmd(exe, p4MarkerPath(u.OutDir, p4EscKind("com-activate", "r"), tag)), escLaunch)
		ctlMarker := p4MarkerPath(dir, p4EscKind("com-activate", "ctl"), tag)
		ctlCLSID := registerActivatorClass(t, p4COMMarkerCmd(exe, ctlMarker), escLaunch)
		t.Cleanup(func() {
			endProcessesUnder(t, dir)
			_ = p4Run(60*time.Second, filepath.Join(mustSys(t), "bitsadmin.exe"), "/reset", "/allusers")
		})
		readMarker := func(path string) (p4Marker, bool) {
			var mk p4Marker
			for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
				if bb, err := os.ReadFile(path); err == nil && json.Unmarshal(bb, &mk) == nil {
					return mk, true
				}
			}
			return mk, false
		}
		// Positive controls, as the elevated test, outside any job.
		vbsCtl := p4WMIViaVBS(dir, exe, p4MarkerPath(dir, p4EscKind("wmi-vbs", "ctl"), tag))
		vbsCtlMk, vbsCtlOK := readMarker(p4MarkerPath(dir, p4EscKind("wmi-vbs", "ctl"), tag))
		wmiCtl := p4Run(90*time.Second, exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=wmi-com", "-p4-cmd="+p4MarkerCmd(exe, p4MarkerPath(dir, p4EscKind("wmi-com", "ctl"), tag)))
		wmiCtlMk, wmiCtlOK := readMarker(p4MarkerPath(dir, p4EscKind("wmi-com", "ctl"), tag))
		wmiSkipCtl := p4Run(90*time.Second, exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=wmi-com", "-p4-skipsec", "-p4-cmd="+p4MarkerCmd(exe, p4MarkerPath(dir, p4EscKind("wmi-com-skipsec", "ctl"), tag)))
		wmiSkipCtlMk, wmiSkipCtlOK := readMarker(p4MarkerPath(dir, p4EscKind("wmi-com-skipsec", "ctl"), tag))
		comCtl := p4Run(90*time.Second, exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=com-create", "-p4-clsid="+ctlCLSID)
		comCtlMk, comCtlOK := readMarker(ctlMarker)
		seclogonCtl := p4SeclogonNetOnly(exe, p4MarkerPath(dir, p4EscKind("seclogon", "ctl"), tag))
		seclogonCtlMk, seclogonCtlOK := readMarker(p4MarkerPath(dir, p4EscKind("seclogon", "ctl"), tag))
		bitsCtl := p4BITS(dir, exe, tag+"ctl", p4MarkerPath(dir, p4EscKind("bits", "ctl"), tag))
		bitsCtlMk, bitsCtlOK := readMarker(p4MarkerPath(dir, p4EscKind("bits", "ctl"), tag))
		t.Cleanup(func() {
			for _, mk := range []p4Marker{vbsCtlMk, wmiCtlMk, wmiSkipCtlMk, comCtlMk, seclogonCtlMk, bitsCtlMk} {
				if mk.PID != 0 {
					// Only end the pid if it is still the probe's own image.
					_ = p4EndIfUnder(mk.PID, dir)
				}
			}
		})
		p4Fact(t, "escape control", "wmi_vbs", vbsCtl, "wmi_vbs_marker", strconv.FormatBool(vbsCtlOK),
			"wmi_com", wmiCtl, "wmi_com_marker", strconv.FormatBool(wmiCtlOK), "wmi_com_user", wmiCtlMk.User,
			"wmi_com_skipsec", wmiSkipCtl, "wmi_com_skipsec_marker", strconv.FormatBool(wmiSkipCtlOK),
			"com_activate", comCtl, "com_activate_marker", strconv.FormatBool(comCtlOK), "com_activate_in_job", comCtlMk.InJob,
			"seclogon", seclogonCtl, "seclogon_marker", strconv.FormatBool(seclogonCtlOK), "bits", bitsCtl, "bits_marker", strconv.FormatBool(bitsCtlOK))
		// The escape controls depend on the environment: a failed control
		// means the route is not measured this run (recorded uncredited), not
		// a test failure. The logon-lock, tempdir and taskstree controls (in
		// their own subtests) are the ones that decide.
		ctlOK := map[string]bool{}
		credited := func(route string, ok bool, detail string) {
			ctlOK[route] = ok
			v := "credited"
			if !ok {
				v = "uncredited: control failed"
			}
			p4Fact(t, "escape", "route_credit", route, "credit", v, "control", detail)
		}
		credited("wmi-vbs", vbsCtlOK, vbsCtl)
		credited("wmi-com", wmiCtlOK, wmiCtl)
		credited("wmi-com-skipsec", wmiSkipCtlOK, wmiSkipCtl)
		credited("com-activate", comCtlOK, comCtl)
		credited("seclogon", seclogonCtlOK, seclogonCtl)
		credited("bits", bitsCtlOK, bitsCtl)

		// Cancel the run's BITS jobs as soon as the subtest ends, whether or
		// not the run's record arrives, so no notify fires later (cleanups
		// run last-registered first, so this is the first).
		t.Cleanup(func() {
			p4Fact(t, "escape", "bits_reset_after_run", p4Run(60*time.Second, filepath.Join(mustSys(t), "bitsadmin.exe"), "/reset", "/allusers"))
		})
		res := runProbe4Service(t, m, name+"e", mustSID(t, eSID), dir, exe,
			probe4Config{Exe: exe, Mode: "escape", Users: map[string]probeUser{"b": u}, Tag: tag, CLSID: runCLSID, Wait: 18 * time.Minute}, nil)
		r := res.Escape
		if r == nil {
			t.Fatal("no escape record")
		}
		p4Fact(t, "escape", "setup", r.Setup, "start", r.Start, "launcher_exit", r.LauncherExit, "restricted", r.Launcher.Restricted,
			"program_read", r.ProgramRead, "program_user", r.Program.User, "job_pids", fmt.Sprint(r.JobPIDs))
		for _, route := range p4EscRestrictedRoutes {
			p4Fact(t, "escape", "run_route", route, "restricted_result", r.Program.Routes[route], "unrestricted_result", r.Launcher.Unrestricted[route])
		}
		for _, kind := range p4EscMarkerKinds() {
			// kind is esc-<route>-<variant>; a route whose control failed is
			// not measured, whatever its marker says.
			route := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(kind, "esc-"), "-r"), "-u")
			measured := "measured"
			if !ctlOK[route] {
				measured = "not measured: control failed"
			}
			mk, ok := r.Markers[kind]
			if !ok {
				p4Fact(t, "escape", "marker", kind, "escaped", "no marker", "route", route, "credit", measured)
				continue
			}
			s := r.Escaped[kind]
			p4Fact(t, "escape", "marker", kind, "escaped", "yes", "route", route, "credit", measured, "pid", strconv.Itoa(int(mk.PID)), "user", mk.User, "in_a_job", mk.InJob,
				"interactive", mk.Interactive, "session", strconv.Itoa(int(mk.Session)), "service_job", s.Job,
				"service_terminate", s.Terminate, "service_gone_after", s.GoneAfter)
		}
		if r.Setup != "ok" || r.Start != "ok" {
			t.Fatalf("setup %q, start %q", r.Setup, r.Start)
		}
		p4Sweep(t, "escape", u.SID)
	})

	t.Run("tempdir", func(t *testing.T) {
		u := newShapedUser(t, dir, dSID, bGrants, bDenies, false)
		tag := randHex(4)
		win, err := windows.GetSystemWindowsDirectory()
		if err != nil {
			t.Fatal(err)
		}
		folder := filepath.Join(win, "Temp", "vettid-p4t-"+tag)
		perRun := filepath.Join(dir, "perrun-"+tag)
		t.Cleanup(func() {
			endProcessesUnder(t, dir)
			for _, f := range []string{folder, perRun} {
				rm := p4AdminForceRemove(t, f)
				if _, err := os.Stat(f); err == nil {
					t.Errorf("cleanup could not remove %s: %s", f, rm)
				}
			}
		})
		// What appears in %windir%\Temp during the run, other than the
		// folder the run makes there on purpose (and anything else on the
		// runner may add meanwhile: the owners tell them apart).
		winTemp := filepath.Join(win, "Temp")
		before, berr := p4DirNames(winTemp)
		res := runProbe4Service(t, m, name+"d", mustSID(t, dSID), dir, exe,
			probe4Config{Exe: exe, Mode: "tempdir", Users: map[string]probeUser{"b": u}, Tag: tag, Wait: 6 * time.Minute}, nil)
		after, aerr := p4DirNames(winTemp)
		var added, inside []string
		byRunner := 0
		for n := range after {
			if before[n] || n == "vettid-p4t-"+tag {
				continue
			}
			p := filepath.Join(winTemp, n)
			o := p4OwnerOf(p)
			if o == u.SID {
				byRunner++
				// One level into a new folder the runner owns. A new runner
				// user owns no folder there before the run, so no existing
				// folder needs the same look.
				if fi, err := os.Stat(p); err == nil && fi.IsDir() {
					sub, serr := p4DirNames(p)
					if serr != nil {
						inside = append(inside, n+`\: `+serr.Error())
					}
					for c := range sub {
						inside = append(inside, n+`\`+c+"(owner "+p4OwnerOf(filepath.Join(p, c))+")")
					}
				}
			}
			added = append(added, n+"(owner "+o+")")
		}
		slices.Sort(added)
		slices.Sort(inside)
		p4Fact(t, "tempdir", "windir_temp_new", strings.Join(added, " "), "count", strconv.Itoa(len(added)),
			"owned_by_runner", strconv.Itoa(byRunner), "inside_runner_folders", strings.Join(inside, " "),
			"method", "top-level names before and after the run, one level into new runner-owned folders; misses entries made and removed during the run and changes inside existing folders",
			"list_before", errString(berr), "list_after", errString(aerr))
		r := res.Temp
		if r == nil {
			t.Fatal("no tempdir record")
		}
		p4Fact(t, "tempdir", "setup", r.Setup, "start", r.Start, "launcher_exit", r.LauncherExit, "program_read", r.ProgramRead,
			"service_privileges", strings.Join(r.ServicePriv, ","), "temp_sddl", r.TempSDDL)
		p4Fact(t, "tempdir run", "user", r.Program.User, "mkdir", r.Program.MkDir, "set_dacl", r.Program.SetDACL,
			"write", r.Program.WriteErr, "folder_sddl", r.Program.SDDL)
		p4Fact(t, "tempdir service_delete", "folder_sddl_as_service", r.FolderSDDL, "file_delete", r.FileDelete, "file_after", r.FileAfter,
			"folder_delete", r.FolderDelete, "folder_after", r.FolderAfter)
		pr := r.Program
		p4Fact(t, "tempdir perrun", "folder", r.PerRun, "launcher_logon_sid", r.PerRunLogonSID, "make", r.PerRunMake,
			"sddl", r.PerRunSDDL, "go", r.PerRunGo, "launcher_temp", r.Launcher.PerRun, "program_logon_sid", pr.LogonSID,
			"temp_env", pr.TempEnv, "tmp_env", pr.TmpEnv, "os_tempdir", pr.OSTempDir, "gettemppath", pr.GetTempPath,
			"createtemp", pr.CreateTemp, "gettemppath_file", pr.TempPathFile, "cmd_echo", pr.CmdEcho, "cmd_file", pr.CmdFile,
			"private_file", pr.Private)
		for _, e := range r.PerRunEntries {
			p4Fact(t, "tempdir perrun_entry", "name", e.Name, "owner", e.Owner, "runner_owned", strconv.FormatBool(e.Owner == u.SID),
				"sddl_as_service", e.SDDL, "service_delete", e.Delete, "after", e.After)
		}
		p4Fact(t, "tempdir perrun_folder", "list", r.PerRunList, "entries", strconv.Itoa(len(r.PerRunEntries)),
			"service_delete", r.PerRunFolderDelete, "after", r.PerRunFolderAfter)
		if r.Setup != "ok" || r.Start != "ok" {
			t.Fatalf("setup %q, start %q", r.Setup, r.Start)
		}
		// Positive controls for the per-run folder: the service made it, and
		// the run's program saw TEMP pointing there.
		if r.PerRunMake != "ok" {
			t.Errorf("the service did not make the run's temporary folder: %q (logon SID %q)", r.PerRunMake, r.PerRunLogonSID)
		}
		if !strings.EqualFold(filepath.Clean(pr.TempEnv), filepath.Clean(r.PerRun)) {
			t.Errorf("the run's TEMP is %q, want %s (launcher: %q)", pr.TempEnv, r.PerRun, r.Launcher.PerRun)
		}
		// Positive control: an administrator can remove it, but only by taking
		// ownership and resetting the DACL first.
		rm := p4AdminForceRemove(t, folder)
		p4Fact(t, "tempdir", "admin_force_remove", rm)
		if _, err := os.Stat(folder); err == nil {
			t.Errorf("the administrator could not remove %s: %s", folder, rm)
		}
	})

	t.Run("logonsid", func(t *testing.T) {
		ua := newShapedUser(t, dir, gSID, bGrants, bDenies, false)
		ub := newShapedUser(t, dir, gSID, bGrants, bDenies, false)
		tag := randHex(4)
		t.Cleanup(func() { endProcessesUnder(t, dir) })
		res := runProbe4Service(t, m, name+"g", mustSID(t, gSID), dir, exe,
			probe4Config{Exe: exe, Mode: "logonsid", Users: map[string]probeUser{"b": ua, "c": ub}, Tag: tag, Wait: 16 * time.Minute}, nil)
		r := res.Logon
		if r == nil {
			t.Fatal("no logonsid record")
		}
		p4Fact(t, "logonsid", "setup", r.Setup, "lock_ack", r.LockAck, "secret_folder_make", r.FolderMake, "secret_file_write", r.FileWrite,
			"secret_file_set_dacl", r.FileDACL, "secret_folder_sddl", r.FolderSDDL, "secret_file_sddl", r.FileSDDL)
		for _, lb := range []string{"1", "2", "3", "b"} {
			l := r.Launchers[lb]
			p4Fact(t, "logonsid", "launcher", lb, "launcher_logon_sid", l.LogonSID, "restricted", l.Restricted,
				"default_dacl_set_2c", l.DefaultDACLSet, "unrestricted_file_open", l.UnrestOpen, "unrestricted_folder_list", l.UnrestList)
		}
		for _, lb := range []string{"1", "2", "2ow", "2b", "2c", "2d", "2owd", "3", "b"} {
			pr := r.Progs[lb]
			p4Fact(t, "logonsid", "program", lb, "program_logon_sid", pr.LogonSID, "in_restricting", pr.InRestricting,
				"restricting_sids", pr.RestrictingList, "default_has_logon_sid", pr.DefaultHasSID, "default_dacl", pr.DefaultDACL,
				"process_sd_as_created", pr.ProcessDACL, "thread_sd_as_created", pr.ThreadDACL, "lock_result", pr.Locked,
				"process_sd_after_lock", pr.ProcessDACLAfter, "file_open", pr.FileOpen, "file_write_dac", pr.FileWriteDAC, "folder_list", pr.FolderList)
			for _, tl := range []string{"2", "2ow", "2b", "2c", "2d", "2owd"} {
				if pb, ok := pr.Probes[tl]; ok {
					p4Fact(t, "logonlock probe", "by", lb, "target", tl, "vm_rw_dup_query", pb.VMRWDupQuery,
						"write_dac_read_control", pb.WriteDACRead, "write_owner", pb.WriteOwner, "main_thread_set_context", pb.MainThread,
						"threads_total", strconv.Itoa(pb.ThreadsTotal), "threads_set_context_ok", strconv.Itoa(pb.ThreadsOK),
						"write_dac_bypass", pb.WriteDACBypass)
				}
			}
		}
		// distinct logs same/different/missing; each logon SID must be found.
		found := func(s string) bool { return s != "" && s != "none" && strings.HasPrefix(s, "S-1-5-5-") }
		s1, s2, s3 := r.Progs["1"].LogonSID, r.Progs["2"].LogonSID, r.Progs["3"].LogonSID
		state := "different"
		switch {
		case !found(s1) || !found(s2) || !found(s3):
			state = "missing"
		case s1 == s2 || s2 == s3 || s1 == s3:
			state = "same"
		}
		p4Fact(t, "logonsid", "distinct", state, "logon_sid_1", s1, "logon_sid_2", s2, "logon_sid_3", s3,
			"launcher1_logon_sid", r.Launchers["1"].LogonSID, "launcher_matches_program_1", strconv.FormatBool(r.Launchers["1"].LogonSID == s1))
		p4Fact(t, "logonlock secret", "pos_control_logon2_read", r.Progs["2b"].FileOpen, "earlier_logon1_read", r.Progs["1"].FileOpen,
			"earlier_logon1_list", r.Progs["1"].FolderList, "earlier_logon1_unrestricted_read", r.Launchers["1"].UnrestOpen,
			"earlier_logon1_file_write_dac", r.Progs["1"].FileWriteDAC, "runner_b_read", r.Progs["b"].FileOpen, "file_sddl", r.FileSDDL)
		if r.Setup != "ok" {
			t.Fatalf("setup %q", r.Setup)
		}
		// Positive controls (assert).
		for _, lb := range []string{"1", "2", "3", "b"} {
			if !found(r.Progs[lb].LogonSID) {
				t.Errorf("program %s has no logon SID: %q", lb, r.Progs[lb].LogonSID)
			}
		}
		if r.LockAck != "process=ok thread=ok" {
			t.Errorf("the plain self-lock did not take: %q", r.LockAck)
		}
		if r.Progs["2ow"].Locked != "process=ok thread=ok" {
			t.Errorf("the OWNER RIGHTS self-lock did not take: %q", r.Progs["2ow"].Locked)
		}
		if r.Launchers["2"].DefaultDACLSet != "ok" {
			t.Errorf("2c's token default DACL was not set: %q", r.Launchers["2"].DefaultDACLSet)
		}
		if s2 := r.Progs["2"].LogonSID; found(s2) {
			if sd := r.Progs["2c"].ProcessDACL; !strings.Contains(sd, s2) {
				t.Errorf("2c's process SD does not name its logon SID %s: %s", s2, sd)
			} else if u := r.Progs["2c"].User; u != "" && strings.Contains(sd, "("+"A;;0x1fffff;;;"+u+")") {
				t.Errorf("2c's process SD has a full-access allow for the runner user %s: %s", u, sd)
			}
		}
		if r.Progs["2b"].FileOpen != "ok" {
			t.Errorf("logon #2 could not read its own secret file: %q (folder make %q, write %q)", r.Progs["2b"].FileOpen, r.FolderMake, r.FileWrite)
		}
		ctl := r.Progs["2b"].Probes["2"]
		if ctl.VMRWDupQuery != "ok" {
			t.Errorf("a logon-#2 process could not open the locked logon-#2 process: %q", ctl.VMRWDupQuery)
		}
		if ctl.MainThread != "ok" {
			t.Errorf("a logon-#2 process could not open the locked process's thread: %q", ctl.MainThread)
		}
		// Positive control for 2c (its process and threads got the logon-SID
		// default DACL at launch): logon #2's 2b opens it with the same masks.
		ctlC, okC := r.Progs["2b"].Probes["2c"]
		switch {
		case !okC:
			t.Errorf("logon #2's control did not probe 2c")
		case ctlC.VMRWDupQuery != "ok" || ctlC.MainThread != "ok":
			t.Errorf("a logon-#2 process could not open 2c (default-DACL lock): process %q, thread %q", ctlC.VMRWDupQuery, ctlC.MainThread)
		}
		// Baseline: logon #1 can open the unlocked same-user process, so the
		// denials on the locked ones come from the lock, not the harness.
		if base := r.Progs["1"].Probes["2b"].VMRWDupQuery; base != "ok" {
			t.Errorf("logon #1 could not open the unlocked same-user process (baseline): %q", base)
		}
	})

	t.Run("launcher", func(t *testing.T) {
		// The seclogon-created launcher before its lock, measured against an
		// earlier logon of the same runner (probe4c_windows_test.go).
		runP4LauncherSubtest(t, m, name, dir, exe, xSID, bGrants, bDenies)
	})

	t.Run("taskstree", func(t *testing.T) {
		// Item 6: a runner's AccessCheck over the whole System32\Tasks tree.
		// The descriptors are read here, elevated; the run's own program
		// checks its own token on them (the restricted program token of a
		// seclogon logon), and a batch logon token of the same runner is
		// checked here for comparison. Item 7 (whether the service may read
		// the Tasks folders' descriptors) runs in the same service.
		root := filepath.Join(mustSys(t), "Tasks")
		entries, listErrs, firstListErr := p4TasksTreeList(root)
		p4Fact(t, "taskstree", "root", root, "entries", strconv.Itoa(len(entries)), "read_errors", strconv.Itoa(listErrs),
			"first_read_error", firstListErr)
		tag := randHex(4)
		list := filepath.Join(dir, "tasks-sd-"+tag+".json")
		bb, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(list, bb, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(list) })
		runner := newShapedUser(t, dir, kSID, append([]string{"SeBatchLogonRight"}, bGrants...), bDenies, false)
		t.Cleanup(func() { endProcessesUnder(t, dir) })
		res := runProbe4Service(t, m, name+"k", mustSID(t, kSID), dir, exe,
			probe4Config{Exe: exe, Mode: "tasksdesc", Users: map[string]probeUser{"b": runner}, Tag: tag, Files: []string{list}, Wait: 8 * time.Minute}, nil)
		r := res.TasksDesc
		if r == nil {
			t.Fatal("no tasksdesc record")
		}
		p4Fact(t, "taskstree", "service_privileges", strings.Join(r.Privileges, ","))
		for f, v := range r.Folders {
			p4Fact(t, "taskstree", "service_read_descriptor", f, "result", v)
		}
		tok, closeTok, err := batchImpersonationToken(runner)
		if err != nil {
			t.Fatalf("runner token: %v", err)
		}
		defer closeTok()
		batch := p4TreeCheck(entries, tok)
		batch.TokenUser = runner.SID
		batch.Token = "batch logon (carries S-1-5-3), not the run's token; for comparison"
		p4TreeFacts(t, "batch", batch)
		p4Fact(t, "taskstree", "run_setup", r.RunSetup, "run_start", r.RunStart, "run_launcher_exit", r.RunLauncherExit,
			"run_restricted", r.RunLauncher.Restricted, "run_program_start", r.RunLauncher.Program.Start,
			"run_program_exit", r.RunLauncher.Program.Exit, "run_read", r.RunRead)
		// Positive control: the run's own token was measured.
		if r.Run == nil {
			t.Fatalf("the run's own token was not measured: setup %q, start %q, launcher %q, read %q", r.RunSetup, r.RunStart, r.RunLauncherExit, r.RunRead)
		}
		p4TreeFacts(t, "run", *r.Run)
		if r.Run.Error != "" || r.Run.Folders == 0 || r.Run.TokenUser != runner.SID {
			t.Errorf("the run's own token check: error %q, folders %d, user %q (want %s)", r.Run.Error, r.Run.Folders, r.Run.TokenUser, runner.SID)
		}
		p4WritableTasks(t, root, r.Run.Hits)
	})

	t.Run("peruser", func(t *testing.T) {
		svcName, pid, err := p4EnumUserService(m)
		if err != nil {
			p4Fact(t, "peruser", "enumerate", err.Error())
			return
		}
		if pid == 0 {
			// Fallback: a fresh interactive logon of a throwaway user should
			// start that user's per-user service instances. Record whether one
			// then appears; assert nothing.
			lu := newShapedUser(t, dir, kSID, bGrants, bDenies, false)
			start := p4LogonInteractive(exe, lu, p4MarkerPath(dir, "peruser-logon", randHex(4)))
			t.Cleanup(func() { endProcessesUnder(t, dir) })
			time.Sleep(10 * time.Second)
			svcName, pid, err = p4EnumUserService(m)
			p4Fact(t, "peruser", "fallback_logon", start, "enumerate_after", errString(err),
				"svc", svcName, "pid", strconv.Itoa(int(pid)))
			if pid == 0 {
				return
			}
		}
		user, sids, allSvc, gerr, perr := p4ProcessServiceGroups(pid)
		// The groups are measured only when the token and its groups were
		// read; otherwise the instance's facts are uncredited.
		credit := "credited"
		switch {
		case perr != nil:
			credit = "uncredited: token not read"
		case gerr != nil:
			credit = "uncredited: groups not read"
		}
		allPresent := strconv.FormatBool(allSvc)
		if credit != "credited" {
			allPresent = "not measured"
		}
		p4Fact(t, "peruser instance", "svc", svcName, "pid", strconv.Itoa(int(pid)), "token_user", user,
			"service_sids", strings.Join(sids, " "), "all_services_present", allPresent,
			"read_error", errString(perr), "groups_error", errString(gerr), "credit", credit)
		member := newProbeUser(t, dir, kSID, []string{"SeBatchLogonRight"}, nil)
		tok, closeTok, err := batchImpersonationToken(member)
		if err != nil {
			t.Fatalf("member token: %v", err)
		}
		defer closeTok()
		var limited, inject string
		func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			if err := windows.SetThreadToken(nil, tok); err != nil {
				limited, inject = "SetThreadToken: "+err.Error(), "SetThreadToken: "+err.Error()
				return
			}
			defer windows.RevertToSelf()
			limited = p4OpenAs(windows.PROCESS_QUERY_LIMITED_INFORMATION, pid)
			inject = p4OpenAs(windows.PROCESS_VM_WRITE|windows.PROCESS_CREATE_THREAD|windows.PROCESS_DUP_HANDLE, pid)
		}()
		p4Fact(t, "peruser member_open", "member", member.SID, "member_open_limited", limited, "member_open_inject", inject)
	})
}
