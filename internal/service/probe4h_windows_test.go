//go:build windows

package service

// AGENT-PLAN §6 A3.10c, round 5b-2's last items, variant j on z's path
// (LogonUser batch, a service-set default list, CreateProcessAsUser):
//
//   - Item 24: the launcher is created already in its job
//     (PROC_THREAD_ATTRIBUTE_JOB_LIST), with a batch token, suspended;
//     IsProcessInJob is read before the resume.
//   - Item 25: a desktop of its own whose only runner entry is the run's
//     logon SID (0x83), and the window station's entry moved from the
//     runner's user SID to the logon SID (0x20060). Do user32 and ole32
//     still start in the launcher and its program? Logon #1 (the same
//     runner, another logon) tries to open both, before (control) and
//     after the move. j runs last: the station's runner entry is not
//     given back (the service restores the whole list at its end).
//   - Standard handles: the launcher's standard output and error are a
//     pipe's write end, an inheritable duplicate made for this one call
//     and named in PROC_THREAD_ATTRIBUTE_HANDLE_LIST with
//     STARTF_USESTDHANDLES; the service reads what the launcher writes.

import (
	"errors"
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
)

// p4AttrJobList is PROC_THREAD_ATTRIBUTE_JOB_LIST (x/sys/windows lacks
// it).
const p4AttrJobList = 0x0002000D

var (
	procOpenWindowStationW = moduser32.NewProc("OpenWindowStationW")
	procCreateWindowExW    = moduser32.NewProc("CreateWindowExW")
	procDestroyWindow      = moduser32.NewProc("DestroyWindow")
	procCoInitializeEx     = windows.NewLazySystemDLL("ole32.dll").NewProc("CoInitializeEx")
	procCoUninitialize     = windows.NewLazySystemDLL("ole32.dll").NewProc("CoUninitialize")
)

// p4LhUI starts user32 (a window on this thread's desktop) and ole32
// (CoInitializeEx) in this process, on one OS thread. A DLL that fails to
// load or a panic is recorded, not raised.
func p4LhUI() (res string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer func() {
		if p := recover(); p != nil {
			res = fmt.Sprintf("panic: %v", p)
		}
	}()
	if err := moduser32.Load(); err != nil {
		return "user32: " + err.Error()
	}
	if err := procCreateWindowExW.Find(); err != nil {
		return "user32 CreateWindowExW: " + err.Error()
	}
	if err := procCoInitializeEx.Find(); err != nil {
		return "ole32: " + err.Error()
	}
	cls, _ := windows.UTF16PtrFromString("STATIC")
	hwnd, _, e := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(cls)), 0, 0, 0, 0, 10, 10, 0, 0, 0, 0)
	user32 := "CreateWindowEx ok"
	if hwnd == 0 {
		user32 = "CreateWindowEx: " + e.Error()
	} else {
		procDestroyWindow.Call(hwnd)
	}
	hr, _, _ := procCoInitializeEx.Call(0, 0 /* COINIT_MULTITHREADED */)
	ole32 := fmt.Sprintf("CoInitializeEx hr %#x", uint32(hr))
	if int32(hr) >= 0 {
		procCoUninitialize.Call()
	}
	return user32 + "; " + ole32
}

// p4LhLauncher is variant j's launcher record.
type p4LhLauncher struct {
	PID       uint32 `json:"pid"`
	LogonSID  string `json:"logon_sid"`
	UI        string `json:"ui"`
	Stdout    string `json:"stdout_write"`
	ProgStart string `json:"program_start"`
	ProgPID   uint32 `json:"program_pid,omitempty"`
	Done      bool   `json:"done"`
}

// runP4LhLauncher is variant j's launcher: it writes to its standard
// output, starts user32 and ole32, and starts its program (which does the
// same) as z's launcher does.
func runP4LhLauncher() int {
	self := windows.GetCurrentProcessToken()
	rec := p4LhLauncher{PID: windows.GetCurrentProcessId(), LogonSID: logonSIDOf(self)}
	_, err := fmt.Fprintln(os.Stdout, "p4j launcher "+strconv.Itoa(int(rec.PID)))
	rec.Stdout = errString(err)
	os.Stdout.Close()
	os.Stderr.Close()
	rec.UI = p4LhUI()
	restricted, rs, _ := restrictedForService(*p4SvcSID)
	if restricted == 0 {
		rec.ProgStart = rs
	} else {
		out := filepath.Join(filepath.Dir(*p4Out), "launcherx-prog-j.json")
		pi, err := startSuspended(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=launcherx-prog -p4-out="%s" -p4-exe="%s" -p4-label=j`, out, *p4Exe), "")
		restricted.Close()
		if err != nil {
			rec.ProgStart = err.Error()
		} else {
			rec.ProgStart, rec.ProgPID = "ok", pi.ProcessId
			_, _ = windows.ResumeThread(pi.Thread)
			windows.CloseHandle(pi.Thread)
			windows.CloseHandle(pi.Process)
		}
	}
	rec.Done = true
	_ = writeJSON(*p4Out, rec)
	time.Sleep(50 * time.Minute)
	return 0
}

// p4LhDeskTry is logon #1's attempt on a station and a desktop by name.
type p4LhDeskTry struct {
	Station string `json:"station"`
	Desktop string `json:"desktop"`
}

// p4LhDeskOpen opens the station by name for the runner entry's rights
// (stationEntry) and the desktop for DESKTOP_READOBJECTS.
func p4LhDeskOpen(d p4LhDeskTry) string {
	sn, _ := windows.UTF16PtrFromString(d.Station)
	ws, _, e := procOpenWindowStationW.Call(uintptr(unsafe.Pointer(sn)), 0, uintptr(stationEntry))
	st := "station opened"
	if ws == 0 {
		st = "station: " + e.Error()
	} else {
		procCloseWindowStation.Call(ws)
	}
	dt := "desktop not tried"
	if d.Desktop != "" {
		dn, _ := windows.UTF16PtrFromString(d.Desktop)
		dh, _, e := procOpenDesktopW.Call(uintptr(unsafe.Pointer(dn)), 0, 0, 0x1 /* DESKTOP_READOBJECTS */)
		dt = "desktop opened"
		if dh == 0 {
			dt = "desktop: " + e.Error()
		} else {
			procCloseDesktop.Call(dh)
		}
	}
	return st + "; " + dt
}

// p4LhJ is variant j's record (the service's side).
type p4LhJ struct {
	LogonSID      string            `json:"logon_sid"`
	Desktop       string            `json:"desktop"`
	DesktopMake   string            `json:"desktop_make"`
	StationMove   string            `json:"station_move"`
	StationSD     string            `json:"station_sd_after"`
	Create        string            `json:"create"`
	InJobAtCreate string            `json:"in_job_at_create"`
	Stdout        string            `json:"stdout_read"`
	Launcher      p4LhLauncher      `json:"launcher"`
	ProgUI        string            `json:"program_ui"`
	ZProgUI       string            `json:"-"` // the control: z's program on the harness desktop
	StageAck      map[string]string `json:"stage_ack"`
}

// runP4LhVariantJ runs variant j.
func runP4LhVariantJ(e p4LxSvcEnv) *p4LhJ {
	j := &p4LhJ{StageAck: map[string]string{}}
	tok, err := p4LzLogon(e.ua, p4LzBatch)
	if err != nil {
		j.Create = "LogonUser: " + err.Error()
		return j
	}
	defer tok.Close()
	j.LogonSID = logonSIDOf(tok)
	if !p4IsLogonSID(j.LogonSID) {
		j.Create = "no logon SID"
		return j
	}
	station := e.desk
	if i := strings.Index(station, `\`); i > 0 {
		station = station[:i]
	}
	// The control: logon #1 opens the station as it is (its user SID has
	// an entry) and the harness's desktop.
	j.StageAck["control"] = e.stage(p4LxCmd{Stage: "j-control", Desk: &p4LhDeskTry{Station: station, Desktop: e.desk[len(station)+1:]}})
	// Item 25: a desktop for the logon SID only, and the station's runner
	// entry moved from the user SID to the logon SID.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;0x83;;;" + j.LogonSID + ")")
	if err != nil {
		j.DesktopMake = err.Error()
		return j
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	deskName := "p4j-" + randHex(4)
	dn, _ := windows.UTF16PtrFromString(deskName)
	desk, _, de := procCreateDesktopW.Call(uintptr(unsafe.Pointer(dn)), 0, 0, 0, uintptr(windows.MAXIMUM_ALLOWED), uintptr(unsafe.Pointer(sa)))
	if desk == 0 {
		j.DesktopMake = "CreateDesktop: " + de.Error()
		return j
	}
	defer procCloseDesktop.Call(desk)
	j.DesktopMake, j.Desktop = "ok", station+`\`+deskName
	cur, _, _ := procGetProcessWindowStation.Call()
	ws := windows.Handle(cur)
	var moves []string
	moves = append(moves, "revoke user "+errString(setWindowStationEntry(ws, e.ua.SID, stationEntry, windows.REVOKE_ACCESS)))
	moves = append(moves, "grant logon "+errString(setWindowStationEntry(ws, j.LogonSID, stationEntry, windows.GRANT_ACCESS)))
	j.StationMove = strings.Join(moves, "; ")
	if s, err := windows.GetSecurityInfo(ws, windows.SE_WINDOW_OBJECT, windows.DACL_SECURITY_INFORMATION); err == nil {
		j.StationSD = s.String()
	}

	// Item 24 and the standard handles: one attribute list.
	j.Create = p4LhCreate(e, j, tok, j.Desktop)
	if j.Create != "ok" {
		return j
	}
	j.Launcher, _ = p4LxWait(filepath.Join(e.ua.OutDir, "launcherx-launcher-j.json"), 45*time.Second, func(l p4LhLauncher) bool { return l.Done })
	if p, ok := p4LxWait(filepath.Join(e.ua.OutDir, "launcherx-prog-j.json"), 45*time.Second, func(p p4LxProg) bool { return p.UI != "" }); ok {
		j.ProgUI = p.UI
	} else {
		j.ProgUI = "no record"
	}
	// Logon #1 after the move.
	j.StageAck["after"] = e.stage(p4LxCmd{Stage: "j-after", Desk: &p4LhDeskTry{Station: station, Desktop: deskName}})
	return j
}

// p4LhCreate creates j's launcher with the job and handle lists, checks
// it is in the job before the resume, resumes it and reads its output.
func p4LhCreate(e p4LxSvcEnv, j *p4LhJ, tok windows.Token, desktop string) string {
	job, err := killOnCloseJob()
	if err != nil {
		return "job: " + err.Error()
	}
	var r, w windows.Handle
	if err := windows.CreatePipe(&r, &w, nil, 0); err != nil {
		windows.CloseHandle(job)
		return "CreatePipe: " + err.Error()
	}
	defer windows.CloseHandle(r)
	// An inheritable duplicate of the write end, made for this call only.
	var wi windows.Handle
	if err := windows.DuplicateHandle(windows.CurrentProcess(), w, windows.CurrentProcess(), &wi, 0, true, windows.DUPLICATE_SAME_ACCESS); err != nil {
		windows.CloseHandle(w)
		windows.CloseHandle(job)
		return "DuplicateHandle: " + err.Error()
	}
	windows.CloseHandle(w)
	al, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		windows.CloseHandle(wi)
		windows.CloseHandle(job)
		return "attribute list: " + err.Error()
	}
	defer al.Delete()
	handles := []windows.Handle{wi}
	jobs := []windows.Handle{job}
	if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), unsafe.Sizeof(handles[0])); err != nil {
		windows.CloseHandle(wi)
		windows.CloseHandle(job)
		return "handle list: " + err.Error()
	}
	if err := al.Update(p4AttrJobList, unsafe.Pointer(&jobs[0]), unsafe.Sizeof(jobs[0])); err != nil {
		windows.CloseHandle(wi)
		windows.CloseHandle(job)
		return "job list: " + err.Error()
	}
	if s := p4LzSetDefault(tok, p4LzDefaultDACL(j.LogonSID, e.svcSID)); s != "ok" {
		windows.CloseHandle(wi)
		windows.CloseHandle(job)
		return "default list: " + s
	}
	runDir := filepath.Join(e.cmdDir, p4LxFolder("jrun", e.c.Tag))
	if p4LxMakeDir(runDir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+e.svcSID+")(A;OICI;0x1301bf;;;"+j.LogonSID+")(A;OICIIO;0x120000;;;OW)") == "ok" {
		e.folder(runDir)
	}
	envBlock := p4LzEnvBlock(runDir)
	cl, _ := windows.UTF16PtrFromString(`"` + e.c.Exe + `" ` + e.args("j", "j"))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(e.c.Exe))
	dsk, _ := windows.UTF16PtrFromString(desktop)
	si := &windows.StartupInfoEx{ProcThreadAttributeList: al.List()}
	si.Cb = uint32(unsafe.Sizeof(*si))
	si.Desktop = dsk
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdOutput, si.StdErr = wi, wi
	psa, _ := p4LzSA(p4LzProcSDDL(j.LogonSID, e.svcSID))
	tsa, _ := p4LzSA(p4LzThreadSDDL(j.LogonSID, e.svcSID))
	var pi windows.ProcessInformation
	err = windows.CreateProcessAsUser(tok, nil, cl, psa, tsa, true,
		windows.CREATE_SUSPENDED|windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT|windows.EXTENDED_STARTUPINFO_PRESENT,
		&envBlock[0], dir, &si.StartupInfo, &pi)
	windows.CloseHandle(wi) // the child has its own now
	if err != nil {
		windows.CloseHandle(job)
		return "CreateProcessAsUser: " + err.Error()
	}
	e.keep(pi, job)
	var in int32
	if ok, _, e2 := procIsProcessInJob.Call(uintptr(pi.Process), uintptr(job), uintptr(unsafe.Pointer(&in))); ok == 0 {
		j.InJobAtCreate = "IsProcessInJob: " + e2.Error()
	} else {
		j.InJobAtCreate = strconv.FormatBool(in != 0) + " (read before the resume)"
	}
	_, _ = windows.ResumeThread(pi.Thread)
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 256)
		var all []byte
		for {
			var n uint32
			err := windows.ReadFile(r, buf, &n, nil)
			all = append(all, buf[:n]...)
			if err != nil || n == 0 {
				if err != nil && !errors.Is(err, windows.ERROR_BROKEN_PIPE) {
					got <- fmt.Sprintf("%q, then %v", all, err)
					return
				}
				got <- fmt.Sprintf("%q", all)
				return
			}
		}
	}()
	select {
	case s := <-got:
		j.Stdout = s
	case <-time.After(30 * time.Second):
		j.Stdout = "nothing in 30 s"
	}
	return "ok"
}

// p4LhFacts logs variant j.
func p4LhFacts(t *testing.T, j *p4LhJ, pr p4LxProber) {
	if j == nil {
		p4Fact(t, "launcher j", "record", "none")
		return
	}
	p4Fact(t, "launcher j", "logon_sid", j.LogonSID, "desktop_make", j.DesktopMake, "desktop", j.Desktop, "station_move", j.StationMove,
		"station_sd_after", j.StationSD, "create", j.Create, "in_job_at_create", j.InJobAtCreate, "stdout_read_by_service", j.Stdout,
		"launcher_stdout_write", j.Launcher.Stdout, "launcher_ui", j.Launcher.UI, "launcher_program", j.Launcher.ProgStart,
		"program_ui", j.ProgUI, "control_program_ui_on_the_harness_desktop", j.ZProgUI,
		"logon1_control", pr.Desks["j-control"], "logon1_after_move", pr.Desks["j-after"],
		"stage_acks", fmt.Sprint(j.StageAck), "self_reported", "launcher_stdout_write, launcher_ui, program_ui")
	if j.Create != "ok" {
		t.Errorf("variant j: create %q", j.Create)
	}
	for _, st := range []string{"control", "after"} {
		if j.StageAck[st] != "ok" {
			t.Errorf("variant j: stage %s %q", st, j.StageAck[st])
		}
	}
	if pr.Desks["j-control"] != "station opened; desktop opened" {
		t.Errorf("variant j: logon #1's control could not open the station and the harness desktop: %q", pr.Desks["j-control"])
	}
}
