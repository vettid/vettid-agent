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
	"golang.org/x/sys/windows/registry"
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
	// The runner's entry comes back on every way out, for item 28's run.
	defer func() {
		j.StationMove += "; user entry back " + errString(setWindowStationEntry(ws, e.ua.SID, stationEntry, windows.GRANT_ACCESS))
	}()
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

// Items 26–28 (the lead's three, added to round 5b).

var (
	procLoadUserProfileW  = windows.NewLazySystemDLL("userenv.dll").NewProc("LoadUserProfileW")
	procUnloadUserProfile = windows.NewLazySystemDLL("userenv.dll").NewProc("UnloadUserProfile")
)

// p4ProfileInfo is PROFILEINFOW.
type p4ProfileInfo struct {
	Size        uint32
	Flags       uint32
	UserName    *uint16
	ProfilePath *uint16
	DefaultPath *uint16
	ServerName  *uint16
	PolicyPath  *uint16
	Profile     windows.Handle
}

// p4LhLoadHive logs u on (interactive) and loads its profile, as a second
// logon of the runner would (item 28); the returned function unloads it.
// It needs the administrator's privileges (the test, not the service).
func p4LhLoadHive(u probeUser) (string, func() string) {
	n, _ := windows.UTF16PtrFromString(u.Name)
	dot, _ := windows.UTF16PtrFromString(".")
	pw, _ := windows.UTF16PtrFromString(u.Password)
	var tok windows.Token
	if r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(pw)),
		uintptr(p4LzInteractive), 0, uintptr(unsafe.Pointer(&tok))); r == 0 {
		return "LogonUser: " + e.Error(), func() string { return "not loaded" }
	}
	pi := p4ProfileInfo{Flags: 1 /* PI_NOUI */, UserName: n}
	pi.Size = uint32(unsafe.Sizeof(pi))
	if r, _, e := procLoadUserProfileW.Call(uintptr(tok), uintptr(unsafe.Pointer(&pi))); r == 0 {
		tok.Close()
		return "LoadUserProfile: " + e.Error(), func() string { return "not loaded" }
	}
	return "ok", func() string {
		r, _, e := procUnloadUserProfile.Call(uintptr(tok), uintptr(pi.Profile))
		tok.Close()
		if r == 0 {
			return e.Error()
		}
		return "ok"
	}
}

// p4LhHiveState is how the service sees HKU\<sid>: present (whether or
// not it may open it) or absent.
func p4LhHiveState(sid string) string {
	k, err := registry.OpenKey(registry.USERS, sid, registry.QUERY_VALUE)
	switch {
	case err == nil:
		k.Close()
		return "present (opened)"
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
		return "absent"
	default:
		return "present (not opened: " + err.Error() + ")"
	}
}

// runP4LxHKCU writes a value under HKCU and looks for it under
// HKU\<own SID>, then removes it (item 28's run).
func runP4LxHKCU() int {
	sid := readTokenFacts(windows.GetCurrentProcessToken()).User
	res := map[string]string{"user": sid, "own_hive": p4LhHiveState(sid)}
	const key = `Software\VettidProbe-hive`
	k, _, err := registry.CreateKey(registry.CURRENT_USER, key, registry.SET_VALUE)
	if err != nil {
		res["hkcu_write"] = err.Error()
	} else {
		res["hkcu_write"] = errString(k.SetStringValue("probe", "1"))
		k.Close()
		if k2, err := registry.OpenKey(registry.USERS, sid+`\`+key, registry.QUERY_VALUE); err != nil {
			res["seen_in_own_hive"] = err.Error()
		} else {
			res["seen_in_own_hive"] = "yes"
			k2.Close()
		}
		if k3, err := registry.OpenKey(registry.USERS, `.DEFAULT\`+key, registry.QUERY_VALUE); err != nil {
			res["seen_in_default"] = err.Error()
		} else {
			res["seen_in_default"] = "yes"
			k3.Close()
		}
		res["hkcu_remove"] = errString(registry.DeleteKey(registry.CURRENT_USER, key))
	}
	_ = writeJSON(*p4Out, res)
	return 0
}

// p4LhHive is the service's part of item 28, after the administrator
// loaded the runner's hive: it looks for HKU\<runner SID>, then runs
// runP4LxHKCU as the runner on z's path in a job of its own.
func p4LhHive(e p4LxSvcEnv) map[string]string {
	before := p4LhHiveState(e.ua.SID)
	res := p4LhRunAs(e, e.ua, "hrun")
	res["service_sees_hive_before_run"] = before
	res["service_sees_hive_after_run"] = p4LhHiveState(e.ua.SID)
	return res
}

// p4LhRunAs runs runP4LxHKCU as u (batch logon, z's default list, a run
// folder of its own, a job of its own) and returns what it did.
func p4LhRunAs(e p4LxSvcEnv, u probeUser, folder string) map[string]string {
	res := map[string]string{}
	tok, err := p4LzLogon(u, p4LzBatch)
	if err != nil {
		res["logon"] = err.Error()
		return res
	}
	defer tok.Close()
	logon := logonSIDOf(tok)
	res["default_dacl"] = p4LzSetDefault(tok, p4LzDefaultDACL(logon, e.svcSID))
	runDir := filepath.Join(e.cmdDir, p4LxFolder(folder, e.c.Tag))
	if p4LxMakeDir(runDir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+e.svcSID+")(A;OICI;0x1301bf;;;"+logon+")(A;OICIIO;0x120000;;;OW)") == "ok" {
		e.folder(runDir)
	}
	out := filepath.Join(runDir, "hkcu.json")
	cl, _ := windows.UTF16PtrFromString(fmt.Sprintf(`"%s" -test.run=^TestProbe4ChildHelper$ -p4-mode=launcherx-hkcu -p4-out="%s"`, e.c.Exe, out))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(e.c.Exe))
	dsk, _ := windows.UTF16PtrFromString(e.desk)
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: dsk}
	envBlock := p4LzEnvBlock(runDir)
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, nil, cl, nil, nil, false,
		windows.CREATE_SUSPENDED|windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT, &envBlock[0], dir, si, &pi); err != nil {
		res["create"] = err.Error()
		return res
	}
	job, err := killOnCloseJob()
	if err == nil {
		err = windows.AssignProcessToJobObject(job, pi.Process)
	}
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		windows.CloseHandle(pi.Thread)
		res["create"] = "job: " + err.Error()
		return res
	}
	res["create"] = "ok"
	_, _ = windows.ResumeThread(pi.Thread)
	_, _ = windows.WaitForSingleObject(pi.Process, 60000)
	windows.CloseHandle(job)
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	if bb, err := os.ReadFile(out); err != nil {
		res["run"] = "no record: " + err.Error()
	} else {
		res["run"] = strings.TrimSpace(string(bb))
	}
	return res
}

// Round 5c (owner a, the runners denied console sign-in): a second runner
// with SeDenyInteractiveLogonRight and SeBatchLogonRight only. On z's
// path its batch logon and a run; its interactive logon and a seclogon
// start (what runas does) are expected refused. The tasks registered as it
// from outside a run are the test's (p4LdTasks).
func p4LdDeny(e p4LxSvcEnv, u probeUser) map[string]string {
	res := map[string]string{}
	for _, lt := range p4LzLogonTypes {
		if t, err := p4LzLogon(u, lt.typ); err != nil {
			res["logon_"+lt.name] = err.Error()
		} else {
			res["logon_"+lt.name] = "ok"
			t.Close()
		}
	}
	pi, job, st, _ := p4StartHeld(u, e.c.Exe, e.desk, e.args("d", "d"))
	res["seclogon_start"] = st
	if st == "ok" {
		_ = windows.TerminateJobObject(job, 1)
		windows.CloseHandle(job)
		windows.CloseHandle(pi.Process)
		windows.CloseHandle(pi.Thread)
	}
	for k, v := range p4LhRunAs(e, u, "drun") {
		res["run_"+k] = v
	}
	return res
}

// p4LdTasks registers, as the administrator from outside any run, a task
// as u with its password (batch) and one without (S4U), and removes
// each. Nothing is run.
func p4LdTasks(u probeUser, tag string) map[string]string {
	res := map[string]string{}
	for _, kind := range []string{"password", "s4u"} {
		name := "vettid-p4-deny-" + kind + "-" + tag // in the root folder
		args := []string{"/create", "/tn", name, "/tr", `cmd /c exit 0`, "/sc", "once", "/st", "23:59", "/f", "/ru", u.Name}
		if kind == "password" {
			args = append(args, "/rp", u.Password)
		} else {
			args = append(args, "/np")
		}
		res[kind] = p4Run(60*time.Second, "schtasks", args...)
		res[kind+"_delete"] = p4Run(60*time.Second, "schtasks", "/delete", "/tn", name, "/f")
	}
	return res
}
