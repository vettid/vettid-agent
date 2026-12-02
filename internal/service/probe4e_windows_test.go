//go:build windows

package service

// AGENT-PLAN §6 A3.10c, the launcher subtest's fifth round, item 20 first:
// variant z, the launch path through LogonUser and CreateProcessAsUser
// instead of CreateProcessWithLogonW. The service:
//
//   - reports the privileges its own token holds (SeAssignPrimaryToken
//     granted to it besides SeChangeNotify), and enables
//     SeAssignPrimaryTokenPrivilege (and tries SeIncreaseQuotaPrivilege);
//   - logs the runner on with LogonUser (every type is tried and
//     reported; the narrowest that works, batch, else interactive, is
//     used), twice, so the logon SIDs can be compared;
//   - sets the token's default access list (the logon SID, SYSTEM, the
//     service 0x121001, OWNER RIGHTS 0x100000; no user SID) before the
//     launcher exists;
//   - creates the launcher suspended with the process and first-thread
//     lists given in lpProcessAttributes and lpThreadAttributes, then
//     assigns its job;
//   - runs logon #1's race (p4LxRaceLoop) across the resume, as in round 4:
//     the loader's threads are now made under the service's default list.
//
// The launcher and its program are variant x's (phase z); logon #1 tries
// them at "held" and after everything, as for x.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// p4LzLogonTypes are the LogonUser types tried.
var p4LzLogonTypes = []struct {
	name string
	typ  uint32
}{{"interactive", p4LzInteractive}, {"batch", p4LzBatch}, {"service", p4LzService}}

// LogonUserW's logon types (x/sys/windows has neither the call nor these).
const (
	p4LzInteractive = 2
	p4LzBatch       = 4
	p4LzService     = 5
)

// p4LzZ is variant z's record (the service's side).
type p4LzZ struct {
	ServiceUser   string            `json:"service_user"`
	Privileges    []string          `json:"privileges"` // the service token's, "+" enabled, before enabling
	EnableAssign  string            `json:"enable_assign_primary"`
	EnableQuota   string            `json:"enable_increase_quota"`
	Logons        map[string]string `json:"logons"`     // type: "ok" with the logon SID, or the error
	LogonType     string            `json:"logon_type"` // the type used: the narrowest that worked
	LogonSID      string            `json:"logon_sid"`
	LogonSID2     string            `json:"logon_sid_second"`
	DefaultDACL   string            `json:"default_dacl_set"`
	DefaultRead   string            `json:"default_dacl_read"`          // the token's, read back before the create
	LauncherDef   string            `json:"launcher_default_dacl_read"` // the suspended launcher's token's, read by the service
	RunDir        string            `json:"run_dir"`
	RunDirMake    string            `json:"run_dir_make"`
	ProcSDDL      string            `json:"process_sddl_requested"`
	ThreadSDDL    string            `json:"thread_sddl_requested"`
	Env           string            `json:"environment_block"`
	Create        string            `json:"create"`
	CreateErrno   uint32            `json:"create_errno,omitempty"`
	ProcSDRead    string            `json:"process_sd_read"`
	ThreadSDRead  string            `json:"thread_sd_read"`
	Job           string            `json:"job"`
	JobMS         float64           `json:"job_ms_after_create"`
	SuspendCount  int               `json:"suspend_count_at_create"`
	LauncherPID   uint32            `json:"launcher_pid"`
	AtResumeCount int               `json:"threads_at_resume"`
	AtResume      map[string]string `json:"threads_after_resume"`
	RaceReady     string            `json:"race_ready"`
	ResumeNS      int64             `json:"resume_ns"`
	TokenSD       string            `json:"token_object_sd"`         // item 26: the LogonUser token as the service holds it
	ProcTokenSD   string            `json:"process_token_object_sd"` // the launcher's own token, through its process
	SuspendedPID  uint32            `json:"suspended_pid,omitempty"` // item 27: a second launcher never resumed
	Suspended     string            `json:"suspended"`
	Launcher      p4LxLauncherX     `json:"launcher"`
	Program       p4LxProg          `json:"program"`
	StageAck      map[string]string `json:"stage_ack"`
}

// p4LzProcSDDL and p4LzThreadSDDL are the lists the launcher is created
// with (process: as the service's lock of x; thread: the thread lock, with
// the service's THREAD_SUSPEND_RESUME, item 12).
func p4LzProcSDDL(logon, svc string) string {
	return fmt.Sprintf("D:P(A;;0x1fffff;;;%s)(A;;0x1fffff;;;SY)(A;;0x121001;;;%s)(A;;0x100000;;;OW)", logon, svc)
}

func p4LzThreadSDDL(logon, svc string) string {
	return fmt.Sprintf("D:P(A;;0x1fffff;;;%s)(A;;0x1fffff;;;SY)(A;;0x100802;;;%s)(A;;0x100800;;;OW)", logon, svc)
}

// p4LzDefaultDACL is the default list the service gives the runner's token:
// no user SID.
func p4LzDefaultDACL(logon, svc string) string {
	return fmt.Sprintf("D:(A;;GA;;;%s)(A;;GA;;;SY)(A;;0x121001;;;%s)(A;;0x100000;;;OW)", logon, svc)
}

// p4LzSetDefault sets tok's default list to the SDDL's DACL.
func p4LzSetDefault(tok windows.Token, sddl string) string {
	sd, err := windows.SecurityDescriptorFromString(sddl)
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

// p4LzDefaultOf reads tok's default list as SDDL.
func p4LzDefaultOf(tok windows.Token) string {
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenDefaultDacl, nil, 0, &n)
	if n == 0 {
		return "GetTokenInformation: no size"
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenDefaultDacl, &buf[0], n, &n); err != nil {
		return "GetTokenInformation: " + err.Error()
	}
	acl := *(**windows.ACL)(unsafe.Pointer(&buf[0]))
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return err.Error()
	}
	if err := sd.SetDACL(acl, true, false); err != nil {
		return "SetDACL: " + err.Error()
	}
	return sd.String()
}

// p4LzLogonGroups names the logon-type groups a token holds.
func p4LzLogonGroups(tok windows.Token) string {
	g, err := tok.GetTokenGroups()
	if err != nil {
		return "GetTokenGroups: " + err.Error()
	}
	names := map[string]string{"S-1-5-4": "INTERACTIVE", "S-1-5-3": "BATCH", "S-1-5-6": "SERVICE", "S-1-2-1": "CONSOLE LOGON", "S-1-2-0": "LOCAL"}
	var out []string
	for _, a := range g.AllGroups() {
		if n, ok := names[a.Sid.String()]; ok {
			out = append(out, n)
		}
	}
	return strings.Join(out, "+")
}

// p4LzEnvBlock is the launcher's environment: the system's folders and
// path, and every profile and temporary folder in dir.
func p4LzEnvBlock(dir string) []uint16 {
	sys := os.Getenv("SystemRoot")
	pd := os.Getenv("ProgramData")
	vars := []string{"SystemRoot=" + sys, "windir=" + sys, "SystemDrive=" + filepath.VolumeName(sys),
		"PATH=" + filepath.Join(sys, "System32") + ";" + sys, "ProgramData=" + pd,
		"USERPROFILE=" + dir, "HOME=" + dir, "TEMP=" + dir, "TMP=" + dir, "APPDATA=" + dir, "LOCALAPPDATA=" + dir}
	sort.Slice(vars, func(i, j int) bool { return strings.ToUpper(vars[i]) < strings.ToUpper(vars[j]) })
	var b []uint16
	for _, v := range vars {
		u, _ := windows.UTF16FromString(v)
		b = append(b, u...)
	}
	return append(b, 0)
}

// p4LzSA is a SECURITY_ATTRIBUTES with the SDDL's descriptor.
func p4LzSA(sddl string) (*windows.SecurityAttributes, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

// p4LzLogon logs u on with typ.
func p4LzLogon(u probeUser, typ uint32) (windows.Token, error) {
	n, _ := windows.UTF16PtrFromString(u.Name)
	dot, _ := windows.UTF16PtrFromString(".")
	pw, _ := windows.UTF16PtrFromString(u.Password)
	var tok windows.Token
	if r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(pw)),
		uintptr(typ), 0 /* LOGON32_PROVIDER_DEFAULT */, uintptr(unsafe.Pointer(&tok))); r == 0 {
		return 0, e
	}
	return tok, nil
}

// runP4LzVariantZ runs variant z.
func runP4LzVariantZ(e p4LxSvcEnv) *p4LzZ {
	z := &p4LzZ{Logons: map[string]string{}, StageAck: map[string]string{}, SuspendCount: -1}
	self := windows.GetCurrentProcessToken()
	z.ServiceUser = readTokenFacts(self).User
	var own windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &own); err != nil {
		z.EnableAssign = "OpenProcessToken: " + err.Error()
		z.EnableQuota = z.EnableAssign
	} else {
		z.Privileges = tokenPrivileges(own)
		z.EnableAssign = errString(setPrivilege(own, "SeAssignPrimaryTokenPrivilege", true))
		z.EnableQuota = errString(setPrivilege(own, "SeIncreaseQuotaPrivilege", true))
		own.Close()
	}
	// Every type is tried; the narrowest that works is used: batch (the
	// runner is granted SeBatchLogonRight for this), else interactive.
	// Service is reported only.
	var tok windows.Token
	var typ uint32
	for _, lt := range p4LzLogonTypes {
		t, err := p4LzLogon(e.ua, lt.typ)
		if err != nil {
			z.Logons[lt.name] = err.Error()
			continue
		}
		z.Logons[lt.name] = "ok, logon SID " + logonSIDOf(t) + ", groups " + p4LzLogonGroups(t)
		t.Close()
	}
	for _, lt := range []struct {
		name string
		typ  uint32
	}{{"batch", p4LzBatch}, {"interactive", p4LzInteractive}} {
		if t, err := p4LzLogon(e.ua, lt.typ); err == nil {
			tok, typ, z.LogonType = t, lt.typ, lt.name
			break
		}
	}
	if tok == 0 {
		z.Create = "no batch or interactive logon"
		return z
	}
	defer tok.Close()
	z.LogonSID = logonSIDOf(tok)
	if t2, err := p4LzLogon(e.ua, typ); err != nil {
		z.LogonSID2 = "second logon: " + err.Error()
	} else {
		z.LogonSID2 = logonSIDOf(t2)
		t2.Close()
	}
	if !p4IsLogonSID(z.LogonSID) {
		z.Create = "no logon SID in the token"
		return z
	}
	z.DefaultDACL = p4LzSetDefault(tok, p4LzDefaultDACL(z.LogonSID, e.svcSID))
	z.DefaultRead = p4LzDefaultOf(tok)
	z.ProcSDDL, z.ThreadSDDL = p4LzProcSDDL(z.LogonSID, e.svcSID), p4LzThreadSDDL(z.LogonSID, e.svcSID)
	psa, err := p4LzSA(z.ProcSDDL)
	if err != nil {
		z.Create = "process list: " + err.Error()
		return z
	}
	tsa, err := p4LzSA(z.ThreadSDDL)
	if err != nil {
		z.Create = "thread list: " + err.Error()
		return z
	}
	// No profile is loaded under LogonUser: the environment is built here,
	// its profile and temporary folders the run's own folder (the final
	// folder list).
	z.RunDir = filepath.Join(e.cmdDir, p4LxFolder("zrun", e.c.Tag))
	z.RunDirMake = p4LxMakeDir(z.RunDir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+e.svcSID+")(A;OICI;0x1301bf;;;"+z.LogonSID+")(A;OICIIO;0x120000;;;OW)")
	if z.RunDirMake == "ok" {
		e.folder(z.RunDir)
	}
	envBlock := p4LzEnvBlock(z.RunDir)
	env := &envBlock[0]
	z.Env = "built: profile and temporary folders in the run folder"
	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT)
	cl, _ := windows.UTF16PtrFromString(`"` + e.c.Exe + `" ` + e.args("z", "z"))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(e.c.Exe))
	dsk, _ := windows.UTF16PtrFromString(e.desk)
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: dsk}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, nil, cl, psa, tsa, false, flags, env, dir, si, &pi); err != nil {
		z.Create = "CreateProcessAsUser: " + err.Error()
		if en, ok := err.(windows.Errno); ok {
			z.CreateErrno = uint32(en)
		}
		return z
	}
	created := time.Now()
	z.Create = "ok"
	z.LauncherPID = pi.ProcessId
	// The job next (spec order: create, job, then nothing before the lock,
	// which the create carried).
	job, err := killOnCloseJob()
	if err == nil {
		err = windows.AssignProcessToJobObject(job, pi.Process)
	}
	z.Job, z.JobMS = errString(err), p4Millis(time.Since(created))
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		windows.CloseHandle(pi.Thread)
		if job != 0 {
			windows.CloseHandle(job)
		}
		return z
	}
	e.keep(pi, job)
	z.ProcSDRead, z.ThreadSDRead = sdOf(pi.Process), sdOf(pi.Thread)
	z.TokenSD = sdOf(windows.Handle(tok))
	var ptok windows.Token
	if err := windows.OpenProcessToken(pi.Process, windows.READ_CONTROL, &ptok); err != nil {
		z.ProcTokenSD = "OpenProcessToken(READ_CONTROL): " + err.Error()
	} else {
		z.ProcTokenSD = sdOf(windows.Handle(ptok))
		ptok.Close()
	}
	// Item 27: a second launcher, the same, never resumed, for the
	// administrator's read.
	var pi2 windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, nil, cl, psa, tsa, false, flags, env, dir, si, &pi2); err != nil {
		z.Suspended = "CreateProcessAsUser: " + err.Error()
	} else if job2, err := killOnCloseJob(); err != nil {
		_ = windows.TerminateProcess(pi2.Process, 1)
		windows.CloseHandle(pi2.Process)
		windows.CloseHandle(pi2.Thread)
		z.Suspended = "job: " + err.Error()
	} else if err := windows.AssignProcessToJobObject(job2, pi2.Process); err != nil {
		_ = windows.TerminateProcess(pi2.Process, 1)
		windows.CloseHandle(pi2.Process)
		windows.CloseHandle(pi2.Thread)
		windows.CloseHandle(job2)
		z.Suspended = "job: " + err.Error()
	} else {
		e.keep(pi2, job2)
		z.Suspended, z.SuspendedPID = "ok, held suspended", pi2.ProcessId
	}
	var lt windows.Token
	if err := windows.OpenProcessToken(pi.Process, windows.TOKEN_QUERY, &lt); err != nil {
		z.LauncherDef = "OpenProcessToken: " + err.Error()
	} else {
		z.LauncherDef = p4LzDefaultOf(lt)
		lt.Close()
	}
	if prev, _, _ := procSuspendThread.Call(uintptr(pi.Thread)); uint32(prev) != 0xffffffff {
		_, _ = windows.ResumeThread(pi.Thread)
		z.SuspendCount = int(uint32(prev))
	}
	target := p4Target{Label: "z", PID: pi.ProcessId, TID: pi.ThreadId}
	z.StageAck["b"] = e.stage(p4LxCmd{Stage: "z-b", Targets: []p4Target{target}, Extra: true})

	z.AtResumeCount = len(p4ThreadsOf(pi.ProcessId))
	raceWait, ready := p4LxStartRace(e, "z-race", pi.ProcessId)
	z.RaceReady = ready
	z.ResumeNS = p4PreciseNow().UnixNano()
	_, _ = windows.ResumeThread(pi.Thread)
	z.AtResume = p4LxThreadSDs(pi.ProcessId)
	launcherOut := filepath.Join(e.ua.OutDir, "launcherx-launcher-z.json")
	z.Launcher, _ = p4LxWait(launcherOut, 45*time.Second, func(l p4LxLauncherX) bool { return l.Phase == "prog_held" || l.Done })
	z.StageAck["race"] = raceWait()
	targets := []p4Target{target}
	if z.Launcher.ProgPID != 0 {
		targets = append(targets, p4Target{Label: "z-prog", PID: z.Launcher.ProgPID, TID: z.Launcher.ProgTID})
	}
	z.StageAck["held"] = e.stage(p4LxCmd{Stage: "z-held", Targets: targets, Extra: true, ResumeLabel: "z-prog"})
	release := filepath.Join(e.cmdDir, "launcherx-release-z.txt")
	_ = os.WriteFile(release, []byte("go"), 0o600)
	e.folder(release)
	z.Launcher, _ = p4LxWait(launcherOut, 45*time.Second, func(l p4LxLauncherX) bool { return l.Done })
	z.Program, _ = p4LxWait(filepath.Join(e.ua.OutDir, "launcherx-prog-z.json"), 30*time.Second, func(p p4LxProg) bool { return p.LogonSID != "" })
	z.StageAck["c"] = e.stage(p4LxCmd{Stage: "z-c", Targets: targets, Extra: true})
	// Item 17 under today's lists: z's program impersonates z's launcher's
	// threads (probe4f).
	var tids []uint32
	for k := range z.Launcher.AfterMore {
		if n, err := strconv.ParseUint(k, 10, 32); err == nil {
			tids = append(tids, uint32(n))
		}
	}
	e.writeCmd("z", p4LxCmd{Seq: 1, Stage: "alive", Y: &p4LyProgCmd{When: "alive", LauncherPID: pi.ProcessId, TIDs: tids}})
	z.Program, _ = p4LxWait(filepath.Join(e.ua.OutDir, "launcherx-prog-z.json"), 2*time.Minute, func(p p4LxProg) bool { return p.Ack >= 1 })
	return z
}

// p4LxReadMaxLoaderThreads reads the xm image's Image File Execution
// Options value (set by the elevated test).
func p4LxReadMaxLoaderThreads() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, p4LxIFEO(p4LxXMImage), registry.QUERY_VALUE)
	if err != nil {
		return "open: " + err.Error()
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("MaxLoaderThreads")
	if err != nil {
		return "read: " + err.Error()
	}
	if v != 1 {
		return fmt.Sprintf("MaxLoaderThreads is %d", v)
	}
	return "ok"
}

// p4LzFacts logs variant z.
func p4LzFacts(t *testing.T, z *p4LzZ, pr p4LxProber, xLogon string) {
	if z == nil {
		p4Fact(t, "launcher z", "record", "none")
		return
	}
	var held []string
	for _, p := range z.Privileges {
		held = append(held, p)
	}
	logons := []string{}
	for _, lt := range p4LzLogonTypes {
		logons = append(logons, lt.name, z.Logons[lt.name])
	}
	p4Fact(t, "launcher z service", "service_user", z.ServiceUser, "privileges", strings.Join(held, ","),
		"enable_assign_primary", z.EnableAssign, "enable_increase_quota", z.EnableQuota)
	p4Fact(t, "launcher z logon", append(logons, "used", z.LogonType, "logon_sid", z.LogonSID, "logon_sid_second", z.LogonSID2,
		"distinct_per_logon", p4LxCmp(z.LogonSID, "first", z.LogonSID2, "second", true),
		"distinct_from_x_launcher", p4LxCmp(z.LogonSID, "z", xLogon, "x", true),
		"runner_rights", "SeInteractiveLogonRight and SeBatchLogonRight (the launcher subtest's grants)")...)
	p4Fact(t, "launcher z create", "default_dacl_set", z.DefaultDACL, "default_dacl_read_before_create", z.DefaultRead,
		"launcher_token_default_dacl_read_suspended", z.LauncherDef, "run_dir", z.RunDir, "run_dir_make", z.RunDirMake,
		"environment_block", z.Env, "create", z.Create,
		"create_errno", strconv.Itoa(int(z.CreateErrno)), "process_sddl_requested", z.ProcSDDL, "process_sd_read", z.ProcSDRead,
		"thread_sddl_requested", z.ThreadSDDL, "thread_sd_read", z.ThreadSDRead, "job", z.Job,
		"job_ms_after_create", strconv.FormatFloat(z.JobMS, 'f', 2, 64), "suspend_count_at_create", strconv.Itoa(z.SuspendCount),
		"order", "LogonUser, default list, CreateProcessAsUser with both lists (the lock), job; nothing between the create and the job")
	if z.Create != "ok" {
		return
	}
	l := z.Launcher
	p4Fact(t, "launcher z owners", "process_sd", z.ProcSDRead, "first_thread_sd", z.ThreadSDRead,
		"token_object_sd_as_the_service_holds_it", z.TokenSD, "launcher_token_object_sd_through_its_process", z.ProcTokenSD,
		"suspended_second", z.Suspended, "suspended_pid", strconv.Itoa(int(z.SuspendedPID)))
	p4Fact(t, "launcher z threads", "at_resume", strconv.Itoa(z.AtResumeCount), "after_resume", strconv.Itoa(len(z.AtResume)),
		"at_main", strconv.Itoa(len(l.AtMain)), "at_main_with_user_sid", strconv.Itoa(p4LxCountSDs(l.AtMain, ";;;"+l.User+")")),
		"at_main_with_ow", strconv.Itoa(p4LxCountSDs(l.AtMain, ";;;OW)")), "locked_threads", strconv.Itoa(l.LockedThreads),
		"lock_errors", strings.Join(l.LockErrors, "; "), "self_default_dacl", l.SelfDefaultDACL, "stage_acks", fmt.Sprint(z.StageAck),
		"self_reported", "at_main,locked_threads (the launcher's own reads)")
	var envs []string
	for k, v := range l.Env {
		envs = append(envs, k+"="+v)
	}
	sort.Strings(envs)
	p4Fact(t, "launcher z profile", "env", strings.Join(envs, "; "), "temp_file", l.TempFile, "hkcu", l.HKCU,
		"self_reported", "env,temp_file,hkcu (the launcher's own reads)")
	for k, v := range l.AtMain {
		p4Fact(t, "launcher z thread", "when", "at_main", "tid", k, "sd", v)
	}
	for k, v := range z.AtResume {
		p4Fact(t, "launcher z thread", "when", "after_resume (service read)", "tid", k, "sd", v)
	}
	if rec, ok := pr.Race["z-race"]; ok {
		kv := append([]string{"service_saw_ready", z.RaceReady}, p4LxRaceSummary(rec, z.ResumeNS, l.LockNS)...)
		p4Fact(t, "launcher z race", kv...)
		for tid, th := range rec.Threads {
			rel := func(ns int64) string {
				if ns == 0 {
					return ""
				}
				return strconv.FormatFloat(float64(ns-z.ResumeNS)/1e6, 'f', 2, 64)
			}
			p4Fact(t, "launcher z race thread", "tid", tid, "first_seen_ms", rel(th.FirstSeenNS), "set_context_ok_ms", rel(th.SetContextNS),
				"write_dac_ok_ms", rel(th.WriteDACNS), "tries", strconv.Itoa(th.Tries), "last_set_context_error", th.LastSetCtxErr,
				"last_write_dac_error", th.LastWDACErr, "held", th.HeldAfter)
		}
	} else {
		p4Fact(t, "launcher z race", "record", "none", "ready", z.RaceReady)
	}
	p4Fact(t, "launcher z program", "start", l.ProgStart, "first_thread_lock", l.ProgThreadLock, "resume_by_launcher", l.ProgResume,
		"logon_sid", z.Program.LogonSID, "process_sd", z.Program.ProcessSD)
	for _, st := range []string{"b", "held", "c"} {
		for _, lb := range []string{"z", "z-prog"} {
			key := "z-" + st + "/" + lb
			pb, ok := pr.Probes[key]
			if !ok {
				continue
			}
			ex := pr.Extra[key]
			p4Fact(t, "launcher z logon1", "stage", st, "target", lb, "vm_rw_dup_query", pb.VMRWDupQuery,
				"write_dac_read_control_process", ex.WriteDACProcess, "write_owner", pb.WriteOwner,
				"main_thread_set_context", pb.MainThread, "threads_total", strconv.Itoa(pb.ThreadsTotal),
				"threads_set_context_ok", strconv.Itoa(pb.ThreadsOK), "threads_write_dac_ok", strconv.Itoa(ex.ThreadsWriteDAC),
				"query_limited", ex.QueryLimited, "open_process_token_dup_imp", ex.TokenDupImp,
				"thread_resume_open_only", ex.ResumeOpen, "thread_resume", ex.ThreadResume)
		}
	}
	p4LzAsserts(t, z, pr)
}

// p4LzAsserts checks that variant z measured what it reports: each step
// done, the lists as set, and the race covering the window with threads
// seen. The deciding result, no thread opened, is asserted too.
func p4LzAsserts(t *testing.T, z *p4LzZ, pr p4LxProber) {
	if z.EnableAssign != "ok" {
		t.Errorf("variant z: enabling SeAssignPrimaryTokenPrivilege: %q", z.EnableAssign)
	}
	if z.Create != "ok" {
		t.Errorf("variant z: create %q (errno %d)", z.Create, z.CreateErrno)
		return
	}
	l := z.Launcher
	if !strings.HasPrefix(l.ProgStart, "ok") || !l.Done {
		t.Errorf("variant z: the launcher's program %q, launcher done %v", l.ProgStart, l.Done)
	}
	for name, got := range map[string]string{"default_dacl_set": z.DefaultDACL, "job": z.Job, "run_dir": z.RunDirMake} {
		if got != "ok" {
			t.Errorf("variant z: %s %q", name, got)
		}
	}
	if !strings.Contains(z.DefaultRead, "(A;;0x100000;;;OW)") || (l.User != "" && strings.Contains(z.DefaultRead, l.User)) {
		t.Errorf("variant z: the default list read back %q (user %s)", z.DefaultRead, l.User)
	}
	if !strings.Contains(z.ProcSDRead, "D:P") || !strings.Contains(z.ProcSDRead, "(A;;0x100000;;;OW)") {
		t.Errorf("variant z: the process list read back %q", z.ProcSDRead)
	}
	if !strings.Contains(z.ThreadSDRead, "D:P") || !strings.Contains(z.ThreadSDRead, "(A;;0x100800;;;OW)") {
		t.Errorf("variant z: the first thread's list read back %q", z.ThreadSDRead)
	}
	if z.SuspendCount != 1 {
		t.Errorf("variant z: suspend count at create %d, want 1", z.SuspendCount)
	}
	if !p4IsLogonSID(z.LogonSID2) || z.LogonSID2 == z.LogonSID {
		t.Errorf("variant z: the second logon's SID %q, the first's %q", z.LogonSID2, z.LogonSID)
	}
	rec, ok := pr.Race["z-race"]
	switch {
	case !ok || !strings.HasPrefix(z.RaceReady, "seen"):
		t.Errorf("variant z: the race did not run across the resume (%q)", z.RaceReady)
		return
	case len(rec.Threads) == 0 || len(rec.Threads) < z.AtResumeCount:
		t.Errorf("variant z: the race saw %d threads (%d at the resume)", len(rec.Threads), z.AtResumeCount)
	case l.LockNS == 0 || rec.StartNS >= z.ResumeNS || rec.EndNS <= l.LockNS:
		t.Errorf("variant z: the race did not cover the resume to the lock (start %d, resume %d, lock %d, end %d)", rec.StartNS, z.ResumeNS, l.LockNS, rec.EndNS)
	}
	for tid, th := range rec.Threads {
		if th.SetContextNS != 0 || th.WriteDACNS != 0 {
			t.Errorf("variant z: logon #1 opened thread %s (set_context %d, write_dac %d)", tid, th.SetContextNS, th.WriteDACNS)
		}
	}
}
