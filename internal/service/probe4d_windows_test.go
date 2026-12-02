//go:build windows

package service

// AGENT-PLAN §6 A3.10c, the launcher subtest's third round: the design's
// two further locks, measured before anything is built. Variant x is the
// design:
//
//   - The service, with the launcher still suspended, reads logon #2's SID
//     from the launcher process's descriptor as created (not its token),
//     and sets the process's and first thread's access lists at once
//     (process: logon and SYSTEM all, the service 0x121001, OWNER RIGHTS
//     0x100000 only, so no owner may open it for query-limited; thread:
//     the service 0x120801, OWNER RIGHTS 0x100800). The time from
//     CreateProcessWithLogonW's return to that lock is the window; it is
//     also measured alone, without the launcher, over several launches
//     (w1…w5).
//   - The launcher's first act sets its token's default access list (with
//     OWNER RIGHTS) and locks every thread it already has. Its threads and
//     their descriptors are recorded at main's first statement, after the
//     lock, and after it makes more threads; the service counts them at
//     the resume.
//   - Logon #1 (the prober) tries, after the service's lock (b), with the
//     program held suspended (held) and after everything (c): what
//     p4ProbeTarget tries, WRITE_DAC|READ_CONTROL alone on the process and
//     every thread, query-limited and then OpenProcessToken(TOKEN_DUPLICATE|
//     TOKEN_IMPERSONATE) with a duplicate and an impersonation, and
//     THREAD_RESUME on the program's suspended first thread.
//   - Run files with the folder's logon SID from the service's read of the
//     descriptor: f1 (plain), f2 (an inheritable OWNER RIGHTS 0x120000),
//     a folder the run makes in f2, the program reopening, writing and
//     deleting its own file in f2, and the service emptying and deleting
//     each folder.
//   - Tools under the final folder lists (logon SID Modify, OWNER RIGHTS
//     0x120000 inherit-only, made by the service): git, node, python's
//     tempfile.mkdtemp, ssh-keygen -y and ssh -i with a key file owned by
//     the service and granted only to the run's logon SID; each also run
//     by the administrator in a plain folder as the control.
//
// Facts are logged as "probe4 launcher x…". Baselines are variant p's
// stage (a) (the launcher as created) and logon #2's own program (ctl).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// p4ThreadResume is THREAD_RESUME (0x1000), which x/sys/windows lacks.
const p4ThreadResume = 0x1000

// p4LxWindowRuns is how many launches measure the window alone.
const p4LxWindowRuns = 5

// p4LxFinalDACL is the design's lock: kind "process" (the service's lock
// of the launcher: OWNER RIGHTS 0x100000, SYNCHRONIZE only) or "thread"
// (the service 0x120801, OWNER RIGHTS 0x100800).
func p4LxFinalDACL(logon, svcSID, kind string) (*windows.ACL, error) {
	ow, sv := uint32(0x100000), uint32(0x121001)
	if kind == "thread" {
		ow, sv = 0x100800, 0x120801
	}
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;;0x1fffff;;;%s)(A;;0x1fffff;;;SY)(A;;%#x;;;%s)(A;;%#x;;;OW)", logon, sv, svcSID, ow))
	if err != nil {
		return nil, err
	}
	dacl, _, err := sd.DACL()
	return dacl, err
}

// p4LxSetFinal sets h's DACL (protected) to p4LxFinalDACL.
func p4LxSetFinal(h windows.Handle, logon, svcSID, kind string) string {
	dacl, err := p4LxFinalDACL(logon, svcSID, kind)
	if err != nil {
		return err.Error()
	}
	return errString(windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
}

var p4LxLogonInSD = regexp.MustCompile(`;(S-1-5-5-\d+-\d+)\)`)

// p4LxLogonFromSD returns the one logon SID an SDDL's entries name, or a
// reason.
func p4LxLogonFromSD(sddl string) string {
	seen := map[string]bool{}
	for _, m := range p4LxLogonInSD.FindAllStringSubmatch(sddl, -1) {
		seen[m[1]] = true
	}
	if len(seen) != 1 {
		return fmt.Sprintf("none: %d logon SIDs in %q", len(seen), sddl)
	}
	for s := range seen {
		return s
	}
	return ""
}

// p4LxThreadSDs reads each of pid's threads' descriptor: tid -> SDDL or
// the error.
func p4LxThreadSDs(pid uint32) map[string]string {
	out := map[string]string{}
	for _, tid := range p4ThreadsOf(pid) {
		h, err := windows.OpenThread(windows.READ_CONTROL, false, tid)
		if err != nil {
			out[strconv.Itoa(int(tid))] = "open: " + err.Error()
			continue
		}
		out[strconv.Itoa(int(tid))] = sdOf(h)
		windows.CloseHandle(h)
	}
	return out
}

// p4LxCountSDs counts the descriptors that contain sub.
func p4LxCountSDs(sds map[string]string, sub string) int {
	n := 0
	for _, s := range sds {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

// p4LxExtra is what logon #1 could do beyond p4OpenProbe (items 6, 7, 9).
type p4LxExtra struct {
	WriteDACProcess  string `json:"write_dac_read_control_process"`
	ThreadsTotal     int    `json:"threads_total"`
	ThreadsWriteDAC  int    `json:"threads_write_dac_read_control_ok"`
	QueryLimited     string `json:"query_limited"`
	TokenDupImp      string `json:"open_process_token_dup_imp"`
	Duplicate        string `json:"duplicate_token,omitempty"`
	Impersonate      string `json:"impersonate,omitempty"`
	ImpersonatedAs   string `json:"impersonated_logon_sid,omitempty"`
	ThreadResume     string `json:"thread_resume,omitempty"`
	ThreadResumeTID  uint32 `json:"thread_resume_tid,omitempty"`
	ThreadsAfterTest int    `json:"threads_after,omitempty"`
}

// p4LxExtraProbe tries, as this process, items 6, 7 and (with resume) 9
// against tg. The prober's goroutine is locked to its thread, so an
// impersonation is on that thread and reverted at once.
func p4LxExtraProbe(tg p4Target, resume bool) p4LxExtra {
	x := p4LxExtra{WriteDACProcess: p4OpenAs(windows.WRITE_DAC|windows.READ_CONTROL, tg.PID)}
	tids := p4ThreadsOf(tg.PID)
	x.ThreadsTotal = len(tids)
	for _, tid := range tids {
		if p4OpenThreadAs(windows.WRITE_DAC|windows.READ_CONTROL, tid) == "ok" {
			x.ThreadsWriteDAC++
		}
	}
	x.QueryLimited = p4OpenAs(windows.PROCESS_QUERY_LIMITED_INFORMATION, tg.PID)
	if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, tg.PID); err != nil {
		x.TokenDupImp = "no process handle: " + err.Error()
	} else {
		var tok windows.Token
		err := windows.OpenProcessToken(h, windows.TOKEN_DUPLICATE|windows.TOKEN_IMPERSONATE, &tok)
		windows.CloseHandle(h)
		x.TokenDupImp = errString(err)
		if err == nil {
			var dup windows.Token
			err := windows.DuplicateTokenEx(tok, windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &dup)
			tok.Close()
			x.Duplicate = errString(err)
			if err == nil {
				err := windows.SetThreadToken(nil, dup)
				x.Impersonate = errString(err)
				if err == nil {
					var cur windows.Token
					if e := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &cur); e != nil {
						x.ImpersonatedAs = "OpenThreadToken: " + e.Error()
					} else {
						x.ImpersonatedAs = logonSIDOf(cur)
						cur.Close()
					}
					if e := windows.RevertToSelf(); e != nil {
						// The prober must not go on as another logon.
						panic("RevertToSelf: " + e.Error())
					}
				}
				dup.Close()
			}
		}
	}
	if resume {
		x.ThreadResumeTID = tg.TID
		if th, err := windows.OpenThread(p4ThreadResume, false, tg.TID); err != nil {
			x.ThreadResume = "open: " + err.Error()
		} else {
			prev, err := windows.ResumeThread(th)
			windows.CloseHandle(th)
			if err != nil {
				x.ThreadResume = "opened; ResumeThread: " + err.Error()
			} else {
				x.ThreadResume = fmt.Sprintf("opened; resumed (previous count %d)", prev)
			}
		}
	}
	return x
}

// p4LxMkdirAndFile makes the folder dir and a file in it.
func p4LxMkdirAndFile(dir string) string {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "mkdir: " + err.Error()
	}
	return "mkdir ok; file " + errString(os.WriteFile(filepath.Join(dir, "f.txt"), []byte("probe4\n"), 0o600))
}

// p4LxOwnFile reopens the run's own file path (made earlier), writes to
// it, reads it back and deletes it.
func p4LxOwnFile(path string) string {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0)
	if err != nil {
		return "reopen: " + err.Error()
	}
	_, werr := f.WriteString("again\n")
	f.Close()
	if werr != nil {
		return "write: " + werr.Error()
	}
	bb, err := os.ReadFile(path)
	if err != nil {
		return "read: " + err.Error()
	}
	if !bytes.Contains(bb, []byte("again")) {
		return "read: the write is not there"
	}
	return "reopen, write, read ok; delete " + errString(os.Remove(path))
}

// p4LxTools is the tools check: where to run (Dir), the tools' paths, and
// the key file for ssh (in Dir, the service's own).
type p4LxTools struct {
	Dir   string            `json:"dir"`
	Paths map[string]string `json:"paths"`
	Key   string            `json:"key,omitempty"`
}

// p4LxTool runs exe with args in dir with env, and reports the exit code
// and the first line of standard error (standard output is not kept: for
// ssh-keygen -y it is the public key).
func p4LxTool(dir string, env []string, exe string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir, cmd.Env = dir, env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	line := strings.TrimSpace(strings.SplitN(stderr.String(), "\n", 2)[0])
	if len(line) > 200 {
		line = line[:200]
	}
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return "run: " + err.Error()
		}
		code = ee.ExitCode()
	}
	return fmt.Sprintf("exit %d: %s", code, line)
}

// p4LxRunTools runs each tool in tl.Dir, with HOME, USERPROFILE, TEMP and
// TMP in it. It returns tool -> result, and "python_dir" -> the folder
// mkdtemp made (for the service to remove).
func p4LxRunTools(tl p4LxTools) map[string]string {
	out := map[string]string{}
	sysroot := os.Getenv("SystemRoot")
	var pathDirs []string
	for _, p := range tl.Paths {
		pathDirs = append(pathDirs, filepath.Dir(p))
	}
	pathDirs = append(pathDirs, filepath.Join(sysroot, "System32"))
	env := []string{"SystemRoot=" + sysroot, "PATH=" + strings.Join(pathDirs, ";"), "HOME=" + tl.Dir, "USERPROFILE=" + tl.Dir,
		"TEMP=" + tl.Dir, "TMP=" + tl.Dir, "GIT_CONFIG_NOSYSTEM=1"}
	if p := tl.Paths["git"]; p != "" {
		out["git"] = p4LxTool(tl.Dir, env, p, "init", "-q", "repo")
		if strings.HasPrefix(out["git"], "exit 0") {
			out["git"] += "; commit " + p4LxTool(tl.Dir, env, p, "-C", "repo", "-c", "user.name=probe", "-c", "user.email=probe@example.invalid",
				"commit", "--allow-empty", "-q", "-m", "probe")
		}
	} else {
		out["git"] = "not found"
	}
	if p := tl.Paths["node"]; p != "" {
		out["node"] = p4LxTool(tl.Dir, env, p, "-e", "require('fs').writeFileSync('node.txt','x');require('fs').unlinkSync('node.txt')")
	} else {
		out["node"] = "not found"
	}
	if p := tl.Paths["python"]; p != "" {
		mk := filepath.Join(tl.Dir, "python-made.txt")
		out["python"] = p4LxTool(tl.Dir, env, p, "-c",
			"import tempfile,os;d=tempfile.mkdtemp(dir='.');open(os.path.join(d,'f'),'w').write('x');open('python-made.txt','w').write(os.path.basename(d))")
		if bb, err := os.ReadFile(mk); err == nil {
			out["python_dir"] = filepath.Join(tl.Dir, strings.TrimSpace(string(bb)))
		}
	} else {
		out["python"] = "not found"
	}
	if p := tl.Paths["ssh-keygen"]; p != "" && tl.Key != "" {
		out["ssh_keygen_y"] = p4LxTool(tl.Dir, env, p, "-y", "-f", tl.Key)
	} else {
		out["ssh_keygen_y"] = "not found"
	}
	if p := tl.Paths["ssh"]; p != "" && tl.Key != "" {
		// Nothing listens on port 1: the key's file check comes first, so
		// a refused key file shows as such, an accepted one as a failed
		// connection.
		out["ssh_i"] = p4LxTool(tl.Dir, env, p, "-i", tl.Key, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=NUL", "-o", "ConnectTimeout=5", "-o", "IdentitiesOnly=yes", "-p", "1", "probe@127.0.0.1", "exit")
	} else {
		out["ssh_i"] = "not found"
	}
	return out
}

// p4LxLauncherX is variant x's launcher record.
type p4LxLauncherX struct {
	Phase           string            `json:"phase"`
	PID             uint32            `json:"pid"`
	User            string            `json:"user"`
	LogonSID        string            `json:"logon_sid"`
	MainMS          int64             `json:"main_ms_after_create"`
	AtMain          map[string]string `json:"threads_at_main"`
	SelfDefaultDACL string            `json:"self_default_dacl"`
	LockedThreads   int               `json:"locked_threads"`
	LockErrors      []string          `json:"lock_errors,omitempty"`
	LockMS          int64             `json:"lock_ms_after_create"`
	AfterLock       map[string]string `json:"threads_after_lock"`
	AfterMore       map[string]string `json:"threads_after_more"`
	ProcessSD       string            `json:"process_sd"`
	Restricted      string            `json:"restricted_token"`
	ProgDefaultDACL string            `json:"program_default_dacl"`
	ProgStart       string            `json:"program_start"`
	ProgPID         uint32            `json:"program_pid,omitempty"`
	ProgTID         uint32            `json:"program_tid,omitempty"`
	ProgThreadSD    string            `json:"program_first_thread_sd,omitempty"`
	ProgResume      string            `json:"program_resume,omitempty"`
	Done            bool              `json:"done"`
}

// runP4LxLauncherX is variant x's launcher: its first act is the default
// access list and the lock of every thread it has; it then makes more
// threads, starts the program suspended, and resumes it only when the
// service says (after logon #1 tried THREAD_RESUME on it).
func runP4LxLauncherX() int {
	runtime.LockOSThread()
	start := time.Now()
	pid := windows.GetCurrentProcessId()
	atMain := p4LxThreadSDs(pid)
	self := windows.GetCurrentProcessToken()
	rec := p4LxLauncherX{Phase: "x", PID: pid, AtMain: atMain}
	rec.LogonSID = logonSIDOf(self)
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_DEFAULT, &tok); err != nil {
		rec.SelfDefaultDACL = "OpenProcessToken: " + err.Error()
	} else {
		rec.SelfDefaultDACL = p4LxSetDefaultDACL(tok, rec.LogonSID, *p4SvcSID)
		tok.Close()
	}
	for _, tid := range p4ThreadsOf(pid) {
		h, err := windows.OpenThread(windows.WRITE_DAC|windows.READ_CONTROL, false, tid)
		if err != nil {
			rec.LockErrors = append(rec.LockErrors, fmt.Sprintf("%d open: %v", tid, err))
			continue
		}
		if s := p4LxSetFinal(h, rec.LogonSID, *p4SvcSID, "thread"); s != "ok" {
			rec.LockErrors = append(rec.LockErrors, fmt.Sprintf("%d set: %s", tid, s))
		} else {
			rec.LockedThreads++
		}
		windows.CloseHandle(h)
	}
	lockAt := time.Now()
	var ct, et, kt, ut windows.Filetime
	if windows.GetProcessTimes(windows.CurrentProcess(), &ct, &et, &kt, &ut) == nil {
		created := time.Unix(0, ct.Nanoseconds())
		rec.MainMS, rec.LockMS = start.Sub(created).Milliseconds(), lockAt.Sub(created).Milliseconds()
	} else {
		rec.MainMS, rec.LockMS = -1, -1
	}
	rec.User = readTokenFacts(self).User
	rec.AfterLock = p4LxThreadSDs(pid)
	for i := 0; i < 4; i++ {
		ready := make(chan struct{})
		go func() {
			runtime.LockOSThread()
			close(ready)
			select {}
		}()
		<-ready
	}
	rec.AfterMore = p4LxThreadSDs(pid)
	rec.ProcessSD = sdOf(windows.CurrentProcess())
	dir := filepath.Dir(*p4Out)
	restricted, rs, _ := restrictedForService(*p4SvcSID)
	rec.Restricted = rs
	var held windows.ProcessInformation
	if restricted != 0 {
		rec.ProgDefaultDACL = setTokenDefaultDACLLogon(restricted, rec.LogonSID)
		out := filepath.Join(dir, "launcherx-prog-x.json")
		pi, err := startSuspended(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=launcherx-prog -p4-out="%s" -p4-exe="%s" -p4-label=x`,
			out, *p4Exe), "")
		restricted.Close()
		if err != nil {
			rec.ProgStart = err.Error()
		} else {
			held = pi
			rec.ProgStart, rec.ProgPID, rec.ProgTID = "ok, held suspended", pi.ProcessId, pi.ThreadId
			rec.ProgThreadSD = sdOf(pi.Thread)
		}
	}
	rec.Phase = "prog_held"
	_ = writeJSON(*p4Out, rec)
	if held.Process != 0 {
		release := filepath.Join(filepath.Dir(*p4Exe), "launcherx-release-x.txt")
		rec.ProgResume = "no release in 3m"
		for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			if _, err := os.Stat(release); err == nil {
				prev, err := windows.ResumeThread(held.Thread)
				if err != nil {
					rec.ProgResume = "ResumeThread: " + err.Error()
				} else {
					rec.ProgResume = fmt.Sprintf("ok (previous count %d)", prev)
				}
				break
			}
		}
		windows.CloseHandle(held.Thread)
		windows.CloseHandle(held.Process)
	}
	rec.Phase, rec.Done = "done", true
	_ = writeJSON(*p4Out, rec)
	time.Sleep(20 * time.Minute)
	return 0
}

// p4LxX is the service's side of variant x.
type p4LxX struct {
	Create            string            `json:"create"`
	SuspendCount      int               `json:"suspend_count_at_create"`
	ProcessSDAsCreate string            `json:"process_sd_as_created"`
	LogonFromSD       string            `json:"logon_sid_from_sd"`
	SetProcess        string            `json:"set_process_dacl"`
	SetThread         string            `json:"set_thread_dacl"`
	WindowMS          float64           `json:"window_ms"`
	ProcessGranted    string            `json:"process_handle_granted"`
	ThreadGranted     string            `json:"thread_handle_granted"`
	TokenViaHandle    string            `json:"token_logon_sid_via_handle"`
	ProcessSDAfter    string            `json:"process_sd_after_lock"`
	ThreadSDAfter     string            `json:"thread_sd_after_lock"`
	AtResume          map[string]string `json:"threads_at_resume"`
	ResumeMS          float64           `json:"resume_ms_after_create"`
	Launcher          p4LxLauncherX     `json:"launcher"`
	Program           p4LxProg          `json:"program"`
	ProgramPID        uint32            `json:"program_pid"`
	StageAck          map[string]string `json:"stage_ack"`
	Folders           map[string]string `json:"folders"`
	FolderSDDL        map[string]string `json:"folder_sddl"`
	FileSDDL          map[string]string `json:"file_sddl"`
	KeySDDL           string            `json:"key_sddl,omitempty"`
	KeyWrite          string            `json:"key_write,omitempty"`
	PythonDirSDDL     string            `json:"python_dir_sddl,omitempty"`
	Remove            map[string]string `json:"service_remove"`
	Windows           []float64         `json:"window_alone_ms"`
	WindowErrors      []string          `json:"window_alone_errors,omitempty"`
}

// p4LxSvcEnv is what runP4LxVariantX uses of runP4LxSvc.
type p4LxSvcEnv struct {
	c        probe4Config
	ua       probeUser
	desk     string
	svcSID   string
	cmdDir   string
	args     func(phase, label string) string
	keep     func(pi windows.ProcessInformation, job windows.Handle)
	folder   func(path string)
	writeCmd func(label string, cmd p4LxCmd)
	stage    func(cmd p4LxCmd) string
}

func p4Millis(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// runP4LxVariantX runs variant x and the window-alone launches.
func runP4LxVariantX(e p4LxSvcEnv) *p4LxX {
	x := &p4LxX{StageAck: map[string]string{}, Folders: map[string]string{}, FolderSDDL: map[string]string{},
		FileSDDL: map[string]string{}, Remove: map[string]string{}, SuspendCount: -1}
	pi, job, st, created := p4StartHeld(e.ua, e.c.Exe, e.desk, e.args("x", "x"))
	x.Create = st
	if st != "ok" {
		return x
	}
	e.keep(pi, job)
	// The design's lock, first: nothing else between the create and it.
	x.ProcessSDAsCreate = sdOf(pi.Process)
	x.LogonFromSD = p4LxLogonFromSD(x.ProcessSDAsCreate)
	if p4IsLogonSID(x.LogonFromSD) {
		x.SetProcess = p4LxSetFinal(pi.Process, x.LogonFromSD, e.svcSID, "process")
		x.SetThread = p4LxSetFinal(pi.Thread, x.LogonFromSD, e.svcSID, "thread")
	} else {
		x.SetProcess, x.SetThread = "no logon SID", "no logon SID"
	}
	x.WindowMS = p4Millis(time.Since(created))
	if prev, _, _ := procSuspendThread.Call(uintptr(pi.Thread)); uint32(prev) != 0xffffffff {
		_, _ = windows.ResumeThread(pi.Thread)
		x.SuspendCount = int(uint32(prev))
	}
	x.ProcessGranted, x.ThreadGranted = p4Granted(pi.Process), p4Granted(pi.Thread)
	x.TokenViaHandle = p4LxTokenLogon(pi.Process)
	x.ProcessSDAfter, x.ThreadSDAfter = sdOf(pi.Process), sdOf(pi.Thread)
	target := p4Target{Label: "x", PID: pi.ProcessId, TID: pi.ThreadId}

	// (b) after the service's lock, still suspended.
	x.StageAck["b"] = e.stage(p4LxCmd{Stage: "x-b", Targets: []p4Target{target}, Extra: true})

	// Resume; the launcher locks its threads and holds its program.
	_, _ = windows.ResumeThread(pi.Thread)
	x.ResumeMS = p4Millis(time.Since(created))
	x.AtResume = p4LxThreadSDs(pi.ProcessId)
	launcherOut := filepath.Join(e.ua.OutDir, "launcherx-launcher-x.json")
	x.Launcher, _ = p4LxWait(launcherOut, 45*time.Second, func(l p4LxLauncherX) bool { return l.Phase == "prog_held" || l.Done })
	targets := []p4Target{target}
	if x.Launcher.ProgPID != 0 {
		x.ProgramPID = x.Launcher.ProgPID
		targets = append(targets, p4Target{Label: "x-prog", PID: x.Launcher.ProgPID, TID: x.Launcher.ProgTID})
	}
	// Held: the program's first thread is still suspended; logon #1 tries
	// THREAD_RESUME on it (item 9).
	x.StageAck["held"] = e.stage(p4LxCmd{Stage: "x-held", Targets: targets, Extra: true, ResumeLabel: "x-prog"})
	release := filepath.Join(e.cmdDir, "launcherx-release-x.txt")
	_ = os.WriteFile(release, []byte("go"), 0o600)
	e.folder(release)
	x.Launcher, _ = p4LxWait(launcherOut, 45*time.Second, func(l p4LxLauncherX) bool { return l.Done })
	progOut := filepath.Join(e.ua.OutDir, "launcherx-prog-x.json")
	x.Program, _ = p4LxWait(progOut, 30*time.Second, func(p p4LxProg) bool { return p.LogonSID != "" })

	// (c) after everything.
	x.StageAck["c"] = e.stage(p4LxCmd{Stage: "x-c", Targets: targets, Extra: true})

	// Run files (item 4) and tools (item 10), with the SID from the
	// descriptor as created.
	pc := p4LxCmd{Seq: 1, Stage: "ctl", Targets: []p4Target{target}}
	var files []string
	if logon := x.LogonFromSD; p4IsLogonSID(logon) {
		for _, kind := range []string{"f1", "f2"} {
			name := p4LxFolder("x"+kind, e.c.Tag)
			path := filepath.Join(e.cmdDir, name)
			sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + e.svcSID + ")(A;OICI;FA;;;" + logon + ")"
			if kind == "f2" {
				sddl += "(A;OICIIO;0x120000;;;OW)"
			}
			x.Folders[name] = p4LxMakeDir(path, sddl)
			if x.Folders[name] == "ok" {
				e.folder(path)
				x.FolderSDDL[name] = p4SDDL(path)
				files = append(files, filepath.Join(path, "run.txt"))
				if kind == "f2" {
					pc.Mkdirs = []string{filepath.Join(path, "sub")}
					pc.Own = []string{filepath.Join(path, "run.txt")}
				}
			}
		}
		// The final folder lists: logon Modify, OWNER RIGHTS 0x120000
		// inherit-only, made (and so owned) by the service.
		name := p4LxFolder("xtools", e.c.Tag)
		path := filepath.Join(e.cmdDir, name)
		x.Folders[name] = p4LxMakeDir(path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+e.svcSID+")(A;OICI;0x1301bf;;;"+logon+")(A;OICIIO;0x120000;;;OW)")
		if x.Folders[name] == "ok" {
			e.folder(path)
			x.FolderSDDL[name] = p4SDDL(path)
			tl := &p4LxTools{Dir: path, Paths: e.c.Tools}
			if e.c.SSHKey != "" {
				key := filepath.Join(path, "id_probe")
				x.KeyWrite = p4LxWriteKey(e.c.SSHKey, key, "D:P(A;;FA;;;"+e.svcSID+")(A;;FA;;;SY)(A;;FR;;;"+logon+")")
				x.KeySDDL = p4SDDL(key)
				if x.KeyWrite == "ok" {
					tl.Key = key
				}
			}
			pc.Tools = tl
		}
	}
	pc.Files = files
	e.writeCmd("x", pc)
	if prog, ok := p4LxWait(progOut, 9*time.Minute, func(p p4LxProg) bool { return p.Ack >= 1 }); ok {
		x.Program, x.StageAck["ctl"] = prog, "ok"
	} else {
		x.StageAck["ctl"] = "no ack"
	}
	for _, f := range files {
		x.FileSDDL[filepath.Base(filepath.Dir(f))] = p4SDDL(f)
	}
	if len(files) > 0 {
		x.StageAck["files"] = e.stage(p4LxCmd{Stage: "x-files", Files: files})
	}
	if d := x.Program.Tools["python_dir"]; d != "" {
		x.PythonDirSDDL = p4SDDL(d)
		x.Remove["python_dir"] = errString(os.RemoveAll(d))
	}
	e.writeCmd("x", p4LxCmd{Seq: 2, Stage: "end", End: true})
	// The service empties and deletes each folder (the run's files, its
	// own folder in f2, the tools' output).
	for name := range x.Folders {
		if x.Folders[name] == "ok" {
			x.Remove[name] = errString(os.RemoveAll(filepath.Join(e.cmdDir, name)))
		}
	}

	// The window alone: create, read the descriptor, lock; no launcher.
	for i := 1; i <= p4LxWindowRuns; i++ {
		wpi, wjob, wst, wcreated := p4StartHeld(e.ua, e.c.Exe, e.desk, e.args("w", "w"+strconv.Itoa(i)))
		if wst != "ok" {
			x.WindowErrors = append(x.WindowErrors, wst)
			continue
		}
		logon := p4LxLogonFromSD(sdOf(wpi.Process))
		sp, stt := "no logon SID", "no logon SID"
		if p4IsLogonSID(logon) {
			sp, stt = p4LxSetFinal(wpi.Process, logon, e.svcSID, "process"), p4LxSetFinal(wpi.Thread, logon, e.svcSID, "thread")
		}
		ms := p4Millis(time.Since(wcreated))
		if sp != "ok" || stt != "ok" {
			x.WindowErrors = append(x.WindowErrors, fmt.Sprintf("run %d: process %s, thread %s", i, sp, stt))
		} else {
			x.Windows = append(x.Windows, ms)
		}
		_ = windows.TerminateJobObject(wjob, 1)
		windows.CloseHandle(wjob)
		windows.CloseHandle(wpi.Process)
		windows.CloseHandle(wpi.Thread)
	}
	return x
}

// p4LxMakeDir makes path with the SDDL as its descriptor.
func p4LxMakeDir(path, sddl string) string {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err.Error()
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, _ := windows.UTF16PtrFromString(path)
	return errString(windows.CreateDirectory(p, sa))
}

// p4LxWriteKey writes the key to dst, made with the SDDL as its
// descriptor.
func p4LxWriteKey(key, dst, sddl string) string {
	bb := []byte(key)
	defer clear(bb)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err.Error()
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, _ := windows.UTF16PtrFromString(dst)
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return "create: " + err.Error()
	}
	defer windows.CloseHandle(h)
	var n uint32
	return errString(windows.WriteFile(h, bb, &n, nil))
}

// p4LxToolsControl runs the tools as this process (the administrator) in
// a plain folder: the control for the run's results.
func p4LxToolsControl(t *testing.T, paths map[string]string, key string) map[string]string {
	dir := t.TempDir()
	k := ""
	if key != "" {
		k = filepath.Join(dir, "id_probe")
		bb, err := os.ReadFile(key)
		if err == nil {
			err = os.WriteFile(k, bb, 0o600)
			clear(bb)
		}
		if err != nil {
			t.Logf("tools control: key copy: %v", err)
			k = ""
		} else if p := paths["icacls"]; p != "" {
			// As ssh-keygen wants a key: only the current user and SYSTEM.
			_ = p4Run(30*time.Second, p, k, "/inheritance:r", "/grant:r", os.Getenv("USERNAME")+":F", "SYSTEM:F")
		}
	}
	return p4LxRunTools(p4LxTools{Dir: dir, Paths: paths, Key: k})
}

// p4LxXTools finds the tools for the check and makes a throwaway key; it
// returns the paths, the key file and the key's contents.
func p4LxXTools(t *testing.T, dir string) (map[string]string, string, string) {
	paths := map[string]string{}
	for _, n := range []string{"git", "node", "python", "ssh", "ssh-keygen", "icacls"} {
		if p, err := exec.LookPath(n); err == nil {
			paths[n] = p
		}
	}
	key, content := "", ""
	if p := paths["ssh-keygen"]; p != "" {
		k := filepath.Join(dir, "probe-key-"+randHex(4))
		r := p4Run(60*time.Second, p, "-q", "-t", "ed25519", "-N", "", "-C", "probe", "-f", k)
		t.Cleanup(func() { _ = os.Remove(k); _ = os.Remove(k + ".pub") })
		if bb, err := os.ReadFile(k); strings.HasPrefix(r, "exit 0") && err == nil {
			key, content = k, string(bb)
		} else {
			t.Logf("ssh-keygen: %s (read: %v)", r, err)
		}
	}
	return paths, key, content
}

// p4LxXFacts logs variant x and checks its positive controls.
func p4LxXFacts(t *testing.T, x *p4LxX, pr p4LxProber, admin map[string]p4LxAdminRead, control map[string]string, tag string) {
	if x == nil {
		t.Errorf("variant x: no record")
		return
	}
	adm := admin["launcher_x"]
	p4Fact(t, "launcher x", "create", x.Create, "suspend_count_at_create", strconv.Itoa(x.SuspendCount),
		"process_sd_as_created", x.ProcessSDAsCreate, "logon_sid_from_sd", x.LogonFromSD,
		"admin_logon_sid", adm.LogonSID, "sd_equals_admin", p4LxCmp(x.LogonFromSD, "from_sd", adm.LogonSID, "admin", false),
		"token_via_handle", x.TokenViaHandle, "set_process_dacl", x.SetProcess, "set_thread_dacl", x.SetThread,
		"window_ms", strconv.FormatFloat(x.WindowMS, 'f', 1, 64), "window_includes", "job assignment and UI limits (p4StartHeld), the SD read",
		"process_handle_granted", x.ProcessGranted, "thread_handle_granted", x.ThreadGranted,
		"process_sd_after_lock", x.ProcessSDAfter, "thread_sd_after_lock", x.ThreadSDAfter, "stage_acks", fmt.Sprint(x.StageAck))
	var ws []string
	min, max := 0.0, 0.0
	for i, w := range x.Windows {
		ws = append(ws, strconv.FormatFloat(w, 'f', 1, 64))
		if i == 0 || w < min {
			min = w
		}
		if i == 0 || w > max {
			max = w
		}
	}
	p4Fact(t, "launcher x window_alone", "runs", strconv.Itoa(len(x.Windows)), "ms", strings.Join(ws, ","),
		"min_ms", strconv.FormatFloat(min, 'f', 1, 64), "max_ms", strconv.FormatFloat(max, 'f', 1, 64),
		"errors", strings.Join(x.WindowErrors, "; "), "includes", "job assignment and UI limits, the SD read, two DACL sets; no prober wait")
	l := x.Launcher
	const runnerDefault = "(A;;0x1fffff;;;" // logon or SY full: present in both
	p4Fact(t, "launcher x threads", "at_resume", strconv.Itoa(len(x.AtResume)), "at_resume_with_ow",
		strconv.Itoa(p4LxCountSDs(x.AtResume, ";;;OW)")), "resume_ms_after_create", strconv.FormatFloat(x.ResumeMS, 'f', 1, 64),
		"at_main", strconv.Itoa(len(l.AtMain)), "at_main_with_ow", strconv.Itoa(p4LxCountSDs(l.AtMain, ";;;OW)")),
		"main_ms_after_create", strconv.FormatInt(l.MainMS, 10), "self_default_dacl", l.SelfDefaultDACL,
		"locked_threads", strconv.Itoa(l.LockedThreads), "lock_errors", strings.Join(l.LockErrors, "; "),
		"lock_ms_after_create", strconv.FormatInt(l.LockMS, 10),
		"after_lock", strconv.Itoa(len(l.AfterLock)), "after_lock_with_ow", strconv.Itoa(p4LxCountSDs(l.AfterLock, ";;;OW)")),
		"after_more", strconv.Itoa(len(l.AfterMore)), "after_more_with_ow", strconv.Itoa(p4LxCountSDs(l.AfterMore, ";;;OW)")),
		"full_entries_seen", strconv.Itoa(p4LxCountSDs(l.AtMain, runnerDefault)), "process_sd", l.ProcessSD,
		"self_reported", "at_main,after_lock,after_more (the launcher's own reads)")
	for k, v := range l.AtMain {
		p4Fact(t, "launcher x thread_at_main", "tid", k, "sd", v)
	}
	for k, v := range x.AtResume {
		p4Fact(t, "launcher x thread_at_resume", "tid", k, "sd", v)
	}
	p4Fact(t, "launcher x program", "start", l.ProgStart, "pid", strconv.Itoa(int(l.ProgPID)), "default_dacl", l.ProgDefaultDACL,
		"first_thread_sd", l.ProgThreadSD, "resume_by_launcher", l.ProgResume, "process_sd", x.Program.ProcessSD,
		"thread_sd", x.Program.ThreadSD, "admin_token_sd", admin["launcher_x_program"].TokenSD,
		"admin_logon_sid", admin["launcher_x_program"].LogonSID)
	for _, st := range []string{"b", "held", "c"} {
		for _, lb := range []string{"x", "x-prog"} {
			key := "x-" + st + "/" + lb
			pb, ok := pr.Probes[key]
			if !ok {
				continue
			}
			ex := pr.Extra[key]
			p4Fact(t, "launcher x logon1", "stage", st, "target", lb, "vm_rw_dup_query", pb.VMRWDupQuery,
				"write_dac_read_control_process", ex.WriteDACProcess, "write_owner", pb.WriteOwner,
				"main_thread_set_context", pb.MainThread, "threads_total", strconv.Itoa(pb.ThreadsTotal),
				"threads_set_context_ok", strconv.Itoa(pb.ThreadsOK), "threads_write_dac_ok", strconv.Itoa(ex.ThreadsWriteDAC),
				"query_limited", ex.QueryLimited, "open_process_token_dup_imp", ex.TokenDupImp, "duplicate", ex.Duplicate,
				"impersonate", ex.Impersonate, "impersonated_logon_sid", ex.ImpersonatedAs,
				"thread_resume", ex.ThreadResume, "thread_resume_tid", strconv.Itoa(int(ex.ThreadResumeTID)))
		}
	}
	// Baselines: variant p's launcher as created (stage a) and its program
	// at (c), whose default list is the program's in x too.
	for _, k := range []string{"p-a/p", "p-c/p", "p-c/p-prog", "s-c/s"} {
		ex, ok := pr.Extra[k]
		if !ok {
			p4Fact(t, "launcher x baseline", "key", k, "record", "none")
			continue
		}
		p4Fact(t, "launcher x baseline", "key", k, "write_dac_read_control_process", ex.WriteDACProcess,
			"threads_total", strconv.Itoa(ex.ThreadsTotal), "threads_write_dac_ok", strconv.Itoa(ex.ThreadsWriteDAC),
			"query_limited", ex.QueryLimited, "open_process_token_dup_imp", ex.TokenDupImp, "duplicate", ex.Duplicate,
			"impersonate", ex.Impersonate, "impersonated_logon_sid", ex.ImpersonatedAs)
	}
	ctl := x.Program.Probes["ctl/x"]
	p4Fact(t, "launcher x logon2_control", "vm_rw_dup_query", ctl.VMRWDupQuery, "main_thread_set_context", ctl.MainThread,
		"threads_total", strconv.Itoa(ctl.ThreadsTotal), "threads_set_context_ok", strconv.Itoa(ctl.ThreadsOK))
	// Item 4.
	oc := pr.Files["x-files/owner-control"]
	p4Fact(t, "launcher x owner_control", "open_exact", oc.WriteDACRead, "rewrite", oc.Rewrite)
	for _, kind := range []string{"xf1", "xf2"} {
		name := p4LxFolder(kind, tag)
		f := pr.Files["x-files/"+name]
		cr := "credited"
		switch {
		case !p4IsLogonSID(x.LogonFromSD):
			cr = "uncredited: no logon SID from the descriptor"
		case oc.WriteDACRead != "ok":
			cr = "uncredited: the owner control failed"
		case kind == "xf2" && pr.Files["x-files/"+p4LxFolder("xf1", tag)].WriteDACRead != "ok":
			cr = "uncredited: xf1 control failed"
		}
		p4Fact(t, "launcher x file", "folder", kind, "credit", cr, "logon_sid_source", "service read of the descriptor as created",
			"folder_create", x.Folders[name], "folder_sddl", x.FolderSDDL[name], "run_create", x.Program.Files[name],
			"file_sddl", x.FileSDDL[name], "logon1_read", f.Read, "logon1_write_dac_read_control", f.WriteDACRead,
			"logon1_rewrite", f.Rewrite, "logon1_read_after", f.ReadAfter, "service_remove", x.Remove[name])
	}
	f2 := p4LxFolder("xf2", tag)
	p4Fact(t, "launcher x run_own", "subfolder", x.Program.Mkdirs[f2+"/sub"], "reopen_write_delete", x.Program.Own[f2])
	// Item 10.
	tools := p4LxFolder("xtools", tag)
	p4Fact(t, "launcher x tools_folder", "create", x.Folders[tools], "sddl", x.FolderSDDL[tools], "key_write", x.KeyWrite,
		"key_sddl", x.KeySDDL, "python_dir_sddl", x.PythonDirSDDL, "python_dir_service_remove", x.Remove["python_dir"],
		"service_remove", x.Remove[tools])
	for _, n := range []string{"git", "node", "python", "ssh_keygen_y", "ssh_i"} {
		cr := "credited"
		if !strings.HasPrefix(control[n], "exit 0") && !(n == "ssh_i" && strings.Contains(control[n], "onnect")) {
			cr = "uncredited: the administrator's control did not work"
		}
		p4Fact(t, "launcher x tool", "tool", n, "run", x.Program.Tools[n], "control", control[n], "credit", cr)
	}

	// Positive controls (assert).
	if x.Create != "ok" {
		t.Errorf("variant x: create %q", x.Create)
		return
	}
	if x.SuspendCount < 1 {
		t.Errorf("variant x: not suspended at create")
	}
	if !p4IsLogonSID(x.LogonFromSD) {
		t.Errorf("variant x: no logon SID in the descriptor as created: %q", x.LogonFromSD)
	} else if adm.LogonSID != x.LogonFromSD {
		t.Errorf("variant x: the descriptor's logon SID %q is not the administrator's read %q", x.LogonFromSD, adm.LogonSID)
	}
	if x.SetProcess != "ok" || x.SetThread != "ok" {
		t.Errorf("variant x: the service's lock: process %q, thread %q", x.SetProcess, x.SetThread)
	}
	for _, st := range []string{"b", "held", "c", "ctl", "files"} {
		if x.StageAck[st] != "ok" {
			t.Errorf("variant x: stage %s not acknowledged: %q", st, x.StageAck[st])
		}
	}
	if ctl.VMRWDupQuery != "ok" || ctl.MainThread != "ok" || ctl.ThreadsOK == 0 {
		t.Errorf("variant x: logon #2's program could not open its launcher: process %q, thread %q, %d threads", ctl.VMRWDupQuery, ctl.MainThread, ctl.ThreadsOK)
	}
	if len(x.Windows) == 0 {
		t.Errorf("variant x: no window measured alone: %v", x.WindowErrors)
	}
}
