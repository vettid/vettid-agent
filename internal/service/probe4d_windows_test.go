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
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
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

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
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
	ThreadsResume    int    `json:"threads_resume_ok"`
	QueryLimited     string `json:"query_limited"`
	TokenDupImp      string `json:"open_process_token_dup_imp"`
	Duplicate        string `json:"duplicate_token,omitempty"`
	Impersonate      string `json:"impersonate,omitempty"`
	ImpersonatedAs   string `json:"impersonated_logon_sid,omitempty"`
	ImpLevel         string `json:"impersonation_level,omitempty"`
	ActAs            string `json:"act_as_impersonated,omitempty"`
	ActAlone         string `json:"act_alone"` // the same open, not impersonating
	ResumeOpen       string `json:"thread_resume_open"`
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
		if p4OpenThreadAs(p4ThreadResume, tid) == "ok" {
			x.ThreadsResume++
		}
	}
	x.QueryLimited = p4OpenAs(windows.PROCESS_QUERY_LIMITED_INFORMATION, tg.PID)
	x.ActAlone = p4OpenAs(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_INFORMATION, tg.PID)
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
						var lvl uint32
						var n uint32
						if e := windows.GetTokenInformation(cur, windows.TokenImpersonationLevel, (*byte)(unsafe.Pointer(&lvl)), 4, &n); e != nil {
							x.ImpLevel = "GetTokenInformation: " + e.Error()
						} else {
							x.ImpLevel = map[uint32]string{0: "anonymous", 1: "identification", 2: "impersonation", 3: "delegation"}[lvl]
						}
						cur.Close()
					}
					// An act only logon #2 may do: open the target for VM read
					// (its access list gives the logon SID all; logon #1 none;
					// act_alone is logon #1's own try). At identification
					// level the open fails with a bad impersonation level.
					x.ActAs = p4OpenAs(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_INFORMATION, tg.PID)
					if e := windows.RevertToSelf(); e != nil {
						// The prober must not go on as another logon.
						panic("RevertToSelf: " + e.Error())
					}
				}
				dup.Close()
			}
		}
	}
	// THREAD_RESUME, open only (no resume): on every target, so variant
	// p's program at (c) is the baseline of the program's held thread.
	x.ResumeOpen = p4OpenThreadAs(p4ThreadResume, tg.TID)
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

// p4LxOwnFile makes the run's own file path, then reopens it, writes to
// it, reads it back and deletes it.
func p4LxOwnFile(path string) string {
	if err := os.WriteFile(path, []byte("probe4 own\n"), 0o600); err != nil {
		return "create: " + err.Error()
	}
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
	Port  int               `json:"port,omitempty"` // the loopback SSH server
	// Tmp, if set, is TEMP and TMP (else Dir); Reg, if set, names an HKCU
	// key the tools write and remove (no hive is loaded under LogonUser).
	Tmp string `json:"tmp,omitempty"`
	Reg string `json:"reg,omitempty"`
	// The key variants the run writes itself, copied from Key (which it
	// may read).
	KeyVariants []p4LxKeyVar `json:"key_variants,omitempty"`
}

// p4LxKeyVar is a key file the run writes with SDDL, at Path.
type p4LxKeyVar struct {
	Name string `json:"name"`
	SDDL string `json:"sddl"`
	Path string `json:"path"`
}

// p4LxKeyVariants are the key lists to try, owned by the run (its user).
func p4LxKeyVariants(logon string) []p4LxKeyVar {
	return []p4LxKeyVar{
		{Name: "a", SDDL: "D:P(A;;FR;;;" + logon + ")(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120000;;;OW)"},
		{Name: "b", SDDL: "D:P(A;;FR;;;" + logon + ")(A;;FA;;;SY)(A;;0x120000;;;OW)"},
		{Name: "c", SDDL: "D:P(A;;FR;;;" + logon + ")"},
	}
}

// p4LxTool runs exe with args in dir with env, and reports the exit code
// and the last line of standard error (standard output is not kept: for
// ssh-keygen -y it is the public key).
func p4LxTool(dir string, env []string, exe string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir, cmd.Env = dir, env
	cmd.WaitDelay = 5 * time.Second // a grandchild holding standard error
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	line := strings.TrimSpace(lines[len(lines)-1])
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

// p4LxToolAll is p4LxTool with the whole of standard output and error
// (up to 3000 bytes each).
func p4LxToolAll(dir string, env []string, exe string, args ...string) string {
	return p4LxToolOut(dir, env, exe, false, args...)
}

// p4LxToolAllTail is p4LxToolAll keeping the last 3000 bytes of each.
func p4LxToolAllTail(dir string, env []string, exe string, args ...string) string {
	return p4LxToolOut(dir, env, exe, true, args...)
}

func p4LxToolOut(dir string, env []string, exe string, tail bool, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir, cmd.Env = dir, env
	cmd.WaitDelay = 5 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	cut := func(b []byte) string {
		if len(b) > 3000 {
			if tail {
				b = b[len(b)-3000:]
			} else {
				b = b[:3000]
			}
		}
		return strconv.Quote(string(b))
	}
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return "run: " + err.Error()
		}
		code = ee.ExitCode()
	}
	return fmt.Sprintf("exit %d (%#x); stdout %s; stderr %s", code, uint32(code), cut(stdout.Bytes()), cut(stderr.Bytes()))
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
	// OpenSSH for Windows needs ProgramData (its configuration folder).
	progData := os.Getenv("ProgramData")
	if progData == "" {
		progData = filepath.Join(filepath.VolumeName(sysroot)+`\`, "ProgramData")
	}
	tmp := tl.Dir
	if tl.Tmp != "" {
		tmp = tl.Tmp
	}
	env := []string{"SystemRoot=" + sysroot, "PATH=" + strings.Join(pathDirs, ";"), "HOME=" + tl.Dir, "USERPROFILE=" + tl.Dir,
		"TEMP=" + tmp, "TMP=" + tmp, "GIT_CONFIG_NOSYSTEM=1", "ProgramData=" + progData, "ALLUSERSPROFILE=" + progData}
	if tl.Reg != "" {
		// Item 23: HKCU without the user's hive.
		reg := filepath.Join(sysroot, "System32", "reg.exe")
		user := readTokenFacts(windows.GetCurrentProcessToken()).User
		if k, err := registry.OpenKey(registry.USERS, user+`\Software`, registry.QUERY_VALUE); err != nil {
			out["hive"] = "HKEY_USERS\\<user SID> not loaded: " + err.Error() + " (HKCU is then .DEFAULT)"
		} else {
			out["hive"] = "HKEY_USERS\\<user SID> loaded"
			k.Close()
		}
		k := `HKCU\Software\` + tl.Reg
		out["reg_add"] = p4LxToolAll(tl.Dir, env, reg, "add", k, "/v", "probe", "/d", "1", "/f")
		out["reg_query"] = p4LxToolAll(tl.Dir, env, reg, "query", k)
		out["reg_delete"] = p4LxToolAll(tl.Dir, env, reg, "delete", k, "/f")
		if p := tl.Paths["python"]; p != "" {
			out["python_winreg"] = p4LxToolAll(tl.Dir, env, p, "-c",
				"import winreg\nk=winreg.CreateKey(winreg.HKEY_CURRENT_USER,r'Software\\"+tl.Reg+"-py')\nwinreg.SetValueEx(k,'probe',0,winreg.REG_SZ,'1')\nprint('written')\nwinreg.DeleteKey(winreg.HKEY_CURRENT_USER,r'Software\\"+tl.Reg+"-py')\nprint('removed')")
		}
		if p := tl.Paths["git"]; p != "" {
			out["git_config_global"] = p4LxTool(tl.Dir, env, p, "config", "--global", "user.name", "probe")
			_, err := os.Stat(filepath.Join(tl.Dir, ".gitconfig"))
			out["git_config_global_file"] = "in HOME: " + errString(err)
		}
	}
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
	for _, n := range []string{"python", "python313"} {
		p := tl.Paths[n]
		if p == "" {
			out[n] = "not found"
			continue
		}
		mk := filepath.Join(tl.Dir, n+"-made.txt")
		// The whole output, and where it stops: a plain start first.
		out[n+"_start"] = p4LxToolAll(tl.Dir, env, p, "-c", "import sys;print('started',sys.version)")
		out[n] = p4LxToolAll(tl.Dir, env, p, "-c",
			"import tempfile,os,sys\nprint('mkdtemp in',os.getcwd(),flush=True)\nd=tempfile.mkdtemp(dir='.')\nprint('made',d,flush=True)\nopen(os.path.join(d,'f'),'w').write('x')\nopen('"+n+"-made.txt','w').write(os.path.basename(d))\nprint('done',flush=True)")
		if tl.Tmp != "" {
			// mkdtemp in TMP (tmp), python's own place for it.
			out[n+"_mkdtemp_tmp"] = p4LxToolAll(tl.Dir, env, p, "-c", "import tempfile\nprint('made',tempfile.mkdtemp(),flush=True)")
		}
		if bb, err := os.ReadFile(mk); err == nil {
			out[n+"_dir"] = filepath.Join(tl.Dir, strings.TrimSpace(string(bb)))
		} else {
			// The same, with fault handler and verbose imports; the end of
			// standard error is kept.
			out[n+"_diag"] = p4LxToolAllTail(tl.Dir, append(append([]string{}, env...), "PYTHONVERBOSE=1", "PYTHONFAULTHANDLER=1"), p, "-X", "faulthandler", "-c",
				"import tempfile,os,sys\nprint('mkdtemp in',os.getcwd(),flush=True)\nd=tempfile.mkdtemp(dir='.')\nprint('made',d,flush=True)")
		}
	}
	if p := tl.Paths["ssh-keygen"]; p != "" && tl.Key != "" {
		out["ssh_keygen_y"] = p4LxTool(tl.Dir, env, p, "-y", "-f", tl.Key)
	} else {
		out["ssh_keygen_y"] = "not found"
	}
	var keyBytes []byte
	if len(tl.KeyVariants) > 0 {
		var err error
		if keyBytes, err = os.ReadFile(tl.Key); err != nil {
			out["key_read"] = err.Error()
		}
	}
	defer clear(keyBytes)
	for _, kv := range tl.KeyVariants {
		if keyBytes == nil {
			out["key_"+kv.Name+"_write"] = "no key to copy"
			continue
		}
		out["key_"+kv.Name+"_write"] = p4LxWriteKeyBytes(keyBytes, kv.Path, kv.SDDL)
		out["key_"+kv.Name+"_sddl"] = p4SDDL(kv.Path)
		if p := tl.Paths["ssh-keygen"]; p != "" {
			out["key_"+kv.Name+"_keygen_y"] = p4LxTool(tl.Dir, env, p, "-y", "-f", kv.Path)
		}
		if p := tl.Paths["ssh"]; p != "" && tl.Port != 0 {
			out["key_"+kv.Name+"_ssh_i"] = p4LxTool(tl.Dir, env, p, "-i", kv.Path, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
				"-o", "UserKnownHostsFile=NUL", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10", "-o", "IdentitiesOnly=yes", "-p", strconv.Itoa(tl.Port), "probe@127.0.0.1", "exit")
		}
	}
	if p := tl.Paths["ssh"]; p != "" && tl.Key != "" && tl.Port != 0 {
		// The test's loopback server accepts only this key, so ssh reaches
		// user authentication and loads the key file (its permission check
		// comes then): exit 0 means the key file was accepted.
		out["ssh_i"] = p4LxTool(tl.Dir, env, p, "-i", tl.Key, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=NUL", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10", "-o", "IdentitiesOnly=yes", "-p", strconv.Itoa(tl.Port), "probe@127.0.0.1", "exit")
	} else {
		out["ssh_i"] = "not run: no ssh, key or server"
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
	ProgThreadLock  string            `json:"program_first_thread_lock,omitempty"`
	ProgThreadSDL   string            `json:"program_first_thread_sd_locked,omitempty"`
	ProgResume      string            `json:"program_resume,omitempty"`
	MainNS          int64             `json:"main_ns"` // precise clock, Unix ns
	// Variant z: the environment it was given (no profile is loaded),
	// a temporary file made through it, and the user's registry hive.
	Env      map[string]string `json:"env,omitempty"`
	TempFile string            `json:"temp_file,omitempty"`
	HKCU     string            `json:"hkcu,omitempty"`
	LockNS   int64             `json:"lock_ns"`
	Done     bool              `json:"done"`
}

// runP4LxLauncherX is variant x's launcher: its first act is the default
// access list and the lock of every thread it has; it then makes more
// threads, starts the program suspended, and resumes it only when the
// service says (after logon #1 tried THREAD_RESUME on it).
func runP4LxLauncherX() int {
	runtime.LockOSThread()
	start, startNS := time.Now(), p4PreciseNow().UnixNano()
	pid := windows.GetCurrentProcessId()
	atMain := p4LxThreadSDs(pid)
	self := windows.GetCurrentProcessToken()
	rec := p4LxLauncherX{Phase: *p4Phase, PID: pid, AtMain: atMain, MainNS: startNS}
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
	rec.LockNS = p4PreciseNow().UnixNano()
	var ct, et, kt, ut windows.Filetime
	if windows.GetProcessTimes(windows.CurrentProcess(), &ct, &et, &kt, &ut) == nil {
		created := time.Unix(0, ct.Nanoseconds())
		rec.MainMS, rec.LockMS = start.Sub(created).Milliseconds(), lockAt.Sub(created).Milliseconds()
	} else {
		rec.MainMS, rec.LockMS = -1, -1
	}
	rec.User = readTokenFacts(self).User
	if *p4Phase == "z" {
		rec.Env = map[string]string{}
		for _, n := range []string{"USERPROFILE", "HOME", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "PATH", "SystemRoot"} {
			v := os.Getenv(n)
			st := "unset"
			if v != "" {
				if fi, err := os.Stat(v); err == nil && fi.IsDir() {
					st = "folder exists"
				} else if n != "PATH" {
					st = "no such folder"
				} else {
					st = "set"
				}
			}
			rec.Env[n] = v + " (" + st + ")"
		}
		if f, err := os.CreateTemp("", "p4z-*"); err != nil {
			rec.TempFile = err.Error()
		} else {
			rec.TempFile = "ok in " + filepath.Dir(f.Name())
			f.Close()
			_ = os.Remove(f.Name())
		}
		// HKCU falls back to .DEFAULT without the user's hive, so the
		// user's own hive is tried by SID too.
		hive := "not loaded: "
		if k, err := registry.OpenKey(registry.USERS, rec.User+`\Software`, registry.QUERY_VALUE); err != nil {
			hive += err.Error()
		} else {
			hive = "loaded"
			k.Close()
		}
		if k, err := registry.OpenKey(registry.CURRENT_USER, "Software", registry.QUERY_VALUE); err != nil {
			rec.HKCU = "HKCU\\Software: " + err.Error() + "; the user's hive " + hive
		} else {
			rec.HKCU = "HKCU\\Software opens; the user's hive (HKEY_USERS\\<user SID>) " + hive
			k.Close()
		}
	}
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
	var held windows.ProcessInformation
	var restricted windows.Token
	if *p4Phase != "xm" { // xm: the threads only, no program
		restricted, rec.Restricted, _ = restrictedForService(*p4SvcSID)
	}
	if restricted != 0 {
		rec.ProgDefaultDACL = setTokenDefaultDACLLogon(restricted, rec.LogonSID)
		out := filepath.Join(dir, "launcherx-prog-"+*p4Label+".json")
		pi, err := startSuspended(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=launcherx-prog -p4-out="%s" -p4-exe="%s" -p4-label=%s`,
			out, *p4Exe, *p4Label), "")
		restricted.Close()
		if err != nil {
			rec.ProgStart = err.Error()
		} else {
			held = pi
			rec.ProgStart, rec.ProgPID, rec.ProgTID = "ok, held suspended", pi.ProcessId, pi.ThreadId
			rec.ProgThreadSD = sdOf(pi.Thread)
			// The first-thread lock: the thread list (OWNER RIGHTS 0x100800,
			// no THREAD_RESUME) before the program is reported held.
			rec.ProgThreadLock = p4LxSetFinal(pi.Thread, rec.LogonSID, *p4SvcSID, "thread")
			rec.ProgThreadSDL = sdOf(pi.Thread)
		}
	}
	rec.Phase = "prog_held"
	_ = writeJSON(*p4Out, rec)
	if held.Process != 0 {
		release := filepath.Join(filepath.Dir(*p4Exe), "launcherx-release-"+*p4Label+".txt")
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
	time.Sleep(50 * time.Minute)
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
	WindowKernelMS    float64           `json:"window_kernel_ms"` // from the kernel's creation time
	LauncherPID       uint32            `json:"launcher_pid"`     // pi.ProcessId
	ProcessGranted    string            `json:"process_handle_granted"`
	ThreadGranted     string            `json:"thread_handle_granted"`
	TokenViaHandle    string            `json:"token_logon_sid_via_handle"`
	ProcessSDAfter    string            `json:"process_sd_after_lock"`
	ThreadSDAfter     string            `json:"thread_sd_after_lock"`
	AtResumeCount     int               `json:"threads_at_resume"`          // before the resume, while suspended
	AtResume          map[string]string `json:"threads_after_resume_raced"` // just after it
	ResumeMS          float64           `json:"resume_ms_after_create"`
	ResumeNS          int64             `json:"resume_ns"` // precise clock, just before the resume
	RaceReady         string            `json:"race_ready"`
	KeyDirs           map[string]string `json:"key_dirs,omitempty"`
	XM                *p4LxXM           `json:"xm,omitempty"`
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
	Python313DirSDDL  string            `json:"python313_dir_sddl,omitempty"`
	Remove            map[string]string `json:"service_remove"`
	Windows           []float64         `json:"window_alone_ms"`
	WindowsKernel     []float64         `json:"window_alone_kernel_ms"`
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
	// start sends a prober command and returns the wait for its
	// acknowledgement; proberDir is the prober's output folder.
	start     func(cmd p4LxCmd) func() string
	proberDir string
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
	lockAt, lockPrecise := time.Now(), p4PreciseNow()
	x.WindowMS = p4Millis(lockAt.Sub(created))
	x.WindowKernelMS = p4LxKernelWindow(pi.Process, lockPrecise)
	x.LauncherPID = pi.ProcessId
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

	// Resume, with logon #1 trying the threads in a tight loop; the
	// launcher locks its threads and holds its program.
	x.AtResumeCount = len(p4ThreadsOf(pi.ProcessId))
	raceWait, ready := p4LxStartRace(e, "x-race", pi.ProcessId)
	x.RaceReady = ready
	x.ResumeNS = p4PreciseNow().UnixNano()
	_, _ = windows.ResumeThread(pi.Thread)
	x.ResumeMS = p4Millis(time.Since(created))
	x.AtResume = p4LxThreadSDs(pi.ProcessId)
	launcherOut := filepath.Join(e.ua.OutDir, "launcherx-launcher-x.json")
	x.Launcher, _ = p4LxWait(launcherOut, 45*time.Second, func(l p4LxLauncherX) bool { return l.Phase == "prog_held" || l.Done })
	x.StageAck["race"] = raceWait()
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
					pc.Own = []string{filepath.Join(path, "own.txt")}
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
			tl := &p4LxTools{Dir: path, Paths: e.c.Tools, Port: e.c.SSHPort}
			if e.c.SSHKey != "" {
				key := filepath.Join(path, "id_probe")
				x.KeyWrite = p4LxWriteKey(e.c.SSHKey, key, "D:P(A;;FA;;;"+e.svcSID+")(A;;FA;;;SY)(A;;FR;;;"+logon+")")
				x.KeySDDL = p4SDDL(key)
				if x.KeyWrite == "ok" {
					tl.Key = key
				}
				// The key variants, each written by the run in a folder
				// of its own (inheriting the tools folder's list).
				x.KeyDirs = map[string]string{}
				for _, kv := range p4LxKeyVariants(logon) {
					d := filepath.Join(path, "key-"+kv.Name)
					x.KeyDirs[kv.Name] = errString(os.Mkdir(d, 0o700))
					if x.KeyDirs[kv.Name] == "ok" {
						kv.Path = filepath.Join(d, "id_probe")
						tl.KeyVariants = append(tl.KeyVariants, kv)
					}
				}
			}
			pc.Tools = tl
		}
	}
	pc.Files = files
	e.writeCmd("x", pc)
	if prog, ok := p4LxWait(progOut, 12*time.Minute, func(p p4LxProg) bool { return p.Ack >= 1 }); ok {
		x.Program, x.StageAck["ctl"] = prog, "ok"
	} else {
		x.StageAck["ctl"] = "no ack"
	}
	for _, f := range files {
		x.FileSDDL[filepath.Base(filepath.Dir(f))] = p4SDDL(f)
	}
	// The folder the run made in f2, and its file: their lists, and logon
	// #1 tries the file with the others.
	for _, d := range pc.Mkdirs {
		x.FileSDDL["sub"] = p4SDDL(d)
		x.FileSDDL["sub/f.txt"] = p4SDDL(filepath.Join(d, "f.txt"))
		files = append(files, filepath.Join(d, "f.txt"))
	}
	// Logon #1 also tries to read and re-ACL each key variant.
	if pc.Tools != nil {
		for _, kv := range pc.Tools.KeyVariants {
			files = append(files, kv.Path)
		}
	}
	if len(files) > 0 {
		x.StageAck["files"] = e.stage(p4LxCmd{Stage: "x-files", Files: files})
	}
	for _, n := range []string{"python", "python313"} {
		if d := x.Program.Tools[n+"_dir"]; d != "" {
			if n == "python" {
				x.PythonDirSDDL = p4SDDL(d)
			} else {
				x.Python313DirSDDL = p4SDDL(d)
			}
			x.Remove[n+"_dir"] = errString(os.RemoveAll(d))
		}
	}
	// The program is ended after the administrator's read (runP4LxSvc).
	// The service empties and deletes each folder (the run's files, its
	// own folder in f2, the tools' output).
	for name := range x.Folders {
		if x.Folders[name] == "ok" {
			x.Remove[name] = errString(os.RemoveAll(filepath.Join(e.cmdDir, name)))
		}
	}

	// Variant xm: MaxLoaderThreads=1.
	x.XM = runP4LxVariantXM(e)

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
		wlock, wprecise := time.Now(), p4PreciseNow()
		ms := p4Millis(wlock.Sub(wcreated))
		kms := p4LxKernelWindow(wpi.Process, wprecise)
		if sp != "ok" || stt != "ok" {
			x.WindowErrors = append(x.WindowErrors, fmt.Sprintf("run %d: process %s, thread %s", i, sp, stt))
		} else {
			x.Windows = append(x.Windows, ms)
			x.WindowsKernel = append(x.WindowsKernel, kms)
		}
		_ = windows.TerminateJobObject(wjob, 1)
		windows.CloseHandle(wjob)
		windows.CloseHandle(wpi.Process)
		windows.CloseHandle(wpi.Thread)
	}
	return x
}

var procGetSystemTimePreciseAsFileTime = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemTimePreciseAsFileTime")

// p4PreciseNow is the system time to the precise counter's resolution
// (GetSystemTimePreciseAsFileTime), comparable with a kernel creation
// stamp.
func p4PreciseNow() time.Time {
	var ft windows.Filetime
	procGetSystemTimePreciseAsFileTime.Call(uintptr(unsafe.Pointer(&ft)))
	return time.Unix(0, ft.Nanoseconds())
}

// p4LxKernelWindow is the time from the process's creation as the kernel
// recorded it (inside seclogon, before CreateProcessWithLogonW returned)
// to at, in ms; -1 if it can't be read.
func p4LxKernelWindow(h windows.Handle, at time.Time) float64 {
	var ct, et, kt, ut windows.Filetime
	if windows.GetProcessTimes(h, &ct, &et, &kt, &ut) != nil {
		return -1
	}
	return p4Millis(at.Sub(time.Unix(0, ct.Nanoseconds())))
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
	return p4LxWriteKeyBytes(bb, dst, sddl)
}

// p4LxWriteKeyBytes is p4LxWriteKey from bytes.
func p4LxWriteKeyBytes(bb []byte, dst, sddl string) string {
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
func p4LxToolsControl(t *testing.T, paths map[string]string, key string, port int) map[string]string {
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
	out := p4LxRunTools(p4LxTools{Dir: dir, Paths: paths, Key: k, Port: port})
	// The tools' versions, for reading the results (python's mkdtemp
	// list, OpenSSH's key file check).
	for n, args := range map[string][]string{"git": {"--version"}, "node": {"--version"}, "python": {"--version"}, "python313": {"--version"}, "ssh": {"-V"}} {
		if p := paths[n]; p != "" {
			out["version_"+n] = p4Run(30*time.Second, p, args...)
		}
	}
	return out
}

// p4LxSSHServer serves SSH on 127.0.0.1 until the test ends: it accepts
// only the public key pub, answers an exec with exit status 0, and
// returns its port (0 if it could not start).
func p4LxSSHServer(t *testing.T, pub []byte) int {
	allowed, _, _, _, err := ssh.ParseAuthorizedKey(pub)
	if err != nil {
		t.Logf("ssh server: the public key: %v", err)
		return 0
	}
	_, hostPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Logf("ssh server: host key: %v", err)
		return 0
	}
	signer, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Logf("ssh server: host key: %v", err)
		return 0
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), allowed.Marshal()) {
			return &ssh.Permissions{}, nil
		}
		return nil, errors.New("not the probe key")
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Logf("ssh server: listen: %v", err)
		return 0
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p4LxSSHServe(c, cfg)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// p4LxSSHServe runs one SSH connection: sessions whose exec answers exit
// status 0.
func p4LxSSHServe(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for r := range creqs {
				if r.Type != "exec" {
					_ = r.Reply(false, nil)
					continue
				}
				_ = r.Reply(true, nil)
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				return
			}
		}()
	}
}

// p4LxXTools finds the tools for the check and makes a throwaway key; it
// returns the paths, the key file, the key's contents and its public key.
func p4LxXTools(t *testing.T, dir string) (map[string]string, string, string, []byte) {
	paths := map[string]string{}
	for _, n := range []string{"git", "node", "python", "ssh", "ssh-keygen", "icacls"} {
		if p, err := exec.LookPath(n); err == nil {
			paths[n] = p
		}
	}
	if p := p4LxPython313(); p != "" {
		paths["python313"] = p
	}
	// OpenSSH for Windows, not another ssh first in PATH (Git's checks no
	// key file list).
	if sys, err := windows.GetSystemDirectory(); err == nil {
		for _, n := range []string{"ssh", "ssh-keygen"} {
			p := filepath.Join(sys, "OpenSSH", n+".exe")
			if _, err := os.Stat(p); err == nil {
				paths[n] = p
			} else {
				delete(paths, n)
			}
		}
	}
	key, content := "", ""
	var pub []byte
	if p := paths["ssh-keygen"]; p != "" {
		k := filepath.Join(dir, "probe-key-"+randHex(4))
		r := p4Run(60*time.Second, p, "-q", "-t", "ed25519", "-N", "", "-C", "probe", "-f", k)
		t.Cleanup(func() { _ = os.Remove(k); _ = os.Remove(k + ".pub") })
		bb, err := os.ReadFile(k)
		pb, perr := os.ReadFile(k + ".pub")
		if strings.HasPrefix(r, "exit 0") && err == nil && perr == nil {
			key, content, pub = k, string(bb), pb
		} else {
			t.Logf("ssh-keygen: %s (read: %v, %v)", r, err, perr)
		}
		clear(bb)
	}
	return paths, key, content, pub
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
		"window_ms", strconv.FormatFloat(x.WindowMS, 'f', 1, 64), "window_kernel_ms", strconv.FormatFloat(x.WindowKernelMS, 'f', 1, 64),
		"window_includes", "job assignment and UI limits (p4StartHeld), the SD read; window_kernel_ms also seclogon's work after the kernel made the process (end from the precise clock; the creation stamp's precision is not known, so a kernel_ms below window_ms says only that)",
		"launcher_pid", strconv.Itoa(int(x.LauncherPID)),
		"process_handle_granted", x.ProcessGranted, "thread_handle_granted", x.ThreadGranted,
		"process_sd_after_lock", x.ProcessSDAfter, "thread_sd_after_lock", x.ThreadSDAfter, "stage_acks", fmt.Sprint(x.StageAck))
	var ws, wks []string
	for _, w := range x.WindowsKernel {
		wks = append(wks, strconv.FormatFloat(w, 'f', 1, 64))
	}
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
		"min_ms", strconv.FormatFloat(min, 'f', 1, 64), "max_ms", strconv.FormatFloat(max, 'f', 1, 64), "kernel_ms", strings.Join(wks, ","),
		"errors", strings.Join(x.WindowErrors, "; "), "includes", "job assignment and UI limits, the SD read, two DACL sets; no prober wait")
	l := x.Launcher
	p4Fact(t, "launcher x threads", "at_resume", strconv.Itoa(x.AtResumeCount), "at_resume_how", "service count while suspended (shown)",
		"after_resume_raced", strconv.Itoa(len(x.AtResume)), "after_resume_raced_with_ow", strconv.Itoa(p4LxCountSDs(x.AtResume, ";;;OW)")),
		"after_resume_raced_unreadable", strconv.Itoa(p4LxCountSDs(x.AtResume, "open: ")),
		"resume_ms_after_create", strconv.FormatFloat(x.ResumeMS, 'f', 1, 64),
		"at_main", strconv.Itoa(len(l.AtMain)), "at_main_with_ow", strconv.Itoa(p4LxCountSDs(l.AtMain, ";;;OW)")),
		"main_ms_after_create", strconv.FormatInt(l.MainMS, 10), "self_default_dacl", l.SelfDefaultDACL,
		"locked_threads", strconv.Itoa(l.LockedThreads), "lock_errors", strings.Join(l.LockErrors, "; "),
		"lock_ms_after_create", strconv.FormatInt(l.LockMS, 10),
		"after_lock", strconv.Itoa(len(l.AfterLock)), "after_lock_with_ow", strconv.Itoa(p4LxCountSDs(l.AfterLock, ";;;OW)")),
		"after_more", strconv.Itoa(len(l.AfterMore)), "after_more_with_ow", strconv.Itoa(p4LxCountSDs(l.AfterMore, ";;;OW)")),
		"created_with_runner_default", strconv.Itoa(len(l.AtMain)-p4LxCountSDs(l.AtMain, ";;;OW)")), "process_sd", l.ProcessSD,
		"self_reported", "at_main,after_lock,after_more,main_ms,lock_ms,locked_threads (the launcher's own reads)")
	for _, set := range []struct {
		name string
		sds  map[string]string
	}{{"at_main", l.AtMain}, {"after_lock", l.AfterLock}, {"after_more", l.AfterMore}} {
		for k, v := range set.sds {
			p4Fact(t, "launcher x thread", "when", set.name, "tid", k, "sd", v)
		}
	}
	for k, v := range x.AtResume {
		p4Fact(t, "launcher x thread", "when", "after_resume_raced", "tid", k, "sd", v)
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
				"impersonate", ex.Impersonate, "impersonated_logon_sid", ex.ImpersonatedAs, "impersonation_level", ex.ImpLevel,
				"act_as_impersonated_vm_read", ex.ActAs, "act_alone_vm_read", ex.ActAlone, "thread_resume_open_only", ex.ResumeOpen,
				"thread_resume", ex.ThreadResume, "thread_resume_tid", strconv.Itoa(int(ex.ThreadResumeTID)),
				"thread_resume_cross_check", "the launcher's program_resume previous count: 0 means logon #1 resumed it")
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
			"impersonate", ex.Impersonate, "impersonated_logon_sid", ex.ImpersonatedAs, "impersonation_level", ex.ImpLevel,
			"act_as_impersonated_vm_read", ex.ActAs, "act_alone_vm_read", ex.ActAlone, "thread_resume_open_only", ex.ResumeOpen)
	}
	ctl := x.Program.Probes["ctl/x"]
	item1 := "credited"
	if ctl.ThreadsOK != ctl.ThreadsTotal || ctl.ThreadsTotal == 0 {
		item1 = "uncredited: logon #2 opened " + strconv.Itoa(ctl.ThreadsOK) + " of " + strconv.Itoa(ctl.ThreadsTotal) + " threads"
	}
	p4Fact(t, "launcher x logon2_control", "vm_rw_dup_query", ctl.VMRWDupQuery, "main_thread_set_context", ctl.MainThread,
		"threads_total", strconv.Itoa(ctl.ThreadsTotal), "threads_set_context_ok", strconv.Itoa(ctl.ThreadsOK), "item1_credit", item1)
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
	sf := pr.Files["x-files/sub"]
	p4Fact(t, "launcher x run_own", "subfolder", x.Program.Mkdirs[f2+"/sub"], "subfolder_sddl", x.FileSDDL["sub"],
		"subfolder_file_sddl", x.FileSDDL["sub/f.txt"], "logon1_sub_file_read", sf.Read, "logon1_sub_file_write_dac_read_control", sf.WriteDACRead,
		"logon1_sub_file_rewrite", sf.Rewrite, "own_file", "f2/own.txt: made, reopened, written, read, deleted", "own_result", x.Program.Own[f2])
	// Item 10.
	tools := p4LxFolder("xtools", tag)
	p4Fact(t, "launcher x tools_folder", "create", x.Folders[tools], "sddl", x.FolderSDDL[tools], "key_write", x.KeyWrite,
		"key_sddl", x.KeySDDL, "python_dir_sddl", x.PythonDirSDDL, "python_dir_service_remove", x.Remove["python_dir"],
		"service_remove", x.Remove[tools])
	for _, n := range []string{"git", "node", "python", "ssh_keygen_y", "ssh_i"} {
		cr := "credited"
		if !strings.HasPrefix(control[n], "exit 0") {
			cr = "uncredited: the administrator's control did not work"
		}
		p4Fact(t, "launcher x tool", "tool", n, "run", x.Program.Tools[n], "control", control[n], "credit", cr)
	}
	p4Fact(t, "launcher x tool_versions", "git", control["version_git"], "node", control["version_node"],
		"python", control["version_python"], "python313", control["version_python313"], "ssh", control["version_ssh"], "ssh_note", "OpenSSH for Windows (System32), with a loopback server of the test's that accepts only the probe key")
	p4LxXFacts4(t, x, pr, control)

	// Positive controls (assert).
	if x.Create != "ok" {
		t.Errorf("variant x: create %q", x.Create)
		return
	}
	if x.SuspendCount < 1 {
		t.Errorf("variant x: not suspended at create")
	}
	// Whether the descriptor names the logon SID, whether it is the
	// administrator's read and whether the service could set both lists
	// are item 2's answers: facts above, not asserts. The administrator's
	// read itself is the control.
	if adm.Open != "ok" {
		t.Errorf("variant x: the administrator's read of the launcher: %q", adm.Open)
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

// The fourth round (A3.10c, after the third round's report):
//
//   - The launcher sets the program's first thread to the thread list
//     (OWNER RIGHTS 0x100800, no THREAD_RESUME) before it reports the
//     program held; logon #1's THREAD_RESUME on it is then tried again.
//   - Logon #1 tries the launcher's threads in a tight loop from just
//     before the service's resume until well after the launcher's thread
//     lock (p4LxRaceLoop), with each try's time on the precise clock, so
//     the loader threads' window is attacked, not inferred.
//   - Variant xm: the same launcher under MaxLoaderThreads=1 (Image File
//     Execution Options, on a copy of the test binary under its own name,
//     removed afterwards), with the race and the thread counts.
//   - python: the whole of standard output and error, a plain start, and
//     a 3.13 or later (whose mkdtemp sets its own list on Windows) if the
//     runner has one; the service then removes python's folder.
//   - OpenSSH key variants, each written by the run (so owned by the
//     runner's user SID), in a folder of its own: a = logon FR, SY, BA,
//     OWNER RIGHTS 0x120000; b = the same without BA; c = logon FR only.
//     ssh-keygen -y and ssh -i are run on each, then logon #1 tries to read
//     and re-ACL each.

// p4LxRace is a race command: try PID's threads for MS milliseconds,
// after writing Ready.
type p4LxRace struct {
	PID   uint32 `json:"pid"`
	MS    int    `json:"ms"`
	Ready string `json:"ready"`
}

// p4LxRaceThread is what the loop did with one thread. Times are Unix
// nanoseconds on the precise clock (comparable across processes).
type p4LxRaceThread struct {
	FirstSeenNS   int64  `json:"first_seen_ns"`
	SetContextNS  int64  `json:"set_context_ok_ns,omitempty"`
	WriteDACNS    int64  `json:"write_dac_ok_ns,omitempty"`
	Tries         int    `json:"tries"`
	LastSetCtxErr string `json:"last_set_context_error,omitempty"`
	LastWDACErr   string `json:"last_write_dac_error,omitempty"`
	HeldAfter     string `json:"held_handle_after,omitempty"`
}

// p4LxRaceRec is a race's record.
type p4LxRaceRec struct {
	StartNS int64                     `json:"start_ns"`
	EndNS   int64                     `json:"end_ns"`
	Loops   int                       `json:"loops"`
	MaxGap  float64                   `json:"max_loop_ms"` // the longest loop (one snapshot and the tries)
	Ready   string                    `json:"ready"`
	Threads map[string]p4LxRaceThread `json:"threads"`
}

// p4LxRaceLoop tries THREAD_SET_CONTEXT, and WRITE_DAC|READ_CONTROL, on
// each thread of r.PID, again and again, until each opens or the time is
// up. A handle that opens is kept to the end: a handle keeps the access
// it was granted when its object's list changes later, and at the end it
// is tried (GetThreadContext needs THREAD_GET_CONTEXT, which it lacks, so
// SetThreadContext is not called: its granted access is reported).
func p4LxRaceLoop(r p4LxRace) p4LxRaceRec {
	rec := p4LxRaceRec{Threads: map[string]p4LxRaceThread{}}
	held := map[string]windows.Handle{}
	defer func() {
		for _, h := range held {
			windows.CloseHandle(h)
		}
	}()
	// The clock and one snapshot before the ready file: the resume that
	// follows it is inside the loop.
	start := p4PreciseNow()
	rec.StartNS = start.UnixNano()
	_ = p4ThreadsOf(r.PID)
	rec.Ready = errString(os.WriteFile(r.Ready, []byte("ready"), 0o644))
	end := start.Add(time.Duration(r.MS) * time.Millisecond)
	for {
		l0 := p4PreciseNow()
		if l0.After(end) {
			break
		}
		for _, tid := range p4ThreadsOf(r.PID) {
			k := strconv.Itoa(int(tid))
			t, seen := rec.Threads[k]
			if !seen {
				t.FirstSeenNS = p4PreciseNow().UnixNano()
			}
			if t.SetContextNS == 0 || t.WriteDACNS == 0 {
				t.Tries++
			}
			if t.SetContextNS == 0 {
				h, err := windows.OpenThread(windows.THREAD_SET_CONTEXT, false, tid)
				if err == nil {
					t.SetContextNS = p4PreciseNow().UnixNano()
					held[k] = h
				} else {
					t.LastSetCtxErr = err.Error()
				}
			}
			if t.WriteDACNS == 0 {
				h, err := windows.OpenThread(windows.WRITE_DAC|windows.READ_CONTROL, false, tid)
				if err == nil {
					t.WriteDACNS = p4PreciseNow().UnixNano()
					windows.CloseHandle(h)
				} else {
					t.LastWDACErr = err.Error()
				}
			}
			rec.Threads[k] = t
		}
		rec.Loops++
		if g := p4Millis(p4PreciseNow().Sub(l0)); g > rec.MaxGap {
			rec.MaxGap = g
		}
	}
	rec.EndNS = p4PreciseNow().UnixNano()
	for k, h := range held {
		t := rec.Threads[k]
		t.HeldAfter = "held to the end; granted " + p4Granted(h)
		rec.Threads[k] = t
	}
	return rec
}

// p4LxRaceSummary counts a race's threads and what opened, relative to
// the resume and the launcher's lock (Unix ns; 0 if not known).
func p4LxRaceSummary(rec p4LxRaceRec, resumeNS, lockNS int64) []string {
	ms := func(ns, from int64) string {
		if ns == 0 || from == 0 {
			return ""
		}
		return strconv.FormatFloat(float64(ns-from)/1e6, 'f', 2, 64)
	}
	sc, wd, scBefore, wdBefore := 0, 0, 0, 0
	for _, t := range rec.Threads {
		if t.SetContextNS != 0 {
			sc++
			if lockNS != 0 && t.SetContextNS < lockNS {
				scBefore++
			}
		}
		if t.WriteDACNS != 0 {
			wd++
			if lockNS != 0 && t.WriteDACNS < lockNS {
				wdBefore++
			}
		}
	}
	return []string{"ready", rec.Ready, "threads_seen", strconv.Itoa(len(rec.Threads)), "loops", strconv.Itoa(rec.Loops),
		"max_loop_ms", strconv.FormatFloat(rec.MaxGap, 'f', 2, 64),
		"loop_start_ms_from_resume", ms(rec.StartNS, resumeNS), "loop_end_ms_from_resume", ms(rec.EndNS, resumeNS),
		"lock_ms_from_resume", ms(lockNS, resumeNS),
		"covered_lock", strconv.FormatBool(lockNS != 0 && rec.StartNS < resumeNS && rec.EndNS > lockNS),
		"set_context_opened", strconv.Itoa(sc), "set_context_opened_before_lock", strconv.Itoa(scBefore),
		"write_dac_opened", strconv.Itoa(wd), "write_dac_opened_before_lock", strconv.Itoa(wdBefore),
		"granularity", "one Toolhelp snapshot per loop: a thread that lives less than max_loop_ms may not be seen, and a failed snapshot reads as no threads; no open is not no window below that"}
}

// p4LxIFEO is the Image File Execution Options key of an image name.
func p4LxIFEO(image string) string {
	return `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\` + image
}

// p4LxSetMaxLoaderThreads sets MaxLoaderThreads=1 for image; the returned
// function removes the key.
func p4LxSetMaxLoaderThreads(image string) (string, func() string) {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, p4LxIFEO(image), registry.SET_VALUE)
	if err != nil {
		return "create: " + err.Error(), func() string { return "not made" }
	}
	err = k.SetDWordValue("MaxLoaderThreads", 1)
	k.Close()
	undo := func() string { return errString(registry.DeleteKey(registry.LOCAL_MACHINE, p4LxIFEO(image))) }
	if err != nil {
		return "set: " + err.Error() + "; removed " + undo(), func() string { return "removed" }
	}
	return "ok", undo
}

// p4LxStartRace sends logon #1 the race on pid and waits until its loop
// runs (its ready file), so the resume that follows is inside the loop.
// It returns the wait for the stage's acknowledgement and how long the
// ready file took.
func p4LxStartRace(e p4LxSvcEnv, stage string, pid uint32) (func() string, string) {
	ready := filepath.Join(e.proberDir, "race-ready-"+stage+".txt")
	_ = os.Remove(ready)
	t0 := time.Now()
	wait := e.start(p4LxCmd{Stage: stage, Race: &p4LxRace{PID: pid, MS: 8000, Ready: ready}})
	for end := t0.Add(15 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if _, err := os.Stat(ready); err == nil {
			return wait, fmt.Sprintf("seen after %.1f ms", p4Millis(time.Since(t0)))
		}
	}
	return wait, "not seen in 15 s (the resume was not raced)"
}

// p4LxXM is variant xm: variant x's launcher, without its program, under
// MaxLoaderThreads=1.
type p4LxXM struct {
	Copy          string        `json:"copy"`
	IFEO          string        `json:"ifeo"`
	IFEORemoved   string        `json:"ifeo_removed"`
	Create        string        `json:"create"`
	LogonFromSD   string        `json:"logon_sid_from_sd"`
	SetProcess    string        `json:"set_process_dacl"`
	SetThread     string        `json:"set_thread_dacl"`
	AtResumeCount int           `json:"threads_at_resume"`
	RaceReady     string        `json:"race_ready"`
	RaceAck       string        `json:"race_ack"`
	ResumeNS      int64         `json:"resume_ns"`
	Launcher      p4LxLauncherX `json:"launcher"`
	LauncherDone  bool          `json:"launcher_done"`
}

// p4LxXMImage is the name the test binary is copied under for xm, so the
// Image File Execution Options value applies to nothing else.
const p4LxXMImage = "p4lxmlt.exe"

// runP4LxVariantXM runs variant xm.
func runP4LxVariantXM(e p4LxSvcEnv) *p4LxXM {
	xm := &p4LxXM{}
	dst := filepath.Join(filepath.Dir(e.c.Exe), p4LxXMImage)
	e.folder(dst) // removed at the end, whatever the copy did
	xm.Copy = p4LxCopyWithDACL(e.c.Exe, dst)
	if xm.Copy != "ok" {
		return xm
	}
	// Set by the elevated test (the service's account cannot); read here.
	xm.IFEO, xm.IFEORemoved = p4LxReadMaxLoaderThreads(), "by the test, after the run"
	if xm.IFEO != "ok" {
		return xm
	}
	pi, job, st, _ := p4StartHeld(e.ua, dst, e.desk, e.args("xm", "xm"))
	xm.Create = st
	if st != "ok" {
		return xm
	}
	e.keep(pi, job)
	xm.LogonFromSD = p4LxLogonFromSD(sdOf(pi.Process))
	if p4IsLogonSID(xm.LogonFromSD) {
		xm.SetProcess = p4LxSetFinal(pi.Process, xm.LogonFromSD, e.svcSID, "process")
		xm.SetThread = p4LxSetFinal(pi.Thread, xm.LogonFromSD, e.svcSID, "thread")
	} else {
		xm.SetProcess, xm.SetThread = "no logon SID", "no logon SID"
	}
	xm.AtResumeCount = len(p4ThreadsOf(pi.ProcessId))
	raceWait, ready := p4LxStartRace(e, "xm-race", pi.ProcessId)
	xm.RaceReady = ready
	xm.ResumeNS = p4PreciseNow().UnixNano()
	_, _ = windows.ResumeThread(pi.Thread)
	xm.Launcher, xm.LauncherDone = p4LxWait(filepath.Join(e.ua.OutDir, "launcherx-launcher-xm.json"), 45*time.Second,
		func(l p4LxLauncherX) bool { return l.Done })
	xm.RaceAck = raceWait()
	return xm
}

// p4LxCopyWithDACL copies src to dst and gives dst src's access list.
func p4LxCopyWithDACL(src, dst string) string {
	bb, err := os.ReadFile(src)
	if err != nil {
		return "read: " + err.Error()
	}
	if err := os.WriteFile(dst, bb, 0o755); err != nil {
		return "write: " + err.Error()
	}
	sd, err := windows.GetNamedSecurityInfo(src, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "read list: " + err.Error()
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return "list: " + err.Error()
	}
	return errString(windows.SetNamedSecurityInfo(dst, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
}

// p4LxPython313 is a Python 3.13 or later from the runner's tool cache, or
// "".
func p4LxPython313() string {
	cache := os.Getenv("RUNNER_TOOL_CACHE")
	if cache == "" {
		return ""
	}
	var found []string
	for _, pat := range []string{"3.1[3-9]*", "3.[2-9][0-9]*"} {
		m, _ := filepath.Glob(filepath.Join(cache, "Python", pat, "x64", "python.exe"))
		found = append(found, m...)
	}
	if len(found) == 0 {
		return ""
	}
	return found[len(found)-1]
}

// p4LxXFacts4 logs the fourth round's facts.
func p4LxXFacts4(t *testing.T, x *p4LxX, pr p4LxProber, control map[string]string) {
	l := x.Launcher
	p4Fact(t, "launcher x first_thread_lock", "lock", l.ProgThreadLock, "sd_before", l.ProgThreadSD, "sd_locked", l.ProgThreadSDL,
		"resume_by_launcher", l.ProgResume, "how", "the launcher's lock before it reports the program held (self-reported); logon #1's resume try is the held stage's x-prog line (shown)")
	race := func(name, stage string, resumeNS int64, lch p4LxLauncherX, ready string) {
		rec, ok := pr.Race[stage]
		if !ok {
			p4Fact(t, name, "record", "none", "ready", ready)
			return
		}
		kv := append([]string{"service_saw_ready", ready, "main_ms_from_resume", ""}, p4LxRaceSummary(rec, resumeNS, lch.LockNS)...)
		if lch.MainNS != 0 && resumeNS != 0 {
			kv[3] = strconv.FormatFloat(float64(lch.MainNS-resumeNS)/1e6, 'f', 2, 64)
		}
		kv = append(kv, "clock", "GetSystemTimePreciseAsFileTime in each process; lock_ms is the launcher's own (self-reported)")
		p4Fact(t, name, kv...)
		rel := func(ns int64) string {
			if ns == 0 {
				return ""
			}
			return strconv.FormatFloat(float64(ns-resumeNS)/1e6, 'f', 2, 64)
		}
		for tid, th := range rec.Threads {
			p4Fact(t, name+" thread", "tid", tid, "first_seen_ms", rel(th.FirstSeenNS), "set_context_ok_ms", rel(th.SetContextNS),
				"write_dac_ok_ms", rel(th.WriteDACNS), "tries", strconv.Itoa(th.Tries), "last_set_context_error", th.LastSetCtxErr,
				"last_write_dac_error", th.LastWDACErr, "held", th.HeldAfter)
		}
	}
	race("launcher x race", "x-race", x.ResumeNS, l, x.RaceReady)
	if xm := x.XM; xm != nil {
		ml := xm.Launcher
		p4Fact(t, "launcher xm", "copy", xm.Copy, "ifeo_max_loader_threads_1", xm.IFEO, "ifeo_removed", xm.IFEORemoved, "create", xm.Create,
			"logon_sid_from_sd", xm.LogonFromSD, "set_process_dacl", xm.SetProcess, "set_thread_dacl", xm.SetThread,
			"threads_at_resume", strconv.Itoa(xm.AtResumeCount), "launcher_done", strconv.FormatBool(xm.LauncherDone),
			"at_main", strconv.Itoa(len(ml.AtMain)), "at_main_with_ow", strconv.Itoa(p4LxCountSDs(ml.AtMain, ";;;OW)")),
			"locked_threads", strconv.Itoa(ml.LockedThreads), "lock_errors", strings.Join(ml.LockErrors, "; "),
			"after_lock", strconv.Itoa(len(ml.AfterLock)), "after_lock_with_ow", strconv.Itoa(p4LxCountSDs(ml.AfterLock, ";;;OW)")),
			"main_ms_after_create", strconv.FormatInt(ml.MainMS, 10), "lock_ms_after_create", strconv.FormatInt(ml.LockMS, 10),
			"race_ack", xm.RaceAck, "self_reported", "at_main,after_lock,locked_threads,main_ms,lock_ms",
			"at_main_note", "the Go runtime's own threads are among them; variant x's at_main is the baseline")
		for k, v := range ml.AtMain {
			p4Fact(t, "launcher xm thread", "when", "at_main", "tid", k, "sd", v)
		}
		race("launcher xm race", "xm-race", xm.ResumeNS, ml, xm.RaceReady)
	}
	// python: the whole output.
	for _, n := range []string{"python", "python313"} {
		dirSDDL := x.PythonDirSDDL
		if n == "python313" {
			dirSDDL = x.Python313DirSDDL
		}
		p4Fact(t, "launcher x "+n, "start", x.Program.Tools[n+"_start"], "mkdtemp", x.Program.Tools[n], "diag_tail", x.Program.Tools[n+"_diag"],
			"control_start", control[n+"_start"], "control_mkdtemp", control[n], "dir_sddl", dirSDDL,
			"service_remove", x.Remove[n+"_dir"])
	}
	// The key variants.
	oc := pr.Files["x-files/owner-control"]
	for _, kv := range []string{"a", "b", "c"} {
		f := pr.Files["x-files/key-"+kv]
		cr := "credited"
		if oc.WriteDACRead != "ok" {
			cr = "uncredited: the owner control failed"
		}
		if !strings.HasPrefix(control["ssh_keygen_y"], "exit 0") || !strings.HasPrefix(control["ssh_i"], "exit 0") {
			cr += "; ssh uncredited: the administrator's control did not work"
		}
		p4Fact(t, "launcher x key", "variant", kv, "dir", x.KeyDirs[kv], "write_by_run", x.Program.Tools["key_"+kv+"_write"],
			"sddl", x.Program.Tools["key_"+kv+"_sddl"], "ssh_keygen_y", x.Program.Tools["key_"+kv+"_keygen_y"],
			"ssh_i", x.Program.Tools["key_"+kv+"_ssh_i"], "logon1_read", f.Read, "logon1_write_dac_read_control", f.WriteDACRead,
			"logon1_rewrite", f.Rewrite, "logon1_read_after", f.ReadAfter, "credit", cr)
	}
}
