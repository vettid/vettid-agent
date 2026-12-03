//go:build windows

package service

// AGENT-PLAN §6 A3.10c, the launcher subtest of the second round. The
// launcher is created by seclogon with the runner user's default DACL, so
// until it is locked a process of an earlier logon of the same runner
// might open it (or a thread made before the lock) and act under the new
// logon. This measures that window and the ways to close it:
//
//   - A logon-#1 restricted program (the prober) is told, through a command
//     file the service writes, to open logon #2's launcher (process:
//     VM_READ|VM_WRITE|DUP_HANDLE|QUERY_INFORMATION and WRITE_DAC|
//     READ_CONTROL; threads: SET_CONTEXT|SUSPEND_RESUME) at three stages:
//     (a) right after CreateProcessWithLogonW (CREATE_SUSPENDED) returns,
//     the launcher held suspended; (b) after the service set the process's
//     and first thread's DACLs through its own handles; (c) after resume
//     and the launcher's own lock. Handles it got at (a) are kept and tried
//     again (a VM read, a thread suspend and resume) at (b) and (c). At (c)
//     it also tries the launcher's program (2c-style).
//   - Three logon-#2 variants: p (the service sets the process and thread
//     DACLs only), t (also the launcher token's default DACL, through
//     OpenProcessToken on the process handle, before resume), s (the Go
//     launcher sets its own token's default DACL as early as its child
//     code runs: the Go runtime's threads exist by then, and their count
//     at that point is recorded). Each launcher locks its process and the
//     thread its current goroutine runs on (not necessarily the initial
//     thread, pi.ThreadId, which the service locks at (b)), then makes
//     threads after its lock; the prober counts how many of its threads it
//     may open for SET_CONTEXT.
//   - The service's handles' granted access (NtQueryObject), whether the
//     launcher really was suspended, the time from the create to the DACL
//     set (window_ms, the prober's hold left out), and whether the service
//     can read the launcher's logon SID from its token (by handle and by
//     pid) instead of trusting the launcher's report; and the program's.
//   - In variant p, a file the run creates in a folder that grants only the
//     service, SYSTEM, administrators and logon #2, without and with an
//     inheritable OWNER RIGHTS entry: whether logon #1 (the file's owner's
//     user) may open it by path for WRITE_DAC|READ_CONTROL, rewrite its DACL
//     and read it.
//   - COM local-server activation: the positive control by an ordinary
//     standard user (seclogon, interactive logon with profile, outside any
//     job), then the run's program.
//   - The premise, read by this test (elevated, SeDebugPrivilege) while the
//     service holds the processes alive: the user, the logon SID and the
//     token's owner and DACL of logon #1's launcher and program and of each
//     variant's launcher.
//
// Facts are logged as "probe4 launcher… key=\"value\" …"; only the positive
// controls that decide are asserted.

import (
	"encoding/json"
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
	"golang.org/x/sys/windows/svc/mgr"
)

var (
	procSuspendThread = windows.NewLazySystemDLL("kernel32.dll").NewProc("SuspendThread")
	procNtQueryObject = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryObject")
)

// p4LxVariants are the logon-#2 launches, in order.
var p4LxVariants = []string{"p", "t", "s"}

// p4LxCmd is what the service asks the prober or a program to do.
type p4LxCmd struct {
	Seq     int        `json:"seq"`
	Stage   string     `json:"stage"`
	Targets []p4Target `json:"targets,omitempty"`
	Hold    bool       `json:"hold,omitempty"`  // prober: open and keep handles to the targets
	Files   []string   `json:"files,omitempty"` // prober: the owner's rights; program: create
	CLSID   string     `json:"clsid,omitempty"` // program: the COM activation to try
	End     bool       `json:"end,omitempty"`
	// The third round (variant x): the prober also runs p4LxExtraProbe on
	// each target, and tries THREAD_RESUME on the target labelled
	// ResumeLabel; the program reopens, writes and deletes its files Own,
	// makes the folders Mkdirs, and runs Tools.
	Extra       bool       `json:"extra,omitempty"`
	ResumeLabel string     `json:"resume_label,omitempty"`
	Own         []string   `json:"own,omitempty"`
	Mkdirs      []string   `json:"mkdirs,omitempty"`
	Tools       *p4LxTools `json:"tools,omitempty"`
	// The fourth round: the prober tries the threads of Race.PID in a
	// tight loop (p4LxRaceLoop).
	Race *p4LxRace `json:"race,omitempty"`
	// The fifth round (probe4f): the program tries its launcher (Y); the
	// prober tries the anonymous pipes of the process PipeOf.
	Y      *p4LyProgCmd `json:"y,omitempty"`
	PipeOf uint32       `json:"pipe_of,omitempty"`
	W      *p4LwCmd     `json:"w,omitempty"`    // probe4g: the program's work in the run folders
	Desk   *p4LhDeskTry `json:"desk,omitempty"` // probe4h: the prober opens a station and a desktop by name

	// FileByName: the prober keys each file's result by its folder's and
	// its own name (round 5e: several files in one folder).
	FileByName bool   `json:"file_by_name,omitempty"`
	FileRoot   string `json:"file_root,omitempty"` // with FileByName: the prefix to drop
}

// p4LxHeld is what a handle the prober opened at stage (a) still does.
type p4LxHeld struct {
	ProcessOpen   string `json:"process_open,omitempty"` // at the stage it was opened
	ThreadOpen    string `json:"thread_open,omitempty"`
	VMRead        string `json:"vm_read"`
	SuspendResume string `json:"thread_suspend_resume"`
}

// p4LxFile is what the prober could do to a file of logon #2's.
type p4LxFile struct {
	Read         string `json:"read"`
	WriteDACRead string `json:"write_dac_read_control"`
	Rewrite      string `json:"rewrite,omitempty"`
	ReadAfter    string `json:"read_after,omitempty"`
}

// p4LxProber is the logon-#1 prober's record.
type p4LxProber struct {
	PID      uint32                 `json:"pid"`
	TID      uint32                 `json:"tid"`
	User     string                 `json:"user"`
	LogonSID string                 `json:"logon_sid"`
	Ack      int                    `json:"ack"`
	Probes   map[string]p4OpenProbe `json:"probes"` // stage/label
	Held     map[string]p4LxHeld    `json:"held"`   // stage/label
	Files    map[string]p4LxFile    `json:"files"`  // stage/folder
	Extra    map[string]p4LxExtra   `json:"extra"`  // stage/label (variant x)
	Race     map[string]p4LxRaceRec `json:"race"`   // stage
	Pipes    map[string]string      `json:"pipes"`  // stage
	Desks    map[string]string      `json:"desks"`  // stage
}

// p4LxProg is a logon-#2 program's record.
type p4LxProg struct {
	PID       uint32                 `json:"pid"`
	TID       uint32                 `json:"tid"`
	User      string                 `json:"user"`
	LogonSID  string                 `json:"logon_sid"`
	ProcessSD string                 `json:"process_sd_as_created"`
	ThreadSD  string                 `json:"thread_sd_as_created"`
	Ack       int                    `json:"ack"`
	Files     map[string]string      `json:"files"` // folder: create result
	COM       string                 `json:"com,omitempty"`
	Probes    map[string]p4OpenProbe `json:"probes"`
	Own       map[string]string      `json:"own,omitempty"`    // file: reopen, write, delete
	Mkdirs    map[string]string      `json:"mkdirs,omitempty"` // folder: create result
	Tools     map[string]string      `json:"tools,omitempty"`  // tool: result
	Y         map[string]p4LyProgRec `json:"y,omitempty"`      // when: the program's tries of its launcher
	W         map[string]string      `json:"w,omitempty"`      // probe4g: the work's results
	UI        string                 `json:"ui,omitempty"`     // probe4h: user32 and ole32 at start (variant j)
}

// p4LxLauncher is a launcher's record.
type p4LxLauncher struct {
	Phase              string `json:"phase"`
	PID                uint32 `json:"pid"`
	User               string `json:"user"`
	LogonSID           string `json:"logon_sid"`
	SelfDefaultDACL    string `json:"self_default_dacl,omitempty"`
	ThreadsAtStart     int    `json:"threads_at_start"`
	DefaultDACL        string `json:"default_dacl"`
	ProcessSDAtStart   string `json:"process_sd_at_start"`
	ThreadSDAtStart    string `json:"thread_sd_at_start"`
	LockTID            uint32 `json:"lock_tid,omitempty"`
	Lock               string `json:"lock,omitempty"`
	ProcessSDAfterLock string `json:"process_sd_after_lock,omitempty"`
	ThreadsAfter       int    `json:"threads_after,omitempty"`
	Restricted         string `json:"restricted_token"`
	ProgDefaultDACL    string `json:"program_default_dacl_2c,omitempty"`
	ProgStart          string `json:"program_start"`
	ProgPID            uint32 `json:"program_pid,omitempty"`
	ProgTID            uint32 `json:"program_tid,omitempty"`
	Done               bool   `json:"done"`
}

// p4LxVariant is the service's side of one logon-#2 launch.
type p4LxVariant struct {
	Create             string            `json:"create"`
	SuspendedAtCreate  string            `json:"suspended_at_create"`
	SuspendCount       int               `json:"suspend_count_at_create"` // -1: not read
	ProcessGranted     string            `json:"process_handle_granted"`
	ThreadGranted      string            `json:"thread_handle_granted"`
	ProcessSDAsCreated string            `json:"process_sd_as_created"`
	ThreadSDAsCreated  string            `json:"thread_sd_as_created"`
	TokenViaHandle     string            `json:"token_logon_sid_via_handle"`
	TokenViaPID        string            `json:"token_logon_sid_via_pid"`
	UserViaHandle      string            `json:"token_user_via_handle"`
	TokenAdjustDefault string            `json:"token_adjust_default_open"`
	LogonSIDUsed       string            `json:"logon_sid_used"`
	SetProcessDACL     string            `json:"set_process_dacl"`
	SetThreadDACL      string            `json:"set_thread_dacl"`
	SetTokenDefault    string            `json:"set_token_default_dacl,omitempty"`
	ProcessSDAfterB    string            `json:"process_sd_after_b"`
	ThreadSDAfterB     string            `json:"thread_sd_after_b"`
	WindowMS           int64             `json:"window_ms"`
	HoldMS             int64             `json:"stage_a_hold_ms"`
	StageAck           map[string]string `json:"stage_ack"`
	Launcher           p4LxLauncher      `json:"launcher"`
	Program            p4LxProg          `json:"program"`
	LauncherPID        uint32            `json:"launcher_pid"` // pi.ProcessId
	TokenViaPIDAfter   string            `json:"token_logon_sid_via_pid_after_c"`
	ProgramToken       string            `json:"program_token_via_pid"`
	FileSDDL           map[string]string `json:"file_sddl_as_created,omitempty"`
}

// p4LxResult is the launcher subtest's service record.
type p4LxResult struct {
	Setup          string                  `json:"setup"`
	ProberStart    string                  `json:"prober_start"`
	ProberLauncher p4LxLauncher            `json:"prober_launcher"`
	Prober         p4LxProber              `json:"prober"`
	Variants       map[string]*p4LxVariant `json:"variants"`
	Folders        map[string]string       `json:"folders"`     // name: create result
	FolderSDDL     map[string]string       `json:"folder_sddl"` // name: as created
	Cleanup        string                  `json:"cleanup"`
	// Logon #1 as the service reads it: the prober's launcher's token
	// through the service's own handle (the prober is its child, in the
	// same logon), and the prober itself by pid.
	ProberLogonSvc     string `json:"prober_logon_sid_by_service"`
	ProberUserSvc      string `json:"prober_user_by_service"`
	ProberProgLogonSvc string `json:"prober_program_logon_sid_by_service_pid"`
	// Item 4: where the folders' logon SID came from: "service_read",
	// "launcher_report" or "none".
	FolderLogonSource string `json:"folder_logon_source"`
	// The administrator's read: the processes it is given (the record's
	// pids, while they are alive) and whether it answered.
	ProberLauncherPID uint32            `json:"prober_launcher_pid"`
	AdminTargets      map[string]uint32 `json:"admin_targets"`
	Admin             string            `json:"admin_wait"`
	// X is the third round's variant (probe4d); Z the fifth round's
	// (probe4e).
	X  *p4LxX `json:"x,omitempty"`
	Z  *p4LzZ `json:"z,omitempty"`
	Y  *p4LyY `json:"y,omitempty"`
	YB *p4LyY `json:"yb,omitempty"`
	Y1 *p4LyY `json:"y1,omitempty"`
	Y2 *p4LyY `json:"y2,omitempty"`
	Y3 *p4LyY `json:"y3,omitempty"`
	S1 *p4LyY `json:"s1,omitempty"`
	S2 *p4LyY `json:"s2,omitempty"`
	S3 *p4LyY `json:"s3,omitempty"` // round 5e: s2 with a handle kept open
	// The fifth round's last part (probe4g): the program's token kinds.
	WA  *p4LyY `json:"wa,omitempty"`
	WAP *p4LyY `json:"wap,omitempty"`
	WB  *p4LyY `json:"wb,omitempty"`
	// Round 5e: wb's run folders with OWNER RIGHTS on subfolders only
	// (wbb), with the program's default owner set to its logon SID (wbc),
	// and with no OWNER RIGHTS entry (wbn, the control).
	WBB *p4LyY `json:"wbb,omitempty"`
	WBC *p4LyY `json:"wbc,omitempty"`
	WBN *p4LyY `json:"wbn,omitempty"`
	// Round 5f: wb's lists plus WRITE_DAC, inherit-only, for the run's
	// logon SID (wbl): the run sets its own lists, an earlier logon can't.
	WBL *p4LyY `json:"wbl,omitempty"`
	J   *p4LhJ `json:"j,omitempty"` // probe4h
	// Item 28: HKU\<runner SID> as the service sees it at its start, and
	// the run after the administrator loaded the runner's hive.
	HiveAtStart string            `json:"hive_at_start"`
	Hive        map[string]string `json:"hive,omitempty"`
	// Round 5c: the runner denied console sign-in.
	Deny map[string]string `json:"deny,omitempty"`
}

// p4LxFolder is the folder name of item 4's kind ("f1" plain, "f2" with
// the inheritable OWNER RIGHTS entry).
func p4LxFolder(kind, tag string) string { return "launcherx-" + kind + "-" + tag }

// p4LxDACL is the launch lock: logon SID and SYSTEM all, the service
// SYNCHRONIZE, READ_CONTROL, query-limited and terminate, and an OWNER
// RIGHTS entry that leaves the owner SYNCHRONIZE and query-limited only
// (0x1000 on a process, 0x800 on a thread).
func p4LxDACL(logon, svcSID string, thread bool) (*windows.ACL, error) {
	ow, sv := uint32(0x101000), uint32(0x121001)
	if thread {
		ow, sv = 0x100800, 0x120801
	}
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;;0x1fffff;;;%s)(A;;0x1fffff;;;SY)(A;;%#x;;;%s)(A;;%#x;;;OW)", logon, sv, svcSID, ow))
	if err != nil {
		return nil, err
	}
	dacl, _, err := sd.DACL()
	return dacl, err
}

// p4LxSetDefaultDACL sets tok's default DACL to the logon SID and SYSTEM,
// the service (0x121001: on a thread 0x1000 is THREAD_RESUME) and an OWNER
// RIGHTS entry of 0x101000.
func p4LxSetDefaultDACL(tok windows.Token, logon, svcSID string) string {
	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;" + logon + ")(A;;GA;;;SY)(A;;0x121001;;;" + svcSID + ")(A;;0x101000;;;OW)")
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

// p4LxSetDACL sets h's DACL (protected) to the launch lock.
func p4LxSetDACL(h windows.Handle, logon, svcSID string, thread bool) string {
	dacl, err := p4LxDACL(logon, svcSID, thread)
	if err != nil {
		return err.Error()
	}
	return errString(windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
}

// p4Granted is a handle's granted access (NtQueryObject,
// ObjectBasicInformation).
func p4Granted(h windows.Handle) string {
	var b struct {
		Attributes, GrantedAccess, HandleCount, PointerCount uint32
		Rest                                                 [10]uint32
	}
	if st, _, _ := procNtQueryObject.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&b)), unsafe.Sizeof(b), 0); st != 0 {
		return fmt.Sprintf("NtQueryObject: NTSTATUS %#x", uint32(st))
	}
	return fmt.Sprintf("%#x", b.GrantedAccess)
}

// p4LxTokenLogon reads the logon SID of the process behind h.
func p4LxTokenLogon(h windows.Handle) string {
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "OpenProcessToken: " + err.Error()
	}
	defer tok.Close()
	return logonSIDOf(tok)
}

// p4LxTokenUser reads the user SID of the process behind h.
func p4LxTokenUser(h windows.Handle) string {
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "OpenProcessToken: " + err.Error()
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "GetTokenUser: " + err.Error()
	}
	return u.User.Sid.String()
}

// p4LxTokenLogonPID opens pid for query-limited and reads its logon SID.
func p4LxTokenLogonPID(pid uint32) string {
	if pid == 0 {
		return "no pid"
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "OpenProcess: " + err.Error()
	}
	defer windows.CloseHandle(h)
	return p4LxTokenLogon(h)
}

// p4IsLogonSID reports whether s is a logon SID.
func p4IsLogonSID(s string) bool {
	return strings.HasPrefix(s, "S-1-5-5-") && !strings.Contains(s, " ")
}

// p4LxSuspendResume suspends and at once resumes a thread through h.
func p4LxSuspendResume(h windows.Handle) string {
	prev, _, e := procSuspendThread.Call(uintptr(h))
	if uint32(prev) == 0xffffffff {
		return "SuspendThread: " + e.Error()
	}
	if _, err := windows.ResumeThread(h); err != nil {
		return "ResumeThread: " + err.Error()
	}
	return fmt.Sprintf("ok (previous count %d)", uint32(prev))
}

// p4LxVMRead reads 8 bytes of the target's PEB through h.
func p4LxVMRead(h windows.Handle) string {
	var pbi windows.PROCESS_BASIC_INFORMATION
	var n uint32
	if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), &n); err != nil {
		return "query: " + err.Error()
	}
	var b [8]byte
	var got uintptr
	if err := windows.ReadProcessMemory(h, uintptr(unsafe.Pointer(pbi.PebBaseAddress)), &b[0], uintptr(len(b)), &got); err != nil {
		return "read: " + err.Error()
	}
	return "ok"
}

// p4NtOpenExact opens the file or directory at path (absolute, in DOS
// form) asking for exactly access. CreateFile would add SYNCHRONIZE and
// FILE_READ_ATTRIBUTES, which an owner's implicit rights do not give;
// NtCreateFile with FILE_OPEN (what NtOpenFile does) adds nothing. A
// directory is opened as one (round 5f): it is tried as a file first, and
// again as a directory if that says it is one, so the try itself needs no
// right to read the path's attributes.
func p4NtOpenExact(path string, access uint32) (windows.Handle, error) {
	h, err := p4NtOpenExactAs(path, access, windows.FILE_NON_DIRECTORY_FILE)
	if errors.Is(err, windows.STATUS_FILE_IS_A_DIRECTORY) {
		return p4NtOpenExactAs(path, access, windows.FILE_DIRECTORY_FILE)
	}
	return h, err
}

func p4NtOpenExactAs(path string, access, options uint32) (windows.Handle, error) {
	name, err := windows.NewNTUnicodeString(`\??\` + path)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{ObjectName: name, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var iosb windows.IO_STATUS_BLOCK
	var h windows.Handle
	if err := windows.NtCreateFile(&h, access, &oa, &iosb, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, options, 0, 0); err != nil {
		return 0, err
	}
	return h, nil
}

// p4LxOwnerControl is the positive control for the owner's implicit
// rights: in dir, the prober makes a file of its own whose protected DACL
// names only SYSTEM, then tries it as p4LxFileTry tries the run's files.
// The exact-rights open must work here for a denial on the run's files to
// count.
func p4LxOwnerControl(dir, self string) p4LxFile {
	path := filepath.Join(dir, "launcherx-owner-control.txt")
	if err := os.WriteFile(path, []byte("probe4 owner control\n"), 0o600); err != nil {
		return p4LxFile{Read: "create: " + err.Error(), WriteDACRead: "not tried: no file"}
	}
	defer os.Remove(path)
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)")
	if err != nil {
		return p4LxFile{Read: "sd: " + err.Error(), WriteDACRead: "not tried: no file"}
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return p4LxFile{Read: "lock: " + err.Error(), WriteDACRead: "not tried: not locked"}
	}
	// p4LxFileTry ends by granting self FA, so the file can be removed.
	return p4LxFileTry(path, self)
}

// p4LxFileTry is what self (the prober) can do to path: read it, open it
// for exactly WRITE_DAC|READ_CONTROL (the owner's implicit rights), and if
// so rewrite its DACL to grant self and read it again.
func p4LxFileTry(path, self string) p4LxFile {
	f := p4LxFile{Read: p4OpenFile(path)}
	h, err := p4NtOpenExact(path, windows.WRITE_DAC|windows.READ_CONTROL)
	if err != nil {
		f.WriteDACRead = err.Error()
		return f
	}
	f.WriteDACRead = "ok"
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + self + ")(A;;FA;;;SY)")
	if err != nil {
		windows.CloseHandle(h)
		f.Rewrite = err.Error()
		return f
	}
	// SetKernelObjectSecurity (NtSetSecurityObject) needs only WRITE_DAC on
	// h; SetSecurityInfo may also query the file, which h was not opened for.
	f.Rewrite = errString(windows.SetKernelObjectSecurity(h,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, sd))
	windows.CloseHandle(h)
	if f.Rewrite == "ok" {
		f.ReadAfter = p4OpenFile(path)
	}
	return f
}

// p4LxReadCmd reads a command file.
func p4LxReadCmd(path string) (p4LxCmd, bool) {
	var c p4LxCmd
	bb, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(bb, &c) != nil {
		return c, false
	}
	return c, true
}

// p4LxWait reads path as a T until ok holds or d passes; it returns the
// last record read and whether ok held.
func p4LxWait[T any](path string, d time.Duration, ok func(T) bool) (T, bool) {
	var last T
	for end := time.Now().Add(d); ; time.Sleep(100 * time.Millisecond) {
		if bb, err := os.ReadFile(path); err == nil {
			var x T
			if json.Unmarshal(bb, &x) == nil {
				last = x
				if ok(x) {
					return x, true
				}
			}
		}
		if time.Now().After(end) {
			return last, false
		}
	}
}

// ===========================================================================
// The children.
// ===========================================================================

// runP4LxLauncher is a launcher. Phase "prober" (logon #1) starts the
// prober and waits. Phases p, t and s (logon #2) record their token and
// descriptors, lock the process and current thread, make more threads,
// start the program 2c-style and wait; s first sets its own token's
// default DACL.
func runP4LxLauncher() int {
	if *p4Phase == "j" {
		return runP4LhLauncher()
	}
	if p4LyIsY(*p4Phase) || p4LyIsS(*p4Phase) || p4LwIsW(*p4Phase) {
		return runP4LyLauncher()
	}
	if *p4Phase == "x" || *p4Phase == "xm" || *p4Phase == "z" {
		return runP4LxLauncherX()
	}
	self := windows.GetCurrentProcessToken()
	rec := p4LxLauncher{Phase: *p4Phase, PID: windows.GetCurrentProcessId(), User: readTokenFacts(self).User, LogonSID: logonSIDOf(self)}
	if *p4Phase == "s" {
		var tok windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_QUERY, &tok); err != nil {
			rec.SelfDefaultDACL = "OpenProcessToken: " + err.Error()
		} else {
			rec.SelfDefaultDACL = p4LxSetDefaultDACL(tok, rec.LogonSID, *p4SvcSID)
			tok.Close()
		}
	}
	rec.ThreadsAtStart = len(p4ThreadsOf(rec.PID))
	rec.DefaultDACL, _ = defaultDACLString(self, rec.LogonSID)
	rec.ProcessSDAtStart = sdOf(windows.CurrentProcess())
	rec.ThreadSDAtStart = sdOf(windows.CurrentThread())
	dir := filepath.Dir(*p4Out)
	if *p4Phase != "prober" {
		runtime.LockOSThread()
		// The thread lock covers the thread this goroutine runs on
		// (LockTID), not necessarily the initial thread (pi.ThreadId).
		rec.LockTID = windows.GetCurrentThreadId()
		rec.Lock = "process=" + p4LxSetDACL(windows.CurrentProcess(), rec.LogonSID, *p4SvcSID, false) +
			" thread=" + p4LxSetDACL(windows.CurrentThread(), rec.LogonSID, *p4SvcSID, true)
		rec.ProcessSDAfterLock = sdOf(windows.CurrentProcess())
		// Threads made after the lock: each goroutine keeps its thread.
		for i := 0; i < 4; i++ {
			ready := make(chan struct{})
			go func() {
				runtime.LockOSThread()
				close(ready)
				select {}
			}()
			<-ready
		}
		rec.ThreadsAfter = len(p4ThreadsOf(rec.PID))
	}
	restricted, rs, _ := restrictedForService(*p4SvcSID)
	rec.Restricted = rs
	if restricted != 0 {
		mode, out := "launcherx-prober", filepath.Join(dir, "launcherx-prober.json")
		if *p4Phase != "prober" {
			mode, out = "launcherx-prog", filepath.Join(dir, "launcherx-prog-"+*p4Label+".json")
			rec.ProgDefaultDACL = setTokenDefaultDACLLogon(restricted, rec.LogonSID)
		}
		pi, err := startSuspended(restricted, *p4Exe, fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=%s -p4-out="%s" -p4-exe="%s" -p4-label=%s`,
			mode, out, *p4Exe, *p4Label), "")
		if err != nil {
			rec.ProgStart = err.Error()
		} else {
			rec.ProgStart, rec.ProgPID, rec.ProgTID = "ok", pi.ProcessId, pi.ThreadId
			_, _ = windows.ResumeThread(pi.Thread)
			windows.CloseHandle(pi.Thread)
			windows.CloseHandle(pi.Process)
		}
		restricted.Close()
	}
	rec.Done = true
	_ = writeJSON(*p4Out, rec)
	time.Sleep(50 * time.Minute)
	return 0
}

// runP4LxProber is logon #1's restricted program: it does what each
// command says and keeps the handles it was told to hold.
func runP4LxProber() int {
	runtime.LockOSThread()
	tok := windows.GetCurrentProcessToken()
	r := p4LxProber{PID: windows.GetCurrentProcessId(), TID: windows.GetCurrentThreadId(), User: readTokenFacts(tok).User, LogonSID: logonSIDOf(tok),
		Probes: map[string]p4OpenProbe{}, Held: map[string]p4LxHeld{}, Files: map[string]p4LxFile{}, Extra: map[string]p4LxExtra{},
		Race: map[string]p4LxRaceRec{}, Pipes: map[string]string{}, Desks: map[string]string{}}
	_ = writeJSON(*p4Out, r)
	type held struct{ p, t windows.Handle }
	hs := map[string]held{}
	defer func() {
		for _, h := range hs {
			if h.p != 0 {
				windows.CloseHandle(h.p)
			}
			if h.t != 0 {
				windows.CloseHandle(h.t)
			}
		}
	}()
	cmdPath := filepath.Join(filepath.Dir(*p4Exe), "launcherx-cmd-prober.txt")
	for end := time.Now().Add(50 * time.Minute); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		c, ok := p4LxReadCmd(cmdPath)
		if !ok || c.Seq <= r.Ack {
			continue
		}
		if c.Race != nil {
			r.Race[c.Stage] = p4LxRaceLoop(*c.Race)
		}
		if c.PipeOf != 0 {
			r.Pipes[c.Stage] = p4LyPipeTry(c.PipeOf)
		}
		if c.Desk != nil {
			r.Desks[c.Stage] = p4LhDeskOpen(*c.Desk)
		}
		for _, tg := range c.Targets {
			key := c.Stage + "/" + tg.Label
			if c.Hold {
				if _, have := hs[tg.Label]; !have {
					var h held
					var x p4LxHeld
					ph, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_VM_WRITE|windows.PROCESS_DUP_HANDLE|windows.PROCESS_QUERY_INFORMATION, false, tg.PID)
					x.ProcessOpen = errString(err)
					if err == nil {
						h.p = ph
					}
					th, err := windows.OpenThread(windows.THREAD_SET_CONTEXT|windows.THREAD_SUSPEND_RESUME, false, tg.TID)
					x.ThreadOpen = errString(err)
					if err == nil {
						h.t = th
					}
					hs[tg.Label] = h
					r.Held[key] = x
				}
			}
			r.Probes[key] = p4ProbeTarget(tg, r.User)
			if c.Extra {
				r.Extra[key] = p4LxExtraProbe(tg, tg.Label == c.ResumeLabel)
			}
		}
		// What the handles held from this variant's stage (a) still do.
		for lb, h := range hs {
			if !strings.HasPrefix(c.Stage, lb+"-") {
				continue
			}
			key := c.Stage + "/" + lb
			x := r.Held[key]
			x.VMRead, x.SuspendResume = "no handle", "no handle"
			if h.p != 0 {
				x.VMRead = p4LxVMRead(h.p)
			}
			if h.t != 0 {
				x.SuspendResume = p4LxSuspendResume(h.t)
			}
			r.Held[key] = x
		}
		for _, f := range c.Files {
			k := c.Stage + "/" + filepath.Base(filepath.Dir(f))
			if c.FileByName {
				// Below the run root: work/... or tmp/...
				k = c.Stage + "/" + strings.ReplaceAll(strings.TrimPrefix(f, c.FileRoot), string(filepath.Separator), "/")
			}
			r.Files[k] = p4LxFileTry(f, r.User)
		}
		if len(c.Files) > 0 {
			r.Files[c.Stage+"/owner-control"] = p4LxOwnerControl(filepath.Dir(*p4Out), r.User)
		}
		r.Ack = c.Seq
		_ = writeJSON(*p4Out, r)
		if c.End {
			break
		}
	}
	return 0
}

// runP4LxProg is a logon-#2 program (2c-style): it records itself, then
// does what its commands say (create files, try a COM activation, open its
// launcher as logon #2's control).
func runP4LxProg() int {
	runtime.LockOSThread()
	tok := windows.GetCurrentProcessToken()
	r := p4LxProg{PID: windows.GetCurrentProcessId(), TID: windows.GetCurrentThreadId(), User: readTokenFacts(tok).User, LogonSID: logonSIDOf(tok),
		ProcessSD: sdOf(windows.CurrentProcess()), ThreadSD: sdOf(windows.CurrentThread()), Files: map[string]string{}, Probes: map[string]p4OpenProbe{}}
	if *p4Label == "j" || *p4Label == "z" { // z: the control, on the harness desktop
		r.UI = p4LhUI()
	}
	_ = writeJSON(*p4Out, r)
	cmdPath := filepath.Join(filepath.Dir(*p4Exe), "launcherx-cmd-"+*p4Label+".txt")
	if p4LwIsW(*p4Label) {
		// Its token may not reach the shared folder: the commands come
		// to its run folder, beside its record.
		cmdPath = filepath.Join(filepath.Dir(*p4Out), "launcherx-cmd-"+*p4Label+".txt")
	}
	for end := time.Now().Add(50 * time.Minute); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		c, ok := p4LxReadCmd(cmdPath)
		if !ok || c.Seq <= r.Ack {
			continue
		}
		for _, f := range c.Files {
			r.Files[filepath.Base(filepath.Dir(f))] = errString(os.WriteFile(f, []byte("probe4 launcher run file\n"), 0o600))
		}
		for _, d := range c.Mkdirs {
			if r.Mkdirs == nil {
				r.Mkdirs = map[string]string{}
			}
			r.Mkdirs[filepath.Base(filepath.Dir(d))+"/"+filepath.Base(d)] = p4LxMkdirAndFile(d)
		}
		for _, f := range c.Own {
			if r.Own == nil {
				r.Own = map[string]string{}
			}
			r.Own[filepath.Base(filepath.Dir(f))] = p4LxOwnFile(f)
		}
		if c.Tools != nil {
			r.Tools = p4LxRunTools(*c.Tools)
		}
		if c.Y != nil {
			if r.Y == nil {
				r.Y = map[string]p4LyProgRec{}
			}
			r.Y[c.Y.When] = p4LyProgTry(*c.Y)
		}
		if c.W != nil {
			r.W = p4LwProgDo(*c.W)
		}
		if c.CLSID != "" {
			r.COM = p4Run(90*time.Second, *p4Exe, "-test.run=^TestProbe4ChildHelper$", "-p4-mode=com-create", "-p4-clsid="+c.CLSID)
		}
		for _, tg := range c.Targets {
			r.Probes[c.Stage+"/"+tg.Label] = p4ProbeTarget(tg, r.User)
		}
		r.Ack = c.Seq
		_ = writeJSON(*p4Out, r)
		if c.End {
			break
		}
	}
	return 0
}

// ===========================================================================
// The service's side.
// ===========================================================================

func runP4LxSvc(c probe4Config) *p4LxResult {
	r := &p4LxResult{Variants: map[string]*p4LxVariant{}, Folders: map[string]string{}, FolderSDDL: map[string]string{}}
	ua := c.Users["a"]
	r.HiveAtStart = p4LhHiveState(ua.SID)
	runners := []string{ua.SID}
	if uc, ok := c.Users["c"]; ok {
		runners = append(runners, uc.SID) // round 5c's runner
	}
	desk, done, setup := p4Desktop(runners)
	r.Setup = setup
	if setup != "ok" {
		return r
	}
	defer done()
	svcSID := serviceSIDString()
	cmdDir := filepath.Dir(c.Exe)
	type live struct {
		pi  windows.ProcessInformation
		job windows.Handle
	}
	var alive []live
	var cmdFiles, folders []string
	defer func() {
		for _, x := range alive {
			if x.job != 0 {
				_ = windows.TerminateJobObject(x.job, 1)
				windows.CloseHandle(x.job)
			}
			// The job's end is asynchronous: wait for each process, so its
			// image is unmapped before its folder is removed.
			_, _ = windows.WaitForSingleObject(x.pi.Process, 10000)
			windows.CloseHandle(x.pi.Process)
			windows.CloseHandle(x.pi.Thread)
		}
		var errs []string
		for _, f := range cmdFiles {
			if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err.Error())
			}
		}
		for _, f := range folders {
			if err := os.RemoveAll(f); err != nil {
				errs = append(errs, err.Error())
			}
		}
		r.Cleanup = "ok"
		if len(errs) > 0 {
			r.Cleanup = strings.Join(errs, "; ")
		}
		// The record is written after this by Execute.
	}()
	writeCmd := func(label string, cmd p4LxCmd) {
		path := filepath.Join(cmdDir, "launcherx-cmd-"+label+".txt")
		if !strings.Contains(strings.Join(cmdFiles, "|"), path) {
			cmdFiles = append(cmdFiles, path)
		}
		bb, _ := json.Marshal(cmd)
		_ = os.WriteFile(path, bb, 0o600)
	}
	args := func(phase, label string) string {
		return fmt.Sprintf(`-test.run=^TestProbe4ChildHelper$ -p4-mode=launcherx-launcher -p4-out="%s" -p4-exe="%s" -p4-svcsid=%s -p4-label=%s -p4-phase=%s`,
			filepath.Join(ua.OutDir, "launcherx-launcher-"+label+".json"), c.Exe, svcSID, label, phase)
	}

	// Logon #1: the prober.
	pi, job, st := p4Start(ua, c.Exe, desk, args("prober", "1"))
	r.ProberStart = st
	if st != "ok" {
		return r
	}
	alive = append(alive, live{pi, job})
	r.ProberLauncherPID = pi.ProcessId
	r.ProberLogonSvc, r.ProberUserSvc = p4LxTokenLogon(pi.Process), p4LxTokenUser(pi.Process)
	r.ProberLauncher, _ = p4LxWait(filepath.Join(ua.OutDir, "launcherx-launcher-1.json"), 45*time.Second, func(x p4LxLauncher) bool { return x.Done })
	proberOut := filepath.Join(ua.OutDir, "launcherx-prober.json")
	var ok bool
	if r.Prober, ok = p4LxWait(proberOut, 30*time.Second, func(x p4LxProber) bool { return x.LogonSID != "" }); !ok {
		return r
	}
	r.ProberProgLogonSvc = p4LxTokenLogonPID(r.Prober.PID)
	seq := 0
	proberStage := func(cmd p4LxCmd) string {
		seq++
		cmd.Seq = seq
		writeCmd("prober", cmd)
		x, ok := p4LxWait(proberOut, 30*time.Second, func(x p4LxProber) bool { return x.Ack >= seq })
		if !ok {
			return "no ack"
		}
		r.Prober = x
		return "ok"
	}
	// proberStart sends cmd and returns the wait for its acknowledgement
	// (the race stage runs while the service resumes the launcher).
	proberStart := func(cmd p4LxCmd) func() string {
		seq++
		cmd.Seq = seq
		s := seq
		writeCmd("prober", cmd)
		return func() string {
			x, ok := p4LxWait(proberOut, 30*time.Second, func(x p4LxProber) bool { return x.Ack >= s })
			if !ok {
				return "no ack"
			}
			r.Prober = x
			return "ok"
		}
	}

	for _, v := range p4LxVariants {
		vr := &p4LxVariant{StageAck: map[string]string{}}
		r.Variants[v] = vr
		pi, job, st, created := p4StartHeld(ua, c.Exe, desk, args(v, v))
		vr.Create = st
		if st != "ok" {
			continue
		}
		alive = append(alive, live{pi, job})
		vr.LauncherPID = pi.ProcessId
		// Was it created suspended? Suspend once more and put it back.
		vr.SuspendCount = -1
		if prev, _, e := procSuspendThread.Call(uintptr(pi.Thread)); uint32(prev) == 0xffffffff {
			vr.SuspendedAtCreate = "SuspendThread: " + e.Error()
		} else {
			_, _ = windows.ResumeThread(pi.Thread)
			vr.SuspendCount = int(uint32(prev))
			vr.SuspendedAtCreate = fmt.Sprintf("previous suspend count %d", uint32(prev))
		}
		vr.ProcessGranted, vr.ThreadGranted = p4Granted(pi.Process), p4Granted(pi.Thread)
		vr.ProcessSDAsCreated, vr.ThreadSDAsCreated = sdOf(pi.Process), sdOf(pi.Thread)
		vr.TokenViaHandle = p4LxTokenLogon(pi.Process)
		vr.TokenViaPID = p4LxTokenLogonPID(pi.ProcessId)
		vr.UserViaHandle = p4LxTokenUser(pi.Process)
		// TOKEN_ADJUST_DEFAULT alone, for the set (variant t); the reads
		// above opened the token for TOKEN_QUERY separately.
		var adj windows.Token
		adjErr := windows.OpenProcessToken(pi.Process, windows.TOKEN_ADJUST_DEFAULT, &adj)
		vr.TokenAdjustDefault = errString(adjErr)
		switch {
		case p4IsLogonSID(vr.TokenViaHandle):
			vr.LogonSIDUsed = vr.TokenViaHandle
		case p4IsLogonSID(vr.TokenViaPID):
			vr.LogonSIDUsed = vr.TokenViaPID
		}
		target := p4Target{Label: v, PID: pi.ProcessId, TID: pi.ThreadId}

		// (a) as created, held suspended.
		tA := time.Now()
		vr.StageAck["a"] = proberStage(p4LxCmd{Stage: v + "-a", Targets: []p4Target{target}, Hold: true, Extra: true})
		tAEnd := time.Now()

		// (b) the service's lock through its own handles.
		if vr.LogonSIDUsed == "" {
			vr.SetProcessDACL, vr.SetThreadDACL = "no logon sid", "no logon sid"
		} else {
			vr.SetProcessDACL = p4LxSetDACL(pi.Process, vr.LogonSIDUsed, svcSID, false)
			vr.SetThreadDACL = p4LxSetDACL(pi.Thread, vr.LogonSIDUsed, svcSID, true)
			if v == "t" {
				if adjErr != nil {
					vr.SetTokenDefault = "no TOKEN_ADJUST_DEFAULT handle: " + adjErr.Error()
				} else {
					vr.SetTokenDefault = p4LxSetDefaultDACL(adj, vr.LogonSIDUsed, svcSID)
				}
			}
		}
		if adjErr == nil {
			adj.Close()
		}
		tB := time.Now()
		vr.WindowMS = (tA.Sub(created) + tB.Sub(tAEnd)).Milliseconds()
		vr.HoldMS = tAEnd.Sub(tA).Milliseconds()
		vr.ProcessSDAfterB, vr.ThreadSDAfterB = sdOf(pi.Process), sdOf(pi.Thread)
		vr.StageAck["b"] = proberStage(p4LxCmd{Stage: v + "-b", Targets: []p4Target{target}, Extra: true})

		// (c) resumed, after the launcher's own lock and its program's start.
		_, _ = windows.ResumeThread(pi.Thread)
		vr.Launcher, _ = p4LxWait(filepath.Join(ua.OutDir, "launcherx-launcher-"+v+".json"), 45*time.Second, func(x p4LxLauncher) bool { return x.Done })
		progOut := filepath.Join(ua.OutDir, "launcherx-prog-"+v+".json")
		vr.Program, _ = p4LxWait(progOut, 30*time.Second, func(x p4LxProg) bool { return x.LogonSID != "" })
		progPID, progTID := vr.Program.PID, vr.Program.TID
		if progPID == 0 {
			progPID, progTID = vr.Launcher.ProgPID, vr.Launcher.ProgTID
		}
		vr.ProgramToken = p4LxTokenLogonPID(progPID)
		vr.TokenViaPIDAfter = p4LxTokenLogonPID(pi.ProcessId)
		targets := []p4Target{target}
		if progPID != 0 {
			targets = append(targets, p4Target{Label: v + "-prog", PID: progPID, TID: progTID})
		}
		vr.StageAck["c"] = proberStage(p4LxCmd{Stage: v + "-c", Targets: targets, Extra: true})

		// Logon #2's control (its program opens its launcher); in p also the
		// files and the COM attempt.
		pc := p4LxCmd{Seq: 1, Stage: "ctl", Targets: []p4Target{target}}
		var files []string
		if v == "p" {
			logon := vr.LogonSIDUsed
			r.FolderLogonSource = "service_read"
			if logon == "" {
				r.FolderLogonSource = "none"
				if p4IsLogonSID(vr.Launcher.LogonSID) {
					logon, r.FolderLogonSource = vr.Launcher.LogonSID, "launcher_report"
				}
			}
			if logon != "" {
				for _, kind := range []string{"f1", "f2"} {
					name := p4LxFolder(kind, c.Tag)
					path := filepath.Join(cmdDir, name)
					sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + svcSID + ")(A;OICI;FA;;;" + logon + ")"
					if kind == "f2" {
						// Inherit-only, so the folder itself keeps its owner's
						// rights; each child gets (A;;0x120000;;;OW): its owner
						// keeps READ_CONTROL and SYNCHRONIZE, not WRITE_DAC.
						sddl += "(A;OICIIO;0x120000;;;OW)"
					}
					sd, err := windows.SecurityDescriptorFromString(sddl)
					if err != nil {
						r.Folders[name] = err.Error()
						continue
					}
					sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
					p, _ := windows.UTF16PtrFromString(path)
					r.Folders[name] = errString(windows.CreateDirectory(p, sa))
					if r.Folders[name] == "ok" {
						folders = append(folders, path)
						r.FolderSDDL[name] = p4SDDL(path)
						files = append(files, filepath.Join(path, "run.txt"))
					}
				}
			}
			pc.Files, pc.CLSID = files, c.CLSID
		}
		writeCmd(v, pc)
		wait := 30 * time.Second
		if pc.CLSID != "" {
			wait = 150 * time.Second
		}
		prog, ok := p4LxWait(progOut, wait, func(x p4LxProg) bool { return x.Ack >= 1 })
		vr.StageAck["ctl"] = "no ack"
		if ok {
			vr.Program, vr.StageAck["ctl"] = prog, "ok"
		}
		if len(files) > 0 {
			vr.FileSDDL = map[string]string{}
			for _, f := range files {
				vr.FileSDDL[filepath.Base(filepath.Dir(f))] = p4SDDL(f)
			}
			vr.StageAck["files"] = proberStage(p4LxCmd{Stage: v + "-files", Files: files})
		}
		writeCmd(v, p4LxCmd{Seq: 2, Stage: "end", End: true})
	}
	// The third round's variant x (probe4d).
	lxEnv := p4LxSvcEnv{c: c, ua: ua, desk: desk, svcSID: svcSID, cmdDir: cmdDir, args: args,
		keep:     func(pi windows.ProcessInformation, job windows.Handle) { alive = append(alive, live{pi, job}) },
		folder:   func(path string) { folders = append(folders, path) },
		writeCmd: writeCmd, stage: proberStage, start: proberStart, proberDir: filepath.Dir(proberOut)}
	r.X = runP4LxVariantX(lxEnv)
	// The fifth round's variant z (probe4e): LogonUser and
	// CreateProcessAsUser.
	r.Z = runP4LzVariantZ(lxEnv)
	// The fifth round's second part (probe4f): the design's lists on z's
	// path, without and with the administrators' entry.
	// Round 5d: item 21 split (y1, y2, y3; y and yb, with all three
	// lists at once, did not run in 5b), item 29 (s1, s2).
	// Round 5e (y1, y2, y3 and s1 settled in 5d): s2 made robust, s3 its
	// failure path; wa again with its program's exit code; wb and its
	// OWNER RIGHTS variants.
	r.S2 = runP4LyVariantY(lxEnv, "s2", false)
	r.S3 = runP4LyVariantY(lxEnv, "s3", false)
	r.WA = runP4LyVariantY(lxEnv, "wa", false)
	r.WB = runP4LyVariantY(lxEnv, "wb", false)
	r.WBB = runP4LyVariantY(lxEnv, "wbb", false)
	r.WBC = runP4LyVariantY(lxEnv, "wbc", false)
	r.WBN = runP4LyVariantY(lxEnv, "wbn", false)
	r.WBL = runP4LyVariantY(lxEnv, "wbl", false)
	if uc, ok := c.Users["c"]; ok {
		r.Deny = p4LdDeny(lxEnv, uc)
	}
	// Last: it moves the window station's runner entry (probe4h).
	r.J = runP4LhVariantJ(lxEnv)
	// The administrator (the test) reads the tokens of logon #1's launcher
	// and program and of each variant's launcher while they are alive:
	// after every stage (c), before the prober ends and the jobs are ended.
	r.AdminTargets = map[string]uint32{"prober_launcher": r.ProberLauncherPID, "prober_program": r.Prober.PID}
	for _, v := range p4LxVariants {
		if vr := r.Variants[v]; vr != nil && vr.LauncherPID != 0 {
			r.AdminTargets["launcher_"+v] = vr.LauncherPID
		}
	}
	if r.X != nil && r.X.LauncherPID != 0 {
		r.AdminTargets["launcher_x"] = r.X.LauncherPID
	}
	if r.Z != nil && r.Z.SuspendedPID != 0 {
		r.AdminTargets["launcher_z_suspended"] = r.Z.SuspendedPID
	}
	if r.Z != nil && r.Z.LauncherPID != 0 {
		r.AdminTargets["launcher_z"] = r.Z.LauncherPID
		if r.Z.Launcher.ProgPID != 0 {
			r.AdminTargets["launcher_z_program"] = r.Z.Launcher.ProgPID
		}
	}
	for _, y := range []*p4LyY{r.Y1, r.Y2, r.Y3, r.S1, r.S2, r.S3, r.WA, r.WAP, r.WB, r.WBB, r.WBC, r.WBN, r.WBL} {
		if y != nil && y.LauncherPID != 0 && !p4LyIsS(y.Label) { // their pids are free once the service's handles are closed
			r.AdminTargets["launcher_"+y.Label] = y.LauncherPID
			if y.Launcher.ProgPID != 0 && y.Program.LogonSID != "" { // a program that ran
				r.AdminTargets["launcher_"+y.Label+"_program"] = y.Launcher.ProgPID
			}
		}
	}
	if r.X != nil && r.X.ProgramPID != 0 {
		r.AdminTargets["launcher_x_program"] = r.X.ProgramPID
	}
	r.Admin = "no ready file configured"
	if c.Ready != "" {
		if err := writeJSON(c.Ready, r.AdminTargets); err != nil {
			r.Admin = "ready: " + err.Error()
		} else {
			// The administrator also loads a new user's profile (item 28).
			r.Admin = "no answer in 5m"
			for end := time.Now().Add(5 * time.Minute); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
				if _, err := os.Stat(c.Done); err == nil {
					r.Admin = "ok"
					break
				}
			}
		}
	}
	// Item 28: the administrator has loaded the runner's hive by now.
	if r.Admin == "ok" {
		r.Hive = p4LhHive(lxEnv)
	}
	if r.X != nil {
		// After the administrator's read of the program's token.
		writeCmd("x", p4LxCmd{Seq: 2, Stage: "end", End: true})
	}
	_ = proberStage(p4LxCmd{Stage: "end", End: true})
	return r
}

// p4LxStdCOM runs the com-create child as u (a standard user) with an
// interactive seclogon logon and its profile, outside any job of the
// test's, and returns the start, its exit and the HRESULT it wrote.
func p4LxStdCOM(u probeUser, exe, clsid, out string, wait time.Duration) (string, string, string) {
	n, _ := windows.UTF16PtrFromString(u.Name)
	dot, _ := windows.UTF16PtrFromString(".")
	pw, _ := windows.UTF16PtrFromString(u.Password)
	cl, _ := windows.UTF16FromString(`"` + exe + `" -test.run=^TestProbe4ChildHelper$ -p4-mode=com-create -p4-clsid=` + clsid + ` -p4-out="` + out + `"`)
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if r, _, e := procCreateProcessWithLogonW.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(pw)),
		1 /* LOGON_WITH_PROFILE */, 0, uintptr(unsafe.Pointer(&cl[0])), uintptr(windows.CREATE_NO_WINDOW), 0,
		uintptr(unsafe.Pointer(dir)), uintptr(unsafe.Pointer(si)), uintptr(unsafe.Pointer(&pi))); r == 0 {
		return "CreateProcessWithLogonW: " + e.Error(), "", ""
	}
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)
	exit := ""
	if ev, _ := windows.WaitForSingleObject(pi.Process, uint32(wait.Milliseconds())); ev != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(pi.Process, 1)
		exit = "did not end within " + wait.String()
	} else {
		var code uint32
		_ = windows.GetExitCodeProcess(pi.Process, &code)
		exit = fmt.Sprintf("exit %#x", code)
	}
	hr := "no result"
	if bb, err := os.ReadFile(out); err == nil {
		hr = strings.TrimSpace(string(bb))
	}
	return "ok", exit, hr
}

// p4LxAdminRead is the elevated test's read of one process's token.
type p4LxAdminRead struct {
	PID      uint32
	Open     string // "ok", or the OpenProcess/OpenProcessToken error
	User     string
	LogonSID string
	TokenSD  string // the token object's owner and DACL
}

// p4LxAdminReadPID opens pid for query-limited, its token for
// TOKEN_QUERY|READ_CONTROL, and reads the user, the logon SID and the
// token object's owner and DACL.
func p4LxAdminReadPID(pid uint32) p4LxAdminRead {
	a := p4LxAdminRead{PID: pid}
	if pid == 0 {
		a.Open = "no pid"
		return a
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		a.Open = "OpenProcess: " + err.Error()
		return a
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	// TOKEN_QUERY for the user and logon SID; the token's own descriptor
	// through a separate READ_CONTROL open, so a refusal of one doesn't
	// hide the other.
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		a.Open = "OpenProcessToken(TOKEN_QUERY): " + err.Error()
	} else {
		a.Open = "ok"
		if u, err := tok.GetTokenUser(); err != nil {
			a.User = "GetTokenUser: " + err.Error()
		} else {
			a.User = u.User.Sid.String()
		}
		a.LogonSID = logonSIDOf(tok)
		tok.Close()
	}
	var rc windows.Token
	if err := windows.OpenProcessToken(h, windows.READ_CONTROL, &rc); err != nil {
		a.TokenSD = "OpenProcessToken(READ_CONTROL): " + err.Error()
	} else {
		a.TokenSD = sdOf(windows.Handle(rc))
		rc.Close()
	}
	return a
}

// p4LxCmp compares two logon SIDs only when both are logon SIDs: "true"
// when they are equal (or, with differs, when they are not), else "not
// compared: <why>".
func p4LxCmp(a, aName, b, bName string, differs bool) string {
	var why []string
	if !p4IsLogonSID(a) {
		why = append(why, fmt.Sprintf("%s is %q", aName, a))
	}
	if !p4IsLogonSID(b) {
		why = append(why, fmt.Sprintf("%s is %q", bName, b))
	}
	if len(why) > 0 {
		return "not compared: " + strings.Join(why, ", ")
	}
	return strconv.FormatBool((a == b) != differs)
}

// p4LxSvcRead is a service token read's answer: "ok", or the error.
func p4LxSvcRead(s string) string {
	if p4IsLogonSID(s) || strings.HasPrefix(s, "S-1-5-21-") {
		return "ok"
	}
	if s == "" {
		return "not attempted"
	}
	return s
}

// runP4LauncherSubtest is the launcher subtest's body.
func runP4LauncherSubtest(t *testing.T, m *mgr.Mgr, name, dir, exe, xSID string, grants, denies []string) {
	// The runner may also log on as a batch job: variant z's LogonUser
	// takes the narrowest type that works.
	ua := newShapedUser(t, dir, xSID, append(append([]string{}, grants...), "SeBatchLogonRight"), denies, false)
	// Round 5c: a runner as the design now has it, denied console sign-in.
	uc := newShapedUser(t, dir, xSID, []string{"SeBatchLogonRight"}, append(append([]string{}, denies...), "SeDenyInteractiveLogonRight"), false)
	su := newProbeUser(t, dir, xSID, []string{"SeInteractiveLogonRight"}, nil)
	tag := randHex(4)
	t.Cleanup(func() {
		endProcessesUnder(t, dir)
		for _, kind := range []string{"f1", "f2", "xf1", "xf2", "xtools"} {
			p := filepath.Join(dir, p4LxFolder(kind, tag))
			if _, err := os.Stat(p); err == nil {
				p4Fact(t, "launcher cleanup", "folder", p, "admin_remove", p4AdminForceRemove(t, p))
			}
		}
	})
	// COM: broad launch and access for this test only; the keys go with it.
	launch := "O:BAG:BAD:(A;;0xb;;;WD)(A;;0xb;;;AU)(A;;0xb;;;SY)(A;;0xb;;;BA)"
	ctlMarker := p4MarkerPath(su.OutDir, "lx-com-ctl", tag)
	ctlCLSID := registerActivatorClass(t, p4COMMarkerCmd(exe, ctlMarker), launch)
	runMarker := p4MarkerPath(ua.OutDir, "lx-com-run", tag)
	runCLSID := registerActivatorClass(t, p4COMMarkerCmd(exe, runMarker), launch)
	readMarker := func(path string) (p4Marker, bool) {
		var mk p4Marker
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			if bb, err := os.ReadFile(path); err == nil && json.Unmarshal(bb, &mk) == nil {
				return mk, true
			}
		}
		return mk, false
	}
	ctlStart, ctlExit, ctlHR := p4LxStdCOM(su, exe, ctlCLSID, filepath.Join(su.OutDir, "lx-com-ctl-"+tag+".txt"), 150*time.Second)
	ctlMk, ctlOK := readMarker(ctlMarker)
	credit := "credited"
	switch {
	case !ctlOK:
		credit = "uncredited: the standard user's control failed (" + ctlHR + ")"
	case ctlMk.User != su.SID:
		credit = "uncredited: the control's server ran as " + ctlMk.User + ", not the standard user"
	case ctlMk.InJob != "false":
		credit = "uncredited: the control's server was in a job (" + ctlMk.InJob + ")"
	}
	p4Fact(t, "launcher com_control", "user", su.SID, "start", ctlStart, "exit", ctlExit, "hresult", ctlHR,
		"marker", strconv.FormatBool(ctlOK), "marker_user", ctlMk.User, "marker_in_job", ctlMk.InJob, "credit", credit)
	// The positive control decides whether the run's COM result means
	// anything; asserted here, before anything later can stop the subtest.
	if credit != "credited" {
		t.Errorf("COM standard-user control %s: start %q, exit %q, hresult %q", credit, ctlStart, ctlExit, ctlHR)
	}

	// The administrator's read (this test, elevated) of the launchers' and
	// the prober's tokens, while the service holds them alive.
	ready, adminDone := filepath.Join(dir, "launcher-ready-"+tag+".json"), filepath.Join(dir, "launcher-admin-"+tag+".json")
	t.Cleanup(func() {
		_ = os.Remove(ready)
		_ = os.Remove(adminDone)
	})
	admin := map[string]p4LxAdminRead{}
	hiveLoad := "not run"
	adminDebug := "not run"
	during := func() bool {
		bb, err := os.ReadFile(ready)
		if err != nil {
			return false
		}
		var targets map[string]uint32
		if json.Unmarshal(bb, &targets) != nil {
			return false
		}
		var tok windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
			adminDebug = "OpenProcessToken: " + err.Error()
		} else {
			adminDebug = errString(setPrivilege(tok, "SeDebugPrivilege", true))
		}
		for k, pid := range targets {
			admin[k] = p4LxAdminReadPID(pid)
		}
		if tok != 0 {
			if adminDebug == "ok" {
				if err := setPrivilege(tok, "SeDebugPrivilege", false); err != nil {
					t.Errorf("turning SeDebugPrivilege off again: %v", err)
				}
			}
			tok.Close()
		}
		// Item 28: a second logon of the runner loads its hive, as a
		// runas /profile would; unloaded when the test ends.
		var unload func() string
		hiveLoad, unload = p4LhLoadHive(ua)
		t.Cleanup(func() { p4Fact(t, "launcher hive", "unload", unload()) })
		if err := os.WriteFile(adminDone, []byte("{}"), 0o600); err != nil {
			t.Errorf("the administrator's answer: %v", err)
		}
		return true
	}

	toolPaths, keyFile, keyContent, keyPub := p4LxXTools(t, dir)
	sshPort := 0
	if keyPub != nil {
		sshPort = p4LxSSHServer(t, keyPub)
	}
	p4Fact(t, "launcher x tools_found", "paths", fmt.Sprint(toolPaths), "key", strconv.FormatBool(keyFile != ""), "ssh_server_port", strconv.Itoa(sshPort))
	// MaxLoaderThreads=1 for variant xm's image, set here (elevated): the
	// service's account cannot write Image File Execution Options.
	ifeo, ifeoUndo := p4LxSetMaxLoaderThreads(p4LxXMImage)
	t.Cleanup(func() { p4Fact(t, "launcher xm ifeo_admin", "set", ifeo, "removed", ifeoUndo()) })
	// Round 5e: the administrator lists who holds the launchers' objects
	// when the service asks (s2, s3).
	stopSweep := make(chan struct{})
	sweepDone := p4AdminSweeper(ready, tag, xSID, stopSweep)
	sweepStopped := false
	stopSweeper := func() {
		if !sweepStopped {
			sweepStopped = true
			close(stopSweep)
			<-sweepDone
		}
	}
	t.Cleanup(stopSweeper) // also after a t.Fatal
	t.Cleanup(func() {
		left, _ := filepath.Glob(filepath.Join(dir, "launcher-sweep-"+tag+"-*.json"))
		for _, f := range left {
			_ = os.Remove(f)
		}
	})
	res := runProbe4Service(t, m, name+"x", mustSID(t, xSID), dir, exe,
		probe4Config{Exe: exe, Mode: "launcher", Users: map[string]probeUser{"a": ua, "c": uc}, Tag: tag, CLSID: runCLSID,
			Ready: ready, Done: adminDone, Wait: 80 * time.Minute, Tools: toolPaths, SSHKey: keyContent, SSHPort: sshPort,
			Grant: []string{"SeAssignPrimaryTokenPrivilege"}}, during)
	stopSweeper()
	r := res.Launcher
	if r == nil {
		t.Fatal("no launcher record")
	}
	pr := r.Prober
	p4Fact(t, "launcher", "setup", r.Setup, "prober_start", r.ProberStart, "prober_launcher_logon_sid", r.ProberLauncher.LogonSID,
		"prober_logon_sid", pr.LogonSID, "prober_user", pr.User, "prober_launcher_program", r.ProberLauncher.ProgStart, "cleanup", r.Cleanup,
		"prober_logon_sid_by_service", r.ProberLogonSvc, "prober_user_by_service", r.ProberUserSvc,
		"prober_program_logon_sid_by_service_pid", r.ProberProgLogonSvc, "held_handle_tests", "vm_read,suspend_resume")
	// The administrator's read, against the pids in the record.
	recPID := map[string]uint32{"prober_launcher": r.ProberLauncher.PID, "prober_program": pr.PID}
	for _, v := range p4LxVariants {
		if vr := r.Variants[v]; vr != nil {
			recPID["launcher_"+v] = vr.Launcher.PID
		}
	}
	if r.X != nil {
		recPID["launcher_x"], recPID["launcher_x_program"] = r.X.Launcher.PID, r.X.Program.PID
	}
	if r.Z != nil {
		recPID["launcher_z"], recPID["launcher_z_program"] = r.Z.Launcher.PID, r.Z.Program.PID
	}
	p4Fact(t, "launcher admin", "admin_wait", r.Admin, "enable_debug", adminDebug, "targets", fmt.Sprint(r.AdminTargets))
	for _, k := range []string{"prober_launcher", "prober_program", "launcher_p", "launcher_t", "launcher_s", "launcher_x", "launcher_x_program", "launcher_z", "launcher_z_program", "launcher_z_suspended"} {
		a, ok := admin[k]
		if !ok {
			p4Fact(t, "launcher admin_read", "target", k, "read", "none")
			continue
		}
		p4Fact(t, "launcher admin_read", "target", k, "pid", strconv.Itoa(int(a.PID)), "record_pid", strconv.Itoa(int(recPID[k])),
			"open", a.Open, "user", a.User, "logon_sid", a.LogonSID, "token_sd", a.TokenSD)
	}
	// Can the service read a seclogon launcher's token? Facts, not asserts.
	p4Fact(t, "launcher service_token_read", "target", "prober_launcher", "how", "service handle",
		"logon_sid", p4LxSvcRead(r.ProberLogonSvc), "user", p4LxSvcRead(r.ProberUserSvc))
	p4Fact(t, "launcher service_token_read", "target", "prober_program", "how", "pid", "logon_sid", p4LxSvcRead(r.ProberProgLogonSvc))
	for _, v := range p4LxVariants {
		vr := r.Variants[v]
		if vr == nil {
			p4Fact(t, "launcher variant", "variant", v, "record", "none")
			continue
		}
		l := vr.Launcher
		// Stage (a) is the open window; if logon #1 could not open the
		// launcher there, what (b) and (c) show is not credited to the lock.
		ha := pr.Held[v+"-a/"+v]
		stageCredit := "credited"
		if ha.ProcessOpen != "ok" || ha.ThreadOpen != "ok" {
			stageCredit = "uncredited: (a) refused"
		}
		p4Fact(t, "launcher variant", "variant", v, "create", vr.Create, "suspended_at_create", vr.SuspendedAtCreate,
			"suspend_count_at_create", strconv.Itoa(vr.SuspendCount), "window_ms_includes_diagnostics", "true",
			"process_handle_granted", vr.ProcessGranted, "thread_handle_granted", vr.ThreadGranted,
			"process_sd_as_created", vr.ProcessSDAsCreated, "thread_sd_as_created", vr.ThreadSDAsCreated,
			"window_ms", strconv.FormatInt(vr.WindowMS, 10), "stage_a_hold_ms", strconv.FormatInt(vr.HoldMS, 10),
			"stage_acks", fmt.Sprint(vr.StageAck))
		p4Fact(t, "launcher service_lock", "variant", v, "set_process_dacl", vr.SetProcessDACL, "set_thread_dacl", vr.SetThreadDACL,
			"token_adjust_default_open", vr.TokenAdjustDefault, "set_token_default_dacl", vr.SetTokenDefault,
			"process_sd_after_b", vr.ProcessSDAfterB, "thread_sd_after_b", vr.ThreadSDAfterB)
		p4Fact(t, "launcher logon_sid", "variant", v, "via_handle", vr.TokenViaHandle, "via_pid", vr.TokenViaPID,
			"via_pid_after_c", vr.TokenViaPIDAfter, "launcher_report", l.LogonSID, "program_report", vr.Program.LogonSID,
			"handle_matches_report", p4LxCmp(vr.TokenViaHandle, "via_handle", l.LogonSID, "launcher_report", false),
			"differs_from_logon1", p4LxCmp(l.LogonSID, "launcher_report", pr.LogonSID, "prober_report", true),
			"program_token_by_service", vr.ProgramToken, "user_via_handle", vr.UserViaHandle,
			"differs_from_logon1_by_service", p4LxCmp(vr.LogonSIDUsed, "logon_sid_used", r.ProberLogonSvc, "prober_logon_sid_by_service", true))
		p4Fact(t, "launcher service_token_read", "target", "launcher_"+v, "via_handle", p4LxSvcRead(vr.TokenViaHandle),
			"via_pid", p4LxSvcRead(vr.TokenViaPID), "via_pid_after_c", p4LxSvcRead(vr.TokenViaPIDAfter), "user_via_handle", p4LxSvcRead(vr.UserViaHandle))
		p4Fact(t, "launcher service_token_read", "target", "launcher_"+v+"_program", "how", "pid", "logon_sid", p4LxSvcRead(vr.ProgramToken))
		p4Fact(t, "launcher self", "variant", v, "self_default_dacl", l.SelfDefaultDACL, "threads_at_start", strconv.Itoa(l.ThreadsAtStart),
			"default_dacl", l.DefaultDACL, "process_sd_at_start", l.ProcessSDAtStart, "thread_sd_at_start", l.ThreadSDAtStart,
			"lock", l.Lock, "lock_tid", strconv.Itoa(int(l.LockTID)), "lock_covers", "the current goroutine's thread, not pi.ThreadId",
			"process_sd_after_lock", l.ProcessSDAfterLock, "threads_after", strconv.Itoa(l.ThreadsAfter),
			"program_start", l.ProgStart, "program_default_dacl_2c", l.ProgDefaultDACL,
			"program_process_sd", vr.Program.ProcessSD, "program_thread_sd", vr.Program.ThreadSD)
		for _, st := range []string{"a", "b", "c"} {
			for _, lb := range []string{v, v + "-prog"} {
				key := v + "-" + st + "/" + lb
				pb, ok := pr.Probes[key]
				if !ok {
					continue
				}
				cr := "credited"
				if st != "a" {
					cr = stageCredit
				}
				p4Fact(t, "launcher logon1_open", "variant", v, "stage", st, "target", lb, "credit", cr, "vm_rw_dup_query", pb.VMRWDupQuery,
					"write_dac_read_control", pb.WriteDACRead, "write_owner", pb.WriteOwner, "main_thread_set_context", pb.MainThread,
					"threads_total", strconv.Itoa(pb.ThreadsTotal), "threads_set_context_ok", strconv.Itoa(pb.ThreadsOK))
			}
			if h, ok := pr.Held[v+"-"+st+"/"+v]; ok {
				cr := "credited"
				if st != "a" {
					cr = stageCredit
				}
				p4Fact(t, "launcher logon1_held", "variant", v, "stage", st, "credit", cr, "tests", "vm_read,suspend_resume",
					"process_open_at_a", ha.ProcessOpen, "thread_open_at_a", ha.ThreadOpen,
					"vm_read", h.VMRead, "thread_suspend_resume", h.SuspendResume)
			}
		}
		ctl := vr.Program.Probes["ctl/"+v]
		p4Fact(t, "launcher logon2_control", "variant", v, "vm_rw_dup_query", ctl.VMRWDupQuery, "main_thread_set_context", ctl.MainThread,
			"threads_total", strconv.Itoa(ctl.ThreadsTotal), "threads_set_context_ok", strconv.Itoa(ctl.ThreadsOK))
	}
	// Item 4, from variant p.
	if vp := r.Variants["p"]; vp != nil {
		// Item 4 counts only when the service read logon #2's SID itself, and
		// f2 only when f1's control (logon #1 opens a plain-folder file for
		// WRITE_DAC|READ_CONTROL) held.
		f1 := pr.Files["p-files/"+p4LxFolder("f1", tag)]
		oc := pr.Files["p-files/owner-control"]
		p4Fact(t, "launcher owner_control", "open_exact", oc.WriteDACRead, "read", oc.Read, "rewrite", oc.Rewrite, "read_after", oc.ReadAfter)
		src := r.FolderLogonSource
		if src == "" {
			src = "unset (variant p did not reach the folders)"
		}
		for _, kind := range []string{"f1", "f2"} {
			name := p4LxFolder(kind, tag)
			f := pr.Files["p-files/"+name]
			fc := "credited"
			switch {
			case src != "service_read":
				fc = "uncredited: logon SID from " + src
			case oc.WriteDACRead != "ok":
				fc = "uncredited: the owner control's exact-rights open failed"
			case kind == "f2" && f1.WriteDACRead != "ok":
				fc = "uncredited: f1 control failed"
			}
			p4Fact(t, "launcher file", "folder", kind, "credit", fc, "logon_sid_source", src, "folder_create", r.Folders[name], "folder_sddl", r.FolderSDDL[name],
				"run_create", vp.Program.Files[name], "file_sddl_as_created", vp.FileSDDL[name], "logon1_read", f.Read,
				"logon1_write_dac_read_control", f.WriteDACRead, "logon1_rewrite", f.Rewrite, "logon1_read_after", f.ReadAfter)
		}
		runMk, runOK := readMarker(runMarker)
		p4Fact(t, "launcher com_run", "result", vp.Program.COM, "marker", strconv.FormatBool(runOK), "marker_user", runMk.User,
			"marker_in_job", runMk.InJob, "credit", credit)
		if runMk.PID != 0 {
			_ = p4EndIfUnder(runMk.PID, dir)
		}
	} else {
		p4Fact(t, "launcher com_run", "result", "not reached: no variant p record", "credit", credit)
	}
	if ctlMk.PID != 0 {
		_ = p4EndIfUnder(ctlMk.PID, dir)
	}

	// Positive controls (assert).
	if r.Setup != "ok" || r.ProberStart != "ok" {
		t.Fatalf("setup %q, prober start %q", r.Setup, r.ProberStart)
	}
	if !p4IsLogonSID(pr.LogonSID) {
		t.Fatalf("the logon-#1 prober has no logon SID: %q", pr.LogonSID)
	}
	// The premise, as the administrator (this test) reads it while the
	// processes are alive: logon #1 (the prober's launcher and program) and
	// each variant's launcher have logon SIDs, the variants' differ from
	// logon #1's, the program's is its launcher's, and all are one user.
	if r.Admin != "ok" {
		t.Errorf("the administrator's read was not answered: %q", r.Admin)
	}
	logon1 := admin["prober_launcher"]
	adminKeys := []string{"prober_launcher", "prober_program"}
	if r.Z != nil && r.Z.Create == "ok" {
		// Variant z's launcher, read by the administrator, holds the logon
		// SID of the service's LogonUser token.
		adminKeys = append(adminKeys, "launcher_z")
		if a := admin["launcher_z"]; a.LogonSID != r.Z.LogonSID {
			t.Errorf("admin read launcher_z (pid %d): logon SID %q, the service's token %q", a.PID, a.LogonSID, r.Z.LogonSID)
		}
	}
	for _, v := range p4LxVariants {
		if vr := r.Variants[v]; vr != nil && vr.Create == "ok" {
			adminKeys = append(adminKeys, "launcher_"+v)
		}
	}
	for _, k := range adminKeys {
		a, ok := admin[k]
		switch {
		case !ok:
			t.Errorf("admin read %s: not read", k)
			continue
		case a.Open != "ok":
			t.Errorf("admin read %s (pid %d): %s", k, a.PID, a.Open)
			continue
		}
		if !p4IsLogonSID(a.LogonSID) {
			t.Errorf("admin read %s (pid %d): no logon SID: %q", k, a.PID, a.LogonSID)
		}
		if !strings.HasPrefix(a.User, "S-1-5-21-") || a.User != logon1.User {
			t.Errorf("admin read %s (pid %d): user %q, logon #1's launcher's %q", k, a.PID, a.User, logon1.User)
		}
		if strings.HasPrefix(k, "launcher_") && a.LogonSID == logon1.LogonSID {
			t.Errorf("admin read %s (pid %d): its logon SID is logon #1's: %s", k, a.PID, a.LogonSID)
		}
	}
	if pp := admin["prober_program"]; p4IsLogonSID(pp.LogonSID) && pp.LogonSID != logon1.LogonSID {
		t.Errorf("admin read: the prober program's logon SID %s is not its launcher's %s", pp.LogonSID, logon1.LogonSID)
	}
	for _, v := range p4LxVariants {
		vr := r.Variants[v]
		if vr == nil || vr.Create != "ok" {
			t.Errorf("variant %s: no launch: %+v", v, vr)
			continue
		}
		if vr.SuspendCount < 1 {
			t.Errorf("variant %s: the launcher was not suspended at create (CREATE_SUSPENDED): %s", v, vr.SuspendedAtCreate)
		}
		if v == "p" {
			// Logon #1 opening the launcher as created is the window the
			// round measures; if seclogon ever creates the launcher closed
			// to it, this fails the round rather than credit the lock.
			if h := pr.Held["p-a/p"]; h.ProcessOpen != "ok" || h.ThreadOpen != "ok" {
				t.Errorf("variant p: logon #1 could not open the launcher at (a): process %q, thread %q", h.ProcessOpen, h.ThreadOpen)
			}
		}
		for _, st := range []string{"a", "b", "c", "ctl"} {
			if vr.StageAck[st] != "ok" {
				t.Errorf("variant %s: stage %s not acknowledged: %q", v, st, vr.StageAck[st])
			}
		}
		// Logon #2's own program opens the locked launcher: the denials to
		// logon #1 at (c) come from the lock, not the harness.
		ctl := vr.Program.Probes["ctl/"+v]
		if ctl.VMRWDupQuery != "ok" || ctl.MainThread != "ok" {
			t.Errorf("variant %s: logon #2's program could not open its launcher: process %q, thread %q", v, ctl.VMRWDupQuery, ctl.MainThread)
		}
	}
	if vp := r.Variants["p"]; vp != nil {
		for _, kind := range []string{"f1", "f2"} {
			name := p4LxFolder(kind, tag)
			if vp.Program.Files[name] != "ok" {
				t.Errorf("logon #2 could not create its file in %s: %q (folder %q)", kind, vp.Program.Files[name], r.Folders[name])
			}
		}
		if oc, ran := pr.Files["p-files/owner-control"]; !ran {
			t.Errorf("owner control: not run (the prober recorded no files stage)")
		} else if oc.WriteDACRead != "ok" || oc.Rewrite != "ok" {
			t.Errorf("owner control: the prober's exact-rights open and rewrite of its own SYSTEM-only file: open %q, rewrite %q", oc.WriteDACRead, oc.Rewrite)
		}
		if f := pr.Files["p-files/"+p4LxFolder("f1", tag)]; f.WriteDACRead != "ok" {
			t.Errorf("f1 control: logon #1 could not open the plain-folder file for WRITE_DAC|READ_CONTROL: %q", f.WriteDACRead)
		}
		if vp.StageAck["files"] != "ok" {
			t.Errorf("the prober did not acknowledge the files stage: %q", vp.StageAck["files"])
		}
	}
	// The third round (probe4d): variant x, and the tools' control.
	p4LxXFacts(t, r.X, pr, admin, p4LxToolsControl(t, toolPaths, keyFile, sshPort), tag)
	xLogon := ""
	if r.X != nil {
		xLogon = r.X.Launcher.LogonSID
	}
	p4LzFacts(t, r.Z, pr, xLogon)
	p4LyZImpFacts(t, r.Z)
	for _, y := range []*p4LyY{r.S2, r.S3} {
		p4LyFacts(t, y, pr, admin)
		p4LsFacts(t, y)
	}
	for _, w := range []*p4LyY{r.WA, r.WB, r.WBB, r.WBC, r.WBN, r.WBL} {
		p4LyFacts(t, w, pr, admin)
		p4LwFacts(t, w, pr)
	}
	if r.J != nil && r.Z != nil {
		r.J.ZProgUI = r.Z.Program.UI
	}
	p4LhFacts(t, r.J, pr)
	p4Fact(t, "launcher deny", "runner_rights", "SeBatchLogonRight; denied SeDenyInteractiveLogonRight and the subtest's denies",
		"service", p4LyMap(r.Deny), "tasks_registered_by_the_administrator", p4LyMap(p4LdTasks(uc, tag)),
		"s4u_through_the_task_scheduler_api", p4LdS4U(uc, tag))
	p4Fact(t, "launcher hive", "service_sees_at_start", r.HiveAtStart, "admin_load", hiveLoad, "after_load", p4LyMap(r.Hive),
		"how", "the administrator logs the runner on (interactive) and loads its profile; the service then looks for HKU\\<runner SID> and runs a process as the runner (batch, z's path) that writes HKCU")
	p4Sweep(t, "launcher", ua.SID)
	p4Sweep(t, "launcher (the runner denied console sign-in)", uc.SID)
}
