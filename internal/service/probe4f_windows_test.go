//go:build windows

package service

// AGENT-PLAN §6 A3.10c, the fifth round's second part (5b-1), on variant
// z's path (LogonUser, batch, and CreateProcessAsUser by the service):
// variant y, the design's lists, without (y) and with (yb) the
// administrators' entry (A;;0x8;;;BA).
//
//   - Item 21: the launcher token's default list has no logon SID:
//     SYSTEM all, the service 0x101001, OWNER RIGHTS 0x100000 (and BA 0x8
//     for yb). Does the launcher (a Go binary) run, and can its program
//     (the same logon SID) open any of its threads?
//   - Item 11: the launcher's process list has no logon SID either; the
//     program and logon #1 try every process right on it, while it runs
//     and after it exits.
//   - Item 12: the launcher starts the program suspended with its process
//     and first-thread lists in lpProcessAttributes/lpThreadAttributes;
//     the service resumes the program's first thread (previous count 1).
//   - Item 13: the order create, job, with the lock carried by the create.
//   - Items 14 and 22: the program token's default list: the logon SID,
//     SYSTEM, the service 0x101001, OWNER RIGHTS 0x100000 (and BA 0x8 for
//     yb). Logon #1 tries THREAD_RESUME on every thread and query-limited.
//   - Item 17: the program calls NtImpersonateThread on its launcher's
//     threads (and z's program on z's launcher, today's lists) and reads
//     the token it gets.
//   - Item 18: the administrator's read of y's and yb's tokens.
//   - Item 19: a secret the service writes to an anonymous pipe after the
//     create and the SID check; the read end is duplicated into the
//     launcher, which puts it in the program's environment and wipes its
//     copy. Logon #1 tries to open the service's anonymous pipes by name.
//     Only a hash of the value is ever recorded.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// p4LySecretVar is the environment variable the secret reaches the
// program in.
const p4LySecretVar = "VETTID_PROBE_RUN_SECRET"

// p4LySecretHash is the first 16 hex digits of the value's SHA-256: what
// is recorded instead of the value.
func p4LySecretHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

// The lists of variant y (ba: with BA 0x8).
func p4LyLauncherDefault(svc string, ba bool) string {
	s := "D:(A;;GA;;;SY)(A;;0x101001;;;" + svc + ")"
	if ba {
		s += "(A;;0x8;;;BA)"
	}
	return s + "(A;;0x100000;;;OW)"
}

func p4LyLauncherProc(svc string) string {
	return "D:P(A;;0x1fffff;;;SY)(A;;0x121001;;;" + svc + ")(A;;0x100000;;;OW)"
}

func p4LyLauncherThread(svc string) string {
	return "D:P(A;;0x1fffff;;;SY)(A;;0x120801;;;" + svc + ")(A;;0x100800;;;OW)"
}

func p4LyProgDefault(logon, svc string, ba bool) string {
	s := "D:(A;;GA;;;" + logon + ")(A;;GA;;;SY)(A;;0x101001;;;" + svc + ")"
	if ba {
		s += "(A;;0x8;;;BA)"
	}
	return s + "(A;;0x100000;;;OW)"
}

// p4LyTokenObject is a token object's own list: SYSTEM and the logon SID
// all (the process reads its own token through it), and BA TOKEN_QUERY
// for yb.
func p4LyTokenObject(logon string, ba bool) string {
	s := "D:(A;;GA;;;SY)(A;;GA;;;" + logon + ")"
	if ba {
		s += "(A;;0x8;;;BA)"
	}
	return s
}

// p4LySetObjectDACL sets h's list (a kernel object) to the SDDL's.
func p4LySetObjectDACL(h windows.Handle, sddl string) string {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err.Error()
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err.Error()
	}
	return errString(windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
}

// ===========================================================================
// The launcher.
// ===========================================================================

// p4LyLauncher is variant y's launcher record.
type p4LyLauncher struct {
	Phase         string            `json:"phase"`
	ProgOwner     string            `json:"program_default_owner,omitempty"` // wbc: TokenOwner set to the logon SID
	PID           uint32            `json:"pid"`
	User          string            `json:"user"`
	LogonSID      string            `json:"logon_sid"`
	MainNS        int64             `json:"main_ns"`
	AtMain        map[string]string `json:"threads_at_main"`
	SecretAtMain  bool              `json:"secret_in_env_at_main"`
	SecretInArgs  bool              `json:"secret_in_args"`
	MoreThreads   int               `json:"threads_after_more"`
	TIDs          []uint32          `json:"tids"`
	OwnToken      string            `json:"own_token_open"`
	Creates       map[string]string `json:"creates,omitempty"`      // probe4g
	TokenSD       string            `json:"own_token_object_sd"`    // read in-process (READ_CONTROL)
	DefaultRead   string            `json:"own_token_default_dacl"` // the default list it runs with
	Pipe          string            `json:"pipe_read"`
	SecretLen     int               `json:"secret_len"`
	SecretWiped   string            `json:"secret_wiped"`
	Restricted    string            `json:"restricted_token"`
	ProgDefault   string            `json:"program_default_dacl"`
	ProgTokenList string            `json:"program_token_object_dacl"`
	ProgStart     string            `json:"program_start"`
	ProgPID       uint32            `json:"program_pid,omitempty"`
	ProgTID       uint32            `json:"program_tid,omitempty"`
	ProgSD        string            `json:"program_process_sd,omitempty"`
	ProgThreadSD  string            `json:"program_thread_sd,omitempty"`
	Done          bool              `json:"done"`
}

// p4LyLauncherCmd is the service's command to the launcher: the pipe's
// read end (a handle value in the launcher), then the exit.
type p4LyLauncherCmd struct {
	Seq  int     `json:"seq"`
	Pipe uintptr `json:"pipe,omitempty"`
	Exit bool    `json:"exit,omitempty"`
}

func p4LyLauncherCmdPath(dir, label string) string {
	return filepath.Join(dir, "launcherx-ycmd-"+label+".txt")
}

// runP4LyLauncher is variant y's launcher (phase y or yb). It does
// nothing to its own lists: the service's default and creation lists
// stand.
func runP4LyLauncher() int {
	runtime.LockOSThread()
	ba := *p4Phase == "yb"
	w := p4LwIsW(*p4Phase)
	pid := windows.GetCurrentProcessId()
	rec := p4LyLauncher{Phase: "main", PID: pid, MainNS: p4PreciseNow().UnixNano()}
	rec.AtMain = p4LxThreadSDs(pid)
	_, rec.SecretAtMain = os.LookupEnv(p4LySecretVar)
	rec.SecretInArgs = strings.Contains(strings.Join(os.Args, " "), p4LySecretVar)
	self := windows.GetCurrentProcessToken() // the pseudo-handle
	rec.User, rec.LogonSID = readTokenFacts(self).User, logonSIDOf(self)
	rec.DefaultRead = p4LzDefaultOf(self)
	var rc windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.READ_CONTROL, &rc); err != nil {
		rec.TokenSD = "OpenProcessToken(READ_CONTROL): " + err.Error()
	} else {
		rec.TokenSD = sdOf(windows.Handle(rc))
		rc.Close()
	}
	for i := 0; i < 4; i++ {
		ready := make(chan struct{})
		go func() {
			runtime.LockOSThread()
			close(ready)
			select {}
		}()
		<-ready
	}
	rec.TIDs = p4ThreadsOf(pid)
	rec.MoreThreads = len(rec.TIDs)
	if w {
		// The same explicit-list creates as the program's, under this
		// unrestricted token, in the run folder (USERPROFILE).
		rec.Creates = p4LwCreates(os.Getenv("USERPROFILE"), "launcher", nil, "D:P(A;;FR;;;"+rec.LogonSID+")")
	}
	_ = writeJSON(*p4Out, rec)

	cmdPath := p4LyLauncherCmdPath(filepath.Dir(*p4Exe), *p4Label)
	var c p4LyLauncherCmd
	got := false
	for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if bb, err := os.ReadFile(cmdPath); err == nil && json.Unmarshal(bb, &c) == nil && c.Seq >= 1 {
			got = true
			break
		}
	}
	if !got || c.Pipe == 0 {
		rec.Pipe = "no command"
		rec.Done = true
		_ = writeJSON(*p4Out, rec)
		return 0
	}
	var secret []byte
	h := windows.Handle(c.Pipe)
	buf := make([]byte, 256)
	for {
		var n uint32
		err := windows.ReadFile(h, buf, &n, nil)
		secret = append(secret, buf[:n]...)
		if err != nil || n == 0 {
			if err != nil && err != windows.ERROR_BROKEN_PIPE {
				rec.Pipe = "ReadFile: " + err.Error()
			}
			break
		}
	}
	clear(buf)
	windows.CloseHandle(h)
	if rec.Pipe == "" {
		rec.Pipe = "ok"
	}
	rec.SecretLen = len(secret)

	// The program's token: restricted, with the design's default list and
	// token object list.
	var own windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_ADJUST_DEFAULT, &own); err != nil {
		rec.OwnToken = err.Error()
	} else {
		rec.OwnToken = "ok"
		var restricted windows.Token
		if w {
			restricted, err = p4LwRestricted(own, *p4Phase, rec.LogonSID)
		} else {
			restricted, err = restrictToken(own, "interactive")
		}
		own.Close()
		if err != nil {
			rec.Restricted = err.Error()
		} else {
			rec.Restricted = "ok"
			rec.ProgDefault = p4LzSetDefault(restricted, p4LyProgDefault(rec.LogonSID, *p4SvcSID, ba))
			rec.ProgTokenList = p4LySetObjectDACL(windows.Handle(restricted), p4LyTokenObject(rec.LogonSID, ba))
			if *p4Phase == "wbc" {
				rec.ProgOwner = p4LySetOwner(restricted, rec.LogonSID)
			}
			rec.ProgStart, rec.ProgPID, rec.ProgTID, rec.ProgSD, rec.ProgThreadSD = p4LyStartProgram(restricted, rec.LogonSID, secret)
			restricted.Close()
		}
	}
	clear(secret)
	rec.SecretWiped = "the read buffer, the value's bytes and the UTF-16 environment block cleared; no string copy made"
	rec.Phase = "prog_held"
	_ = writeJSON(*p4Out, rec)

	// Until the service says to exit.
	for end := time.Now().Add(10 * time.Minute); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if bb, err := os.ReadFile(cmdPath); err == nil && json.Unmarshal(bb, &c) == nil && c.Exit {
			break
		}
	}
	rec.Phase, rec.Done = "exiting", true
	_ = writeJSON(*p4Out, rec)
	return 0
}

// p4LyStartProgram starts the program held, as tok, with the secret in
// its environment and the design's process and first-thread lists, and
// wipes the environment block. It returns the start's result, the pid
// and tid, and the two lists read back.
func p4LyStartProgram(tok windows.Token, logon string, secret []byte) (string, uint32, uint32, string, string) {
	psa, err := p4LzSA(p4LzProcSDDL(logon, *p4SvcSID))
	if err != nil {
		return "process list: " + err.Error(), 0, 0, "", ""
	}
	tsa, err := p4LzSA(p4LzThreadSDDL(logon, *p4SvcSID))
	if err != nil {
		return "thread list: " + err.Error(), 0, 0, "", ""
	}
	var env []uint16
	for _, v := range os.Environ() {
		if strings.HasPrefix(strings.ToUpper(v), strings.ToUpper(p4LySecretVar)+"=") {
			continue
		}
		u, _ := windows.UTF16FromString(v)
		env = append(env, u...)
	}
	u, _ := windows.UTF16FromString(p4LySecretVar + "=")
	env = append(env, u[:len(u)-1]...)
	for _, b := range secret { // hex digits: one UTF-16 unit each
		env = append(env, uint16(b))
	}
	env = append(env, 0, 0)
	defer clear(env)
	out := filepath.Join(filepath.Dir(*p4Out), "launcherx-prog-"+*p4Label+".json")
	if p4LwIsW(*p4Label) {
		out = filepath.Join(os.Getenv("USERPROFILE"), "launcherx-prog-"+*p4Label+".json") // the run folder
	}
	cl, _ := windows.UTF16PtrFromString(fmt.Sprintf(`"%s" -test.run=^TestProbe4ChildHelper$ -p4-mode=launcherx-prog -p4-out="%s" -p4-exe="%s" -p4-label=%s`,
		*p4Exe, out, *p4Exe, *p4Label))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(*p4Exe))
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, nil, cl, psa, tsa, false,
		windows.CREATE_SUSPENDED|windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT, &env[0], dir, si, &pi); err != nil {
		return "CreateProcessAsUser: " + err.Error(), 0, 0, "", ""
	}
	psd, tsd := sdOf(pi.Process), sdOf(pi.Thread)
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return "ok, held suspended", pi.ProcessId, pi.ThreadId, psd, tsd
}

// ===========================================================================
// The program's and the prober's parts.
// ===========================================================================

// p4LyProgCmd asks the program to try its launcher: every process right,
// every thread right on each thread, and an impersonation of each thread.
type p4LyProgCmd struct {
	When        string   `json:"when"`
	LauncherPID uint32   `json:"launcher_pid"`
	TIDs        []uint32 `json:"tids"`
	// Absent: also try the TIDs no process owns now (item 29: the
	// launcher has exited); a TID another process owns is never tried.
	Absent bool `json:"absent,omitempty"`
	// LauncherCreated is the launcher's creation time (Unix ns): a
	// process found by its pid is the launcher only if it matches (a pid
	// is free to be reused once the launcher is gone).
	LauncherCreated int64 `json:"launcher_created,omitempty"`
}

// p4LyProgRec is what the program found.
type p4LyProgRec struct {
	ProcessOpens map[string]string `json:"process_opens"` // right: result
	ThreadOpens  map[string]int    `json:"thread_opens"`  // right: threads opened
	ThreadErrors map[string]int    `json:"thread_errors"` // "right: error": threads
	Threads      int               `json:"threads"`       // the launcher's, tried
	NotOwned     int               `json:"not_owned"`     // TIDs given that no longer belong to the launcher, skipped
	AbsentTried  int               `json:"absent_tried"`  // TIDs no process owns, tried (Absent)
	Identity     string            `json:"identity"`      // the process at the pid, before and after the tries
	Unverified   map[string]int    `json:"unverified"`    // "right": threads opened whose process could not be checked
	OtherProcess int               `json:"other_process"` // TIDs found to belong to another process, not counted
	Token        string            `json:"token"`         // the launcher's token, opened through its pid
	Imp          []string          `json:"impersonations"`
	SecretHash   string            `json:"secret_hash,omitempty"`
	SecretSet    bool              `json:"secret_set"`
}

var p4LyProcessRights = []struct {
	name string
	mask uint32
}{{"terminate", 0x1}, {"create_thread", 0x2}, {"vm_operation", 0x8}, {"vm_read", 0x10}, {"vm_write", 0x20},
	{"dup_handle", 0x40}, {"set_information", 0x200}, {"query_information", 0x400}, {"suspend_resume", 0x800},
	{"query_limited", 0x1000}, {"read_control", 0x20000}, {"write_dac", 0x40000}, {"write_owner", 0x80000}, {"synchronize", 0x100000}}

var p4LyThreadRights = []struct {
	name string
	mask uint32
}{{"suspend_resume", 0x2}, {"get_context", 0x8}, {"set_context", 0x10}, {"impersonate", 0x100},
	{"direct_impersonation", 0x200}, {"query_limited", 0x800}, {"resume", 0x1000}, {"read_control", 0x20000},
	{"write_dac", 0x40000}, {"synchronize", 0x100000}}

var procNtImpersonateThread = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtImpersonateThread")

// p4LyImpersonate opens tid for THREAD_DIRECT_IMPERSONATION and has this
// thread impersonate it (NtImpersonateThread), reads the token it then
// has, and reverts.
func p4LyImpersonate(tid uint32) string {
	th, err := windows.OpenThread(0x200, false, tid)
	if err != nil {
		return fmt.Sprintf("%d: open: %v", tid, err)
	}
	defer windows.CloseHandle(th)
	sqos := struct {
		Length              uint32
		ImpersonationLevel  uint32
		ContextTrackingMode uint8
		EffectiveOnly       uint8
		_                   [2]byte
	}{Length: 12, ImpersonationLevel: uint32(windows.SecurityImpersonation)}
	if st, _, _ := procNtImpersonateThread.Call(uintptr(windows.CurrentThread()), uintptr(th), uintptr(unsafe.Pointer(&sqos))); st != 0 {
		return fmt.Sprintf("%d: opened; NtImpersonateThread: NTSTATUS %#x", tid, uint32(st))
	}
	defer func() {
		if err := windows.RevertToSelf(); err != nil {
			panic("RevertToSelf: " + err.Error())
		}
	}()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); err != nil {
		return fmt.Sprintf("%d: impersonated; OpenThreadToken: %v", tid, err)
	}
	defer tok.Close()
	restricted, rerr := tok.IsRestricted()
	level := "unread"
	var lvl, n uint32
	if err := windows.GetTokenInformation(tok, windows.TokenImpersonationLevel, (*byte)(unsafe.Pointer(&lvl)), 4, &n); err != nil {
		level = "GetTokenInformation: " + err.Error()
	} else {
		level = map[uint32]string{0: "anonymous", 1: "identification", 2: "impersonation", 3: "delegation"}[lvl]
	}
	return fmt.Sprintf("%d: impersonated at level %s as %s, logon %s, groups %s, restricted %v (%v)", tid, level, readTokenFacts(tok).User, logonSIDOf(tok), p4LzLogonGroups(tok), restricted, rerr)
}

// p4LyProgTry is the program's part of a p4LyProgCmd.
func p4LyProgTry(c p4LyProgCmd) p4LyProgRec {
	r := p4LyProgRec{ProcessOpens: map[string]string{}, ThreadOpens: map[string]int{}, ThreadErrors: map[string]int{}, Unverified: map[string]int{}}
	before := p4LyIdentity(c.LauncherPID, c.LauncherCreated)
	for _, pr := range p4LyProcessRights {
		r.ProcessOpens[pr.name] = p4OpenAs(pr.mask, c.LauncherPID)
	}
	r.Identity = "before: " + before + "; after: " + p4LyIdentity(c.LauncherPID, c.LauncherCreated)
	// The TIDs given and the launcher's threads now; each is tried only
	// while a snapshot says it is the launcher's (a TID of an exited
	// process may belong to another by now).
	owners := p4LyThreadOwners()
	seen := map[uint32]bool{}
	tids := append(append([]uint32{}, c.TIDs...), p4ThreadsOf(c.LauncherPID)...)
	for _, tid := range tids {
		if seen[tid] {
			continue
		}
		seen[tid] = true
		switch o := owners[tid]; {
		case o == c.LauncherPID:
		case o == 0 && c.Absent:
			r.AbsentTried++
		default:
			r.NotOwned++
			continue
		}
		// Whose thread it is now: a thread of another process is not
		// counted; one that can't be checked is counted apart.
		verified := false
		if vh, err := windows.OpenThread(windows.THREAD_QUERY_LIMITED_INFORMATION, false, tid); err == nil {
			pid, _, _ := procGetProcessIdOfThread.Call(uintptr(vh))
			windows.CloseHandle(vh)
			if uint32(pid) != c.LauncherPID {
				r.OtherProcess++
				continue
			}
			verified = true
		}
		r.Threads++
		for _, tr := range p4LyThreadRights {
			switch res := p4OpenThreadAs(tr.mask, tid); {
			case res == "ok" && verified:
				r.ThreadOpens[tr.name]++
			case res == "ok":
				r.Unverified[tr.name]++
			default:
				r.ThreadErrors[tr.name+": "+res]++
			}
		}
		imp := p4LyImpersonate(tid)
		if !verified {
			imp += " (its process not checked)"
		}
		r.Imp = append(r.Imp, imp)
	}
	r.Token = p4LyTokenTry(c.LauncherPID)
	if v, ok := os.LookupEnv(p4LySecretVar); ok {
		r.SecretSet = true
		b := []byte(v)
		r.SecretHash = p4LySecretHash(b)
		clear(b)
	}
	return r
}

// p4LyIdentity says what is at pid now: gone (no such process), the
// launcher (its creation time matches created), another process, or not
// readable.
func p4LyIdentity(pid uint32, created int64) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		if err == windows.ERROR_INVALID_PARAMETER {
			return "gone (no process with that pid)"
		}
		return "not opened: " + err.Error()
	}
	defer windows.CloseHandle(h)
	var ct, et, kt, ut windows.Filetime
	if err := windows.GetProcessTimes(h, &ct, &et, &kt, &ut); err != nil {
		return "opened; times: " + err.Error()
	}
	if created != 0 && ct.Nanoseconds() != created {
		return "another process (its creation time differs)"
	}
	return "the launcher (creation time matches)"
}

// p4LyThreadOwners maps every thread to its process (one snapshot).
func p4LyThreadOwners() map[uint32]uint32 {
	out := map[uint32]uint32{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(snap)
	var e windows.ThreadEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Thread32First(snap, &e); err == nil; err = windows.Thread32Next(snap, &e) {
		out[e.ThreadID] = e.OwnerProcessID
	}
	return out
}

// p4LyCountPipes counts the anonymous pipes named for pid (nothing is
// opened).
func p4LyCountPipes(pid uint32) (int, error) {
	prefix := strings.ToLower(fmt.Sprintf("win32pipes.%08x.", pid))
	pat, _ := windows.UTF16PtrFromString(`\\.\pipe\*`)
	var fd windows.Win32finddata
	h, err := windows.FindFirstFile(pat, &fd)
	if err != nil {
		return 0, err
	}
	defer windows.FindClose(h)
	n := 0
	for {
		if strings.HasPrefix(strings.ToLower(windows.UTF16ToString(fd.FileName[:])), prefix) {
			n++
		}
		if windows.FindNextFile(h, &fd) != nil {
			return n, nil
		}
	}
}

// p4LyPipeTry is the prober's attempt on the service's anonymous pipes:
// they are named \Device\NamedPipe\Win32Pipes.<pid>.<n>, and logon #1
// tries to open each of the service's for reading. Nothing is read.
func p4LyPipeTry(svcPID uint32) string {
	prefix := strings.ToLower(fmt.Sprintf("win32pipes.%08x.", svcPID))
	pat, _ := windows.UTF16PtrFromString(`\\.\pipe\*`)
	var fd windows.Win32finddata
	h, err := windows.FindFirstFile(pat, &fd)
	if err != nil {
		return "list: " + err.Error()
	}
	defer windows.FindClose(h)
	found, opened := 0, 0
	errs := map[string]int{}
	for {
		name := windows.UTF16ToString(fd.FileName[:])
		if strings.HasPrefix(strings.ToLower(name), prefix) {
			found++
			p, _ := windows.UTF16PtrFromString(`\\.\pipe\` + name)
			ph, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
			if err == nil {
				opened++
				windows.CloseHandle(ph)
			} else {
				errs[err.Error()]++
			}
		}
		if windows.FindNextFile(h, &fd) != nil {
			break
		}
	}
	return fmt.Sprintf("service pipes found %d, opened %d, errors %v", found, opened, errs)
}

// ===========================================================================
// The service's side.
// ===========================================================================

// p4LyY is variant y's record (the service's side).
type p4LyY struct {
	Label           string            `json:"label"`
	BA              bool              `json:"ba"`
	LogonSID        string            `json:"logon_sid"`
	TokenObject     string            `json:"token_object_dacl_set"`
	DefaultSet      string            `json:"default_dacl_set"`
	DefaultRead     string            `json:"default_dacl_read"`
	ProcSDRead      string            `json:"process_sd_read"`
	ThreadSDRead    string            `json:"thread_sd_read"`
	Create          string            `json:"create"`
	CreateNS        int64             `json:"create_ns"`
	Job             string            `json:"job"`
	JobNS           int64             `json:"job_ns"`
	SuspendCount    int               `json:"suspend_count_at_create"`
	LauncherPID     uint32            `json:"launcher_pid"`
	ResumeNS        int64             `json:"resume_ns"`
	RaceReady       string            `json:"race_ready"`
	Launcher        p4LyLauncher      `json:"launcher"`
	SecretHash      string            `json:"secret_hash"`
	SecretNS        int64             `json:"secret_written_ns"`
	SecretSteps     string            `json:"secret_steps"`
	ProgResume      string            `json:"program_resume_by_service"`
	PipeNamed       string            `json:"service_pipe_named"`            // whether the service's own pipe shows by name
	Output          string            `json:"launcher_output"`               // its standard output and error (round 5d)
	Gone            string            `json:"launcher_gone_check,omitempty"` // item 29; round 5e: by pid and creation time
	GoneAfterHook   string            `json:"launcher_gone_after_hook,omitempty"`
	Hook            string            `json:"hook,omitempty"`    // s3: the handle kept open
	Refused         string            `json:"refused,omitempty"` // the run failed closed
	ObjCounts       string            `json:"object_counts,omitempty"`
	SweepBefore     string            `json:"sweep_before_close,omitempty"`
	SweepAfter      string            `json:"sweep_after_close,omitempty"`
	ProgExit        string            `json:"program_exit,omitempty"` // round 5e: a program with no record
	LauncherCreated int64             `json:"launcher_created,omitempty"`
	HandlesClosed   string            `json:"handles_closed,omitempty"` // item 29
	Work            map[string]string `json:"work,omitempty"`           // probe4g
	LauncherExit    string            `json:"launcher_exit_wait"`
	Program         p4LxProg          `json:"program"`
	StageAck        map[string]string `json:"stage_ack"`
}

// runP4LyVariantY runs variant y (ba false) or yb (ba true).
func runP4LyVariantY(e p4LxSvcEnv, label string, ba bool) *p4LyY {
	y := &p4LyY{Label: label, BA: ba, StageAck: map[string]string{}, SuspendCount: -1}
	tok, err := p4LzLogon(e.ua, p4LzBatch)
	if err != nil {
		y.Create = "LogonUser(batch): " + err.Error()
		return y
	}
	defer tok.Close()
	y.LogonSID = logonSIDOf(tok)
	if !p4IsLogonSID(y.LogonSID) {
		y.Create = "no logon SID"
		return y
	}
	y.TokenObject = p4LySetObjectDACL(windows.Handle(tok), p4LyTokenObject(y.LogonSID, ba))
	defList, procList, threadList := p4LyListsFor(label, y.LogonSID, e.svcSID, ba)
	y.DefaultSet = p4LzSetDefault(tok, defList)
	y.DefaultRead = p4LzDefaultOf(tok)
	psa, err := p4LzSA(procList)
	if err != nil {
		y.Create = err.Error()
		return y
	}
	tsa, err := p4LzSA(threadList)
	if err != nil {
		y.Create = err.Error()
		return y
	}
	runDir := filepath.Join(e.cmdDir, p4LxFolder(label+"run", e.c.Tag))
	if p4LxMakeDir(runDir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+e.svcSID+")(A;OICI;0x1301bf;;;"+y.LogonSID+")(A;OICIIO;0x120000;;;OW)") == "ok" {
		e.folder(runDir)
	}
	envBlock := p4LzEnvBlock(runDir)
	cl, _ := windows.UTF16PtrFromString(`"` + e.c.Exe + `" ` + e.args(label, label))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(e.c.Exe))
	dsk, _ := windows.UTF16PtrFromString(e.desk)
	// Its standard output and error come here (a handle list), to read
	// why it stops if it does.
	al, wi, out, cerr := p4LyCapture()
	if cerr != nil {
		y.Create = "capture: " + cerr.Error()
		return y
	}
	defer al.Delete()
	si := &windows.StartupInfoEx{ProcThreadAttributeList: al.List()}
	si.Cb = uint32(unsafe.Sizeof(*si))
	si.Desktop = dsk
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdOutput, si.StdErr = wi, wi
	var pi windows.ProcessInformation
	err = windows.CreateProcessAsUser(tok, nil, cl, psa, tsa, true,
		windows.CREATE_SUSPENDED|windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT|windows.EXTENDED_STARTUPINFO_PRESENT, &envBlock[0], dir, &si.StartupInfo, &pi)
	windows.CloseHandle(wi)
	if err != nil {
		y.Create = "CreateProcessAsUser: " + err.Error()
		return y
	}
	defer func() { y.Output = out.get() }()
	y.CreateNS = p4PreciseNow().UnixNano()
	y.Create = "ok"
	y.LauncherPID = pi.ProcessId
	job, err := killOnCloseJob()
	if err == nil {
		err = windows.AssignProcessToJobObject(job, pi.Process)
	}
	y.Job, y.JobNS = errString(err), p4PreciseNow().UnixNano()
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		windows.CloseHandle(pi.Thread)
		if job != 0 {
			windows.CloseHandle(job)
		}
		return y
	}
	if label == "s2" || label == "s3" {
		// Its handles are closed here before the program's resume; the
		// job (which will hold the program too) stays with the service.
		e.keep(windows.ProcessInformation{}, job)
	} else {
		e.keep(pi, job)
	}
	y.ProcSDRead, y.ThreadSDRead = sdOf(pi.Process), sdOf(pi.Thread)
	if prev, _, _ := procSuspendThread.Call(uintptr(pi.Thread)); uint32(prev) != 0xffffffff {
		_, _ = windows.ResumeThread(pi.Thread)
		y.SuspendCount = int(uint32(prev))
	}
	target := p4Target{Label: label, PID: pi.ProcessId, TID: pi.ThreadId}

	raceWait, ready := p4LxStartRace(e, label+"-race", pi.ProcessId)
	y.RaceReady = ready
	y.ResumeNS = p4PreciseNow().UnixNano()
	_, _ = windows.ResumeThread(pi.Thread)
	launcherOut := filepath.Join(e.ua.OutDir, "launcherx-launcher-"+label+".json")
	y.Launcher, _ = p4LxWait(launcherOut, 45*time.Second, func(l p4LyLauncher) bool { return l.Phase != "" })
	y.StageAck["race"] = raceWait()

	// Item 19: the secret, after the create (which carried the lock) and
	// the launcher's logon SID checked against the token's.
	y.SecretSteps = p4LyGiveSecret(e, y, pi.Process)

	y.Launcher, _ = p4LxWait(launcherOut, 45*time.Second, func(l p4LyLauncher) bool { return l.Phase == "prog_held" || l.Done })
	targets := []p4Target{target}
	if y.Launcher.ProgPID != 0 {
		targets = append(targets, p4Target{Label: label + "-prog", PID: y.Launcher.ProgPID, TID: y.Launcher.ProgTID})
	}
	y.StageAck["held"] = e.stage(p4LxCmd{Stage: label + "-held", Targets: targets, Extra: true, ResumeLabel: label + "-prog"})
	if p4LyIsS(label) {
		// Item 29: the launcher exits before the program runs.
		_ = writeJSON(p4LyLauncherCmdPath(e.cmdDir, label), p4LyLauncherCmd{Seq: 2, Exit: true})
		e.folder(p4LyLauncherCmdPath(e.cmdDir, label))
		y.Launcher, _ = p4LxWait(launcherOut, 45*time.Second, func(l p4LyLauncher) bool { return l.Done })
		if ev, err := windows.WaitForSingleObject(pi.Process, 10000); err != nil || ev != windows.WAIT_OBJECT_0 {
			y.LauncherExit = fmt.Sprintf("not exited (wait %#x, %v)", ev, err)
		} else {
			y.LauncherExit = "exited, code " + p4LyExitCode(pi.Process)
		}
		var ct, et, kt, ut windows.Filetime
		if windows.GetProcessTimes(pi.Process, &ct, &et, &kt, &ut) == nil {
			y.LauncherCreated = ct.Nanoseconds()
		}
		// Round 5e: who holds the launcher's objects while the service
		// still does, and their counts.
		y.ObjCounts = "process " + p4ObjCounts(pi.Process) + "; first thread " + p4ObjCounts(pi.Thread)
		before := p4LySweep(e, label+"-before", []windows.Handle{pi.Process, pi.Thread}, nil, nil)
		y.SweepBefore = p4LySweepText(before)
		var hook windows.Handle
		if label == "s3" {
			// The test hook: a handle the service forgets to close.
			y.Hook = "duplicate " + errString(windows.DuplicateHandle(windows.CurrentProcess(), pi.Process, windows.CurrentProcess(), &hook,
				windows.SYNCHRONIZE, false, 0)) + " (SYNCHRONIZE)"
		}
		y.HandlesClosed = "process " + errString(windows.CloseHandle(pi.Process)) + ", thread " + errString(windows.CloseHandle(pi.Thread))
		y.SweepAfter = p4LySweepText(p4LySweep(e, label+"-after", nil, before.Objects, before.Types))
		gone := false
		if y.LauncherCreated == 0 {
			y.Gone = "no creation time read: not shown gone"
		} else {
			gone, y.Gone = p4LyGoneByTime(pi.ProcessId, y.LauncherCreated)
		}
		if !gone {
			// Fails closed: the program stays held, and the job ends it.
			y.Refused = "the program is not resumed: the launcher is not shown gone"
		}
		if hook != 0 {
			windows.CloseHandle(hook)
			_, y.GoneAfterHook = p4LyGoneByTime(pi.ProcessId, y.LauncherCreated)
		}
		if y.Refused != "" || !strings.HasPrefix(y.LauncherExit, "exited") {
			return y
		}
	}
	// Round 5e, item 2: a handle to the program, to read its exit code if
	// it does not run.
	var progH windows.Handle
	if y.Launcher.ProgPID != 0 {
		if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, y.Launcher.ProgPID); err != nil {
			y.ProgExit = "open: " + err.Error()
		} else {
			progH = h
			defer windows.CloseHandle(progH)
		}
	}
	// Item 12: the service resumes the program's first thread.
	if y.Launcher.ProgTID != 0 {
		if th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, y.Launcher.ProgTID); err != nil {
			y.ProgResume = "open: " + err.Error()
		} else {
			prev, err := windows.ResumeThread(th)
			windows.CloseHandle(th)
			if err != nil {
				y.ProgResume = "ResumeThread: " + err.Error()
			} else {
				y.ProgResume = fmt.Sprintf("ok (previous count %d)", prev)
			}
		}
	}
	progOut := filepath.Join(e.ua.OutDir, "launcherx-prog-"+label+".json")
	writeCmd := e.writeCmd
	if p4LwIsW(label) {
		progOut = filepath.Join(runDir, "launcherx-prog-"+label+".json")
		writeCmd = func(l string, c p4LxCmd) { p4LwWriteCmd(runDir, l, c) }
	}
	// A program that did not start is not waited for.
	started := strings.HasPrefix(y.Launcher.ProgStart, "ok")
	progWait := func(d time.Duration, ok func(p p4LxProg) bool) {
		if started {
			y.Program, _ = p4LxWait(progOut, d, ok)
		}
	}
	progWait(30*time.Second, func(p p4LxProg) bool { return p.LogonSID != "" })
	started = started && y.Program.LogonSID != "" // created, but it may not run
	if !started && progH != 0 {
		if ev, err := windows.WaitForSingleObject(progH, 10000); err != nil || ev != windows.WAIT_OBJECT_0 {
			y.ProgExit = fmt.Sprintf("no record, and not exited 10 s later (wait %#x, %v)", ev, err)
		} else {
			y.ProgExit = "exited, code " + p4LyExitCode(progH)
		}
	}
	if !started && len(targets) > 1 {
		// Its pid may belong to another process by now: not a target.
		targets = targets[:1]
	}
	tids := y.Launcher.TIDs
	if p4LyIsS(label) {
		// Only s2 comes here (s3 refuses above): the launcher exited and
		// was shown gone.
		_, again := p4LyGoneByTime(pi.ProcessId, y.LauncherCreated)
		y.Gone += "; just before the program's tries: " + again
		writeCmd(label, p4LxCmd{Seq: 1, Stage: "after-exit", Y: &p4LyProgCmd{When: "after-exit", LauncherPID: pi.ProcessId, TIDs: tids, Absent: true,
			LauncherCreated: y.LauncherCreated}})
		progWait(2*time.Minute, func(p p4LxProg) bool { return p.Ack >= 1 })
		return y
	}
	writeCmd(label, p4LxCmd{Seq: 1, Stage: "alive", Y: &p4LyProgCmd{When: "alive", LauncherPID: pi.ProcessId, TIDs: tids}})
	progWait(2*time.Minute, func(p p4LxProg) bool { return p.Ack >= 1 })
	y.StageAck["c-alive"] = e.stage(p4LxCmd{Stage: label + "-alive", Targets: targets, Extra: true})

	// The launcher exits; the program and logon #1 try again.
	_ = writeJSON(p4LyLauncherCmdPath(e.cmdDir, label), p4LyLauncherCmd{Seq: 2, Exit: true})
	e.folder(p4LyLauncherCmdPath(e.cmdDir, label))
	y.Launcher, _ = p4LxWait(launcherOut, 45*time.Second, func(l p4LyLauncher) bool { return l.Done })
	if ev, err := windows.WaitForSingleObject(pi.Process, 10000); err != nil {
		y.LauncherExit = "wait: " + err.Error()
	} else if ev == windows.WAIT_OBJECT_0 {
		y.LauncherExit = "exited, code " + p4LyExitCode(pi.Process)
	} else {
		y.LauncherExit = fmt.Sprintf("still running (wait %#x)", ev)
	}
	writeCmd(label, p4LxCmd{Seq: 2, Stage: "exited", Y: &p4LyProgCmd{When: "exited", LauncherPID: pi.ProcessId, TIDs: tids}})
	progWait(2*time.Minute, func(p p4LxProg) bool { return p.Ack >= 2 })
	y.StageAck["c-exited"] = e.stage(p4LxCmd{Stage: label + "-exited", Targets: targets, Extra: true})
	if p4LwIsW(label) && started && y.Program.LogonSID != "" {
		y.Work = p4LwWork(e, y, runDir, progOut, tok)
	}
	return y
}

// p4LyGiveSecret makes a secret, checks the launcher's logon SID against
// the token's, writes the secret to an anonymous pipe whose read end it
// duplicates into the launcher, lets logon #1 try the service's pipes,
// and then tells the launcher the handle. Only its hash is kept.
func p4LyGiveSecret(e p4LxSvcEnv, y *p4LyY, launcher windows.Handle) string {
	var steps []string
	// Without the secret the launcher is still told, so that it stops
	// waiting.
	fail := func(why string) string {
		_ = writeJSON(p4LyLauncherCmdPath(e.cmdDir, y.Label), p4LyLauncherCmd{Seq: 1})
		e.folder(p4LyLauncherCmdPath(e.cmdDir, y.Label))
		return strings.Join(append(steps, why), "; ")
	}
	if y.Launcher.LogonSID != y.LogonSID {
		return fail(fmt.Sprintf("not given: the launcher's logon SID %q is not the token's %q", y.Launcher.LogonSID, y.LogonSID))
	}
	steps = append(steps, "SID matched")
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return fail("rand: " + err.Error())
	}
	val := make([]byte, hex.EncodedLen(len(secret)))
	hex.Encode(val, secret)
	clear(secret)
	defer clear(val)
	y.SecretHash = p4LySecretHash(val)
	before, _ := p4LyCountPipes(windows.GetCurrentProcessId())
	var r, w windows.Handle
	if err := windows.CreatePipe(&r, &w, nil, 0); err != nil {
		return fail("CreatePipe: " + err.Error())
	}
	if after, err := p4LyCountPipes(windows.GetCurrentProcessId()); err != nil {
		y.PipeNamed = "list: " + err.Error()
	} else if after > before {
		y.PipeNamed = fmt.Sprintf("yes (%d named before, %d after)", before, after)
	} else {
		y.PipeNamed = fmt.Sprintf("no (%d before, %d after): logon #1's try by name is not measurable", before, after)
	}
	var inLauncher windows.Handle
	// DUPLICATE_CLOSE_SOURCE closes r whether or not the call succeeds.
	err := windows.DuplicateHandle(windows.CurrentProcess(), r, launcher, &inLauncher, 0, false, windows.DUPLICATE_SAME_ACCESS|windows.DUPLICATE_CLOSE_SOURCE)
	if err != nil {
		windows.CloseHandle(w)
		return fail("DuplicateHandle: " + err.Error())
	}
	steps = append(steps, "read end in the launcher")
	var n uint32
	werr := windows.WriteFile(w, val, &n, nil)
	windows.CloseHandle(w)
	y.SecretNS = p4PreciseNow().UnixNano()
	steps = append(steps, "written "+errString(werr))
	// Logon #1, with no handle, tries the service's anonymous pipes while
	// the secret waits in this one.
	y.StageAck["secret"] = e.stage(p4LxCmd{Stage: y.Label + "-secret", PipeOf: uint32(windows.GetCurrentProcessId()),
		Targets: []p4Target{{Label: y.Label, PID: y.LauncherPID}}, Extra: true})
	_ = writeJSON(p4LyLauncherCmdPath(e.cmdDir, y.Label), p4LyLauncherCmd{Seq: 1, Pipe: uintptr(inLauncher)})
	e.folder(p4LyLauncherCmdPath(e.cmdDir, y.Label))
	return strings.Join(append(steps, "handle sent"), "; ")
}

// ===========================================================================
// Facts.
// ===========================================================================

// p4LyFacts logs variant y or yb, and the impersonation of z's launcher
// by its program (today's lists).
func p4LyFacts(t *testing.T, y *p4LyY, pr p4LxProber, admin map[string]p4LxAdminRead) {
	if y == nil {
		p4Fact(t, "launcher y", "record", "none")
		return
	}
	n := "launcher " + y.Label
	l := y.Launcher
	p4Fact(t, n+" create", "ba", strconv.FormatBool(y.BA), "logon_sid", y.LogonSID, "token_object_dacl_set", y.TokenObject,
		"default_dacl_set", y.DefaultSet, "default_dacl_read", y.DefaultRead, "create", y.Create, "process_sd_read", y.ProcSDRead,
		"thread_sd_read", y.ThreadSDRead, "job", y.Job, "create_to_job_ms", p4LyMS(y.JobNS, y.CreateNS),
		"suspend_count_at_create", strconv.Itoa(y.SuspendCount),
		"order", "LogonUser (batch), token lists, CreateProcessAsUser with both lists (the lock), job; nothing between")
	if y.Create != "ok" {
		return
	}
	openDenied := p4LxCountSDs(l.AtMain, "open: ")
	p4Fact(t, n+" lists", "default", y.DefaultRead, "process", y.ProcSDRead, "first_thread", y.ThreadSDRead,
		"exit", y.LauncherExit, "launcher_output", y.Output, "handles_closed", y.HandlesClosed, "launcher_gone_check", y.Gone)
	p4Fact(t, n+" launcher", "phase", l.Phase, "done", strconv.FormatBool(l.Done), "user", l.User, "logon_sid", l.LogonSID,
		"threads_at_main", strconv.Itoa(len(l.AtMain)), "at_main_unreadable_by_itself", strconv.Itoa(openDenied),
		"threads_after_more", strconv.Itoa(l.MoreThreads), "secret_in_env_at_main", strconv.FormatBool(l.SecretAtMain),
		"secret_in_args", strconv.FormatBool(l.SecretInArgs), "own_token_open", l.OwnToken, "pipe_read", l.Pipe,
		"secret_len", strconv.Itoa(l.SecretLen), "secret_wiped", l.SecretWiped,
		"own_token_object_sd", l.TokenSD, "own_token_default_dacl", l.DefaultRead,
		"self_reported", "all of this line (the launcher's own reads)")
	for k, v := range l.AtMain {
		p4Fact(t, n+" thread", "when", "at_main (the launcher's read of itself)", "tid", k, "sd", v)
	}
	if rec, ok := pr.Race[y.Label+"-race"]; ok {
		p4Fact(t, n+" race", append([]string{"service_saw_ready", y.RaceReady}, p4LxRaceSummary(rec, y.ResumeNS, l.MainNS)...)...)
	} else {
		p4Fact(t, n+" race", "record", "none", "ready", y.RaceReady)
	}
	p4Fact(t, n+" secret", "steps", y.SecretSteps, "written_ms_after_create", p4LyMS(y.SecretNS, y.CreateNS),
		"program_has_it", strconv.FormatBool(y.Program.Y["alive"].SecretSet),
		"program_hash_matches", strconv.FormatBool(y.SecretHash != "" && y.Program.Y["alive"].SecretHash == y.SecretHash),
		"service_pipe_named", y.PipeNamed, "logon1_pipes", pr.Pipes[y.Label+"-secret"], "note", "only a hash of the value is compared")
	p4Fact(t, n+" program", "start", l.ProgStart, "restricted", l.Restricted, "default_dacl", l.ProgDefault,
		"token_object_dacl", l.ProgTokenList, "process_sd", l.ProgSD, "thread_sd", l.ProgThreadSD,
		"resume_by_service", y.ProgResume, "logon_sid", y.Program.LogonSID, "ran", strconv.FormatBool(y.Program.Ack >= 1))
	for _, when := range []string{"alive", "exited", "after-exit"} {
		pg, ok := y.Program.Y[when]
		if !ok {
			continue
		}
		p4Fact(t, n+" program_on_launcher", "when", when, "launcher_exit_wait", y.LauncherExit, "process_opens", p4LyMap(pg.ProcessOpens),
			"thread_opens", p4LyCounts(pg.ThreadOpens), "thread_errors", p4LyCounts(pg.ThreadErrors), "threads", strconv.Itoa(pg.Threads),
			"tids_no_longer_the_launchers", strconv.Itoa(pg.NotOwned), "absent_tids_tried", strconv.Itoa(pg.AbsentTried),
			"tids_of_another_process", strconv.Itoa(pg.OtherProcess), "opened_unverified", p4LyCounts(pg.Unverified),
			"identity_at_pid", pg.Identity, "token", pg.Token, "impersonations", strings.Join(pg.Imp, " | "))
	}
	for _, st := range []string{"secret", "held", "alive", "exited"} {
		for _, lb := range []string{y.Label, y.Label + "-prog"} {
			key := y.Label + "-" + st + "/" + lb
			pb, ok := pr.Probes[key]
			if !ok {
				continue
			}
			ex := pr.Extra[key]
			p4Fact(t, n+" logon1", "stage", st, "target", lb, "vm_rw_dup_query", pb.VMRWDupQuery,
				"write_dac_read_control_process", ex.WriteDACProcess, "threads_total", strconv.Itoa(pb.ThreadsTotal),
				"threads_set_context_ok", strconv.Itoa(pb.ThreadsOK), "threads_write_dac_ok", strconv.Itoa(ex.ThreadsWriteDAC),
				"threads_resume_ok", strconv.Itoa(ex.ThreadsResume), "query_limited", ex.QueryLimited,
				"open_process_token_dup_imp", ex.TokenDupImp, "thread_resume", ex.ThreadResume)
		}
	}
	for _, k := range []string{"launcher_" + y.Label, "launcher_" + y.Label + "_program"} {
		a := admin[k]
		state := "alive"
		if k == "launcher_"+y.Label {
			state = "exited (" + y.LauncherExit + "); the service holds its handle"
			if p4LyIsS(y.Label) {
				state = "not read: the service closed its handles, so its pid may be another process's"
			}
		}
		p4Fact(t, n+" admin_read", "target", k, "state", state, "ba_entry", strconv.FormatBool(y.BA), "open", a.Open, "user", a.User,
			"logon_sid", a.LogonSID, "token_sd", a.TokenSD)
	}

	// The harness's own steps (asserts): what is measured stays facts.
	for name, got := range map[string]string{"create": y.Create, "job": y.Job, "default_dacl_set": y.DefaultSet, "token_object": y.TokenObject} {
		if got != "ok" {
			t.Errorf("variant %s: %s %q", y.Label, name, got)
		}
	}
	if y.SuspendCount != 1 {
		t.Errorf("variant %s: suspend count at create %d", y.Label, y.SuspendCount)
	}
	if !strings.HasPrefix(y.RaceReady, "seen") {
		t.Errorf("variant %s: the race did not run across the resume: %q", y.Label, y.RaceReady)
	}
	stages := []string{"race", "held", "c-alive", "c-exited"}
	if p4LyIsS(y.Label) {
		stages = []string{"race", "held"}
	}
	if y.Launcher.LogonSID != "" {
		stages = append(stages, "secret") // only a launcher that ran can be given it
	}
	for _, st := range stages {
		if y.StageAck[st] != "ok" {
			t.Errorf("variant %s: stage %s %q", y.Label, st, y.StageAck[st])
		}
	}
}

// p4LyZImpFacts logs z's program impersonating z's launcher (today's
// lists: the logon SID all on the launcher's threads).
func p4LyZImpFacts(t *testing.T, z *p4LzZ) {
	if z == nil {
		return
	}
	pg := z.Program.Y["alive"]
	p4Fact(t, "launcher z program_on_launcher", "when", "alive", "process_opens", p4LyMap(pg.ProcessOpens),
		"thread_opens", p4LyCounts(pg.ThreadOpens), "thread_errors", p4LyCounts(pg.ThreadErrors), "threads", strconv.Itoa(pg.Threads),
		"tids_no_longer_the_launchers", strconv.Itoa(pg.NotOwned), "impersonations", strings.Join(pg.Imp, " | "))
}

func p4LyMS(a, b int64) string {
	if a == 0 || b == 0 {
		return ""
	}
	return strconv.FormatFloat(float64(a-b)/1e6, 'f', 2, 64)
}

func p4LyMap(m map[string]string) string {
	var out []string
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return strings.Join(out, "; ")
}

func p4LyCounts(m map[string]int) string {
	var out []string
	for k, v := range m {
		out = append(out, k+"="+strconv.Itoa(v))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}
