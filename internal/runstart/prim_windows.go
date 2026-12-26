//go:build windows

package runstart

// The Windows primitives of a run's start: the job, the pipes, the
// desktop and station entry, the sign-in and the hive checks, the
// launcher's create and the checks of what it reported.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/launcher"
)

var (
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	advapi32 = windows.NewLazySystemDLL("advapi32.dll")
	user32   = windows.NewLazySystemDLL("user32.dll")

	procLogonUserW                  = advapi32.NewProc("LogonUserW")
	procAdjustTokenPrivileges       = advapi32.NewProc("AdjustTokenPrivileges")
	procIsProcessInJob              = kernel32.NewProc("IsProcessInJob")
	procGetNamedPipeClientProcessID = kernel32.NewProc("GetNamedPipeClientProcessId")
	procGetProcessIDOfThread        = kernel32.NewProc("GetProcessIdOfThread")
	procCreateDesktopW              = user32.NewProc("CreateDesktopW")
	procCloseDesktop                = user32.NewProc("CloseDesktop")
	procGetProcessWindowStation     = user32.NewProc("GetProcessWindowStation")
	procGetUserObjectInformationW   = user32.NewProc("GetUserObjectInformationW")
)

// procThreadAttributeJobList is PROC_THREAD_ATTRIBUTE_JOB_LIST, which
// x/sys/windows does not define.
const procThreadAttributeJobList = 0x0002000D

// uiLimits are the job's UI limits (AGENT-SEPARATE-ACCOUNT §3 (a)):
// HANDLES, READCLIPBOARD, WRITECLIPBOARD, SYSTEMPARAMETERS,
// DISPLAYSETTINGS, GLOBALATOMS, DESKTOP and EXITWINDOWS.
const uiLimits = 0xff

// The run's entries: the station entry (0x20060, the measured minimum)
// and the desktop entry (0x83), for the run's logon SID
// (AGENT-SEPARATE-ACCOUNT §3, "Each run gets its own desktop").
const (
	stationEntry = 0x20060
	desktopEntry = 0x83
)

// Access to the program the service's entries grant it: on the process
// 0x101051 (TERMINATE, VM_READ, DUP_HANDLE, QUERY_LIMITED_INFORMATION,
// SYNCHRONIZE), on its first thread 0x100802 (SUSPEND_RESUME,
// QUERY_LIMITED_INFORMATION, SYNCHRONIZE): launcher.ProgramProcessList
// and ProgramThreadList.
const (
	programAccess = 0x101051
	threadAccess  = 0x100802
)

// newJob makes the run's job: kill on close, no breakaway, and the UI
// limits, set before anything else of the run exists.
func newJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return 0, fmt.Errorf("its limits: %w", err)
	}
	ui := uint32(uiLimits)
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectBasicUIRestrictions, uintptr(unsafe.Pointer(&ui)), 4); err != nil {
		windows.CloseHandle(job)
		return 0, fmt.Errorf("its UI limits: %w", err)
	}
	return job, nil
}

// jobProcesses is the ids of the processes in the job.
func jobProcesses(job windows.Handle) ([]uintptr, error) {
	// JOBOBJECT_BASIC_PROCESS_ID_LIST, room for 64 ids.
	var buf struct {
		Assigned, Listed uint32
		IDs              [64]uintptr
	}
	if err := windows.QueryInformationJobObject(job, windows.JobObjectBasicProcessIdList,
		uintptr(unsafe.Pointer(&buf)), uint32(unsafe.Sizeof(buf)), nil); err != nil {
		return nil, err
	}
	if buf.Listed < buf.Assigned {
		return nil, fmt.Errorf("the job holds %d processes, more than read", buf.Assigned)
	}
	return append([]uintptr(nil), buf.IDs[:buf.Listed]...), nil
}

// endJob terminates the job and confirms within d that it holds no
// process.
func endJob(job windows.Handle, d time.Duration) error {
	if err := windows.TerminateJobObject(job, 1); err != nil {
		return fmt.Errorf("ending the job: %w", err)
	}
	for end := time.Now().Add(d); ; time.Sleep(10 * time.Millisecond) {
		ids, err := jobProcesses(job)
		if err == nil && len(ids) == 0 {
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("the job still holds %d processes (%v)", len(ids), err)
		}
	}
}

func isInJob(proc, job windows.Handle) (bool, error) {
	var in int32
	if r, _, e := procIsProcessInJob.Call(uintptr(proc), uintptr(job), uintptr(unsafe.Pointer(&in))); r == 0 {
		return false, e
	}
	return in != 0, nil
}

// runningInJob counts the processes in the job still running. A listed
// process already signaled has ended: Windows signals a process before
// it leaves its job's list of active processes, so a read just after the
// program's exit can still list it (measured). An id that now names a
// process outside the job has ended too. A listed process that can't be
// opened or waited on counts as running. When every listed process has
// ended, the job is listed once more: a process one of them started
// before it ended is in the second list only, and counts as running.
func runningInJob(job windows.Handle) (int, error) {
	ids, err := listJob(job)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		if !processEnded(job, uint32(id)) {
			n++
		}
	}
	if n > 0 || len(ids) == 0 {
		return n, nil
	}
	again, err := listJob(job)
	if err != nil {
		return 0, err
	}
	for _, id := range again {
		if !slices.Contains(ids, id) {
			n++
		}
	}
	return n, nil
}

// listJob is jobProcesses; a variable so a test can give runningInJob's
// second list.
var listJob = jobProcesses

// processEnded says the process with id, listed in job, has ended: it
// is gone, its id names a process outside the job, or it is signaled.
func processEnded(job windows.Handle, id uint32) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, id)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return true
	}
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	in, err := isInJob(h, job)
	if err != nil {
		return false
	}
	if !in {
		return true
	}
	ev, err := windows.WaitForSingleObject(h, 0)
	return err == nil && ev == windows.WAIT_OBJECT_0
}

// stdPipes are the run's standard handles: input from a pipe whose write
// end stays with the service, and output and error each to a pipe of its
// own whose read end stays with the service, so the two are read, bounded
// and redacted apart (AGENT-PLAN §4.9, "The output"). Every end is
// non-inheritable; the launcher gets inheritable duplicates for its create
// alone.
type stdPipes struct {
	inR, inW, outR, outW, errR, errW windows.Handle
}

func newStdPipes() (*stdPipes, error) {
	p := &stdPipes{}
	// Each pair is made in locals and given to p only once made, so a
	// failed create leaves close nothing but handles that are p's own.
	for _, ends := range [][2]*windows.Handle{{&p.inR, &p.inW}, {&p.outR, &p.outW}, {&p.errR, &p.errW}} {
		var r, w windows.Handle
		if err := windows.CreatePipe(&r, &w, nil, 0); err != nil {
			p.close()
			return nil, err
		}
		*ends[0], *ends[1] = r, w
	}
	return p, nil
}

func (p *stdPipes) close() {
	for _, h := range []*windows.Handle{&p.inR, &p.inW, &p.outR, &p.outW, &p.errR, &p.errW} {
		if *h != 0 {
			windows.CloseHandle(*h)
			*h = 0
		}
	}
}

// inheritable duplicates h, inheritable, for the launcher's create.
func inheritable(h windows.Handle) (windows.Handle, error) {
	var d windows.Handle
	err := windows.DuplicateHandle(windows.CurrentProcess(), h, windows.CurrentProcess(), &d, 0, true, windows.DUPLICATE_SAME_ACCESS)
	return d, err
}

// runPipe is a run pipe's server end (AGENT-SEPARATE-ACCOUNT §3 (f)):
// a random name, the first instance, one instance, byte mode, remote
// clients refused, made with a protected list.
type runPipe struct {
	name string
	h    windows.Handle
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func newRunPipe(inbound bool, sddl string) (*runPipe, error) {
	r, err := randHex(16)
	if err != nil {
		return nil, err
	}
	name := `\\.\pipe\vettid-run-` + r
	sa, err := launcher.SecurityAttributes(sddl)
	if err != nil {
		return nil, err
	}
	mode := uint32(windows.PIPE_ACCESS_OUTBOUND)
	if inbound {
		mode = windows.PIPE_ACCESS_INBOUND
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateNamedPipe(n, mode|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 64<<10, 64<<10, 0, sa)
	if err != nil {
		return nil, err
	}
	return &runPipe{name: name, h: h}, nil
}

func (p *runPipe) close() {
	if p != nil && p.h != 0 {
		windows.CloseHandle(p.h)
		p.h = 0
	}
}

// errLauncherExited is a pipe's accept given up because the launcher
// exited first; errWrongClient is a client that is not the launcher.
var (
	errLauncherExited = errors.New("the launcher exited before it connected")
	errWrongClient    = errors.New("the pipe's client is not the launcher")
)

// accept waits for the launcher to connect, until deadline or the
// launcher's exit, and checks that the client is the launcher.
func (p *runPipe) accept(launcherProc windows.Handle, launcherPID uint32, deadline time.Time) error {
	done := make(chan error, 1)
	go func() {
		err := windows.ConnectNamedPipe(p.h, nil)
		if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			err = nil
		}
		done <- err
	}()
	var waitErr error
	for {
		select {
		case err := <-done:
			if waitErr != nil {
				return waitErr
			}
			if err != nil {
				return err
			}
			var pid uint32
			if r, _, e := procGetNamedPipeClientProcessID.Call(uintptr(p.h), uintptr(unsafe.Pointer(&pid))); r == 0 {
				return fmt.Errorf("GetNamedPipeClientProcessId: %w", e)
			}
			if pid != launcherPID {
				return fmt.Errorf("%w: process %d, not %d", errWrongClient, pid, launcherPID)
			}
			return nil
		case <-time.After(20 * time.Millisecond):
		}
		if waitErr == nil {
			ev, _ := windows.WaitForSingleObject(launcherProc, 0)
			switch {
			case ev == windows.WAIT_OBJECT_0:
				waitErr = errLauncherExited
			case time.Now().After(deadline):
				waitErr = errors.New("the launcher did not connect in time")
			default:
				continue
			}
		}
		// Unblock the wait with a connection of the service's own, tried
		// again each round until the wait returns; the pipe is then
		// refused (waitErr).
		if n, err := windows.UTF16PtrFromString(p.name); err == nil {
			if h, err := windows.CreateFile(n, windows.FILE_READ_ATTRIBUTES, 0, nil, windows.OPEN_EXISTING, 0, 0); err == nil {
				windows.CloseHandle(h)
			}
		}
	}
}

func (p *runPipe) Read(b []byte) (int, error) {
	var n uint32
	err := windows.ReadFile(p.h, b, &n, nil)
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) || (err == nil && n == 0) {
		return int(n), io.EOF
	}
	return int(n), err
}

// writeAll writes b to h whole.
func writeAll(h windows.Handle, b []byte) error {
	for len(b) > 0 {
		var n uint32
		if err := windows.WriteFile(h, b, &n, nil); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// stationMu serializes the changes to the service's window station's
// list: each run's entry is added and removed under it, and the list is
// never saved and restored (AGENT-SEPARATE-ACCOUNT §3, 0.1.6).
var stationMu sync.Mutex

// station is the service's window station and its name.
func station() (windows.Handle, string, error) {
	cur, _, e := procGetProcessWindowStation.Call()
	if cur == 0 {
		return 0, "", fmt.Errorf("GetProcessWindowStation: %w", e)
	}
	name := make([]uint16, 256)
	var n uint32
	if ok, _, e := procGetUserObjectInformationW.Call(cur, 2 /* UOI_NAME */, uintptr(unsafe.Pointer(&name[0])),
		uintptr(len(name)*2), uintptr(unsafe.Pointer(&n))); ok == 0 {
		return 0, "", fmt.Errorf("the station's name: %w", e)
	}
	return windows.Handle(cur), windows.UTF16ToString(name), nil
}

// stationEntrySet grants (or, revoke, removes) the logon SID's entry on
// the service's window station, under stationMu.
func stationEntrySet(ws windows.Handle, logon string, revoke bool) error {
	stationMu.Lock()
	defer stationMu.Unlock()
	sd, err := windows.GetSecurityInfo(ws, windows.SE_WINDOW_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("reading its list: %w", err)
	}
	old, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("reading its list: %w", err)
	}
	sid, err := windows.StringToSid(logon)
	if err != nil {
		return err
	}
	mode := windows.ACCESS_MODE(windows.GRANT_ACCESS)
	if revoke {
		mode = windows.REVOKE_ACCESS
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: stationEntry,
		AccessMode:        mode,
		Trustee:           windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_GROUP, TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, old)
	if err != nil {
		return err
	}
	if err := windows.SetSecurityInfo(ws, windows.SE_WINDOW_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		return fmt.Errorf("setting its list: %w", err)
	}
	return nil
}

// newDesktop makes the run's desktop in the service's station: its list
// is SYSTEM, the service and the run's logon SID with exactly 0x83.
func newDesktop(stationName, service, logon string) (windows.Handle, string, error) {
	r, err := randHex(6)
	if err != nil {
		return 0, "", err
	}
	name := "vettid-run-" + r
	sa, err := launcher.SecurityAttributes(fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;%s)(A;;%#x;;;%s)", service, desktopEntry, logon))
	if err != nil {
		return 0, "", err
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, "", err
	}
	d, _, e := procCreateDesktopW.Call(uintptr(unsafe.Pointer(n)), 0, 0, 0, uintptr(windows.GENERIC_ALL), uintptr(unsafe.Pointer(sa)))
	if d == 0 {
		return 0, "", fmt.Errorf("CreateDesktop: %w", e)
	}
	return windows.Handle(d), stationName + `\` + name, nil
}

func closeDesktop(d windows.Handle) error {
	if r, _, e := procCloseDesktop.Call(uintptr(d)); r == 0 {
		return fmt.Errorf("CloseDesktop: %w", e)
	}
	return nil
}

// logonBatch signs the runner in with a batch logon
// (LOGON32_LOGON_BATCH, LOGON32_PROVIDER_DEFAULT). On a failure it
// returns Windows' error number, for the sign-in text.
func logonBatch(name string, password []byte) (windows.Token, uint32, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, 0, err
	}
	dot, _ := windows.UTF16PtrFromString(".")
	p := make([]uint16, 0, len(password)+1)
	for _, c := range password {
		p = append(p, uint16(c))
	}
	p = append(p, 0)
	defer clear(p)
	var tok windows.Token
	if r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(&p[0])),
		4 /* LOGON32_LOGON_BATCH */, 0 /* LOGON32_PROVIDER_DEFAULT */, uintptr(unsafe.Pointer(&tok))); r == 0 {
		var code uint32
		var errno windows.Errno
		if errors.As(e, &errno) {
			code = uint32(errno)
		}
		return 0, code, fmt.Errorf("LogonUser: %w", e)
	}
	return tok, 0, nil
}

// errHiveLoaded is the runner's hive found loaded, or not read as not
// loaded.
var errHiveLoaded = errors.New("the runner's registry hive is loaded, or could not be read as not loaded")

// hiveCheck requires the runner's hive not loaded: only
// ERROR_FILE_NOT_FOUND on opening both HKU\<runner SID> and
// HKU\<runner SID>_Classes counts (AGENT-SEPARATE-ACCOUNT §2 step 6).
func hiveCheck(runner string) error {
	for _, k := range []string{runner, runner + "_Classes"} {
		var h windows.Handle
		p, err := windows.UTF16PtrFromString(k)
		if err != nil {
			return err
		}
		err = windows.RegOpenKeyEx(windows.HKEY_USERS, p, 0, windows.KEY_READ, &h)
		if err == nil {
			windows.RegCloseKey(h)
			return fmt.Errorf("%w: HKU\\%s opened", errHiveLoaded, k)
		}
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return fmt.Errorf("%w: HKU\\%s: %v", errHiveLoaded, k, err)
		}
	}
	return nil
}

// assignMu serializes the enabling of SeAssignPrimaryTokenPrivilege, the
// create and its disabling, so one slot never disables it under the
// other's create (chosen; not in the spec). assignHeld, under it, is a
// disable after a create that could not be verified: no launcher is
// created until a later disable is (assignReady).
var (
	assignMu   sync.Mutex
	assignHeld bool
)

// privilegeEnabled reads back whether SeAssignPrimaryTokenPrivilege is
// enabled in the service's token; a var so a test can replace it.
var privilegeEnabled = func() (bool, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return false, err
	}
	defer tok.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeAssignPrimaryTokenPrivilege"), &luid); err != nil {
		return false, err
	}
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenPrivileges, nil, 0, &n)
	if n == 0 {
		return false, errors.New("reading the token's privileges")
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenPrivileges, &buf[0], n, &n); err != nil {
		return false, err
	}
	for _, p := range (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0])).AllPrivileges() {
		if p.Luid == luid {
			return p.Attributes&windows.SE_PRIVILEGE_ENABLED != 0, nil
		}
	}
	return false, nil
}

// disableVerified disables SeAssignPrimaryTokenPrivilege and reads it
// back as disabled.
func disableVerified() error {
	if err := setAssignPrimary(false); err != nil {
		return err
	}
	on, err := privilegeEnabled()
	if err != nil {
		return fmt.Errorf("reading it back: %w", err)
	}
	if on {
		return errors.New("it reads back as enabled")
	}
	return nil
}

// assignReady, under assignMu, clears a held state once a disable is
// verified, and refuses while it is not.
func assignReady() error {
	if !assignHeld {
		return nil
	}
	if err := disableCheck(); err != nil {
		return fmt.Errorf("SeAssignPrimaryTokenPrivilege's disable after an earlier create is not verified: %w", err)
	}
	assignHeld = false
	return nil
}

// disableCheck is disableVerified; a var, so a test can make it fail.
var disableCheck = disableVerified

// afterCreate, under assignMu, disables the privilege after a create and
// reads it back: one not verified holds further creates (assignHeld).
// Both errors, the create's and the disable's, are kept.
func afterCreate(createErr error) error {
	if derr := disableCheck(); derr != nil {
		assignHeld = true
		return errors.Join(createErr, fmt.Errorf("disabling SeAssignPrimaryTokenPrivilege after the create: %w", derr))
	}
	return createErr
}

func setAssignPrimary(enable bool) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeAssignPrimaryTokenPrivilege"), &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid}
	if enable {
		tp.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	}
	// AdjustTokenPrivileges succeeds without the privilege, with
	// ERROR_NOT_ALL_ASSIGNED as the call's own last error, read from the
	// call itself (the x/sys wrapper drops it on success, and a separate
	// GetLastError reads a cleared value).
	r, _, e := procAdjustTokenPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
	if r == 0 {
		return e
	}
	// To disable, a privilege the token does not hold is as disabled as
	// it can be.
	if enable && errors.Is(e, windows.ERROR_NOT_ALL_ASSIGNED) {
		return errors.New("the service does not hold SeAssignPrimaryTokenPrivilege")
	}
	return nil
}

// createSpec is the launcher's create.
type createSpec struct {
	tok                   windows.Token
	exe, cmdLine, dir     string
	desktop               string
	env                   []uint16 // an environment block
	procList, threadList  string   // SDDL, given at creation
	job                   windows.Handle
	stdin, stdout, stderr windows.Handle // the service's ends to duplicate for the child
}

// createLauncher calls CreateProcessAsUser for the launcher, suspended,
// on the run's desktop, with its lists at creation, its standard handles
// through a handle list limited to them, and the job list naming the
// run's job, with SeAssignPrimaryTokenPrivilege enabled for this call
// only.
func createLauncher(c createSpec) (windows.ProcessInformation, error) {
	var pi windows.ProcessInformation
	// The guard first: while an earlier disable is not verified, nothing
	// of a create is made.
	assignMu.Lock()
	defer assignMu.Unlock()
	if err := assignReady(); err != nil {
		return pi, err
	}
	psa, err := launcher.SecurityAttributes(c.procList)
	if err != nil {
		return pi, err
	}
	tsa, err := launcher.SecurityAttributes(c.threadList)
	if err != nil {
		return pi, err
	}
	in, err := inheritable(c.stdin)
	if err != nil {
		return pi, err
	}
	defer windows.CloseHandle(in)
	out, err := inheritable(c.stdout)
	if err != nil {
		return pi, err
	}
	defer windows.CloseHandle(out)
	errh, err := inheritable(c.stderr)
	if err != nil {
		return pi, err
	}
	defer windows.CloseHandle(errh)
	// §3 (a)'s three duplicates: standard input, output and error.
	handles := []windows.Handle{in, out, errh}
	jobs := []windows.Handle{c.job}
	al, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return pi, err
	}
	defer al.Delete()
	if err := al.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		return pi, err
	}
	if err := al.Update(procThreadAttributeJobList, unsafe.Pointer(&jobs[0]), unsafe.Sizeof(jobs[0])); err != nil {
		return pi, err
	}
	exe, err := windows.UTF16PtrFromString(c.exe)
	if err != nil {
		return pi, err
	}
	cl, err := windows.UTF16FromString(c.cmdLine)
	if err != nil {
		return pi, err
	}
	dir, err := windows.UTF16PtrFromString(c.dir)
	if err != nil {
		return pi, err
	}
	dsk, err := windows.UTF16PtrFromString(c.desktop)
	if err != nil {
		return pi, err
	}
	si := &windows.StartupInfoEx{ProcThreadAttributeList: al.List()}
	si.Cb = uint32(unsafe.Sizeof(*si))
	si.Desktop = dsk
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput, si.StdErr = in, out, errh

	if err := setAssignPrimary(true); err != nil {
		return pi, fmt.Errorf("enabling SeAssignPrimaryTokenPrivilege: %w", err)
	}
	err = windows.CreateProcessAsUser(c.tok, exe, &cl[0], psa, tsa, true,
		windows.CREATE_SUSPENDED|windows.CREATE_UNICODE_ENVIRONMENT|windows.EXTENDED_STARTUPINFO_PRESENT,
		&c.env[0], dir, &si.StartupInfo, &pi)
	if err != nil {
		return windows.ProcessInformation{}, afterCreate(fmt.Errorf("CreateProcessAsUser: %w", err))
	}
	if err := afterCreate(nil); err != nil {
		// The launcher exists, suspended: the caller refuses the run and
		// ends it (pi is returned for that).
		return pi, err
	}
	return pi, nil
}

// creationTime is the process's creation time.
func creationTime(proc windows.Handle) (windows.Filetime, error) {
	var c, e, k, u windows.Filetime
	err := windows.GetProcessTimes(proc, &c, &e, &k, &u)
	return c, err
}

// errStillThere is the launcher's process still open by its id, with
// its creation time.
var errStillThere = errors.New("the launcher is still there")

// launcherGone is §2 step 9's check, once the service holds no handle to
// the launcher: an open of its process id for
// SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION must fail with
// ERROR_INVALID_PARAMETER, or open a process whose creation time is not
// created. Anything else (the same creation time, one that can't be
// read, any other failed open, access denied included) is not gone.
func launcherGone(pid uint32, created windows.Filetime) error {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("opening its process id: %w", err)
	}
	defer windows.CloseHandle(h)
	c, err := creationTime(h)
	if err != nil {
		return fmt.Errorf("reading the creation time of the process with its id: %w", err)
	}
	if c == created {
		return errStillThere
	}
	return nil
}

// imageID is the volume serial number and file index of the program's
// image, read by the service through the process's image path.
func imageID(proc windows.Handle) (uint32, uint64, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(proc, 0, &buf[0], &n); err != nil {
		return 0, 0, fmt.Errorf("QueryFullProcessImageName: %w", err)
	}
	f, err := windows.CreateFile(&buf[0], windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, 0, fmt.Errorf("opening the image: %w", err)
	}
	defer windows.CloseHandle(f)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(f, &fi); err != nil {
		return 0, 0, err
	}
	return fi.VolumeSerialNumber, uint64(fi.FileIndexHigh)<<32 | uint64(fi.FileIndexLow), nil
}

func processIDOfThread(th windows.Handle) (uint32, error) {
	r, _, e := procGetProcessIDOfThread.Call(uintptr(th))
	if r == 0 {
		return 0, e
	}
	return uint32(r), nil
}

// envBlock is an environment block of vars ("NAME=value" each).
func envBlock(vars []string) ([]uint16, error) {
	var b []uint16
	for _, v := range vars {
		u, err := windows.UTF16FromString(v)
		if err != nil {
			return nil, err
		}
		b = append(b, u...)
	}
	if len(b) == 0 {
		b = append(b, 0)
	}
	return append(b, 0), nil
}
