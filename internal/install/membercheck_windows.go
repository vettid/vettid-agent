//go:build windows

package install

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/channel"
)

// The check of a domain member's own token runs as SYSTEM: Windows makes
// the S4U logon of a domain account only for a domain account or SYSTEM
// (LsaLogonUser, KERB_S4U_LOGON), and the installer may be a local
// administrator. So the installer runs it in a service of its own for a
// moment: the installed copy of the
// program, in its administrator-only folder, started on demand as
// LocalSystem with the member's SID as its only input. It makes the
// logon, checks the token, and answers only by its exit code; the token
// never leaves it. The installer then deletes the service, on every path.
// A leftover of an interrupted install is removed at the next install
// and at uninstall, once it is checked to be one.

// MemberCheckPrefix starts each check service's name; each run adds a
// random suffix, so that a run never takes another service, or another
// run's, for its own.
const MemberCheckPrefix = "vettid-agent-member-check-"

// memberCheckTimeout bounds the check, after which it is a refusal and the
// service's process is ended. (chosen; not in the spec)
var memberCheckTimeout = 2 * time.Minute

// memberCheckTestArgs is added to the check service's command line; empty
// but in tests, which hold the check open with the runtest build's
// --test-hold to reach the time limit.
var memberCheckTestArgs string

// The check's verdicts, its service-specific exit codes. "Passed" is a
// value of its own, never 0, so that a crash, a stop or no answer can't
// read as a pass. A token that couldn't be built carries Windows' error
// in its low 16 bits. (chosen; not in the spec)
//
// A service-specific code reaches the service manager only with the
// Windows code ERROR_SERVICE_SPECIFIC_ERROR, which Windows also writes to
// the System log as event 7024, "terminated with the service-specific
// error". So each check, a pass included, leaves one such event: it is
// expected, and the README says so.
const (
	codePassed        = 0x56450001
	codeAdministrator = 0x56450002
	codePrivileged    = 0x56450003
	codeNotChecked    = 0x56450004
	codeEntraID       = 0x56450005
	codeTokenUnknown  = 0x56450006 // not built, Windows' error not a code
	codeTokenBase     = 0x56460000 // | Windows' error
)

// memberCheckSDDL is the check service's access list: SYSTEM and
// administrators only.
const memberCheckSDDL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"

// MemberCheckCode is the check, as the service runs it: the member by its
// SID only, its name read from Windows, Administrators' members, and its
// own token by an S4U logon. It returns the verdict's exit code.
func MemberCheckCode(sidString string) uint32 {
	return verdictCode(memberCheckBySID(sidString))
}

func memberCheckBySID(sidString string) error {
	sid, err := windows.StringToSid(sidString)
	if err != nil {
		return fmt.Errorf("%w: the member's SID: %v", ErrNotChecked, err)
	}
	if entraAccount(sid) {
		return ErrEntraID
	}
	local, err := localAccountDomain()
	if err != nil {
		return fmt.Errorf("%w: this computer's accounts: %v", ErrNotChecked, err)
	}
	kind := kindDomain
	switch {
	case inDomain(sid, local):
		kind = kindLocal
	case !domainUser(sid):
		return fmt.Errorf("%w: neither an account of this computer nor of a domain", ErrNotChecked)
	}
	name, err := accountName(sid)
	if err != nil {
		return fmt.Errorf("%w: the member's name: %v", ErrNotChecked, err)
	}
	members, err := administratorsMembers()
	if err != nil {
		return fmt.Errorf("%w: the members of Administrators: %v", ErrNotChecked, err)
	}
	facts, err := memberToken(name, kind)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTokenNotBuilt, err)
	}
	return checkTokenFacts(Member{Name: name, SID: sid.String()}, sid, facts, members)
}

// verdictCode is err as the check's exit code.
func verdictCode(err error) uint32 {
	var errno windows.Errno
	switch {
	case err == nil:
		return codePassed
	case errors.Is(err, ErrEntraID):
		return codeEntraID
	case errors.Is(err, ErrAdministrator):
		return codeAdministrator
	case errors.Is(err, ErrPrivileged):
		return codePrivileged
	case errors.Is(err, ErrTokenNotBuilt) && errors.As(err, &errno) && errno != 0 && uint32(errno) <= 0xFFFF:
		return codeTokenBase | uint32(errno)
	case errors.Is(err, ErrTokenNotBuilt):
		return codeTokenUnknown
	default:
		return codeNotChecked
	}
}

// verdictError is the check's exit code as the installer's error; any
// code that is not a verdict is ErrNotChecked.
func verdictError(code uint32) error {
	switch {
	case code == codePassed:
		return nil
	case code == codeAdministrator:
		return fmt.Errorf("%w: by its own token", ErrAdministrator)
	case code == codePrivileged:
		return fmt.Errorf("%w: a right of its own token", ErrPrivileged)
	case code == codeEntraID:
		return ErrEntraID
	case code == codeTokenUnknown:
		return fmt.Errorf("%w: Windows gave no error code", ErrTokenNotBuilt)
	case code&0xFFFF0000 == codeTokenBase:
		return fmt.Errorf("%w: %w", ErrTokenNotBuilt, windowsError{code & 0xFFFF, windows.Errno(code & 0xFFFF)})
	case code == codeNotChecked:
		return fmt.Errorf("%w: the check of the member's own token could not be made", ErrNotChecked)
	default:
		return fmt.Errorf("%w: the check of the member's own token gave no verdict (code %#x)", ErrNotChecked, code)
	}
}

// CheckMemberToken checks a domain member by its own token, in the check
// service (memberCheckRun) running program, the installed copy in its
// administrator-only folder. It does nothing for a local member, whose
// groups CheckMember read; an Entra ID member is refused (ErrEntraID).
// Install, Upgrade and Repair call it themselves.
func CheckMemberToken(m Member, program string) error {
	sid, err := windows.StringToSid(m.SID)
	if err != nil {
		return fmt.Errorf("%w: the account's SID: %v", ErrNotChecked, err)
	}
	if entraAccount(sid) {
		return fmt.Errorf("%w: %s", ErrEntraID, m.Name)
	}
	local, err := localAccountDomain()
	if err != nil {
		return fmt.Errorf("%w: this computer's accounts: %v", ErrNotChecked, err)
	}
	if inDomain(sid, local) {
		return nil
	}
	code, err := memberCheckRun(program, sid.String())
	if err != nil {
		return fmt.Errorf("%w: the check of the member's own token: %v", ErrNotChecked, err)
	}
	if err := verdictError(code); err != nil {
		return err
	}
	// The check read the account by its SID: the name must still be the
	// member's.
	return bound(sid, m.Name)
}

// memberCheckRun runs the check service; a test seam.
var memberCheckRun = runMemberCheckService

// memberCheckSettle bounds each wait of the cleanup: for a service to
// leave a pending state, for its process to end, for a deleted service
// to go. (chosen; not in the spec)
var memberCheckSettle = 30 * time.Second

// checkCommandLine is the check service's command line: the program's
// path quoted, the member's SID its only input.
func checkCommandLine(program, sid string) string {
	return `"` + program + `" member-check --sid ` + sid + memberCheckTestArgs
}

// runMemberCheckService creates the check service for program and sid,
// under a name of its own (MemberCheckPrefix and a random suffix),
// starts it, waits for it to stop within memberCheckTimeout, and returns
// its service-specific exit code. Its process is opened as soon as it
// runs, and checked to be program; it is ended if it still runs at the
// time limit. The service is deleted on every path, and waited for until
// it and its process are gone. Leftovers of earlier runs are removed
// first.
func runMemberCheckService(program, sid string) (uint32, error) {
	if err := RemoveMemberCheckService(); err != nil {
		return 0, fmt.Errorf("a check service left from before: %w", err)
	}
	name, err := newCheckName()
	if err != nil {
		return 0, err
	}
	h, err := createCheckService(name, checkCommandLine(program, sid))
	if err != nil {
		return 0, err
	}
	var proc windows.Handle // the check's process, once it runs and is checked
	var code uint32
	err = func() error {
		if err := windows.StartService(h, 0, nil); err != nil {
			return fmt.Errorf("starting the check: %w", err)
		}
		deadline := time.Now().Add(memberCheckTimeout)
		for {
			st, err := queryStatus(h)
			if err != nil {
				return fmt.Errorf("the check's status: %w", err)
			}
			if proc == 0 && st.CurrentState == windows.SERVICE_RUNNING && st.ProcessId != 0 {
				// Its process ID is valid while it runs: opened now, the
				// process stays known even after it ends.
				if proc, err = openCheckProcess(h, st.ProcessId, program); err != nil {
					return err
				}
			}
			if st.CurrentState == windows.SERVICE_STOPPED {
				if st.Win32ExitCode != uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) {
					return fmt.Errorf("the check ended without a verdict (Windows code %d)", st.Win32ExitCode)
				}
				code = st.ServiceSpecificExitCode
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("the check did not end within %s", memberCheckTimeout)
			}
			if proc == 0 {
				time.Sleep(20 * time.Millisecond)
			} else {
				time.Sleep(200 * time.Millisecond)
			}
		}
	}()
	if rerr := endAndDelete(h, name, program, proc); rerr != nil {
		err = errors.Join(err, fmt.Errorf("removing the check service %s: %w", name, rerr))
	}
	if err != nil {
		return 0, err
	}
	return code, nil
}

// newCheckName is a check service's name: MemberCheckPrefix and 16
// random hex digits.
func newCheckName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("a name for the check service: %w", err)
	}
	return MemberCheckPrefix + hex.EncodeToString(b[:]), nil
}

// createCheckService creates the check service name, not started: on
// demand, as LocalSystem, running cmdline, its access list
// memberCheckSDDL. On a failure it is deleted again.
func createCheckService(name, cmdline string) (windows.Handle, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_CREATE_SERVICE)
	if err != nil {
		return 0, fmt.Errorf("the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(m)
	u := func(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
	h, err := windows.CreateService(m, u(name), u("VettID agent connector: member check"),
		windows.SERVICE_ALL_ACCESS, windows.SERVICE_WIN32_OWN_PROCESS, windows.SERVICE_DEMAND_START,
		windows.SERVICE_ERROR_NORMAL, u(cmdline), nil, nil, nil, nil, nil) // nil account: LocalSystem
	if err != nil {
		return 0, fmt.Errorf("creating the check service %s: %w", name, err)
	}
	sd, err := windows.SecurityDescriptorFromString(memberCheckSDDL)
	var dacl *windows.ACL
	if err == nil {
		dacl, _, err = sd.DACL()
	}
	if err == nil {
		err = windows.SetSecurityInfo(h, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	}
	if err != nil {
		derr := windows.DeleteService(h)
		windows.CloseServiceHandle(h)
		return 0, errors.Join(fmt.Errorf("the check service's access list: %w", err), derr)
	}
	return h, nil
}

// queryStatus is a service's status with its process ID.
func queryStatus(h windows.Handle) (windows.SERVICE_STATUS_PROCESS, error) {
	var st windows.SERVICE_STATUS_PROCESS
	var n uint32
	err := windows.QueryServiceStatusEx(h, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &n)
	return st, err
}

// settled waits, within memberCheckSettle, until the service is in no
// pending state (start, stop, pause, continue): only then is its process
// ID one to act on.
func settled(h windows.Handle) (windows.SERVICE_STATUS_PROCESS, error) {
	deadline := time.Now().Add(memberCheckSettle)
	for {
		st, err := queryStatus(h)
		if err != nil {
			return st, err
		}
		switch st.CurrentState {
		case windows.SERVICE_STOPPED, windows.SERVICE_RUNNING, windows.SERVICE_PAUSED:
			return st, nil
		}
		if time.Now().After(deadline) {
			return st, fmt.Errorf("it stayed in the pending state %d for %s", st.CurrentState, memberCheckSettle)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// openCheckProcess opens process pid of the check service h, settled and
// not stopped, and checks that it runs program. It returns 0 and no error
// if the service stopped meanwhile: the ID may then name another
// process, which is not touched. A process that is not program is left
// alone, and named in the error.
func openCheckProcess(h windows.Handle, pid uint32, program string) (windows.Handle, error) {
	p, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	st, serr := queryStatus(h)
	if serr != nil {
		if err == nil {
			windows.CloseHandle(p)
		}
		return 0, fmt.Errorf("its status: %w", serr)
	}
	if st.CurrentState == windows.SERVICE_STOPPED || st.ProcessId != pid {
		// Ended meanwhile: what was opened, if anything, may be another's.
		if err == nil {
			windows.CloseHandle(p)
		}
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("opening its process %d: %w", pid, err)
	}
	if err := sameProgram(p, program); err != nil {
		windows.CloseHandle(p)
		return 0, fmt.Errorf("its process %d is left alone: %w", pid, err)
	}
	return p, nil
}

// sameProgram checks that process p's image is the file program.
func sameProgram(p windows.Handle, program string) error {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(p, 0, &buf[0], &n); err != nil {
		return fmt.Errorf("its program could not be read: %w", err)
	}
	image := windows.UTF16ToString(buf[:n])
	a, err := os.Stat(image)
	if err != nil {
		return fmt.Errorf("its program %s: %w", image, err)
	}
	b, err := os.Stat(program)
	if err != nil {
		return fmt.Errorf("the check's program %s: %w", program, err)
	}
	if !os.SameFile(a, b) {
		return fmt.Errorf("it runs %s, not the check's program %s", image, program)
	}
	return nil
}

// endAndDelete ends a check service's process and deletes the service,
// then waits until both are gone; it closes h and proc. proc is the
// process already opened and checked (openCheckProcess), or 0: then one
// still running is found once the service is settled, and checked to be
// program before it is ended. A process that does not end is an error.
func endAndDelete(h windows.Handle, name, program string, proc windows.Handle) error {
	var errs []error
	if proc == 0 {
		st, err := settled(h)
		switch {
		case err != nil:
			errs = append(errs, err)
		case st.CurrentState != windows.SERVICE_STOPPED && st.ProcessId != 0:
			if proc, err = openCheckProcess(h, st.ProcessId, program); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if proc != 0 {
		if err := endProcess(proc); err != nil {
			errs = append(errs, err)
		}
		windows.CloseHandle(proc)
	}
	if len(errs) > 0 {
		// Not deleted while its process may run: the next install or an
		// uninstall tries again.
		windows.CloseServiceHandle(h)
		return errors.Join(errs...)
	}
	if err := windows.DeleteService(h); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		errs = append(errs, err)
	}
	windows.CloseServiceHandle(h)
	if len(errs) == 0 {
		errs = append(errs, waitGone(name))
	}
	return errors.Join(errs...)
}

// endProcess lets the check's process end by itself for a moment (it
// stops once it has reported its verdict), then ends it, and waits for
// it within memberCheckSettle.
func endProcess(p windows.Handle) error {
	ev, err := windows.WaitForSingleObject(p, 2000)
	if err != nil {
		return fmt.Errorf("waiting for its process: %w", err)
	}
	if ev == windows.WAIT_OBJECT_0 {
		return nil
	}
	if err := windows.TerminateProcess(p, 1); err != nil && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// Access is denied to a process already ending.
		return fmt.Errorf("ending its process: %w", err)
	}
	ev, err = windows.WaitForSingleObject(p, uint32(memberCheckSettle/time.Millisecond))
	switch {
	case err != nil:
		return fmt.Errorf("waiting for its process to end: %w", err)
	case ev != windows.WAIT_OBJECT_0:
		return fmt.Errorf("its process did not end within %s", memberCheckSettle)
	}
	return nil
}

// waitGone waits, within memberCheckSettle, until service name is no
// longer there: a deleted service goes once it is stopped and every
// handle to it is closed.
func waitGone(name string) error {
	deadline := time.Now().Add(memberCheckSettle)
	for {
		there, err := serviceExists(name)
		if err != nil {
			return err
		}
		if !there {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the service %s, deleted, was still there after %s", name, memberCheckSettle)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// RemoveMemberCheckService removes the check services earlier installs
// left, if any: each found by MemberCheckPrefix, checked to be the
// connector's check (leftoverProgram), its process ended, the service
// deleted and waited for until gone. A service of that name that is not
// the connector's check is left alone, and named in the error.
func RemoveMemberCheckService() error {
	names, err := MemberCheckServicesLeft()
	if err != nil {
		return err
	}
	var errs []error
	for _, n := range names {
		if err := removeLeftover(n); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n, err))
		}
	}
	return errors.Join(errs...)
}

func removeLeftover(name string) error {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return fmt.Errorf("the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(m)
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	h, err := windows.OpenService(m, p, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG|windows.DELETE)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	program, err := leftoverProgram(h, name)
	if err != nil {
		windows.CloseServiceHandle(h)
		return fmt.Errorf("not the connector's member check, so it is left alone: %w", err)
	}
	return endAndDelete(h, name, program, 0)
}

// leftoverProgram checks that service name is a check service as
// createCheckService makes it (its own process, LocalSystem, the command
// line checkCommandLine writes for a valid SID, a program leftoverProgramOK
// accepts), and returns its program.
func leftoverProgram(h windows.Handle, name string) (string, error) {
	c, err := (&mgr.Service{Name: name, Handle: h}).Config()
	if err != nil {
		return "", fmt.Errorf("reading its configuration: %w", err)
	}
	if c.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS {
		return "", fmt.Errorf("its type is %#x, not a process of its own", c.ServiceType)
	}
	if !strings.EqualFold(c.ServiceStartName, "LocalSystem") {
		return "", fmt.Errorf("it runs as %s, not LocalSystem", c.ServiceStartName)
	}
	program, sid, ok := parseCheckCommandLine(c.BinaryPathName)
	if !ok || checkCommandLine(program, sid) != c.BinaryPathName {
		return "", fmt.Errorf("it runs %s", c.BinaryPathName)
	}
	if !leftoverProgramOK(program) {
		return "", fmt.Errorf("it runs %s, not an installed connector's program", program)
	}
	return program, nil
}

// parseCheckCommandLine splits a check service's command line into its
// program and the member's SID.
func parseCheckCommandLine(cmdline string) (program, sid string, ok bool) {
	rest, found := strings.CutPrefix(cmdline, `"`)
	if !found {
		return "", "", false
	}
	program, rest, found = strings.Cut(rest, `"`)
	if !found || program == "" {
		return "", "", false
	}
	rest, found = strings.CutPrefix(rest, " member-check --sid ")
	if !found {
		return "", "", false
	}
	sid = strings.TrimSuffix(rest, memberCheckTestArgs)
	if strings.ContainsAny(sid, ` "`) {
		return "", "", false
	}
	if _, err := windows.StringToSid(sid); err != nil {
		return "", "", false
	}
	return program, sid, true
}

// leftoverProgramOK reports whether a leftover check runs an installed
// connector's program, %ProgramFiles%\VettID\<name>\vettid-agent.exe; a
// test seam.
var leftoverProgramOK = func(program string) bool {
	pf, err := knownFolder(windows.FOLDERID_ProgramFiles)
	if err != nil {
		return false
	}
	dir := filepath.Dir(program)
	return filepath.IsAbs(program) && program == filepath.Clean(program) && strings.EqualFold(filepath.Base(program), programName) &&
		channel.ValidName(filepath.Base(dir)) && strings.EqualFold(filepath.Dir(dir), filepath.Join(pf, "VettID"))
}

// MemberCheckServicesLeft is the names of the check services there (left
// by an interrupted install, or one running now), for install, uninstall
// and status.
func MemberCheckServicesLeft() ([]string, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, fmt.Errorf("the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(h)
	all, err := (&mgr.Mgr{Handle: h}).ListServices()
	if err != nil {
		return nil, fmt.Errorf("listing the services: %w", err)
	}
	var out []string
	for _, n := range all {
		if len(n) >= len(MemberCheckPrefix) && strings.EqualFold(n[:len(MemberCheckPrefix)], MemberCheckPrefix) {
			out = append(out, n)
		}
	}
	return out, nil
}
