//go:build windows

package install

import (
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The check of a domain member's own token runs as SYSTEM: Windows makes
// the S4U logon of a domain account only for a domain account or SYSTEM
// (LsaLogonUser, KERB_S4U_LOGON), and the installer may be a local
// administrator. So the installer runs it in a service of its own for a
// moment (the lead's call a, GC #35420): the installed copy of the
// program, in its administrator-only folder, started on demand as
// LocalSystem with the member's SID as its only input. It makes the
// logon, checks the token, and answers only by its exit code; the token
// never leaves it. The installer then deletes the service, on every path.
// A leftover of an interrupted install is removed at the next install
// and at uninstall.

// MemberCheckService is the check's service name.
const MemberCheckService = "vettid-agent-member-check"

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
// administrators only (the lead's call, GC #35420).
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
		return fmt.Errorf("%w: %w", ErrTokenNotBuilt, windows.Errno(code&0xFFFF))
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

// runMemberCheckService creates the check service for program and sid,
// starts it, waits for it to stop within memberCheckTimeout, and returns
// its service-specific exit code. The service is deleted on every path,
// and a process still running at the time limit is ended. A leftover of
// an earlier run is removed first.
func runMemberCheckService(program, sid string) (uint32, error) {
	if err := RemoveMemberCheckService(); err != nil {
		return 0, fmt.Errorf("a check service left from before: %w", err)
	}
	h, err := createCheckService(program, sid)
	if err != nil {
		return 0, err
	}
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
			time.Sleep(200 * time.Millisecond)
		}
	}()
	if rerr := endAndDelete(h); rerr != nil {
		err = errors.Join(err, fmt.Errorf("removing the check service: %w", rerr))
	}
	windows.CloseServiceHandle(h)
	if err != nil {
		return 0, err
	}
	return code, nil
}

// createCheckService creates the check service, not started: on demand,
// as LocalSystem, the program's path quoted, its access list
// memberCheckSDDL. On a failure it is deleted again.
func createCheckService(program, sid string) (windows.Handle, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_CREATE_SERVICE)
	if err != nil {
		return 0, fmt.Errorf("the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(m)
	u := func(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
	cmdline := `"` + program + `" member-check --sid ` + sid + memberCheckTestArgs
	h, err := windows.CreateService(m, u(MemberCheckService), u("VettID agent connector: member check"),
		windows.SERVICE_ALL_ACCESS, windows.SERVICE_WIN32_OWN_PROCESS, windows.SERVICE_DEMAND_START,
		windows.SERVICE_ERROR_NORMAL, u(cmdline), nil, nil, nil, nil, nil) // nil account: LocalSystem
	if err != nil {
		return 0, fmt.Errorf("creating the check service: %w", err)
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

// endAndDelete ends the service's process if it still runs, and deletes
// the service.
func endAndDelete(h windows.Handle) error {
	var errs []error
	if st, err := queryStatus(h); err != nil {
		errs = append(errs, err)
	} else if st.CurrentState != windows.SERVICE_STOPPED && st.ProcessId != 0 {
		p, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, st.ProcessId)
		if err == nil {
			err = windows.TerminateProcess(p, 1)
			if err == nil {
				_, err = windows.WaitForSingleObject(p, 10_000)
			}
			windows.CloseHandle(p)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("ending its process %d: %w", st.ProcessId, err))
		}
	}
	if err := windows.DeleteService(h); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// RemoveMemberCheckService removes a check service left by an earlier
// install, if there is one: its process ended, the service deleted.
func RemoveMemberCheckService() error {
	exists, err := MemberCheckServiceLeft()
	if err != nil || !exists {
		return err
	}
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return fmt.Errorf("the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(m)
	name, _ := windows.UTF16PtrFromString(MemberCheckService)
	h, err := windows.OpenService(m, name, windows.SERVICE_QUERY_STATUS|windows.DELETE)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)
	return endAndDelete(h)
}

// MemberCheckServiceLeft reports whether a check service is there (left
// by an interrupted install, or one running now), for check and status.
func MemberCheckServiceLeft() (bool, error) {
	return serviceExists(MemberCheckService)
}
