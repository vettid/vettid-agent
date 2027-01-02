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
	"sync"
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

// MemberCheckLimit is the check's own time limit, shorter than
// memberCheckTimeout: past it, the check stops with MemberCheckLimitCode,
// never a pass, so that one waiting for a domain controller ends even if
// the installer that started it has gone. (chosen; not in the spec)
const MemberCheckLimit = 100 * time.Second

// MemberCheckRelease is the control the installer sends the check once it
// holds the check's process: the check answers only after it, so that
// its process is held, and can be waited for, whenever a verdict comes.
// It carries nothing; only SYSTEM and administrators may send it
// (memberCheckSDDL). (chosen; not in the spec)
const MemberCheckRelease = 141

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
	codeTimeLimit     = 0x56450007 // the check's own time limit
	codeTokenBase     = 0x56460000 // | Windows' error
	codePrivilegeBase = 0x56470000 // | 1 + the privilege's place in PrivilegesRefused, | privilegeThroughGroup
	// privilegeThroughGroup marks a refused right held through one of the
	// member's groups, privilegeOwnRight one granted to the account
	// itself; neither, one found in its own token.
	privilegeThroughGroup = 0x100
	privilegeOwnRight     = 0x200
	// privilegeMicrosoftAccount marks one given to a Microsoft account's
	// SID, or a local group holding one, which may be the member's.
	privilegeMicrosoftAccount = 0x300
	// A refused logon with a substatus: | the status's Windows error << 12
	// | the substatus's, both from 1 to 0xFFF. Otherwise codeTokenBase.
	// In a take-over group: | the group's place in takeOverList << 8 |
	// how (takeOverDirectly...).
	codeTakeOverBase = 0x56480000
	codeTokenSubBase = 0x58000000
	codeTokenSubMask = 0xFF000000
	codeTokenSubMax  = 0xFFF
)

// MemberCheckLimitCode is the check's exit code at its own time limit.
const MemberCheckLimitCode = codeTimeLimit

// scmOpenList and scmList open the service manager to list the services,
// and list them (MemberCheckServicesLeft); test seams.
var (
	scmOpenList = func() (windows.Handle, error) {
		return windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	}
	scmList = func(h windows.Handle) ([]string, error) { return (&mgr.Mgr{Handle: h}).ListServices() }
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
	tgs, err := takeOverGroups()
	if err != nil {
		return fmt.Errorf("%w: the groups that can take over this computer: %v", ErrNotChecked, err)
	}
	facts, err := memberToken(name, kind)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTokenNotBuilt, err)
	}
	return checkTokenFacts(Member{Name: name, SID: sid.String()}, sid, facts, members, tgs)
}

// verdictCode is err as the check's exit code.
func verdictCode(err error) uint32 {
	var errno windows.Errno
	switch {
	case err == nil:
		return codePassed
	case errors.Is(err, ErrEntraID):
		return codeEntraID
	case errors.Is(err, ErrTakeOverGroup):
		var to takeOverError
		if errors.As(err, &to) && to.index >= 1 && to.index <= len(takeOverList) && to.how >= takeOverDirectly && to.how <= takeOverThroughAll {
			return codeTakeOverBase | uint32(to.index)<<8 | uint32(to.how)
		}
		return codeNotChecked
	case errors.Is(err, ErrAdministrator):
		return codeAdministrator
	case errors.Is(err, ErrPrivileged):
		if i := refusedPrivilege(err); i >= 0 {
			var mr msaRightError
			switch {
			case errors.As(err, &mr):
				return codePrivilegeBase | privilegeMicrosoftAccount | uint32(i+1)
			case errors.Is(err, errInOwnToken):
				return codePrivilegeBase | uint32(i+1)
			case strings.Contains(err.Error(), ", through "):
				return codePrivilegeBase | privilegeThroughGroup | uint32(i+1)
			}
			return codePrivilegeBase | privilegeOwnRight | uint32(i+1)
		}
		return codePrivileged
	case errors.Is(err, ErrTokenNotBuilt) && logonSubCode(err) != 0:
		return logonSubCode(err)
	case errors.Is(err, ErrTokenNotBuilt) && errors.As(err, &errno) && errno != 0 && uint32(errno) <= 0xFFFF:
		return codeTokenBase | uint32(errno)
	case errors.Is(err, ErrTokenNotBuilt):
		return codeTokenUnknown
	default:
		return codeNotChecked
	}
}

// logonSubCode is the verdict for a refused logon with a substatus that
// maps to a Windows error, both errors small enough for the code; 0
// otherwise.
func logonSubCode(err error) uint32 {
	var le logonError
	if !errors.As(err, &le) || le.sub == 0 {
		return 0
	}
	st, sub := uint32(le.status), uint32(le.sub)
	if st == 0 || st > codeTokenSubMax || sub > codeTokenSubMax {
		return 0
	}
	return codeTokenSubBase | st<<12 | sub
}

// refusedPrivilege is the place in PrivilegesRefused of the privilege an
// ErrPrivileged refusal names first, or -1.
func refusedPrivilege(err error) int {
	s := err.Error()
	i := strings.Index(s, ErrPrivileged.Error()+": ")
	if i < 0 {
		return -1
	}
	s = s[i+len(ErrPrivileged.Error())+2:]
	for j, p := range PrivilegesRefused {
		if strings.HasPrefix(s, p) && (len(s) == len(p) || !isWordByte(s[len(p)])) {
			return j
		}
	}
	return -1
}

func isWordByte(b byte) bool {
	return b == '_' || '0' <= b && b <= '9' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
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
	case code&0xFFFF0000 == codePrivilegeBase && code&0xFF >= 1 && int(code&0xFF) <= len(PrivilegesRefused) &&
		(code&0xFF00 == 0 || code&0xFF00 == privilegeThroughGroup || code&0xFF00 == privilegeOwnRight || code&0xFF00 == privilegeMicrosoftAccount):
		p := PrivilegesRefused[code&0xFF-1]
		switch code & 0xFF00 {
		case privilegeMicrosoftAccount:
			// Which SID and group are not carried.
			return msaRightError{Right: p}
		case privilegeThroughGroup:
			return fmt.Errorf("%w: %s, through one of its groups", ErrPrivileged, p)
		case privilegeOwnRight:
			return fmt.Errorf("%w: %s", ErrPrivileged, p)
		}
		return fmt.Errorf("%w: %s, %w", ErrPrivileged, p, errInOwnToken)
	case code&0xFFFF0000 == codeTakeOverBase:
		idx, how := int(code>>8&0xFF), int(code&0xFF)
		if idx < 1 || idx > len(takeOverList) || how < takeOverDirectly || how > takeOverThroughAll {
			return fmt.Errorf("%w: the check of the member's own token gave no verdict (code %#x)", ErrNotChecked, code)
		}
		// What to remove is left unnamed (""), except the account
		// itself: nameTakeOver names it where it is known.
		to := takeOverError{Group: takeOverList[idx-1].label, index: idx, how: how}
		switch how {
		case takeOverDirectly:
			to.Detail, to.What = "directly", "the account"
		case takeOverThroughOwn:
			to.Detail = "through one of its groups"
		case takeOverThroughSign:
			to.Detail = "through a group that accounts are in by how they sign in or run"
		case takeOverThroughAll:
			to.Detail = "through a group every account is in"
		}
		return to
	case code == codeTimeLimit:
		return fmt.Errorf("%w: the check of the member's own token reached its own time limit (%s)", ErrNotChecked, MemberCheckLimit)
	case code == codeEntraID:
		return ErrEntraID
	case code == codeTokenUnknown:
		return fmt.Errorf("%w: Windows gave no error code", ErrTokenNotBuilt)
	case code&codeTokenSubMask == codeTokenSubBase && code>>12&codeTokenSubMax != 0 && code&codeTokenSubMax != 0:
		st, sub := code>>12&codeTokenSubMax, code&codeTokenSubMax
		return fmt.Errorf("%w: %w", ErrTokenNotBuilt, windowsError{code: st, err: windows.Errno(st), sub: sub, subErr: windows.Errno(sub)})
	case code&0xFFFF0000 == codeTokenBase:
		return fmt.Errorf("%w: %w", ErrTokenNotBuilt, windowsError{code: code & 0xFFFF, err: windows.Errno(code & 0xFFFF)})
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
// Install, Upgrade and Repair call it themselves. note says what else
// the person should know, if anything (a check service Windows still
// lists after it was deleted).
func CheckMemberToken(m Member, program string) (note string, err error) {
	sid, err := windows.StringToSid(m.SID)
	if err != nil {
		return "", fmt.Errorf("%w: the account's SID: %v", ErrNotChecked, err)
	}
	if entraAccount(sid) {
		return "", fmt.Errorf("%w: %s", ErrEntraID, m.Name)
	}
	local, err := localAccountDomain()
	if err != nil {
		return "", fmt.Errorf("%w: this computer's accounts: %v", ErrNotChecked, err)
	}
	if inDomain(sid, local) {
		return "", nil
	}
	code, note, err := memberCheckRun(program, sid.String())
	if err != nil {
		return note, fmt.Errorf("%w: the check of the member's own token: %v", ErrNotChecked, err)
	}
	if err := verdictError(code); err != nil {
		return note, nameTakeOver(err, m, local)
	}
	// The check read the account by its SID: the name must still be the
	// member's.
	return note, bound(sid, m.Name)
}

// nameTakeOver fills in a take-over refusal from the check service with
// what this computer says: the group's name as Windows gives it, the
// member's name, and the domain group of the take-over group's members
// it is in it through, when the group holds just one (otherwise each of
// them is named). Any other error is returned as it is.
func nameTakeOver(err error, m Member, local *windows.SID) error {
	var to takeOverError
	if !errors.As(err, &to) {
		return err
	}
	if to.how == takeOverDirectly {
		to.What = m.Name
	}
	tgs, terr := takeOverGroups()
	if terr != nil {
		return to
	}
	for _, g := range tgs {
		if g.Index != to.index {
			continue
		}
		to.Group = g.Name
		// A group every account, or every one that signs in a certain
		// way, is in: named when the group holds just one of the kind the
		// verdict names, so that it is the one. Through one of its own
		// groups: never named, as which one is not known here.
		if to.how != takeOverThroughSign && to.how != takeOverThroughAll {
			break
		}
		var found []*windows.SID
		var why string
		for _, s := range g.Members {
			if how, w := takeOverClass(s, nil); how == to.how {
				found, why = append(found, s), w
			}
		}
		if len(found) == 1 {
			named := takeOverThrough(g, to.how, found[0], why)
			to.Detail, to.What, to.MSA = named.Detail, named.What, named.MSA
		}
	}
	return to
}

// errInOwnToken marks a refused right found in the member's own token,
// not through one of its groups' rights.
var errInOwnToken = errors.New("in its own token")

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
// its service-specific exit code. Its process is opened once it runs,
// and checked to be program; only then is the check told it may answer
// (MemberCheckRelease), so that the process is held, and waited for,
// whenever a verdict comes. It is ended if it still runs at the time
// limit. The service is deleted on every path, and waited for until it
// and its process are gone; one Windows still lists after that is
// named in note. Leftovers of earlier runs are removed first.
func runMemberCheckService(program, sid string) (code uint32, note string, err error) {
	note, err = RemoveMemberCheckService()
	if err != nil {
		return 0, note, fmt.Errorf("a check service left from before: %w", err)
	}
	name, err := newCheckName()
	if err != nil {
		return 0, note, err
	}
	h, err := createCheckService(name, checkCommandLine(program, sid))
	if err != nil {
		return 0, note, err
	}
	var proc windows.Handle // the check's process, once it runs and is checked
	err = func() error {
		if err := windows.StartService(h, 0, nil); err != nil {
			return fmt.Errorf("starting the check: %w", err)
		}
		var err error
		code, err = awaitVerdict(h, program, time.Now().Add(memberCheckTimeout), &proc)
		return err
	}()
	rnote, rerr := endAndDelete(h, name, program, proc)
	note = joinNote(note, rnote)
	if rerr != nil {
		err = errors.Join(err, fmt.Errorf("removing the check service %s: %w", name, rerr))
	}
	if err != nil {
		return 0, note, err
	}
	return code, note, nil
}

// awaitVerdict waits for check service h, started, to stop with its
// verdict, until deadline: its process, once it runs, is opened and
// checked to be program (openCheckProcess) into *proc, and only then is
// the check told it may answer. A verdict read after deadline, or from a
// service that stopped before its process was held, is not taken.
func awaitVerdict(h windows.Handle, program string, deadline time.Time, proc *windows.Handle) (uint32, error) {
	for {
		st, err := serviceStatus(h)
		if err != nil {
			return 0, fmt.Errorf("the check's status: %w", err)
		}
		// The time limit once the status is read: a verdict read
		// after it is not taken.
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("the check did not end within %s", memberCheckTimeout)
		}
		if *proc == 0 && st.CurrentState == windows.SERVICE_RUNNING && st.ProcessId != 0 {
			if *proc, err = openCheckProcess(h, st.ProcessId, program); err != nil {
				return 0, err
			}
			if *proc != 0 {
				var ss windows.SERVICE_STATUS
				if err := releaseCheck(h, &ss); err != nil {
					return 0, fmt.Errorf("telling the check it may answer: %w", err)
				}
			}
		}
		if st.CurrentState == windows.SERVICE_STOPPED {
			if *proc == 0 {
				// It stopped before it was told it may answer: a crash
				// or a stop, never a verdict.
				return 0, fmt.Errorf("the check ended without a verdict, before its process was held (Windows code %d)", st.Win32ExitCode)
			}
			if st.Win32ExitCode != uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) {
				return 0, fmt.Errorf("the check ended without a verdict (Windows code %d)", st.Win32ExitCode)
			}
			return st.ServiceSpecificExitCode, nil
		}
		if *proc == 0 {
			time.Sleep(20 * time.Millisecond)
		} else {
			time.Sleep(200 * time.Millisecond)
		}
	}
}

// serviceStatus is queryStatus; a test seam.
var serviceStatus = queryStatus

// releaseCheck tells check service h that it may answer; a test seam.
var releaseCheck = func(h windows.Handle, ss *windows.SERVICE_STATUS) error {
	return windows.ControlService(h, MemberCheckRelease, ss)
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
		st, err := serviceStatus(h)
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

// openCheckProcess opens process pid of the check service h and checks
// that it runs program. The service is queried again once the process is
// open: unless it is then running or paused with the same process ID,
// what was opened may be another process, so it is closed again and 0
// returned with no error, for the caller to try again. A process that is
// not program is left alone, and named in the error.
func openCheckProcess(h windows.Handle, pid uint32, program string) (windows.Handle, error) {
	p, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	st, serr := serviceStatus(h)
	if serr != nil {
		if err == nil {
			windows.CloseHandle(p)
		}
		return 0, fmt.Errorf("its status: %w", serr)
	}
	if (st.CurrentState != windows.SERVICE_RUNNING && st.CurrentState != windows.SERVICE_PAUSED) || st.ProcessId != pid {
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
// A service Windows still lists once its process has ended and its
// deletion was accepted (a program holds it open) is no error: note
// names it, and it goes when that program closes it.
func endAndDelete(h windows.Handle, name, program string, proc windows.Handle) (note string, err error) {
	var errs []error
	if proc == 0 {
		var err error
		if proc, err = findCheckProcess(h, program); err != nil {
			errs = append(errs, err)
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
		return "", errors.Join(errs...)
	}
	err = deleteCheckService(h)
	windows.CloseServiceHandle(h)
	marked := errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE)
	if err != nil && !marked {
		return "", err
	}
	// One an earlier run already marked for deletion is not waited for
	// again: each later install would wait the whole bound.
	var gone bool
	if marked {
		there, err := serviceExists(name)
		if err != nil {
			return "", err
		}
		gone = !there
	} else if gone, err = waitGone(name); err != nil {
		return "", err
	}
	if !gone {
		note = fmt.Sprintf("The member-check service %s is marked for deletion, but Windows still lists it; it goes once nothing holds it open, or at the next restart.", name)
	}
	return note, nil
}

// findCheckProcess is the process of check service h, once h is settled,
// opened and checked to be program (openCheckProcess), trying again
// within memberCheckSettle; 0 if the service is stopped.
func findCheckProcess(h windows.Handle, program string) (windows.Handle, error) {
	deadline := time.Now().Add(memberCheckSettle)
	for {
		st, err := settled(h)
		if err != nil {
			return 0, err
		}
		if st.CurrentState == windows.SERVICE_STOPPED {
			return 0, nil
		}
		// Running or paused with no process ID: not confirmed, so not
		// taken as ended; asked again.
		if st.ProcessId != 0 {
			p, err := openCheckProcess(h, st.ProcessId, program)
			if err != nil || p != 0 {
				return p, err
			}
		}
		if time.Now().After(deadline) {
			if st.ProcessId == 0 {
				return 0, fmt.Errorf("it is in state %d with no process ID, so its process could not be confirmed within %s", st.CurrentState, memberCheckSettle)
			}
			return 0, fmt.Errorf("its process could not be confirmed within %s", memberCheckSettle)
		}
		time.Sleep(100 * time.Millisecond)
	}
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

// deleteCheckService is windows.DeleteService; a test seam.
var deleteCheckService = windows.DeleteService

// waitGone waits, within memberCheckSettle, until service name is no
// longer there: a deleted service goes once it is stopped and every
// handle to it is closed. It reports whether it went.
func waitGone(name string) (bool, error) {
	deadline := time.Now().Add(memberCheckSettle)
	for {
		there, err := serviceExists(name)
		if err != nil {
			return false, err
		}
		if !there {
			return true, nil
		}
		if time.Now().After(deadline) {
			return false, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// RemoveMemberCheckService removes the check services earlier installs
// left, if any: each found by MemberCheckPrefix, checked to be the
// connector's check (leftoverProgram), its process ended, the service
// deleted and waited for until gone (one still listed is named in note).
// A service of that name that is not the connector's check is left
// alone, and named in the error.
func RemoveMemberCheckService() (note string, err error) {
	names, err := checkServicesLeft()
	if err != nil {
		return "", err
	}
	var errs []error
	for _, n := range names {
		nt, err := removeLeftCheckService(n)
		if nt != "" && notedBefore(n) {
			nt = "" // said once already, by an earlier call
		}
		note = joinNote(note, nt)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n, err))
		}
	}
	return note, errors.Join(errs...)
}

// checkServicesLeft and removeLeftCheckService are
// MemberCheckServicesLeft and removeLeftover; test seams.
var (
	checkServicesLeft      = MemberCheckServicesLeft
	removeLeftCheckService = removeLeftover
)

// notedServices is the check services a note has named in the install,
// upgrade or repair under way (nil outside one): an install removes
// leftovers, then its own check does again, and a service still listed
// is named once in it. A new operation names it again.
var (
	notedMu       sync.Mutex
	notedServices map[string]bool
)

// beginNotes starts an operation's record of the services named; the
// function it returns ends it, putting back the one before.
func beginNotes() (end func()) {
	notedMu.Lock()
	defer notedMu.Unlock()
	prev := notedServices
	notedServices = map[string]bool{}
	return func() {
		notedMu.Lock()
		defer notedMu.Unlock()
		notedServices = prev
	}
}

// notedBefore reports whether a note in this operation named the service
// name already, and records that one does now. Outside an operation it
// is always false.
func notedBefore(name string) bool {
	notedMu.Lock()
	defer notedMu.Unlock()
	if notedServices == nil {
		return false
	}
	if notedServices[name] {
		return true
	}
	notedServices[name] = true
	return false
}

func removeLeftover(name string) (string, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "", fmt.Errorf("the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(m)
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	h, err := windows.OpenService(m, p, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG|windows.DELETE)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	program, err := leftoverProgram(h, name)
	if err != nil {
		windows.CloseServiceHandle(h)
		return "", fmt.Errorf("not the connector's member check, so it is left alone: %w", err)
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
	h, err := scmOpenList()
	if err != nil {
		return nil, fmt.Errorf("the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(h)
	all, err := scmList(h)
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
