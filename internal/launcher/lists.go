// Package launcher is the run starter of the separate-account mode on
// Windows (AGENT-SEPARATE-ACCOUNT §3 (b)–(f), AGENT-PLAN A3.10c): a
// GUI-subsystem program the service starts as the runner, on the runner's
// batch logon, which locks its own token, builds the program's restricted
// token, opens and holds the run's working folder, starts the program
// suspended and reports to the service, then exits. The service resumes
// the program only after the launcher is gone.
//
// This file holds the access lists the launcher sets or gives, as SDDL,
// and the step names of its report; they are platform-free so they can
// be read and tested anywhere.
package launcher

import (
	"fmt"
	"strconv"
	"strings"
)

// The access masks named by the lists below.
const (
	// TokenAllAccess is TOKEN_ALL_ACCESS.
	TokenAllAccess = 0xf01ff
	// TokenQuery is TOKEN_QUERY.
	TokenQuery = 0x8
	// ServiceInDefaultList is SYNCHRONIZE, PROCESS_TERMINATE and
	// PROCESS_QUERY_LIMITED_INFORMATION: the service's entry in the
	// program token's default list.
	ServiceInDefaultList = 0x101001
	// ServiceOnProgramProcess is ServiceInDefaultList with PROCESS_VM_READ
	// and PROCESS_DUP_HANDLE, for the working-folder checks around the
	// resume (0.1.7, §3 (c)): the service's entry on the program's process.
	ServiceOnProgramProcess = 0x101051
	// ServiceOnProgramThread is SYNCHRONIZE,
	// THREAD_QUERY_LIMITED_INFORMATION and THREAD_SUSPEND_RESUME: the
	// service's entry on the program's first thread.
	ServiceOnProgramThread = 0x100802
	// ReadOnlyWriteRights are the rights on the working folder that refuse
	// a run whose folder is read-only (AGENT-PLAN §4.9): FILE_ADD_FILE,
	// FILE_ADD_SUBDIRECTORY, FILE_WRITE_EA, FILE_DELETE_CHILD,
	// FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC and WRITE_OWNER.
	ReadOnlyWriteRights = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000
)

// sidParts parses a SID in string form, S-1-<authority>(-<subauthority>)+:
// decimal digits only, an authority below 2^48, one to 15 subauthorities
// each below 2^32. It returns the subauthorities.
func sidParts(s string) ([]uint32, bool) {
	rest, ok := strings.CutPrefix(s, "S-1-")
	if !ok {
		return nil, false
	}
	f := strings.Split(rest, "-")
	if len(f) < 2 || len(f) > 16 {
		return nil, false
	}
	for _, x := range f {
		if x == "" || strings.Trim(x, "0123456789") != "" || (len(x) > 1 && x[0] == '0') {
			return nil, false // digits only, no leading zero: one spelling per SID
		}
	}
	if a, err := strconv.ParseUint(f[0], 10, 48); err != nil || a >= 1<<48 {
		return nil, false
	}
	subs := make([]uint32, 0, len(f)-1)
	for _, x := range f[1:] {
		v, err := strconv.ParseUint(x, 10, 32)
		if err != nil {
			return nil, false
		}
		subs = append(subs, uint32(v))
	}
	return subs, true
}

// ValidSID reports whether s is a SID in string form.
func ValidSID(s string) bool {
	_, ok := sidParts(s)
	return ok
}

// ValidLogonSID reports whether s is a logon SID (S-1-5-5-x-y).
func ValidLogonSID(s string) bool {
	subs, ok := sidParts(s)
	return ok && strings.HasPrefix(s, "S-1-5-") && len(subs) == 3 && subs[0] == 5
}

// OwnTokenLock is the launcher's own token's list after its lock (§3
// (b)): SYSTEM full, and TOKEN_QUERY to OWNER RIGHTS and to
// Administrators (for the elevated sweep).
func OwnTokenLock() string {
	return fmt.Sprintf("D:P(A;;%#x;;;SY)(A;;%#x;;;OW)(A;;%#x;;;BA)", TokenAllAccess, TokenQuery, TokenQuery)
}

// ProgramDefaultList is the program token's default access list (§3
// (c)): the run's logon SID and SYSTEM full, the service
// 0x101001, Administrators TOKEN_QUERY and OWNER RIGHTS SYNCHRONIZE only.
func ProgramDefaultList(logon, service string) string {
	return fmt.Sprintf("D:(A;;GA;;;%s)(A;;GA;;;SY)(A;;%#x;;;%s)(A;;%#x;;;BA)(A;;0x100000;;;OW)",
		logon, ServiceInDefaultList, service, TokenQuery)
}

// ProgramTokenList is the program token's own list, set on the restricted
// token and read back from the program's primary token (§3 (c)).
func ProgramTokenList(logon string) string {
	return fmt.Sprintf("D:P(A;;%#x;;;SY)(A;;%#x;;;%s)(A;;%#x;;;OW)(A;;%#x;;;BA)",
		TokenAllAccess, TokenAllAccess, logon, TokenQuery, TokenQuery)
}

// ProgramProcessList is the program's process list, given at its
// creation (§3 (c)).
func ProgramProcessList(logon, service string) string {
	return fmt.Sprintf("D:P(A;;0x1fffff;;;%s)(A;;0x1fffff;;;SY)(A;;%#x;;;%s)(A;;0x100000;;;OW)",
		logon, ServiceOnProgramProcess, service)
}

// ProgramThreadList is the program's first thread's list, given at its
// creation (§3 (c)).
func ProgramThreadList(logon, service string) string {
	return fmt.Sprintf("D:P(A;;0x1fffff;;;%s)(A;;0x1fffff;;;SY)(A;;%#x;;;%s)(A;;0x100800;;;OW)",
		logon, ServiceOnProgramThread, service)
}

// KeyFileList is the runner-owned key file's list (§2): read for the
// runner's user SID only, protected.
func KeyFileList(runner string) string {
	return fmt.Sprintf("D:P(A;;FR;;;%s)", runner)
}

// The launcher's steps, in its order (§3 (f)), as its report names them.
const (
	StepTokenOpen        = "token_open"
	StepLogonSID         = "logon_sid"
	StepTokenLock        = "token_lock"
	StepRestrictedToken  = "restricted_token"
	StepProgramDefault   = "program_default_list"
	StepProgramTokenList = "program_token_list"
	StepCwd              = "cwd"
	StepCwdRights        = "cwd_rights"
	StepCwdList          = "cwd_list"
	StepCwdEntriesBusy   = "cwd_entries_busy"
	StepCwdEntriesDenied = "cwd_entries_denied"
	StepReadOnlyCheck    = "readonly_check"
	StepSecretRead       = "secret_read"
	StepKeyWrite         = "key_write"
	StepImage            = "image"
	StepProgramStart     = "program_start"
	StepCwdHandle        = "cwd_handle"
	StepTokenReadBack    = "program_token_readback"
	StepReport           = "report"
)

// knownSteps are the step names a report may carry.
var knownSteps = map[string]bool{
	StepTokenOpen: true, StepLogonSID: true, StepTokenLock: true, StepRestrictedToken: true,
	StepProgramDefault: true, StepProgramTokenList: true, StepCwd: true, StepCwdRights: true, StepCwdList: true, StepCwdEntriesBusy: true, StepCwdEntriesDenied: true, StepReadOnlyCheck: true,
	StepSecretRead: true, StepKeyWrite: true, StepImage: true, StepProgramStart: true,
	StepCwdHandle: true, StepTokenReadBack: true, StepReport: true,
}

// The <step> names of AGENT-PLAN §11's "The program could not be started
// safely (<step>)." that the launcher's steps map to (§3, "The step
// names").
const (
	ClassAccessList = "an access list"
	ClassLock       = "the lock"
	ClassStart      = "the start"
	ClassRestricted = "the restricted token"
	ClassImage      = "the image"
	ClassCwd        = "the working folder"
	ClassCwdInUse   = "the working folder in use"
	ClassCwdDenied  = "the working folder not openable"
	ClassReport     = "the launcher's report"
)

// TextEntriesBusy is AGENT-PLAN §11's "Working folder in use", what the
// member is told for a run refused at StepCwdEntriesBusy (class
// ClassCwdInUse), in place of the "could not be started safely" text
// (owner decision a, GC #24215).
const TextEntriesBusy = "The program could not start: files in its working folder are held open by another program. Close the other program and try again."

// TextEntriesDenied is AGENT-PLAN §11's "Working folder not openable",
// what the member is told for a run refused at StepCwdEntriesDenied
// (class ClassCwdDenied), in place of the "could not be started safely"
// text (owner decision a, GC #24385).
const TextEntriesDenied = "The program could not start: it cannot open any file in its working folder. Check the folder's permissions and try again."

// TextStartedSafely is AGENT-PLAN §11's "The program could not be
// started safely", with %s for the <step> name (StepClass).
const TextStartedSafely = "The program could not be started safely (%s)."

// MemberText is what the member is told for a run refused at a launcher
// step: TextEntriesBusy and TextEntriesDenied for the two steps that have
// their own texts, never the safe-start text, and TextStartedSafely with
// the step's §11 name for any other.
func MemberText(step string) string {
	switch step {
	case StepCwdEntriesBusy:
		return TextEntriesBusy
	case StepCwdEntriesDenied:
		return TextEntriesDenied
	default:
		return fmt.Sprintf(TextStartedSafely, StepClass(step))
	}
}

// StepClass is the §11 <step> name of a failed launcher step. A step the
// spec does not name is "the start", the step the program was never
// started by; the held folder's duplicate into the program is "the
// start" (AGENT-PLAN 0.1.27).
func StepClass(step string) string {
	switch step {
	case StepLogonSID, StepProgramDefault, StepProgramTokenList, StepTokenReadBack, StepCwdRights:
		return ClassAccessList
	case StepTokenOpen, StepTokenLock:
		return ClassLock
	case StepRestrictedToken:
		return ClassRestricted
	case StepImage:
		return ClassImage
	case StepCwd, StepReadOnlyCheck:
		return ClassCwd
	case StepCwdEntriesBusy:
		return ClassCwdInUse
	case StepCwdEntriesDenied:
		return ClassCwdDenied
	case StepReport:
		return ClassReport
	default:
		return ClassStart
	}
}
