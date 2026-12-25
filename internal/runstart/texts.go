// Package runstart starts a run in the separate-account mode on Windows
// (AGENT-SEPARATE-ACCOUNT §2 "How a run starts", steps 1 to 9, and §3
// (a) to (f)): the service's side of a run, around the launcher
// (internal/launcher). This file is the part that is the same on every
// system: the service's step names, the §11 <step> name each maps to,
// and what the member is told.
package runstart

import (
	"fmt"
	"strconv"

	"github.com/vettid/vettid-agent/internal/launcher"
)

// The service's own steps (AGENT-SEPARATE-ACCOUNT §2, §3 (a), "The setup
// steps before the launcher starts" and the checks after its report).
// A refusal at a launcher step carries the launcher's step name
// (launcher.Step*) instead.
const (
	StepJob             = "job"                // the job with its UI limits
	StepOutputPipes     = "output_pipes"       // the standard handles' pipes
	StepSignIn          = "sign_in"            // LogonUser
	StepTokenLogonSID   = "token_logon_sid"    // the token's one logon SID
	StepDesktop         = "desktop"            // the run's desktop
	StepStation         = "station_entry"      // the run's window-station entry
	StepDefaultList     = "token_default_list" // the token's default list
	StepRunGrant        = "run_grant"          // a run folder's grant, or key/'s creation
	StepReportPipe      = "report_pipe"        // its creation, or a client not the launcher
	StepSecretPipe      = "secret_pipe"        // its creation, or a client not the launcher
	StepTaskDeny        = "task_deny"          // the runner not denied scheduled tasks, or not read
	StepHive            = "hive"               // the runner's hive found loaded, or not read
	StepRecord          = "record"             // the durable record
	StepLauncherStart   = "launcher_start"     // CreateProcessAsUser of the launcher
	StepLauncherJob     = "launcher_job"       // IsProcessInJob of the launcher
	StepLauncherResume  = "launcher_resume"    // its ResumeThread count
	StepLauncherReport  = "launcher_report"    // no report, or a logon SID that differs
	StepSecretWrite     = "secret_write"       // the value's write to the secret pipe
	StepLauncherExit    = "launcher_exit"      // an exit code other than 0
	StepLauncherGone    = "launcher_gone"      // not confirmed gone (§2 step 9)
	StepKeyEntry        = "key_entry"          // the key/ entry removal
	StepProgramIDs      = "program_ids"        // the program's process and thread ids
	StepProgramJob      = "program_job"        // the job holding exactly the program
	StepProgramImage    = "program_image"      // the program's image
	StepSecretGrant     = "secret_grant"       // the file secret's grant, or its writing
	StepCwdBeforeResume = "cwd_before_resume"  // CwdBeforeResume
	StepProgramResume   = "program_resume"     // the program's ResumeThread count
	StepCwdAfterResume  = "cwd_after_resume"   // CwdAfterResume
	StepCwdOutside      = "cwd_outside"        // the held folder's final path outside Spec.CwdWithin
	StepReadOnlyWrite   = "readonly_write"     // a read-only cwd the program's token may write
	StepCwdCase         = "cwd_case"           // the held folder in Spec.CwdEntry or CwdShared only if case is ignored
)

// The §11 <step> names the service's steps map to, beyond the
// launcher's (launcher.Class*).
const (
	ClassJob        = "the job with its assignment and UI limits"
	ClassDesktop    = "the desktop"
	ClassStation    = "the station entry"
	ClassReportPipe = "the report pipe"
	ClassOutput     = "the output pipes"
	ClassIDs        = "the ids"
	ClassTheJob     = "the job"
	ClassResume     = "the resume"
)

// serviceClass maps the service's steps to their §11 <step> names
// (AGENT-SEPARATE-ACCOUNT §3, "The step names").
var serviceClass = map[string]string{
	StepJob:             ClassJob,
	StepOutputPipes:     ClassOutput,
	StepTokenLogonSID:   launcher.ClassAccessList,
	StepDesktop:         ClassDesktop,
	StepStation:         ClassStation,
	StepDefaultList:     launcher.ClassAccessList,
	StepRunGrant:        launcher.ClassAccessList,
	StepReportPipe:      ClassReportPipe,
	StepSecretPipe:      launcher.ClassStart,
	StepRecord:          launcher.ClassStart, // (chosen; not in the spec)
	StepLauncherStart:   launcher.ClassStart,
	StepLauncherJob:     ClassJob,
	StepLauncherResume:  ClassResume,
	StepLauncherReport:  launcher.ClassReport,
	StepSecretWrite:     launcher.ClassStart,
	StepLauncherExit:    launcher.ClassLock,
	StepLauncherGone:    launcher.ClassLock,
	StepKeyEntry:        launcher.ClassAccessList,
	StepProgramIDs:      ClassIDs,
	StepProgramJob:      ClassTheJob,
	StepProgramImage:    launcher.ClassImage,
	StepSecretGrant:     launcher.ClassAccessList,
	StepCwdBeforeResume: ClassResume,
	StepProgramResume:   ClassResume,
	StepCwdAfterResume:  ClassResume,
	StepCwdOutside:      launcher.ClassCwd,
	StepReadOnlyWrite:   launcher.ClassCwd,
	StepCwdCase:         launcher.ClassCwd,
}

// Class is the §11 <step> name of a failed step, the service's or the
// launcher's. The sign-in and the hive have texts of their own, not a
// <step> name; for them Class is "". So has the scheduled-task deny.
func Class(step string) string {
	switch step {
	case StepSignIn, StepHive, StepTaskDeny:
		return ""
	}
	if c, ok := serviceClass[step]; ok {
		return c
	}
	return launcher.StepClass(step)
}

// TextStopped is AGENT-PLAN §11 "A program stopped just after it
// started" (owner approval GC #24165), shown in place of the safe-start
// text with "the resume" when the check after the resume ends a program
// that has started.
const TextStopped = "The program was stopped just after it started: VettID could not confirm it was running in the approved folder. It may have done some work before it was stopped."

// TextBecameLink is AGENT-PLAN §11 "The working folder became a link"
// (owner approval GC #24165), shown on the run's result when the check
// at the run's end finds the held folder a redirecting reparse point.
const TextBecameLink = "During this run, the working folder was changed into a link to another folder. The program may have read or written files there. Check the folder before you use this run's results."

// TextSignIn is AGENT-PLAN §11 "The run account could not sign in", with
// %s for the reason (SignInReason).
const TextSignIn = "The account the program runs in could not sign in: %s. Tell your administrator."

// SignInReason is the reason TextSignIn names for a LogonUser error
// number (AGENT-PLAN §11; the 1385 reason is the owner's a on GC
// #22441; 1058 takes the "Windows error" form on this path).
func SignInReason(code uint32) string {
	switch code {
	case 1385:
		return "the runner account isn't allowed to sign in as a batch job (the batch sign-in right is missing). Reinstall the connector to grant it"
	case 1330:
		return "its password has expired"
	case 1909:
		return "it is locked out"
	case 1326:
		return "its password is wrong"
	case 1907:
		return "its password must be changed"
	default:
		return "Windows error " + strconv.FormatUint(uint64(code), 10)
	}
}

// MemberText is what the member is told for a run refused at step: the
// working-folder texts for their two steps, TextStopped for the check
// after the resume, the sign-in text (with code, LogonUser's error
// number) for the sign-in, and the safe-start text with the step's §11
// name otherwise. For a loaded hive, and for a runner not denied
// scheduled tasks, no text is approved yet (owed to the owner:
// AGENT-SEPARATE-ACCOUNT §2 step 6; AGENT-PLAN A3.10c): ok is false and
// the caller says nothing more than that the run was refused.
func MemberText(step string, code uint32) (text string, ok bool) {
	switch step {
	case StepHive, StepTaskDeny:
		return "", false
	case StepSignIn:
		return fmt.Sprintf(TextSignIn, SignInReason(code)), true
	case StepCwdAfterResume:
		return TextStopped, true
	case launcher.StepCwdEntriesBusy, launcher.StepCwdEntriesDenied:
		return launcher.MemberText(step), true
	}
	return fmt.Sprintf(launcher.TextStartedSafely, Class(step)), true
}
