package runstart

import (
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/launcher"
)

// TestClass: every service step maps to a §11 <step> name of the
// approved list, but the sign-in and the hive, which have texts of their
// own; the launcher's steps keep the launcher's mapping.
func TestClass(t *testing.T) {
	approved := map[string]bool{
		ClassJob: true, ClassDesktop: true, ClassStation: true, ClassReportPipe: true, ClassOutput: true,
		ClassIDs: true, ClassTheJob: true, ClassResume: true,
		launcher.ClassAccessList: true, launcher.ClassLock: true, launcher.ClassStart: true,
		launcher.ClassRestricted: true, launcher.ClassImage: true, launcher.ClassReport: true,
		launcher.ClassCwd: true,
	}
	for step := range serviceClass {
		if c := Class(step); !approved[c] {
			t.Errorf("Class(%q) = %q, not an approved <step> name", step, c)
		}
	}
	for _, step := range []string{StepSignIn, StepHive, StepTaskDeny} {
		if c := Class(step); c != "" {
			t.Errorf("Class(%q) = %q, want none", step, c)
		}
	}
	for _, step := range []string{launcher.StepCwdRights, launcher.StepCwdEntriesBusy, launcher.StepTokenLock} {
		if Class(step) != launcher.StepClass(step) {
			t.Errorf("Class(%q) = %q, the launcher's is %q", step, Class(step), launcher.StepClass(step))
		}
	}
	for step, want := range map[string]string{
		StepLauncherGone: launcher.ClassLock, StepLauncherExit: launcher.ClassLock,
		StepLauncherReport: launcher.ClassReport, StepLauncherJob: ClassJob,
		StepKeyEntry: launcher.ClassAccessList, StepRunGrant: launcher.ClassAccessList,
		StepCwdBeforeResume: ClassResume, StepProgramImage: launcher.ClassImage,
	} {
		if got := Class(step); got != want {
			t.Errorf("Class(%q) = %q, want %q", step, got, want)
		}
	}
}

// TestMemberText: AGENT-PLAN §11's texts, character for character, and
// which step shows which.
func TestMemberText(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{TextStopped, "The program was stopped just after it started: VettID could not confirm it was running in the approved folder. It may have done some work before it was stopped."},
		{TextBecameLink, "During this run, the working folder was changed into a link to another folder. The program may have read or written files there. Check the folder before you use this run's results."},
		{TextSignIn, "The account the program runs in could not sign in: %s. Tell your administrator."},
	} {
		if c.got != c.want {
			t.Errorf("text:\n got %s\nwant %s", c.got, c.want)
		}
	}
	for _, c := range []struct {
		step string
		code uint32
		want string
		ok   bool
	}{
		{StepCwdAfterResume, 0, TextStopped, true},
		{launcher.StepCwdEntriesBusy, 0, launcher.TextEntriesBusy, true},
		{launcher.StepCwdEntriesDenied, 0, launcher.TextEntriesDenied, true},
		{StepLauncherGone, 0, "The program could not be started safely (the lock).", true},
		{StepDesktop, 0, "The program could not be started safely (the desktop).", true},
		{StepSignIn, 1909, "The account the program runs in could not sign in: it is locked out. Tell your administrator.", true},
		{StepSignIn, 1385, "The account the program runs in could not sign in: the runner account isn't allowed to sign in as a batch job (the batch sign-in right is missing). Reinstall the connector to grant it. Tell your administrator.", true},
		{StepSignIn, 1058, "The account the program runs in could not sign in: Windows error 1058. Tell your administrator.", true},
		{StepHive, 0, "", false},
		{StepTaskDeny, 0, "", false},
	} {
		got, ok := MemberText(c.step, c.code)
		if got != c.want || ok != c.ok {
			t.Errorf("MemberText(%q, %d) = %q, %v; want %q, %v", c.step, c.code, got, ok, c.want, c.ok)
		}
	}
	for step := range serviceClass {
		if got, _ := MemberText(step, 0); step != StepCwdAfterResume && !strings.HasPrefix(got, "The program could not be started safely (") {
			t.Errorf("MemberText(%q) = %q", step, got)
		}
	}
}

// TestServiceClassTable pins the whole step-to-<step> table
// (AGENT-SEPARATE-ACCOUNT §3, "The step names"), entry by entry, and that
// it holds nothing else.
func TestServiceClassTable(t *testing.T) {
	want := map[string]string{
		StepJob:             "the job with its assignment and UI limits",
		StepOutputPipes:     "the output pipes",
		StepTokenLogonSID:   "an access list",
		StepDesktop:         "the desktop",
		StepStation:         "the station entry",
		StepDefaultList:     "an access list",
		StepRunGrant:        "an access list",
		StepReportPipe:      "the report pipe",
		StepSecretPipe:      "the start",
		StepRecord:          "the start",
		StepLauncherStart:   "the start",
		StepLauncherJob:     "the job with its assignment and UI limits",
		StepLauncherResume:  "the resume",
		StepLauncherReport:  "the launcher's report",
		StepSecretWrite:     "the start",
		StepLauncherExit:    "the lock",
		StepLauncherGone:    "the lock",
		StepKeyEntry:        "an access list",
		StepProgramIDs:      "the ids",
		StepProgramJob:      "the job",
		StepProgramImage:    "the image",
		StepSecretGrant:     "an access list",
		StepCwdBeforeResume: "the resume",
		StepProgramResume:   "the resume",
		StepCwdAfterResume:  "the resume",
		StepCwdOutside:      "the working folder",
		StepReadOnlyWrite:   "the working folder",
		StepCwdCase:         "the working folder",
	}
	if len(serviceClass) != len(want) {
		t.Errorf("the table holds %d steps, want %d", len(serviceClass), len(want))
	}
	for step, c := range want {
		if got := Class(step); got != c {
			t.Errorf("Class(%q) = %q, want %q", step, got, c)
		}
	}
}

// TestSignInReason pins every reason AGENT-PLAN §11 names, by error
// number, and the form for any other.
func TestSignInReason(t *testing.T) {
	for code, want := range map[uint32]string{
		1385: "the runner account isn't allowed to sign in as a batch job (the batch sign-in right is missing). Reinstall the connector to grant it",
		1330: "its password has expired",
		1909: "it is locked out",
		1326: "its password is wrong",
		1907: "its password must be changed",
		1058: "Windows error 1058",
		5:    "Windows error 5",
	} {
		if got := SignInReason(code); got != want {
			t.Errorf("SignInReason(%d) = %q, want %q", code, got, want)
		}
	}
}
