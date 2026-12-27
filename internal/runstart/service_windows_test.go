//go:build windows

package runstart

// TestStartInService runs Start where it runs for real: in a throwaway
// service whose virtual account holds SeChangeNotifyPrivilege and
// SeAssignPrimaryTokenPrivilege only (AGENT-SEPARATE-ACCOUNT §3, the
// service's privileges), against a runner account from internal/runner
// and the launcher built from cmd/vettid-agent-launcher. The service's
// side is TestStartServiceHelper, run by the SCM; it runs each scenario
// and writes what Start returned, and the outer test checks it. The
// program is this test binary (programMain). It runs only with
// VETTID_AGENT_TEST_OTHER_USER=1 (the elevated Windows CI step), and
// removes the service, the right it granted, the runner and the folder.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/sentinel"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

const (
	otherUserEnv = "VETTID_AGENT_TEST_OTHER_USER"
	// programEnv makes this test binary the run's program.
	programEnv = "VETTID_RUNSTART_PROGRAM"
	// outliveEnv makes the program start a child that outlives it, in
	// its job; outliveChildEnv makes this test binary that child.
	outliveEnv      = "VETTID_RUNSTART_OUTLIVE"
	outliveChildEnv = "VETTID_RUNSTART_OUTLIVE_CHILD"
	// writeFirstEnv makes the program write writeFirst bytes to its
	// standard output before it reads its standard input.
	writeFirstEnv = "VETTID_RUNSTART_WRITE_FIRST"
	writeFirst    = 128 << 10
	// testSecretName is the env secret's variable in the tests.
	testSecretName = "VETTID_RUNSTART_SECRET"
	// launcherHookEnv is launcher.HookEnv, which only the launchertest
	// build defines.
	launcherHookEnv = "VETTID_LAUNCHER_TEST_HOOK"
	// sentinelEnv, sentinelLauncherEnv and sentinelControlEnv are
	// launcher.SentinelEnv, SentinelLauncherEnv and SentinelControlEnv
	// (the launchertest build's).
	sentinelEnv         = "VETTID_LAUNCHER_TEST_SENTINEL"
	sentinelLauncherEnv = "VETTID_LAUNCHER_TEST_SENTINEL_LAUNCHER"
	sentinelControlEnv  = "VETTID_LAUNCHER_TEST_SENTINEL_CONTROL"
)

// testValue is the tests' secret value: fixed and public.
const testValue = "runstart-test-value-0123456789"

// scenarioValue is a scenario's value: testValue, or for WriteFirst one
// of 16 KiB, more than the empty stdin pipe holds, so its write can end
// only once the program reads, after its output (Spec.Output's order is
// what lets it).
func scenarioValue(sc scenario) []byte {
	if sc.WriteFirst {
		return bytes.Repeat([]byte(testValue), 16<<10/len(testValue)+1)[:16<<10]
	}
	return []byte(testValue)
}

func TestMain(m *testing.M) {
	if os.Getenv(memberProbeChildEnv) == "1" {
		waitProbed()
		os.Exit(0)
	}
	if os.Getenv(outliveChildEnv) == "1" {
		time.Sleep(2 * time.Minute) // until the job's end kills it
		os.Exit(0)
	}
	if os.Getenv(programEnv) == "1" {
		os.Exit(programMain())
	}
	if os.Getenv(sentinelChildEnv) == "1" {
		_, _ = os.Stdout.WriteString(sentinel.Check(os.Getenv(sentinelEnv)))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// sentinelChildEnv makes this test binary report what it finds at the
// sentinel's handle value (TestSentinelCheck).
const sentinelChildEnv = "VETTID_RUNSTART_SENTINEL_CHILD"

// TestSentinelCheck: the sentinel scenario's check (sentinel.Check)
// finds the sentinel in a process that inherited it, and not in one
// started with a handle list that leaves it out (os/exec always passes
// one); here it reads the same file as held whatever path names it, and
// another file, another kind of object or no handle as not held, and
// what it cannot read as unknown, never not held.
func TestSentinelCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sentinel.txt")
	h, v, inherit, err := openSentinel(path)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if !inherit {
		t.Fatal("the sentinel's handle is not inheritable")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, inherits := range []bool{true, false} {
		cmd := exec.Command(self)
		cmd.Env = append(os.Environ(), sentinelChildEnv+"=1", sentinelEnv+"="+v)
		if inherits {
			cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(h)}}
		}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("inherits %v: %v", inherits, err)
		}
		got := string(out)
		if inherits && got != sentinel.Held || !inherits && !sentinel.IsNotHeld(got) {
			t.Errorf("inherits %v: %q", inherits, got)
		}
		t.Logf("a child that inherits %v: %s", inherits, got)
	}
	if got := sentinel.Control(); got != sentinel.Held {
		t.Errorf("the control: %q", got)
	}
	var val uintptr
	var vol uint32
	var idx uint64
	if _, err := fmt.Sscanf(v, "%d %x %x", &val, &vol, &idx); err != nil {
		t.Fatal(err)
	}
	ev, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(ev)
	closed, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	windows.CloseHandle(closed)
	// A pipe is a File object, not a file on disk.
	var pr, pw windows.Handle
	if err := windows.CreatePipe(&pr, &pw, nil, 0); err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(pr)
	defer windows.CloseHandle(pw)
	// A disk handle whose identity cannot be read (the sentinel's
	// volume, opened with no access): unknown, never not held.
	vn, err := windows.UTF16PtrFromString(`\\.\` + filepath.VolumeName(path))
	if err != nil {
		t.Fatal(err)
	}
	volume, err := windows.CreateFile(vn, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(volume)
	for _, c := range []struct{ v, want string }{
		{v, sentinel.Held},
		{fmt.Sprintf("%d %x %x", val, vol, idx+1), sentinel.NotHeld},
		{fmt.Sprintf("%d %x %x", ev, vol, idx), sentinel.NotHeld},
		{fmt.Sprintf("%d %x %x", closed, vol, idx), sentinel.NotHeld},
		{fmt.Sprintf("%d %x %x", pr, vol, idx), sentinel.NotHeld + " (a pipe or character device"},
		{fmt.Sprintf("%d %x %x", volume, vol, idx), sentinel.Unknown + " (the file's identity"},
		{"1234 not-a-value", sentinel.Unknown},
		{fmt.Sprintf("%d %x", val, vol), sentinel.Unknown},
	} {
		got := sentinel.Check(c.v)
		if got != c.want && !strings.HasPrefix(got, c.want+" ") && !(strings.Contains(c.want, " (") && strings.HasPrefix(got, c.want)) {
			t.Errorf("%q: %q, want %s", c.v, got, c.want)
		}
	}
	// The same file through another open, of another spelling of its
	// path, reads as held.
	short := strings.ToUpper(path)
	n, err := windows.UTF16PtrFromString(short)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := windows.CreateFile(n, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h2)
	if got := sentinel.Check(fmt.Sprintf("%d %x %x", h2, vol, idx)); got != sentinel.Held {
		t.Errorf("the same file through %s: %q", short, got)
	}
}

// programFacts is what the program reports about itself.
type programFacts struct {
	Cwd        string `json:"cwd"`
	User       string `json:"user"`
	EnvHash    string `json:"env_hash,omitempty"`
	StdinHash  string `json:"stdin_hash,omitempty"`
	StdinBytes int    `json:"stdin_bytes"`
	// SentinelLauncher is what the launcher found at the sentinel's
	// handle value, SentinelProgram what the program found there; the
	// controls are the same check on each one's own handle to its image.
	SentinelLauncher        string `json:"sentinel_launcher,omitempty"`
	SentinelProgram         string `json:"sentinel_program,omitempty"`
	SentinelLauncherControl string `json:"sentinel_launcher_control,omitempty"`
	SentinelProgramControl  string `json:"sentinel_program_control,omitempty"`
	// LinkAccess, LinkOpens and LinkErr are the program's look at its
	// copy of a held link (linkProgram).
	LinkAccess uint32     `json:"link_access,omitempty"`
	LinkOpens  []linkOpen `json:"link_opens,omitempty"`
	LinkErr    string     `json:"link_err,omitempty"`
}

func programMain() int {
	// A marker in the working folder: the program ran (a refused run
	// never resumes it).
	_ = os.WriteFile("ran.txt", nil, 0o600)
	if os.Getenv(memberProbeEnv) == "1" {
		probeProgram()
	}
	var f programFacts
	f.Cwd, _ = os.Getwd()
	if mode := os.Getenv(linkEnv); mode != "" {
		linkProgram(&f, mode)
	}
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
		f.User = u.User.Sid.String()
	}
	if v, ok := os.LookupEnv(testSecretName); ok {
		h := sha256.Sum256([]byte(v))
		f.EnvHash = hex.EncodeToString(h[:])
	}
	if v, ok := os.LookupEnv(sentinelEnv); ok {
		f.SentinelLauncher = os.Getenv(sentinelLauncherEnv)
		f.SentinelLauncherControl = os.Getenv(sentinelControlEnv)
		f.SentinelProgram = sentinel.Check(v)
		f.SentinelProgramControl = sentinel.Control()
	}
	if os.Getenv(writeFirstEnv) == "1" {
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("w"), writeFirst))
	}
	in, _ := io.ReadAll(io.LimitReader(os.Stdin, 1<<16))
	f.StdinBytes = len(in)
	if len(in) > 0 {
		h := sha256.Sum256(in)
		f.StdinHash = hex.EncodeToString(h[:])
	}
	b, _ := json.Marshal(f)
	_, _ = os.Stdout.Write(b)
	// Standard error is a pipe of its own: the marker must arrive there,
	// and only there.
	_, _ = os.Stderr.WriteString(stderrMarker)
	if os.Getenv(outliveEnv) == "1" {
		// A child that holds neither output, so they end with the
		// program, and is still running at the run's end. Detached: with
		// no console, none is made for it, so the job holds the child
		// alone (a console host would be a second process).
		exe, _ := os.Executable()
		cmd := exec.Command(exe)
		cmd.Env = []string{outliveChildEnv + "=1", "SystemRoot=" + os.Getenv("SystemRoot")}
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS}
		_ = cmd.Start()
	}
	return 0
}

// stderrMarker is what the test program writes to its standard error.
const stderrMarker = "written-to-standard-error"

var procGetHandleInformation = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation")

// openSentinel opens path with an inheritable handle, as a handle the
// service holds while it starts the other slot's run, and returns it,
// its sentinel.Value, and whether the handle is inheritable.
func openSentinel(path string) (windows.Handle, string, bool, error) {
	if err := os.WriteFile(path, []byte("sentinel"), 0o600); err != nil {
		return 0, "", false, err
	}
	n, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, "", false, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	h, err := windows.CreateFile(n, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, sa, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return 0, "", false, err
	}
	v, err := sentinel.Value(h)
	if err != nil {
		windows.CloseHandle(h)
		return 0, "", false, err
	}
	var flags uint32
	r, _, _ := procGetHandleInformation.Call(uintptr(h), uintptr(unsafe.Pointer(&flags)))
	inherit := r != 0 && flags&windows.HANDLE_FLAG_INHERIT != 0
	return h, v, inherit, nil
}

// scenario is one start the service makes.
type scenario struct {
	Name        string `json:"name"`
	Way         Way    `json:"way"`
	Hooks       string `json:"hooks,omitempty"`        // the launchertest build, with these hooks
	BadImage    bool   `json:"bad_image,omitempty"`    // a file identity the program's image is not
	BadPassword bool   `json:"bad_password,omitempty"` // a wrong password
	Denied      bool   `json:"denied,omitempty"`       // cwd's only entry denied to the run
	// HoldLauncher keeps one SYNCHRONIZE handle to the launcher through
	// the launcher-gone check (beforeGoneHook).
	HoldLauncher bool `json:"hold_launcher,omitempty"`
	// Resume fakes the program's ResumeThread: "0" (resumed, count 0
	// reported), "2" (not resumed, count 2) or "err" (not resumed, an
	// error).
	Resume string `json:"resume,omitempty"`
	// Sentinel holds an inheritable handle open through the start
	// (openSentinel); with the sentinel hook.
	Sentinel bool `json:"sentinel,omitempty"`
	// CtimeFail makes the launcher's creation-time read fail;
	// DisableFail makes the disable after the create fail once.
	CtimeFail   bool `json:"ctime_fail,omitempty"`
	DisableFail bool `json:"disable_fail,omitempty"`
	// Outlive: the program leaves a child running when it exits.
	Outlive bool `json:"outlive,omitempty"`
	// WriteFirst makes the program write writeFirst bytes, more than a
	// pipe holds, before it reads its standard input; the outputs are
	// then read from Spec.Output.
	WriteFirst bool `json:"write_first,omitempty"`
	// GiveOutput sets Spec.Output, whose readers must end once a refused
	// start's cleanup closes the outputs it gave.
	GiveOutput bool `json:"give_output,omitempty"`
	// SlowSetUp sets Limit to slowLimit and makes Spec.Output, called
	// before the program's resume, take slowSetUp; the resume's time is
	// recorded, to see where Start takes the run's deadline from.
	SlowSetUp bool `json:"slow_set_up,omitempty"`
	// StopAtResume closes Spec.Stop from Spec.Output, which is called
	// just before the program's resume.
	StopAtResume bool `json:"stop_at_resume,omitempty"`
	// ReadOnly asks for the read-only check, on a cwd whose protected list
	// gives the runner read only, or with RunnerWrites full control.
	ReadOnly     bool `json:"read_only,omitempty"`
	RunnerWrites bool `json:"runner_writes,omitempty"`
	// Outside sets CwdWithin to a sibling of cwd.
	Outside bool `json:"outside,omitempty"`
	// OtherCase sets CwdEntry to cwd with its last element in capitals,
	// as a member who listed the folder in other capitals than it has.
	OtherCase bool `json:"other_case,omitempty"`
	// FinalDiffers makes the final report's working folder a folder
	// inside cwd: each report passes alone, but they differ.
	FinalDiffers bool `json:"final_differs,omitempty"`
	// MemberProbe: the program starts a child and both wait for the
	// outer test's probe as the member (memberprobe_windows_test.go).
	MemberProbe bool `json:"member_probe,omitempty"`
	// Link is the class of the one link in cwd, which the outer test
	// made, or "ordinary" for one empty folder; LinkChange is the change
	// the outer test makes between the launcher's exit and check (1)
	// (linkhold_windows_test.go).
	Link       string `json:"link,omitempty"`
	LinkChange string `json:"link_change,omitempty"`
}

// slowLimit and slowSetUp: the SlowSetUp scenario's run time limit and
// the time its set-up takes before the resume.
const (
	slowLimit = 60 * time.Second
	slowSetUp = 500 * time.Millisecond
)

// outcome is what Start (and the run's end) gave for a scenario.
type outcome struct {
	Name      string       `json:"name"`
	Step      string       `json:"step,omitempty"`
	Code      uint32       `json:"code,omitempty"`
	Started   bool         `json:"started,omitempty"`
	Pending   bool         `json:"pending,omitempty"`
	Err       string       `json:"err,omitempty"`
	Text      string       `json:"text,omitempty"`
	Cwd       string       `json:"cwd"`
	Exit      uint32       `json:"exit"`
	Facts     programFacts `json:"facts"`
	Output    string       `json:"output,omitempty"`
	ErrOutput string       `json:"err_output,omitempty"`
	// WrittenFirst is how many bytes the program wrote before its facts.
	WrittenFirst int      `json:"written_first,omitempty"`
	EntryName    string   `json:"entry_name,omitempty"`
	GoneAfter    string   `json:"gone_after,omitempty"`
	Link         bool     `json:"link,omitempty"`
	JobEmpty     bool     `json:"job_empty,omitempty"`
	Processes    int      `json:"processes"`
	EndErr       string   `json:"end_err,omitempty"`
	Calls        []string `json:"calls"`
	// StationClean says the station's list holds no entry for the run's
	// logon SID after the start or the end.
	StationClean bool   `json:"station_clean"`
	Logon        string `json:"logon,omitempty"`
	// Ran says the program's marker is in the working folder.
	Ran bool `json:"ran"`
	// HeldAtResume says the held folder had passed to the starter, and
	// was not closed, when the program's resume was tried; Closes counts
	// its closes (heldWrap). Tag is the link read's tag on a refusal.
	HeldAtResume bool `json:"held_at_resume,omitempty"`
	// SecretWritten says a write to the secret pipe was made; Resumed that
	// the program's resume was tried.
	SecretWritten bool   `json:"secret_written,omitempty"`
	Resumed       bool   `json:"resumed,omitempty"`
	Closes        int    `json:"closes,omitempty"`
	Tag           uint32 `json:"tag,omitempty"`
	// SentinelInheritable says the sentinel's handle was inheritable in
	// the service through the start.
	SentinelInheritable bool `json:"sentinel_inheritable,omitempty"`
	// OutputGiven says Spec.Output was called; OutputsEnded that both of
	// its readers ended after a refused start; OutputsClosed that the
	// starter closed both files (fileClosed): a
	// reader also ends at the program's end, so its end alone does not
	// show the starter's close.
	OutputGiven   bool `json:"output_given,omitempty"`
	OutputsEnded  bool `json:"outputs_ended,omitempty"`
	OutputsClosed bool `json:"outputs_closed,omitempty"`
	// ResumeToDeadline is the Run's Deadline less the time of the
	// program's resume, in milliseconds (SlowSetUp).
	ResumeToDeadline int64 `json:"resume_to_deadline,omitempty"`
	// StartMs is how long Start took, EndMs how long End took, in
	// milliseconds: the cost of one run's start and end, for a caller
	// that starts several runs one after another.
	StartMs int64 `json:"start_ms,omitempty"`
	EndMs   int64 `json:"end_ms,omitempty"`
	// EntryKind and EntryID are the final report's (link scenarios), and
	// EntryFinal what GetFinalPathNameByHandleW returned for the held
	// entry, read through the service's own duplicate of the program's
	// copy just after check (1), whole (its \\?\ prefix kept).
	EntryKind  string `json:"entry_kind,omitempty"`
	EntryID    string `json:"entry_id,omitempty"`
	EntryFinal string `json:"entry_final,omitempty"`
	// ChangeErr is the outer test's change at check (1), or why it was
	// not seen done (LinkChange).
	ChangeErr string `json:"change_err,omitempty"`
}

// recHeld wraps the held folder: it counts the closes, and its link read
// says "a link" with a fixed tag, so a refusal's carrying of it shows.
type recHeld struct {
	heldFolder
	closes int
}

func (r *recHeld) BecameLink() (bool, uint32, error) { return true, 0x1234, nil }
func (r *recHeld) Close() error {
	r.closes++
	return r.heldFolder.Close()
}

// serviceConfig is what the service reads.
type serviceConfig struct {
	RunnerName  string     `json:"runner_name"`
	RunnerSID   string     `json:"runner_sid"`
	Password    string     `json:"password"`
	ServiceSID  string     `json:"service_sid"`
	Dir         string     `json:"dir"`
	Launcher    string     `json:"launcher"`
	Hooks       string     `json:"hooks"`
	Program     string     `json:"program"`
	ImageVolume uint32     `json:"image_volume"`
	ImageIndex  uint64     `json:"image_index"`
	Scenarios   []scenario `json:"scenarios"`
	Out         string     `json:"out"`
}

var scenarios = []scenario{
	{Name: "plain"},
	// Starts one after another, as a git transfer makes them: their
	// times are logged (StartMs, EndMs).
	{Name: "plain-2"}, {Name: "plain-3"}, {Name: "plain-4"}, {Name: "plain-5"}, {Name: "plain-6"},
	{Name: "env-2", Way: WayEnv}, {Name: "env-3", Way: WayEnv},
	{Name: "stdin-2", Way: WayStdin},
	{Name: "env", Way: WayEnv},
	{Name: "stdin", Way: WayStdin},
	{Name: "stdin-after-output", Way: WayStdin, WriteFirst: true},
	{Name: "file", Way: WayFile},
	{Name: "readback-fail", Hooks: "readback-fail"},
	{Name: "denied", Denied: true},
	{Name: "bad-image", BadImage: true},
	{Name: "bad-password", BadPassword: true},
	{Name: "held-launcher", HoldLauncher: true},
	{Name: "resume-0", Resume: "0"},
	{Name: "resume-2", Resume: "2"},
	{Name: "resume-err", Resume: "err", GiveOutput: true},
	{Name: "ctime-fail", CtimeFail: true},
	{Name: "disable-fail", DisableFail: true},
	{Name: "sentinel", Hooks: "sentinel", Sentinel: true},
	{Name: "outlive", Outlive: true},
	{Name: "deadline-at-resume", SlowSetUp: true},
	{Name: "stop-at-resume", StopAtResume: true},
	{Name: "readonly", ReadOnly: true},
	{Name: "readonly-writable", ReadOnly: true, RunnerWrites: true},
	{Name: "cwd-outside", Outside: true},
	// The working folder is decided on the early report: refused, the
	// secret is never written to its pipe, and the program never resumed.
	{Name: "readonly-writable-env", Way: WayEnv, ReadOnly: true, RunnerWrites: true},
	{Name: "readonly-writable-key", Way: WayKey, ReadOnly: true, RunnerWrites: true},
	{Name: "cwd-outside-env", Way: WayEnv, Outside: true},
	{Name: "cwd-outside-key", Way: WayKey, Outside: true},
	{Name: "cwd-case-env", Way: WayEnv, OtherCase: true},
	{Name: "report-differs-env", Way: WayEnv, FinalDiffers: true},
	// The member's process opens neither the program nor its child for
	// PROCESS_VM_READ, nor reads their environments (memberprobe).
	{Name: memberProbeName, Way: WayEnv, MemberProbe: true},
}

// TestStartServiceHelper is the service's side, run by the SCM.
func TestStartServiceHelper(t *testing.T) {
	inService, err := svc.IsWindowsService()
	if err != nil || !inService {
		t.Skip("run by TestStartInService, as a service")
	}
	exe, _ := os.Executable()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "runstart.json"))
	if err != nil {
		os.Exit(3)
	}
	var c serviceConfig
	if json.Unmarshal(b, &c) != nil {
		os.Exit(3)
	}
	_ = svc.Run("", &testService{c: c})
	os.Exit(0)
}

type testService struct{ c serviceConfig }

func (s *testService) Execute(_ []string, _ <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.Running}
	var out []outcome
	for _, sc := range s.c.Scenarios {
		out = append(out, runScenario(s.c, sc))
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	_ = os.WriteFile(s.c.Out, b, 0o600)
	st <- svc.Status{State: svc.StopPending}
	return false, 0
}

// testFolders grants the logon SID modify on the run's folder, records
// the calls, and revokes on a refusal.
type testFolders struct {
	run   string
	calls *[]string
}

func (f testFolders) entry(logon string, mode windows.ACCESS_MODE) error {
	sd, err := windows.GetNamedSecurityInfo(f.run, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	old, _, err := sd.DACL()
	if err != nil {
		return err
	}
	sid, err := windows.StringToSid(logon)
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: 0x1301bf, AccessMode: mode, Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_GROUP, TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, old)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(f.run, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func (f testFolders) GrantRun(logon string) error {
	*f.calls = append(*f.calls, "grant_run")
	return f.entry(logon, windows.GRANT_ACCESS)
}
func (f testFolders) RemoveKeyEntry(string) error {
	*f.calls = append(*f.calls, "remove_key_entry")
	return nil
}
func (f testFolders) GrantSecret(string) error {
	*f.calls = append(*f.calls, "grant_secret")
	return nil
}
func (f testFolders) Revoke(logon string) error {
	*f.calls = append(*f.calls, "revoke")
	return f.entry(logon, windows.REVOKE_ACCESS)
}

type testRecord struct{ calls *[]string }

func (r testRecord) Creating(int) error { *r.calls = append(*r.calls, "creating"); return nil }
func (r testRecord) Created(_ int, pid uint32, _ windows.Filetime) error {
	*r.calls = append(*r.calls, fmt.Sprintf("created %v", pid != 0))
	return nil
}
func (r testRecord) Clear(int) error { *r.calls = append(*r.calls, "clear"); return nil }

func runScenario(c serviceConfig, sc scenario) outcome {
	o := outcome{Name: sc.Name, Calls: []string{}}
	run := filepath.Join(c.Dir, "runs", sc.Name)
	cwd := filepath.Join(run, "cwd")
	tmp := filepath.Join(run, "tmp")
	o.Cwd = cwd
	for _, d := range []string{cwd, tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			o.Err = err.Error()
			return o
		}
	}
	f := filepath.Join(cwd, "f.txt")
	if sc.Link == "" {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			o.Err = err.Error()
			return o
		}
	}
	if sc.Denied {
		// The one entry grants the service only: denied to the run.
		sd, _ := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;" + c.ServiceSID + ")")
		dacl, _, _ := sd.DACL()
		if err := windows.SetNamedSecurityInfo(f, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			o.Err = err.Error()
			return o
		}
	}
	if sc.ReadOnly {
		runner := "0x1200a9" // read, list and execute
		if sc.RunnerWrites {
			runner = "FA"
		}
		sd, _ := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + c.ServiceSID + ")(A;OICI;" + runner + ";;;" + c.RunnerSID + ")")
		dacl, _, _ := sd.DACL()
		if err := windows.SetNamedSecurityInfo(cwd, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			o.Err = err.Error()
			return o
		}
	}
	env := []string{
		"SystemRoot=" + os.Getenv("SystemRoot"), "windir=" + os.Getenv("SystemRoot"), "SystemDrive=" + os.Getenv("SystemDrive"),
		"PATH=" + filepath.Join(os.Getenv("SystemRoot"), "System32"),
		"USERPROFILE=" + tmp, "HOME=" + tmp, "TEMP=" + tmp, "TMP=" + tmp, "APPDATA=" + tmp, "LOCALAPPDATA=" + tmp,
		programEnv + "=1",
	}
	if sc.Outlive {
		env = append(env, outliveEnv+"=1")
	}
	if sc.MemberProbe {
		env = append(env, memberProbeEnv+"=1")
	}
	exe := c.Launcher
	if sc.Hooks != "" {
		exe = c.Hooks
		env = append(env, launcherHookEnv+"="+sc.Hooks)
	}
	pw := []byte(c.Password)
	if sc.BadPassword {
		pw = []byte(c.Password + "x")
	}
	spec := Spec{
		Slot: 1, RunnerName: c.RunnerName, RunnerSID: c.RunnerSID, Password: pw, ServiceSID: c.ServiceSID,
		Launcher: exe, LauncherDir: filepath.Dir(exe), Env: env,
		Program: c.Program, CmdLine: windows.EscapeArg(c.Program), Cwd: cwd, CwdWithin: cwd,
		ImageVolume: c.ImageVolume, ImageIndex: c.ImageIndex,
		Way: sc.Way, SecretName: testSecretName,
		Folders: testFolders{run: run, calls: &o.Calls},
		Record:  testRecord{calls: &o.Calls},
	}
	if sc.BadImage {
		spec.ImageIndex++
	}
	spec.ReadOnly = sc.ReadOnly
	if sc.Outside {
		spec.CwdWithin = filepath.Join(run, "cw")
	}
	if sc.OtherCase {
		// (A name with no lower-case letter would run, and fail the
		// scenario's check.)
		spec.CwdEntry = filepath.Join(filepath.Dir(cwd), strings.ToUpper(filepath.Base(cwd)))
	}
	if sc.Way == WayEnv || sc.Way == WayStdin || sc.Way == WayKey {
		spec.Value = scenarioValue(sc)
	}
	if sc.Way == WayKey {
		spec.KeyPath = filepath.Join(run, "key", "secret.key")
	}
	secretWrite = func(h windows.Handle, b []byte) error {
		o.SecretWritten = true
		return writeAll(h, b)
	}
	if sc.FinalDiffers {
		reportRead = func(r io.Reader) (*launcher.Report, error) {
			rep, err := launcher.ReadFrame(r)
			if err == nil && rep.Kind == launcher.KindFinal {
				rep.CwdFinal += `\x`
			}
			return rep, err
		}
	}
	if sc.Resume == "" && !sc.SlowSetUp {
		programResume = func(th windows.Handle) (uint32, error) {
			o.Resumed = true
			return windows.ResumeThread(th)
		}
	}
	var kept windows.Handle
	if sc.HoldLauncher {
		beforeGoneHook = func(pid uint32) {
			kept, _ = windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
		}
	}
	var rec *recHeld
	var resumedAt time.Time
	if sc.SlowSetUp {
		spec.Limit = slowLimit
		programResume = func(th windows.Handle) (uint32, error) {
			resumedAt = time.Now()
			return windows.ResumeThread(th)
		}
	}
	switch sc.Resume {
	case "0":
		programResume = func(th windows.Handle) (uint32, error) {
			_, err := windows.ResumeThread(th)
			return 0, err
		}
	case "2":
		programResume = func(windows.Handle) (uint32, error) { return 2, nil }
	case "err":
		// The hold has passed to the starter, unclosed, when the resume
		// is tried; the refusal then releases it once, after the job's end.
		heldWrap = func(h heldFolder, _ windows.Handle) heldFolder { rec = &recHeld{heldFolder: h}; return rec }
		programResume = func(windows.Handle) (uint32, error) {
			o.HeldAtResume = rec != nil && rec.closes == 0
			return 0, errors.New("a test fault")
		}
	}
	if sc.CtimeFail {
		launcherCreated = func(windows.Handle) (windows.Filetime, error) {
			return windows.Filetime{}, errors.New("a test fault")
		}
	}
	if sc.DisableFail {
		once := false
		disableCheck = func() error {
			if !once {
				once = true
				return errors.New("a test fault")
			}
			return disableVerified()
		}
	}
	var sentinel windows.Handle
	if sc.Sentinel {
		var v string
		var err error
		if sentinel, v, o.SentinelInheritable, err = openSentinel(filepath.Join(c.Dir, "sentinel.txt")); err != nil {
			o.Err = "the sentinel: " + err.Error()
			return o
		}
		spec.Env = append(spec.Env, sentinelEnv+"="+v)
	}
	readOut, readErr := make(chan []byte, 1), make(chan []byte, 1)
	if sc.WriteFirst {
		spec.Env = append(spec.Env, writeFirstEnv+"=1")
		spec.Output = func(stdout, stderr *os.File) {
			go func() { b, _ := io.ReadAll(io.LimitReader(stdout, 1<<20)); readOut <- b }()
			go func() { b, _ := io.ReadAll(io.LimitReader(stderr, 1<<16)); readErr <- b }()
		}
	}
	if sc.SlowSetUp {
		spec.Output = func(stdout, stderr *os.File) {
			go func() { b, _ := io.ReadAll(io.LimitReader(stdout, 1<<16)); readOut <- b }()
			go func() { b, _ := io.ReadAll(io.LimitReader(stderr, 1<<16)); readErr <- b }()
			time.Sleep(slowSetUp)
		}
	}
	if sc.StopAtResume {
		stop := make(chan struct{})
		spec.Stop = stop
		spec.Output = func(stdout, stderr *os.File) {
			go func() { _, _ = io.Copy(io.Discard, stdout) }()
			go func() { _, _ = io.Copy(io.Discard, stderr) }()
			close(stop)
		}
	}
	given := make(chan struct{}, 2)
	var givenFiles []*os.File
	if sc.GiveOutput {
		spec.Output = func(stdout, stderr *os.File) {
			o.OutputGiven = true
			givenFiles = []*os.File{stdout, stderr}
			for _, f := range givenFiles {
				go func() { _, _ = io.Copy(io.Discard, f); given <- struct{}{} }()
			}
		}
	}
	if sc.Link != "" {
		linkSetUp(&spec, sc, run, tmp, &o)
	}
	startAt := time.Now()
	r, err := Start(spec)
	o.StartMs = time.Since(startAt).Milliseconds()
	if sentinel != 0 {
		windows.CloseHandle(sentinel)
	}
	programResume, launcherCreated, disableCheck, heldWrap, secretWrite = windows.ResumeThread, creationTime, disableVerified, nil, writeAll
	reportRead = launcher.ReadFrame
	if rec != nil {
		o.Closes = rec.closes
	}
	beforeGoneHook = nil
	if kept != 0 {
		windows.CloseHandle(kept)
	}
	clear(pw)
	_, rerr := os.Stat(filepath.Join(cwd, "ran.txt"))
	o.Ran = rerr == nil
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			o.Step, o.Code, o.Started, o.Pending = e.Step, e.Code, e.Started, e.Pending
			o.Text, _ = e.Text()
			o.Link, o.Tag = e.BecameLink, e.Tag
		}
		o.Err = err.Error()
		o.StationClean = stationClean("")
		if o.OutputGiven {
			// The starter closed the outputs it gave: both readers end.
			o.OutputsEnded = true
			for range 2 {
				select {
				case <-given:
				case <-time.After(10 * time.Second):
					o.OutputsEnded = false
				}
			}
			// The starter may close them from a goroutine: looked at, without
			// closing them here, for up to 5 s.
			o.OutputsClosed = len(givenFiles) == 2
			for _, f := range givenFiles {
				deadline := time.Now().Add(5 * time.Second)
				for !fileClosed(f) {
					if time.Now().After(deadline) {
						o.OutputsClosed = false
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
		}
		return o
	}
	o.EntryName, o.GoneAfter = r.EntryName, r.GoneAfter.String()
	// Both read at once, as the service does: from Spec.Output when it
	// was given.
	if !resumedAt.IsZero() {
		o.ResumeToDeadline = r.Deadline.Sub(resumedAt).Milliseconds()
	}
	if !sc.WriteFirst && !sc.SlowSetUp {
		go func() { b, _ := io.ReadAll(io.LimitReader(r.Stderr, 1<<16)); readErr <- b }()
		go func() { b, _ := io.ReadAll(io.LimitReader(r.Stdout, 1<<16)); readOut <- b }()
	}
	out := <-readOut
	trimmed := bytes.TrimLeft(out, "w")
	o.WrittenFirst = len(out) - len(trimmed)
	out = trimmed
	o.Output = string(out)
	o.ErrOutput = string(<-readErr)
	_ = json.Unmarshal(out, &o.Facts)
	o.Exit, err = r.Wait(30 * time.Second)
	if err != nil {
		o.Err = "wait: " + err.Error()
	}
	// The program has exited: its marker is written by now.
	_, rerr = os.Stat(filepath.Join(cwd, "ran.txt"))
	o.Ran = rerr == nil
	o.Logon = r.Logon
	endAt := time.Now()
	res, err := r.End()
	o.EndMs = time.Since(endAt).Milliseconds()
	if err != nil {
		o.EndErr = err.Error()
	}
	o.Link = res.BecameLink
	o.JobEmpty = res.JobEmpty
	o.Processes = res.Processes
	_ = r.Stdout.Close()
	_ = r.Stderr.Close()
	o.StationClean = stationClean(o.Logon)
	return o
}

// stationClean says the service's station list holds no entry for the
// logon SID (or, with "", no logon SID entry at all).
func stationClean(logon string) bool {
	ws, _, err := station()
	if err != nil {
		return false
	}
	sd, err := windows.GetSecurityInfo(ws, windows.SE_WINDOW_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	s := sd.String()
	if logon == "" {
		return !strings.Contains(s, ";S-1-5-5-")
	}
	return !strings.Contains(s, ";"+logon+")")
}

func requireElevated(t *testing.T) {
	t.Helper()
	if os.Getenv(otherUserEnv) != "1" {
		t.Skipf("set %s=1 to make runner accounts and a service (CI only)", otherUserEnv)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("%s=1 needs an elevated (administrator) process", otherUserEnv)
	}
}

func testHex(t *testing.T, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func protect(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func buildLauncher(t *testing.T, exe string, tags string) {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	cmd := exec.Command(gobin, "build", "-buildvcs=false", "-tags="+tags, "-ldflags", "-H=windowsgui", "-o", exe,
		"github.com/vettid/vettid-agent/cmd/vettid-agent-launcher")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v: %s", err, out)
	}
}

var (
	lsaDLL                     = windows.NewLazySystemDLL("advapi32.dll")
	procLsaOpenPolicy          = lsaDLL.NewProc("LsaOpenPolicy")
	procLsaAddAccountRights    = lsaDLL.NewProc("LsaAddAccountRights")
	procLsaRemoveAccountRights = lsaDLL.NewProc("LsaRemoveAccountRights")
	procLsaClose               = lsaDLL.NewProc("LsaClose")
	procDeleteProfileW         = windows.NewLazySystemDLL("userenv.dll").NewProc("DeleteProfileW")
)

type lsaUnicode struct {
	Length, MaximumLength uint16
	Buffer                *uint16
}

// lsaRight adds (or removes) an account right for sid.
func lsaRight(sid *windows.SID, right string, add bool) error {
	var attrs [12]uintptr // LSA_OBJECT_ATTRIBUTES, zeroed
	var policy uintptr
	if st, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs[0])), 0x00000800|0x00000010, uintptr(unsafe.Pointer(&policy))); st != 0 {
		return fmt.Errorf("LsaOpenPolicy: NTSTATUS %#x", st)
	}
	defer procLsaClose.Call(policy)
	u, _ := windows.UTF16FromString(right)
	r := lsaUnicode{Length: uint16(2 * (len(u) - 1)), MaximumLength: uint16(2 * len(u)), Buffer: &u[0]}
	var st uintptr
	if add {
		st, _, _ = procLsaAddAccountRights.Call(policy, uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&r)), 1)
	} else {
		st, _, _ = procLsaRemoveAccountRights.Call(policy, uintptr(unsafe.Pointer(sid)), 0, uintptr(unsafe.Pointer(&r)), 1)
	}
	if st != 0 {
		return fmt.Errorf("LSA account right %s: NTSTATUS %#x", right, st)
	}
	return nil
}

func fileIdentity(t *testing.T, path string) (uint32, uint64) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &fi); err != nil {
		t.Fatal(err)
	}
	return fi.VolumeSerialNumber, uint64(fi.FileIndexHigh)<<32 | uint64(fi.FileIndexLow)
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

// inService runs scs in a throwaway service named prefix and a random
// suffix, as TestStartInService describes, and returns its configuration
// and the outcomes. before is called with the configuration just before
// the service starts; wait bounds the wait for its record.
func inService(t *testing.T, prefix string, scs []scenario, wait time.Duration, before func(serviceConfig)) (serviceConfig, []outcome) {
	t.Helper()
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	name := prefix + testHex(t, 4)
	svcSID, err := windows.StringToSid(channel.ServiceSID(name))
	if err != nil {
		t.Fatal(err)
	}
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(pd, name)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if serviceDirKept(dir) {
			t.Errorf("%s is left in place: what acts in it was not confirmed stopped, or a mount point under it not confirmed gone", dir)
			return
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("removing %s: %v", dir, err)
		}
	})
	protect(t, dir, "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;"+svcSID.String()+")")
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	// The binaries: readable and runnable by every user, for the runner.
	protect(t, bin, "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;"+svcSID.String()+")(A;OICI;0x1200a9;;;BU)")
	if err := os.Mkdir(filepath.Join(dir, "runs"), 0o755); err != nil {
		t.Fatal(err)
	}
	pairing := "rs-" + testHex(t, 4)
	acct, pw, err := runner.Create(pairing, 1)
	if err != nil {
		t.Fatalf("runner.Create: %v", err)
	}
	t.Cleanup(func() {
		if err := runner.Remove(pairing, 1); err != nil {
			t.Errorf("runner.Remove: %v", err)
		}
	})
	// Denied scheduled tasks, as install does: Start checks it first.
	if err := taskdeny.Add(acct.SID); err != nil {
		t.Fatalf("taskdeny.Add: %v", err)
	}
	t.Cleanup(func() {
		if err := taskdeny.Remove(acct.SID); err != nil {
			t.Errorf("taskdeny.Remove: %v", err)
		}
	})
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := serviceConfig{
		RunnerName: acct.Name, RunnerSID: acct.SID.String(), Password: string(pw), ServiceSID: svcSID.String(),
		Dir: dir, Launcher: filepath.Join(bin, "vettid-agent-launcher.exe"), Hooks: filepath.Join(bin, "vettid-agent-launcher-hooks.exe"),
		Program: filepath.Join(bin, "program.exe"), Scenarios: scs, Out: filepath.Join(dir, "result.json"),
	}
	clear(pw)
	buildLauncher(t, c.Launcher, "")
	buildLauncher(t, c.Hooks, "launchertest")
	copyFile(t, self, c.Program)
	c.ImageVolume, c.ImageIndex = fileIdentity(t, c.Program)
	svcExe := filepath.Join(bin, "service.exe")
	copyFile(t, self, svcExe)
	// The configuration holds the runner's password: its own protected
	// list, administrators, SYSTEM and the service only.
	cfgPath := filepath.Join(bin, "runstart.json")
	if err := os.WriteFile(cfgPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	protect(t, cfgPath, "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;"+svcSID.String()+")")
	cfg, _ := json.Marshal(c)
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	clear(cfg)
	if err := lsaRight(svcSID, "SeAssignPrimaryTokenPrivilege", true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lsaRight(svcSID, "SeAssignPrimaryTokenPrivilege", false); err != nil {
			t.Errorf("removing the right: %v", err)
		}
	})
	s, err := m.CreateService(name, svcExe, mgr.Config{
		DisplayName: name, StartType: mgr.StartManual,
		ServiceStartName: `NT SERVICE\` + name, SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, "-test.run=^TestStartServiceHelper$")
	if err != nil {
		t.Fatalf("CreateService: %v", err)
	}
	t.Cleanup(func() { removeService(t, m, s, name, svcSID.String()) })
	privs := utf16.Encode([]rune("SeChangeNotifyPrivilege" + string(rune(0)) + "SeAssignPrimaryTokenPrivilege" + string(rune(0)) + string(rune(0))))
	type requiredPrivilegesInfo struct{ privileges *uint16 }
	rp := requiredPrivilegesInfo{&privs[0]}
	if err := windows.ChangeServiceConfig2(s.Handle, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&rp))); err != nil {
		t.Fatalf("required privileges: %v", err)
	}
	if before != nil {
		before(c)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("starting the service: %v", err)
	}
	var rec []byte
	for end := time.Now().Add(wait); ; time.Sleep(200 * time.Millisecond) {
		if rec, err = os.ReadFile(c.Out); err == nil && len(rec) > 0 {
			break
		}
		if time.Now().After(end) {
			st, _ := s.Query()
			t.Fatalf("no record from the service (state %d, exit %d)", st.State, st.Win32ExitCode)
		}
	}
	t.Logf("service %s, runner %s:\n%s", name, c.RunnerSID, rec)
	var out []outcome
	if err := json.Unmarshal(rec, &out); err != nil {
		t.Fatal(err)
	}
	return c, out
}

// TestStartInService: see the file's comment.
func TestStartInService(t *testing.T) {
	requireElevated(t)
	var probed chan *memberProbe
	c, out := inService(t, "vettid-rs-", scenarios, 5*time.Minute, func(c serviceConfig) {
		member := newProbeUser(t)
		probed = make(chan *memberProbe, 1)
		go func() {
			probed <- watchMemberProbe(member, filepath.Join(c.Dir, "runs", memberProbeName, "cwd"), testValue, 4*time.Minute)
		}()
	})
	select {
	case probeResult = <-probed:
	case <-time.After(time.Minute):
	}
	got := map[string]outcome{}
	var starts, ends []int64
	for _, o := range out {
		got[o.Name] = o
		if o.Step == "" && o.Err == "" && o.StartMs > 0 {
			starts, ends = append(starts, o.StartMs), append(ends, o.EndMs)
		}
	}
	slices.Sort(starts)
	slices.Sort(ends)
	if len(starts) > 0 {
		t.Logf("%d runs started and ended: Start %v ms (median %d), End %v ms (median %d)",
			len(starts), starts, starts[len(starts)/2], ends, ends[len(ends)/2])
	}
	for _, sc := range scenarios {
		t.Run(sc.Name, func(t *testing.T) {
			o, ok := got[sc.Name]
			if !ok {
				t.Fatal("no outcome")
			}
			valueHash := sha256.Sum256(scenarioValue(sc))
			vh := hex.EncodeToString(valueHash[:])
			checkOutcome(t, c, sc, o, vh)
		})
	}
}

func checkOutcome(t *testing.T, c serviceConfig, sc scenario, o outcome, vh string) {
	if !o.StationClean {
		t.Errorf("the station keeps a run's entry")
	}
	if sc.Sentinel {
		// A handle the service holds open and inheritable while it starts
		// a run reaches neither the launcher nor the program.
		if !o.SentinelInheritable {
			t.Error("the sentinel's handle was not inheritable in the service")
		}
		for who, got := range map[string]string{"launcher": o.Facts.SentinelLauncher, "program": o.Facts.SentinelProgram} {
			if !sentinel.IsNotHeld(got) {
				t.Errorf("the service's inheritable sentinel in the %s: %q", who, got)
			}
			t.Logf("the service's inheritable sentinel in the %s: %s", who, got)
		}
		// The same check on each one's own handle says held, so its "not
		// held" above is a finding.
		for who, got := range map[string]string{"launcher": o.Facts.SentinelLauncherControl, "program": o.Facts.SentinelProgramControl} {
			if got != sentinel.Held {
				t.Errorf("the check's control in the %s: %q", who, got)
			}
			t.Logf("the check's control in the %s: %s", who, got)
		}
	}
	refused := func(step string) {
		t.Helper()
		if o.Step != step || o.Pending {
			t.Errorf("refused at %q (pending %v): %s; want %q", o.Step, o.Pending, o.Err, step)
		}
		if slices.Contains(o.Calls, "grant_run") && !slices.Contains(o.Calls, "revoke") {
			t.Errorf("calls %v: granted, not revoked", o.Calls)
		}
		// A record made is cleared: the last record call is "clear".
		if i := slices.Index(o.Calls, "creating"); i >= 0 {
			last := ""
			for _, c := range o.Calls[i:] {
				if c == "creating" || c == "clear" || strings.HasPrefix(c, "created") {
					last = c
				}
			}
			if last != "clear" {
				t.Errorf("calls %v: the record is not cleared", o.Calls)
			}
		}
	}
	switch sc.Name {
	case memberProbeName:
		checkMemberProbe(t, o, vh)
	case "env":
		// The hooks the refusals rely on are live: here both fire.
		if !o.SecretWritten || !o.Resumed {
			t.Errorf("secret written %v, program resumed %v; want both", o.SecretWritten, o.Resumed)
		}
	case "plain":
		// Nothing of the run is left at its end.
		if !o.JobEmpty || o.Processes != 0 {
			t.Errorf("the job held a process at the end of a run whose program exited alone (%d)", o.Processes)
		}
	case "deadline-at-resume":
		// The run's deadline is taken just before the program's resume,
		// after the set-up (here slowSetUp long): Limit from the resume,
		// less at most a few milliseconds, not from Start's entry.
		if d := time.Duration(o.ResumeToDeadline) * time.Millisecond; d > slowLimit || d < slowLimit-slowSetUp/5 {
			t.Errorf("the deadline is %v after the resume, want %v less at most %v", d, slowLimit, slowSetUp/5)
		}
		if !o.JobEmpty {
			t.Error("the job held a process at the end of a run whose program exited alone")
		}
	case "outlive":
		// A child still running at the end: the job is not empty, so the
		// outputs are not known to be all the run wrote; the end found
		// that one child.
		if o.JobEmpty || !o.Ran || o.Processes != 1 {
			t.Errorf("a child that outlives the program: job empty %v, ran %v, %d processes ended", o.JobEmpty, o.Ran, o.Processes)
		}
	case "readback-fail":
		refused(launcher.StepTokenReadBack)
		return
	case "readonly":
		// Read only to the program's token: it runs there, as the runner,
		// and its marker's write in the folder fails.
		if o.Step != "" || o.Err != "" || o.EndErr != "" {
			t.Fatalf("a read-only cwd: step %q: %s; end: %s", o.Step, o.Err, o.EndErr)
		}
		if o.Facts.User != c.RunnerSID || !strings.EqualFold(o.Facts.Cwd, o.Cwd) || o.Ran {
			t.Errorf("facts %+v, marker written %v; want the runner %s in %s, no marker", o.Facts, o.Ran, c.RunnerSID, o.Cwd)
		}
		return
	case "readonly-writable", "cwd-outside", "readonly-writable-env", "readonly-writable-key", "cwd-outside-env", "cwd-outside-key":
		want := StepCwdOutside
		if sc.ReadOnly {
			want = StepReadOnlyWrite
		}
		refused(want)
		if o.SecretWritten || o.Resumed || o.Ran {
			t.Errorf("secret written %v, program resumed %v, marker %v; want none", o.SecretWritten, o.Resumed, o.Ran)
		}
		return
	case "report-differs-env":
		// The early report was accepted and the value written; the final
		// one, fine alone, differs from it: the program is never resumed.
		refused(StepLauncherReport)
		if !o.SecretWritten || o.Resumed || o.Ran {
			t.Errorf("secret written %v, program resumed %v, marker %v; want written, neither of the others", o.SecretWritten, o.Resumed, o.Ran)
		}
		return
	case "cwd-case-env":
		// Decided on the early report: the value never reaches the
		// launcher.
		refused(StepCwdCase)
		if o.SecretWritten || o.Resumed || o.Ran {
			t.Errorf("secret written %v, program resumed %v, marker %v; want none", o.SecretWritten, o.Resumed, o.Ran)
		}
		return
	case "denied":
		refused(launcher.StepCwdEntriesDenied)
		if o.Text != launcher.TextEntriesDenied {
			t.Errorf("text %q", o.Text)
		}
		return
	case "bad-image":
		refused(StepProgramImage)
		return
	case "held-launcher":
		// A process holding a handle to the launcher keeps it there: the
		// run is refused at the launcher-gone check, and the program is
		// never resumed.
		refused(StepLauncherGone)
		if o.Ran {
			t.Error("the program ran")
		}
		return
	case "resume-0", "resume-err":
		// The program may have run: Started, and the run refused once
		// its job's end is confirmed.
		refused(StepProgramResume)
		if !o.Started {
			t.Error("not marked started")
		}
		if sc.Name == "resume-err" && (!o.HeldAtResume || o.Closes != 1 || !o.Link || o.Tag != 0x1234) {
			t.Errorf("held at the resume %v, closes %d, link %v %#x; want held, closed once, the link read carried",
				o.HeldAtResume, o.Closes, o.Link, o.Tag)
		}
		if sc.GiveOutput && (!o.OutputGiven || !o.OutputsEnded || !o.OutputsClosed) {
			t.Errorf("outputs given %v, readers ended %v, closed by the starter %v; want all: the refused start closes what it gave",
				o.OutputGiven, o.OutputsEnded, o.OutputsClosed)
		}
		return
	case "stop-at-resume":
		// Stopped during the set-up: refused at the resume, which is not
		// made; the program never ran.
		refused(StepProgramResume)
		if o.Started || o.Resumed || o.Ran {
			t.Errorf("started %v, resumed %v, ran %v; the stop came before the resume", o.Started, o.Resumed, o.Ran)
		}
		return
	case "resume-2":
		refused(StepProgramResume)
		if o.Started || o.Ran {
			t.Errorf("started %v, ran %v; the program was never resumed", o.Started, o.Ran)
		}
		return
	case "ctime-fail":
		// The creation time not read: the record stays "creating" (no
		// "created"), and is cleared once the launcher's end is confirmed.
		refused(StepLauncherStart)
		if slices.ContainsFunc(o.Calls, func(c string) bool { return strings.HasPrefix(c, "created") }) {
			t.Errorf("calls %v: the record got an id without a creation time", o.Calls)
		}
		return
	case "disable-fail":
		// The disable after the create not verified: the id and creation
		// time are recorded before the refusal.
		refused(StepLauncherStart)
		if i, j := slices.Index(o.Calls, "created true"), slices.Index(o.Calls, "clear"); i < 0 || j < i {
			t.Errorf("calls %v: want the id recorded before the clear", o.Calls)
		}
		return
	case "bad-password":
		if o.Step != StepSignIn || o.Code != 1326 {
			t.Errorf("refused at %q, code %d: %s; want the sign-in, 1326", o.Step, o.Code, o.Err)
		}
		return
	}
	if o.Step != "" || o.Err != "" || o.EndErr != "" {
		t.Fatalf("step %q: %s; end: %s", o.Step, o.Err, o.EndErr)
	}
	if o.Exit != 0 || o.Facts.User != c.RunnerSID || !strings.EqualFold(o.Facts.Cwd, o.Cwd) {
		t.Errorf("exit %d, facts %+v (output %q); want the runner %s in %s", o.Exit, o.Facts, o.Output, c.RunnerSID, o.Cwd)
	}
	if !o.Ran {
		t.Error("the program's marker is missing")
	}
	if o.ErrOutput != stderrMarker || strings.Contains(o.Output, stderrMarker) {
		t.Errorf("standard error %q, standard output %q: want the marker on standard error alone", o.ErrOutput, o.Output)
	}
	if o.EntryName != "f.txt" || o.Link {
		t.Errorf("entry %q, link %v", o.EntryName, o.Link)
	}
	wantCalls := []string{"grant_run", "creating", "created true", "clear"}
	if sc.Way == WayFile {
		wantCalls = append(wantCalls, "grant_secret")
	}
	if !slices.Equal(o.Calls, wantCalls) {
		t.Errorf("calls %v, want %v", o.Calls, wantCalls)
	}
	switch sc.Way {
	case WayEnv:
		if o.Facts.EnvHash != vh {
			t.Errorf("the env value did not reach the program: %+v", o.Facts)
		}
	case WayStdin:
		if o.Facts.StdinHash != vh {
			t.Errorf("the stdin value did not reach the program: %+v", o.Facts)
		}
		// Read from Spec.Output, before the stdin write: the program's
		// output past a pipe's size, written before it read its input,
		// did not block the write.
		if want := map[bool]int{true: writeFirst}[sc.WriteFirst]; o.WrittenFirst != want {
			t.Errorf("written before the input: %d bytes, want %d", o.WrittenFirst, want)
		}
	default:
		if o.Facts.EnvHash != "" || o.Facts.StdinBytes != 0 {
			t.Errorf("a value reached a program that has none: %+v", o.Facts)
		}
	}
}

// removeService stops and deletes the service, and removes the profile
// Windows made for its account (left behind while in use, logged).
func removeService(t *testing.T, m *mgr.Mgr, s *mgr.Service, name, sid string) {
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		for end := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			st, err := s.Query()
			if err != nil || st.State == svc.Stopped || time.Now().After(end) {
				break
			}
		}
	}
	if err := s.Delete(); err != nil {
		t.Errorf("deleting %s: %v", name, err)
	}
	s.Close()
	p, _ := windows.UTF16PtrFromString(sid)
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Second) {
		r, _, e := procDeleteProfileW.Call(uintptr(unsafe.Pointer(p)), 0, 0)
		if r != 0 || errors.Is(e, windows.ERROR_FILE_NOT_FOUND) {
			return
		}
		if time.Now().After(end) {
			t.Logf("the profile of %s is left behind: %v", name, e)
			return
		}
	}
}

// fileClosed reports whether f has been closed, without closing it: its
// handle can no longer be used (Control fails, "use of closed file").
func fileClosed(f *os.File) bool {
	rc, err := f.SyscallConn()
	return err != nil || rc.Control(func(uintptr) {}) != nil
}
