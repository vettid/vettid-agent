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
)

const (
	otherUserEnv = "VETTID_AGENT_TEST_OTHER_USER"
	// programEnv makes this test binary the run's program.
	programEnv = "VETTID_RUNSTART_PROGRAM"
	// testSecretName is the env secret's variable in the tests.
	testSecretName = "VETTID_RUNSTART_SECRET"
	// launcherHookEnv is launcher.HookEnv, which only the launchertest
	// build defines.
	launcherHookEnv = "VETTID_LAUNCHER_TEST_HOOK"
)

// testValue is the tests' secret value: fixed and public.
const testValue = "runstart-test-value-0123456789"

func TestMain(m *testing.M) {
	if os.Getenv(programEnv) == "1" {
		os.Exit(programMain())
	}
	os.Exit(m.Run())
}

// programFacts is what the program reports about itself.
type programFacts struct {
	Cwd        string `json:"cwd"`
	User       string `json:"user"`
	EnvHash    string `json:"env_hash,omitempty"`
	StdinHash  string `json:"stdin_hash,omitempty"`
	StdinBytes int    `json:"stdin_bytes"`
}

func programMain() int {
	var f programFacts
	f.Cwd, _ = os.Getwd()
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
		f.User = u.User.Sid.String()
	}
	if v, ok := os.LookupEnv(testSecretName); ok {
		h := sha256.Sum256([]byte(v))
		f.EnvHash = hex.EncodeToString(h[:])
	}
	in, _ := io.ReadAll(io.LimitReader(os.Stdin, 1<<16))
	f.StdinBytes = len(in)
	if len(in) > 0 {
		h := sha256.Sum256(in)
		f.StdinHash = hex.EncodeToString(h[:])
	}
	b, _ := json.Marshal(f)
	_, _ = os.Stdout.Write(b)
	return 0
}

// scenario is one start the service makes.
type scenario struct {
	Name        string `json:"name"`
	Way         Way    `json:"way"`
	Hooks       string `json:"hooks,omitempty"`        // the launchertest build, with these hooks
	BadImage    bool   `json:"bad_image,omitempty"`    // a file identity the program's image is not
	BadPassword bool   `json:"bad_password,omitempty"` // a wrong password
	Denied      bool   `json:"denied,omitempty"`       // cwd's only entry denied to the run
}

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
	EntryName string       `json:"entry_name,omitempty"`
	GoneAfter string       `json:"gone_after,omitempty"`
	Link      bool         `json:"link,omitempty"`
	EndErr    string       `json:"end_err,omitempty"`
	Calls     []string     `json:"calls"`
	// StationClean says the station's list holds no entry for the run's
	// logon SID after the start or the end.
	StationClean bool   `json:"station_clean"`
	Logon        string `json:"logon,omitempty"`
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
	{Name: "env", Way: WayEnv},
	{Name: "stdin", Way: WayStdin},
	{Name: "file", Way: WayFile},
	{Name: "readback-fail", Hooks: "readback-fail"},
	{Name: "denied", Denied: true},
	{Name: "bad-image", BadImage: true},
	{Name: "bad-password", BadPassword: true},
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
	// Before a refusal at the launcher-gone check, the outer test sweeps
	// for what holds the launcher (it alone can: an administrator with
	// SeDebugPrivilege).
	stillThereHook = func(pid, tid uint32, releases string) {
		still, swept := filepath.Join(s.c.Dir, "still.txt"), filepath.Join(s.c.Dir, "swept.txt")
		_ = os.WriteFile(still, []byte(fmt.Sprint(pid, tid)), 0o600)
		defer func() {
			// After the sweep: release the service's objects one by one.
			_ = os.WriteFile(filepath.Join(s.c.Dir, fmt.Sprintf("releases-%d.txt", pid)), []byte(releases), 0o600)
		}()
		for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if _, err := os.Stat(swept); err == nil {
				break
			}
		}
		_ = os.Remove(still)
		_ = os.Remove(swept)
	}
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
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		o.Err = err.Error()
		return o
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
	env := []string{
		"SystemRoot=" + os.Getenv("SystemRoot"), "windir=" + os.Getenv("SystemRoot"), "SystemDrive=" + os.Getenv("SystemDrive"),
		"PATH=" + filepath.Join(os.Getenv("SystemRoot"), "System32"),
		"USERPROFILE=" + tmp, "HOME=" + tmp, "TEMP=" + tmp, "TMP=" + tmp, "APPDATA=" + tmp, "LOCALAPPDATA=" + tmp,
		programEnv + "=1",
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
		Program: c.Program, CmdLine: windows.EscapeArg(c.Program), Cwd: cwd,
		ImageVolume: c.ImageVolume, ImageIndex: c.ImageIndex,
		Way: sc.Way, SecretName: testSecretName,
		Folders: testFolders{run: run, calls: &o.Calls},
		Record:  testRecord{calls: &o.Calls},
	}
	if sc.BadImage {
		spec.ImageIndex++
	}
	if sc.Way == WayEnv || sc.Way == WayStdin {
		spec.Value = []byte(testValue)
	}
	r, err := Start(spec)
	clear(pw)
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			o.Step, o.Code, o.Started, o.Pending = e.Step, e.Code, e.Started, e.Pending
			o.Text, _ = MemberText(e.Step, e.Code)
		}
		o.Err = err.Error()
		o.StationClean = stationClean("")
		return o
	}
	o.EntryName, o.GoneAfter = r.EntryName, r.GoneAfter.String()
	out, _ := io.ReadAll(io.LimitReader(r.Output, 1<<16))
	o.Output = string(out)
	_ = json.Unmarshal(out, &o.Facts)
	o.Exit, err = r.Wait(30 * time.Second)
	if err != nil {
		o.Err = "wait: " + err.Error()
	}
	o.Logon = r.logon
	res, err := r.End()
	if err != nil {
		o.EndErr = err.Error()
	}
	o.Link = res.BecameLink
	_ = r.Output.Close()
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

// TestStartInService: see the file's comment.
func TestStartInService(t *testing.T) {
	requireElevated(t)
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	name := "vettid-rs-" + testHex(t, 4)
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
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := serviceConfig{
		RunnerName: acct.Name, RunnerSID: acct.SID.String(), Password: string(pw), ServiceSID: svcSID.String(),
		Dir: dir, Launcher: filepath.Join(bin, "vettid-agent-launcher.exe"), Hooks: filepath.Join(bin, "vettid-agent-launcher-hooks.exe"),
		Program: filepath.Join(bin, "program.exe"), Scenarios: scenarios, Out: filepath.Join(dir, "result.json"),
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
	if err := s.Start(); err != nil {
		t.Fatalf("starting the service: %v", err)
	}
	var rec []byte
	swept := ""
	for end := time.Now().Add(5 * time.Minute); ; time.Sleep(50 * time.Millisecond) {
		if rec, err = os.ReadFile(c.Out); err == nil && len(rec) > 0 {
			break
		}
		if b, err := os.ReadFile(filepath.Join(dir, "still.txt")); err == nil && len(b) > 0 && string(b) != swept {
			swept = string(b)
			var pid, tid uint32
			_, _ = fmt.Sscan(swept, &pid, &tid)
			t.Logf("the launcher %d is still there; its holders: %s; its first thread %d: %s", pid, holders(pid), tid, threadHolders(tid))
			_ = os.WriteFile(filepath.Join(dir, "swept.txt"), []byte("1"), 0o600)
		}
		if time.Now().After(end) {
			st, _ := s.Query()
			t.Fatalf("no record from the service (state %d, exit %d)", st.State, st.Win32ExitCode)
		}
	}
	t.Logf("service %s, runner %s:\n%s", name, c.RunnerSID, rec)
	if m, _ := filepath.Glob(filepath.Join(dir, "releases-*.txt")); len(m) > 0 {
		for _, f := range m {
			b, _ := os.ReadFile(f)
			t.Logf("%s: %s", filepath.Base(f), b)
		}
	}
	var out []outcome
	if err := json.Unmarshal(rec, &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]outcome{}
	for _, o := range out {
		got[o.Name] = o
	}
	valueHash := sha256.Sum256([]byte(testValue))
	vh := hex.EncodeToString(valueHash[:])
	for _, sc := range scenarios {
		t.Run(sc.Name, func(t *testing.T) {
			o, ok := got[sc.Name]
			if !ok {
				t.Fatal("no outcome")
			}
			checkOutcome(t, c, sc, o, vh)
		})
	}
}

func checkOutcome(t *testing.T, c serviceConfig, sc scenario, o outcome, vh string) {
	if !o.StationClean {
		t.Errorf("the station keeps a run's entry")
	}
	refused := func(step string) {
		t.Helper()
		if o.Step != step || o.Pending {
			t.Errorf("refused at %q (pending %v): %s; want %q", o.Step, o.Pending, o.Err, step)
		}
		if slices.Contains(o.Calls, "grant_run") && !slices.Contains(o.Calls, "revoke") {
			t.Errorf("calls %v: granted, not revoked", o.Calls)
		}
	}
	switch sc.Name {
	case "readback-fail":
		refused(launcher.StepTokenReadBack)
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
	default:
		if o.Facts.EnvHash != "" || o.Facts.StdinBytes != 0 {
			t.Errorf("a value reached a program that has none: %+v", o.Facts)
		}
	}
}

// holders sweeps the system's handles for those to the process pid
// (SystemExtendedHandleInformation, with SeDebugPrivilege enabled) and
// names each holder's process, handle value and access.
func holders(pid uint32) string {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err == nil {
		var luid windows.LUID
		if windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeDebugPrivilege"), &luid) == nil {
			tp := windows.Tokenprivileges{PrivilegeCount: 1}
			tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
			_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
		}
		tok.Close()
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "opening it: " + err.Error()
	}
	defer windows.CloseHandle(h)
	// One of this process's own thread handles, open before the sweep,
	// gives the thread type's index.
	th, err := windows.OpenThread(windows.THREAD_QUERY_LIMITED_INFORMATION, false, windows.GetCurrentThreadId())
	if err != nil {
		return "opening this thread: " + err.Error()
	}
	defer windows.CloseHandle(th)
	type entry struct {
		Object, PID, Handle uintptr
		Access              uint32
		BackTrace, TypeIdx  uint16
		Attributes, Reserve uint32
	}
	var buf []byte
	for n := uint32(1 << 22); ; n *= 2 {
		buf = make([]byte, n)
		var ret uint32
		err := windows.NtQuerySystemInformation(64 /* SystemExtendedHandleInformation */, unsafe.Pointer(&buf[0]), n, &ret)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.STATUS_INFO_LENGTH_MISMATCH) || n > 1<<28 {
			return "the sweep: " + err.Error()
		}
	}
	count := *(*uintptr)(unsafe.Pointer(&buf[0]))
	entries := unsafe.Slice((*entry)(unsafe.Pointer(&buf[2*unsafe.Sizeof(uintptr(0))])), count)
	self := uintptr(windows.GetCurrentProcessId())
	var obj uintptr
	for _, e := range entries {
		if e.PID == self && e.Handle == uintptr(h) {
			obj = e.Object
		}
	}
	if obj == 0 {
		return fmt.Sprintf("its object address not found among %d handles", count)
	}
	var found []string
	for _, e := range entries {
		if e.Object != obj || (e.PID == self && e.Handle == uintptr(h)) {
			continue
		}
		name := "?"
		if p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(e.PID)); err == nil {
			b := make([]uint16, windows.MAX_PATH)
			n := uint32(len(b))
			if windows.QueryFullProcessImageName(p, 0, &b[0], &n) == nil {
				name = windows.UTF16ToString(b[:n])
			}
			windows.CloseHandle(p)
		}
		found = append(found, fmt.Sprintf("pid %d (%s) handle %#x access %#x", e.PID, name, e.Handle, e.Access))
	}
	// Handles to the launcher's threads: each live thread object keeps
	// its process. A thread handle's type index is read from one of this
	// process's own; every thread handle elsewhere is duplicated here and
	// asked for its process id.
	var threadType uint16
	for _, e := range entries {
		if e.PID == self && e.Handle == uintptr(th) {
			threadType = e.TypeIdx
		}
	}
	owners := map[uintptr]windows.Handle{}
	defer func() {
		for _, p := range owners {
			if p != 0 {
				windows.CloseHandle(p)
			}
		}
	}()
	checked := 0
	for _, e := range entries {
		if e.TypeIdx != threadType || e.PID == self || threadType == 0 {
			continue
		}
		src, ok := owners[e.PID]
		if !ok {
			src, _ = windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, uint32(e.PID))
			owners[e.PID] = src
		}
		if src == 0 {
			continue
		}
		var d windows.Handle
		if windows.DuplicateHandle(src, windows.Handle(e.Handle), windows.CurrentProcess(), &d, windows.THREAD_QUERY_LIMITED_INFORMATION, false, 0) != nil {
			continue
		}
		checked++
		p, err := processIDOfThread(d)
		windows.CloseHandle(d)
		if err == nil && p == pid {
			name := "?"
			if q, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(e.PID)); err == nil {
				b := make([]uint16, windows.MAX_PATH)
				n := uint32(len(b))
				if windows.QueryFullProcessImageName(q, 0, &b[0], &n) == nil {
					name = windows.UTF16ToString(b[:n])
				}
				windows.CloseHandle(q)
			}
			found = append(found, fmt.Sprintf("a thread handle in pid %d (%s) handle %#x access %#x", e.PID, name, e.Handle, e.Access))
		}
	}
	if len(found) == 0 {
		return fmt.Sprintf("none found among %d handles (%d thread handles checked)", count, checked)
	}
	return strings.Join(found, "; ")
}

// threadHolders sweeps the system's handles for those to the thread tid
// by its object's address (so a protected process's handles count too),
// and names each holder.
func threadHolders(tid uint32) string {
	th, err := windows.OpenThread(windows.THREAD_QUERY_LIMITED_INFORMATION, false, tid)
	if err != nil {
		return "opening it: " + err.Error()
	}
	defer windows.CloseHandle(th)
	type entry struct {
		Object, PID, Handle uintptr
		Access              uint32
		BackTrace, TypeIdx  uint16
		Attributes, Reserve uint32
	}
	var buf []byte
	for n := uint32(1 << 22); ; n *= 2 {
		buf = make([]byte, n)
		var ret uint32
		err := windows.NtQuerySystemInformation(64, unsafe.Pointer(&buf[0]), n, &ret)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.STATUS_INFO_LENGTH_MISMATCH) || n > 1<<28 {
			return "the sweep: " + err.Error()
		}
	}
	count := *(*uintptr)(unsafe.Pointer(&buf[0]))
	entries := unsafe.Slice((*entry)(unsafe.Pointer(&buf[2*unsafe.Sizeof(uintptr(0))])), count)
	self := uintptr(windows.GetCurrentProcessId())
	var obj uintptr
	for _, e := range entries {
		if e.PID == self && e.Handle == uintptr(th) {
			obj = e.Object
		}
	}
	if obj == 0 {
		return "its object address not found"
	}
	var found []string
	for _, e := range entries {
		if e.Object != obj || (e.PID == self && e.Handle == uintptr(th)) {
			continue
		}
		name := "?"
		if p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(e.PID)); err == nil {
			b := make([]uint16, windows.MAX_PATH)
			n := uint32(len(b))
			if windows.QueryFullProcessImageName(p, 0, &b[0], &n) == nil {
				name = windows.UTF16ToString(b[:n])
			}
			windows.CloseHandle(p)
		}
		found = append(found, fmt.Sprintf("pid %d (%s) handle %#x access %#x", e.PID, name, e.Handle, e.Access))
	}
	if len(found) == 0 {
		return "no handle found"
	}
	return strings.Join(found, "; ")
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
