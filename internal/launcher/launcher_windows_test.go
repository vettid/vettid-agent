//go:build windows

package launcher

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/vettid/vettid-agent/internal/runner"
	"golang.org/x/sys/windows"
)

// The elevated tests make a real runner account (internal/runner), sign
// it in by a batch logon, and play the service's part of
// AGENT-SEPARATE-ACCOUNT §2 around the launcher: the token's default
// list, the run folders, the report and secret pipes, the job and the
// standard pipes. The service's own start path (CreateProcessAsUser with
// the launcher's lists and its job at creation, which needs
// SeAssignPrimaryTokenPrivilege, and the late checks) is not this
// package's; here the launcher is started through the secondary logon
// (CreateProcessWithTokenW, which an elevated administrator may call)
// and put in its job while suspended. What is tested is the launcher:
// its token lock, the program's token and lists, the folder, the secret
// and key file, the report and the exit.

// otherUserEnv, set to 1 by the Windows CI job's step for these tests,
// lets them make real local accounts.
const otherUserEnv = "VETTID_AGENT_TEST_OTHER_USER"

// programEnv marks the test binary started as the program: it writes
// what it sees to its standard output and exits.
const programEnv = "VETTID_LAUNCHER_TEST_PROGRAM"

// keyEnv names the key file the program reads, in its environment.
const keyEnv = "VETTID_LAUNCHER_TEST_KEY"

// secretName is the env secret's variable in the tests.
const secretName = "VETTID_LAUNCHER_TEST_SECRET"

func TestMain(m *testing.M) {
	if os.Getenv(programEnv) == "1" {
		if os.Getenv(exitEnv) == "1" {
			os.Exit(0) // a program that exits at once
		}
		os.Exit(programMain())
	}
	os.Exit(m.Run())
}

// programFacts is what the program reports about itself.
type programFacts struct {
	User          string   `json:"user"`
	LogonSID      string   `json:"logon_sid"`
	Privileges    []string `json:"privileges"`
	ConsoleDeny   bool     `json:"console_logon_deny_only"`
	LocalEnabled  bool     `json:"local_enabled"`
	Restricted    bool     `json:"restricted"`
	TokenList     string   `json:"token_list"`
	DefaultList   string   `json:"default_list"`
	Cwd           string   `json:"cwd"`
	CwdID         string   `json:"cwd_id"` // "." opened by its path, as the loader does
	SecretHash    string   `json:"secret_hash,omitempty"`
	SecretPresent bool     `json:"secret_present"`
	KeyHash       string   `json:"key_hash,omitempty"`
	KeyError      string   `json:"key_error,omitempty"`
	KeyOwner      string   `json:"key_owner,omitempty"`
	KeyList       string   `json:"key_list,omitempty"`
	HasConsole    bool     `json:"has_console"`
	Leak          string   `json:"leak,omitempty"`
	Errors        []string `json:"errors,omitempty"`
}

// exitEnv makes the program exit at once; chdirEnv makes it change its
// working folder to the folder named, say so on its standard output, and
// wait.
const (
	exitEnv  = "VETTID_LAUNCHER_TEST_EXIT"
	chdirEnv = "VETTID_LAUNCHER_TEST_CHDIR"
)

func programMain() int {
	if v := os.Getenv(chdirEnv); v != "" {
		if err := os.Chdir(v); err != nil {
			fmt.Println("chdir failed: " + err.Error())
			return 1
		}
		fmt.Println("changed")
		time.Sleep(10 * time.Second)
		return 0
	}
	var f programFacts
	fail := func(what string, err error) { f.Errors = append(f.Errors, what+": "+err.Error()) }
	tok := windows.GetCurrentProcessToken()
	if u, err := tok.GetTokenUser(); err != nil {
		fail("user", err)
	} else {
		f.User = u.User.Sid.String()
	}
	if s, err := LogonSID(tok); err != nil {
		fail("logon SID", err)
	} else {
		f.LogonSID = s
	}
	if g, err := tok.GetTokenGroups(); err != nil {
		fail("groups", err)
	} else {
		for _, a := range g.AllGroups() {
			switch a.Sid.String() {
			case consoleLogonSID:
				f.ConsoleDeny = a.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0
			case "S-1-2-0":
				f.LocalEnabled = a.Attributes&windows.SE_GROUP_ENABLED != 0
			}
		}
	}
	f.Privileges = privilegeNames(tok)
	f.Restricted, _ = tok.IsRestricted()
	var own windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.READ_CONTROL|windows.TOKEN_QUERY, &own); err != nil {
		fail("own token", err)
	} else {
		if l, err := ObjectList(windows.Handle(own)); err != nil {
			fail("token list", err)
		} else {
			f.TokenList = l
		}
		if l, err := DefaultList(own); err != nil {
			fail("default list", err)
		} else {
			f.DefaultList = l
		}
		own.Close()
	}
	f.Cwd, _ = os.Getwd()
	if h, err := windows.CreateFile(windows.StringToUTF16Ptr("."), windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0); err != nil {
		fail("opening .", err)
	} else {
		if f.CwdID, err = fileID(h); err != nil {
			fail("the identity of .", err)
		}
		windows.CloseHandle(h)
	}
	// GetConsoleCP answers 0 when the process has no console.
	if cp, _, _ := procGetConsoleCP.Call(); cp != 0 {
		f.HasConsole = true
	}
	if v := os.Getenv(leakEnv); v != "" {
		f.Leak = leakCheck(v)
	}
	if v, ok := os.LookupEnv(secretName); ok {
		f.SecretPresent = true
		h := sha256.Sum256([]byte(v))
		f.SecretHash = hex.EncodeToString(h[:])
	}
	if p := os.Getenv(keyEnv); p != "" {
		if b, err := os.ReadFile(p); err != nil {
			f.KeyError = err.Error()
		} else {
			h := sha256.Sum256(b)
			f.KeyHash = hex.EncodeToString(h[:])
		}
		// The owner's implicit READ_CONTROL reads them.
		if sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION); err != nil {
			fail("the key file's descriptor", err)
		} else {
			if o, _, err := sd.Owner(); err != nil {
				fail("the key file's owner", err)
			} else {
				f.KeyOwner = o.String()
			}
			if l, err := listOf(sd); err != nil {
				fail("the key file's list", err)
			} else {
				f.KeyList = l
			}
		}
	}
	_ = json.NewEncoder(os.Stdout).Encode(&f)
	return 0
}

var (
	procGetConsoleCP = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleCP")
)

// leakEnv is the hooks build's "<handle value> <image path>" (LeakEnv in
// hooks_fault_windows.go).
const leakEnv = "VETTID_LAUNCHER_TEST_LEAK"

// leakCheck reports whether the handle value the launcher held names the
// launcher's image in this process: "held" if so.
func leakCheck(v string) string {
	val, path, ok := strings.Cut(v, " ")
	if !ok || strings.HasPrefix(path, "error:") {
		return "unreadable: " + v
	}
	var h uintptr
	if _, err := fmt.Sscanf(val, "%d", &h); err != nil || h == 0 {
		return "unreadable: " + v
	}
	got, err := finalPath(windows.Handle(h))
	if err != nil {
		return fmt.Sprintf("not held (%v)", err)
	}
	if strings.EqualFold(got, path) {
		return "held"
	}
	return fmt.Sprintf("not held (the value names %q)", got)
}

func privilegeNames(tok windows.Token) []string {
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenPrivileges, nil, 0, &n)
	if n == 0 {
		return []string{"?"}
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenPrivileges, &buf[0], n, &n); err != nil {
		return []string{"?" + err.Error()}
	}
	var out []string
	for _, a := range (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0])).AllPrivileges() {
		name := make([]uint16, 128)
		l := uint32(len(name))
		if err := lookupPrivilegeName(&a.Luid, &name[0], &l); err != nil {
			out = append(out, fmt.Sprintf("%d.%d", a.Luid.HighPart, a.Luid.LowPart))
			continue
		}
		out = append(out, windows.UTF16ToString(name[:l]))
	}
	return out
}

var procLookupPrivilegeNameW = advapi32.NewProc("LookupPrivilegeNameW")

func lookupPrivilegeName(luid *windows.LUID, name *uint16, n *uint32) error {
	if r, _, e := procLookupPrivilegeNameW.Call(0, uintptr(unsafe.Pointer(luid)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(n))); r == 0 {
		return e
	}
	return nil
}

// TestLauncherIsGUI: the launcher builds as a GUI-subsystem program
// (§3 (f): no console, so no conhost) with -ldflags -H=windowsgui.
func TestLauncherIsGUI(t *testing.T) {
	exe := buildLauncher(t, t.TempDir())
	f, err := pe.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var sub uint16
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		sub = h.Subsystem
	case *pe.OptionalHeader32:
		sub = h.Subsystem
	}
	if sub != pe.IMAGE_SUBSYSTEM_WINDOWS_GUI {
		t.Fatalf("subsystem %d, want %d (GUI)", sub, pe.IMAGE_SUBSYSTEM_WINDOWS_GUI)
	}
}

func buildLauncher(t *testing.T, dir string, tags ...string) string {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	exe := filepath.Join(dir, "vettid-agent-launcher.exe")
	if len(tags) > 0 {
		exe = filepath.Join(dir, "vettid-agent-launcher-hooks.exe")
	}
	cmd := exec.Command(gobin, "build", "-buildvcs=false", "-tags="+strings.Join(tags, ","), "-ldflags", "-H=windowsgui", "-o", exe, "github.com/vettid/vettid-agent/cmd/vettid-agent-launcher")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v: %s", err, out)
	}
	return exe
}

// hookEnv names the hooks for the hooks build (HookEnv in
// hooks_fault_windows.go).
const hookEnv = "VETTID_LAUNCHER_TEST_HOOK"

// TestHooksOnlyWithTag: a default build of the launcher (which release
// builds are) holds none of the test hooks; a launchertest build does.
func TestHooksOnlyWithTag(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		exe  string
		want bool
	}{{buildLauncher(t, dir), false}, {buildLauncher(t, dir, "launchertest"), true}} {
		b, err := os.ReadFile(c.exe)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{hookEnv, leakEnv, "readback-fail", "image-mismatch", "final-report-fail", "cwd-handle-fail",
			"VETTID_LAUNCHER_TEST_SENTINEL", "the value names another file"} {
			if got := bytes.Contains(b, []byte(s)); got != c.want {
				t.Errorf("%s holds %q: %v, want %v", filepath.Base(c.exe), s, got, c.want)
			}
		}
	}
}

// TestNoArgsExits2: the launcher refuses a bad command line with exit 2,
// and exits 3 with no report pipe, saying why on standard error (run as
// this user; no account needed).
func TestNoArgsExits2(t *testing.T) {
	exe := buildLauncher(t, t.TempDir())
	// Each early exit says why on standard error, as one line.
	out, err := exec.Command(exe, "-report", "nonsense").CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != ExitUsage || !strings.Contains(string(out), "-report is not a run pipe name") {
		t.Fatalf("exit: %v, said %q", err, out)
	}
	out, err = exec.Command(exe, "-report", `\\.\pipe\vettid-run-00000000000000ff`, "-service", "S-1-5-18",
		"-cwd", `C:\`, "-program", `C:\Windows\System32\whoami.exe`, "-cmdline", "whoami").CombinedOutput()
	if !errors.As(err, &ee) || ee.ExitCode() != ExitNoReport || !strings.Contains(string(out), "opening the report pipe") {
		t.Fatalf("no pipe: %v, said %q; want exit %d", err, out, ExitNoReport)
	}
}

// ---------------------------------------------------------------------
// The service's part, for the elevated tests.

func requireElevated(t *testing.T) {
	t.Helper()
	if os.Getenv(otherUserEnv) != "1" {
		t.Skipf("set %s=1 to make runner accounts (CI only)", otherUserEnv)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("%s=1 needs an elevated (administrator) process", otherUserEnv)
	}
}

var (
	procLogonUserW              = advapi32.NewProc("LogonUserW")
	procCreateProcessWithTokenW = advapi32.NewProc("CreateProcessWithTokenW")
	procGetNamedPipeClientPID   = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetNamedPipeClientProcessId")
)

func randHex(t *testing.T, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// world is one test runner, signed in, with its folders.
type world struct {
	t        *testing.T
	tok      windows.Token
	logon    string
	runner   string
	service  string
	root     string
	bin      string // the launcher's folder and the program (this test binary)
	launcher string
	hooks    string // the launchertest build
	program  string
	work     string // read and list for the logon SID
	writable string // modify for the logon SID
	key      string // key/: add file and traverse for the logon SID
}

func newWorld(t *testing.T) *world {
	requireElevated(t)
	w := &world{t: t}
	pairing := "lt-" + randHex(t, 4)
	acct, pw, err := runner.Create(pairing, 1)
	if err != nil {
		t.Fatalf("runner.Create: %v", err)
	}
	t.Cleanup(func() {
		if err := runner.Remove(pairing, 1); err != nil {
			t.Errorf("runner.Remove: %v", err)
		}
	})
	w.runner = acct.SID.String()
	w.tok = logon(t, acct.Name, pw)
	clear(pw)
	t.Cleanup(func() { w.tok.Close() })
	if w.logon, err = LogonSID(w.tok); err != nil {
		t.Fatal(err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	w.service = u.User.Sid.String()
	// §2 step 4: the launcher's default list, the logon SID's entry kept.
	def := fmt.Sprintf("D:(A;;GA;;;%s)(A;;GA;;;SY)(A;;0x121001;;;%s)(A;;0x100000;;;OW)", w.logon, w.service)
	if err := SetDefaultList(w.tok, def); err != nil {
		t.Fatalf("the default list: %v", err)
	}

	w.root = filepath.Join(os.Getenv("SystemDrive")+`\`, "vettid-lt-"+randHex(t, 6))
	w.mkdir(w.root, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%s)", w.service))
	t.Cleanup(func() {
		// The runner-owned key file grants an administrator nothing, so
		// ownership is taken and the lists reset first, as an elevated
		// repair would.
		if out, err := exec.Command("takeown", "/F", w.root, "/R", "/A", "/D", "Y").CombinedOutput(); err != nil {
			t.Errorf("takeown: %v: %s", err, out)
		}
		if out, err := exec.Command("icacls", w.root, "/reset", "/T", "/C", "/Q").CombinedOutput(); err != nil {
			t.Errorf("icacls: %v: %s", err, out)
		}
		if err := os.RemoveAll(w.root); err != nil {
			t.Errorf("removing %s: %v", w.root, err)
		}
	})
	w.bin = filepath.Join(w.root, "bin")
	w.mkdir(w.bin, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%s)(A;OICI;0x1200a9;;;%s)", w.service, w.logon))
	w.launcher = buildLauncher(t, w.bin)
	w.hooks = buildLauncher(t, w.bin, "launchertest")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	w.program = filepath.Join(w.bin, "program.exe")
	copyFile(t, self, w.program)
	w.work = filepath.Join(w.root, "work")
	w.mkdir(w.work, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%s)(A;OICI;0x1200a9;;;%s)", w.service, w.logon))
	w.writable = filepath.Join(w.root, "writable")
	w.mkdir(w.writable, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%s)(A;OICI;0x1301bf;;;%s)", w.service, w.logon))
	w.key = filepath.Join(w.root, "key")
	w.mkdir(w.key, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%s)(A;;0x100022;;;%s)", w.service, w.logon))
	return w
}

// on is w bound to t (a subtest's), so its failures stop that test.
func (w *world) on(t *testing.T) *world {
	c := *w
	c.t = t
	return &c
}

func logon(t *testing.T, name string, pw []byte) windows.Token {
	t.Helper()
	n, _ := windows.UTF16PtrFromString(name)
	dot, _ := windows.UTF16PtrFromString(".")
	p := make([]uint16, 0, len(pw)+1)
	for _, c := range pw {
		p = append(p, uint16(c))
	}
	p = append(p, 0)
	defer clear(p)
	var tok windows.Token
	if r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(&p[0])),
		4 /* LOGON32_LOGON_BATCH */, 0, uintptr(unsafe.Pointer(&tok))); r == 0 {
		t.Fatalf("batch LogonUser: %v", e)
	}
	return tok
}

func (w *world) mkdir(path, sddl string) {
	w.t.Helper()
	sa, err := SecurityAttributes(sddl)
	if err != nil {
		w.t.Fatal(err)
	}
	p, _ := windows.UTF16PtrFromString(path)
	if err := windows.CreateDirectory(p, sa); err != nil {
		w.t.Fatalf("CreateDirectory %s: %v", path, err)
	}
}

func (w *world) mkfile(path, sddl string) {
	w.t.Helper()
	sa, err := SecurityAttributes(sddl)
	if err != nil {
		w.t.Fatal(err)
	}
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		w.t.Fatalf("CreateFile %s: %v", path, err)
	}
	windows.CloseHandle(h)
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// pipeServer is a run pipe's server end.
type pipeServer struct {
	name string
	h    windows.Handle
}

func (w *world) pipe(inbound bool, sddl string) *pipeServer {
	w.t.Helper()
	name := `\\.\pipe\vettid-run-` + randHex(w.t, 8)
	sa, err := SecurityAttributes(sddl)
	if err != nil {
		w.t.Fatal(err)
	}
	mode := uint32(windows.PIPE_ACCESS_OUTBOUND)
	if inbound {
		mode = windows.PIPE_ACCESS_INBOUND
	}
	n, _ := windows.UTF16PtrFromString(name)
	h, err := windows.CreateNamedPipe(n, mode|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 64<<10, 64<<10, 0, sa)
	if err != nil {
		w.t.Fatalf("CreateNamedPipe: %v", err)
	}
	p := &pipeServer{name: name, h: h}
	w.t.Cleanup(func() {
		if p.h != 0 {
			windows.CloseHandle(p.h)
		}
	})
	return p
}

// accept waits up to d for the launcher to connect, and checks that the
// client is the launcher.
func (p *pipeServer) accept(t *testing.T, launcherPID uint32, d time.Duration) error {
	done := make(chan error, 1)
	go func() {
		err := windows.ConnectNamedPipe(p.h, nil)
		if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			err = nil
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			return err
		}
	case <-time.After(d):
		// Unblock the wait with a connection of our own, then refuse.
		if n, err := windows.UTF16PtrFromString(p.name); err == nil {
			if h, err := windows.CreateFile(n, windows.FILE_READ_ATTRIBUTES, 0, nil, windows.OPEN_EXISTING, 0, 0); err == nil {
				windows.CloseHandle(h)
			}
		}
		<-done
		return errors.New("the launcher did not connect")
	}
	var pid uint32
	if r, _, e := procGetNamedPipeClientPID.Call(uintptr(p.h), uintptr(unsafe.Pointer(&pid))); r == 0 {
		return fmt.Errorf("GetNamedPipeClientProcessId: %w", e)
	}
	if pid != launcherPID {
		return fmt.Errorf("the client is process %d, not the launcher %d", pid, launcherPID)
	}
	return nil
}

func (p *pipeServer) Read(b []byte) (int, error) {
	var n uint32
	err := windows.ReadFile(p.h, b, &n, nil)
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) || (err == nil && n == 0) {
		return int(n), io.EOF
	}
	return int(n), err
}

// launch is one start of the launcher.
type launch struct {
	program  string // the program's image
	pi       windows.ProcessInformation
	job      windows.Handle
	out      *os.File // the program's (and the launcher's) standard output and error
	early    *Report
	final    *Report
	finalErr error // with noFinal: why no final frame was read
	exitCode uint32
	// dupBefore is the runner's TOKEN_DUPLICATE open of the launcher's
	// token (as the run's signed-in token) while it is suspended, before
	// its lock.
	dupBefore error
	// reportLevel and secretLevel are the impersonation levels the pipes'
	// clients allow, read from the server's side (0 if not read).
	reportLevel, secretLevel uint32
}

// runOpts says what the run asks for.
type runOpts struct {
	cwd      string
	readOnly bool
	envValue []byte // an env secret
	keyValue []byte // the runner-owned key file
	keyPath  string
	program  string            // another program than the test binary
	extraEnv map[string]string // more variables for the launcher, passed to the program
	hooks    string            // the hooks build, with these hooks
	alive    func(l *launch)   // called after the final report, before the launcher's exit
	noFinal  bool              // no final report is expected: wait for the exit only
	refused  bool              // the value may be refused: a failed write is not fatal
}

// start plays the service: pipes, job, the launcher started suspended
// and put in its job, resumed, its reports read and the secret written.
// It waits for the launcher's exit. The program, if started, is left
// suspended in the job.
func (w *world) start(o runOpts) *launch {
	t := w.t
	t.Helper()
	l := &launch{program: w.program}
	if o.program != "" {
		l.program = o.program
	}
	rp := w.pipe(true, fmt.Sprintf("D:P(A;;FA;;;%s)(A;;0x100002;;;%s)", w.service, w.logon))
	var sp *pipeServer
	program := w.program
	if o.program != "" {
		program = o.program
	}
	args := []string{"-report", rp.name, "-service", w.service, "-cwd", o.cwd,
		"-program", program, "-cmdline", `"` + program + `"`}
	if o.readOnly {
		args = append(args, "-readonly")
	}
	if o.envValue != nil || o.keyValue != nil {
		sp = w.pipe(false, fmt.Sprintf("D:P(A;;0x100081;;;%s)(A;;0x100081;;;%s)", w.service, w.logon))
		args = append(args, "-secret", sp.name)
		if o.envValue != nil {
			args = append(args, "-env", secretName)
		} else {
			args = append(args, "-key", o.keyPath)
		}
	}

	// The job: kill on close, UI limits (§3 (a)).
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.job = job
	t.Cleanup(func() { windows.CloseHandle(job) })
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		t.Fatal(err)
	}
	ui := uint32(0xff) // HANDLES, READCLIPBOARD, WRITECLIPBOARD, SYSTEMPARAMETERS, DISPLAYSETTINGS, GLOBALATOMS, DESKTOP, EXITWINDOWS
	if _, err := windows.SetInformationJobObject(job, 4 /* JobObjectBasicUIRestrictions */, uintptr(unsafe.Pointer(&ui)), 4); err != nil {
		t.Fatal(err)
	}

	// Standard handles: input from an empty pipe, output and error to one
	// pipe whose read end stays here.
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, sa, 0); err != nil {
		t.Fatal(err)
	}
	if err := windows.CreatePipe(&outR, &outW, sa, 0); err != nil {
		t.Fatal(err)
	}
	_ = windows.SetHandleInformation(inW, windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetHandleInformation(outR, windows.HANDLE_FLAG_INHERIT, 0)
	windows.CloseHandle(inW)
	l.out = os.NewFile(uintptr(outR), "out")
	t.Cleanup(func() { l.out.Close() })

	vars := map[string]string{
		"SystemRoot": os.Getenv("SystemRoot"), "windir": os.Getenv("SystemRoot"), "SystemDrive": os.Getenv("SystemDrive"),
		"PATH":        filepath.Join(os.Getenv("SystemRoot"), "System32"),
		"USERPROFILE": w.work, "HOME": w.work, "TEMP": w.work, "TMP": w.work, "APPDATA": w.work, "LOCALAPPDATA": w.work,
		programEnv: "1",
	}
	if o.envValue != nil {
		// The launcher drops a variable of the secret's name from the
		// environment it is given and sets the value it received.
		vars[secretName] = "the launcher must drop this"
	}
	if o.keyPath != "" {
		vars[keyEnv] = o.keyPath
	}
	for k, v := range o.extraEnv {
		vars[k] = v
	}
	exe := w.launcher
	if o.hooks != "" {
		exe = w.hooks
		vars[hookEnv] = o.hooks
	}
	env := envFor(vars)
	app, _ := windows.UTF16PtrFromString(exe)
	cl, _ := windows.UTF16FromString(windows.ComposeCommandLine(append([]string{exe}, args...)))
	dir, _ := windows.UTF16PtrFromString(w.bin)
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Flags: windows.STARTF_USESTDHANDLES,
		StdInput: inR, StdOutput: outW, StdErr: outW}
	r, _, e := procCreateProcessWithTokenW.Call(uintptr(w.tok), 0, uintptr(unsafe.Pointer(app)), uintptr(unsafe.Pointer(&cl[0])),
		uintptr(windows.CREATE_SUSPENDED|windows.CREATE_UNICODE_ENVIRONMENT), uintptr(unsafe.Pointer(&env[0])), uintptr(unsafe.Pointer(dir)),
		uintptr(unsafe.Pointer(si)), uintptr(unsafe.Pointer(&l.pi)))
	windows.CloseHandle(inR)
	windows.CloseHandle(outW)
	if r == 0 {
		t.Fatalf("CreateProcessWithTokenW: %v", e)
	}
	t.Cleanup(func() {
		windows.CloseHandle(l.pi.Thread)
		windows.CloseHandle(l.pi.Process)
	})
	if err := windows.AssignProcessToJobObject(job, l.pi.Process); err != nil {
		_ = windows.TerminateProcess(l.pi.Process, 1)
		t.Fatalf("AssignProcessToJobObject: %v", err)
	}
	// The pipes and folders name the logon SID read from the token the
	// test signed in; the launcher started through the secondary logon
	// must hold that same logon SID.
	var lt windows.Token
	if err := windows.OpenProcessToken(l.pi.Process, windows.TOKEN_QUERY, &lt); err != nil {
		_ = windows.TerminateProcess(l.pi.Process, 1)
		t.Fatalf("reading the launcher's token: %v", err)
	}
	ls, lerr := LogonSID(lt)
	dl, derr := DefaultList(lt)
	lt.Close()
	if lerr != nil || derr != nil || ls != w.logon {
		_ = windows.TerminateProcess(l.pi.Process, 1)
		t.Fatalf("the launcher's token: logon SID %s (%v), default list %s (%v); the signed-in token's logon SID %s", ls, lerr, dl, derr, w.logon)
	}
	// The control for the token lock's test: before the lock, can an
	// administrator open the launcher's token to duplicate it?
	l.dupBefore = w.openTokenAs(l.pi.Process, windows.TOKEN_DUPLICATE)
	if n, err := windows.ResumeThread(l.pi.Thread); err != nil || n != 1 {
		t.Fatalf("ResumeThread: %d, %v", n, err)
	}

	if err := rp.accept(t, l.pi.ProcessId, 30*time.Second); err != nil {
		// The launcher says on its standard error why it made no report.
		_ = windows.TerminateProcess(l.pi.Process, 1)
		_, _ = windows.WaitForSingleObject(l.pi.Process, 5000)
		said, _ := io.ReadAll(io.LimitReader(l.out, 4096))
		t.Fatalf("the report pipe: %v (launcher exit %s, said %q)", err, exitOf(l.pi.Process), said)
	}
	if sp != nil {
		if err := sp.accept(t, l.pi.ProcessId, 30*time.Second); err == nil {
			if l.early, err = ReadFrame(rp); err != nil {
				t.Fatalf("the early report: %v", err)
			}
			if l.early.Kind != KindEarly || l.early.LogonSID != w.logon || l.early.Failed() != "" {
				t.Fatalf("the early report: %+v (the token's logon SID %s)", l.early, w.logon)
			}
			if lvl, err := clientLevel(sp.h); err != nil {
				t.Logf("the secret pipe's client level: %v", err)
			} else {
				l.secretLevel = lvl
			}
			v := o.envValue
			if v == nil {
				v = o.keyValue
			}
			if _, err := (&handleWriter{h: sp.h}).Write(v); err != nil {
				if !o.refused {
					t.Fatalf("writing the value: %v", err)
				}
				t.Logf("writing the value: %v", err)
			}
			// Flushed (the launcher has read it all), then closed, as the
			// service does: the launcher reads to the pipe's end.
			_ = windows.FlushFileBuffers(sp.h)
			windows.CloseHandle(sp.h)
			sp.h = 0
		}
	}
	if o.noFinal {
		if ev, err := windows.WaitForSingleObject(l.pi.Process, 30000); err != nil || ev != windows.WAIT_OBJECT_0 {
			t.Fatalf("the launcher did not exit: %d, %v", ev, err)
		}
		if err := windows.GetExitCodeProcess(l.pi.Process, &l.exitCode); err != nil {
			t.Fatal(err)
		}
		// The launcher has exited, so the pipe has ended: whatever came is
		// read now.
		l.final, l.finalErr = ReadFrame(rp)
		return l
	}
	if l.final, err = ReadFrame(rp); err != nil {
		t.Fatalf("the final report: %v", err)
	}
	if lvl, err := clientLevel(rp.h); err != nil {
		t.Logf("the report pipe's client level: %v", err)
	} else {
		l.reportLevel = lvl
	}
	if o.alive != nil {
		o.alive(l)
	}
	if ev, err := windows.WaitForSingleObject(l.pi.Process, 30000); err != nil || ev != windows.WAIT_OBJECT_0 {
		t.Fatalf("the launcher did not exit: %d, %v", ev, err)
	}
	if err := windows.GetExitCodeProcess(l.pi.Process, &l.exitCode); err != nil {
		t.Fatal(err)
	}
	return l
}

var procImpersonateNamedPipeClient = advapi32.NewProc("ImpersonateNamedPipeClient")

var procImpersonateLoggedOnUser = advapi32.NewProc("ImpersonateLoggedOnUser")

// openTokenAs opens proc's token for rights as the runner (impersonating
// the run's signed-in token, which holds the same logon SID), on a locked
// thread, and reports the result.
func (w *world) openTokenAs(proc windows.Handle, rights uint32) error {
	runtime.LockOSThread()
	if r, _, e := procImpersonateLoggedOnUser.Call(uintptr(w.tok)); r == 0 {
		runtime.UnlockOSThread()
		return fmt.Errorf("ImpersonateLoggedOnUser: %w", e)
	}
	var tok windows.Token
	err := windows.OpenProcessToken(proc, rights, &tok)
	if err == nil {
		tok.Close()
	}
	if rerr := windows.RevertToSelf(); rerr != nil {
		panic(fmt.Sprintf("RevertToSelf: %v", rerr)) // never go on as the runner
	}
	runtime.UnlockOSThread()
	return err
}

// clientLevel is the impersonation level the pipe's client allows, read
// by impersonating it on this (locked) thread.
func clientLevel(h windows.Handle) (uint32, error) {
	runtime.LockOSThread()
	if r, _, e := procImpersonateNamedPipeClient.Call(uintptr(h)); r == 0 {
		runtime.UnlockOSThread()
		return 0, fmt.Errorf("ImpersonateNamedPipeClient: %w", e)
	}
	var tok windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok)
	var lvl, n uint32
	if err == nil {
		err = windows.GetTokenInformation(tok, windows.TokenImpersonationLevel, (*byte)(unsafe.Pointer(&lvl)), 4, &n)
		tok.Close()
	}
	if rerr := windows.RevertToSelf(); rerr != nil {
		panic(fmt.Sprintf("RevertToSelf: %v", rerr)) // never go on as the client
	}
	runtime.UnlockOSThread()
	return lvl, err
}

func exitOf(h windows.Handle) string {
	var c uint32
	if err := windows.GetExitCodeProcess(h, &c); err != nil {
		return err.Error()
	}
	return fmt.Sprintf("%#x", c)
}

// envFor is an environment block of vars.
func envFor(vars map[string]string) []uint16 {
	var b []uint16
	for k, v := range vars {
		u, _ := windows.UTF16FromString(k + "=" + v)
		b = append(b, u...)
	}
	return append(b, 0)
}

// enableDebug enables SeDebugPrivilege for this process until the test
// ends, so the test can read the program's lists as an administrator.
func enableDebug(t *testing.T) {
	t.Helper()
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeDebugPrivilege"), &luid); err != nil {
		t.Fatal(err)
	}
	set := func(attr uint32) error {
		tp := windows.Tokenprivileges{PrivilegeCount: 1}
		tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: attr}
		return windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
	}
	if err := set(windows.SE_PRIVILEGE_ENABLED); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var tok windows.Token
		if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES, &tok) == nil {
			tp := windows.Tokenprivileges{PrivilegeCount: 1}
			tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid}
			_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
			tok.Close()
		}
	})
}

// finish checks the program the launcher reported: its process and
// first-thread lists, its place in the job and its suspend count, then
// resumes it and reads what it reports about itself.
func (w *world) finish(l *launch) programFacts { return w.finishAfter(l, nil) }

// finishAfter is finish, calling after (if any) right after the resume,
// as the service's check after the resume runs.
func (w *world) finishAfter(l *launch, after func()) programFacts {
	t := w.t
	t.Helper()
	if l.exitCode != ExitOK || l.final.Failed() != "" || l.final.PID == 0 {
		t.Fatalf("launcher exit %d, report %+v", l.exitCode, l.final)
	}
	if n := jobSettled(t, l.job, 1); n != 1 {
		t.Errorf("the job holds %d processes with the launcher gone, want only the program", n)
	}
	enableDebug(t)
	proc, err := windows.OpenProcess(windows.READ_CONTROL|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, l.final.PID)
	if err != nil {
		t.Fatalf("opening the program: %v", err)
	}
	defer windows.CloseHandle(proc)
	th, err := windows.OpenThread(windows.READ_CONTROL|windows.THREAD_SUSPEND_RESUME|windows.THREAD_QUERY_LIMITED_INFORMATION, false, l.final.TID)
	if err != nil {
		t.Fatalf("opening the program's thread: %v", err)
	}
	defer windows.CloseHandle(th)
	for _, c := range []struct {
		what string
		h    windows.Handle
		want string
	}{{"process", proc, ProgramProcessList(w.logon, w.service)}, {"first thread", th, ProgramThreadList(w.logon, w.service)}} {
		got, err := ObjectList(c.h)
		want, werr := NormalList(c.want)
		if err != nil || werr != nil || !SameList(got, want) {
			t.Errorf("the program's %s list: %s, %v; want %s, %v", c.what, got, err, want, werr)
		}
	}
	if pid, err := getProcessIdOfThread(th); err != nil || pid != l.final.PID {
		t.Errorf("GetProcessIdOfThread: %d, %v; want %d", pid, err, l.final.PID)
	}
	var in int32
	if r, _, e := procIsProcessInJob.Call(uintptr(proc), uintptr(l.job), uintptr(unsafe.Pointer(&in))); r == 0 || in == 0 {
		t.Errorf("the program in the job: %d, %v", in, e)
	}
	var fi windows.ByHandleFileInformation
	if f, err := os.Open(l.program); err == nil {
		_ = windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &fi)
		f.Close()
	}
	if l.final.ImageVolume != fi.VolumeSerialNumber || l.final.ImageIndex != uint64(fi.FileIndexHigh)<<32|uint64(fi.FileIndexLow) {
		t.Errorf("the image identity reported %d/%d", l.final.ImageVolume, l.final.ImageIndex)
	}
	if n, err := windows.ResumeThread(th); err != nil || n != 1 {
		t.Fatalf("resuming the program: %d, %v", n, err)
	}
	if after != nil {
		after()
	}
	if ev, err := windows.WaitForSingleObject(proc, 30000); err != nil || ev != windows.WAIT_OBJECT_0 {
		t.Fatalf("the program did not exit: %d, %v", ev, err)
	}
	out, err := io.ReadAll(l.out)
	if err != nil {
		t.Fatalf("the program's output: %v", err)
	}
	var f programFacts
	if err := json.Unmarshal(out, &f); err != nil {
		t.Fatalf("the program's output %q: %v", out, err)
	}
	if len(f.Errors) > 0 {
		t.Errorf("the program's errors: %v", f.Errors)
	}
	return f
}

var procGetProcessIdOfThread = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessIdOfThread")

var procIsProcessInJob = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")

func getProcessIdOfThread(th windows.Handle) (uint32, error) {
	r, _, e := procGetProcessIdOfThread.Call(uintptr(th))
	if r == 0 {
		return 0, e
	}
	return uint32(r), nil
}

// TestLaunch: a plain run. The launcher reports every step, exits 0 and
// leaves the program suspended with its lists; the program runs as the
// runner on the run's logon SID, restricted as §3 (c) says, in the held
// folder, without the variable the launcher must drop.
func TestLaunch(t *testing.T) {
	w := newWorld(t)
	l := w.start(runOpts{cwd: w.work})
	if l.final.LogonSID != w.logon || !strings.EqualFold(l.final.CwdFinal, w.work) || !l.final.CwdListable || l.final.ReadOnlyChecked {
		t.Errorf("the report: %+v", l.final)
	}
	wantSteps := []string{StepTokenOpen, StepLogonSID, StepTokenLock, StepRestrictedToken, StepProgramDefault,
		StepProgramTokenList, StepCwd, StepImage, StepProgramStart, StepCwdHandle, StepTokenReadBack}
	var got []string
	for _, s := range l.final.Steps {
		got = append(got, s.Name)
	}
	if strings.Join(got, ",") != strings.Join(wantSteps, ",") {
		t.Errorf("steps %v, want %v", got, wantSteps)
	}
	f := w.finish(l)
	t.Logf("program: %+v; token list set on read-back: %v", f, l.final.TokenListSet)
	if f.User != w.runner || f.LogonSID != w.logon {
		t.Errorf("the program runs as %s / %s, want %s / %s", f.User, f.LogonSID, w.runner, w.logon)
	}
	if len(f.Privileges) != 1 || f.Privileges[0] != "SeChangeNotifyPrivilege" {
		t.Errorf("the program's privileges: %v", f.Privileges)
	}
	if !f.ConsoleDeny || !f.LocalEnabled {
		t.Errorf("CONSOLE LOGON deny-only %v, LOCAL enabled %v", f.ConsoleDeny, f.LocalEnabled)
	}
	if want := mustNormal(t, ProgramTokenList(w.logon)); !SameList(f.TokenList, want) {
		t.Errorf("the program's token list %s, want %s", f.TokenList, want)
	}
	if want := mustNormal(t, ProgramDefaultList(w.logon, w.service)); !SameList(f.DefaultList, want) {
		t.Errorf("the program's default list %s, want %s", f.DefaultList, want)
	}
	if !strings.EqualFold(strings.TrimRight(f.Cwd, `\`), w.work) {
		t.Errorf("the program's folder %s, want %s", f.Cwd, w.work)
	}
	if l.final.CwdEntryNone != NoEntryEmpty || l.final.CwdEntryHandle != 0 {
		t.Errorf("the hold of an entry in the empty folder: %q, handle %#x; want %q", l.final.CwdEntryNone, l.final.CwdEntryHandle, NoEntryEmpty)
	}
	if id := mustID(t, w.work); l.final.CwdID != id || f.CwdID != id || l.final.CwdHandle == 0 {
		t.Errorf("the folder's identity: reported %s (handle %#x), the program's . %s; want %s", l.final.CwdID, l.final.CwdHandle, f.CwdID, id)
	}
	if f.SecretPresent {
		t.Error("the program has the secret's variable, which the run did not ask for")
	}
	if f.HasConsole {
		t.Error("the program has a console (DETACHED_PROCESS not given)")
	}
	if l.reportLevel != windows.SecurityIdentification {
		t.Errorf("the report pipe's client allows level %d, want identification (%d)", l.reportLevel, windows.SecurityIdentification)
	}
}

// TestLaunchEnvSecret: an env secret reaches the program's environment
// after the early report; the launcher's own value of that name is
// dropped.
func TestLaunchEnvSecret(t *testing.T) {
	w := newWorld(t)
	value := []byte("test-value-" + randHex(t, 8) + "-é")
	l := w.start(runOpts{cwd: w.work, envValue: value})
	if l.early == nil {
		t.Fatal("no early report")
	}
	if l.secretLevel != windows.SecurityIdentification {
		t.Errorf("the secret pipe's client allows level %d, want identification (%d)", l.secretLevel, windows.SecurityIdentification)
	}
	f := w.finish(l)
	h := sha256.Sum256(value)
	if !f.SecretPresent || f.SecretHash != hex.EncodeToString(h[:]) {
		t.Errorf("the program's secret: present %v, hash matches %v", f.SecretPresent, f.SecretHash == hex.EncodeToString(h[:]))
	}
}

// TestLaunchKeyFile: the runner-owned key file is written in key/ with
// CREATE_NEW, owned by the runner's user SID, with exactly its list, and
// the program reads it.
func TestLaunchKeyFile(t *testing.T) {
	w := newWorld(t)
	value := []byte("test key " + randHex(t, 16))
	path := filepath.Join(w.key, "k"+randHex(t, 8))
	l := w.start(runOpts{cwd: w.work, keyValue: value, keyPath: path})
	if l.early == nil {
		t.Fatal("no early report")
	}
	f := w.finish(l)
	h := sha256.Sum256(value)
	if f.KeyHash != hex.EncodeToString(h[:]) {
		t.Errorf("the program read the key: %q, error %q", f.KeyHash, f.KeyError)
	}
	if f.KeyOwner != w.runner {
		t.Errorf("the key file's owner %s, want the runner %s", f.KeyOwner, w.runner)
	}
	if want := mustNormal(t, KeyFileList(w.runner)); !SameList(f.KeyList, want) {
		t.Errorf("the key file's list %s, want %s", f.KeyList, want)
	}
	if f.SecretPresent {
		t.Error("a key run set the env secret's variable")
	}
}

func mustNormal(t *testing.T, sddl string) string {
	s, err := NormalList(sddl)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestLaunchReadOnly: the read-only check reports write granted on a
// folder the logon SID may modify, and not on one it may only read.
func TestLaunchReadOnly(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct {
		dir  string
		want bool
	}{{w.work, false}, {w.writable, true}} {
		l := w.start(runOpts{cwd: c.dir, readOnly: true})
		if !l.final.ReadOnlyChecked || l.final.WriteGranted != c.want {
			t.Errorf("%s: checked %v, write granted %v, want %v (%+v)", c.dir, l.final.ReadOnlyChecked, l.final.WriteGranted, c.want, l.final.Steps)
		}
		w.finish(l)
	}
}

// TestLaunchRefusals: each refusal stops before the program exists,
// names its step, and exits 1.
func TestLaunchRefusals(t *testing.T) {
	w := newWorld(t)
	// open: in work/, so it inherits the logon SID's read; the runner
	// opens it and finds a reparse point. hidden: in the root, which
	// grants the logon SID nothing; the runner cannot open it, and the
	// final path read from the held folder differs from the path given.
	open := filepath.Join(w.work, "open-link")
	hidden := filepath.Join(w.root, "hidden-link")
	for _, j := range [][2]string{{open, w.writable}, {hidden, w.work}} {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", j[0], j[1]).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v: %s", err, out)
		}
	}
	w.mkdir(filepath.Join(w.writable, "sub"), fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;%s)", w.logon))
	// A key path taken by a file the runner may write: only CREATE_NEW
	// refuses it.
	taken := filepath.Join(w.key, "taken")
	w.mkfile(taken, fmt.Sprintf("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;%s)", w.logon))
	w.mkdir(filepath.Join(w.work, "sub"), fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;%s)", w.logon))
	for _, c := range []struct {
		name string
		o    runOpts
		step string
	}{
		{"a junction", runOpts{cwd: open}, StepCwd},
		{"under a junction", runOpts{cwd: filepath.Join(open, "sub")}, StepCwd},
		{"a junction the runner cannot open", runOpts{cwd: hidden}, StepCwd},
		{"under a junction the runner cannot open", runOpts{cwd: filepath.Join(hidden, "sub")}, StepCwd},
		{"no folder", runOpts{cwd: filepath.Join(w.root, "none")}, StepCwd},
		{"a folder the runner cannot open", runOpts{cwd: w.key}, StepCwd},
		{"the key path taken", runOpts{cwd: w.work, keyValue: []byte("k"), keyPath: taken}, StepKeyWrite},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := w.on(t)
			l := w.start(c.o)
			if l.exitCode != ExitFailed || l.final.Failed() != c.step || l.final.PID != 0 {
				t.Errorf("exit %d, failed %q, pid %d; want exit %d at %q", l.exitCode, l.final.Failed(), l.final.PID, ExitFailed, c.step)
			}
			if n := jobEmptied(t, l.job); n != 0 {
				t.Errorf("%d processes left in the job", n)
			}
		})
	}
}

// jobProcesses counts the job's live processes.
func jobProcesses(t *testing.T, job windows.Handle) int {
	var info struct {
		TotalUserTime, TotalKernelTime, ThisPeriodUserTime, ThisPeriodKernelTime int64
		TotalPageFaults, TotalProcesses, ActiveProcesses, TotalTerminated        uint32
	}
	if err := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil); err != nil {
		t.Fatal(err)
	}
	return int(info.ActiveProcesses)
}

// TestOwnTokenLock: after its lock, the runner itself (any process of
// the run's logon) and an administrator may only query the launcher's
// token (OWNER RIGHTS and Administrators TOKEN_QUERY); before it, the
// runner could open it to duplicate it (the control, so the test fails
// if the lock is removed).
func TestOwnTokenLock(t *testing.T) {
	w := newWorld(t)
	var looked bool
	l := w.start(runOpts{cwd: w.work, hooks: "hold", alive: func(l *launch) {
		looked = true
		for _, c := range []struct {
			name   string
			rights uint32
			want   bool
		}{{"TOKEN_QUERY", windows.TOKEN_QUERY, true}, {"TOKEN_DUPLICATE", windows.TOKEN_DUPLICATE, false},
			{"READ_CONTROL", windows.READ_CONTROL, false}, {"WRITE_DAC", windows.WRITE_DAC, false}} {
			if err := w.openTokenAs(l.pi.Process, c.rights); (err == nil) != c.want {
				t.Errorf("the runner's %s open of the locked token: %v, want allowed %v", c.name, err, c.want)
			}
			var tok windows.Token
			err := windows.OpenProcessToken(l.pi.Process, c.rights, &tok)
			if err == nil {
				tok.Close()
			}
			if (err == nil) != c.want {
				t.Errorf("an administrator's %s open of the locked token: %v, want allowed %v", c.name, err, c.want)
			}
		}
	}})
	if !looked {
		t.Fatal("the launcher was not looked at")
	}
	if l.dupBefore != nil {
		t.Errorf("before the lock, the runner's TOKEN_DUPLICATE open: %v; the control does not hold", l.dupBefore)
	}
	w.finish(l)
}

// TestHandleListKeepsOut: the hooks build holds an inheritable handle to
// its own image when it starts the program with inheritance on; the
// handle list keeps it out of the program.
func TestHandleListKeepsOut(t *testing.T) {
	w := newWorld(t)
	f := w.finish(w.start(runOpts{cwd: w.work, hooks: "leak"}))
	if f.Leak == "" || f.Leak == "held" || strings.HasPrefix(f.Leak, "unreadable") {
		t.Errorf("the launcher's inheritable file handle in the program: %q", f.Leak)
	}
	t.Logf("the launcher's inheritable file handle in the program: %s", f.Leak)
}

// TestReadOnlyUsesProgramToken: on a folder that grants write only to
// CONSOLE LOGON, which the launcher's token holds and the program's holds
// deny-only, the read-only check finds no write granted.
func TestReadOnlyUsesProgramToken(t *testing.T) {
	w := newWorld(t)
	dir := filepath.Join(w.root, "console-write")
	w.mkdir(dir, fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;%s)(A;OICI;0x1301bf;;;S-1-2-1)", w.logon))
	l := w.start(runOpts{cwd: dir, readOnly: true})
	if !l.final.ReadOnlyChecked || l.final.WriteGranted {
		t.Errorf("checked %v, write granted %v; want checked and not granted", l.final.ReadOnlyChecked, l.final.WriteGranted)
	}
	w.finish(l)
}

// TestReadBackFailure: when the program token's read-back fails (the
// hooks build's fault), the program is ended and not reported, and the
// launcher exits 1 naming the step.
func TestReadBackFailure(t *testing.T) {
	w := newWorld(t)
	l := w.start(runOpts{cwd: w.work, hooks: "readback-fail"})
	if l.exitCode != ExitFailed || l.final.Failed() != StepTokenReadBack || l.final.PID != 0 {
		t.Fatalf("exit %d, failed %q, pid %d; want exit %d at %q with no program", l.exitCode, l.final.Failed(), l.final.PID, ExitFailed, StepTokenReadBack)
	}
	last := l.final.Steps[len(l.final.Steps)-1]
	if !strings.Contains(last.Error, "the program: ended") {
		t.Errorf("the step's error %q does not say the program ended", last.Error)
	}
	if n := jobEmptied(t, l.job); n != 0 {
		t.Errorf("%d processes left in the job", n)
	}
}

// TestSecretRefusals: no value, a value of 65,536 bytes, an env value
// that is not UTF-8 or holds a NUL are refused at the secret's read; a
// key of 65,535 bytes is taken.
func TestSecretRefusals(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct {
		name string
		o    runOpts
		ok   bool
	}{
		{"no value", runOpts{envValue: []byte{}}, false},
		{"65536 bytes", runOpts{keyValue: bytes.Repeat([]byte{'k'}, 65536)}, false},
		{"65535 bytes", runOpts{keyValue: bytes.Repeat([]byte{'k'}, 65535)}, true},
		{"not UTF-8", runOpts{envValue: []byte{0xff, 0xfe}}, false},
		{"a NUL", runOpts{envValue: []byte("a\x00b")}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := w.on(t)
			c.o.cwd, c.o.refused = w.work, !c.ok
			if c.o.keyValue != nil {
				c.o.keyPath = filepath.Join(w.key, "k"+randHex(t, 8))
			}
			l := w.start(c.o)
			if c.ok {
				if l.exitCode != ExitOK || l.final.Failed() != "" {
					t.Fatalf("exit %d, failed %q", l.exitCode, l.final.Failed())
				}
				w.finish(l)
				return
			}
			if l.exitCode != ExitFailed || l.final.Failed() != StepSecretRead || l.final.PID != 0 {
				t.Errorf("exit %d, failed %q, pid %d; want exit %d at %q", l.exitCode, l.final.Failed(), l.final.PID, ExitFailed, StepSecretRead)
			}
			if n := jobEmptied(t, l.job); n != 0 {
				t.Errorf("%d processes left in the job", n)
			}
		})
	}
}

// jobEmptied waits up to a second for the job to hold no process and
// returns how many it still holds: the job's accounting can lag the exit
// of its last process.
func jobEmptied(t *testing.T, job windows.Handle) int { return jobSettled(t, job, 0) }

// jobSettled waits up to a second for the job to hold want processes and
// returns how many it holds.
func jobSettled(t *testing.T, job windows.Handle, want int) int {
	n := jobProcesses(t, job)
	for end := time.Now().Add(time.Second); n != want && time.Now().Before(end); n = jobProcesses(t, job) {
		time.Sleep(10 * time.Millisecond)
	}
	return n
}

// TestStartedImageMismatch: when the started image is not the file
// checked before the start (the hooks build's fault), the program is
// ended and not reported, and the launcher exits 1 at "image".
func TestStartedImageMismatch(t *testing.T) {
	w := newWorld(t)
	l := w.start(runOpts{cwd: w.work, hooks: "image-mismatch"})
	if l.exitCode != ExitFailed || l.final.Failed() != StepImage || l.final.PID != 0 {
		t.Fatalf("exit %d, failed %q, pid %d; want exit %d at %q with no program", l.exitCode, l.final.Failed(), l.final.PID, ExitFailed, StepImage)
	}
	last := l.final.Steps[len(l.final.Steps)-1]
	if !strings.Contains(last.Error, "the program: ended") {
		t.Errorf("the step's error %q does not say the program ended", last.Error)
	}
	if n := jobEmptied(t, l.job); n != 0 {
		t.Errorf("%d processes left in the job", n)
	}
}

// TestCwdOtherCase: a working folder given in another case is the same
// folder; the report and the program have its final path.
func TestCwdOtherCase(t *testing.T) {
	w := newWorld(t)
	given := strings.ToUpper(w.work)
	l := w.start(runOpts{cwd: given})
	if l.exitCode != ExitOK || !strings.EqualFold(l.final.CwdFinal, w.work) {
		t.Fatalf("exit %d, failed %q, cwd_final %q", l.exitCode, l.final.Failed(), l.final.CwdFinal)
	}
	if l.final.CwdFinal != w.work {
		t.Errorf("cwd_final %q, want the folder's own case %q", l.final.CwdFinal, w.work)
	}
	f := w.finish(l)
	if strings.TrimRight(f.Cwd, `\`) != w.work {
		t.Errorf("the program's folder %q, want %q", f.Cwd, w.work)
	}
}

// TestFinalReportFailure: when the final report cannot be sent (the hooks
// build's fault, before any of the frame is sent), no final frame reaches
// the service, the started program is ended, its end confirmed, the
// launcher exits 3, and standard error says both.
func TestFinalReportFailure(t *testing.T) {
	w := newWorld(t)
	l := w.start(runOpts{cwd: w.work, hooks: "final-report-fail", noFinal: true})
	if l.exitCode != ExitNoReport {
		t.Errorf("exit %d, want %d", l.exitCode, ExitNoReport)
	}
	if l.final != nil || l.finalErr == nil {
		t.Errorf("a final frame reached the service: %+v", l.final)
	}
	said, _ := io.ReadAll(io.LimitReader(l.out, 4096))
	if !strings.Contains(string(said), "sending the final report") || !strings.Contains(string(said), "the program: ended") {
		t.Errorf("standard error said %q", said)
	}
	if n := jobEmptied(t, l.job); n != 0 {
		t.Errorf("%d processes left in the job", n)
	}
}
