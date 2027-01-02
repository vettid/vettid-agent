//go:build linux

package main

// Root tests of the run helper (AGENT-PLAN A5.6; AGENT-LINUX-RUNTIME §6 to
// §9, §13). They run only as root with VETTID_TEST_LINUX_ROOT=1, on a
// Linux VM or the ubuntu CI runner: the throwaway pairing of
// service_root_linux_test.go, and the real units of
// install.RunHelperSocketText and RunHelperServiceText with this test
// binary as the program (its TestMain runs `runhelper` and `run-launcher`).
// The connector's side runs as the connector's account, in a process of
// this binary (the "connector" role), and the programs the helper starts
// are this binary too (the "program" role): each prints lines the test
// reads. Removed in cleanup, though not when the test binary is killed:
// on a reused machine remove the vettid-runhelper-t* units, the
// /var/lib/vettid-agent-run folder and any vettid-* accounts it left, and
// look at /proc/sys/kernel/core_pattern (one test sets it and puts it
// back).

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/install"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

type hEnv struct {
	*svcEnv
	hSocket, hService string
	runRoot           string
}

// noswapWorks probes whether this kernel takes `noswap` on a tmpfs, as
// install does.
func noswapWorks() bool {
	d, err := os.MkdirTemp("", "noswap")
	if err != nil {
		return false
	}
	defer os.Remove(d)
	return exec.Command("unshare", "-m", "mount", "-t", "tmpfs", "-o", "noswap,size=1m", "tmpfs", d).Run() == nil
}

// setupHelper is setupSvc plus the helper's run root, units and socket.
func setupHelper(t *testing.T) *hEnv { return setupHelperWith(t, nil) }

// setupHelperWith is setupHelper with a change to the unit's lines: a
// test that needs a unit unlike install's says so here.
func setupHelperWith(t *testing.T, change func([]string) []string) *hEnv {
	e := setupSvc(t)
	// The helper refuses apport (§6, "Core dumps"), which a stock Ubuntu
	// has: for the test a plain file pattern, put back in cleanup.
	setCorePattern(t, "core")
	h := &hEnv{svcEnv: e, hSocket: install.RunHelperSocketUnit(e.name), hService: install.RunHelperServiceUnit(e.name), runRoot: runhelper.RunRootPath(e.name)}
	// The mount point, as install makes it: root, 0711, in a folder of
	// root's, 0711.
	if err := os.MkdirAll(runhelper.RunRootBase, 0o711); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(runhelper.RunRootBase, 0o711)
	if err := os.Mkdir(h.runRoot, 0o711); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(h.runRoot, 0o711)
	t.Cleanup(func() { os.Remove(h.runRoot); os.Remove(h.startedFile()); _ = os.Remove(runhelper.RunRootBase) })
	// The helper's unit has ReadWritePaths= on its checker folder and on
	// the policy check's, without "-" (AGENT-LINUX-CHECKER §3.4): a missing
	// one fails its start. Install has them made at boot by tmpfiles.d; here
	// the test makes the ones that are not there, root's and 0700, and takes
	// away only those.
	for _, d := range []string{checker.BaseDir, checker.Dir(e.name), install.PolicyCheckDir} {
		d := d
		if _, err := os.Lstat(d); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if d == checker.Dir(e.name) {
				_ = os.RemoveAll(d) // with the started file the seam leaves in it
			} else {
				_ = os.Remove(d)
			}
		})
	}
	text, err := install.RunHelperServiceText(e.name, install.HelperOptions{NoSwap: noswapWorks()})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "ExecStart=") {
			l = "ExecStart=" + e.bin + " runhelper --name " + e.name
		}
		lines = append(lines, l)
	}
	if change != nil {
		lines = change(lines)
	}
	units := "/etc/systemd/system/"
	// The helper itself holds a supplementary group, which no run may keep.
	for i, l := range lines {
		if l == "[Service]" {
			lines[i] = l + "\nSupplementaryGroups=disk\nEnvironment=VETTID_TEST_STARTED=" + h.startedFile()
		}
	}
	for name, body := range map[string]string{h.hService: strings.Join(lines, "\n"), h.hSocket: install.RunHelperSocketText(e.name)} {
		if err := os.WriteFile(units+name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "stop", h.hSocket, h.hService).Run()
		_ = exec.Command("systemctl", "reset-failed", h.hService, h.hSocket).Run()
		os.Remove(units + h.hService)
		os.Remove(units + h.hSocket)
		_ = exec.Command("systemctl", "daemon-reload").Run()
		os.Remove(runhelper.SocketPath(e.name))
		_ = os.Remove(runhelper.SocketDir)
	})
	h.cmd("systemctl", "daemon-reload")
	h.cmd("systemctl", "start", h.hSocket)
	// Runs first in cleanup (last registered): what the helper logged, when
	// the test failed.
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the helper's journal:\n%s", h.journal())
		}
	})
	return h
}

const corePatternFile = "/proc/sys/kernel/core_pattern"

// setCorePattern sets the kernel's core pattern for the test and puts the
// old one back in cleanup.
func setCorePattern(t *testing.T, p string) {
	t.Helper()
	old, err := os.ReadFile(corePatternFile)
	if err != nil {
		t.Skipf("the core pattern can't be read: %v", err)
	}
	if err := os.WriteFile(corePatternFile, []byte(p), 0o644); err != nil {
		t.Skipf("the core pattern can't be set (%v): the helper's tests need a pattern it accepts", err)
	}
	t.Cleanup(func() { _ = os.WriteFile(corePatternFile, bytes.TrimRight(old, "\n"), 0o644) })
}

func (h *hEnv) helperActive() bool {
	return exec.Command("systemctl", "is-active", "--quiet", h.hService).Run() == nil
}

func (h *hEnv) stopHelper() {
	_ = exec.Command("systemctl", "stop", h.hService).Run()
	_ = exec.Command("systemctl", "reset-failed", h.hService).Run()
}

func (h *hEnv) journal() string {
	out, _ := exec.Command("journalctl", "-u", h.hService, "--no-pager", "-o", "cat").CombinedOutput()
	return string(out)
}

// outcome is a run's result as the connector role prints it.
type outcome struct {
	Slot     int      `json:"slot"`
	Started  bool     `json:"started"`
	Exited   bool     `json:"exited"`
	Exit     int      `json:"exit"`
	Signal   string   `json:"signal"`
	TimedOut bool     `json:"timed_out"`
	Output   string   `json:"output"`
	Err      string   `json:"err"`
	Unclean  string   `json:"unclean"`
	Lines    []string `json:"lines,omitempty"`
}

func (o outcome) prog() map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(o.Output, "\n") {
		if r, ok := strings.CutPrefix(l, "PROG "); ok {
			k, v, _ := strings.Cut(r, "=")
			m[k] = v
		}
	}
	return m
}

// connector runs scenario as the connector's account and returns the
// outcomes it printed, in order.
func (h *hEnv) connector(scenario string, extra ...string) []outcome {
	h.t.Helper()
	out, err := h.connectorOut(scenario, extra...)
	var res []outcome
	for _, l := range strings.Split(out, "\n") {
		if r, ok := strings.CutPrefix(l, "OUTCOME "); ok {
			var o outcome
			if jerr := json.Unmarshal([]byte(r), &o); jerr != nil {
				h.t.Fatalf("an outcome line: %v: %q", jerr, r)
			}
			res = append(res, o)
		}
	}
	if err != nil && len(res) == 0 {
		h.t.Fatalf("the connector role (%s): %v\n%s", scenario, err, out)
	}
	return res
}

// connectorOut is connector's whole output.
func (h *hEnv) connectorOut(scenario string, extra ...string) (string, error) {
	h.t.Helper()
	uid, gid := idsOf(h.t, h.conn)
	c := exec.Command(h.bin, "-test.run=^TestRootHelperConnector$", "-test.count=1", "-test.v")
	c.Env = append([]string{"PATH=/usr/bin:/bin", rootRoleVar + "=connector", "VETTID_TEST_NAME=" + h.name, "VETTID_TEST_SCENARIO=" + scenario}, extra...)
	c.Dir = "/"
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	err := c.Run()
	return out.String(), err
}

// --- the connector role ---------------------------------------------------

func printOutcome(o runOutcome, lines ...string) {
	b, _ := json.Marshal(outcome{Slot: o.Slot, Started: o.Started, Exited: o.Exited, Exit: o.Exit, Signal: o.Signal, TimedOut: o.TimedOut,
		Output: string(o.Output), Err: errText(o.Err), Unclean: o.Unclean, Lines: lines})
	fmt.Println("OUTCOME", string(b))
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// TestRootHelperConnector is the connector's side, run as the connector's
// account: it runs the scenario's steps through the real run starter.
func TestRootHelperConnector(t *testing.T) {
	if os.Getenv(rootRoleVar) != "connector" {
		t.Skip("a helper process of the root tests")
	}
	n := os.Getenv("VETTID_TEST_NAME")
	cfg, err := channel.ReadServiceConfig(n)
	if err != nil {
		t.Fatal(err)
	}
	runs.UseServiceRules()
	acc := newAccountsState(n, channel.CheckAccounts(n, cfg, uint32(os.Getuid())))
	lr := newLinuxRuns(n, cfg, acc, nopLog{})
	self, _ := os.Executable()
	step := func(role string, kv ...string) runOutcome {
		env := []runs.Var{{Name: "VT_ROLE", Value: role}}
		for i := 0; i+1 < len(kv); i += 2 {
			env = append(env, runs.Var{Name: kv[i], Value: kv[i+1]})
		}
		return lr.startRun(t.Context(), &fakeHolder{}, runRequest{
			Argv0: self, Args: []string{"-test.run=^TestRootProgram$", "-test.count=1"}, Pinned: self,
			Listed: []string{"VT_ROLE", "VT_SECS", "VT_PID", "VT_PERM", "VT_PATH", "VT_VIEW", "VT_NAME", "VT_COPY"}, Env: env, Timeout: 60 * time.Second,
		})
	}
	scenario := os.Getenv("VETTID_TEST_SCENARIO")
	switch scenario {
	case "steps":
		for _, role := range strings.Split(os.Getenv("VT_STEPS"), ",") {
			t0 := time.Now()
			o := step(role)
			printOutcome(o, fmt.Sprintf("took_ms=%d", time.Since(t0).Milliseconds()))
		}
	case "check":
		// A proxy opening: the helper's answer to `check`, as the connector
		// applies it.
		m, err := lr.askHelper(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("CHECK %s %s %q\n", m.Result, strings.Join(m.Reasons, ","), m.Detail)
	case "one":
		printOutcome(step(os.Getenv("VT_FIRST"), "VT_PATH", os.Getenv("VT_PATH"), "VT_VIEW", os.Getenv("VT_VIEW"), "VT_NAME", os.Getenv("VT_NAME"), "VT_COPY", os.Getenv("VT_COPY")))
	case "two":
		// A long run, and while it goes another one, after the test has
		// changed the machine.
		first := make(chan runOutcome, 1)
		go func() { first <- step(os.Getenv("VT_FIRST"), "VT_PATH", os.Getenv("VT_PATH")) }()
		for i := 0; i < 600; i++ {
			if _, err := os.Lstat(os.Getenv("VT_GATE")); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		second := step(os.Getenv("VT_SECOND"), "VT_PATH", os.Getenv("VT_PATH"))
		printOutcome(<-first)
		printOutcome(second)
	case "gate":
		// A run, then a wait for the test (which changes the machine), then
		// another run: both through the connection the first opened.
		printOutcome(step(os.Getenv("VT_FIRST"), "VT_PATH", os.Getenv("VT_PATH")))
		_ = os.WriteFile(os.Getenv("VT_GATE")+".ready", nil, 0o644)
		for i := 0; i < 600; i++ {
			if _, err := os.Lstat(os.Getenv("VT_GATE")); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		printOutcome(step(os.Getenv("VT_SECOND"), "VT_PATH", os.Getenv("VT_PATH")))
	case "hold":
		o := runRequestWithSecret(t, lr, self, "sleep", []string{"VT_ROLE", "VT_SECS"}, os.Getenv("VT_SECRET"))
		printOutcome(o)
	case "slots":
		// What the helper told at connect, what status says, and a run.
		// The helper serves one connection at a time and the last one may
		// still be ending (it retries the slots out of use): tried again.
		var cl *runhelper.Client
		var err error
		for i := 0; i < 40; i++ {
			if cl, err = lr.helper(t.Context()); err == nil {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		lines := []string{"slot1=" + cl.SlotState(1), "slot2=" + cl.SlotState(2)}
		lines = append(lines, lr.slotLines()...)
		printOutcome(step("whoami"), lines...)
	case "timeout":
		o := lr.startRun(t.Context(), &fakeHolder{}, runRequest{
			Argv0: self, Args: []string{"-test.run=^TestRootProgram$", "-test.count=1"}, Pinned: self,
			Listed: []string{"VT_ROLE", "VT_SECS"}, Env: []runs.Var{{Name: "VT_ROLE", Value: "sleep"}, {Name: "VT_SECS", Value: "60"}},
			Timeout: 2 * time.Second,
		})
		printOutcome(o)
		printOutcome(step("alive"))
	case "burst":
		// Start the helper again and again: every connection is a start.
		n0 := 0
		var last error
		for i := 0; i < 80; i++ {
			cl, err := lr.helper(t.Context())
			if err != nil {
				last = err
				break
			}
			n0++
			cl.Close()
			lr.mu.Lock()
			lr.client = nil
			lr.mu.Unlock()
			// The helper ends with the connection: the next start is a
			// new one, not a second connection to this one.
			for j := 0; j < 100 && exec.Command("systemctl", "is-active", "--quiet", install.RunHelperServiceUnit(n)).Run() == nil; j++ {
				time.Sleep(50 * time.Millisecond)
			}
		}
		if last != nil {
			fmt.Println("BURST ended by:", last)
		}
		// Past the limit: a run is refused at once, with the text, and
		// status says so.
		t0 := time.Now()
		o := step("whoami")
		printOutcome(o, fmt.Sprintf("starts=%d", n0), fmt.Sprintf("took_ms=%d", time.Since(t0).Milliseconds()),
			strings.Join(lr.slotLines(), "\n"))
	case "keys":
		// Run 1 puts a key in the user keyring, the user session keyring
		// and the persistent keyring (keyctl, as the runner); run 2, on the
		// same slot, must find none.
		printOutcome(step("addkeys"))
		printOutcome(step("readkeys"))
	case "keysperm":
		// Run 1 adds a key and takes its own rights on @u and @us away;
		// run 2 on the same slot must find the rights back (it can add a
		// key) and the old key gone.
		printOutcome(step("dropperm", "VT_PERM", os.Getenv("VT_PERM")))
		printOutcome(step("addkeys"))
		printOutcome(step("readkeys"))
	case "second":
		// A second connection while the first is open is closed at once.
		cl, err := lr.helper(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_ = cl
		gid, _ := channel.ConnectorGID(n)
		uc, err := channel.DialRootSocket(t.Context(), runhelper.SocketPath(n), gid)
		if err != nil {
			fmt.Println("SECOND dial", err)
			return
		}
		_ = uc.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, _, err = runhelper.NewConn(uc).Read()
		fmt.Println("SECOND read", errors.Is(err, io.EOF))
		printOutcome(step("whoami")) // the first connection still works
	case "raw":
		rawScenarios(t, n, cfg)
	case "pinned":
		bad := os.Getenv("VT_BAD")
		o := lr.startRun(t.Context(), &fakeHolder{}, runRequest{Argv0: bad, Pinned: bad, Timeout: 20 * time.Second})
		printOutcome(o)
		printOutcome(step("whoami"))
	default:
		t.Fatalf("no scenario %q", scenario)
	}
}

func runRequestWithSecret(t *testing.T, lr *linuxRuns, self, role string, listed []string, secret string) runOutcome {
	secs := "8"
	if v := os.Getenv("VT_HOLD_SECS"); v != "" {
		secs = v
	}
	return lr.startRun(t.Context(), &fakeHolder{}, runRequest{
		Argv0: self, Args: []string{"-test.run=^TestRootProgram$", "-test.count=1"}, Pinned: self,
		Listed: listed, Env: []runs.Var{{Name: "VT_ROLE", Value: role}, {Name: "VT_SECS", Value: secs}},
		Way: wayFile, SecName: "TOKEN_FILE", Secret: []byte(secret), Timeout: 60 * time.Second,
	})
}

// --- the program role -----------------------------------------------------

func status(key string) string {
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, key+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func pf(k string, v any) { fmt.Printf("PROG %s=%v\n", k, v) }

// earlyFDs lists the descriptors this process holds, by raw system calls
// that open nothing of the Go runtime's (no epoll or eventfd exists yet),
// every kind counted: an epoll, an eventfd or a pidfd the helper leaked
// would be listed. The listing's own descriptor is left out.
func earlyFDs() []string {
	d, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return []string{"error:" + err.Error()}
	}
	defer unix.Close(d)
	var names []string
	buf := make([]byte, 8192)
	for {
		n, err := unix.ReadDirent(d, buf)
		if err != nil || n <= 0 {
			break
		}
		_, _, names = unix.ParseDirent(buf[:n], -1, names)
	}
	var out []string
	for _, nm := range names {
		if nm == "." || nm == ".." || nm == strconv.Itoa(d) {
			continue
		}
		tgt := make([]byte, 256)
		n, err := unix.Readlink("/proc/self/fd/"+nm, tgt)
		if err != nil {
			n = 0
		}
		if t := string(tgt[:n]); strings.HasPrefix(t, "anon_inode:") {
			nm += "=" + t
		}
		out = append(out, nm)
	}
	sort.Strings(out)
	return out
}

// TestRootProgram is the program the helper starts, in the role its
// environment names.
func TestRootProgram(t *testing.T) {
	fds := earlyFDs() // before anything of the test binary opens a file
	_ = fds
	role := os.Getenv("VT_ROLE")
	if role == "" {
		t.Skip("a program of the root tests")
	}
	switch role {
	case "fdsonly":
		pf("fds", strings.Join(fds, ","))
	case "whoami":
		pf("fds", strings.Join(fds, ","))
		groups, _ := os.Getgroups()
		pf("uid", fmt.Sprint(os.Getuid(), ",", os.Geteuid()))
		pf("gid", fmt.Sprint(os.Getgid(), ",", os.Getegid()))
		pf("groups", len(groups))
		nnp, _ := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
		pf("nnp", nnp)
		pf("capeff", status("CapEff"))
		pf("capprm", status("CapPrm"))
		sid, _ := unix.Getsid(0)
		pf("sid_is_pid", sid == os.Getpid())
		cwd, _ := os.Getwd()
		pf("cwd", cwd)
		pf("home", os.Getenv("HOME"))
		pf("tmpdir", os.Getenv("TMPDIR"))
		cg, _ := os.ReadFile("/proc/self/cgroup")
		pf("cgroup", strings.TrimSpace(string(cg)))
		var names []string
		for _, e := range os.Environ() {
			names = append(names, strings.SplitN(e, "=", 2)[0])
		}
		sort.Strings(names)
		pf("env", strings.Join(names, ","))
		pf("fds", strings.Join(fds, ","))
		if p := os.Getenv("TOKEN_FILE"); p != "" {
			b, err := os.ReadFile(p)
			pf("secret", string(b))
			pf("secret_err", err)
		}
		// Where a run can write: the sandbox makes /run/lock (1777 on some
		// systems) read only.
		if err := os.WriteFile("/run/lock/vt-x", nil, 0o600); err == nil {
			pf("wrote_run_lock", true)
			os.Remove("/run/lock/vt-x")
		}
		for _, d := range []string{os.Getenv("TMPDIR"), "/tmp", "/var/tmp", "/dev/shm"} {
			f, err := os.CreateTemp(d, "w")
			if err != nil {
				pf("write_"+d, err)
				continue
			}
			f.Close()
			os.Remove(f.Name())
		}
	case "readfile":
		b, err := os.ReadFile(os.Getenv("VT_PATH"))
		pf("content", strings.ReplaceAll(strings.TrimSpace(string(b)), "\n", "|"))
		pf("read_err", err)
	case "readloop":
		// The file as it is when the run starts, and as it is some seconds
		// later, if it has changed by then.
		b, _ := os.ReadFile(os.Getenv("VT_PATH"))
		flat := func(b []byte) string { return strings.ReplaceAll(strings.TrimSpace(string(b)), "\n", "|") }
		first := flat(b)
		last := first
		for i := 0; i < 120; i++ {
			time.Sleep(100 * time.Millisecond)
			if b, err := os.ReadFile(os.Getenv("VT_PATH")); err == nil && flat(b) != first {
				last = flat(b)
				break
			}
		}
		pf("first", first)
		pf("last", last)
	case "viewprobe":
		// What a run can reach of the helper's private view of the userdb
		// folder, by path and through the helper's /proc entries.
		view, name := os.Getenv("VT_VIEW"), os.Getenv("VT_NAME")
		var leaks []string
		try := func(what string, err error) {
			if err == nil {
				leaks = append(leaks, what)
			}
		}
		// The runs' folder is read only to them: what it lists, and what a
		// write, a rename or an unlink in it, the copy folder by its own path
		// or /run/systemd does.
		var copies []string
		if des, err := os.ReadDir("/run/systemd/resolve"); err == nil {
			for _, d := range des {
				if strings.HasSuffix(d.Name(), "resolv.conf") {
					copies = append(copies, d.Name())
				}
			}
		}
		sort.Strings(copies)
		pf("copies", strings.Join(copies, ","))
		for _, d := range []string{"/run/systemd/resolve", "/run/systemd", os.Getenv("VT_COPY")} {
			if d == "" {
				continue
			}
			if f, err := os.OpenFile(d+"/vt-write", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
				f.Close()
				os.Remove(d + "/vt-write")
				try("create in "+d, nil)
			}
			for _, n := range []string{"resolv.conf", "stub-resolv.conf"} {
				if _, err := os.Lstat(d + "/" + n); err != nil {
					continue
				}
				if f, err := os.OpenFile(d+"/"+n, os.O_WRONLY|os.O_APPEND, 0); err == nil {
					f.Close()
					try("write "+d+"/"+n, nil)
				}
				if os.Rename(d+"/"+n, d+"/vt-moved") == nil {
					try("rename "+d+"/"+n, nil)
				}
				if os.Remove(d+"/"+n) == nil {
					try("unlink "+d+"/"+n, nil)
				}
			}
		}
		_, err := os.ReadDir(view)
		try("readdir "+view, err)
		_, err = os.ReadDir(view + "/resolve")
		try("readdir view/resolve", err)
		_, err = os.ReadDir(view + "/userdb")
		try("readdir view/userdb", err)
		_, err = os.Lstat(view + "/userdb/io.systemd.DynamicUser")
		try("lstat view DynamicUser", err)
		_, err = os.ReadDir("/run/systemd/userdb")
		try("readdir /run/systemd/userdb", err)
		for _, sock := range []string{"/run/systemd/private", "/run/systemd/io.systemd.Manager", "/run/systemd/userdb/io.systemd.DynamicUser", view + "/userdb/io.systemd.DynamicUser"} {
			c, err := net.Dial("unix", sock)
			if err == nil {
				c.Close()
			}
			try("connect "+sock, err)
		}
		helpers := 0
		ents, _ := os.ReadDir("/proc")
		for _, e := range ents {
			pid, err := strconv.Atoi(e.Name())
			if err != nil {
				continue
			}
			cg, err := os.ReadFile("/proc/" + e.Name() + "/cgroup")
			if err != nil || !strings.Contains(string(cg), "vettid-runhelper-"+name+".service") || strings.Contains(string(cg), "/run-") {
				continue
			}
			helpers++
			p := "/proc/" + strconv.Itoa(pid)
			_, err = os.ReadDir(p + "/fd")
			try("readdir "+p+"/fd", err)
			_, err = os.ReadDir(p + "/root" + view)
			try("readdir "+p+"/root"+view, err)
			_, err = os.ReadDir(p + "/root" + view + "/userdb")
			try("readdir "+p+"/root view/userdb", err)
			_, err = os.Lstat(p + "/root" + view + "/userdb/io.systemd.DynamicUser")
			try("lstat "+p+"/root view DynamicUser", err)
			_, err = os.ReadDir(p + "/cwd")
			try("readdir "+p+"/cwd", err)
			f, err := os.Open(p + "/ns/mnt")
			if err == nil {
				f.Close()
			}
			try("open "+p+"/ns/mnt", err)
		}
		pf("helpers", helpers)
		pf("leaks", strings.Join(leaks, ";"))
	case "varlinkresolve":
		// A name resolved through the resolver's Varlink socket, which the
		// unit keeps for the runs.
		c, err := net.Dial("unix", "/run/systemd/resolve/io.systemd.Resolve")
		if err != nil {
			pf("resolve_err", err)
			break
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = c.Write([]byte(`{"method":"io.systemd.Resolve.ResolveHostname","parameters":{"name":"_localdnsstub","family":2}}` + "\x00"))
		b, err := bufio.NewReader(c).ReadBytes(0)
		pf("reply", strings.TrimSuffix(string(b), "\x00"))
		pf("resolve_err", err)
	case "addkeys":
		// Keys in every keyring that outlives a run, made by raw keyctl.
		for _, ring := range []int{-4, -5} { // @u, @us
			id, err := unix.AddKey("user", "vt-key", []byte("secret"), ring)
			pf(fmt.Sprintf("added_%d", ring), fmt.Sprint(id > 0, err))
		}
		pr, perr := unix.KeyctlInt(22, -1, -3, 0, 0) // KEYCTL_GET_PERSISTENT into the session keyring
		if perr == nil {
			id, err := unix.AddKey("user", "vt-pkey", []byte("secret"), pr)
			pf("added_persistent", fmt.Sprint(id > 0, err))
		} else {
			pf("persistent_unavailable", perr)
		}
	case "dropperm":
		for _, ring := range []int{-4, -5} {
			id, err := unix.AddKey("user", "vt-key", []byte("secret"), ring)
			pf(fmt.Sprintf("added_%d", ring), fmt.Sprint(id > 0, err))
			rid, err := unix.KeyctlGetKeyringID(ring, false)
			if err == nil {
				perm, _ := strconv.ParseUint(os.Getenv("VT_PERM"), 16, 32)
				pf(fmt.Sprintf("setperm_%d", ring), unix.KeyctlSetperm(rid, uint32(perm)))
			}
		}
	case "readkeys":
		for _, ring := range []int{-4, -5} {
			rid, err := unix.KeyctlGetKeyringID(ring, false)
			if err != nil {
				pf(fmt.Sprintf("ring_%d", ring), "none")
				continue
			}
			_, err = unix.KeyctlSearch(rid, "user", "vt-key", 0)
			pf(fmt.Sprintf("found_%d", ring), err == nil)
		}
		pr, perr := unix.KeyctlInt(22, -1, -3, 0, 0)
		if perr == nil {
			_, err := unix.KeyctlSearch(pr, "user", "vt-pkey", 0)
			pf("found_persistent", err == nil)
		}
	case "addsess":
		id, err := unix.AddKey("user", "vt-sess", []byte("secret"), -3)
		pf("added_sess", fmt.Sprint(id > 0, err))
	case "readsess":
		_, err := unix.KeyctlSearch(-3, "user", "vt-sess", 0)
		pf("found_sess", err == nil)
	case "linger":
		// A run asks login1 to keep its own account's manager (and so its
		// processes) past the run: allowed to any account by systemd's
		// polkit rules when the bus can be reached.
		pf("uid", fmt.Sprint(os.Getuid()))
		_, serr := os.Stat("/run/dbus/system_bus_socket")
		pf("bus_stat", serr == nil)
		out, err := exec.Command("/usr/bin/busctl", "--system", "--timeout=10", "call", "org.freedesktop.login1", "/org/freedesktop/login1",
			"org.freedesktop.login1.Manager", "SetUserLinger", "ubb", fmt.Sprint(os.Getuid()), "true", "false").CombinedOutput()
		pf("busctl_ok", err == nil)
		_ = out
	case "sleep":
		d, _ := strconv.Atoi(os.Getenv("VT_SECS"))
		if p := os.Getenv("TOKEN_FILE"); p != "" {
			b, err := os.ReadFile(p)
			pf("secret", string(b))
			pf("secret_err", err)
		}
		pf("slept", d)
		time.Sleep(time.Duration(d) * time.Second)
	case "sleeper":
		time.Sleep(10 * time.Minute)
	case "daemon":
		c := exec.Command(os.Args[0], "-test.run=^TestRootProgram$")
		c.Env = []string{"VT_ROLE=sleeper"}
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		pf("daemon", c.Process.Pid)
	case "leave":
		for _, d := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
			if err := os.WriteFile(d+"/vt-left", []byte("x"), 0o644); err != nil {
				pf("leave_"+d, err)
			}
		}
		_ = os.MkdirAll("/tmp/vt-dir/sub", 0o755)
		_ = os.WriteFile("/tmp/vt-dir/sub/f", nil, 0o644)
		if err := unix.Mkfifo("/tmp/vt-fifo", 0o644); err != nil {
			pf("fifo", err)
		}
		// A cron job, an at job and a user timer can't be made (§9).
		sh := func(s string) int {
			c := exec.Command("/bin/sh", "-c", s)
			c.Env = []string{"PATH=/usr/bin:/bin"}
			if err := c.Run(); err != nil {
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					return ee.ExitCode()
				}
				return -1
			}
			return 0
		}
		for _, tool := range []string{"/usr/bin/crontab", "/usr/bin/at", "/usr/bin/systemd-run"} {
			_, err := os.Stat(tool)
			pf("have_"+filepath.Base(tool), err == nil)
		}
		pf("crontab_exit", sh(`echo '* * * * * /bin/true' | /usr/bin/crontab - 2>/dev/null`))
		pf("at_exit", sh(`echo /bin/true | /usr/bin/at now 2>/dev/null`))
		pf("timer_exit", sh(`/usr/bin/systemd-run --user --on-active=1h /bin/true 2>/dev/null`))
	case "sysv":
		// A shared memory segment and a message queue of the runner.
		shm, _, e1 := syscall.Syscall(unix.SYS_SHMGET, 0, 4096, 01000|0o600)
		msq, _, e2 := syscall.Syscall(unix.SYS_MSGGET, 0, 01000|0o600, 0)
		pf("shmget", e1 == 0 && int(shm) >= 0)
		pf("msgget", e2 == 0 && int(msq) >= 0)
	case "sysvcount":
		n := 0
		for _, tbl := range []string{"/proc/sysvipc/shm", "/proc/sysvipc/msg", "/proc/sysvipc/sem"} {
			b, _ := os.ReadFile(tbl)
			lines := strings.Split(string(b), "\n")
			if len(lines) == 0 {
				continue
			}
			uidc := -1
			for i, f := range strings.Fields(lines[0]) {
				if f == "uid" {
					uidc = i
				}
			}
			for _, l := range lines[1:] {
				if f := strings.Fields(l); uidc >= 0 && len(f) > uidc && f[uidc] == strconv.Itoa(os.Getuid()) {
					n++
				}
			}
		}
		pf("sysv_left", n)
	case "list":
		for _, d := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
			ents, _ := os.ReadDir(d)
			var names []string
			for _, e := range ents {
				names = append(names, e.Name())
			}
			pf("list_"+d, strings.Join(names, ","))
		}
	case "alive":
		ents, _ := os.ReadDir("/proc")
		var others []string
		for _, e := range ents {
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid == os.Getpid() {
				continue
			}
			b, err := os.ReadFile("/proc/" + e.Name() + "/status")
			if err != nil {
				continue
			}
			for _, l := range strings.Split(string(b), "\n") {
				if v, ok := strings.CutPrefix(l, "Uid:"); ok {
					if f := strings.Fields(v); len(f) > 0 && f[0] == strconv.Itoa(os.Getuid()) {
						others = append(others, e.Name())
					}
				}
			}
		}
		pf("others", strings.Join(others, ","))
	default:
		t.Fatalf("no role %q", role)
	}
	_ = filepath.Join
}

// --- the tests --------------------------------------------------------------

// A program starts only as a runner's uid, never as root, with no
// supplementary group, no capability, no_new_privs, its own session, only
// the standard streams, only the connector's environment, in its own
// cgroup, with its work folder as its current directory; and what a run
// can write is its own folders and the helper's temporary ones.
func TestRootRunHelperRunsAsARunner(t *testing.T) {
	h := setupHelper(t)
	res := h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Err != "" || !res[0].Exited || res[0].Exit != 0 || res[0].Unclean != "" {
		t.Fatalf("%+v", res)
	}
	o := res[0]
	p := o.prog()
	uid := h.runnerUID[o.Slot-1]
	if want := fmt.Sprintf("%d,%d", uid, uid); p["uid"] != want {
		t.Errorf("uid %q, want %q", p["uid"], want)
	}
	if p["uid"] == "0,0" || strings.HasPrefix(p["gid"], "0,") {
		t.Error("the program ran as root")
	}
	if p["groups"] != "0" {
		t.Errorf("supplementary groups: %s", p["groups"])
	}
	if p["nnp"] != "1" {
		t.Errorf("no_new_privs %s", p["nnp"])
	}
	if p["capeff"] != "0000000000000000" || p["capprm"] != "0000000000000000" {
		t.Errorf("capabilities %s %s", p["capeff"], p["capprm"])
	}
	if p["sid_is_pid"] != "true" {
		t.Error("the program is not in a session of its own")
	}
	run := filepath.Join(h.runRoot, "")
	if !strings.HasPrefix(p["cwd"], run+"/"+strconv.Itoa(o.Slot)+"-") || !strings.HasSuffix(p["cwd"], "/work") {
		t.Errorf("cwd %q", p["cwd"])
	}
	if p["home"] != filepath.Dir(p["cwd"])+"/home" || p["tmpdir"] != filepath.Dir(p["cwd"])+"/tmp" {
		t.Errorf("home %q tmpdir %q", p["home"], p["tmpdir"])
	}
	// Only the standard streams.
	// The list was taken first thing, by raw calls. Besides 0, 1 and 2 the
	// Go runtime may hold an epoll and an eventfd of its own: it makes them
	// for non-blocking standard streams. How many it makes is measured by
	// the same program started with pipes like the connector's and no
	// helper; a run may hold no more than that, and any other descriptor
	// (a pidfd or a socket of the helper's, say) is a leak.
	wantEpoll, wantEvfd := baselineRuntimeFDs(t)
	epoll, evfd := 0, 0
	for _, f := range strings.Split(p["fds"], ",") {
		switch {
		case f == "0" || f == "1" || f == "2":
		case strings.HasSuffix(f, "=anon_inode:[eventpoll]"):
			epoll++
		case strings.HasSuffix(f, "=anon_inode:[eventfd]"):
			evfd++
		default:
			t.Errorf("descriptor %q: a run inherits only its standard streams (all: %q)", f, p["fds"])
		}
	}
	if epoll > wantEpoll || evfd > wantEvfd {
		t.Errorf("%d epoll and %d eventfd descriptors, the runtime alone makes %d and %d (%q)", epoll, evfd, wantEpoll, wantEvfd, p["fds"])
	}
	// Only the environment the connector built.
	for _, name := range strings.Split(p["env"], ",") {
		switch name {
		case "HOME", "TMPDIR", "USER", "LOGNAME", "PATH", "VT_ROLE", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "GODEBUG", "GOCOVERDIR":
		default:
			t.Errorf("an unexpected variable %s", name)
		}
	}
	// Its own cgroup under the helper's unit, run-<slot>.
	if want := "/" + h.hService + "/run-" + strconv.Itoa(o.Slot); !strings.HasSuffix(p["cgroup"], want) {
		t.Errorf("cgroup %q, want it to end with %q", p["cgroup"], want)
	}
	// Writable only in its own folders and the helper's temporary ones.
	if p["wrote_run_lock"] != "" {
		t.Error("a run wrote to /run/lock")
	}
	for _, d := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		if p["write_"+d] != "" {
			t.Errorf("a run can't write in %s: %s", d, p["write_"+d])
		}
	}
	if p["write_"+p["tmpdir"]] != "" {
		t.Errorf("its own tmp: %s", p["write_"+p["tmpdir"]])
	}
	// The run's folder is gone after the run, and the helper's journal
	// holds no value, argument, folder or code.
	waitFor(t, "the helper to exit", 20*time.Second, func() bool { return !h.helperActive() })
	if j := h.journal(); strings.Contains(j, "TestRootProgram") || strings.Contains(j, p["cwd"]) || strings.Contains(j, "VT_ROLE") {
		t.Errorf("the helper's journal names the request:\n%s", j)
	}
}

func (h *hEnv) mainPID() int {
	out, _ := exec.Command("systemctl", "show", "--value", "--property=MainPID", h.hService).Output()
	pid, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return pid
}

// The run root and a run's secret can't be read by the member or by the
// other slot's runner; a run's cgroup holds its limits; the secret reaches
// the program.
func TestRootRunHelperRunRootAndSecretArePrivate(t *testing.T) {
	h := setupHelper(t)
	const secret = "S3CRET-value-0123456789"
	done := make(chan []outcome, 1)
	go func() { done <- h.connector("hold", "VT_SECRET="+secret) }()
	var dir, via string
	waitFor(t, "the run's folder", 20*time.Second, func() bool {
		pid := h.mainPID()
		if pid == 0 {
			return false
		}
		via = fmt.Sprintf("/proc/%d/root%s", pid, h.runRoot)
		ents, err := os.ReadDir(via)
		if err != nil || len(ents) != 1 {
			return false
		}
		dir = ents[0].Name()
		_, err = os.Stat(filepath.Join(via, dir, "secret", "value"))
		return err == nil
	})
	var st unix.Stat_t
	check := func(sub string, uid uint32, mode uint32) {
		t.Helper()
		if err := unix.Stat(filepath.Join(via, sub), &st); err != nil || st.Uid != uid || st.Mode&0o7777 != mode {
			t.Errorf("%s: %v owner %d mode %o, want %d %o", sub, err, st.Uid, st.Mode&0o7777, uid, mode)
		}
	}
	check("", 0, 0o711)
	check(dir, h.runnerUID[0], 0o700)
	for _, sub := range []string{"home", "tmp", "work", "secret"} {
		check(filepath.Join(dir, sub), h.runnerUID[0], 0o700)
	}
	check(filepath.Join(dir, "secret", "value"), h.runnerUID[0], 0o600)
	// Neither the member nor the other slot's runner can list the run root
	// or read the secret (nsenter into the helper's mount namespace, then
	// the uid change).
	_, mgid := idsOf(t, h.member)
	_, r2gid := idsOf(t, h.runners[1])
	for _, who := range []struct {
		name     string
		uid, gid uint32
	}{{"the member", h.memberUID, mgid}, {"the other slot's runner", h.runnerUID[1], r2gid}} {
		base := []string{"-t", strconv.Itoa(h.mainPID()), "-m", "setpriv", "--reuid=" + strconv.Itoa(int(who.uid)), "--regid=" + strconv.Itoa(int(who.gid)), "--clear-groups"}
		for what, args := range map[string][]string{
			"the run root":   {"ls", h.runRoot},
			"the secret":     {"cat", filepath.Join(h.runRoot, dir, "secret", "value")},
			"the run folder": {"ls", filepath.Join(h.runRoot, dir)},
		} {
			out, err := exec.Command("nsenter", append(append([]string{}, base...), args...)...).CombinedOutput()
			if err == nil || !strings.Contains(string(out), "Permission denied") || strings.Contains(string(out), secret) {
				t.Errorf("%s reading %s: %v %q", who.name, what, err, out)
			}
		}
	}
	// The limits of the run's cgroup.
	cg := filepath.Join("/sys/fs/cgroup/system.slice", h.hService, "run-1")
	for f, want := range map[string]string{"pids.max": "512", "memory.max": strconv.Itoa(2 << 30)} {
		if b, err := os.ReadFile(filepath.Join(cg, f)); err != nil || strings.TrimSpace(string(b)) != want {
			t.Errorf("%s: %q %v, want %s", f, b, err, want)
		}
	}
	res := <-done
	if len(res) != 1 || res[0].Err != "" || !res[0].Exited || res[0].Exit != 0 {
		t.Fatalf("%+v", res)
	}
	if got := res[0].prog()["secret"]; got != secret {
		t.Errorf("the program read the secret %q, want %q", got, secret)
	}
	if j := h.journal(); strings.Contains(j, secret) {
		t.Errorf("the helper's journal holds the secret")
	}
}

// A daemon one run starts (setsid, in its own session) is gone before the
// next run starts, and so is every file it and its run left in the
// helper's /tmp, /var/tmp and /dev/shm, a FIFO and a folder among them.
func TestRootRunHelperEndsDaemonsAndRemovesFiles(t *testing.T) {
	h := setupHelper(t)
	res := h.connector("steps", "VT_STEPS=alive,daemon,alive,leave,alive,list")
	if len(res) != 6 {
		t.Fatalf("%+v", res)
	}
	for i, o := range res {
		if o.Err != "" || !o.Exited || o.Exit != 0 || o.Unclean != "" {
			t.Fatalf("step %d: %+v", i, o)
		}
	}
	if res[0].prog()["others"] != "" {
		t.Errorf("a process of the runner before any run: %v", res[0].prog())
	}
	if res[1].prog()["daemon"] == "" {
		t.Fatalf("the daemon was not started: %q", res[1].Output)
	}
	// All steps run in slot 1 (one after the other), so the daemon
	// belonged to the runner the next run is.
	if res[2].prog()["others"] != "" || res[2].Slot != res[1].Slot {
		t.Errorf("the daemon was alive in the next run (slot %d then %d): %q", res[1].Slot, res[2].Slot, res[2].prog()["others"])
	}
	if pid := res[1].prog()["daemon"]; exec.Command("kill", "-0", pid).Run() == nil {
		t.Errorf("the daemon %s is still alive", pid)
	}
	// The files the run left.
	leave := res[3].prog()
	for _, k := range []string{"leave_/tmp", "leave_/var/tmp", "leave_/dev/shm", "fifo"} {
		if leave[k] != "" {
			t.Errorf("the run could not make its file (%s): %s", k, leave[k])
		}
	}
	if res[4].prog()["others"] != "" {
		t.Errorf("a process after leave: %v", res[4].prog())
	}
	list := res[5].prog()
	for _, d := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		if v := list["list_"+d]; v != "" {
			t.Errorf("%s still holds %q at the next run", d, v)
		}
	}
	// A cron job, an at job and a user timer can't be made (§9).
	// A tool that is not installed can't be tried: that is said, never
	// counted as the attempt failing.
	for k, tool := range map[string]string{"crontab_exit": "crontab", "at_exit": "at", "timer_exit": "systemd-run"} {
		if leave["have_"+tool] != "true" {
			t.Logf("not checked: %s is not installed here, so a %s job was not tried", tool, tool)
			continue
		}
		if v, ok := leave[k]; !ok || v == "0" {
			t.Errorf("%s = %q: the attempt did not fail", k, v)
		}
	}
	for _, p := range []string{"/var/spool/cron/crontabs/" + h.runners[0], "/var/spool/cron/" + h.runners[0]} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("a crontab of the runner exists: %s", p)
		}
	}
}

// SysV objects (shared memory, message queues) a run leaves are removed by
// the key sweeper and do not keep the slot out of use.
func TestRootRunHelperRemovesSysVObjects(t *testing.T) {
	h := setupHelper(t)
	res := h.connector("steps", "VT_STEPS=sysvcount,sysv,sysvcount")
	if len(res) != 3 {
		t.Fatalf("%+v", res)
	}
	for i, o := range res {
		if o.Err != "" || !o.Exited || o.Exit != 0 || o.Unclean != "" {
			t.Fatalf("step %d: %+v", i, o)
		}
	}
	if res[1].prog()["shmget"] != "true" || res[1].prog()["msgget"] != "true" {
		t.Fatalf("the run could not make its objects: %v", res[1].prog())
	}
	if res[0].prog()["sysv_left"] != "0" || res[2].prog()["sysv_left"] != "0" || res[2].Slot != res[1].Slot {
		t.Errorf("before %v, after %v (slots %d, %d)", res[0].prog(), res[2].prog(), res[1].Slot, res[2].Slot)
	}
}

// A run past its time limit is terminated and its processes ended, and
// the next run finds none.
func TestRootRunHelperTimeLimit(t *testing.T) {
	h := setupHelper(t)
	res := h.connector("timeout")
	if len(res) != 2 || !res[0].TimedOut || !res[0].Started || res[0].Unclean != "" {
		t.Fatalf("%+v", res)
	}
	if res[1].Err != "" || res[1].prog()["others"] != "" {
		t.Errorf("%+v", res[1])
	}
}

// A slot whose cleanup can't be confirmed stays out of use, status says
// so, and the other slot is used; both out of use refuses the run; the
// cleanup is tried again at the next connection (§9).
func TestRootRunHelperUncleanSlotStaysOut(t *testing.T) {
	h := setupHelper(t)
	crontab := func(i int) string { return "/var/spool/cron/crontabs/" + h.runners[i] }
	if err := os.MkdirAll("/var/spool/cron/crontabs", 0o755); err != nil {
		t.Fatal(err)
	}
	plant := func(i int) {
		if err := os.WriteFile(crontab(i), []byte("* * * * * true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(crontab(i)) })
	}
	plant(0)
	res := h.connector("slots")
	if len(res) != 1 || res[0].Err != "" || res[0].Slot != 2 {
		t.Fatalf("slot 1 out of use: %+v", res)
	}
	lines := strings.Join(res[0].Lines, "\n")
	if !strings.Contains(lines, "slot1=jobs") || !strings.Contains(lines, "slot2=\n") && !strings.HasSuffix(strings.Split(lines, "\n")[1], "slot2=") {
		t.Errorf("what the helper told: %q", lines)
	}
	if !strings.Contains(lines, "Run slot 1 is out of use: a scheduled job of its run account (cron, at or a user timer) is left") {
		t.Errorf("status's text: %q", lines)
	}
	// The helper stays up while a slot is out (it exits only when both are
	// clean), so the next connection retries; both out: no run.
	plant(1)
	h.stopHelper()
	res = h.connector("slots")
	if len(res) != 1 || res[0].Err == "" || res[0].Started || !strings.Contains(res[0].Err, "slots") {
		t.Errorf("both slots out of use: %+v", res)
	}
	// Cleared: the next start finds both clean again.
	os.Remove(crontab(0))
	os.Remove(crontab(1))
	h.stopHelper()
	res = h.connector("slots")
	if len(res) != 1 || res[0].Err != "" || res[0].Slot != 1 || !strings.Contains(strings.Join(res[0].Lines, " "), "slot1= slot2=") {
		t.Errorf("after clearing: %+v", res)
	}
}

// And the helper's own retry: a slot found out of use is tried again at a
// new connection to the running helper, without a restart.
func TestRootRunHelperRetriesAnUncleanSlot(t *testing.T) {
	h := setupHelper(t)
	p := "/var/spool/cron/crontabs/" + h.runners[0]
	if err := os.MkdirAll("/var/spool/cron/crontabs", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("* * * * * true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(p) })
	res := h.connector("slots")
	if len(res) != 1 || res[0].Slot != 2 {
		t.Fatalf("%+v", res)
	}
	if !h.helperActive() {
		t.Fatal("the helper exited with a slot out of use")
	}
	os.Remove(p)
	res = h.connector("slots")
	if len(res) != 1 || res[0].Err != "" || res[0].Slot != 1 || !strings.HasPrefix(res[0].Lines[0], "slot1=") || res[0].Lines[0] != "slot1=" {
		t.Errorf("after clearing, on the same helper: %+v", res)
	}
}

// rawScenarios speaks the protocol directly, as a compromised or buggy
// connector would, and prints what the helper answers to each start.
func rawScenarios(t *testing.T, n string, cfg channel.ServiceConfig) {
	gid, err := channel.ConnectorGID(n)
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	elfFile := func(seals int) *os.File {
		b, err := os.ReadFile(self)
		if err != nil {
			t.Fatal(err)
		}
		return rawMemfd(t, b[:1<<16], seals)
	}
	nul, _ := os.Open(os.DevNull)
	pr, pw, _ := os.Pipe()
	defer pw.Close()
	const all = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	// A good program memory file as Prepare makes it (with F_SEAL_EXEC
	// where the kernel takes it), for the cases that are about something
	// else.
	good := func() *os.File {
		p, err := runs.Prepare(self, "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		return p.File()
	}
	dial := func() *runhelper.Conn {
		uc, err := channel.DialRootSocket(t.Context(), runhelper.SocketPath(n), gid)
		if err != nil {
			t.Fatal(err)
		}
		return runhelper.NewConn(uc)
	}
	// ask sends one message on a new connection. The helper serves one
	// connection at a time and the last one may still be ending, in which
	// case this one is closed unanswered: that is tried again.
	ask1 := func(m runhelper.Message, files ...*os.File) string {
		c := dial()
		defer c.Close()
		// The helper's word on the slots first.
		for i := 0; i < 2; i++ {
			if _, _, err := c.Read(); err != nil {
				return "no slot message: " + err.Error()
			}
		}
		if err := c.Send(m, files...); err != nil {
			return "send: " + err.Error()
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		got, fs, err := c.Read()
		for _, f := range fs {
			f.Close()
		}
		if err != nil {
			return "read: " + err.Error()
		}
		if got.Type == runhelper.TypeError {
			return "error " + got.ErrorCode()
		}
		return "type " + got.Type
	}
	// The helper serves one connection at a time and the last one may
	// still be ending, in which case this one is closed unanswered: that is
	// tried again.
	ask := func(m runhelper.Message, files ...*os.File) string {
		// Each connection is a start of the helper, and the unit's start
		// limit is thirty in a minute: the asks are spaced out.
		time.Sleep(2500 * time.Millisecond)
		for i := 0; ; i++ {
			got := ask1(m, files...)
			if (strings.HasPrefix(got, "no slot message") || strings.HasPrefix(got, "send:")) && i < 50 {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			return got
		}
	}
	start := func() runhelper.Message {
		id, _ := runhelper.NewRunID()
		return runhelper.Message{Type: runhelper.TypeStart, V: 1, Slot: 1, Run: id, Argv: []string{self}}
	}
	out := func(name, got string) { fmt.Printf("RAW %s=%s\n", name, got) }
	g := good()
	streams := func() []*os.File { return []*os.File{nul, pw, pw} }
	with := func(prog *os.File, rest ...*os.File) []*os.File { return append([]*os.File{prog}, rest...) }
	out("unsealed", ask(start(), with(elfFile(0), streams()...)...))
	out("not_elf", ask(start(), with(rawMemfd(t, []byte("#!/bin/sh\nexit 0\n"), all), streams()...)...))
	out("fewer", ask(start(), with(g, nul, pw)...))
	out("more", ask(start(), append(with(g, streams()...), nul)...))
	out("stream_not_pipe", ask(start(), with(g, pr, pw, nul2(t))...))
	m := start()
	m.Run = "xyz"
	out("bad_run", ask(m, with(g, streams()...)...))
	m = start()
	m.Slot = 3
	out("slot3", ask(m, with(g, streams()...)...))
	m = start()
	tmp := "/tmp/x"
	m.Cwd = &tmp
	out("cwd_tmp", ask(m, with(g, streams()...)...))
	m = start()
	m.Inputs = []string{"a/b"}
	out("input_slash", ask(m, with(g, streams()...)...))
	m = start()
	m.Env = []string{"NOEQUALS"}
	out("env", ask(m, with(g, streams()...)...))
	m = start()
	m.SecretFile = true
	out("secret_missing", ask(m, with(g, streams()...)...))
	// A message that is not for the helper to read, one with descriptors
	// it does not take, and a run that is not this connection's.
	out("go_unknown_run", ask(runhelper.Message{Type: runhelper.TypeGo, Run: "0123456789abcdef0123456789abcdef", Final: "/x"}))
	out("refuse_with_fds", ask(runhelper.Message{Type: runhelper.TypeRefuse, Run: "0123456789abcdef0123456789abcdef"}, nul))
	out("helper_type", ask(runhelper.Message{Type: runhelper.TypeStarted, Run: "0123456789abcdef0123456789abcdef"}))
	// A run id used twice on a connection.
	// (The last connection may still be ending: a connection closed
	// unanswered is tried again.)
	var c *runhelper.Conn
	for try := 0; try < 50; try++ {
		c = dial()
		ok := true
		for i := 0; i < 2; i++ {
			if _, _, err := c.Read(); err != nil {
				ok = false
				break
			}
		}
		if ok {
			break
		}
		c.Close()
		time.Sleep(200 * time.Millisecond)
	}
	m = start()
	_ = c.Send(m, with(g, streams()...)...)
	for { // until the first run's cwd (so it is going), or its end
		got, fs, err := c.Read()
		for _, f := range fs {
			f.Close()
		}
		if err != nil {
			out("reuse", "first: "+err.Error())
			break
		}
		if got.Type == runhelper.TypeCwd {
			m2 := m
			m2.Slot = 2
			_ = c.Send(m2, with(g, streams()...)...)
			for {
				got, fs, err := c.Read()
				for _, f := range fs {
					f.Close()
				}
				if err != nil {
					out("reuse", err.Error())
					break
				}
				if got.Type == runhelper.TypeError && got.Run == m.Run {
					out("reuse", "error "+got.ErrorCode())
					break
				}
			}
			_ = c.Send(runhelper.Message{Type: runhelper.TypeRefuse, Run: m.Run})
			// Until the run ends; then a message for the finished run is
			// answered bad_run, and the connection stays open.
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			for {
				got, fs, err := c.Read()
				for _, f := range fs {
					f.Close()
				}
				if err != nil {
					out("late_go", "no ended: "+err.Error())
					break
				}
				if got.Type == runhelper.TypeEnded {
					_ = c.Send(runhelper.Message{Type: runhelper.TypeGo, Run: m.Run, Final: "/x"})
					for {
						got, fs, err := c.Read()
						for _, f := range fs {
							f.Close()
						}
						if err != nil {
							out("late_go", "connection ended: "+err.Error())
							break
						}
						if got.Type == runhelper.TypeError {
							out("late_go", "error "+got.ErrorCode())
							break
						}
					}
					break
				}
			}
			break
		}
	}
	c.Close()
	// A program the launcher can't exec (one argument of exactly the
	// kernel's longest, which the protocol allows): after the go the
	// launcher says so, and the run ends with run_failed, never with an
	// `exited` that looks like the program's own status.
	time.Sleep(2500 * time.Millisecond)
	for try := 0; try < 50; try++ {
		c = dial()
		ok := true
		for i := 0; i < 2; i++ {
			if _, _, err := c.Read(); err != nil {
				ok = false
				break
			}
		}
		if ok {
			break
		}
		c.Close()
		time.Sleep(200 * time.Millisecond)
	}
	m = start()
	m.Argv = []string{self, strings.Repeat("a", 128<<10)}
	_ = c.Send(m, with(good(), streams()...)...)
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	var seen []string
	for {
		got, fs, err := c.Read()
		for _, f := range fs {
			f.Close()
		}
		if err != nil {
			seen = append(seen, "read: "+err.Error())
			break
		}
		switch got.Type {
		case runhelper.TypeCwd:
			_ = c.Send(runhelper.Message{Type: runhelper.TypeGo, Run: m.Run, Final: got.Final})
			seen = append(seen, "cwd")
		case runhelper.TypeError:
			seen = append(seen, "error "+got.ErrorCode())
		default:
			seen = append(seen, got.Type)
		}
		if got.Type == runhelper.TypeEnded {
			break
		}
	}
	out("exec_fails", strings.Join(seen, ","))
	c.Close()
	_ = cfg
}

func nul2(t *testing.T) *os.File {
	f, err := os.Open("/dev/zero")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func rawMemfd(t *testing.T, b []byte, seals int) *os.File {
	fd, err := unix.MemfdCreate("raw", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "raw")
	if _, err := f.Write(b); err != nil {
		t.Fatal(err)
	}
	if seals != 0 {
		if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, seals); err != nil {
			t.Fatal(err)
		}
	}
	ro, err := os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", fd), os.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	return ro
}

// TestRootHelperDialRole connects to the helper's socket as whoever it
// runs as and prints what happened.
func TestRootHelperDialRole(t *testing.T) {
	if os.Getenv(rootRoleVar) != "dialhelper" {
		t.Skip("a helper process of the root tests")
	}
	c, err := net.Dial("unix", runhelper.SocketPath(os.Getenv("VETTID_TEST_NAME")))
	switch {
	case errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM):
		fmt.Println("dial says denied")
	case err != nil:
		fmt.Println("dial says error", err)
	default:
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, err := c.Read(make([]byte, 1))
		fmt.Println("dial says connected, then", errors.Is(err, io.EOF))
	}
}

func TestRootRunHelperRefusesStrangers(t *testing.T) {
	h := setupHelper(t)
	// The member can't open the socket at all (root:connector's group, 0660).
	if got := h.runAs(h.member, "TestRootHelperDialRole", "dialhelper", "", "dial says "); got != "denied" {
		t.Errorf("the member: %q", got)
	}
	// A runner can't either.
	if got := h.runAs(h.runners[0], "TestRootHelperDialRole", "dialhelper", "", "dial says "); got != "denied" {
		t.Errorf("a runner: %q", got)
	}
	// Root can open it (mode 0660, owner root), and the helper checks the
	// peer's uid and closes the connection at once: it is not the
	// connector's.
	c, err := net.Dial("unix", runhelper.SocketPath(h.name))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("root's connection was not closed: %v", err)
	}
	c.Close()
	// A second connection while the first is open is closed.
	out, err := h.connectorOut("second")
	if err != nil || !strings.Contains(out, "SECOND read true") || !strings.Contains(out, "OUTCOME ") {
		t.Errorf("a second connection: %v\n%s", err, out)
	}
	if j := h.journal(); !strings.Contains(j, "a caller that is not the connector was refused") {
		t.Errorf("the refusal is not in the journal:\n%s", j)
	}
}

// What the helper refuses on a start, with the code it answers.
func TestRootRunHelperRefusesBadStarts(t *testing.T) {
	h := setupHelper(t)
	out, err := h.connectorOut("raw")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if r, ok := strings.CutPrefix(l, "RAW "); ok {
			k, v, _ := strings.Cut(r, "=")
			got[k] = v
		}
	}
	for name, want := range map[string]string{
		"unsealed": "error bad_descriptors", "not_elf": "error bad_descriptors", "fewer": "error bad_descriptors", "more": "error bad_descriptors",
		"stream_not_pipe": "error bad_descriptors", "bad_run": "error bad_run", "slot3": "error bad_slot", "cwd_tmp": "error cwd_not_allowed",
		"input_slash": "error bad_request", "env": "error bad_request", "secret_missing": "error bad_descriptors",
		"exec_fails": "admin,cwd,started,error run_failed,ended", "go_unknown_run": "error bad_run", "late_go": "error bad_run", "refuse_with_fds": "error bad_descriptors", "helper_type": "error bad_request", "reuse": "error bad_run",
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
}

// The member's group list, the core handler and the program's folder.
func TestRootRunHelperRefusals(t *testing.T) {
	t.Run("a member in a refusing group", func(t *testing.T) {
		h := setupHelper(t)
		h.cmd("gpasswd", "-a", h.member, "disk")
		t.Cleanup(func() { _ = exec.Command("gpasswd", "-d", h.member, "disk").Run() })
		res := h.connector("steps", "VT_STEPS=whoami")
		if len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, "administrator") {
			t.Errorf("%+v", res)
		}
	})
	for _, c := range []struct {
		name, pattern string
		ok            bool
	}{
		{"apport", "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E", false},
		{"an unknown handler", "|/usr/bin/unknown-handler %p", false},
		{"a socket", "@/run/coredump.sock", false},
		{"systemd-coredump", "|/lib/systemd/systemd-coredump %P %u %g %s %t %c %h", true},
		{"a file pattern", "core", true},
	} {
		t.Run("core handler: "+c.name, func(t *testing.T) {
			h := setupHelper(t)
			setCorePattern(t, c.pattern)
			h.stopHelper()
			res := h.connector("steps", "VT_STEPS=whoami")
			switch {
			case c.ok && (len(res) != 1 || res[0].Err != "" || !res[0].Exited):
				t.Errorf("refused: %+v", res)
			case !c.ok && (len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, "crash handler")):
				t.Errorf("accepted, or not refused with the helper's word: %+v", res)
			}
			if !c.ok && len(res) == 1 && res[0].Slot == 0 {
				// At once: the helper answers the connection that started it.
				for _, l := range res[0].Lines {
					if ms, ok := strings.CutPrefix(l, "took_ms="); ok {
						if n, _ := strconv.Atoi(ms); n > 4000 {
							t.Errorf("the refusal took %s ms", ms)
						}
					}
				}
			}
			if !c.ok {
				if j := h.journal(); !strings.Contains(j, "code="+strconv.Itoa(runhelper.ExitCore)) {
					t.Errorf("the helper did not exit with %d:\n%s", runhelper.ExitCore, j)
				}
			}
		})
	}
	t.Run("a pinned program in a folder the member can change", func(t *testing.T) {
		h := setupHelper(t)
		bad, err := os.MkdirTemp("/usr/local/libexec", "vettid-test-pin-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(bad) })
		if err := os.Chmod(bad, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(bad, int(h.memberUID), 0); err != nil {
			t.Fatal(err)
		}
		prog := filepath.Join(bad, "tool")
		src, err := os.ReadFile(h.bin)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prog, src, 0o755); err != nil {
			t.Fatal(err)
		}
		res := h.connector("pinned", "VT_BAD="+prog)
		if len(res) != 2 || res[0].Started || !strings.Contains(res[0].Err, "only an administrator can change") || res[1].Err != "" {
			t.Fatalf("a member-owned folder: %+v", res)
		}
		// The same file, its folder now root's: approved and runs.
		if err := os.Chown(bad, 0, 0); err != nil {
			t.Fatal(err)
		}
		res = h.connector("pinned", "VT_BAD="+prog)
		if len(res) != 2 || res[0].Err != "" || !res[0].Started || res[1].Err != "" {
			t.Errorf("after the folder became root's: %+v", res)
		}
	})
}

// Past the unit's start limit (thirty starts in a minute) systemd stops the
// helper's units: the connector refuses at once with its text, status says
// so, and nothing waits.
func TestRootRunHelperStartLimit(t *testing.T) {
	h := setupHelper(t)
	res := h.connector("burst")
	if len(res) != 1 {
		t.Fatalf("%+v", res)
	}
	o := res[0]
	lines := strings.Join(o.Lines, "\n")
	if o.Started || o.Slot != 0 || !strings.Contains(o.Err, "started too often") {
		t.Errorf("no refusal with the start-limit text: %+v", o)
	}
	if !strings.Contains(lines, "started too often") {
		t.Errorf("status does not say it: %q", lines)
	}
	var n, ms int
	for _, l := range o.Lines {
		fmt.Sscanf(l, "starts=%d", &n)
		fmt.Sscanf(l, "took_ms=%d", &ms)
	}
	if n < 25 || n > 40 {
		t.Errorf("the limit was hit after %d starts, want about thirty", n)
	}
	if ms > 5000 {
		t.Errorf("the refusal took %d ms", ms)
	}
	t.Logf("service: %s", h.cmdOut("systemctl", "show", "-p", "Result,ActiveState", h.hService))
	t.Logf("socket: %s", h.cmdOut("systemctl", "show", "-p", "Result,ActiveState", h.hSocket))
	t.Logf("journal: %s", h.cmdOut("journalctl", "-u", h.hService, "-u", h.hSocket, "--no-pager", "-o", "cat", "-n", "12"))
}

// A key a run adds to the user keyring, the user session keyring or the
// persistent keyring is not there for the next run on the slot: the
// sweeper (as the runner) clears them, or the slot stays out of use
// (AGENT-LINUX-RUNTIME §9, step 3).
func TestRootRunHelperKeyringsAreCleared(t *testing.T) {
	h := setupHelper(t)
	res := h.connector("keys")
	if len(res) != 2 || res[0].Err != "" || res[1].Err != "" {
		t.Fatalf("%+v", res)
	}
	add, read := res[0].prog(), res[1].prog()
	if add["added_-4"] != "true <nil>" || add["added_-5"] != "true <nil>" {
		t.Skipf("the program could not add keys to its keyrings: %v", add)
	}
	if res[1].Slot != res[0].Slot {
		t.Fatalf("the second run was on slot %d, the first on %d: nothing proved", res[1].Slot, res[0].Slot)
	}
	for _, k := range []string{"found_-4", "found_-5", "found_persistent"} {
		if read[k] == "true" {
			t.Errorf("%s: a key of the last run was found by the next", k)
		}
	}
	if add["persistent_unavailable"] != "" {
		t.Logf("not checked: the persistent keyring is unavailable here (%s)", add["persistent_unavailable"])
	}
}

// A helper whose run root is not a tmpfs of its own (the unit without its
// TemporaryFileSystem= line) refuses to start, and says so at once.
func TestRootRunHelperRefusesARunRootThatIsNotATmpfs(t *testing.T) {
	h := setupHelperWith(t, func(lines []string) []string {
		var out []string
		for _, l := range lines {
			if !strings.HasPrefix(l, "TemporaryFileSystem="+runhelper.RunRootBase+"/") {
				out = append(out, l)
			}
		}
		return out
	})
	res := h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, "could not start") {
		t.Errorf("%+v", res)
	}
	if j := h.journal(); !strings.Contains(j, "code="+strconv.Itoa(runhelper.ExitRunRoot)) {
		t.Errorf("the helper did not exit with %d:\n%s", runhelper.ExitRunRoot, j)
	}
}

// The member's home must not open for a runner: a home of mode 0755 fails
// the run, and once it is closed the run goes on. A home that is absent is
// fine.
func TestRootRunHelperMemberHomeMustBeClosed(t *testing.T) {
	h := setupHelper(t)
	home := "/var/lib/vtmhome-" + h.name
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(home) })
	h.cmd("usermod", "-d", home, h.member)
	res := h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Started || res[0].Err == "" {
		t.Fatalf("a readable home: %+v", res)
	}
	// Search without read (0711): a known name inside can still be opened.
	if err := os.Chmod(home, 0o711); err != nil {
		t.Fatal(err)
	}
	h.stopHelper()
	res = h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Started || res[0].Err == "" {
		t.Fatalf("a searchable home (0711): %+v", res)
	}
	// Read without search (0744): the names can be listed.
	if err := os.Chmod(home, 0o744); err != nil {
		t.Fatal(err)
	}
	h.stopHelper()
	res = h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Started || res[0].Err == "" {
		t.Fatalf("a listable home (0744): %+v", res)
	}
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	h.stopHelper()
	res = h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Err != "" || !res[0].Exited {
		t.Errorf("a closed home: %+v", res)
	}
	os.Remove(home)
	h.stopHelper()
	res = h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Err != "" || !res[0].Exited {
		t.Errorf("an absent home: %+v", res)
	}
}

// A run that takes some of its own rights on @u and @us away (KEYCTL_SETPERM)
// does not make the slot unclean or keep a key when it keeps the right to
// set them back (setattr): the sweeper, as the owner, resets the rights
// first and then clears.
// Each run joins a session keyring of its own: a key one run puts in its
// session keyring is not found by the next run of the same slot (which
// would share the helper's keyring if the launcher did not join).
func TestRootRunHelperSessionKeyringIsPerRun(t *testing.T) {
	h := setupHelper(t)
	res := h.connector("steps", "VT_STEPS=addsess,readsess")
	if len(res) != 2 || res[0].Err != "" || res[1].Err != "" {
		t.Fatalf("%+v", res)
	}
	if res[0].prog()["added_sess"] != "true <nil>" {
		t.Skipf("the program could not add a key to its session keyring: %v", res[0].prog())
	}
	if res[1].prog()["found_sess"] != "false" {
		t.Errorf("the next run found the last run's session key: %v", res[1].prog())
	}
}

// A run can't reach the system bus, so it can't set linger for its own
// account: a lingering account's user manager would hold the run's
// processes and secrets outside the run's cgroup and sandbox.
func TestRootRunHelperCannotSetLinger(t *testing.T) {
	h := setupHelper(t)
	res := h.connector("steps", "VT_STEPS=linger")
	if len(res) != 1 || res[0].Err != "" {
		t.Fatalf("%+v", res)
	}
	p := res[0].prog()
	uid := int(h.runnerUID[res[0].Slot-1])
	name := ""
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		name = u.Username
	}
	lingerFile := "/var/lib/systemd/linger/" + name
	_, lerr := os.Stat(lingerFile)
	if name != "" && lerr == nil {
		_ = exec.Command("loginctl", "disable-linger", name).Run()
		t.Errorf("a run set linger for its own account")
	}
	if p["busctl_ok"] != "false" || p["bus_stat"] != "false" {
		t.Errorf("the run reached the system bus: %v", p)
	}
	if out, _ := exec.Command("loginctl", "show-user", "--property=Linger", "--value", strconv.Itoa(uid)).Output(); strings.TrimSpace(string(out)) == "yes" {
		_ = exec.Command("loginctl", "disable-linger", strconv.Itoa(uid)).Run()
		t.Errorf("linger is set for the runner account")
	}
}

// The helper's administrator check, in its own unit with the real sudo: a
// sudo rule that asks the member for no password refuses the run (so sudo
// ran there and was read), and a rule for one of the service's own
// accounts refuses with the service's word, not the member's.
func TestRootRunHelperChecksSudoRules(t *testing.T) {
	h := setupHelper(t)
	if _, err := os.Stat("/usr/bin/sudo"); err != nil {
		t.Skip("no sudo here")
	}
	rule := func(user string) {
		f := "/etc/sudoers.d/90-vt-test-" + user
		if err := os.WriteFile(f, []byte(user+" ALL=(ALL) NOPASSWD: ALL\n"), 0o440); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(f) })
	}
	res := h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Err != "" || !res[0].Exited {
		t.Fatalf("with no rule: %+v", res)
	}
	rule(h.member)
	res = h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, "administrator") {
		t.Errorf("a NOPASSWD rule for the member: %+v", res)
	}
	_ = os.Remove("/etc/sudoers.d/90-vt-test-" + h.member)
	rule(h.runners[0])
	res = h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, "sudo or doas rule") {
		t.Errorf("a rule for a run account: %+v", res)
	}
}

// With the run helper installed, the service asks it for the first
// administrator check when it starts, and the member's tools wait for the
// answer and then work, or are refused when the answer is admin.
func TestRootRunHelperFirstCheckAdmitsTools(t *testing.T) {
	h := setupHelper(t)
	if got := h.as(h.member, "client", channel.OpMCP); got != "ok" {
		t.Errorf("the member's tools with a helper: %q, want ok", got)
	}
	// A service that starts with a NOPASSWD rule in place finds it in its
	// first check, and gives the member no tools (new connections wait for
	// that answer).
	_ = exec.Command("systemctl", "stop", h.service).Run()
	f := "/etc/sudoers.d/90-vt-test-first-" + h.member
	if err := os.WriteFile(f, []byte(h.member+" ALL=(ALL) NOPASSWD: ALL\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(f) })
	if got := h.as(h.member, "client", channel.OpMCP); got != "member_is_admin" {
		t.Errorf("the member's tools after the rule: %q, want member_is_admin", got)
	}
	// Status still answers the member.
	if got := h.as(h.member, "client", channel.OpStatus); !strings.HasPrefix(got, "ok") {
		t.Errorf("status for the member: %q", got)
	}
	_ = os.Remove(f)
}

// Paths the helper's unit hides (a home, /tmp, ...) are not read as empty:
// an include or a time stamp folder under one is "could not check", so the
// run is refused with the not-checked text, and sudo, which reads them in
// the same unit, is not trusted on them.
func TestRootRunHelperHiddenInputsAreNotChecked(t *testing.T) {
	h := setupHelper(t)
	if _, err := os.Stat("/usr/bin/sudo"); err != nil {
		t.Skip("no sudo here")
	}
	inc := "/tmp/vt-hidden-include"
	if err := os.WriteFile(inc, []byte(h.member+" ALL=(ALL) NOPASSWD: ALL\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(inc) })
	for name, body := range map[string]string{
		"an include under /tmp":        "@include " + inc + "\n",
		"an include under /var/tmp":    "@include /var/tmp/vt-none\n",
		"a time stamp folder in /home": "Defaults timestampdir=/home/vt-ts-none\n",
		"a time stamp folder in /tmp":  "Defaults timestampdir=/tmp/vt-ts-none\n",
	} {
		f := "/etc/sudoers.d/90-vt-test-hidden"
		if err := os.WriteFile(f, []byte(body), 0o440); err != nil {
			t.Fatal(err)
		}
		_ = exec.Command("visudo", "-c", "-q", "-f", f).Run()
		res := h.connector("steps", "VT_STEPS=whoami")
		_ = os.Remove(f)
		if len(res) != 1 || res[0].Started || res[0].Err != textAdminNotChecked {
			t.Errorf("%s: %+v", name, res)
		}
		// The minute's wait is per connector process, so the next one asks again.
	}
	res := h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Err != "" || !res[0].Exited {
		t.Errorf("with the files gone: %+v", res)
	}
}

// The helper itself can't reach the system bus either: its unit hides
// /run/dbus, and puts a tmpfs over /run/systemd, where systemd's private
// socket is not there, so it can't ask polkit or
// logind (those are asked by a separate checker, AGENT-LINUX-RUNTIME
// §11.4), and a helper that is led astray can't set linger, start units
// or call any other bus method. The same socket, from outside, answers.
func TestRootRunHelperCannotReachTheBus(t *testing.T) {
	h := setupHelper(t)
	const sock = "/run/dbus/system_bus_socket"
	if c, err := net.DialTimeout("unix", sock, 2*time.Second); err != nil {
		t.Skipf("this computer has no system bus socket to compare with: %v", err)
	} else {
		c.Close()
	}
	// A run keeps the helper up while it is looked at.
	done := make(chan []outcome, 1)
	go func() { done <- h.connector("hold", "VT_SECRET=x") }()
	defer func() { <-done }()
	var pid int
	waitFor(t, "the helper", 20*time.Second, func() bool { pid = h.mainPID(); return pid != 0 })
	for _, p := range []string{sock, "/run/systemd/private"} {
		via := fmt.Sprintf("/proc/%d/root%s", pid, p)
		if c, err := net.DialTimeout("unix", via, 2*time.Second); err == nil {
			c.Close()
			t.Errorf("a connection to %s from inside the helper's unit succeeded", p)
		}
		// What the unit leaves in place of the bus is an inaccessible node
		// (mode 0000), not the service's socket; of systemd's private socket,
		// nothing (the tmpfs has none).
		fi, err := os.Stat(via)
		switch {
		case p == "/run/systemd/private":
			if !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s is in the helper's view: %v %v", p, fi, err)
			}
		case err == nil && fi.Mode().Perm() != 0:
			t.Errorf("%s is visible to the helper: mode %v", p, fi.Mode())
		}
	}
}

// All of /run is read only to the helper (and so to its runs), but its
// two request folders are writable: tried through the helper's own root,
// /proc/<pid>/root, while a run keeps it up. On systemd 255
// ProtectKernelTunables=yes would leave /run writable without
// ReadOnlyPaths=/run (CI's systemd 259 is covered by the must-pass list).
func TestRootRunHelperRunIsReadOnlyUnderRun(t *testing.T) {
	h := setupHelper(t)
	for _, d := range []string{"/run/polkit-1", "/run/polkit-1/rules.d"} {
		if _, err := os.Lstat(d); err != nil {
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
			d := d
			t.Cleanup(func() { _ = os.Remove(d) })
		}
	}
	done := make(chan []outcome, 1)
	go func() { done <- h.connector("hold", "VT_SECRET=x") }()
	defer func() { <-done }()
	var pid int
	waitFor(t, "the helper", 20*time.Second, func() bool { pid = h.mainPID(); return pid != 0 })
	// A probe file has a name of its own, made with O_EXCL, and only a file
	// made here is removed.
	try := func(dir string) (string, error) {
		var r [8]byte
		if _, err := rand.Read(r[:]); err != nil {
			t.Fatal(err)
		}
		p := fmt.Sprintf("/proc/%d/root%s/vt-probe-%x", pid, dir, r)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
		if err != nil {
			return p, err
		}
		f.Close()
		return p, nil
	}
	for _, p := range []string{"/run/systemd", "/run/polkit-1/rules.d", "/run/lock", "/run"} {
		f, err := try(p)
		if err == nil {
			os.Remove(f)
			t.Errorf("a write under %s from inside the helper's unit succeeded", p)
		} else if !errors.Is(err, unix.EROFS) {
			t.Errorf("a write under %s: %v, want a read-only file system", p, err)
		}
	}
	for _, p := range []string{checker.Dir(h.name), install.PolicyCheckDir} {
		if f, err := try(p); err != nil {
			t.Errorf("a write under %s from inside the helper's unit: %v", p, err)
		} else {
			os.Remove(f)
		}
	}
}

func TestRootRunHelperKeyringRightsAreReset(t *testing.T) {
	h := setupHelper(t)
	// User rights without write (view, read, search, link, setattr).
	res := h.connector("keysperm", "VT_PERM=3b0000")
	if len(res) != 3 || res[0].Err != "" || res[1].Err != "" || res[2].Err != "" {
		t.Fatalf("%+v", res)
	}
	drop := res[0].prog()
	if drop["setperm_-4"] != "<nil>" {
		t.Skipf("the program could not drop its rights: %v", drop)
	}
	if res[1].Slot != res[0].Slot || res[1].Unclean != "" || res[0].Unclean != "" {
		t.Fatalf("slots %d %d, unclean %q %q", res[0].Slot, res[1].Slot, res[0].Unclean, res[1].Unclean)
	}
	if add := res[1].prog(); add["added_-4"] != "true <nil>" || add["added_-5"] != "true <nil>" {
		t.Errorf("the next run can't add to its keyrings: the rights were not reset: %v", add)
	}
	for _, k := range []string{"found_-4", "found_-5"} {
		if res[2].prog()[k] == "true" {
			t.Errorf("%s: a key was found by the next run", k)
		}
	}
}

// baselineRuntimeFDs starts this test binary as the program, with pipes
// from os.Pipe like the connector's (non-blocking) and nothing of the
// helper, and counts the epoll and eventfd descriptors its runtime makes.
func baselineRuntimeFDs(t *testing.T) (epoll, evfd int) {
	t.Helper()
	self, _ := os.Executable()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	null, _ := os.Open(os.DevNull)
	defer null.Close()
	c := exec.Command(self, "-test.run=^TestRootProgram$", "-test.count=1")
	c.Env = []string{"VT_ROLE=fdsonly"}
	c.Stdin, c.Stdout, c.Stderr = null, w, w
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	out, _ := io.ReadAll(r)
	_ = c.Wait()
	for _, l := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(l, "PROG fds="); ok {
			epoll = strings.Count(v, "=anon_inode:[eventpoll]")
			evfd = strings.Count(v, "=anon_inode:[eventfd]")
			return
		}
	}
	t.Fatalf("the baseline program printed no descriptors: %q", out)
	return
}
