//go:build linux

package install

// Tests of the real Maker's account tools that need no root: the tools run
// in a group of their own and a timeout ends that group, the read-back of a
// made account, the tools that must be there, and the names of what could
// not be taken away.

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A tool that runs past the time is ended with its whole group, the programs
// it started included.
func TestRunToolTimeoutEndsTheWholeGroup(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	script := filepath.Join(dir, "tool")
	body := "#!/bin/sh\nsleep 30 &\necho $! > " + pidFile + "\nwait\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	old := probeWaitDelay
	probeWaitDelay = 200 * time.Millisecond
	defer func() { probeWaitDelay = old }()
	_, _, err := runBounded(&syscall.SysProcAttr{Setpgid: true}, 500*time.Millisecond, script, "")
	if err == nil || !strings.Contains(err.Error(), "ran too long") {
		t.Fatalf("error %v", err)
	}
	b, rerr := os.ReadFile(pidFile)
	if rerr != nil {
		t.Fatal(rerr)
	}
	var pid int
	for _, c := range strings.TrimSpace(string(b)) {
		pid = pid*10 + int(c-'0')
	}
	// The killed program is a child of init now: it ends within a moment.
	for i := 0; i < 50; i++ {
		if syscall.Kill(pid, 0) != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	syscall.Kill(pid, syscall.SIGKILL)
	t.Error("a program the tool started is still running after the timeout")
}

// toolGroupHelper is the program the signal test runs: as a test it does
// nothing unless the test that starts it asks. It holds SIGINT as install
// does, and runs one tool through RealLinux's tool runner.
func TestHelperToolGroup(t *testing.T) {
	script := os.Getenv("VETTID_TEST_TOOLGROUP_SCRIPT")
	if script == "" {
		t.Skip("started by another test")
	}
	held := make(chan os.Signal, 4)
	signal.Notify(held, syscall.SIGINT)
	_, code, err := RealLinux{}.runTool(script)
	if err != nil || code != 0 {
		t.Fatalf("the tool: %d %v", code, err)
	}
}

// A signal to the whole process group of install, such as a Ctrl-C, does not
// reach a tool that runs: the tool finishes. The test starts itself in a
// group of its own, and sends SIGINT to that group while the tool is running.
func TestToolsAreNotReachedByASignalToTheGroup(t *testing.T) {
	signalGroupDuringTool(t, func(dir string) (script string, done func() bool) {
		out := filepath.Join(dir, "finished")
		script = filepath.Join(dir, "tool")
		body := "#!/bin/sh\n: > " + filepath.Join(dir, "started") + "\nsleep 1\n: > " + out + "\n"
		if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return script, func() bool { _, err := os.Stat(out); return err == nil }
	})
}

// signalGroupDuringTool runs TestHelperToolGroup as a program in a process
// group of its own with a tool made by mk, sends SIGINT to the group once
// the tool has started, and says whether the tool finished.
func signalGroupDuringTool(t *testing.T, mk func(dir string) (string, func() bool)) {
	t.Helper()
	dir := t.TempDir()
	script, finished := mk(dir)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperToolGroup$", "-test.count=1")
	cmd.Env = append(os.Environ(), "VETTID_TEST_TOOLGROUP_SCRIPT="+script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	started := filepath.Join(dir, "started")
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(started); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := os.Stat(started); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatalf("the tool did not start: %s", out.String())
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("the helper: %v %s", err, out.String())
	}
	if !finished() {
		t.Error("the tool was ended by the signal to the group")
	}
}

// A computer whose files are the ones given, for the read-back of an account.
func readBack(files map[string]string) RealLinux {
	return RealLinux{readFile: func(p string) ([]byte, error) {
		s, ok := files[p]
		if !ok {
			return nil, os.ErrNotExist
		}
		return []byte(s), nil
	}}
}

func goodAccountFiles() map[string]string {
	return map[string]string{
		passwdFile: "root:x:0:0:root:/root:/bin/sh\nvettid-c-x:x:989:988::" + noHome + ":" + nologinShell + "\n",
		groupFile:  "root:x:0:\nvettid-c-x:x:988:\n",
		shadowFile: "vettid-c-x:!:1::::::\n",
		subuidFile: "other:100000:65536\n",
		subgidFile: "other:100000:65536\n",
	}
}

// What is read back of a made account: the home and the shell each, and a
// range of subordinate ids listed by the account's name or by its number.
func TestCheckAccountReadBack(t *testing.T) {
	if uid, gid, err := readBack(goodAccountFiles()).checkAccount("vettid-c-x"); err != nil || uid != 989 || gid != 988 {
		t.Fatalf("a good account: %d %d %v", uid, gid, err)
	}
	for name, tc := range map[string]struct {
		file, line, want string
	}{
		"another home":        {passwdFile, "vettid-c-x:x:989:988::/home/x:" + nologinShell + "\n", "another home or shell"},
		"another shell":       {passwdFile, "vettid-c-x:x:989:988::" + noHome + ":/bin/sh\n", "another home or shell"},
		"subuid by name":      {subuidFile, "vettid-c-x:100000:65536\n", "subordinate ids"},
		"subuid by uid":       {subuidFile, "989:100000:65536\n", "subordinate ids"},
		"subgid by name":      {subgidFile, "vettid-c-x:100000:65536\n", "subordinate ids"},
		"subgid by uid":       {subgidFile, "989:100000:65536\n", "subordinate ids"},
		"subgid by gid":       {subgidFile, "988:100000:65536\n", "subordinate ids"},
		"subuid by their gid": {subuidFile, "988:100000:65536\n", ""},
	} {
		files := goodAccountFiles()
		if tc.file == passwdFile {
			files[tc.file] = "root:x:0:0:root:/root:/bin/sh\n" + tc.line
		} else {
			files[tc.file] += tc.line
		}
		_, _, err := readBack(files).checkAccount("vettid-c-x")
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: error %v, want one with %q", name, err, tc.want)
		}
	}
	// The ranges of others, and of a name that only begins like it, are not its.
	files := goodAccountFiles()
	files[subuidFile] += "vettid-c-xy:100000:65536\n9890:100000:65536\n"
	files[subgidFile] += "vettid-c-xy:100000:65536\n9880:100000:65536\n"
	if _, _, err := readBack(files).checkAccount("vettid-c-x"); err != nil {
		t.Errorf("ranges of others: %v", err)
	}
}

// The tools that make and remove accounts, and the shell they give, must be
// there and be programs that run.
func TestCheckToolsNeedsEveryTool(t *testing.T) {
	present := func(missing string) RealLinux {
		return RealLinux{stat: func(p string, _ bool) (FileStat, bool, error) {
			if strings.HasSuffix(p, "/"+missing) {
				return FileStat{}, false, nil
			}
			return FileStat{Regular: true, Exec: true}, true, nil
		}}
	}
	if err := present("").CheckTools(); err != nil {
		t.Fatalf("all there: %v", err)
	}
	for _, m := range []string{"useradd", "groupadd", "userdel", "groupdel", "gpasswd", "nologin"} {
		if err := present(m).CheckTools(); err == nil || !strings.Contains(err.Error(), m) {
			t.Errorf("without %s: %v", m, err)
		}
	}
	notExec := RealLinux{stat: func(p string, _ bool) (FileStat, bool, error) {
		return FileStat{Regular: true, Exec: !strings.HasSuffix(p, "/nologin")}, true, nil
	}}
	if err := notExec.CheckTools(); err == nil {
		t.Error("a shell that does not run was accepted")
	}
	if err := (RealLinux{stat: func(string, bool) (FileStat, bool, error) { return FileStat{}, false, errors.New("injected") }}).CheckTools(); err == nil {
		t.Error("a look that failed was accepted")
	}
}

// A member that could not be taken out of the group is named as it is
// written in the text: with its control characters escaped.
func TestAddToGroupNamesALeftMemberEscaped(t *testing.T) {
	sys := RealLinux{
		exec: func(string, string, ...string) (string, int, error) { return "", 1, nil },
		stat: func(string, bool) (FileStat, bool, error) { return FileStat{Regular: true, Exec: true}, true, nil },
		readFile: func(p string) ([]byte, error) {
			return []byte("g:x:5:al\x1bice\n"), nil
		},
	}
	err := sys.AddToGroup("al\x1bice", "g")
	var le *LeftError
	if !errors.As(err, &le) || !slices.Equal(le.Left, []string{`al\x1bice in g`}) {
		t.Errorf("left: %v", err)
	}
}
