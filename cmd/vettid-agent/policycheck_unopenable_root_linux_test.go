//go:build linux && runtest

package main

// A requests folder that the walk refuses, and an entry that root can't
// remove from a pairing's own req/, in the real units (AGENT-LINUX-CHECKER
// §3.1, §3.3, §3.5, §3.6): the path unit starts the pass again the moment it
// ends for as long as the folder is not empty, whatever the walk says, so the
// pass must wait; the status names the level and a fix, and the fix, run as
// the status names it, lets the pass recover. The services are the real
// ones' text with the test binary as the program and a wait of 12 seconds (the
// product's is a minute). Run as root with VETTID_TEST_LINUX_ROOT=1.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/install"
)

// stuckUnits is a service and the path unit that starts it, as the product's
// text with the test binary as the program.
type stuckUnits struct {
	e         *svcEnv
	svc, path string
	begin     time.Time
}

// newStuckUnits writes the units from the product's service text (program:
// the test binary with args) and path text, under test names.
func newStuckUnits(t *testing.T, e *svcEnv, suffix, serviceText, pathText, args string) *stuckUnits {
	t.Helper()
	u := &stuckUnits{e: e, svc: "vettid-" + suffix + "-test.service", path: "vettid-" + suffix + "-test.path"}
	var lines []string
	for _, l := range strings.Split(serviceText, "\n") {
		if strings.HasPrefix(l, "ExecStart=") {
			lines = append(lines, "ExecStart="+e.bin+" "+args, "Environment=VETTID_TEST_STUCK_WAIT=12s")
			continue
		}
		lines = append(lines, l)
	}
	if !strings.Contains(pathText, "\nUnit=") {
		pathText = strings.Replace(pathText, "\nTriggerLimitIntervalSec", "\nUnit="+u.svc+"\nTriggerLimitIntervalSec", 1)
	} else {
		pathText = regexp.MustCompile(`(?m)^Unit=.*$`).ReplaceAllString(pathText, "Unit="+u.svc)
	}
	if !strings.Contains(pathText, "Unit="+u.svc) {
		t.Fatal("the path unit does not start the service")
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile("/etc/systemd/system/"+name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(u.svc, strings.Join(lines, "\n"))
	write(u.path, pathText)
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "stop", u.path, u.svc).Run()
		_ = exec.Command("systemctl", "reset-failed", u.path, u.svc).Run()
		os.Remove("/etc/systemd/system/" + u.svc)
		os.Remove("/etc/systemd/system/" + u.path)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	})
	e.cmd("systemctl", "daemon-reload")
	return u
}

// start starts the path unit; the journal's --since takes whole seconds, so
// it is a second after the last test's units were stopped, and their start
// lines are not counted.
func (u *stuckUnits) start() {
	time.Sleep(time.Second)
	u.begin = time.Now()
	u.e.cmd("systemctl", "start", u.path)
}

func (u *stuckUnits) journal() string {
	return u.e.cmdOut("journalctl", "-u", u.svc, "--since", "@"+strconv.FormatInt(u.begin.Unix(), 10), "--no-pager", "-o", "cat")
}

func (u *stuckUnits) starts() int { return strings.Count(u.journal(), "Starting "+u.svc) }

func (u *stuckUnits) show(unit, prop string) string {
	return strings.TrimSpace(strings.TrimPrefix(u.e.cmdOut("systemctl", "show", unit, "-p", prop), prop+"="))
}

// policyFolders makes the policy check's folders (not req/) and the tmpfiles
// file the status names, and removes them in cleanup. It skips where the real
// policy check is installed.
func policyFolders(t *testing.T, e *svcEnv) {
	t.Helper()
	tf := install.TmpfilesDir + "/" + install.PolicyCheckTmpfiles
	for _, d := range []string{install.PolicyCheckDir, install.PolicyCheckStateDir, tf} {
		if _, err := os.Lstat(d); err == nil {
			t.Skipf("%s is there already: the machine has the real policy check installed", d)
		}
	}
	if err := os.WriteFile(filepath.Join(e.cfgDir, "lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.RemoveAll(install.PolicyCheckDir)
		os.RemoveAll(install.PolicyCheckStateDir)
		os.RemoveAll(install.PolicyCheckDir + "-target")
		os.Remove(tf)
	})
	if err := os.MkdirAll(install.TmpfilesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tf, []byte(install.PolicyCheckTmpfilesText()), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{install.PolicyCheckDir, install.PolicyCheckDir + "/tmp", install.PolicyCheckDir + "/quarantine", install.PolicyCheckStateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

var backticks = regexp.MustCompile("`([^`]*)`")

// fixCommands are the commands the status text names as a fix that is to be
// run (`rm` and `systemd-tmpfiles`), in order, as they are written.
func fixCommands(text string) []string {
	var out []string
	for _, m := range backticks.FindAllStringSubmatch(text, -1) {
		if strings.HasPrefix(m[1], "rm '") || strings.HasPrefix(m[1], "systemd-tmpfiles --create ") {
			out = append(out, m[1])
		}
	}
	return out
}

// partCodes reads the policy part's not-checked codes of the test pairing.
func partCodes(e *svcEnv) ([]string, bool) {
	b, err := os.ReadFile(filepath.Join(e.cfgDir, checker.AdminName))
	if err != nil {
		return nil, false
	}
	f, err := checker.ParseAdmin(b)
	if err != nil {
		return nil, false
	}
	return f.Policy.NotChecked, true
}

// runRefusedFolderTest is the body of the two tests of the policy check's
// refused folder: break makes the walk refuse it with a request in it, cause
// is what the status must say, and the commands the status names are run.
func runRefusedFolderTest(t *testing.T, breakIt func(t *testing.T), cause string, wantCmds int) {
	e := setupSvc(t)
	policyFolders(t, e)
	id := "0123456789abcdef0123456789abcdef"
	breakIt(t)
	u := newStuckUnits(t, e, "policycheck-refused", install.PolicyCheckServiceText(), install.PolicyCheckReqPathText(), "policycheck")
	u.start()
	// 10 seconds refused: a pass lasts a few seconds and then waits 12, so one
	// start; without the wait there would be one every few seconds
	time.Sleep(10 * time.Second)
	if n := u.starts(); n != 1 {
		t.Errorf("%d starts in 10 seconds with the folder refused, want 1\n%s", n, u.journal())
	}
	waitFor(t, "a second start, after the wait", 30*time.Second, func() bool { return u.starts() >= 2 })
	if got := u.show(u.path, "ActiveState"); got != "active" {
		t.Errorf("the path unit is %s (%s)", got, u.show(u.path, "Result"))
	}
	codes, ok := partCodes(e)
	if !ok || !slices.Contains(codes, checker.CodeReqUnopenable) {
		t.Fatalf("the part's codes %v (read %v)\n%s", codes, ok, u.journal())
	}
	var out strings.Builder
	if c := statusPolicyReq(e.name, &out); c != 1 || !strings.Contains(out.String(), cause) {
		t.Fatalf("status: %d %q, want %q", c, out.String(), cause)
	}
	cmds := fixCommands(out.String())
	if len(cmds) != wantCmds {
		t.Fatalf("the fix: %q from %q", cmds, out.String())
	}
	// the second pass is waiting: the fix, as the status names it, is run now
	waitFor(t, "the second pass to find the folder refused", 20*time.Second, func() bool {
		return strings.Count(u.journal(), "is refused") >= 2
	})
	before := u.starts()
	for _, c := range cmds {
		e.cmd("sh", "-c", c)
	}
	waitFor(t, "a new pass, started by itself", 20*time.Second, func() bool { return u.starts() > before })
	waitFor(t, "admin.json without req_unopenable", 30*time.Second, func() bool {
		codes, ok := partCodes(e)
		return ok && !slices.Contains(codes, checker.CodeReqUnopenable)
	})
	out.Reset()
	if c := statusPolicyReq(e.name, &out); c != 0 || out.Len() != 0 {
		t.Errorf("status after the new pass: %d %q", c, out.String())
	}
	// the request that was in the folder was served (a link's target keeps
	// its own), and the service ends and is not started again
	waitFor(t, "the pass to end", 30*time.Second, func() bool { return u.show(u.svc, "ActiveState") == "inactive" })
	after := u.starts()
	time.Sleep(5 * time.Second)
	if u.starts() != after {
		t.Errorf("the service started again: %d, then %d", after, u.starts())
	}
	if got := u.show(u.path, "ActiveState"); got != "active" {
		t.Errorf("the path unit is %s (%s)", got, u.show(u.path, "Result"))
	}
	if _, err := os.Lstat(filepath.Join(install.PolicyCheckDir, "req", id)); err == nil {
		t.Errorf("the request in the folder was not served")
	}
	next := "fedcba9876543210fedcba9876543210"
	if err := os.WriteFile(filepath.Join(install.PolicyCheckDir, "req", next), checker.RequestBody(next), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the next request to be served", 15*time.Second, func() bool {
		_, err := os.Lstat(filepath.Join(install.PolicyCheckDir, "req", next))
		return err != nil
	})
}

// req/ is a link to a folder that holds a request: the path unit looks
// through it and starts the pass, which the walk refuses. The status names
// the link, `rm` of the link alone (the target's folder is never touched) and
// then systemd-tmpfiles.
func TestRootServicePolicyCheckLinkedRequestFolderDoesNotLoop(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"
	target := install.PolicyCheckDir + "-target"
	runRefusedFolderTest(t, func(t *testing.T) {
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, id), checker.RequestBody(id), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, install.PolicyCheckDir+"/req"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			// the target is left as it was: its request still there
			if _, err := os.Lstat(filepath.Join(target, id)); err != nil {
				t.Errorf("the link's target lost its request: %v", err)
			}
		})
	}, "is refused at "+install.PolicyCheckDir+"/req: it is a link", 2)
}

// req/ belongs to another account and holds a request: the status names
// systemd-tmpfiles alone, which repairs the owner.
func TestRootServicePolicyCheckWrongOwnerRequestFolderDoesNotLoop(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"
	runRefusedFolderTest(t, func(t *testing.T) {
		req := install.PolicyCheckDir + "/req"
		if err := os.Mkdir(req, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(req, id), checker.RequestBody(id), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(req, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}, "is refused at "+install.PolicyCheckDir+"/req: it belongs to another account", 1)
}

// A valid request in a pairing's own req/ that root can neither remove nor
// move (the immutable attribute): the pass quarantines what it can, names the
// entry in the result it gives, and waits before it ends, so that the path
// unit does not start it again at once; once the entry is gone it writes a
// request, and the next pass ends with req/ empty.
func TestRootServiceCheckerImmutableRequestDoesNotLoop(t *testing.T) {
	e := setupSvc(t)
	dir := checker.Dir(e.name)
	for _, d := range []string{"/run/vettid-checker", dir} {
		if _, err := os.Lstat(d); err == nil && d == dir {
			t.Skipf("%s is there already", d)
		}
	}
	_, baseErr := os.Lstat(checker.BaseDir)
	t.Cleanup(func() {
		os.RemoveAll(dir)
		if baseErr != nil {
			_ = os.Remove(checker.BaseDir)
		}
	})
	for _, d := range []string{"", "/tmp", "/req", "/res", "/state", "/state/quarantine"} {
		if err := os.MkdirAll(dir+d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	id := "0123456789abcdef0123456789abcdef"
	entry := dir + "/req/" + id
	t.Cleanup(func() { _ = exec.Command("chattr", "-i", "-a", entry).Run() })
	u := newStuckUnits(t, e, "checker-stuck", install.CheckerServiceText(e.name), install.CheckerPathText(e.name), "checker --name "+e.name)
	if err := os.WriteFile(entry, checker.RequestBody(id), 0o600); err != nil {
		t.Fatal(err)
	}
	e.cmd("chattr", "+i", entry)
	u.start()
	time.Sleep(10 * time.Second)
	if n := u.starts(); n != 1 {
		t.Errorf("%d starts in 10 seconds with the entry stuck, want 1\n%s", n, u.journal())
	}
	waitFor(t, "a second start, after the wait", 40*time.Second, func() bool { return u.starts() >= 2 })
	if got := u.show(u.path, "ActiveState"); got != "active" {
		t.Errorf("the path unit is %s (%s)", got, u.show(u.path, "Result"))
	}
	if _, err := os.Lstat(entry); err != nil {
		t.Errorf("the entry is gone: %v", err)
	}
	if !strings.Contains(u.journal(), "req_stuck:"+id) {
		t.Errorf("the pass does not name the entry:\n%s", u.journal())
	}
	// the result the pass gave carries the code (the pairing's member is not
	// known to it, so the result is the no-member one, plus the code)
	res, _ := filepath.Glob(dir + "/res/*")
	if len(res) != 0 {
		b, _ := os.ReadFile(res[0])
		r, err := checker.ParseResult(b)
		if err != nil || !slices.Contains(r.NotChecked, checker.CodeReqStuck+":"+id) || r.Result != checker.ResultNotChecked {
			t.Errorf("the result %q: %+v %v", b, r, err)
		}
	}
	// root takes the entry away once the second pass has found it stuck: that
	// pass sees it gone and writes a request, and the path unit starts the
	// next pass by itself
	waitFor(t, "the second pass to find the entry stuck", 30*time.Second, func() bool {
		return strings.Count(u.journal(), "can be neither removed") >= 2
	})
	before := u.starts()
	e.cmd("chattr", "-i", entry)
	if err := os.Remove(entry); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a new pass, started by itself", 20*time.Second, func() bool { return u.starts() > before })
	waitFor(t, "the pass to end", 30*time.Second, func() bool { return u.show(u.svc, "ActiveState") == "inactive" })
	after := u.starts()
	time.Sleep(5 * time.Second)
	if u.starts() != after {
		t.Errorf("the service started again with req/ empty: %d, then %d", after, u.starts())
	}
	if n, _ := filepath.Glob(dir + "/req/*"); len(n) != 0 {
		t.Errorf("req/ is not empty: %v", n)
	}
	if got := u.show(u.path, "ActiveState"); got != "active" {
		t.Errorf("the path unit is %s (%s)", got, u.show(u.path, "Result"))
	}
}
