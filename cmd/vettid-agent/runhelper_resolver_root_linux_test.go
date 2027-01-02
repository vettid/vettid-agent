//go:build linux

package main

// Root tests of what the run helper does about the resolver's files and the
// view of the userdb folder in its real unit (AGENT-LINUX-RUNTIME §6, §11.4):
// the helper copies the two resolver files from its view of resolved's folder
// into the folder runs see, before each run start, so a run has the files as
// they are now with no restart; a run can't reach the view or write the
// copies, a name resolves through the kept socket that sits beside the
// copies, and the units of several pairings don't touch each other's view.
// These tests use a resolver folder of their own, made for the test and bound
// into the view in place of the machine's (ownResolverDir), and never change
// the machine's, with one exception: TestRootRunHelperRunResolvesThroughTheKeptSocket
// restarts the machine's systemd-resolved (and says so). Run as root with
// VETTID_TEST_LINUX_ROOT=1.

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/runhelper"
)

// ownResolverDir is a resolver folder of the test's own, owned as resolved's
// files are (the systemd-resolve account if there is one, root if not), with
// the two files in it, and the change that binds it into the helper's view in
// place of /run/systemd/resolve. The machine's folder is never touched.
func ownResolverDir(t *testing.T, stub, res string) (dir string, change func([]string) []string) {
	t.Helper()
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	dir = "/run/vettid-test-resolve-" + randHex(t, 4)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	_ = exec.Command("restorecon", dir).Run()
	if stub != "" {
		writeResolverFile(t, dir, "stub-resolv.conf", stub, 0o644)
	}
	if res != "" {
		writeResolverFile(t, dir, "resolv.conf", res, 0o644)
	}
	return dir, func(lines []string) []string {
		out := slices.Clone(lines)
		n := 0
		for i, l := range out {
			if strings.HasPrefix(l, "BindReadOnlyPaths=-"+runhelper.ResolveDir+":") {
				out[i] = "BindReadOnlyPaths=-" + dir + ":" + strings.SplitN(l, ":", 2)[1]
				n++
			}
		}
		if n != 1 {
			t.Fatalf("the unit has %d binds of the resolver's folder into the view", n)
		}
		return out
	}
}

// writeResolverFile writes name in dir the way resolved does (a new file,
// renamed over the old), owned by its account (root if none). A content of
// "link:<target>" makes a link.
func writeResolverFile(t *testing.T, dir, name, content string, mode os.FileMode) {
	t.Helper()
	uid, gid := 0, 0
	if u, err := user.Lookup("systemd-resolve"); err == nil {
		uid, _ = strconv.Atoi(u.Uid)
		gid, _ = strconv.Atoi(u.Gid)
	}
	tmp := filepath.Join(dir, ".new-"+name)
	os.Remove(tmp)
	if target, ok := strings.CutPrefix(content, "link:"); ok {
		if err := os.Symlink(target, tmp); err != nil {
			t.Fatal(err)
		}
		_ = os.Lchown(tmp, uid, gid)
	} else {
		if err := os.WriteFile(tmp, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chown(tmp, uid, gid)
		_ = os.Chmod(tmp, mode)
		_ = exec.Command("restorecon", tmp).Run()
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

func gateIn(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "vtgate")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(d, 0o777) // the connector, not root, makes the .ready file
	t.Cleanup(func() { os.RemoveAll(d) })
	return filepath.Join(d, "gate")
}

// What the helper puts in the runs' folder is read by a new run as it is when
// the run starts: no restart, whatever the files do. The same helper (the
// same connection) serves two runs, the files are replaced between them, and
// the second reads the new content; so does a run that was going, which reads
// the file again after the second one started. The first run saw the old one.
// Both files, and stub-resolv.conf as the link resolved makes when its stub
// listener is off.
func TestRootRunHelperResolverCopiesFollowTheFilesWithNoRestart(t *testing.T) {
	for _, form := range []string{"files", "link"} {
		t.Run(form, func(t *testing.T) {
			stub := "nameserver 127.0.0.53\noptions edns0\n"
			if form == "link" {
				stub = "link:resolv.conf"
			}
			dir, change := ownResolverDir(t, stub, "nameserver 127.0.0.53\n# old\n")
			h := setupHelperWith(t, change)
			gate := gateIn(t)
			done := make(chan []outcome, 1)
			go func() {
				done <- h.connector("two", "VT_FIRST=readloop", "VT_SECOND=readfile", "VT_PATH="+runhelper.ResolveDir+"/resolv.conf", "VT_GATE="+gate)
			}()
			waitFor(t, "a run going", 60*time.Second, func() bool { return h.mainPID() != 0 && h.runProcs() > 0 })
			pid := h.mainPID()
			writeResolverFile(t, dir, "resolv.conf", "nameserver 127.0.0.53\n# new\n", 0o644)
			if err := os.WriteFile(gate, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			var res []outcome
			select {
			case res = <-done:
			case <-time.After(120 * time.Second):
				t.Fatal("the connector did not finish")
			}
			if len(res) != 2 || res[0].Err != "" || res[1].Err != "" || !res[0].Started || !res[1].Started {
				t.Fatalf("%+v", res)
			}
			if got := res[1].prog()["content"]; got != "nameserver 127.0.0.53|# new" {
				t.Errorf("the second run read %q", got)
			}
			if p := res[0].prog(); p["first"] != "nameserver 127.0.0.53|# old" || p["last"] != "nameserver 127.0.0.53|# new" {
				t.Errorf("the run that was going read %q, then %q (want the old, then the new one)", p["first"], p["last"])
			}
			if h.mainPID() != pid && h.mainPID() != 0 {
				t.Errorf("the helper was replaced (%d, now %d)", pid, h.mainPID())
			}
			if n := strings.Count(h.journal(), "pairing "+h.name+": started"); n != 1 {
				t.Errorf("%d helper starts, want 1:\n%s", n, h.journal())
			}
		})
	}
}

// The copy folder is 0700 as systemd makes it until the helper makes it 0755,
// before it serves: no run can exist before that. From inside the real unit,
// as the run's account: the folder (shown as the resolver's) can be read and
// not written, not by path and not through the helper's /proc entries; the
// helper's view of resolved's folder, and the copy folder by its own path, are
// not reachable either way for anything but root. And the unit text makes the
// folder 0700 (RuntimeDirectoryMode=0700), which the helper's Prepare changes.
func TestRootRunHelperCopyFolderModeAndWhatRunsCanDoWithIt(t *testing.T) {
	_, change := ownResolverDir(t, "nameserver 127.0.0.53\n", "nameserver 127.0.0.53\n# old\n")
	h := setupHelperWith(t, change)
	text, err := os.ReadFile("/etc/systemd/system/" + h.hService)
	if err != nil || !strings.Contains(string(text), "\nRuntimeDirectoryMode=0700\n") {
		t.Fatalf("the unit does not make its runtime folders 0700: %v", err)
	}
	res := h.connector("one", "VT_FIRST=viewprobe", "VT_VIEW="+runhelper.ViewDir(h.name), "VT_NAME="+h.name, "VT_COPY="+runhelper.CopyDir(h.name))
	if len(res) != 1 || res[0].Err != "" || !res[0].Started {
		t.Fatalf("%+v", res)
	}
	p := res[0].prog()
	if p["leaks"] != "" {
		t.Errorf("the run reached or wrote: %s", p["leaks"])
	}
	if p["copies"] != "resolv.conf,stub-resolv.conf" {
		t.Errorf("the run lists %q in the resolver's folder", p["copies"])
	}
	// The helper made the folder 0755, root's.
	st, err := os.Lstat(runhelper.CopyDir(h.name))
	if err != nil && h.helperActive() {
		t.Fatal(err)
	}
	if err == nil {
		if st.Mode().Perm() != 0o755 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			t.Errorf("the copy folder is %v of uid %d", st.Mode().Perm(), st.Sys().(*syscall.Stat_t).Uid)
		}
	}
}

// A file that is not safe is not copied, its old copy is taken away, and the
// run goes on; the helper's journal says so (the production wiring: the real
// unit, the real helper, the view's folder as the unit binds it).
func TestRootRunHelperResolverUnsafeFileIsLeftOutAndLogged(t *testing.T) {
	dir, change := ownResolverDir(t, "nameserver 127.0.0.53\n", "nameserver 127.0.0.53\n# old\n")
	h := setupHelperWith(t, change)
	gate := gateIn(t)
	done := make(chan []outcome, 1)
	go func() {
		done <- h.connector("gate", "VT_FIRST=readfile", "VT_SECOND=readfile", "VT_PATH="+runhelper.ResolveDir+"/resolv.conf", "VT_GATE="+gate)
	}()
	waitFor(t, "the first run to have ended", 60*time.Second, func() bool { _, err := os.Lstat(gate + ".ready"); return err == nil })
	writeResolverFile(t, dir, "resolv.conf", "nameserver 127.0.0.53\n# bad\n", 0o666) // group and others can write it
	if err := os.WriteFile(gate, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	res := <-done
	if len(res) != 2 || res[0].Err != "" || res[1].Err != "" || !res[1].Started {
		t.Fatalf("%+v", res)
	}
	if res[0].prog()["content"] != "nameserver 127.0.0.53|# old" {
		t.Errorf("the first run read %q", res[0].prog()["content"])
	}
	if got := res[1].prog(); got["content"] != "" || got["read_err"] == "" {
		t.Errorf("the second run read %q (%q): the unsafe file was given to it", got["content"], got["read_err"])
	}
	if j := h.journal(); !strings.Contains(j, "a resolver file is not copied for runs") || !strings.Contains(j, "resolv.conf") {
		t.Errorf("the helper's journal does not say it:\n%s", j)
	}
}

// With no resolver folder on the machine the unit still starts, the runs go
// on, and the runs' folder is empty (AlmaLinux has no resolved).
func TestRootRunHelperNoResolverFolderRunsGoOn(t *testing.T) {
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	// With no folder to copy, the helper's own programs (sudo looks up this
	// computer's name) have no resolver files to read. Where /etc/resolv.conf
	// leads into resolved's folder the name must then come from /etc/hosts.
	// Whatever the machine has (a runner that does not name itself, a
	// nsswitch with resolve before files), the test's unit always gets its
	// own hosts file naming the computer and its own nsswitch.conf with
	// "hosts: files", bound over the host's. The host's files are never
	// written.
	hosts := hostsWithName(t)
	nsswitch := filesOnlyNsswitch(t)
	h := setupHelperWith(t, func(lines []string) []string {
		out := slices.Clone(lines)
		for i, l := range out {
			if strings.HasPrefix(l, "BindReadOnlyPaths=-"+runhelper.ResolveDir+":") {
				out[i] = "BindReadOnlyPaths=-/run/vettid-test-no-such-folder:" + strings.SplitN(l, ":", 2)[1]
			}
		}
		return append(out, "BindReadOnlyPaths="+hosts+":/etc/hosts", "BindReadOnlyPaths="+nsswitch+":/etc/nsswitch.conf")
	})
	res := h.connector("one", "VT_FIRST=viewprobe", "VT_VIEW="+runhelper.ViewDir(h.name), "VT_NAME="+h.name, "VT_COPY="+runhelper.CopyDir(h.name))
	if len(res) != 1 || res[0].Err != "" || !res[0].Started || res[0].prog()["copies"] != "" {
		t.Logf("the name sudo asks for: %s", hostNameFacts())
		t.Fatalf("%+v", res)
	}
}

// hostNameFacts is what decides whether sudo can resolve this computer's own
// name: the name, the lines of /etc/hosts that name it, nsswitch's hosts line
// and where resolv.conf leads (for a failing run's log).
func hostNameFacts() string {
	name, _ := os.Hostname()
	var lines []string
	if b, err := os.ReadFile("/etc/hosts"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, name) {
				lines = append(lines, strings.TrimSpace(l))
			}
		}
	}
	hostsLine := ""
	if b, err := os.ReadFile("/etc/nsswitch.conf"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "hosts:") {
				hostsLine = l
			}
		}
	}
	link, _ := os.Readlink("/etc/resolv.conf")
	return fmt.Sprintf("name %q; /etc/hosts lines naming it %q; nsswitch %q; resolv.conf -> %q", name, lines, hostsLine, link)
}

// sudo prints "unable to resolve host" on standard error when this computer's
// name does not resolve, and the administrator check treats any output of
// sudo on standard error as "could not check" (AGENT-LINUX-RUNTIME §11.2,
// "Failures": chosen: no line is let through). With the name made
// unresolvable (a hosts file without it bound over /etc/hosts, and no resolver
// folder) the run is refused, and the helper's journal names the code.
func TestRootRunHelperUnresolvableOwnNameIsNotChecked(t *testing.T) {
	if os.Getenv("VETTID_TEST_LINUX_ROOT") != "1" || os.Geteuid() != 0 {
		t.Skip("root tests: run as root with VETTID_TEST_LINUX_ROOT=1")
	}
	name, err := os.Hostname()
	if err != nil || name == "" {
		t.Fatal(err)
	}
	host, err := os.ReadFile("/etc/hosts")
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, l := range strings.Split(string(host), "\n") {
		if !strings.Contains(l, name) {
			kept = append(kept, l)
		}
	}
	hosts := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hosts, []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = exec.Command("chcon", "--reference=/etc/hosts", hosts).Run()
	// "hosts: files" only: a runner whose nsswitch asks DNS (or resolved) would
	// find the name there, and nothing would be refused
	nsswitch := filesOnlyNsswitch(t)
	h := setupHelperWith(t, func(lines []string) []string {
		out := slices.Clone(lines)
		for i, l := range out {
			if strings.HasPrefix(l, "BindReadOnlyPaths=-"+runhelper.ResolveDir+":") {
				out[i] = "BindReadOnlyPaths=-/run/vettid-test-no-such-folder:" + strings.SplitN(l, ":", 2)[1]
			}
		}
		return append(out, "BindReadOnlyPaths="+hosts+":/etc/hosts", "BindReadOnlyPaths="+nsswitch+":/etc/nsswitch.conf")
	})
	res := h.connector("one", "VT_FIRST=viewprobe", "VT_VIEW="+runhelper.ViewDir(h.name), "VT_NAME="+h.name, "VT_COPY="+runhelper.CopyDir(h.name))
	if len(res) != 1 || res[0].Started || res[0].Err != textAdminOwnName {
		t.Fatalf("a computer whose own name does not resolve was not refused with its own text: %+v (%s)", res, hostNameFacts())
	}
	j := h.journal()
	if !strings.Contains(j, "could not be completed") || !strings.Contains(j, "sudo:own_name") {
		t.Errorf("the journal does not name the code:\n%s", j)
	}
}

// A real, started run of the member (through the production unit) can't reach
// the helper's private view of the userdb folder: not by its path, not through
// the helper's /proc entries (its root, its descriptors, its namespace).
func TestRootRunHelperRunCannotReachTheView(t *testing.T) {
	h := setupHelper(t)
	res := h.connector("one", "VT_FIRST=viewprobe", "VT_VIEW="+runhelper.ViewDir(h.name), "VT_NAME="+h.name, "VT_COPY="+runhelper.CopyDir(h.name))
	if len(res) != 1 || res[0].Err != "" || !res[0].Started {
		t.Fatalf("%+v", res)
	}
	p := res[0].prog()
	if n, _ := strconv.Atoi(p["helpers"]); n < 1 {
		t.Errorf("the probe found no helper process: %v", p)
	}
	if p["leaks"] != "" {
		t.Errorf("the run reached: %s", p["leaks"])
	}
}

// keptResolveHelper is a helper whose unit keeps the machine's resolved
// socket (the unit's own line, as install writes it) and whose varlink.json
// lists it as kept, so the kept list reaches the helper's copier in the real
// unit. It skips where resolved is not running.
func keptResolveHelper(t *testing.T) (dir, sock string, h *hEnv) {
	t.Helper()
	sock = runhelper.ResolveDir + "/io.systemd.Resolve"
	if st, err := os.Lstat(sock); err != nil || st.Mode()&os.ModeSocket == 0 {
		t.Skip("systemd-resolved is not running here")
	}
	dir, own := ownResolverDir(t, "nameserver 127.0.0.53\n", "nameserver 127.0.0.53\n# old\n")
	h = setupHelperWith(t, func(lines []string) []string {
		var out []string
		for _, l := range own(lines) {
			if strings.HasPrefix(l, "BindReadOnlyPaths=-") && strings.Contains(l, "/journal/dev-log") && !strings.Contains(l, sock) {
				l += " -" + sock
			}
			out = append(out, l)
		}
		return out
	})
	vf := machineFile(t)
	if !slices.ContainsFunc(vf.Kept, func(k runhelper.VarlinkKept) bool { return k.Path == sock }) {
		t.Skip("the machine's file does not keep the resolver's socket")
	}
	writeVarlink(t, h, vf)
	return dir, sock, h
}

// A kept name that is a link in resolved's folder (the view shows it as it
// is; the unit's bind follows it) refuses the run with kept_socket, and the
// run goes on when the name is a socket again. This also shows the kept list
// of varlink.json reaching the copier in the real unit.
func TestRootRunHelperKeptSocketThatIsALinkRefusesTheRun(t *testing.T) {
	dir, _, h := keptResolveHelper(t)
	one := func() []outcome {
		return h.connector("one", "VT_FIRST=readfile", "VT_PATH=/etc/hostname")
	}
	if res := one(); len(res) != 1 || res[0].Err != "" || !res[0].Started {
		t.Fatalf("before: %+v", res)
	}
	link := dir + "/io.systemd.Resolve"
	if err := os.Symlink(runhelper.ResolveDir+"/io.systemd.Resolve", link); err != nil {
		t.Fatal(err)
	}
	if res := one(); len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, textKeptSocket) {
		t.Errorf("with a link in the view: %+v", res)
	}
	os.Remove(link)
	if res := one(); len(res) != 1 || res[0].Err != "" || !res[0].Started {
		t.Errorf("after: %+v", res)
	}
}

// A name is resolved in a run through the kept socket of the resolver, which
// the unit binds back; the run reads the reply. This test restarts the
// machine's systemd-resolved once, with the copies in place (it needs
// resolved, and changes the host's running service), against the rule of this
// file's header that the tests never touch the machine's resolver: what it
// shows is the mount point and the socket surviving a restart, which only the
// real resolved can.
func TestRootRunHelperRunResolvesThroughTheKeptSocket(t *testing.T) {
	dir, sock, h := keptResolveHelper(t)
	// The socket's mount point is a file systemd makes in the copy folder,
	// and the copies are renamed next to it at each run start.
	gate := gateIn(t)
	done := make(chan []outcome, 1)
	go func() {
		done <- h.connector("gate", "VT_FIRST=varlinkresolve", "VT_SECOND=varlinkresolve", "VT_GATE="+gate)
	}()
	waitFor(t, "the first run to have ended", 60*time.Second, func() bool { _, err := os.Lstat(gate + ".ready"); return err == nil })
	mp, err := os.Lstat(runhelper.CopyDir(h.name) + "/io.systemd.Resolve")
	if err != nil {
		t.Errorf("the socket's mount point is not in the copy folder: %v", err)
	} else if !mp.Mode().IsRegular() {
		t.Logf("the mount point is %v", mp.Mode())
	}
	// The copies are replaced by a new start's copy (the second run's), and
	// resolved is restarted once, with the copies in place.
	writeResolverFile(t, dir, "resolv.conf", "nameserver 127.0.0.53\n# new\n", 0o644)
	if out, err := exec.Command("systemctl", "restart", "systemd-resolved").CombinedOutput(); err != nil {
		t.Fatalf("restart of resolved: %v %s", err, out)
	}
	waitFor(t, "resolved's socket", 30*time.Second, func() bool {
		st, err := os.Lstat(sock)
		return err == nil && st.Mode()&os.ModeSocket != 0
	})
	if err := os.WriteFile(gate, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	res := <-done
	if len(res) != 2 || res[0].Err != "" || res[1].Err != "" || !res[1].Started {
		t.Fatalf("%+v", res)
	}
	for i, r := range res {
		p := r.prog()
		if !strings.Contains(p["reply"], "addresses") || strings.HasPrefix(p["resolve_err"], "dial") {
			t.Errorf("run %d's resolve through %s (after resolved was restarted, for the second): %v", i+1, sock, p)
		}
	}
	if _, err := os.Lstat(runhelper.CopyDir(h.name) + "/io.systemd.Resolve"); err != nil {
		t.Errorf("the mount point is gone after the copies were renamed beside it: %v", err)
	}
}

// Two pairings: one's unit stopped and started again leaves the other's view
// as it was, and both serve runs after it.
func TestRootRunHelperTwoPairingsKeepTheirOwnViews(t *testing.T) {
	a, b := setupHelper(t), setupHelper(t)
	doneA, doneB := holdRun(t, a), holdRun(t, b)
	viewB := runhelper.ViewDir(b.name)
	for _, v := range []string{runhelper.ViewDir(a.name), viewB} {
		if _, err := os.Lstat(v); err != nil {
			t.Fatalf("%s: %v", v, err)
		}
	}
	<-doneA
	<-doneB
	a.stopHelper()
	if _, err := os.Lstat(runhelper.ViewDir(a.name)); err == nil {
		t.Error("a stopped pairing's view stayed")
	}
	if _, err := os.Lstat(viewB); err != nil && b.helperActive() {
		t.Errorf("the other pairing's view went with it: %v", err)
	}
	// The other pairing's view is there while its own run goes, and the
	// stopped one's unit starts again, with a view of its own.
	doneB2 := holdRun(t, b)
	if _, err := os.Lstat(viewB); err != nil {
		t.Errorf("the other pairing's view while its run goes: %v", err)
	}
	<-doneB2
	waitFor(t, "the stopped helper to be down", 30*time.Second, func() bool { return !a.helperActive() })
	for _, h := range []*hEnv{a, b} {
		var res []outcome
		for i := 0; i < 10; i++ {
			if res = h.connector("steps", "VT_STEPS=whoami"); len(res) == 1 && res[0].Err == "" {
				break
			}
			time.Sleep(time.Second)
		}
		if len(res) != 1 || res[0].Err != "" || !res[0].Started {
			t.Errorf("%s after the stop: %+v", h.name, res)
		}
	}
}

// A helper that is killed and started again gets its view made again by the
// unit, and serves a run.
func TestRootRunHelperKilledAndStartedAgainServes(t *testing.T) {
	h := setupHelper(t)
	done := holdRun(t, h)
	pid := h.mainPID()
	if err := exec.Command("systemctl", "kill", "--signal=KILL", h.hService).Run(); err != nil {
		t.Fatal(err)
	}
	<-done
	waitFor(t, "the unit to be down", 30*time.Second, func() bool { return !h.helperActive() })
	h.stopHelper()
	res := h.connector("steps", "VT_STEPS=whoami")
	if len(res) != 1 || res[0].Err != "" || !res[0].Started {
		t.Fatalf("%+v", res)
	}
	if now := h.mainPID(); now == pid {
		t.Errorf("the same helper (%d)", now)
	}
	if _, err := os.Lstat(runhelper.ViewDir(h.name)); err != nil && h.helperActive() {
		t.Errorf("the view of the new helper: %v", err)
	}
}

// hostsWithName is a file of the test's own: the host's /etc/hosts and, if no
// line names this computer, one more line with its name. A line names it
// only if its first field is an address, as the resolver reads it: a line
// that begins with a name is skipped there, so it names nothing (a runner's
// hosts file was seen with such a line). It is always a file of the test's
// own, even when the host's names the computer already. It has the host's
// mode and, where there is SELinux, its label.
func hostsWithName(t *testing.T) string {
	t.Helper()
	name, err := os.Hostname()
	if err != nil || name == "" {
		t.Fatal(err)
	}
	const p = "/etc/hosts"
	host, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	named := false
	for _, l := range strings.Split(string(host), "\n") {
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		if f := strings.Fields(l); len(f) > 1 && hostsAddress(f[0]) && slices.Contains(f[1:], name) {
			named = true
		}
	}
	add := ""
	if !named {
		add = "\n127.0.0.1 " + name + "\n"
	}
	out := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(out, append(slices.Clone(host), []byte(add)...), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = exec.Command("chcon", "--reference="+p, out).Run()
	return out
}

// filesOnlyNsswitch is a nsswitch.conf of the test's own: the host's with its
// hosts line replaced by "hosts: files", so the name is read from the hosts
// file alone, whatever order the machine has.
func filesOnlyNsswitch(t *testing.T) string {
	t.Helper()
	const p = "/etc/nsswitch.conf"
	b, _ := os.ReadFile(p)
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "hosts:") {
			lines = append(lines, l)
		}
	}
	lines = append(lines, "hosts: files", "")
	out := filepath.Join(t.TempDir(), "nsswitch.conf")
	if err := os.WriteFile(out, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = exec.Command("chcon", "--reference="+p, out).Run()
	return out
}

// hostsAddress reports whether the first field of a hosts line is an address
// the resolver takes: IPv4 or IPv6, with an IPv6 zone allowed.
func hostsAddress(field string) bool {
	_, err := netip.ParseAddr(field)
	return err == nil
}
