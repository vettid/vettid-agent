//go:build linux

package main

// Root tests of what the run helper does about the resolver's files and the
// view of the userdb folder in its real unit (AGENT-LINUX-RUNTIME §6, §11.4):
// a file resolved replaces is picked up by a new helper that serves the same
// request, a run can't reach the view, a name resolves through the kept
// socket, and the units of several pairings don't touch each other's view.
// Run as root with VETTID_TEST_LINUX_ROOT=1.

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/runhelper"
)

// resolverFilesFor makes sure the two resolver files are there for the test:
// the machine's own (resolved running) or, with none, files of the test's own
// owned as the helper's check requires, which cleanup removes. It returns
// their paths.
func resolverFilesFor(t *testing.T) []string {
	t.Helper()
	ensureResolveDir(t)
	var uid, gid int
	if u, err := user.Lookup("systemd-resolve"); err == nil {
		uid, _ = strconv.Atoi(u.Uid)
		gid, _ = strconv.Atoi(u.Gid)
	}
	for _, p := range runhelper.ResolverFiles {
		if _, err := os.Lstat(p); err == nil {
			continue
		}
		if err := os.WriteFile(p, []byte("nameserver 127.0.0.53\nsearch .\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.Chown(p, uid, gid)
		_ = exec.Command("restorecon", p).Run()
		p := p
		t.Cleanup(func() { _ = os.Remove(p) })
	}
	return runhelper.ResolverFiles
}

// replaceFile replaces p the way resolved does, by a rename of a new file
// with the same owner and mode, and returns what was there.
func replaceFile(t *testing.T, p, content string) (old string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	tmp := p + ".vt-new"
	if err := os.WriteFile(tmp, []byte(content), os.FileMode(st.Mode&0o777)); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(tmp, int(st.Uid), int(st.Gid))
	_ = os.Chmod(tmp, os.FileMode(st.Mode&0o777))
	_ = exec.Command("restorecon", tmp).Run()
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	return string(b)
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

// A file resolved replaces while the helper lives is not what a run gets: the
// run request that finds it is answered by a new helper (the old one ends
// itself before the request is looked at), and the run reads the new file. The
// member sees an ordinary run; the old helper's connection is replaced by the
// connector, which sends the request again.
func TestRootRunHelperResolverFileReplacedIsServedByANewHelper(t *testing.T) {
	files := resolverFilesFor(t)
	for _, p := range files {
		t.Run(filepath.Base(p), func(t *testing.T) {
			h := setupHelper(t)
			gate := gateIn(t)
			done := make(chan []outcome, 1)
			go func() {
				done <- h.connector("gate", "VT_FIRST=readfile", "VT_SECOND=readfile", "VT_PATH="+p, "VT_GATE="+gate)
			}()
			waitFor(t, "the first run to have ended", 60*time.Second, func() bool { _, err := os.Lstat(gate + ".ready"); return err == nil })
			firstPID := h.mainPID()
			marker := "# vt-replaced-" + randHex(t, 3)
			old := replaceFile(t, p, "nameserver 127.0.0.53\n"+marker+"\n")
			t.Cleanup(func() { replaceFile(t, p, old) })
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
			if strings.Contains(res[0].prog()["content"], marker) || !strings.Contains(res[1].prog()["content"], marker) {
				t.Errorf("the first run read %q, the second %q (want the new file)", res[0].prog()["content"], res[1].prog()["content"])
			}
			if j := h.journal(); !strings.Contains(j, "was replaced since the unit started") || firstPID == 0 {
				t.Errorf("the helper's journal does not say it exited for the replaced file (first pid %d):\n%s", firstPID, j)
			}
		})
	}
}

// A run that is going keeps its servers, and the check is not made while it
// goes: a second run in the other slot is served by the same helper with the
// file it has (the old one: the stated limit), and the helper ends itself only
// at a start with no run going.
func TestRootRunHelperResolverNotCheckedWhileARunIsGoing(t *testing.T) {
	files := resolverFilesFor(t)
	h := setupHelper(t)
	gate := gateIn(t)
	done := make(chan []outcome, 1)
	go func() { done <- h.connector("two", "VT_SECOND=readfile", "VT_PATH="+files[0], "VT_GATE="+gate) }()
	waitFor(t, "a run going", 60*time.Second, func() bool { return h.mainPID() != 0 && h.runProcs() > 0 })
	pid := h.mainPID()
	marker := "# vt-while-running-" + randHex(t, 3)
	old := replaceFile(t, files[0], "nameserver 127.0.0.53\n"+marker+"\n")
	t.Cleanup(func() { replaceFile(t, files[0], old) })
	if err := os.WriteFile(gate, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	res := <-done
	if len(res) != 2 || res[0].Err != "" || res[1].Err != "" || !res[0].Started || !res[1].Started {
		t.Fatalf("%+v", res)
	}
	if strings.Contains(res[1].prog()["content"], marker) {
		t.Errorf("the second run, while another went, read the new file: %q", res[1].prog()["content"])
	}
	if strings.Contains(h.journal(), "was replaced since the unit started") || pid == 0 {
		t.Errorf("the helper checked the file while a run was going:\n%s", h.journal())
	}
}

// With no resolver file on the machine the helper exits once, for the marker,
// and then goes ahead: two connectors in a row both get their runs, and the
// helper's journal says it exited once. (Only where resolved has made none.)
func TestRootRunHelperResolverMissingRestartsOnceOnly(t *testing.T) {
	if _, err := os.Lstat(runhelper.ResolverFiles[0]); err == nil {
		t.Skip("this computer has resolver files")
	}
	if _, err := os.Lstat(runhelper.ResolverFiles[1]); err == nil {
		t.Skip("this computer has resolver files")
	}
	h := setupHelper(t)
	t.Cleanup(func() { _ = os.Remove(filepath.Join("/run/vettid-checker", h.name, "resolver-restarted")) })
	for i := 0; i < 3; i++ {
		res := h.connector("steps", "VT_STEPS=whoami")
		if len(res) != 1 || res[0].Err != "" || !res[0].Started {
			t.Fatalf("run %d: %+v", i, res)
		}
	}
	if n := strings.Count(h.journal(), "is not there: the helper exits once"); n != 1 {
		t.Errorf("the helper exited for the missing file %d times, want once:\n%s", n, h.journal())
	}
}

// A real, started run of the member (through the production unit) can't reach
// the helper's private view of the userdb folder: not by its path, not through
// the helper's /proc entries (its root, its descriptors, its namespace).
func TestRootRunHelperRunCannotReachTheView(t *testing.T) {
	h := setupHelper(t)
	res := h.connector("one", "VT_FIRST=viewprobe", "VT_VIEW="+runhelper.ViewDir(h.name), "VT_NAME="+h.name)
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

// A name is resolved in a run through the kept socket of the resolver, which
// the unit binds back; the run reads the reply.
func TestRootRunHelperRunResolvesThroughTheKeptSocket(t *testing.T) {
	const sock = runhelper.ResolveDir + "/io.systemd.Resolve"
	if st, err := os.Lstat(sock); err != nil || st.Mode()&os.ModeSocket == 0 {
		t.Skip("systemd-resolved is not running here")
	}
	h := setupHelperWith(t, func(lines []string) []string {
		var out []string
		for _, l := range lines {
			if strings.HasPrefix(l, "BindReadOnlyPaths=-") && strings.Contains(l, "/journal/dev-log") && !strings.Contains(l, sock) {
				l += " -" + sock
			}
			out = append(out, l)
		}
		return out
	})
	res := h.connector("steps", "VT_STEPS=varlinkresolve")
	if len(res) != 1 || res[0].Err != "" || !res[0].Started {
		t.Fatalf("%+v", res)
	}
	p := res[0].prog()
	if !strings.Contains(p["reply"], "addresses") || strings.HasPrefix(p["resolve_err"], "dial") {
		t.Errorf("the run's resolve through %s: %v", sock, p)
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
