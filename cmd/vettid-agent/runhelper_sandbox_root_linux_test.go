//go:build linux

package main

// The helper's unit with the tmpfs over /run/systemd (AGENT-LINUX-RUNTIME §6,
// §11.4 "Group sources"), as root on a real systemd: what the helper sees of
// the folder, the view of the userdb sockets that only the helper can read, and
// the refusal of a helper whose view is not whole. Run as root with
// VETTID_TEST_LINUX_ROOT=1 (see runhelper_root_linux_test.go).

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/vettid/vettid-agent/internal/runhelper"
)

// held starts a run that keeps the helper up and gives the helper's pid; the
// run's end is waited for in cleanup.
func heldHelper(t *testing.T, h *hEnv) int {
	t.Helper()
	done := holdRun(t, h)
	t.Cleanup(func() { <-done })
	return h.mainPID()
}

func namesIn(t *testing.T, dir string) []string {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range des {
		out = append(out, d.Name())
	}
	slices.Sort(out)
	return out
}

// /run/systemd in the helper holds the empty tmpfs, with only what the unit
// binds back: nothing of systemd's private socket, its Manager's socket or
// the userdb sockets, which the runs would otherwise reach.
func TestRootRunHelperSystemdFolderIsTheTmpfs(t *testing.T) {
	h := setupHelper(t)
	pid := heldHelper(t, h)
	root := "/proc/" + strconv.Itoa(pid) + "/root"
	for _, n := range namesIn(t, root+"/run/systemd") {
		// incoming is the empty mount point that systemd 257 makes in a
		// unit's namespace for the propagation of mounts into it.
		if !slices.Contains([]string{"inaccessible", "incoming", "journal", "resolve"}, n) {
			t.Errorf("/run/systemd/%s is in the helper's view", n)
		}
	}
	for _, n := range []string{"private", "io.systemd.Manager", "userdb"} {
		if _, err := os.Lstat(root + "/run/systemd/" + n); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("/run/systemd/%s: %v", n, err)
		}
	}
	// Of the journal only its three plain sockets are bound, not its Varlink
	// socket or its folders, and of the resolver only what install keeps and
	// the two files, not the folder: its other sockets are not there.
	if got := namesIn(t, root+"/run/systemd/journal"); !slices.Equal(got, []string{"dev-log", "socket", "stdout"}) {
		t.Errorf("/run/systemd/journal in the helper's view holds %v", got)
	}
	// What a run needs is there, read only: a socket of the journal, and
	// the nodes the hidden-path check compares with.
	for _, p := range []string{"/run/systemd/journal/dev-log", "/run/systemd/journal/socket", "/run/systemd/inaccessible/sock", "/run/systemd/inaccessible/dir"} {
		if _, err := os.Lstat("/" + strings.TrimPrefix(p, "/")); err != nil {
			continue // not on this machine
		}
		if _, err := os.Lstat(root + p); err != nil {
			t.Errorf("%s is not shown: %v", p, err)
		}
	}
	// The resolver's folder is the helper's copy folder, shown read only: root's
	// and 0755 (the helper made it readable when it started), holding only the
	// two resolver files, which the helper copied before the run it holds
	// started, with the contents of the machine's own, or nothing where there is
	// no resolved. The machine's folder is read here, never changed.
	fi, err := os.Lstat(root + runhelper.ResolveDir)
	if err != nil {
		t.Fatalf("the resolver's folder in the helper's view: %v", err)
	}
	if fi.Mode().Perm() != 0o755 || fi.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Errorf("the copy folder is %v of uid %d", fi.Mode().Perm(), fi.Sys().(*syscall.Stat_t).Uid)
	}
	for _, n := range namesIn(t, root+runhelper.ResolveDir) {
		if !slices.Contains(runhelper.ResolverFileNames, n) {
			t.Errorf("%s/%s is in the helper's view, which shows only the copies of the resolver's two files", runhelper.ResolveDir, n)
		}
	}
	for _, n := range runhelper.ResolverFileNames {
		host, err := os.ReadFile(runhelper.ResolveDir + "/" + n)
		if err != nil {
			continue // not on this machine
		}
		got, err := os.ReadFile(root + runhelper.ResolveDir + "/" + n)
		if err != nil || !bytes.Equal(got, host) {
			t.Errorf("the copy of %s: %v (%d bytes, the machine's has %d)", n, err, len(got), len(host))
		}
	}
}

// The view of the userdb sockets is the helper's own: root's, 0700, holding a
// read-only bind of the real folder; an account that is not root, as a run's
// is, can't list or enter it, and there is no other view.
func TestRootRunHelperUserdbViewIsOnlyTheHelpers(t *testing.T) {
	h := setupHelper(t)
	pid := heldHelper(t, h)
	root := "/proc/" + strconv.Itoa(pid) + "/root"
	view := runhelper.ViewDir(h.name)
	fi, err := os.Lstat(root + view)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("the view folder: %v %v", fi, err)
	}
	if got, want := namesIn(t, root+runhelper.ViewUserdb(h.name)), namesIn(t, "/run/systemd/userdb"); !slices.Equal(got, want) {
		t.Errorf("the view lists %v, the real folder %v", got, want)
	}
	if !slices.Contains(namesIn(t, root+runhelper.ViewUserdb(h.name)), "io.systemd.DynamicUser") {
		t.Error("the view has no io.systemd.DynamicUser")
	}
	// Only root: inside the helper's own mount namespace, as nobody.
	for _, p := range []string{view, runhelper.ViewUserdb(h.name), runhelper.ViewUserdb(h.name) + "/io.systemd.DynamicUser"} {
		out, err := exec.Command("nsenter", "-t", strconv.Itoa(pid), "-m", "--",
			"setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--", "ls", "-la", p).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "Permission denied") {
			t.Errorf("nobody listing %s in the helper's namespace: %v %s", p, err, out)
		}
	}
	// The real folder is not there for nobody or anyone else.
	out, err := exec.Command("nsenter", "-t", strconv.Itoa(pid), "-m", "--",
		"setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--", "ls", "/run/systemd/userdb").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "No such file") {
		t.Errorf("nobody listing /run/systemd/userdb: %v %s", err, out)
	}
	// The bind is read only.
	if err := os.WriteFile(root+runhelper.ViewUserdb(h.name)+"/vt-probe", nil, 0o600); err == nil {
		_ = os.Remove(root + runhelper.ViewUserdb(h.name) + "/vt-probe")
		t.Error("a write into the view succeeded")
	}
}

// A helper whose view is not whole refuses every run, as "not checked" with
// the text that says to try again: the bind of the userdb folder taken out of
// the unit, and the view folder open to others. The same unit with them in
// serves the run.
func TestRootRunHelperUserdbViewNotWholeRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		change func(string) (string, bool)
		want   string
	}{
		"no bind": {func(l string) (string, bool) {
			return l, !strings.HasPrefix(l, "BindReadOnlyPaths=/run/systemd/userdb:")
		}, "Try again in a minute"},
		"mode 0755": {func(l string) (string, bool) {
			return strings.Replace(l, "RuntimeDirectoryMode=0700", "RuntimeDirectoryMode=0755", 1), true
		}, "isn't set up safely"},
	} {
		change, want := c.change, c.want
		t.Run(name, func(t *testing.T) {
			h := setupHelperWith(t, func(lines []string) []string {
				var out []string
				for _, l := range lines {
					if l, keep := change(l); keep {
						out = append(out, l)
					}
				}
				return out
			})
			res := h.connector("steps", "VT_STEPS=whoami")
			// Whatever nsswitch.conf names: a view that is not there asks to
			// try again, one that is open to others needs the administrator.
			if len(res) != 1 || res[0].Started || !strings.Contains(res[0].Err, want) {
				t.Errorf("%+v", res)
			}
			if j := h.journal(); !strings.Contains(j, "not as the unit makes it") {
				t.Errorf("the helper's journal does not say why:\n%s", j)
			}
		})
	}
	t.Run("whole", func(t *testing.T) {
		h := setupHelper(t)
		if res := h.connector("steps", "VT_STEPS=whoami"); len(res) != 1 || res[0].Err != "" || !res[0].Started {
			t.Errorf("the whole unit: %+v", res)
		}
	})
}
