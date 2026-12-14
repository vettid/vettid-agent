//go:build windows

package install

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
)

// fakeUninstall replaces every step Uninstall takes with one that logs it,
// over a program folder and a configuration file in temporary folders.
type fakeUninstall struct {
	log                                           []string
	exists, hasEvent                              bool
	forgetErr, stopErr, sweepErr, denyErr, delErr error
	sids                                          map[int]*windows.SID
	pf, cfg                                       string
}

func newFakeUninstall(t *testing.T) *fakeUninstall {
	t.Helper()
	f := &fakeUninstall{exists: true, hasEvent: true, sids: map[int]*windows.SID{}}
	for slot, s := range map[int]string{1: "S-1-5-21-1-2-3-2001", 2: "S-1-5-21-1-2-3-2002"} {
		f.sids[slot], _ = windows.StringToSid(s)
	}
	root := t.TempDir()
	f.pf = filepath.Join(root, "PF")
	if err := os.MkdirAll(filepath.Join(f.pf, "VettID", "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{programName, launcherName} {
		if err := os.WriteFile(filepath.Join(f.pf, "VettID", "work", n), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f.cfg = filepath.Join(root, "PD", "VettID", "agent", "work.json")
	if err := os.MkdirAll(filepath.Dir(f.cfg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.cfg, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	saved := []func(){}
	save := func(restore func()) { saved = append(saved, restore) }
	{
		a, b, c, d, e := installLock, knownFolder, configPath, serviceExists, eventSourceExists
		save(func() { installLock, knownFolder, configPath, serviceExists, eventSourceExists = a, b, c, d, e })
	}
	{
		a, b, c, d, e := runnerLocalSID, runnerRemove, taskDenyRemove, serviceDisableStop, serviceDelete
		save(func() {
			runnerLocalSID, runnerRemove, taskDenyRemove, serviceDisableStop, serviceDelete = a, b, c, d, e
		})
	}
	{
		a, b, c, d, e, g := sweepRunners, serviceRights, eventSourceRemove, stateRemove, agentFolderRevoke, profileDelete
		save(func() {
			sweepRunners, serviceRights, eventSourceRemove, stateRemove, agentFolderRevoke, profileDelete = a, b, c, d, e, g
		})
	}
	t.Cleanup(func() {
		for _, r := range saved {
			r()
		}
	})
	logf := func(format string, a ...any) { f.log = append(f.log, fmt.Sprintf(format, a...)) }
	slotOf := func(sid *windows.SID) int {
		for slot, s := range f.sids {
			if s.Equals(sid) {
				return slot
			}
		}
		return 0
	}
	installLock = func(string, bool) (func(bool) error, error) {
		logf("lock")
		return func(bool) error { logf("unlock"); return nil }, nil
	}
	knownFolder = func(*windows.KNOWNFOLDERID) (string, error) { return f.pf, nil }
	configPath = func(n string) (string, error) { return f.cfg, nil }
	serviceExists = func(string) (bool, error) { return f.exists, nil }
	eventSourceExists = func(string) (bool, error) { return f.hasEvent, nil }
	runnerLocalSID = func(_ string, slot int) (*windows.SID, bool, error) {
		s := f.sids[slot]
		return s, s != nil, nil
	}
	serviceDisableStop = func(string) error { logf("stop"); return f.stopErr }
	sweepRunners = func(_ string, sids map[int]*windows.SID) (int, error) {
		logf("sweep %d", len(sids))
		return 1, f.sweepErr
	}
	taskDenyRemove = func(sid *windows.SID) error {
		logf("undeny %d", slotOf(sid))
		if slotOf(sid) == 1 {
			return f.denyErr
		}
		return nil
	}
	runnerRemove = func(_ string, slot int, sid *windows.SID) error {
		logf("remove %d", slot)
		if !sid.Equals(f.sids[slot]) {
			t.Errorf("slot %d removed by %v, not its SID", slot, sid)
		}
		return nil
	}
	serviceRights = func(*windows.SID) error { logf("rights"); return nil }
	serviceDelete = func(string) error { logf("delete"); return f.delErr }
	eventSourceRemove = func(string) error { logf("event"); return nil }
	stateRemove = func(_ string, owner *windows.SID, overwrite bool) error {
		if overwrite {
			logf("state-overwrite")
		} else {
			logf("state")
		}
		if owner.String() != channel.ServiceSID("vettid-agent-work") {
			t.Errorf("the state folder checked against %v, not the service's SID", owner)
		}
		return nil
	}
	agentFolderRevoke = func(string) error { logf("revoke"); return nil }
	profileDelete = func(string, *windows.SID, time.Duration) error { logf("profile"); return nil }
	return f
}

func (f *fakeUninstall) forget(string) (string, error) {
	f.log = append(f.log, "forget")
	return "Forgotten.", f.forgetErr
}

func (f *fakeUninstall) programThere() bool {
	_, err := os.Lstat(filepath.Join(f.pf, "VettID", "work"))
	return err == nil
}

func TestUninstallOrder(t *testing.T) {
	f := newFakeUninstall(t)
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil {
		t.Fatalf("Uninstall: %v (left %v)", err, u.Left)
	}
	want := "lock forget stop sweep 2 undeny 1 remove 1 undeny 2 remove 2 rights delete event revoke profile unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	if u.Forgot != "Forgotten." || u.Ended != 1 {
		t.Errorf("Forgot %q, Ended %d", u.Forgot, u.Ended)
	}
	if f.programThere() {
		t.Error("the program folder is still there")
	}
	if _, err := os.Lstat(f.cfg); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the configuration file: %v", err)
	}
}

// A state folder is removed after the service, never before forget.
func TestUninstallState(t *testing.T) {
	f := newFakeUninstall(t)
	if err := os.Mkdir(filepath.Join(filepath.Dir(f.cfg), "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "forget stop") || !strings.Contains(got, "event state revoke") {
		t.Errorf("steps: %s", got)
	}

	// A state folder with no service: nothing can delete its keys.
	f = newFakeUninstall(t)
	f.exists = false
	if err := os.Mkdir(filepath.Join(filepath.Dir(f.cfg), "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallStopped) || !strings.Contains(err.Error(), "its service is not") {
		t.Errorf("Uninstall: %v", err)
	}
	if got := strings.Join(f.log, " "); got != "lock unlock" {
		t.Errorf("steps: %s", got)
	}
}

// Forget, the stop and the sweep: if one does not happen, nothing is
// removed.
func TestUninstallStops(t *testing.T) {
	for _, c := range []struct {
		name  string
		set   func(f *fakeUninstall)
		steps string
		says  string
	}{
		{"forget", func(f *fakeUninstall) { f.forgetErr = errors.New("no answer") }, "lock forget unlock", "deleted the pairing's keys"},
		{"stop", func(f *fakeUninstall) { f.stopErr = errors.New("still running") }, "lock forget stop unlock", "confirmed stopped"},
		{"sweep", func(f *fakeUninstall) { f.sweepErr = errors.New("process 7 not ended") }, "lock forget stop sweep 2 unlock", "process 7"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeUninstall(t)
			c.set(f)
			_, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
			if !errors.Is(err, ErrUninstallStopped) || !strings.Contains(err.Error(), c.says) {
				t.Errorf("Uninstall: %v", err)
			}
			if got := strings.Join(f.log, " "); got != c.steps {
				t.Errorf("steps\n got %s\nwant %s", got, c.steps)
			}
			if !f.programThere() {
				t.Error("the program folder was removed")
			}
			if _, err := os.Lstat(f.cfg); err != nil {
				t.Errorf("the configuration file: %v", err)
			}
		})
	}
}

// Past the sweep, a failure is named and the rest goes on; an account
// whose deny entries are left is kept.
func TestUninstallLeft(t *testing.T) {
	f := newFakeUninstall(t)
	f.denyErr = errors.New("a task file refused")
	f.delErr = errors.New("access denied")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) {
		t.Fatalf("Uninstall: %v", err)
	}
	want := "lock forget stop sweep 2 undeny 1 undeny 2 remove 2 rights delete event revoke profile unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	left := strings.Join(u.Left, "\n")
	for _, s := range []string{"and so the account (a task file refused)", "the service vettid-agent-work (access denied)"} {
		if !strings.Contains(left, s) {
			t.Errorf("left does not say %q:\n%s", s, left)
		}
	}
	if f.programThere() {
		t.Error("the program folder is still there")
	}
}

// Nothing installed: nothing asked, nothing removed.
func TestUninstallNothing(t *testing.T) {
	f := newFakeUninstall(t)
	f.exists, f.hasEvent = false, false
	f.sids = map[int]*windows.SID{}
	if err := os.RemoveAll(filepath.Join(f.pf, "VettID")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.cfg); err != nil {
		t.Fatal(err)
	}
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil {
		t.Fatalf("Uninstall: %v (left %v)", err, u.Left)
	}
	if got := strings.Join(f.log, " "); got != "lock rights revoke profile unlock" {
		t.Errorf("steps: %s", got)
	}
	if len(u.Removed) != 0 {
		t.Errorf("removed %v", u.Removed)
	}
}

// removeTree removes a folder tree, a read-only file in it, and a link in
// it without following it.
func TestRemoveTree(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(keep, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	tree := filepath.Join(root, "state")
	if err := os.MkdirAll(filepath.Join(tree, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	ro := filepath.Join(tree, "a", "b", "ro.txt")
	if err := os.WriteFile(ro, []byte("x"), 0o444); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(tree, "a", "j"), outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	sd, err := windows.GetNamedSecurityInfo(tree, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	// Owned by another account: nothing in it is touched.
	other, _ := windows.StringToSid("S-1-5-80-1-2-3-4-5")
	err = removeTree(tree, other, false)
	if err != nil && strings.Contains(err.Error(), "privilege") {
		t.Skipf("needs the backup and restore privileges (an elevated administrator): %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "nothing in it was touched") {
		t.Errorf("another owner: %v", err)
	}
	if _, err := os.Lstat(ro); err != nil {
		t.Errorf("another owner: the tree was changed: %v", err)
	}
	// A link in its place: refused, its target untouched.
	link := filepath.Join(root, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if err := removeTree(link, owner, false); err == nil || !strings.Contains(err.Error(), "it is a link") {
		t.Errorf("a link: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("a link: its target was changed: %v", err)
	}
	if err := removeTree(tree, owner, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(tree); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the tree: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("the link's target was followed: %v", err)
	}
	// Gone already: no error.
	if err := removeTree(tree, owner, false); err != nil {
		t.Errorf("again: %v", err)
	}
}

// With KeysOverwrite, a forget that fails, or no service beside a state
// folder, goes on: the state folder is overwritten, then removed, and the
// uninstall says so.
func TestUninstallKeysOverwrite(t *testing.T) {
	for _, c := range []struct {
		name   string
		set    func(f *fakeUninstall)
		steps  string
		reason string
	}{
		{"forget fails", func(f *fakeUninstall) { f.forgetErr = errors.New("no answer") },
			"lock forget stop sweep 2 undeny 1 remove 1 undeny 2 remove 2 rights delete event state-overwrite revoke profile unlock", "no answer"},
		{"no service", func(f *fakeUninstall) { f.exists = false },
			"lock sweep 2 undeny 1 remove 1 undeny 2 remove 2 rights event state-overwrite revoke profile unlock", "its service is not there"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeUninstall(t)
			c.set(f)
			if err := os.Mkdir(filepath.Join(filepath.Dir(f.cfg), "work"), 0o755); err != nil {
				t.Fatal(err)
			}
			u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget, KeysOverwrite: true})
			if err != nil {
				t.Fatalf("Uninstall: %v (left %v)", err, u.Left)
			}
			if got := strings.Join(f.log, " "); got != c.steps {
				t.Errorf("steps\n got %s\nwant %s", got, c.steps)
			}
			if !u.Overwritten || !strings.Contains(u.NotForgotten, c.reason) {
				t.Errorf("Overwritten %v, NotForgotten %q", u.Overwritten, u.NotForgotten)
			}
		})
	}
	// Forgotten by the service: nothing is overwritten, even with the flag.
	f := newFakeUninstall(t)
	if err := os.Mkdir(filepath.Join(filepath.Dir(f.cfg), "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget, KeysOverwrite: true})
	if err != nil || u.Overwritten || u.NotForgotten != "" || !strings.Contains(strings.Join(f.log, " "), " state revoke") {
		t.Errorf("forgotten: %v, Overwritten %v, %q, steps %v", err, u.Overwritten, u.NotForgotten, f.log)
	}
	// The stop and the sweep still stop it.
	f = newFakeUninstall(t)
	f.forgetErr, f.stopErr = errors.New("no answer"), errors.New("still running")
	if _, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget, KeysOverwrite: true}); !errors.Is(err, ErrUninstallStopped) {
		t.Errorf("not stopped: %v", err)
	}
}

// removeTree with overwrite: each file is zeroed before its name goes
// (read back through a handle the test keeps open), and a file with a
// second name is refused, neither overwritten nor removed.
func TestRemoveTreeOverwrite(t *testing.T) {
	root := t.TempDir()
	tree := filepath.Join(root, "state")
	if err := os.MkdirAll(filepath.Join(tree, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	secret := []byte("key material, not to be left")
	f := filepath.Join(tree, "sub", "state.bin")
	if err := os.WriteFile(f, secret, 0o444); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(tree, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _ := sd.Owner()
	fp, _ := windows.UTF16PtrFromString(f)
	kept, err := windows.CreateFile(fp, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(kept)
	err = removeTree(tree, owner, true)
	if err != nil && strings.Contains(err.Error(), "privilege") {
		t.Skipf("needs the backup and restore privileges (an elevated administrator): %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(tree); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the tree: %v", err)
	}
	got := make([]byte, len(secret))
	var n uint32
	if _, err := windows.Seek(kept, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := windows.ReadFile(kept, got, &n, nil); err != nil || int(n) != len(secret) {
		t.Fatalf("reading it back: %d bytes, %v", n, err)
	}
	if !bytes.Equal(got, make([]byte, len(secret))) {
		t.Errorf("not overwritten: %q", got)
	}

	// A file with a second name outside the tree.
	tree2 := filepath.Join(root, "state2")
	if err := os.Mkdir(tree2, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside.txt")
	if err := os.WriteFile(outside, secret, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(tree2, "link.bin")); err != nil {
		t.Fatal(err)
	}
	if err := removeTree(tree2, owner, true); err == nil || !strings.Contains(err.Error(), "2 names") {
		t.Errorf("a hard link: %v", err)
	}
	if b, err := os.ReadFile(outside); err != nil || !bytes.Equal(b, secret) {
		t.Errorf("the other name's file was changed: %q, %v", b, err)
	}
}
