//go:build linux

package install

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// fakeMaker is a computer that install makes things on: it keeps what
// exists, and every call in order. Users, groups, folders and files that
// are in pre* were there before the run.
type fakeMaker struct {
	calls []string
	fail  map[string]error // "Method arg" -> the error that call gives

	users   map[string]uint32 // name -> uid (its own group has the same gid)
	groups  map[string]uint32
	members map[string]bool // "user group"
	folders map[string]FolderSpec
	files   map[string]fileMade
	next    uint32

	preFolders map[string]bool // folders that are there before
	preLock    bool            // the lock file is there before
	preProgram bool

	apartCfg channel.ServiceConfig
	apartOwn uint32

	locked bool // the install lock is held
	// onCall, if set, runs at the start of each call with its key.
	onCall func(k string)
}

type fileMade struct {
	data               string
	owner, group, mode uint32
}

func newFakeMaker() *fakeMaker {
	return &fakeMaker{
		fail: map[string]error{}, users: map[string]uint32{}, groups: map[string]uint32{},
		members: map[string]bool{}, folders: map[string]FolderSpec{}, files: map[string]fileMade{},
		preFolders: map[string]bool{}, next: 900,
	}
}

func (m *fakeMaker) call(k string) error {
	m.calls = append(m.calls, k)
	if m.onCall != nil {
		m.onCall(k)
	}
	return m.fail[k]
}

func (m *fakeMaker) LockInstall() (func() error, error) {
	if err := m.call("LockInstall"); err != nil {
		return nil, err
	}
	m.locked = true
	return func() error { m.locked = false; return m.call("UnlockInstall") }, nil
}
func (m *fakeMaker) RemoveLock(dir string) error {
	if err := m.call("RemoveLock " + dir); err != nil {
		return err
	}
	delete(m.files, dir+"/lock")
	return nil
}

func (m *fakeMaker) CheckTools() error { return m.call("CheckTools") }
func (m *fakeMaker) AddGroup(name string) (uint32, error) {
	if err := m.call("AddGroup " + name); err != nil {
		return 0, err
	}
	m.next++
	m.groups[name] = m.next
	return m.next, nil
}
func (m *fakeMaker) AddUser(name string) (uint32, uint32, error) {
	if err := m.call("AddUser " + name); err != nil {
		return 0, 0, err
	}
	m.next++
	m.users[name], m.groups[name] = m.next, m.next
	return m.next, m.next, nil
}
func (m *fakeMaker) AddToGroup(u, g string) error {
	if err := m.call("AddToGroup " + u + " " + g); err != nil {
		return err
	}
	m.members[u+" "+g] = true
	return nil
}
func (m *fakeMaker) RemoveFromGroup(u, g string) error {
	if err := m.call("RemoveFromGroup " + u + " " + g); err != nil {
		return err
	}
	delete(m.members, u+" "+g)
	return nil
}
func (m *fakeMaker) RemoveUser(name string) error {
	if err := m.call("RemoveUser " + name); err != nil {
		return err
	}
	delete(m.users, name)
	delete(m.groups, name)
	return nil
}
func (m *fakeMaker) RemoveGroup(name string) error {
	if err := m.call("RemoveGroup " + name); err != nil {
		return err
	}
	delete(m.groups, name)
	return nil
}
func (m *fakeMaker) MakeFolder(f FolderSpec) (bool, error) {
	if err := m.call("MakeFolder " + f.Path); err != nil {
		return false, err
	}
	if m.preFolders[f.Path] {
		return false, nil
	}
	m.folders[f.Path] = f
	return true, nil
}
func (m *fakeMaker) RemoveFolder(p string) error {
	if err := m.call("RemoveFolder " + p); err != nil {
		return err
	}
	delete(m.folders, p)
	return nil
}
func (m *fakeMaker) MakeLock(dir string) (bool, error) {
	if err := m.call("MakeLock " + dir); err != nil {
		return false, err
	}
	if m.preLock {
		return false, nil
	}
	m.files[dir+"/lock"] = fileMade{owner: 0, group: 0, mode: 0o600}
	return true, nil
}
func (m *fakeMaker) MakeFile(p string, data []byte, owner, group, mode uint32) error {
	if err := m.call("MakeFile " + p); err != nil {
		return err
	}
	m.files[p] = fileMade{string(data), owner, group, mode}
	return nil
}
func (m *fakeMaker) CopyProgram(dst string) (bool, error) {
	if err := m.call("CopyProgram " + dst); err != nil {
		return false, err
	}
	if m.preProgram {
		return false, nil
	}
	m.files[dst] = fileMade{mode: 0o755}
	return true, nil
}
func (m *fakeMaker) RemoveFile(p string) error {
	if err := m.call("RemoveFile " + p); err != nil {
		return err
	}
	delete(m.files, p)
	return nil
}
func (m *fakeMaker) CheckApart(n string, cfg channel.ServiceConfig, own uint32) error {
	m.apartCfg, m.apartOwn = cfg, own
	return m.call("CheckApart")
}

// emptyOf says nothing this run made is left.
func (m *fakeMaker) emptyOf() string {
	switch {
	case len(m.users) != 0:
		return fmt.Sprintf("users %v", m.users)
	case len(m.groups) != 0:
		return fmt.Sprintf("groups %v", m.groups)
	case len(m.members) != 0:
		return fmt.Sprintf("members %v", m.members)
	case len(m.folders) != 0:
		return fmt.Sprintf("folders %v", m.folders)
	case len(m.files) != 0:
		return fmt.Sprintf("files %v", m.files)
	}
	return ""
}

func goodPlan() *LinuxPlan {
	return &LinuxPlan{
		Options:    LinuxOptions{Name: "work", Member: "alice"},
		MemberUID:  1000,
		MemberName: "alice",
	}
}

// h is the account hash of "work".
var h = channel.AccountHash("work")

func wantCalls() []string {
	return []string{
		"LockInstall",
		"CheckTools",
		"AddUser vettid-c-" + h,
		"AddUser vettid-r-" + h + "-1",
		"AddUser vettid-r-" + h + "-2",
		"AddGroup vettid-m-" + h,
		"AddToGroup alice vettid-m-" + h,
		"MakeFolder /etc/vettid-agent",
		"MakeFolder /etc/vettid-agent/work",
		"MakeLock /etc/vettid-agent/work",
		"MakeFile /etc/vettid-agent/work/service.json",
		"MakeFolder /var/lib/vettid-agent",
		"MakeFolder /var/lib/vettid-agent/work",
		"MakeFolder /var/lib/vettid-agent-run",
		"MakeFolder /var/lib/vettid-agent-run/work",
		"MakeFolder /usr/local/libexec",
		"MakeFolder /usr/local/libexec/vettid-agent",
		"CopyProgram /usr/local/libexec/vettid-agent/vettid-agent",
		"CheckApart",
	}
}

func TestMakeOrderAndWhatIsMade(t *testing.T) {
	m := newFakeMaker()
	plan := goodPlan()
	plan.Options.NoTPM = true
	plan.RunPath = []string{"/opt/tools/bin"}
	plan.RunEnv = map[string]string{"MY_SETTING": "v1"}
	made, err := MakeLinux(plan, m)
	if err != nil {
		t.Fatal(err)
	}
	// The lock of installs is taken first and let go of last.
	if want := append(wantCalls(), "UnlockInstall"); !slices.Equal(m.calls, want) {
		t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(m.calls, "\n"), strings.Join(want, "\n"))
	}
	if m.locked {
		t.Error("the lock of installs is still held")
	}
	cuid := m.users["vettid-c-"+h]
	cfgFile := m.files["/etc/vettid-agent/work/service.json"]
	// service.json: root, the connector's group, 0640, and what the service reads.
	if cfgFile.owner != 0 || cfgFile.group != cuid || cfgFile.mode != 0o640 {
		t.Errorf("service.json: %+v", cfgFile)
	}
	c, err := channel.DecodeServiceConfig([]byte(cfgFile.data))
	if err != nil {
		t.Fatal(err)
	}
	if c.MemberUID != 1000 || c.ConnectorUID != cuid || len(c.RunnerUIDs) != 2 ||
		c.RunnerUIDs[0] != m.users["vettid-r-"+h+"-1"] || c.RunnerUIDs[1] != m.users["vettid-r-"+h+"-2"] ||
		!slices.Equal(c.RunPath, []string{"/opt/tools/bin"}) || c.RunEnv["MY_SETTING"] != "v1" || !c.NoTPM {
		t.Errorf("configuration %+v", c)
	}
	if m.apartOwn != cuid || m.apartCfg.ConnectorUID != cuid {
		t.Errorf("the accounts check got %+v, %d", m.apartCfg, m.apartOwn)
	}
	// The folders' owners and modes (AGENT-LINUX-RUNTIME §2).
	for path, want := range map[string]FolderSpec{
		"/etc/vettid-agent":               {Path: "/etc/vettid-agent", Mode: 0o755, Shared: true},
		"/etc/vettid-agent/work":          {Path: "/etc/vettid-agent/work", Mode: 0o755},
		"/var/lib/vettid-agent":           {Path: "/var/lib/vettid-agent", Mode: 0o755, Shared: true},
		"/var/lib/vettid-agent/work":      {Path: "/var/lib/vettid-agent/work", Owner: cuid, Group: cuid, Mode: 0o700},
		runhelper.RunRootBase:             {Path: runhelper.RunRootBase, Mode: 0o711, Shared: true},
		runhelper.RunRootPath("work"):     {Path: runhelper.RunRootPath("work"), Mode: 0o711},
		"/usr/local/libexec":              {Path: "/usr/local/libexec", Mode: 0o755, Shared: true},
		"/usr/local/libexec/vettid-agent": {Path: "/usr/local/libexec/vettid-agent", Mode: 0o755, Shared: true},
	} {
		if got := m.folders[path]; got != want {
			t.Errorf("%s: %+v, want %+v", path, got, want)
		}
	}
	if lk := m.files["/etc/vettid-agent/work/lock"]; lk.owner != 0 || lk.mode != 0o600 {
		t.Errorf("lock: %+v", lk)
	}
	if !m.members["alice vettid-m-"+h] {
		t.Error("the member is not in the member group")
	}
	if made.ConnectorGID != cuid || made.MemberGroupGID != m.groups["vettid-m-"+h] || made.ConfigDir != "/etc/vettid-agent/work" {
		t.Errorf("result %+v", made)
	}
	// No --run-path, no --run-env, no --no-tpm: none in the file.
	m2 := newFakeMaker()
	if _, err := MakeLinux(goodPlan(), m2); err != nil {
		t.Fatal(err)
	}
	c2, err := channel.DecodeServiceConfig([]byte(m2.files["/etc/vettid-agent/work/service.json"].data))
	if err != nil || c2.RunPath != nil || c2.RunEnv != nil || c2.NoTPM {
		t.Errorf("plain configuration %+v %v", c2, err)
	}
}

// undoneBy is the calls that take away what a run made before the call at
// index i failed, in the order they must come.
func TestMakeFailureAtEachStepLeavesNothing(t *testing.T) {
	steps := wantCalls()
	for i, key := range steps {
		m := newFakeMaker()
		m.fail[key] = errors.New("boom")
		_, err := MakeLinux(goodPlan(), m)
		var me *MakeError
		if !errors.As(err, &me) {
			t.Fatalf("%s: error %v", key, err)
		}
		if len(me.Left) != 0 {
			t.Errorf("%s: left %v", key, me.Left)
		}
		if left := m.emptyOf(); left != "" {
			t.Errorf("%s: left behind: %s", key, left)
		}
		// Nothing after the failed call ran except undoing.
		ran := m.calls[i+1:]
		for _, c := range ran {
			if !strings.HasPrefix(c, "Remove") && c != "UnlockInstall" {
				t.Errorf("%s: %q ran after the failure", key, c)
			}
		}
		text := MakeRefusal(err)
		if !strings.HasSuffix(text, "and nothing was installed.") || !strings.Contains(text, "boom") {
			t.Errorf("%s: text %q", key, text)
		}
	}
}

func TestMakeUndoIsInReverseOrder(t *testing.T) {
	m := newFakeMaker()
	m.fail["CheckApart"] = errors.New("apart")
	if _, err := MakeLinux(goodPlan(), m); err == nil {
		t.Fatal("no error")
	}
	want := []string{
		"RemoveFile /usr/local/libexec/vettid-agent/vettid-agent",
		"RemoveFolder /usr/local/libexec/vettid-agent",
		"RemoveFolder /usr/local/libexec",
		"RemoveFolder /var/lib/vettid-agent-run/work",
		"RemoveFolder /var/lib/vettid-agent-run",
		"RemoveFolder /var/lib/vettid-agent/work",
		"RemoveFolder /var/lib/vettid-agent",
		"RemoveFile /etc/vettid-agent/work/service.json",
		"RemoveLock /etc/vettid-agent/work",
		"RemoveFolder /etc/vettid-agent/work",
		"RemoveFolder /etc/vettid-agent",
		"RemoveFromGroup alice vettid-m-" + h,
		"RemoveGroup vettid-m-" + h,
		"RemoveUser vettid-r-" + h + "-2",
		"RemoveUser vettid-r-" + h + "-1",
		"RemoveUser vettid-c-" + h,
		"UnlockInstall",
	}
	if got := m.calls[len(wantCalls()):]; !slices.Equal(got, want) {
		t.Errorf("undo:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestMakeLeavesWhatWasThereBefore(t *testing.T) {
	m := newFakeMaker()
	for _, p := range []string{"/etc/vettid-agent", "/etc/vettid-agent/work", "/var/lib/vettid-agent", "/usr/local/libexec", "/usr/local/libexec/vettid-agent"} {
		m.preFolders[p] = true
	}
	m.preLock, m.preProgram = true, true
	m.fail["CheckApart"] = errors.New("apart")
	if _, err := MakeLinux(goodPlan(), m); err == nil {
		t.Fatal("no error")
	}
	for _, c := range m.calls {
		switch c {
		case "RemoveFolder /etc/vettid-agent", "RemoveFolder /etc/vettid-agent/work", "RemoveFolder /var/lib/vettid-agent",
			"RemoveFolder /usr/local/libexec", "RemoveFolder /usr/local/libexec/vettid-agent",
			"RemoveLock /etc/vettid-agent/work", "RemoveFile /usr/local/libexec/vettid-agent/vettid-agent":
			t.Errorf("%s: it was there before", c)
		}
	}
	// What this run made in them is gone.
	if left := m.emptyOf(); left != "" {
		t.Errorf("left: %s", left)
	}
	// The same, when service.json is where the run fails: the folder and
	// the lock that were there stay.
	m = newFakeMaker()
	m.preFolders["/etc/vettid-agent/work"], m.preLock = true, true
	m.fail["MakeFile /etc/vettid-agent/work/service.json"] = errors.New("exists")
	if _, err := MakeLinux(goodPlan(), m); err == nil {
		t.Fatal("no error")
	}
	if slices.Contains(m.calls, "RemoveLock /etc/vettid-agent/work") || slices.Contains(m.calls, "RemoveFolder /etc/vettid-agent/work") {
		t.Errorf("an existing pairing folder or lock was removed: %v", m.calls)
	}
}

func TestMakeLockIsMadeInAnExistingFolderAndInANewOne(t *testing.T) {
	// In a folder that is there already, only the lock is made (by EnsureLock).
	m := newFakeMaker()
	made, err := EnsureLock(m, "work")
	if err != nil || !made || !slices.Equal(m.calls, []string{"MakeLock /etc/vettid-agent/work"}) {
		t.Fatalf("%v %v %v", made, err, m.calls)
	}
	// A second time: idempotent, not made again.
	m.preLock = true
	if made, err := EnsureLock(m, "work"); err != nil || made {
		t.Errorf("second: %v %v", made, err)
	}
	if _, err := EnsureLock(m, "Bad Name"); err == nil {
		t.Error("a bad name was accepted")
	}
	// In a new folder, the install makes it before service.json, so the
	// folder never stands without it.
	m = newFakeMaker()
	if _, err := MakeLinux(goodPlan(), m); err != nil {
		t.Fatal(err)
	}
	li, si := slices.Index(m.calls, "MakeLock /etc/vettid-agent/work"), slices.Index(m.calls, "MakeFile /etc/vettid-agent/work/service.json")
	fi := slices.Index(m.calls, "MakeFolder /etc/vettid-agent/work")
	if !(fi >= 0 && fi < li && li < si) {
		t.Errorf("order: folder %d, lock %d, service.json %d", fi, li, si)
	}
}

func TestMakeUndoThatFailsIsNamed(t *testing.T) {
	m := newFakeMaker()
	m.fail["CheckApart"] = errors.New("apart")
	m.fail["RemoveUser vettid-r-"+h+"-1"] = errors.New("busy")
	m.fail["RemoveFolder /var/lib/vettid-agent-run/work"] = errors.New("busy")
	_, err := MakeLinux(goodPlan(), m)
	var me *MakeError
	if !errors.As(err, &me) {
		t.Fatal(err)
	}
	if !slices.Equal(me.Left, []string{"/var/lib/vettid-agent-run/work", "vettid-r-" + h + "-1"}) {
		t.Errorf("left %v", me.Left)
	}
	// The other undos still ran, including the ones after the failed ones.
	if !slices.Contains(m.calls, "RemoveUser vettid-c-"+h) || !slices.Contains(m.calls, "RemoveLock /etc/vettid-agent/work") {
		t.Errorf("an undo after the failed one did not run: %v", m.calls)
	}
	text := MakeRefusal(err)
	want := "The connector could not check that the accounts are kept apart (apart), and could not take away all it had made: /var/lib/vettid-agent-run/work, vettid-r-" + h + "-1. Take these away by hand, as an administrator, before running this again."
	if text != want {
		t.Errorf("text %q", text)
	}
}

// Files or folders that belong to the connector's account or its group and
// could not be taken away keep the account and its group (the next account
// would be given their numbers), and both are named.
func TestMakeKeepsTheConnectorWhileItsFilesAreLeft(t *testing.T) {
	both := []string{"the account vettid-c-" + h, "its group vettid-c-" + h}
	for name, tc := range map[string]struct {
		fail map[string]error
		left []string
	}{
		"the state folder": {
			map[string]error{"RemoveFolder /var/lib/vettid-agent/work": errors.New("busy")},
			append([]string{"/var/lib/vettid-agent/work"}, both...),
		},
		"service.json": {
			map[string]error{"RemoveFile /etc/vettid-agent/work/service.json": errors.New("busy")},
			append([]string{"/etc/vettid-agent/work/service.json"}, both...),
		},
	} {
		m := newFakeMaker()
		m.fail["CheckApart"] = errors.New("apart")
		for k, v := range tc.fail {
			m.fail[k] = v
		}
		_, err := MakeLinux(goodPlan(), m)
		var me *MakeError
		if !errors.As(err, &me) {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Equal(me.Left, tc.left) {
			t.Errorf("%s: left %v, want %v", name, me.Left, tc.left)
		}
		if slices.Contains(m.calls, "RemoveUser vettid-c-"+h) {
			t.Errorf("%s: the connector's account was removed with its files left", name)
		}
		if _, ok := m.users["vettid-c-"+h]; !ok {
			t.Errorf("%s: the account is gone", name)
		}
		// The runners own nothing of it and the member group neither: gone.
		if !slices.Contains(m.calls, "RemoveUser vettid-r-"+h+"-1") || !slices.Contains(m.calls, "RemoveGroup vettid-m-"+h) {
			t.Errorf("%s: the others were kept too: %v", name, m.calls)
		}
	}
	// Something that is not the connector's (the run root, the lock) does
	// not keep it.
	m := newFakeMaker()
	m.fail["CheckApart"] = errors.New("apart")
	m.fail["RemoveFolder /var/lib/vettid-agent-run/work"] = errors.New("busy")
	if _, err := MakeLinux(goodPlan(), m); err == nil || !slices.Contains(m.calls, "RemoveUser vettid-c-"+h) {
		t.Errorf("the connector was kept for a folder of root's: %v", m.calls)
	}
	// A step that fails with files of the connector's left: the same.
	m = newFakeMaker()
	m.fail["MakeFile /etc/vettid-agent/work/service.json"] = &LeftError{Err: errors.New("no space"), Left: []string{"/etc/vettid-agent/work/service.json.new-1"}}
	_, err := MakeLinux(goodPlan(), m)
	var me *MakeError
	if !errors.As(err, &me) || !slices.Equal(me.Left, append([]string{"/etc/vettid-agent/work/service.json.new-1"}, both...)) {
		t.Errorf("left after a file that could not be written: %v", err)
	}
	if slices.Contains(m.calls, "RemoveUser vettid-c-"+h) {
		t.Error("the connector was removed with a file of its group left")
	}
	m = newFakeMaker()
	m.fail["MakeFolder /var/lib/vettid-agent/work"] = &LeftError{Err: errors.New("no space"), Left: []string{"/var/lib/vettid-agent/work"}}
	if _, err := MakeLinux(goodPlan(), m); slices.Contains(m.calls, "RemoveUser vettid-c-"+h) {
		t.Errorf("the connector was removed with its folder left: %v", err)
	}
}

// What a Make method could not take away of its own failed step, and a lock
// that is held, go into Left under the names they give; the first text says
// nothing was installed only when nothing is left.
func TestMakeNamesWhatAMethodLeftAndAHeldLock(t *testing.T) {
	m := newFakeMaker()
	m.fail["MakeFolder /var/lib/vettid-agent-run/work"] = &LeftError{Err: errors.New("no space"), Left: []string{"/var/lib/vettid-agent-run/work"}}
	_, err := MakeLinux(goodPlan(), m)
	if text := MakeRefusal(err); !strings.Contains(text, "no space), and could not take away all it had made: /var/lib/vettid-agent-run/work. ") || strings.Contains(text, "nothing was installed") {
		t.Errorf("text %q", text)
	}
	m = newFakeMaker()
	m.fail["CheckApart"] = errors.New("apart")
	m.fail["RemoveLock /etc/vettid-agent/work"] = &LeftError{Err: errLockHeld, Left: []string{"/etc/vettid-agent/work/lock (held by another process)"}}
	_, err = MakeLinux(goodPlan(), m)
	var me *MakeError
	if !errors.As(err, &me) || !slices.Equal(me.Left, []string{"/etc/vettid-agent/work/lock (held by another process)"}) {
		t.Errorf("left %v", err)
	}
	// The whole run fails, with nothing made, when the lock of installs is held.
	m = newFakeMaker()
	m.fail["LockInstall"] = errInstallBusy
	_, err = MakeLinux(goodPlan(), m)
	want := "The connector could not take the lock that keeps two installs apart (another install is running on this computer). What it had made was taken away again, and nothing was installed."
	if err == nil || MakeRefusal(err) != want || !slices.Equal(m.calls, []string{"LockInstall"}) {
		t.Errorf("a busy lock: %v %q %v", err, MakeRefusal(err), m.calls)
	}
}

// The lock of installs is held for the whole run, the undo too, and let go
// of after it, whatever the run did.
func TestMakeHoldsTheInstallLockThroughTheUndo(t *testing.T) {
	m := newFakeMaker()
	m.fail["CheckApart"] = errors.New("apart")
	held := map[string]bool{}
	m.onCall = func(k string) { held[k] = m.locked }
	if _, err := MakeLinux(goodPlan(), m); err == nil {
		t.Fatal("no error")
	}
	for _, k := range m.calls {
		if k == "LockInstall" || k == "UnlockInstall" {
			continue
		}
		if !held[k] {
			t.Errorf("%s ran without the lock of installs", k)
		}
	}
	if m.locked || m.calls[len(m.calls)-1] != "UnlockInstall" {
		t.Errorf("the lock was not let go of last: %v", m.calls)
	}
}

// SIGINT, SIGTERM and SIGHUP do not end a run half way, and the handlers
// are put back afterwards: a child of this test is sent each signal during
// the make, must go on to the end, and then ends on a signal as it would.
func TestMakeHoldsSignalsAndPutsThemBack(t *testing.T) {
	if os.Getenv("VETTID_TEST_SIGNAL_CHILD") == "1" {
		m := newFakeMaker()
		m.onCall = func(k string) {
			if k == "CopyProgram "+ProgramPath {
				for _, sg := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
					syscall.Kill(os.Getpid(), sg)
				}
				time.Sleep(300 * time.Millisecond)
			}
		}
		if _, err := MakeLinux(goodPlan(), m); err != nil {
			fmt.Println("failed", err)
			os.Exit(3)
		}
		fmt.Println("finished")
		// With the handlers put back, the default action ends this process.
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		time.Sleep(3 * time.Second)
		fmt.Println("handlers not put back")
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMakeHoldsSignalsAndPutsThemBack$", "-test.count=1")
	cmd.Env = append(os.Environ(), "VETTID_TEST_SIGNAL_CHILD=1")
	out, err := cmd.Output()
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("the child: %v %q", err, out)
	}
	ws, ok := ee.Sys().(syscall.WaitStatus)
	if !strings.Contains(string(out), "finished") || !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Errorf("the child: %q, %v", out, ee)
	}
}

func TestMakeRefusesWhatIsNotAConfirmedPlan(t *testing.T) {
	m := newFakeMaker()
	for name, p := range map[string]*LinuxPlan{
		"nil":      nil,
		"upgrade":  {Options: LinuxOptions{Name: "work", Upgrade: true}, MemberUID: 1000, MemberName: "alice"},
		"no name":  {Options: LinuxOptions{Name: "work"}, MemberUID: 1000},
		"root uid": {Options: LinuxOptions{Name: "work"}, MemberName: "root"},
	} {
		if _, err := MakeLinux(p, m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(m.calls) != 0 {
		t.Errorf("calls %v", m.calls)
	}
}

func TestMakeTextNamesNoValueAndEscapes(t *testing.T) {
	text := MakeRefusal(&MakeError{Step: "make the folder /x", Err: errors.New("bad\x1b[2Jname")})
	if strings.Contains(text, "\x1b") {
		t.Errorf("a control character in %q", text)
	}
	if got := MakeRefusal(errors.New("plain")); got != "The connector could not install (plain). What it had made was taken away again, and nothing was installed." {
		t.Errorf("%q", got)
	}
}

func TestMakeChecksWhatItWillWriteBeforeMakingFiles(t *testing.T) {
	m := newFakeMaker()
	plan := goodPlan()
	plan.RunEnv = map[string]string{"A": "secret\x00value"}
	_, err := MakeLinux(plan, m)
	var me *MakeError
	if !errors.As(err, &me) || me.Step != "write the configuration" {
		t.Fatalf("error %v", err)
	}
	if strings.Contains(MakeRefusal(err), "secret") {
		t.Errorf("a value in the text: %q", MakeRefusal(err))
	}
	for _, c := range m.calls {
		if strings.HasPrefix(c, "MakeFolder") || strings.HasPrefix(c, "MakeFile") || strings.HasPrefix(c, "MakeLock") {
			t.Errorf("%s ran for a configuration the service would refuse", c)
		}
	}
	if left := m.emptyOf(); left != "" {
		t.Errorf("left: %s", left)
	}
}

// A member that could not be taken out of the group is not named as left when
// the group was taken away after it: the membership went with the group.
func TestMakeDoesNotNameAMembershipWhoseGroupWasTakenAway(t *testing.T) {
	grp := "vettid-m-" + h
	for name, tc := range map[string]struct {
		fail     string
		wantLeft []string
	}{
		"the member can't be taken out": {"RemoveFromGroup alice " + grp, nil},
		"and the group can't either":    {"RemoveGroup " + grp, []string{"alice in " + grp, grp}},
	} {
		m := newFakeMaker()
		m.fail["CheckApart"] = errors.New("apart")
		m.fail[tc.fail] = errors.New("busy")
		if tc.wantLeft != nil {
			m.fail["RemoveFromGroup alice "+grp] = errors.New("busy")
		}
		_, err := MakeLinux(goodPlan(), m)
		var me *MakeError
		if !errors.As(err, &me) {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Equal(me.Left, tc.wantLeft) {
			t.Errorf("%s: left %v, want %v", name, me.Left, tc.wantLeft)
		}
	}
	// The same when adding the member failed and left it in.
	m := newFakeMaker()
	m.fail["AddToGroup alice "+grp] = &LeftError{Err: errors.New("late"), Left: []string{"alice in " + grp}}
	_, err := MakeLinux(goodPlan(), m)
	var me *MakeError
	if !errors.As(err, &me) || len(me.Left) != 0 {
		t.Errorf("a member left in by a failed add, group taken away: %v", err)
	}
	m = newFakeMaker()
	m.fail["AddToGroup alice "+grp] = &LeftError{Err: errors.New("late"), Left: []string{"alice in " + grp}}
	m.fail["RemoveGroup "+grp] = errors.New("busy")
	_, err = MakeLinux(goodPlan(), m)
	if !errors.As(err, &me) || !slices.Equal(me.Left, []string{"alice in " + grp, grp}) {
		t.Errorf("both left: %v", err)
	}
}

// Every name and error in the text is escaped: a control character is never
// written to the terminal as it is.
func TestMakeEscapesEachNameAndError(t *testing.T) {
	// The error and what is left.
	got := MakeRefusal(&MakeError{Step: "s", Err: errors.New("e\x1b[2J"), Left: []string{"a\x1bb", "c"}})
	want := `The connector could not s (e\x1b[2J), and could not take away all it had made: a\x1bb, c. Take these away by hand, as an administrator, before running this again.`
	if got != want {
		t.Errorf("text %q", got)
	}
	// The member's name in the step that adds it, and in what is left.
	grp := "vettid-m-" + h
	plan := goodPlan()
	plan.MemberName = "al\x1bice"
	m := newFakeMaker()
	m.fail["AddToGroup "+plan.MemberName+" "+grp] = errors.New("no")
	_, err := MakeLinux(plan, m)
	var me *MakeError
	if !errors.As(err, &me) || me.Step != `add al\x1bice to the group `+grp {
		t.Errorf("step: %v", err)
	}
	m = newFakeMaker()
	m.fail["CheckApart"] = errors.New("apart")
	m.fail["RemoveFromGroup "+plan.MemberName+" "+grp] = errors.New("busy")
	m.fail["RemoveGroup "+grp] = errors.New("busy")
	_, err = MakeLinux(plan, m)
	if !errors.As(err, &me) || !slices.Equal(me.Left, []string{`al\x1bice in ` + grp, grp}) {
		t.Errorf("left: %v", err)
	}
}

// A computer without the account tools stops the run before anything is made.
func TestMakeStopsWhenTheToolsAreMissing(t *testing.T) {
	m := newFakeMaker()
	m.fail["CheckTools"] = errors.New("useradd is not on this computer")
	_, err := MakeLinux(goodPlan(), m)
	var me *MakeError
	if !errors.As(err, &me) || me.Step != "find the programs that make accounts" || !slices.Equal(m.calls, []string{"LockInstall", "CheckTools", "UnlockInstall"}) {
		t.Errorf("%v %v", err, m.calls)
	}
}
