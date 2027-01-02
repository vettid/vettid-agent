//go:build windows

package install

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/share"
)

// fakeUninstall replaces every step Uninstall takes with one that logs it,
// over a program folder and a configuration file in temporary folders.
type fakeUninstall struct {
	log                                           []string
	exists, hasEvent, disabled, forgetMakesState  bool
	sweepMakesState                               bool
	forgetErr, stopErr, sweepErr, denyErr, delErr error
	checkErr, stateErr                            error
	sids                                          map[int]*windows.SID
	pf, cfg, programs                             string
	// removeErr fails slot 1's account removal; touched are the SIDs
	// the sweep and the deny removal were given; renameOnRemove and
	// lookupAfterRemove are what a lookup of slot 1's SID finds once its
	// removal succeeded (renamed meanwhile, or a lookup that fails).
	removeErr         error
	touched           []string
	renameOnRemove    bool
	lookupAfterRemove error
	removed           map[string]bool
	// shares are the recorded shared folders; shareErr fails a folder's
	// removal (busy[folder] times with a sharing violation first);
	// sharesErr fails reading the record.
	shares    []string
	shareErr  map[string]error
	busy      map[string]int
	sharesErr error
	// The list of shares left, in memory; leftWriteErr fails its writes;
	// leftWrites counts them; sidsThere names SIDs that are accounts.
	left         *sharesLeft
	leftWriteErr error
	leftWrites   int
	// leftReadErr fails the list's read (one that can't be read);
	// asideErr fails its move aside; aside says it was moved.
	leftReadErr error
	asideErr    error
	aside       bool
	// noEntries names folders whose list holds no run-account entry.
	noEntries   map[string]bool
	sidsThere   map[string]bool
	sidThereErr error
	// leftReads counts the list's reads; asideThere is what
	// sharesAsideThere finds.
	leftReads   int
	asideThere  []string
	shareLocked bool
	// leftCheckAt is the steps done when a left member-check service was
	// removed; leftCheckNote and leftCheckErr its answer.
	leftCheckAt   []string
	leftCheckNote string
	leftCheckErr  error
	// rec is the record of the run accounts' SIDs (as install writes it:
	// the run accounts' own, unless a test changes it); recErr fails its
	// read; nil rec with no recErr is no record.
	rec    map[int]*windows.SID
	recErr error
	// recBusy: reads refused as held open by another program, before
	// the next; recReads counts the reads.
	recBusy, recReads int
	// named maps a SID to the name of the account it names now (an
	// account renamed); sidAccountErr fails that lookup.
	named         map[string]string
	sidAccountErr error
	// rightsErr fails taking a run account's rights off by its SID.
	rightsErr error
	// replaceOnRemove: slot 1's account is deleted and another, with
	// this SID, takes its name just before the remover opens it.
	replaceOnRemove *windows.SID
	// unhidden: the removal took the name off the hidden list before it
	// met the replacement (RemoveMade's second check).
	unhidden bool
	// hiddenErr: the hidden list can't be read.
	hiddenErr error
	// replacedThenFree: the replacement is gone again right after.
	replacedThenFree bool
}

func (f *fakeUninstall) state() string { return filepath.Join(filepath.Dir(f.cfg), "work") }

func newFakeUninstall(t *testing.T) *fakeUninstall {
	t.Helper()
	f := &fakeUninstall{exists: true, hasEvent: true, sids: map[int]*windows.SID{}}
	for slot, s := range map[int]string{1: "S-1-5-21-1-2-3-2001", 2: "S-1-5-21-1-2-3-2002"} {
		f.sids[slot], _ = windows.StringToSid(s)
	}
	f.rec = map[int]*windows.SID{1: f.sids[1], 2: f.sids[2]}
	root := t.TempDir()
	f.pf = filepath.Join(root, "PF")
	f.programs = filepath.Join(root, "Programs")
	if err := os.MkdirAll(f.programs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.pf, "VettID", "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The record's file stands for f.rec: once an uninstall removes it,
	// there is no record.
	for _, n := range []string{programName, launcherName, sidRecordName} {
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
		g := removeLeftCheck
		save(func() { removeLeftCheck = g })
	}
	{
		a, b, c, d, e := runnerLocalSID, runnerRemove, taskDenyRemove, serviceDisable, serviceDelete
		save(func() {
			runnerLocalSID, runnerRemove, taskDenyRemove, serviceDisable, serviceDelete = a, b, c, d, e
		})
		h := runnerHidden
		save(func() { runnerHidden = h })
	}
	{
		a, b, c, d := serviceCheck, serviceEnable, serviceStopConfirm, serviceRightsBack
		save(func() { serviceCheck, serviceEnable, serviceStopConfirm, serviceRightsBack = a, b, c, d })
	}
	{
		a, b, c, d, e, g := sweepRunners, serviceRights, eventSourceRemove, stateRemove, agentFolderRevoke, profileDelete
		save(func() {
			sweepRunners, serviceRights, eventSourceRemove, stateRemove, agentFolderRevoke, profileDelete = a, b, c, d, e, g
		})
	}
	{
		a, b, c, d, e, g, h, i, j := sharesRead, shareUndo, shareMember, shareOwn, shareRetries, shareTime, shareNow, sharesLeftAside, sharesAsideThere
		save(func() {
			sharesRead, shareUndo, shareMember, shareOwn, shareRetries, shareTime, shareNow, sharesLeftAside, sharesAsideThere = a, b, c, d, e, g, h, i, j
		})
	}
	{
		a, b, c, d, e := sharesLeftRead, sharesLeftWrite, sharesLeftRemove, sidThere, uninstallShareLock
		save(func() {
			sharesLeftRead, sharesLeftWrite, sharesLeftRemove, sidThere, uninstallShareLock = a, b, c, d, e
		})
		g, h, i := recordRead, sidAccount, runnerRights
		save(func() { recordRead, sidAccount, runnerRights = g, h, i })
	}
	t.Cleanup(func() {
		for _, r := range saved {
			r()
		}
	})
	logf := func(format string, a ...any) { f.log = append(f.log, fmt.Sprintf(format, a...)) }
	slotOf := func(sid *windows.SID) int {
		for _, m := range []map[int]*windows.SID{f.sids, f.rec} {
			for slot, s := range m {
				if s.Equals(sid) {
					return slot
				}
			}
		}
		return 0
	}
	removeLeftCheck = func() (string, error) {
		f.leftCheckAt = append(f.leftCheckAt, strings.Join(f.log, " "))
		return f.leftCheckNote, f.leftCheckErr
	}
	installLock = func(string, bool) (func(bool) error, error) {
		logf("lock")
		return func(bool) error { logf("unlock"); return nil }, nil
	}
	knownFolder = func(id *windows.KNOWNFOLDERID) (string, error) {
		if id == windows.FOLDERID_CommonPrograms {
			return f.programs, nil
		}
		return f.pf, nil
	}
	useTestShortcutChecks(t)
	configPath = func(n string) (string, error) { return f.cfg, nil }
	serviceExists = func(string) (bool, error) { return f.exists, nil }
	eventSourceExists = func(string) (bool, error) { return f.hasEvent, nil }
	runnerLocalSID = func(_ string, slot int) (*windows.SID, bool, error) {
		s := f.sids[slot]
		return s, s != nil, nil
	}
	serviceCheck = func(name, n string) error {
		logf("check")
		if name != "vettid-agent-work" || n != "work" {
			t.Errorf("checked %s for %s", name, n)
		}
		return f.checkErr
	}
	serviceEnable = func(string) (bool, error) {
		if !f.disabled {
			return false, nil
		}
		logf("enable")
		f.disabled = false
		return true, nil
	}
	serviceDisable = func(string) error { logf("disable"); f.disabled = true; return nil }
	serviceStopConfirm = func(string) error { logf("stop"); return f.stopErr }
	sweepRunners = func(_ string, sids map[int]*windows.SID) (int, error) {
		logf("sweep %d", len(sids))
		for _, sid := range sids {
			f.touched = append(f.touched, sid.String())
		}
		if f.sweepMakesState {
			_ = os.Mkdir(f.state(), 0o755)
		}
		return 1, f.sweepErr
	}
	taskDenyRemove = func(sid *windows.SID) error {
		logf("undeny %d", slotOf(sid))
		f.touched = append(f.touched, sid.String())
		if slotOf(sid) == 1 {
			return f.denyErr
		}
		return nil
	}
	// The name is on the hidden list, unless the removal took it off
	// before it met the replacement (unhidden).
	runnerHidden = func(string) (bool, error) { return !f.unhidden, f.hiddenErr }
	runnerRemove = func(_ string, slot int, sid *windows.SID) error {
		logf("remove %d", slot)
		// By its SID; one gone by its name, by the SID recorded.
		want := f.sids[slot]
		if want == nil {
			want = f.rec[slot]
		}
		if want == nil || !sid.Equals(want) {
			t.Errorf("slot %d removed by %v, not its SID", slot, sid)
		}
		if slot == 1 && f.sids[slot] != nil {
			if f.removeErr != nil {
				return f.removeErr
			}
			if f.replaceOnRemove != nil {
				if f.removed == nil {
					f.removed = map[string]bool{}
				}
				f.removed[sid.String()] = true
				f.sids[1] = f.replaceOnRemove
				if f.replacedThenFree {
					delete(f.sids, 1)
				}
				return fmt.Errorf("%w: another SID", runner.ErrNotMade)
			}
			if f.removed == nil {
				f.removed = map[string]bool{}
			}
			f.removed[sid.String()] = true
		}
		return nil
	}
	serviceRights = func(*windows.SID) error { logf("rights"); return nil }
	serviceRightsBack = func(*windows.SID) error { logf("rights-back"); return nil }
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
		if f.stateErr != nil {
			return f.stateErr
		}
		return os.RemoveAll(f.state())
	}
	agentFolderRevoke = func(string) error { logf("revoke"); return nil }
	sharesRead = func(state string, _ *windows.SID) ([]share.Record, error) {
		if state != f.state() {
			t.Errorf("shares read from %s, not the state folder", state)
		}
		if f.sharesErr != nil {
			return nil, f.sharesErr
		}
		if _, err := os.Lstat(state); errors.Is(err, os.ErrNotExist) {
			return nil, nil // as readShares: no state folder, no record
		}
		var rs []share.Record
		for _, d := range f.shares {
			rs = append(rs, share.Record{Folder: d, State: share.Final})
		}
		return rs, nil
	}
	member, _ := windows.StringToSid("S-1-5-21-1-2-3-1001")
	shareMember = func(string) (*windows.SID, error) { return member, nil }
	shareOwn = func() ([]string, error) { return nil, nil }
	shareRetries = []time.Duration{0, 0, 0}
	shareUndo = func(folder string, a share.Accounts, _ []string, _ time.Time) (bool, error) {
		logf("unshare %s", filepath.Base(folder))
		// Only the recorded SIDs, or none for a slot: never another.
		for i, r := range a.Runners {
			if r == nil {
				continue
			}
			f.touched = append(f.touched, r.String())
			if want := f.rec[i+1]; want == nil || !r.Equals(want) {
				t.Errorf("%s unshared for slot %d's %v, not the recorded %v", folder, i+1, r, want)
			}
		}
		if !a.Member.Equals(member) {
			t.Errorf("%s unshared for the member %v", folder, a.Member)
		}
		if f.busy[folder] > 0 {
			f.busy[folder]--
			return false, windows.ERROR_SHARING_VIOLATION
		}
		return !f.noEntries[folder], f.shareErr[folder]
	}
	profileDelete = func(string, *windows.SID, time.Duration) error { logf("profile"); return nil }
	progDir := filepath.Join(f.pf, "VettID", "work")
	sharesLeftRead = func(dir string) (*sharesLeft, error) {
		if dir != progDir {
			t.Errorf("the list of shares left read from %s", dir)
		}
		f.leftReads++
		if f.leftReadErr != nil {
			return nil, f.leftReadErr
		}
		if f.left == nil {
			return nil, nil
		}
		c := *f.left
		c.Folders = append([]string{}, f.left.Folders...)
		return &c, nil
	}
	sharesLeftWrite = func(dir string, l *sharesLeft) error {
		if dir != progDir {
			t.Errorf("the list of shares left written in %s", dir)
		}
		if f.leftWriteErr != nil {
			return f.leftWriteErr
		}
		f.leftWrites++
		if len(l.Folders) == 0 {
			f.left = nil
			return nil
		}
		c := *l
		c.Folders = append([]string{}, l.Folders...)
		f.left = &c
		return nil
	}
	sharesLeftRemove = func(string) error { logf("unlist"); f.left = nil; return nil }
	sharesLeftAside = func(dir string) (string, error) {
		if f.asideErr != nil {
			return "", f.asideErr
		}
		f.aside, f.leftReadErr, f.left = true, nil, nil
		return filepath.Join(dir, asideSharesLeftName), nil
	}
	sidThere = func(sid *windows.SID) (bool, error) { return f.sidsThere[sid.String()], f.sidThereErr }
	oldRetries := recordRetries
	t.Cleanup(func() { recordRetries = oldRetries })
	recordRetries = []time.Duration{0, 0, 0}
	recordRead = func(dir string) (map[int]*windows.SID, error) {
		f.recReads++
		if f.recBusy > 0 {
			f.recBusy--
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, sidRecordName), windows.ERROR_SHARING_VIOLATION)
		}
		if f.recErr != nil {
			return nil, f.recErr
		}
		if _, err := os.Lstat(filepath.Join(dir, sidRecordName)); f.rec == nil || err != nil {
			return nil, errNoRecord
		}
		return f.rec, nil
	}
	// The same lookup as sidThere's, with the name an account has now.
	// A failing lookup fails for the SIDs that no account has by its
	// name, as the fixture's lookups by name do not fail.
	sidAccount = func(sid *windows.SID) (string, bool, error) {
		if f.removed[sid.String()] {
			switch {
			case f.lookupAfterRemove != nil:
				return "", false, f.lookupAfterRemove
			case f.renameOnRemove:
				return `PC\moved`, true, nil
			}
			return "", false, nil
		}
		byName := false
		for _, l := range f.sids {
			byName = byName || l.Equals(sid)
		}
		if f.sidAccountErr != nil && !byName {
			return "", false, f.sidAccountErr
		}
		if f.sidThereErr != nil && !byName {
			return "", false, f.sidThereErr
		}
		if now, ok := f.named[sid.String()]; ok {
			return now, true, nil
		}
		if f.sidsThere[sid.String()] {
			return `PC\renamed`, true, nil
		}
		return "", false, nil
	}
	runnerRights = func(sid *windows.SID) error { logf("unright %s", sid); return f.rightsErr }
	sharesAsideThere = func(string) []string { return f.asideThere }
	uninstallShareLock = func(string) (func() error, error) {
		if f.shareLocked {
			return nil, ErrShareLocked
		}
		return func() error { return nil }, nil
	}
	return f
}

func (f *fakeUninstall) forget(string) (string, error) {
	f.log = append(f.log, "forget")
	if f.forgetMakesState {
		_ = os.Mkdir(f.state(), 0o755)
	}
	return "Forgotten.", f.forgetErr
}

func (f *fakeUninstall) programThere() bool {
	_, err := os.Lstat(filepath.Join(f.pf, "VettID", "work"))
	return err == nil
}

// A member-check service an interrupted install left is removed while
// the install lock is held; one that can't be is named as left.
func TestUninstallRemovesLeftCheck(t *testing.T) {
	f := newFakeUninstall(t)
	if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil {
		t.Fatalf("Uninstall: %v (left %v)", err, u.Left)
	}
	if want := "lock check forget disable stop sweep 2 remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 remove 2 undeny 2 unright S-1-5-21-1-2-3-2002 rights delete event revoke profile"; len(f.leftCheckAt) != 1 || f.leftCheckAt[0] != want {
		t.Errorf("removed after %q, want after %q, before the unlock", f.leftCheckAt, want)
	}
	f = newFakeUninstall(t)
	f.leftCheckErr = errors.New("vettid-agent-member-check-0123456789abcdef: not the connector's member check, so it is left alone")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) || len(u.Left) != 1 || !strings.Contains(u.Left[0], "a member-check service (vettid-agent-member-check-0123456789abcdef: not") {
		t.Errorf("Uninstall: %v, left %q", err, u.Left)
	}
	// One deleted but still listed is a note, not something left.
	f = newFakeUninstall(t)
	f.leftCheckNote = "The member-check service x was deleted and its process has ended, but Windows still lists it"
	u, err = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil || len(u.Left) != 0 || len(u.Notes) != 1 || u.Notes[0] != f.leftCheckNote {
		t.Errorf("still listed: %v, left %q, notes %q", err, u.Left, u.Notes)
	}
}

func TestUninstallOrder(t *testing.T) {
	f := newFakeUninstall(t)
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil {
		t.Fatalf("Uninstall: %v (left %v)", err, u.Left)
	}
	want := "lock check forget disable stop sweep 2 remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 remove 2 undeny 2 unright S-1-5-21-1-2-3-2002 rights delete event revoke profile unlock"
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

// A state folder is removed after forget, the stop and the sweep, and
// before the accounts and the service.
func TestUninstallState(t *testing.T) {
	f := newFakeUninstall(t)
	if err := os.Mkdir(filepath.Join(filepath.Dir(f.cfg), "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "forget disable stop sweep 2 state remove 1 undeny 1 unright S-1-5-21-1-2-3-2001") {
		t.Errorf("steps: %s", got)
	}
	// The state folder is gone, and its runs folder with it: no note.
	if notes := strings.Join(u.Notes, "\n"); strings.Contains(notes, "runs folder") {
		t.Errorf("a note on the runs folder of a state folder removed:\n%s", notes)
	}

	// A state folder with no service: nothing can delete its keys.
	f = newFakeUninstall(t)
	f.exists = false
	if err := os.Mkdir(filepath.Join(filepath.Dir(f.cfg), "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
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
		{"forget", func(f *fakeUninstall) { f.forgetErr = errors.New("no answer") }, "lock check forget unlock", "deleted the pairing's keys"},
		{"stop", func(f *fakeUninstall) { f.stopErr = errors.New("still running") }, "lock check forget disable stop unlock", "confirmed stopped"},
		{"sweep", func(f *fakeUninstall) { f.sweepErr = errors.New("process 7 not ended") }, "lock check forget disable stop sweep 2 unlock", "process 7"},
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

// Past the sweep, a failure is named and the rest goes on. An account
// that can't be deleted keeps its deny entries; one deleted whose deny
// entries can't be taken off keeps the record, and a rerun takes them off
// by its SID.
func TestUninstallLeft(t *testing.T) {
	f := newFakeUninstall(t)
	f.removeErr = errors.New("access denied")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) {
		t.Fatalf("Uninstall: %v", err)
	}
	want := "lock check forget disable stop sweep 2 remove 1 remove 2 undeny 2 unright S-1-5-21-1-2-3-2002 rights delete event revoke profile unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	left := strings.Join(u.Left, "\n")
	for _, s := range []string{"S-1-5-21-1-2-3-2001), with its rights and scheduled-task deny entries (access denied)", sidRecordName + " (kept while a run account is left)"} {
		if !strings.Contains(left, s) {
			t.Errorf("left does not say %q:\n%s", s, left)
		}
	}
	if strings.Contains(left, "the program folder") {
		t.Errorf("the program folder said left as well as the record:\n%s", left)
	}
	// The record stays with the account left, for a later uninstall.
	if !f.programThere() {
		t.Error("the program folder, with the record, is gone")
	}

	f = newFakeUninstall(t)
	f.denyErr = errors.New("a task file refused")
	u, err = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) || !strings.Contains(strings.Join(u.Left, "\n"), "S-1-5-21-1-2-3-2001), which is deleted; the record of the run accounts' SIDs is kept, so that uninstall run again removes them (a task file refused)") || !f.programThere() {
		t.Fatalf("deny entries refused: %v, %q", err, u.Left)
	}
	delete(f.sids, 1)
	f.log, f.denyErr = nil, nil
	if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil || f.programThere() {
		t.Fatalf("rerun: %v, %q", err, u.Left)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "undeny 1 unright S-1-5-21-1-2-3-2001 remove 1") {
		t.Errorf("rerun steps: %s", got)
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
			"lock check forget disable stop sweep 2 state-overwrite remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 remove 2 undeny 2 unright S-1-5-21-1-2-3-2002 rights delete event revoke profile unlock", "no answer"},
		{"no service", func(f *fakeUninstall) { f.exists = false },
			"lock sweep 2 state-overwrite remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 remove 2 undeny 2 unright S-1-5-21-1-2-3-2002 rights event revoke profile unlock", "its service is not there"},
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
	if err != nil || u.Overwritten || u.NotForgotten != "" || !strings.Contains(strings.Join(f.log, " "), " sweep 2 state remove 1 undeny") {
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
	// Beside it, a plain file: overwritten and removed all the same.
	other := filepath.Join(tree2, "z-state.bin")
	if err := os.WriteFile(other, secret, 0o644); err != nil {
		t.Fatal(err)
	}
	op, _ := windows.UTF16PtrFromString(other)
	kept2, err := windows.CreateFile(op, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(kept2)
	if err := removeTree(tree2, owner, true); err == nil || !strings.Contains(err.Error(), "2 names") {
		t.Errorf("a hard link: %v", err)
	}
	if b, err := os.ReadFile(outside); err != nil || !bytes.Equal(b, secret) {
		t.Errorf("the other name's file was changed: %q, %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(tree2, "link.bin")); err != nil {
		t.Errorf("the hard link's name: %v", err)
	}
	if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the plain file beside it: %v", err)
	}
	if _, err := windows.Seek(kept2, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := windows.ReadFile(kept2, got, &n, nil); err != nil || !bytes.Equal(got[:n], make([]byte, n)) || int(n) != len(secret) {
		t.Errorf("the plain file beside it was not overwritten: %q, %v", got[:n], err)
	}
}

// A rerun after a stop at the sweep: the first run left the service
// disabled; the rerun sets it to start on demand for forget, and goes
// through.
func TestUninstallRerun(t *testing.T) {
	f := newFakeUninstall(t)
	f.sweepErr = errors.New("process 7 not ended")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallStopped) || errors.Is(err, ErrKeysNotDeleted) || !u.Forgotten || !u.Disabled {
		t.Fatalf("first run: %v, Forgotten %v, Disabled %v", err, u.Forgotten, u.Disabled)
	}
	f.log, f.sweepErr = nil, nil
	u, err = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil {
		t.Fatalf("rerun: %v (left %v)", err, u.Left)
	}
	want := "lock check enable forget disable stop sweep 2 remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 remove 2 undeny 2 unright S-1-5-21-1-2-3-2002 rights delete event revoke profile unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("rerun steps\n got %s\nwant %s", got, want)
	}

	// A forget that fails after the start was enabled for it: disabled
	// again, and the stop says the keys are why.
	f = newFakeUninstall(t)
	f.disabled, f.forgetErr = true, errors.New("no answer")
	_, err = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrKeysNotDeleted) {
		t.Errorf("forget failed: %v", err)
	}
	if got := strings.Join(f.log, " "); got != "lock check enable forget disable unlock" || !f.disabled {
		t.Errorf("forget failed: steps %s, disabled %v", got, f.disabled)
	}
}

// A state folder that can't be removed keeps the service and what it
// needs to start, for a rerun's forget; the accounts go. The rerun
// finishes.
func TestUninstallStateKept(t *testing.T) {
	f := newFakeUninstall(t)
	if err := os.Mkdir(f.state(), 0o755); err != nil {
		t.Fatal(err)
	}
	f.stateErr = errors.New("a file refused")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) {
		t.Fatalf("Uninstall: %v", err)
	}
	want := "lock check forget disable stop sweep 2 state remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 remove 2 undeny 2 unright S-1-5-21-1-2-3-2002 unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	if left := strings.Join(u.Left, "\n"); !strings.Contains(left, "a file refused") || !strings.Contains(left, "kept, disabled, so that uninstall can be run again") {
		t.Errorf("left:\n%s", left)
	}
	if !f.programThere() {
		t.Error("the program folder was removed")
	}
	if _, err := os.Lstat(f.cfg); err != nil {
		t.Errorf("the configuration file: %v", err)
	}
	if notes := strings.Join(u.Notes, "\n"); !strings.Contains(notes, runsEntriesNote(false)) {
		t.Errorf("the note on the runs folder's entries, the run accounts deleted:\n%s", notes)
	}
	// Run again, the accounts gone by their names: what is left of them
	// is removed again by the SIDs recorded, changing nothing.
	f.log, f.stateErr = nil, nil
	f.sids = map[int]*windows.SID{}
	if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil {
		t.Fatalf("rerun: %v (left %v)", err, u.Left)
	}
	want = "lock check enable forget disable stop sweep 2 state undeny 1 unright S-1-5-21-1-2-3-2001 remove 1 undeny 2 unright S-1-5-21-1-2-3-2002 remove 2 rights delete event revoke profile unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("rerun steps\n got %s\nwant %s", got, want)
	}
}

// A state folder kept while a run account is left too: the note on the
// runs folder's entries says the accounts are not all deleted.
func TestUninstallStateKeptAccountLeft(t *testing.T) {
	f := newFakeUninstall(t)
	if err := os.Mkdir(f.state(), 0o755); err != nil {
		t.Fatal(err)
	}
	f.stateErr = errors.New("a file refused")
	f.removeErr = errors.New("a deny entry refused")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) {
		t.Fatalf("Uninstall: %v", err)
	}
	notes := strings.Join(u.Notes, "\n")
	if !strings.Contains(notes, runsEntriesNote(true)) || strings.Contains(notes, runsEntriesNote(false)) {
		t.Errorf("the note on the runs folder's entries, a run account left:\n%s", notes)
	}
}

// A state folder made by forget's own start is looked up again, and
// removed.
func TestUninstallStateFromForget(t *testing.T) {
	f := newFakeUninstall(t)
	f.forgetMakesState = true
	if _, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "sweep 2 state remove 1 undeny 1 unright S-1-5-21-1-2-3-2001") {
		t.Errorf("steps: %s", got)
	}
	if _, err := os.Lstat(f.state()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the state folder: %v", err)
	}
}

// A service of the name that is not install's is not touched.
func TestUninstallServiceNotOurs(t *testing.T) {
	f := newFakeUninstall(t)
	f.checkErr = errors.New(`it runs "C:\other.exe"`)
	_, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget, KeysOverwrite: true})
	if !errors.Is(err, ErrUninstallStopped) || !strings.Contains(err.Error(), "not as install makes it") {
		t.Errorf("Uninstall: %v", err)
	}
	if got := strings.Join(f.log, " "); got != "lock check unlock" {
		t.Errorf("steps: %s", got)
	}
}

// A link in place of the program folder is not followed: the record of
// the run accounts' SIDs in it can't be inspected, so no run account and
// nothing in the folder is touched; the rest is removed.
func TestUninstallProgramFolderLink(t *testing.T) {
	f := newFakeUninstall(t)
	dir := filepath.Join(f.pf, "VettID", "work")
	target := t.TempDir()
	keep := filepath.Join(target, programName)
	if err := os.WriteFile(keep, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", dir, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	// The record in it can't be trusted: no run account is touched, and
	// nothing in the folder either.
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) || !strings.Contains(u.RecordUnread, "can't be inspected") || !strings.Contains(u.RecordUnread, "is a link") || len(u.Untouched) != 2 {
		t.Errorf("Uninstall: %v, %q, %+v", err, u.RecordUnread, u.Untouched)
	}
	if got := strings.Join(f.log, " "); got != "lock check forget disable stop rights delete event revoke profile unlock" {
		t.Errorf("steps: %s", got)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("the link's target was changed: %v", err)
	}
	os.Remove(dir)
}

// A state folder seen only at the second lookup, with no forget: never
// overwritten without the flag; the uninstall stops before the state and
// the accounts. With the flag, it is overwritten.
func TestUninstallStateAppears(t *testing.T) {
	f := newFakeUninstall(t)
	f.exists, f.sweepMakesState = false, true
	_, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallStopped) || !errors.Is(err, ErrKeysNotDeleted) || !strings.Contains(err.Error(), "no service deleted") {
		t.Errorf("Uninstall: %v", err)
	}
	if got := strings.Join(f.log, " "); got != "lock sweep 2 unlock" {
		t.Errorf("steps: %s", got)
	}
	if _, err := os.Lstat(f.state()); err != nil {
		t.Errorf("the state folder: %v", err)
	}
	f.log = nil
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget, KeysOverwrite: true})
	if err != nil || !u.Overwritten {
		t.Fatalf("with the flag: %v, Overwritten %v (left %v)", err, u.Overwritten, u.Left)
	}
	if got := strings.Join(f.log, " "); !strings.HasPrefix(got, "lock sweep 2 state-overwrite remove 1 undeny 1 unright S-1-5-21-1-2-3-2001") {
		t.Errorf("with the flag: steps %s", got)
	}
}

// A service that can't be deleted keeps what a rerun's forget needs:
// its grant back, its event source, configuration and program. A plain
// rerun then finishes.
func TestUninstallDeleteFails(t *testing.T) {
	f := newFakeUninstall(t)
	f.delErr = errors.New("access denied")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) {
		t.Fatalf("Uninstall: %v", err)
	}
	want := "lock check forget disable stop sweep 2 remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 remove 2 undeny 2 unright S-1-5-21-1-2-3-2002 rights delete rights-back unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	left := strings.Join(u.Left, "\n")
	if !strings.Contains(left, "the service vettid-agent-work (access denied)") || !strings.Contains(left, "once the service can be deleted") {
		t.Errorf("left:\n%s", left)
	}
	if !f.programThere() {
		t.Error("the program folder was removed")
	}
	if _, err := os.Lstat(f.cfg); err != nil {
		t.Errorf("the configuration file: %v", err)
	}
	f.log, f.delErr = nil, nil
	f.sids = map[int]*windows.SID{}
	if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil {
		t.Fatalf("rerun: %v (left %v)", err, u.Left)
	}
	want = "lock check enable forget disable stop sweep 2 undeny 1 unright S-1-5-21-1-2-3-2001 remove 1 undeny 2 unright S-1-5-21-1-2-3-2002 remove 2 rights delete event revoke profile unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("rerun steps\n got %s\nwant %s", got, want)
	}
}

// No service, and a state folder that can't be removed (with the flag):
// nothing is kept for a forget, so the rest goes on.
func TestUninstallNoServiceStateRefused(t *testing.T) {
	f := newFakeUninstall(t)
	f.exists = false
	if err := os.Mkdir(f.state(), 0o755); err != nil {
		t.Fatal(err)
	}
	f.stateErr = errors.New("a file refused")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget, KeysOverwrite: true})
	if !errors.Is(err, ErrUninstallLeft) {
		t.Fatalf("Uninstall: %v", err)
	}
	want := "lock sweep 2 state-overwrite remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 remove 2 undeny 2 unright S-1-5-21-1-2-3-2002 rights event revoke profile unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	if !strings.Contains(strings.Join(u.Left, "\n"), "whose keys may not all be overwritten (a file refused)") {
		t.Errorf("left: %v", u.Left)
	}
	if f.programThere() {
		t.Error("the program folder is still there")
	}
}

// A record of the run accounts' SIDs that can't be read vouches for no
// account: both are left as they are, named, and the rest goes, the
// record too (the lead's decision 1, GC #36369); the outcome is its own,
// also with no account under either name, so it is never a plain
// success. One held open by another program is read again for a few
// seconds first. One there is kept while a run account is left.
func TestUninstallRecord(t *testing.T) {
	for _, accounts := range []bool{true, false} {
		f := newFakeUninstall(t)
		if !accounts {
			f.sids = map[int]*windows.SID{}
		}
		path := filepath.Join(f.pf, "VettID", "work", sidRecordName)
		// As the reader words it: the path first.
		f.recErr = errors.New(path + ": it is owned by S-1-5-21-9")
		u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
		if !errors.Is(err, ErrAccountsUntouched) || len(u.Left) > 0 || u.RecordUnread != path+" can't be read (it is owned by S-1-5-21-9)" || len(u.Untouched) != len(f.sids) {
			t.Errorf("an unreadable record (accounts %v): %v, %q, %q, %+v", accounts, err, u.Left, u.RecordUnread, u.Untouched)
		}
		if got := strings.Join(f.log, " "); got != "lock check forget disable stop rights delete event revoke profile unlock" {
			t.Errorf("steps: %s", got)
		}
		if f.programThere() {
			t.Error("the record is still there")
		}
	}
	// Held open briefly: read again, and trusted.
	f := newFakeUninstall(t)
	f.recBusy = 2
	if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil || f.recReads != 3 {
		t.Errorf("held open briefly: %v (%d reads, left %q)", err, f.recReads, u.Left)
	}
	// Held open throughout: not trusted, after the retries.
	f = newFakeUninstall(t)
	f.recBusy = 100
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrAccountsUntouched) || f.recReads != 1+len(recordRetries) || !strings.Contains(u.RecordUnread, "can't be read (") || len(u.Untouched) != 2 {
		t.Errorf("held open throughout: %v (%d reads), %q, %+v", err, f.recReads, u.RecordUnread, u.Untouched)
	}
	saved := recordRead
	t.Cleanup(func() { recordRead = saved })

	f = newFakeUninstall(t)
	recordRead = func(string) (map[int]*windows.SID, error) { return f.sids, nil }
	rec := filepath.Join(f.pf, "VettID", "work", sidRecordName)
	if err := os.WriteFile(rec, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.removeErr = errors.New("a task file refused")
	u, err = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) || !strings.Contains(strings.Join(u.Left, "\n"), sidRecordName+" (kept while a run account is left)") {
		t.Errorf("a run account left: %v, %v", err, u.Left)
	}
	if _, err := os.Lstat(rec); err != nil {
		t.Errorf("the record: %v", err)
	}
	// With every run account gone, it goes with the program.
	f = newFakeUninstall(t)
	recordRead = func(string) (map[int]*windows.SID, error) { return f.sids, nil }
	rec = filepath.Join(f.pf, "VettID", "work", sidRecordName)
	if err := os.WriteFile(rec, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(rec); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the record: %v", err)
	}
}

// An upgrade's hold in the program folder goes with a completed
// uninstall, and is kept while anything else is left.
func TestUninstallUpgradeHold(t *testing.T) {
	f := newFakeUninstall(t)
	hold := filepath.Join(f.pf, "VettID", "work", channel.UpgradeHoldName)
	if err := os.WriteFile(hold, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.delErr = errors.New("access denied")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(hold); err != nil {
		t.Errorf("the hold went while the service is kept: %v (left %v)", err, u.Left)
	}
	f.log, f.delErr = nil, nil
	f.sids = map[int]*windows.SID{}
	if _, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(hold); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the hold after a completed uninstall: %v", err)
	}
}

// A link in place of VettID above a missing pairing folder is not "no
// record": the record can't be trusted, so no run account is touched,
// and that is said.
func TestUninstallRecordAncestor(t *testing.T) {
	f := newFakeUninstall(t)
	vettid := filepath.Join(f.pf, "VettID")
	if err := os.RemoveAll(vettid); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", vettid, t.TempDir()).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	t.Cleanup(func() { os.Remove(vettid) })
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrAccountsUntouched) || !strings.Contains(u.RecordUnread, "can't be inspected") || len(u.Untouched) != 2 {
		t.Errorf("Uninstall: %v, %q, %+v, %q", err, u.RecordUnread, u.Untouched, u.Left)
	}
	if got := strings.Join(f.log, " "); strings.Contains(got, "sweep") || strings.Contains(got, "undeny") || strings.Contains(got, "remove") {
		t.Errorf("steps: %s", got)
	}
}

// With no service and no state at first, a second lookup that can't be
// read stops the uninstall before accounts, config or program are
// removed: the keys may be there, and no one deleted them.
func TestUninstallSecondLookupErr(t *testing.T) {
	f := newFakeUninstall(t)
	f.exists = false
	saved := stateLook
	t.Cleanup(func() { stateLook = saved })
	calls := 0
	stateLook = func(state string) (bool, error) {
		calls++
		if calls == 2 {
			return false, errors.New("whether the state folder is there could not be read: access denied")
		}
		return saved(state)
	}
	_, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallStopped) || !strings.Contains(err.Error(), "no service deleted the pairing's keys") {
		t.Fatalf("Uninstall: %v", err)
	}
	if got := strings.Join(f.log, " "); strings.Contains(got, "remove ") || strings.Contains(got, "revoke") {
		t.Errorf("removed after an inconclusive lookup: %s", got)
	}
	if !f.programThere() {
		t.Error("the program folder went")
	}
}

// What an upgrade left in the program folder goes with it; other names
// are not taken for leftovers.
func TestUninstallUpgradeLeftovers(t *testing.T) {
	f := newFakeUninstall(t)
	dir := filepath.Join(f.pf, "VettID", "work")
	for _, n := range []string{programName + ".new", programName + ".old", launcherName + ".old-0a1b2c3d"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil {
		t.Fatal(err)
	}
	if f.programThere() {
		t.Error("the program folder is still there")
	}
	for name, want := range map[string]bool{
		programName + ".new": true, programName + ".old": true, launcherName + ".old-0a1b2c3d": true,
		strings.ToUpper(programName) + ".OLD": true,
		programName + ".old-0a1b2c3":          false, programName + ".old-0a1b2c3g": false,
		programName + ".bak": false, "other.exe.old": false, programName: false,
	} {
		if got := isUpgradeLeftover(name); got != want {
			t.Errorf("isUpgradeLeftover(%q) = %v", name, got)
		}
	}
}

// Uninstall removes the pairing's Start menu shortcuts (and a .new left by
// a refresh), keeps another pairing's, and removes the VettID folder once
// it is empty.
func TestUninstallShortcuts(t *testing.T) {
	f := newFakeUninstall(t)
	cuts := filepath.Join(f.programs, shortcutsFolderName)
	if err := os.MkdirAll(cuts, 0o755); err != nil {
		t.Fatal(err)
	}
	ours := shortcutPaths("work", cuts)
	other := shortcutPaths("home", cuts)
	writeAll := func(ps ...string) {
		for _, p := range ps {
			if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeAll(append(append([]string{ours[0] + ".new"}, ours...), other...)...)
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range append([]string{ours[0] + ".new"}, ours...) {
		gone(t, p)
	}
	for _, p := range other {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("another pairing's shortcut: %v", err)
		}
	}
	for _, p := range ours {
		if !slices.Contains(u.Removed, "the Start menu shortcut "+p) {
			t.Errorf("%s not named as removed: %q", p, u.Removed)
		}
	}
	if len(u.Left) != 0 || slices.Contains(u.Removed, "the Start menu folder "+cuts) {
		t.Errorf("left %q, removed %q", u.Left, u.Removed)
	}

	// The last pairing's: the folder goes too.
	f = newFakeUninstall(t)
	cuts = filepath.Join(f.programs, shortcutsFolderName)
	if err := os.MkdirAll(cuts, 0o755); err != nil {
		t.Fatal(err)
	}
	writeAll(shortcutPaths("work", cuts)...)
	if u, err = Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil {
		t.Fatal(err)
	}
	gone(t, cuts)
	if !slices.Contains(u.Removed, "the Start menu folder "+cuts) {
		t.Errorf("removed %q", u.Removed)
	}
}

func TestShortcutPaths(t *testing.T) {
	got := shortcutPaths("work", `C:\S`)
	want := []string{`C:\S\Pair work.lnk`, `C:\S\Forget work.lnk`}
	if !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// useTestShortcutChecks takes the Start menu's checks off for a test's
// folders and shortcut files, which this account made (so they are not
// administrator-only, and it can't make them Administrators'), and whose
// parent may not be there.
func useTestShortcutChecks(t *testing.T) {
	p, c, s, f := checkShortcutsParent, shortcutsFolderCheck, shortcutSDDL, checkShortcutFile
	t.Cleanup(func() { checkShortcutsParent, shortcutsFolderCheck, shortcutSDDL, checkShortcutFile = p, c, s, f })
	checkShortcutsParent = func(string) error { return nil }
	shortcutsFolderCheck = func(string, windows.Handle) error { return nil }
	shortcutSDDL = testFileSDDL
	checkShortcutFile = func(string) error { return nil }
}

// The real checks refuse a Start menu folder, and a folder above it,
// that this account made: it may change them.
func TestShortcutChecksRefuse(t *testing.T) {
	dir := t.TempDir()
	// The programs folder: its own refusal, whose text never says to
	// remove it.
	err := checkShortcutsParent(dir)
	if !errors.Is(err, ErrProgramsFolder) || errors.Is(err, ErrSharedFolder) || !strings.Contains(err.Error(), "lets someone other than an administrator add to it or change its permissions") {
		t.Errorf("the folder above: %v", err)
	}
	if r := Refusal(err, "agent"); !strings.Contains(r, "don't remove the Start menu folder") || !strings.Contains(r, "compare the permissions of the folder named") || !strings.Contains(r, dir) {
		t.Errorf("its text: %s", r)
	}
	if r := Refusal(fmt.Errorf("%w: C:\\x is a link or junction", ErrProgramsLink), "agent"); !strings.Contains(r, "is a link or junction (C:\\x is a link or junction)") || !strings.Contains(r, "find out why the folder named is one") {
		t.Errorf("a link's text: %s", r)
	}
	// One not there: its own refusal, not a failure to run again.
	missing := filepath.Join(dir, "missing")
	if err := checkShortcutsParent(missing); !errors.Is(err, ErrProgramsMissing) || errors.Is(err, errFolderUnchecked) || !strings.Contains(err.Error(), missing+" is not there") {
		t.Errorf("a folder not there: %v", err)
	}
	if r := Refusal(fmt.Errorf("%w: x", ErrSharedFolder), "agent"); !strings.Contains(r, "remove it") {
		t.Errorf("the VettID folder's text: %s", r)
	}
	f := filepath.Join(dir, "file")
	if err := os.WriteFile(f, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkShortcutsParent(f); !errors.Is(err, ErrProgramsLink) || !errors.Is(err, errProgramsNotFolder) || !strings.Contains(err.Error(), f+" is not a folder") {
		t.Errorf("the folder above, a file: %v", err)
	} else if r := Refusal(err, "agent"); !strings.HasPrefix(r, "Windows' Start menu folder shared by every user, or a folder above it, is a file, not a folder ("+f+" is not a folder).") {
		t.Errorf("a file's text: %s", r)
	}

	// The VettID folder, the folders above it taken as checked.
	p := checkShortcutsParent
	defer func() { checkShortcutsParent = p }()
	checkShortcutsParent = func(string) error { return nil }
	if _, err := holdShortcuts(dir); !errors.Is(err, ErrSharedFolder) {
		t.Errorf("the VettID folder: %v", err)
	}
	if _, err := holdShortcuts(f); !errors.Is(err, ErrSharedFolder) || !strings.Contains(err.Error(), "is a link or not a folder") {
		t.Errorf("a file: %v", err)
	}
	// The folders above refused: the VettID folder is not opened.
	checkShortcutsParent = func(string) error { return fmt.Errorf("%w: x", ErrProgramsFolder) }
	if _, err := holdShortcuts(dir); !errors.Is(err, ErrProgramsFolder) {
		t.Errorf("the folders above refused: %v", err)
	}
}

// Uninstall touches nothing in a Start menu folder it can't hold as
// administrator-only, and names it.
func TestUninstallShortcutsFolderRefused(t *testing.T) {
	f := newFakeUninstall(t)
	cuts := filepath.Join(f.programs, shortcutsFolderName)
	if err := os.MkdirAll(cuts, 0o755); err != nil {
		t.Fatal(err)
	}
	ours := shortcutPaths("work", cuts)
	for _, p := range ours {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		what string
		set  func()
	}{
		{"the VettID folder", func() {
			shortcutsFolderCheck = func(string, windows.Handle) error { return fmt.Errorf("%w: not administrator-only", ErrSharedFolder) }
		}},
		{"a folder above it", func() {
			checkShortcutsParent = func(string) error { return fmt.Errorf("%w: above, a junction", ErrProgramsFolder) }
		}},
	} {
		useTestShortcutChecks(t)
		c.set()
		u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
		for _, p := range ours {
			if _, err := os.Lstat(p); err != nil {
				t.Errorf("%s: %s was touched: %v", c.what, p, err)
			}
		}
		if !slices.ContainsFunc(u.Left, func(s string) bool { return strings.Contains(s, "so nothing in it was touched") }) {
			t.Errorf("%s: left %q", c.what, u.Left)
		}
	}
}

// A shortcut already at its path when install writes it (CREATE_NEW:
// ERROR_FILE_EXISTS) is not the install's: the rollback removes what the
// install made, and that file stays as it was.
func TestMakeShortcutsKeepsExisting(t *testing.T) {
	f := newFakeUninstall(t)
	prog := t.TempDir()
	if err := os.WriteFile(filepath.Join(prog, programName), []byte("program"), 0o644); err != nil {
		t.Fatal(err)
	}
	cuts := filepath.Join(f.programs, shortcutsFolderName)
	ps := shortcutPaths("work", cuts)
	for i, p := range ps {
		t.Run(filepath.Base(p), func(t *testing.T) {
			os.RemoveAll(cuts)
			if err := os.Mkdir(cuts, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("someone's"), 0o644); err != nil {
				t.Fatal(err)
			}
			m, err := makeShortcuts("work", prog)
			if !errors.Is(err, windows.ERROR_FILE_EXISTS) || m.madeFolder || !slices.Equal(m.files, ps[:i]) {
				t.Fatalf("made %+v, %v", m, err)
			}
			if err := removeShortcuts(m); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(p); err != nil || string(b) != "someone's" {
				t.Errorf("the file there already: %q, %v", b, err)
			}
			for _, q := range ps[:i] {
				gone(t, q)
			}
			if _, err := os.Lstat(cuts); err != nil {
				t.Errorf("the folder, not made by it: %v", err)
			}
		})
	}
}

// A rollback removes the shortcuts made and a VettID folder it made, even
// when no shortcut was written; a folder it did not make is kept.
func TestRemoveShortcutsMadeFolder(t *testing.T) {
	useTestShortcutChecks(t)
	for _, c := range []struct {
		what       string
		madeFolder bool
		files      int
	}{{"the folder only", true, 0}, {"the folder and one shortcut", true, 1}, {"a shortcut in a folder kept", false, 2}} {
		t.Run(c.what, func(t *testing.T) {
			folder := filepath.Join(t.TempDir(), shortcutsFolderName)
			if err := os.Mkdir(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			m := madeShortcuts{folder: folder, madeFolder: c.madeFolder}
			for _, p := range shortcutPaths("work", folder)[:c.files] {
				if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
				m.files = append(m.files, p)
			}
			if err := removeShortcuts(m); err != nil {
				t.Fatal(err)
			}
			for _, p := range m.files {
				gone(t, p)
			}
			if _, err := os.Lstat(folder); c.madeFolder != errors.Is(err, os.ErrNotExist) {
				t.Errorf("the folder: %v", err)
			}
		})
	}
}

// The real check of the folders above the VettID folder, on folders of an
// administrator's: one that lets Users add a file, add a folder, change
// its permissions or its owner is refused, each alone; so is a junction
// above an administrator-owned folder.
func TestShortcutsParentReal(t *testing.T) {
	requireElevatedInstall(t)
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	root := fmt.Sprintf(`C:\vettid-sc-%x`, b)
	adminOwned := func(path, extra string) {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)" + extra)
		if err != nil {
			t.Fatal(err)
		}
		owner, _, err := sd.Owner()
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	mkdir := func(path, extra string) {
		t.Helper()
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		adminOwned(path, extra)
	}
	mkdir(root, "")
	t.Cleanup(func() {
		os.Remove(filepath.Join(root, "j"))
		if err := os.RemoveAll(root); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})

	ok := filepath.Join(root, "ok")
	mkdir(ok, "")
	if err := checkShortcutsParent(ok); err != nil {
		t.Fatalf("an administrator's folder: %v", err)
	}
	for _, c := range []struct {
		what  string
		right uint32
	}{
		{"add a file", fileAddFile},
		{"add a folder", fileAddSubdirectory},
		{"change its permissions", windows.WRITE_DAC},
		{"change its owner", windows.WRITE_OWNER},
	} {
		d := filepath.Join(root, fmt.Sprintf("m-%x", c.right))
		mkdir(d, fmt.Sprintf("(A;;%#x;;;BU)", c.right))
		if err := checkShortcutsParent(d); !errors.Is(err, ErrProgramsFolder) || !strings.Contains(err.Error(), "add to it or change its permissions") {
			t.Errorf("Users may %s: %v", c.what, err)
		}
	}

	// A junction above an administrator-owned folder.
	real := filepath.Join(root, "real")
	mkdir(real, "")
	mkdir(filepath.Join(real, "leaf"), "")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(root, "j"), real).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
	if err := checkShortcutsParent(filepath.Join(real, "leaf")); err != nil {
		t.Errorf("the folder by its own path: %v", err)
	}
	if err := checkShortcutsParent(filepath.Join(root, "j", "leaf")); !errors.Is(err, ErrProgramsLink) || !strings.Contains(err.Error(), filepath.Join(root, "j")+" is a link or junction") {
		t.Errorf("through a junction: %v", err)
	}

	// The folder above the programs folder (Start Menu): one where Users
	// may add a folder is refused, so no one else can put a new programs
	// folder there; one where they may only add a file is not.
	menuAdd := filepath.Join(root, "menu-add")
	mkdir(menuAdd, "(A;;0x4;;;BU)")
	mkdir(filepath.Join(menuAdd, "progs"), "")
	if err := checkShortcutsParent(filepath.Join(menuAdd, "progs")); !errors.Is(err, ErrProgramsFolder) || !strings.Contains(err.Error(), menuAdd+" lets someone other than an administrator replace it or add a folder to it") {
		t.Errorf("Users may add a folder above it: %v", err)
	}
	menuFile := filepath.Join(root, "menu-file")
	mkdir(menuFile, "(A;;0x2;;;BU)")
	mkdir(filepath.Join(menuFile, "progs"), "")
	if err := checkShortcutsParent(filepath.Join(menuFile, "progs")); err != nil {
		t.Errorf("Users may add only a file above it: %v", err)
	}
}

// A shortcut written again whose check in place fails: the refresh stops,
// says that one was written, and names the one not written again.
func TestRefreshShortcutsCheckFails(t *testing.T) {
	f := newFakeUninstall(t)
	prog := t.TempDir()
	if err := os.WriteFile(filepath.Join(prog, programName), []byte("program"), 0o644); err != nil {
		t.Fatal(err)
	}
	cuts := filepath.Join(f.programs, shortcutsFolderName)
	if err := os.Mkdir(cuts, 0o755); err != nil {
		t.Fatal(err)
	}
	ps := shortcutPaths("work", cuts)
	checkShortcutFile = func(p string) error {
		if p == ps[0] {
			return errors.New("not administrator-only")
		}
		return nil
	}
	put, err := RefreshShortcuts("work", prog)
	if !errors.Is(err, errShortcutUnchecked) || !slices.Equal(put, ps[:1]) || !strings.Contains(err.Error(), ps[1]+" was not written again") {
		t.Errorf("put %q, %v", put, err)
	}
	if _, err := os.Lstat(ps[1]); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the second was written: %v", err)
	}
}

// The run accounts' SIDs are looked up once at the start, and once more
// after the service is stopped; any difference then (an account
// replaced, made or gone by its name meanwhile) stops the uninstall,
// removing nothing more. The snapshot is what every later step uses. Run
// again, it checks the accounts against install's record afresh: one
// replaced, or made with another SID than the record's, is left as it is
// and named, and what is left of the one recorded is removed by its SID;
// one gone, or made with the recorded SID, lets it finish.
func TestUninstallSIDSnapshot(t *testing.T) {
	other := mustSID(t, "S-1-5-21-1-2-3-1999")
	for _, c := range []struct {
		name   string
		before func(f *fakeUninstall, rec map[int]*windows.SID) // before the first run
		change func(f *fakeUninstall, rec map[int]*windows.SID) // after its stop
		want   string
		again  error // the second run's outcome
	}{
		{"replaced", nil, func(f *fakeUninstall, _ map[int]*windows.SID) { f.sids[2] = other },
			"-2 now has the SID S-1-5-21-1-2-3-1999, not", ErrAccountsUntouched},
		{"made with another SID", func(f *fakeUninstall, _ map[int]*windows.SID) { delete(f.sids, 2) },
			func(f *fakeUninstall, _ map[int]*windows.SID) { f.sids[2] = other },
			"-2 is there now (S-1-5-21-1-2-3-1999), and was not when it began", ErrAccountsUntouched},
		{"made with the recorded SID", func(f *fakeUninstall, _ map[int]*windows.SID) { delete(f.sids, 2) },
			func(f *fakeUninstall, rec map[int]*windows.SID) { f.sids[2] = rec[2] },
			"was not when it began", nil},
		{"gone by its name", nil, func(f *fakeUninstall, _ map[int]*windows.SID) { delete(f.sids, 1) },
			"is gone by its name", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeUninstall(t)
			rec := map[int]*windows.SID{}
			for k, v := range f.sids {
				rec[k] = v
			}
			f.rec = rec
			if c.before != nil {
				c.before(f, rec)
			}
			stopped := serviceStopConfirm
			changed := false
			serviceStopConfirm = func(name string) error {
				err := stopped(name)
				if !changed {
					changed = true
					c.change(f, rec)
				}
				return err
			}
			_, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
			if !errors.Is(err, ErrUninstallStopped) || !strings.Contains(err.Error(), "the run accounts changed while this uninstall ran") || !strings.Contains(err.Error(), c.want) || !strings.HasSuffix(err.Error(), ". Nothing more was removed. Run uninstall again: it leaves as it is any account that the record of this install doesn't vouch for, and names it") {
				t.Fatalf("Uninstall: %v", err)
			}
			if got := strings.Join(f.log, " "); got != "lock check forget disable stop unlock" {
				t.Errorf("steps: %s", got)
			}
			if !f.programThere() {
				t.Error("the program folder went")
			}
			if _, err := os.Lstat(f.cfg); err != nil {
				t.Errorf("the configuration file: %v", err)
			}
			// Run again: it finishes, leaving an account the record does
			// not vouch for as it is, by the SIDs it has now and recorded.
			f.log = nil
			u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
			if err != c.again {
				t.Errorf("run again: %v, want %v", err, c.again)
			}
			if c.again != nil {
				if len(u.Untouched) != 1 || u.Untouched[0].SID != other.String() || u.Untouched[0].Now != "" {
					t.Errorf("run again, untouched: %+v", u.Untouched)
				}
				want := "lock check enable forget disable stop sweep 2 remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 undeny 2 unright " + rec[2].String() + " rights delete event revoke profile unlock"
				if got := strings.Join(f.log, " "); got != want {
					t.Errorf("run again, steps\n got %s\nwant %s", got, want)
				}
			}
			if f.programThere() {
				t.Error("run again: the program folder is there")
			}
		})
	}

	// Two lookups in all: later steps use the snapshot.
	f := newFakeUninstall(t)
	lookup := runnerLocalSID
	calls := 0
	runnerLocalSID = func(n string, slot int) (*windows.SID, bool, error) {
		calls++
		return lookup(n, slot)
	}
	if _, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil {
		t.Fatal(err)
	}
	if calls != 2*runner.Slots {
		t.Errorf("%d lookups, want %d", calls, 2*runner.Slots)
	}

	// The second lookup failing stops it too.
	f = newFakeUninstall(t)
	lookup = runnerLocalSID // this fixture's
	calls = 0
	runnerLocalSID = func(n string, slot int) (*windows.SID, bool, error) {
		calls++
		if calls > runner.Slots {
			return nil, false, errors.New("access denied")
		}
		s := f.sids[slot]
		return s, s != nil, nil
	}
	_, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallStopped) || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("a second lookup that fails: %v", err)
	}
	if got := strings.Join(f.log, " "); got != "lock check forget disable stop unlock" {
		t.Errorf("steps: %s", got)
	}
	// Run again, with the lookups answering: it finishes.
	runnerLocalSID = lookup
	f.log = nil
	if _, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil || f.programThere() {
		t.Errorf("run again: %v", err)
	}
}

// A live run account whose SID differs from the record's is left as it
// is and named; what is left of the one recorded, whose SID names no
// account, is removed by that SID, and its name, held by the account
// left, is not touched.
func TestUninstallRecordDiffers(t *testing.T) {
	f := newFakeUninstall(t)
	other := mustSID(t, "S-1-5-21-1-2-3-1999")
	f.rec = map[int]*windows.SID{1: f.sids[1], 2: other}
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrAccountsUntouched) {
		t.Fatalf("Uninstall: %v (left %v)", err, u.Left)
	}
	name, _ := runner.Name("work", 2)
	if len(u.Untouched) != 1 || u.Untouched[0] != (UntouchedAccount{Name: name, SID: f.sids[2].String()}) {
		t.Errorf("untouched: %+v", u.Untouched)
	}
	want := "lock check forget disable stop sweep 2 remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 undeny 2 unright S-1-5-21-1-2-3-1999 rights delete event revoke profile unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	notTouched(t, f, f.sids[2])
	if !slices.Contains(u.Notes, "The name "+name+" stays on the sign-in screen's list of hidden accounts: an account has that name now, and was left as it is.") {
		t.Errorf("notes: %q", u.Notes)
	}
}

// notTouched fails if sid reached the sweep, the deny entries' removal
// or the rights' removal.
func notTouched(t *testing.T, f *fakeUninstall, sid *windows.SID) {
	t.Helper()
	if slices.Contains(f.touched, sid.String()) || strings.Contains(strings.Join(f.log, " "), "unright "+sid.String()) {
		t.Errorf("%s was touched: %v, steps %s", sid, f.touched, strings.Join(f.log, " "))
	}
}

// The refusals of the Start menu's shared programs folder, word for word:
// each says which folder, what is wrong, what an administrator does, and
// never to remove the Start menu folder; none says only to run it again.
func TestProgramsRefusalTexts(t *testing.T) {
	const keep = "don't remove the Start menu folder, which holds every program's shortcuts."
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("%w: C:\\x %w", ErrProgramsLink, errProgramsNotFolder),
			"Windows' Start menu folder shared by every user, or a folder above it, is a file, not a folder (C:\\x is not a folder). On Windows as installed, none of them is. An administrator should find out what the file is and why it is there; " + keep},
		{fmt.Errorf("%w: C:\\x is a link or junction", ErrProgramsLink),
			"Windows' Start menu folder shared by every user, or a folder above it, is a link or junction (C:\\x is a link or junction), so the connector's shortcuts could end up somewhere else. On Windows as installed, none of them is. An administrator should find out why the folder named is one; " + keep},
		{fmt.Errorf("%w: C:\\x is not there", ErrProgramsMissing),
			"Windows' Start menu folder shared by every user, or a folder above it, is missing (C:\\x is not there). Windows makes it, and the connector doesn't make one in its place. An administrator should find out why it is missing, and restore it (from a backup, or by repairing Windows)."},
		{fmt.Errorf("%w: above C:\\x, its folder D:\\ is not on a fixed local drive; use a folder on a local disk", ErrProgramsPlace),
			"Windows' Start menu folder shared by every user is in a place the connector can't trust (above C:\\x, its folder D:\\ is not on a fixed local drive; use a folder on a local disk), so it can't be sure that only an administrator can change its shortcuts. On Windows as installed, it isn't. An administrator should find out why Windows has this folder there, and set its place back to Windows' own (%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs, on this computer's own disk); " + keep},
		{fmt.Errorf("%w: C:\\x lets someone other than an administrator replace it (y)", ErrProgramsFolder),
			"Windows' Start menu folder shared by every user, or a folder above it, can be changed by an account that is not an administrator (C:\\x lets someone other than an administrator replace it (y)). An administrator should compare the permissions of the folder named with Windows' own, and set them back if they were changed; " + keep},
	} {
		if got := Refusal(c.err, "agent"); got != c.want+" Then run this again." {
			t.Errorf("%v:\n got %s\nwant %s Then run this again.", c.err, got, c.want)
		}
		if !programsRefusal(c.err) || programsGuidance(c.err) != c.want {
			t.Errorf("%v: guidance %q", c.err, programsGuidance(c.err))
		}
	}
}

// Above the Start menu folder, the program folder's rule: a refusal is
// ErrProgramsPlace, which says what to change; a folder it could not read
// stays a failure to run again.
func TestShortcutsParentPlace(t *testing.T) {
	parent, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, 0)
	if err != nil {
		t.Skipf("no shared programs folder here: %v", err)
	}
	if err := checkShortcutsParent(parent); err != nil {
		t.Skipf("this computer's own Start menu folder is refused: %v", err)
	}
	old := adminOnlyAncestors
	t.Cleanup(func() { adminOnlyAncestors = old })
	adminOnlyAncestors = func(string) error {
		return errors.New(`its folder D:\ is not on a fixed local drive; use a folder on a local disk`)
	}
	err = checkShortcutsParent(parent)
	if !errors.Is(err, ErrProgramsPlace) || errors.Is(err, errFolderUnchecked) || !strings.Contains(err.Error(), "above "+parent+", its folder D:\\ is not on a fixed local drive") {
		t.Errorf("refused: %v", err)
	}
	// Its text with the real reason, to its end.
	want := "Windows' Start menu folder shared by every user is in a place the connector can't trust (above " + parent + ", its folder D:\\ is not on a fixed local drive; use a folder on a local disk), so it can't be sure that only an administrator can change its shortcuts. On Windows as installed, it isn't. An administrator should find out why Windows has this folder there, and set its place back to Windows' own (%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs, on this computer's own disk); don't remove the Start menu folder, which holds every program's shortcuts. Then run this again."
	if got := Refusal(err, "agent"); got != want {
		t.Errorf("its text:\n got %s\nwant %s", got, want)
	}
	for _, unread := range []error{run.ErrUnchecked, admincheck.ErrUnreadable} {
		adminOnlyAncestors = func(string) error { return fmt.Errorf("its folder C:\\ can't be checked: %w", unread) }
		if err := checkShortcutsParent(parent); !errors.Is(err, errFolderUnchecked) || programsRefusal(err) {
			t.Errorf("not read (%v): %v", unread, err)
		}
	}
}

// Windows can't find the shared programs folder: ErrProgramsMissing.
func TestShortcutsFolderMissing(t *testing.T) {
	old := knownFolder
	t.Cleanup(func() { knownFolder = old })
	for _, e := range []error{syscall.Errno(0x80070002), syscall.Errno(0x80070003), windows.ERROR_FILE_NOT_FOUND} {
		knownFolder = func(*windows.KNOWNFOLDERID) (string, error) { return "", e }
		if _, err := shortcutsFolder(); !errors.Is(err, ErrProgramsMissing) {
			t.Errorf("%v: %v", e, err)
		}
	}
	knownFolder = func(*windows.KNOWNFOLDERID) (string, error) { return "", windows.ERROR_ACCESS_DENIED }
	if _, err := shortcutsFolder(); errors.Is(err, ErrProgramsMissing) || err == nil {
		t.Errorf("access denied: %v", err)
	}
}

// Something not there, or not a folder, above the shared programs folder
// is named as itself: the highest that is missing, a file or a link, not
// the programs folder.
func TestShortcutsParentNamesHighest(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	menu := filepath.Join(dir, "Start Menu")
	parent := filepath.Join(menu, "Programs")

	// Start Menu missing: named, not Programs.
	err = checkShortcutsParent(parent)
	if !errors.Is(err, ErrProgramsMissing) || !strings.HasSuffix(err.Error(), ": "+menu+" is not there") {
		t.Errorf("Start Menu missing: %v", err)
	}
	// A file at Start Menu: a file, not a missing folder.
	if err := os.WriteFile(menu, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	err = checkShortcutsParent(parent)
	if !errors.Is(err, errProgramsNotFolder) || errors.Is(err, ErrProgramsMissing) || !strings.Contains(err.Error(), menu+" is not a folder") {
		t.Errorf("a file at Start Menu: %v", err)
	}
	if err := os.Remove(menu); err != nil {
		t.Fatal(err)
	}
	// A junction to nothing: a link.
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", menu, filepath.Join(dir, "gone")).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	t.Cleanup(func() { os.Remove(menu) })
	err = checkShortcutsParent(parent)
	if !errors.Is(err, ErrProgramsLink) || errors.Is(err, errProgramsNotFolder) || errors.Is(err, ErrProgramsMissing) || !strings.Contains(err.Error(), menu+" is a link or junction") {
		t.Errorf("a dangling junction: %v", err)
	}
}

// An HRESULT is compared in its low 32 bits, whatever is above them.
func TestMissingFolderHRESULT(t *testing.T) {
	for _, e := range []uint64{0x80070002, 0x80070003, 0xFFFFFFFF80070002} {
		if !missingFolder(syscall.Errno(uintptr(e))) {
			t.Errorf("%#x: not missing", e)
		}
	}
	if missingFolder(syscall.Errno(0x80070005)) {
		t.Error("access denied taken as missing")
	}
}

// No record of the run accounts' SIDs (an install cut off before it, or
// accounts someone else made): both accounts are left as they are, and
// named; the keys, the service and the files go, and the uninstall says
// so with its own outcome (option b, GC #36358).
func TestUninstallNoRecordLeavesAccounts(t *testing.T) {
	f := newFakeUninstall(t)
	f.rec = nil
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrAccountsUntouched) || len(u.Left) > 0 {
		t.Fatalf("Uninstall: %v, left %q", err, u.Left)
	}
	want := "lock check forget disable stop rights delete event revoke profile unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	r1, _ := runner.Name("work", 1)
	r2, _ := runner.Name("work", 2)
	if len(u.Untouched) != 2 || u.Untouched[0] != (UntouchedAccount{Name: r1, SID: f.sids[1].String()}) || u.Untouched[1] != (UntouchedAccount{Name: r2, SID: f.sids[2].String()}) || u.RecordUnread != "" {
		t.Errorf("untouched %+v, record %q", u.Untouched, u.RecordUnread)
	}
	if f.programThere() {
		t.Error("the program folder is still there")
	}
	notTouched(t, f, f.sids[1])
	notTouched(t, f, f.sids[2])
	// The same again: an account the record never vouched for stays so.
	f.log = nil
	if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); !errors.Is(err, ErrAccountsUntouched) || len(u.Untouched) != 2 {
		t.Errorf("rerun: %v, %+v", err, u.Untouched)
	}
}

// A record with one slot (an install cut off after its first account):
// that account is removed by its SID, the other left as it is and named.
func TestUninstallRecordOneSlot(t *testing.T) {
	f := newFakeUninstall(t)
	f.rec = map[int]*windows.SID{1: f.sids[1]}
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrAccountsUntouched) || len(u.Left) > 0 {
		t.Fatalf("Uninstall: %v, left %q", err, u.Left)
	}
	want := "lock check forget disable stop sweep 1 remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 rights delete event revoke profile unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	r2, _ := runner.Name("work", 2)
	if len(u.Untouched) != 1 || u.Untouched[0] != (UntouchedAccount{Name: r2, SID: f.sids[2].String()}) {
		t.Errorf("untouched %+v", u.Untouched)
	}
	notTouched(t, f, f.sids[2])
}

// A run account renamed after the second lookup: its remover finds no
// account by the name and succeeds, but its SID still names one, so it
// is not deleted: left as it is, its deny entries kept, and named;
// nothing is kept for it. One whose lookup then fails is left too, with
// the record, for a rerun.
func TestUninstallRenamedAtRemoval(t *testing.T) {
	f := newFakeUninstall(t)
	f.renameOnRemove = true
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	name, _ := runner.Name("work", 1)
	if !errors.Is(err, ErrAccountsUntouched) || len(u.Untouched) != 1 || u.Untouched[0] != (UntouchedAccount{Name: name, SID: f.sids[1].String(), Now: `PC\moved`, During: true}) {
		t.Fatalf("Uninstall: %v, left %q, untouched %+v", err, u.Left, u.Untouched)
	}
	if got := strings.Join(f.log, " "); strings.Contains(got, "undeny 1") || slices.Contains(u.Removed, "the run account "+name) {
		t.Errorf("steps %s, removed %q", got, u.Removed)
	}
	if f.programThere() {
		t.Error("the program folder is still there")
	}

	f = newFakeUninstall(t)
	f.lookupAfterRemove = errors.New("RPC server unavailable")
	u, err = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	want := "the run account " + name + " (" + f.sids[1].String() + "), with its rights and scheduled-task deny entries: whether it is deleted could not be looked up, so the record of the run accounts' SIDs is kept, and uninstall run again finds out (RPC server unavailable)"
	if !errors.Is(err, ErrUninstallLeft) || !slices.Contains(u.Left, want) || strings.Contains(strings.Join(f.log, " "), "undeny 1") || !f.programThere() {
		t.Errorf("lookup fails: %v, left %q, steps %s", err, u.Left, strings.Join(f.log, " "))
	}
}

// A run account deleted whose rights could not all be taken off its SID:
// its deny entries still go, the record is kept, and a rerun takes the
// rights off by the SID.
func TestUninstallRightsLeft(t *testing.T) {
	f := newFakeUninstall(t)
	f.rightsErr = errors.New("x")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	name, _ := runner.Name("work", 1)
	if !errors.Is(err, ErrUninstallLeft) || leftWith(u, "the rights of the run account "+name+" (S-1-5-21-1-2-3-2001), which is deleted; the record of the run accounts' SIDs is kept, so that uninstall run again removes them") == "" || !f.programThere() {
		t.Fatalf("Uninstall: %v, left %q", err, u.Left)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "remove 1 undeny 1 unright S-1-5-21-1-2-3-2001") {
		t.Errorf("steps: %s", got)
	}
	delete(f.sids, 1)
	f.rightsErr, f.log = nil, nil
	if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil || f.programThere() {
		t.Errorf("rerun: %v, left %q", err, u.Left)
	}
	if got := strings.Join(f.log, " "); !strings.Contains(got, "undeny 1 unright S-1-5-21-1-2-3-2001 remove 1") {
		t.Errorf("rerun steps: %s", got)
	}
}

// A record of the run accounts' SIDs that a stop left half written goes
// with the program folder.
func TestUninstallRecordNextRemoved(t *testing.T) {
	f := newFakeUninstall(t)
	next := filepath.Join(f.pf, "VettID", "work", sidRecordName+".next")
	if err := os.WriteFile(next, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); err != nil || f.programThere() {
		t.Errorf("Uninstall: %v, left %q", err, u.Left)
	}
}

// A recorded SID whose lookup fails: what may be left of it is not
// touched, the record is kept, and that is said.
func TestUninstallRecordedLookupFails(t *testing.T) {
	f := newFakeUninstall(t)
	gone := f.sids[2]
	delete(f.sids, 2)
	f.sidAccountErr = errors.New("RPC server unavailable")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	name, _ := runner.Name("work", 2)
	want := "the run account " + name + " (" + gone.String() + "), gone by its name: its SID could not be looked up (RPC server unavailable), so what may be left of it (its processes, rights and scheduled-task deny entries) was not touched, and the record of the run accounts' SIDs is kept; once the SID can be looked up, run uninstall again"
	if !errors.Is(err, ErrUninstallLeft) || !slices.Contains(u.Left, want) || !f.programThere() {
		t.Errorf("Uninstall: %v, left %q", err, u.Left)
	}
	notTouched(t, f, gone)
}

// A run account gone by its name whose SID names no account: what is
// left of it is removed by the SID recorded (its processes, its
// scheduled-task deny entries, its rights, its name on the hidden list),
// and said.
func TestUninstallGoneByNameCleaned(t *testing.T) {
	f := newFakeUninstall(t)
	gone := f.sids[2]
	delete(f.sids, 2)
	var swept []string
	sweepRunners = func(_ string, sids map[int]*windows.SID) (int, error) {
		for slot := 1; slot <= runner.Slots; slot++ {
			if sids[slot] != nil {
				swept = append(swept, sids[slot].String())
			}
		}
		f.log = append(f.log, fmt.Sprintf("sweep %d", len(sids)))
		return 0, nil
	}
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if err != nil {
		t.Fatalf("Uninstall: %v, left %q", err, u.Left)
	}
	want := "lock check forget disable stop sweep 2 remove 1 undeny 1 unright S-1-5-21-1-2-3-2001 undeny 2 unright " + gone.String() + " remove 2 rights delete event revoke profile unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	if strings.Join(swept, " ") != f.sids[1].String()+" "+gone.String() {
		t.Errorf("swept %v", swept)
	}
	r2, _ := runner.Name("work", 2)
	if !slices.Contains(u.Removed, "what was left of the run account "+r2+" ("+gone.String()+"), already gone: any scheduled-task deny entries and rights of its SID") {
		t.Errorf("removed %q", u.Removed)
	}
	// One whose deny entries can't be taken off keeps the record, for a
	// later uninstall.
	f = newFakeUninstall(t)
	gone = f.sids[1]
	delete(f.sids, 1)
	f.denyErr = errors.New("a task file refused")
	u, err = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	if !errors.Is(err, ErrUninstallLeft) || leftWith(u, sidRecordName+" (kept while a run account is left)") == "" ||
		!strings.Contains(leftWith(u, "the scheduled-task deny entries for the run account"), gone.String()+"), already gone (a task file refused)") {
		t.Errorf("deny entries refused: %v, %q", err, u.Left)
	}
}

// Uninstall, an account left as it was, then install: refused while the
// account has the run account's name, with the same way out; once an
// administrator deletes it, the install goes on (option b, GC #36358).
func TestUninstallThenInstall(t *testing.T) {
	f := newFakeUninstall(t)
	f.rec = map[int]*windows.SID{1: f.sids[1]}
	if _, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); !errors.Is(err, ErrAccountsUntouched) {
		t.Fatalf("Uninstall: %v", err)
	}
	delete(f.sids, 1) // removed by the uninstall
	withInstallSeams(t)
	runnerLocalSID = func(_ string, slot int) (*windows.SID, bool, error) {
		s := f.sids[slot]
		return s, s != nil, nil
	}
	ran := false
	installSteps = func(Options, *Installed) ([]step, error) { ran = true; return nil, nil }
	m := Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"}
	r2, _ := runner.Name("work", 2)
	_, err := Install(Options{Name: "work", Member: m})
	if !errors.Is(err, ErrRunnerThere) || ran || !strings.Contains(Refusal(err, m.Name), "net user "+r2+" /delete") {
		t.Fatalf("install with the account left: %v (ran %v)", err, ran)
	}
	delete(f.sids, 2) // deleted by an administrator
	if _, err := Install(Options{Name: "work", Member: m}); err != nil || !ran {
		t.Errorf("install once it is deleted: %v (ran %v)", err, ran)
	}
}

// An account left by its name whose name has another SID, or none, at
// the second look: the stop names it with both, as changed, so that no
// command is given for a name whose account is not known.
func TestUninstallStopNamesChanged(t *testing.T) {
	other := mustSID(t, "S-1-5-21-1-2-3-1999")
	for _, then := range []*windows.SID{other, nil} {
		f := newFakeUninstall(t)
		f.rec = map[int]*windows.SID{1: f.sids[1]}
		first := f.sids[2].String()
		stopped := serviceStopConfirm
		serviceStopConfirm = func(name string) error {
			if then == nil {
				delete(f.sids, 2)
			} else {
				f.sids[2] = then
			}
			return stopped(name)
		}
		u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
		want := UntouchedAccount{Name: runnerName(t, 2), SID: first, Changed: true}
		if then != nil {
			want.Then = then.String()
		}
		if !errors.Is(err, ErrUninstallStopped) || len(u.Untouched) != 1 || u.Untouched[0] != want {
			t.Errorf("then %v: %v, untouched %+v", then, err, u.Untouched)
		}
		serviceStopConfirm = stopped
	}
}

// What has a gone account's SID that can't all be taken off is never
// said as removed, and the record is kept for a rerun.
func TestUninstallGoneRightsLeft(t *testing.T) {
	f := newFakeUninstall(t)
	delete(f.sids, 1)
	f.rightsErr = errors.New("LSA refused")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	name := runnerName(t, 1)
	if !errors.Is(err, ErrUninstallLeft) || leftWith(u, "the rights of the run account "+name+" (S-1-5-21-1-2-3-2001), already gone (LSA refused)") == "" || !f.programThere() {
		t.Fatalf("Uninstall: %v, left %q", err, u.Left)
	}
	for _, r := range u.Removed {
		if strings.Contains(r, "what was left of the run account "+name) {
			t.Errorf("said as removed: %q", r)
		}
	}
	// For an account this uninstall deleted, deny entries that can't be
	// taken off are not said as removed.
	f = newFakeUninstall(t)
	f.denyErr = errors.New("a task file refused")
	u, _ = Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	for _, r := range u.Removed {
		if strings.Contains(r, "the scheduled-task deny entries for the run account "+name) {
			t.Errorf("deny entries said as removed: %q", r)
		}
	}
}

func runnerName(t *testing.T, slot int) string {
	t.Helper()
	name, err := runner.Name("work", slot)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

// Another account takes a run account's name just before the remover
// opens it: that account is named as not touched, and the recorded SID,
// which names no account, is settled; with a list of shares left that
// can't be written, the keys, the service and the program still go.
func TestUninstallReplacedAtRemoval(t *testing.T) {
	f := newFakeUninstall(t)
	ds := withShares(t, f, "a")
	f.leftWriteErr = errors.New("disk full")
	f.replaceOnRemove = mustSID(t, "S-1-5-21-1-2-3-2777")
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	name := runnerName(t, 1)
	if !slices.Contains(u.Untouched, UntouchedAccount{Name: name, SID: "S-1-5-21-1-2-3-2777"}) || !slices.Equal(u.Unattributed, ds) {
		t.Fatalf("Uninstall: %v, left %q, untouched %+v, unattributed %v", err, u.Left, u.Untouched, u.Unattributed)
	}
	got := strings.Join(f.log, " ")
	if !strings.Contains(got, "remove 1 undeny 1 unright S-1-5-21-1-2-3-2001") || !strings.Contains(got, " delete event ") {
		t.Errorf("steps: %s", got)
	}
	if _, err := os.Lstat(f.state()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the state folder: %v", err)
	}
	if f.programThere() {
		t.Error("the program folder is still there")
	}
	notTouched(t, f, f.replaceOnRemove)
	// The name stays hidden only if it is still on the list: met at the
	// first check, it is; at the second, the removal had taken it off.
	note := "The name " + name + " stays on the sign-in screen's list of hidden accounts: an account has that name now, and was left as it is."
	if !slices.Contains(u.Notes, note) {
		t.Errorf("met at the first check: notes %q", u.Notes)
	}
	f = newFakeUninstall(t)
	f.replaceOnRemove, f.unhidden = mustSID(t, "S-1-5-21-1-2-3-2777"), true
	if u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); slices.Contains(u.Notes, note) {
		t.Errorf("met at the second check: notes %q", u.Notes)
	}
	// The list can't be read: said, with why.
	f = newFakeUninstall(t)
	f.replaceOnRemove, f.hiddenErr = mustSID(t, "S-1-5-21-1-2-3-2777"), errors.New("access denied")
	maybe := "The name " + name + " may still be on the sign-in screen's list of hidden accounts, which could not be read (access denied): an account has that name now, and was left as it is."
	if u, _ := Uninstall(UninstallOptions{Name: "work", Forget: f.forget}); !slices.Contains(u.Notes, maybe) || slices.Contains(u.Notes, note) {
		t.Errorf("the list not read: notes %q", u.Notes)
	}
}

// Another account had a run account's name at its removal, and the name
// is free again right after: nothing is taken off the recorded SID, the
// record is kept, and the text says so; a rerun settles it.
func TestUninstallReplacedThenFree(t *testing.T) {
	f := newFakeUninstall(t)
	f.replaceOnRemove, f.replacedThenFree = mustSID(t, "S-1-5-21-1-2-3-2777"), true
	ours := f.sids[1]
	u, err := Uninstall(UninstallOptions{Name: "work", Forget: f.forget})
	name := runnerName(t, 1)
	want := "the rights and scheduled-task deny entries of the run account " + name + " (" + ours.String() + "): when it was to be deleted, another account had its name, and then the name was free again or the run accounts could not be looked up again, so neither was taken off, and the record of the run accounts' SIDs is kept; run uninstall again"
	if !errors.Is(err, ErrUninstallLeft) || leftWith(u, want) == "" || len(u.Untouched) != 0 {
		t.Fatalf("Uninstall: %v, left %q, untouched %+v", err, u.Left, u.Untouched)
	}
	if leftWith(u, sidRecordName) == "" {
		t.Errorf("the record is not kept: left %q", u.Left)
	}
	// Its processes were ended by the sweep, before; nothing else of it.
	if got := strings.Join(f.log, " "); strings.Contains(got, "undeny 1") || strings.Contains(got, "unright "+ours.String()) {
		t.Errorf("steps: %s", got)
	}
	notTouched(t, f, f.replaceOnRemove)
}
