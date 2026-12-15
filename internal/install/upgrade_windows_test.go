//go:build windows

package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
)

// testFileSDDL lets the test's own account write the files: the real
// access, owned by Administrators, needs an elevated process.
const testFileSDDL = "D:(A;;FA;;;WD)"

func useTestFileSDDL(t *testing.T) {
	saved := programFileSDDL
	programFileSDDL = testFileSDDL
	t.Cleanup(func() { programFileSDDL = saved })
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func fileIs(t *testing.T, path, want string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || string(b) != want {
		t.Errorf("%s: %q, %v; want %q", filepath.Base(path), b, err, want)
	}
}

func gone(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is still there (%v)", filepath.Base(path), err)
	}
}

// The files are swapped with the old ones kept until dropOld; a launcher
// new to the install is added; a failure part way puts back what was
// swapped.
func TestSwapFiles(t *testing.T) {
	useTestFileSDDL(t)
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{programName: "old program", launcherName: "old launcher"})
	swapped, err := swapFiles(dir, map[string][]byte{programName: []byte("new program"), launcherName: []byte("new launcher")})
	if err != nil || strings.Join(swapped, " ") != programName+" "+launcherName {
		t.Fatalf("swapFiles: %v, %v", swapped, err)
	}
	fileIs(t, filepath.Join(dir, programName), "new program")
	fileIs(t, filepath.Join(dir, programName+".old"), "old program")
	fileIs(t, filepath.Join(dir, launcherName+".old"), "old launcher")
	if later := dropOld(dir, swapped); len(later) != 0 {
		t.Errorf("later: %v", later)
	}
	gone(t, filepath.Join(dir, programName+".old"))
	gone(t, filepath.Join(dir, launcherName+".old"))

	// The launcher's write fails (a folder in its .new's place, which
	// settleLeftovers can't remove as it is not empty): the program is
	// put back.
	dir = t.TempDir()
	writeFiles(t, dir, map[string]string{programName: "old program", launcherName: "old launcher"})
	block := filepath.Join(dir, launcherName+".new")
	if err := os.MkdirAll(filepath.Join(block, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	swapped, err = swapFiles(dir, map[string][]byte{programName: []byte("new program"), launcherName: []byte("new launcher")})
	if err == nil || strings.Join(swapped, " ") != programName {
		t.Fatalf("a failed launcher: %v, %v", swapped, err)
	}
	if err := unswap(dir, swapped); err != nil {
		t.Fatal(err)
	}
	fileIs(t, filepath.Join(dir, programName), "old program")
	fileIs(t, filepath.Join(dir, launcherName), "old launcher")
	gone(t, filepath.Join(dir, programName+".old"))

	// A launcher new to the install: added, and taken out again by unswap.
	dir = t.TempDir()
	writeFiles(t, dir, map[string]string{programName: "old program"})
	swapped, err = swapFiles(dir, map[string][]byte{programName: []byte("new program"), launcherName: []byte("new launcher")})
	if err != nil || strings.Join(swapped, " ") != programName+" +"+launcherName {
		t.Fatalf("a new launcher: %v, %v", swapped, err)
	}
	if err := unswap(dir, swapped); err != nil {
		t.Fatal(err)
	}
	fileIs(t, filepath.Join(dir, programName), "old program")
	gone(t, filepath.Join(dir, launcherName))
}

// What an upgrade stopped part way left is settled first: an old file
// with no current one is put back, and .new and .old files removed.
func TestSettleLeftovers(t *testing.T) {
	useTestFileSDDL(t)
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{programName + ".old": "old program", programName + ".new": "half", launcherName: "old launcher", launcherName + ".old": "older"})
	swapped, err := swapFiles(dir, map[string][]byte{programName: []byte("new program"), launcherName: []byte("new launcher")})
	if err != nil || len(swapped) != 2 {
		t.Fatalf("swapFiles: %v, %v", swapped, err)
	}
	fileIs(t, filepath.Join(dir, programName), "new program")
	fileIs(t, filepath.Join(dir, programName+".old"), "old program")
	fileIs(t, filepath.Join(dir, launcherName+".old"), "old launcher")
	gone(t, filepath.Join(dir, programName+".new"))
}

// The new program must not be the installed one, and a launcher installed
// needs a new one beside the program.
func TestNewFiles(t *testing.T) {
	installed, src := t.TempDir(), t.TempDir()
	writeFiles(t, installed, map[string]string{programName: "old", launcherName: "old"})
	writeFiles(t, src, map[string]string{programName: "new"})
	if _, err := newFiles(filepath.Join(installed, programName), installed); err == nil || !strings.Contains(err.Error(), "is the installed program") {
		t.Errorf("the installed program: %v", err)
	}
	if _, err := newFiles(filepath.Join(src, programName), installed); err == nil || !strings.Contains(err.Error(), "the launcher is not beside") {
		t.Errorf("no launcher: %v", err)
	}
	writeFiles(t, src, map[string]string{launcherName: "new launcher"})
	if f, err := newFiles(filepath.Join(src, programName), installed); err != nil || string(f[launcherName]) != "new launcher" || string(f[programName]) != "new" {
		t.Errorf("both: %v", err)
	}
	if err := os.Remove(filepath.Join(installed, launcherName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(src, launcherName)); err != nil {
		t.Fatal(err)
	}
	if f, err := newFiles(filepath.Join(src, programName), installed); err != nil || len(f) != 1 {
		t.Errorf("neither has a launcher: %v, %v", f, err)
	}
}

// A record owned by the test's own account is refused, as one the
// service's account could have written.
func TestSIDRecordOwner(t *testing.T) {
	dir := t.TempDir()
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeNewWithAccess(filepath.Join(dir, sidRecordName), []byte("1 S-1-5-21-1-2-3-2001\n2 S-1-5-21-1-2-3-2002\n"), "O:"+u.User.Sid.String()+"D:(A;;FA;;;WD)"); err != nil {
		t.Fatal(err)
	}
	if _, err := readSIDRecord(dir); err == nil || !strings.Contains(err.Error(), "not by Administrators or SYSTEM") {
		t.Errorf("readSIDRecord: %v", err)
	}
	if _, err := readSIDRecord(t.TempDir()); !errors.Is(err, errNoRecord) {
		t.Errorf("no record: %v", err)
	}
}

// The record as install writes it reads back; one whose list lets
// Everyone write, or not of its form, is refused; a SID changed since is
// refused. CI only (owned by Administrators needs an elevated process).
func TestSIDRecordReal(t *testing.T) {
	requireElevatedInstall(t)
	dir := t.TempDir()
	sids := map[int]*windows.SID{}
	for slot, s := range map[int]string{1: "S-1-5-21-1-2-3-2001", 2: "S-1-5-21-1-2-3-2002"} {
		sids[slot], _ = windows.StringToSid(s)
	}
	if err := writeSIDRecord(dir, sids); err != nil {
		t.Fatal(err)
	}
	rec, err := readSIDRecord(dir)
	if err != nil || !rec[1].Equals(sids[1]) || !rec[2].Equals(sids[2]) {
		t.Fatalf("readSIDRecord: %v, %v", rec, err)
	}
	if err := checkSIDRecord(dir, sids); err != nil {
		t.Errorf("the same SIDs: %v", err)
	}
	other, _ := windows.StringToSid("S-1-5-21-1-2-3-2009")
	if err := checkSIDRecord(dir, map[int]*windows.SID{1: sids[1], 2: other}); err == nil || !strings.Contains(err.Error(), "not this install's account") {
		t.Errorf("a SID changed: %v", err)
	}
	for name, c := range map[string]struct{ body, sddl, want string }{
		"Everyone may write": {"1 S-1-5-21-1-2-3-2001\n2 S-1-5-21-1-2-3-2002\n", "O:BAD:P(A;;FA;;;BA)(A;;FW;;;WD)", "lets S-1-1-0 change it"},
		"one slot":           {"1 S-1-5-21-1-2-3-2001\n", recordSDDL, "not of its form"},
		"a bad SID":          {"1 S-1-5-21-1-2-3-2001\n2 nonsense\n", recordSDDL, "not of its form"},
		"a slot twice":       {"1 S-1-5-21-1-2-3-2001\n1 S-1-5-21-1-2-3-2002\n", recordSDDL, "not of its form"},
	} {
		d := t.TempDir()
		if err := writeNewWithAccess(filepath.Join(d, sidRecordName), []byte(c.body), c.sddl); err != nil {
			t.Fatal(err)
		}
		if _, err := readSIDRecord(d); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// fakeUpgrade is fakeUninstall's world with the upgrade's own seams.
type fakeUpgrade struct {
	*fakeUninstall
	src                                         string
	checkMember                                 func(Member) error
	record                                      map[int]*windows.SID
	recordErr, problemsErr, denyAddErr, sendErr error
	problems                                    []string
}

func newFakeUpgrade(t *testing.T) *fakeUpgrade {
	t.Helper()
	useTestFileSDDL(t)
	f := &fakeUpgrade{fakeUninstall: newFakeUninstall(t)}
	f.record = f.sids
	f.src = t.TempDir()
	writeFiles(t, f.src, map[string]string{programName: "new program", launcherName: "new launcher"})
	logf := func(format string, a ...any) { f.log = append(f.log, fmt.Sprintf(format, a...)) }
	{
		b, c, d, e := memberLookup, readConfig, runnerProblems, runnerNewPassword
		g, h, i, j, k := recordRead, recordWrite, adminOnlyAncestors, adminOnlyFolders, runnerToken
		l, m, n := taskDenyAdd, serviceStart, handOver
		t.Cleanup(func() {
			memberLookup, readConfig, runnerProblems, runnerNewPassword = b, c, d, e
			recordRead, recordWrite, adminOnlyAncestors, adminOnlyFolders, runnerToken = g, h, i, j, k
			taskDenyAdd, serviceStart, handOver = l, m, n
		})
	}
	readConfig = func(string) (channel.ServiceConfig, error) {
		return channel.ServiceConfig{Member: "S-1-5-21-1-2-3-1001"}, nil
	}
	memberLookup = func(s string) (Member, error) { return Member{Name: `PC\agent`, SID: s}, nil }
	f.checkMember = func(Member) error { logf("member"); return nil }
	adminOnlyAncestors = func(string) error { return nil }
	adminOnlyFolders = func(string) error { logf("folders"); return nil }
	runnerProblems = func(string) ([]string, error) { return f.problems, f.problemsErr }
	recordRead = func(string) (map[int]*windows.SID, error) {
		if f.recordErr != nil {
			return nil, f.recordErr
		}
		return f.record, nil
	}
	recordWrite = func(_ string, s map[int]*windows.SID) error {
		logf("record")
		f.record, f.recordErr = s, nil
		return nil
	}
	runnerNewPassword = func(_ string, slot int, sid *windows.SID) ([]byte, error) {
		logf("password %d", slot)
		if !sid.Equals(f.sids[slot]) {
			t.Errorf("slot %d: a password for %s", slot, sid)
		}
		return []byte("Aa1!-test"), nil
	}
	runnerToken = func(string, int, []byte) (windows.Token, error) { return 0, nil }
	taskDenyAdd = func(sid *windows.SID, _ windows.Token) error {
		for slot, s := range f.sids {
			if s.Equals(sid) {
				logf("deny %d", slot)
			}
		}
		return f.denyAddErr
	}
	serviceStart = func(*Installed, windows.Handle) error { logf("start"); return nil }
	handOver = func(o Options, in *Installed) error {
		logf("handover %d", len(in.runnerPasswords))
		return f.sendErr
	}
	return f
}

func (f *fakeUpgrade) upgrade() (Upgraded, error) {
	return Upgrade(UpgradeOptions{Name: "work", Program: filepath.Join(f.src, programName),
		SendRunners: func(string, [][]byte) (string, error) { return "", nil }, CheckMember: f.checkMember})
}

func (f *fakeUpgrade) programIs(t *testing.T, want string) {
	t.Helper()
	fileIs(t, filepath.Join(f.pf, "VettID", "work", programName), want)
}

// The upgrade's order: the checks, the stop and the sweep, the files,
// each run account's new password and entries, the hand-over.
func TestUpgradeOrder(t *testing.T) {
	f := newFakeUpgrade(t)
	u, err := f.upgrade()
	if err != nil {
		t.Fatal(err)
	}
	want := "lock check member folders disable stop sweep 2 password 1 deny 1 password 2 deny 2 enable start handover 2 unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	f.programIs(t, "new program")
	if len(u.Replaced) != 2 || u.Recorded {
		t.Errorf("replaced %v, recorded %v", u.Replaced, u.Recorded)
	}
	gone(t, filepath.Join(f.pf, "VettID", "work", programName+".old"))
}

// Each check stops the upgrade before the service is stopped, and nothing
// is changed.
func TestUpgradeChecks(t *testing.T) {
	other, _ := windows.StringToSid("S-1-5-21-1-2-3-2009")
	for name, c := range map[string]struct {
		set  func(f *fakeUpgrade)
		want string
	}{
		"no service":      {func(f *fakeUpgrade) { f.exists = false }, "the pairing is not installed"},
		"the member":      {func(f *fakeUpgrade) { f.checkMember = func(Member) error { return ErrAdministrator } }, "no longer passes install's checks"},
		"not install's":   {func(f *fakeUpgrade) { f.checkErr = errors.New("another program") }, "not as install makes it"},
		"a run account":   {func(f *fakeUpgrade) { f.problems = []string{"its password expires"} }, "its password expires"},
		"no run account":  {func(f *fakeUpgrade) { delete(f.sids, 2) }, "is not there"},
		"another SID":     {func(f *fakeUpgrade) { f.record = map[int]*windows.SID{1: f.sids[1], 2: other} }, "not this install's account"},
		"a bad record":    {func(f *fakeUpgrade) { f.recordErr = errors.New("it lets S-1-1-0 change it") }, "lets S-1-1-0"},
		"the stop":        {func(f *fakeUpgrade) { f.stopErr = errors.New("still running") }, "confirmed stopped"},
		"the sweep":       {func(f *fakeUpgrade) { f.sweepErr = errors.New("process 7") }, "confirmed ended"},
		"the same folder": {func(f *fakeUpgrade) { f.src = filepath.Join(f.pf, "VettID", "work") }, "is the installed program"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeUpgrade(t)
			c.set(f)
			_, err := f.upgrade()
			if !errors.Is(err, ErrUpgradeStopped) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Upgrade: %v", err)
			}
			got := strings.Join(f.log, " ")
			if strings.Contains(got, "password") || strings.Contains(got, "disable") != strings.Contains(got, "enable") || f.disabled {
				t.Errorf("steps: %s (disabled %v)", got, f.disabled)
			}
			f.programIs(t, "x")
		})
	}
}

// An install from before the record gets it, after its run accounts pass
// the other checks.
func TestUpgradeRecords(t *testing.T) {
	f := newFakeUpgrade(t)
	f.recordErr = errNoRecord
	u, err := f.upgrade()
	if err != nil || !u.Recorded {
		t.Fatalf("Upgrade: %v, recorded %v", err, u.Recorded)
	}
	if got := strings.Join(f.log, " "); !strings.HasPrefix(got, "lock check member folders record disable stop") {
		t.Errorf("steps: %s", got)
	}
	f = newFakeUpgrade(t)
	f.recordErr, f.problems = errNoRecord, []string{"it is disabled"}
	if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeStopped) || strings.Contains(strings.Join(f.log, " "), "record") {
		t.Errorf("a run account wrong: %v, steps %v", err, f.log)
	}
}

// After the files, a failure keeps them, with runs held, and says which
// step: the entries, or a hold the service kept.
func TestUpgradeRunsHeld(t *testing.T) {
	f := newFakeUpgrade(t)
	f.denyAddErr = errors.New("a task file refused")
	_, err := f.upgrade()
	if !errors.Is(err, ErrUpgradeRunsHeld) || !strings.Contains(err.Error(), "a task file refused") {
		t.Errorf("the entries: %v", err)
	}
	if got := strings.Join(f.log, " "); strings.Contains(got, "start") || !strings.HasSuffix(got, "enable unlock") {
		t.Errorf("after the entries failed: %s", got)
	}
	f.programIs(t, "new program")

	f = newFakeUpgrade(t)
	f.sendErr = fmt.Errorf("%w: slot 1's run account is not denied scheduled tasks", ErrTasksStillHeld)
	if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeRunsHeld) || !strings.Contains(err.Error(), "kept its hold") {
		t.Errorf("the hold kept: %v", err)
	}
}
