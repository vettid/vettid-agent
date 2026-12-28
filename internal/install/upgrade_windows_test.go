//go:build windows

package install

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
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
	swapped, _, err := swapFiles(dir, map[string][]byte{programName: []byte("new program"), launcherName: []byte("new launcher")})
	if err != nil || strings.Join(swapped, " ") != programName+" "+launcherName {
		t.Fatalf("swapFiles: %v, %v", swapped, err)
	}
	fileIs(t, filepath.Join(dir, programName), "new program")
	fileIs(t, filepath.Join(dir, programName+".old"), "old program")
	fileIs(t, filepath.Join(dir, launcherName+".old"), "old launcher")
	if later, notes := dropOld(dir, swapped); len(later) != 0 || len(notes) != 0 {
		t.Errorf("later: %v, notes %v", later, notes)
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
	swapped, _, err = swapFiles(dir, map[string][]byte{programName: []byte("new program"), launcherName: []byte("new launcher")})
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
	swapped, _, err = swapFiles(dir, map[string][]byte{programName: []byte("new program"), launcherName: []byte("new launcher")})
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
	swapped, _, err := swapFiles(dir, map[string][]byte{programName: []byte("new program"), launcherName: []byte("new launcher")})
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
	saved := sourceCheck
	t.Cleanup(func() { sourceCheck = saved })
	sourceCheck = func(string) error { return nil }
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
// A real record held open by another program with no sharing: read
// again while it is held briefly, and trusted; held throughout, not
// trusted, with the sharing violation said.
func TestSIDRecordHeldOpen(t *testing.T) {
	requireElevatedInstall(t)
	dir := t.TempDir()
	sids := map[int]*windows.SID{1: mustSID(t, "S-1-5-21-1-2-3-2001"), 2: mustSID(t, "S-1-5-21-1-2-3-2002")}
	if err := writeSIDRecord(dir, sids); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, sidRecordName)
	hold := func() windows.Handle {
		p, _ := windows.UTF16PtrFromString(path)
		h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := hold()
	go func() {
		time.Sleep(300 * time.Millisecond)
		windows.CloseHandle(h)
	}()
	if rec, why := uninstallRecord(dir); why != "" || !rec[1].Equals(sids[1]) || !rec[2].Equals(sids[2]) {
		t.Errorf("held briefly: %v, %q", rec, why)
	}
	h = hold()
	defer windows.CloseHandle(h)
	saved := recordRetries
	t.Cleanup(func() { recordRetries = saved })
	recordRetries = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond}
	if rec, why := uninstallRecord(dir); rec != nil || !strings.HasPrefix(why, path+" can't be read (") {
		t.Errorf("held throughout: %v, %q", rec, why)
	}
}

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
	// Written again with one slot, it reads back with that one, and an
	// upgrade's check refuses it; with none, it is gone.
	if err := writeSIDRecord(dir, map[int]*windows.SID{2: sids[2]}); err != nil {
		t.Fatal(err)
	}
	if rec, err := readSIDRecord(dir); err != nil || len(rec) != 1 || !rec[2].Equals(sids[2]) {
		t.Errorf("one slot: %v, %v", rec, err)
	}
	if err := checkSIDRecord(dir, sids); !errors.Is(err, ErrRecordUntrusted) || !strings.Contains(err.Error(), "lists only one of them") {
		t.Errorf("one slot, checked: %v", err)
	}
	if err := writeSIDRecord(dir, map[int]*windows.SID{}); err != nil {
		t.Fatal(err)
	}
	if _, err := readSIDRecord(dir); !errors.Is(err, errNoRecord) {
		t.Errorf("no slot: %v", err)
	}
	gone(t, filepath.Join(dir, sidRecordName+".next"))
	for name, c := range map[string]struct{ body, sddl, want string }{
		"Everyone may write": {"1 S-1-5-21-1-2-3-2001\n2 S-1-5-21-1-2-3-2002\n", "O:BAD:P(A;;FA;;;BA)(A;;FW;;;WD)", "lets S-1-1-0 change it"},
		"no slot":            {"", recordSDDL, "not of its form"},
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
	afterSend                                             func()
	repairing                                             bool
	src                                                   string
	checkMember                                           func(Member) error
	record                                                map[int]*windows.SID
	recordErr, problemsErr, denyAddErr, sendErr, startErr error
	passwordErrSlot                                       int
	problems                                              []string
	stopEndErr                                            error
	tt                                                    *testing.T
	refreshed                                             int
	cutsPut                                               []string
	cutsErr                                               error
	// The service account's LSA rights; errors for its reads (readErrs,
	// one per read, then none), its add and its removal; an extra right
	// the add gives too; how often the right was taken off.
	rights            []string
	readErrs          []error
	addErr, removeErr error
	addPreWrite       bool // addErr comes before any write: nothing given
	addExtra          string
	undone            int
	// tokenChecked is what CheckMemberToken was asked: member SID and
	// program; tokenNote and tokenErr its answer.
	tokenChecked []string
	tokenNote    string
	tokenErr     error
	// tokenSaw is the program file's content when the token was checked,
	// tokenAt the steps done by then.
	tokenSaw, tokenAt []string
	// dcAsked is the SIDs a domain controller was asked for, dcAt the
	// steps done by then, dcErr the answer.
	dcAsked, dcAt []string
	dcErr         error
	// said is what the upgrade said it was doing.
	said []string
}

func newFakeUpgrade(t *testing.T) *fakeUpgrade {
	t.Helper()
	useTestFileSDDL(t)
	f := &fakeUpgrade{fakeUninstall: newFakeUninstall(t), tt: t}
	f.record = f.sids
	f.src = t.TempDir()
	writeFiles(t, f.src, map[string]string{programName: "new program", launcherName: "new launcher"})
	logf := func(format string, a ...any) { f.log = append(f.log, fmt.Sprintf(format, a...)) }
	{
		b, c, d, e := memberLookup, readConfig, runnerProblems, runnerNewPassword
		g, h, i, j, k := recordRead, recordWrite, adminOnlyAncestors, adminOnlyFolders, runnerToken
		l, m, n, o, q := taskDenyAdd, serviceStart, serviceStop, sourceCheck, holdWrite
		r, u, v, w := serviceDisabledNow, refreshShortcuts, holdUpdate, holdRead
		x, y, z1, z2, z3 := serviceGrant, serviceGrantUndo, lsaRights, lsaAddRights, lsaRemoveRights
		t.Cleanup(func() {
			memberLookup, readConfig, runnerProblems, runnerNewPassword = b, c, d, e
			recordRead, recordWrite, adminOnlyAncestors, adminOnlyFolders, runnerToken = g, h, i, j, k
			taskDenyAdd, serviceStart, serviceStop, sourceCheck, holdWrite = l, m, n, o, q
			serviceDisabledNow, refreshShortcuts, holdUpdate, holdRead = r, u, v, w
			serviceGrant, serviceGrantUndo, lsaRights, lsaAddRights, lsaRemoveRights = x, y, z1, z2, z3
		})
	}
	oldToken, oldAsk := checkMemberToken, askDomainController
	t.Cleanup(func() { checkMemberToken, askDomainController = oldToken, oldAsk })
	askDomainController = func(sid *windows.SID, say func(string)) error {
		if say == nil {
			t.Error("the question has no way to say what it asks")
		}
		f.dcAsked = append(f.dcAsked, sid.String())
		f.dcAt = append(f.dcAt, strings.Join(f.log, " "))
		return f.dcErr
	}
	checkMemberToken = func(m Member, program string) (string, error) {
		f.tokenChecked = append(f.tokenChecked, m.SID+" "+program)
		b, err := os.ReadFile(program)
		if err != nil {
			t.Errorf("the program checking the token: %v", err)
		}
		f.tokenSaw = append(f.tokenSaw, string(b))
		f.tokenAt = append(f.tokenAt, strings.Join(f.log, " "))
		return f.tokenNote, f.tokenErr
	}
	// The right is there unless a test says otherwise; reads aren't
	// logged.
	f.rights = []string{assignPrimaryToken}
	lsaRights = func(*windows.SID) ([]string, error) {
		if len(f.readErrs) > 0 {
			e := f.readErrs[0]
			f.readErrs = f.readErrs[1:]
			if e != nil {
				return nil, e
			}
		}
		return slices.Clone(f.rights), nil
	}
	lsaAddRights = func(_ *windows.SID, names []string) error {
		logf("grant")
		if f.addPreWrite {
			return fmt.Errorf("%w: %w", runner.ErrRightsNotWritten, f.addErr)
		}
		f.rights = append(f.rights, names...)
		if f.addExtra != "" {
			f.rights = append(f.rights, f.addExtra)
		}
		return f.addErr
	}
	lsaRemoveRights = func(_ *windows.SID, names []string) error {
		logf("ungrant")
		f.undone++
		if f.removeErr != nil {
			return f.removeErr
		}
		f.rights = slices.DeleteFunc(f.rights, func(r string) bool { return slices.Contains(names, r) })
		return nil
	}
	f.checkMember = func(Member) error { logf("member"); return nil }
	refreshShortcuts = func(n, dir string) ([]string, error) {
		f.refreshed++
		if n != "work" || dir != filepath.Join(f.pf, "VettID", "work") {
			f.t().Errorf("shortcuts refreshed for %q in %s", n, dir)
		}
		return f.cutsPut, f.cutsErr
	}
	readConfig = func(string) (channel.ServiceConfig, error) {
		return channel.ServiceConfig{Member: "S-1-5-21-1-2-3-1001"}, nil
	}
	memberLookup = func(s string) (Member, error) { return Member{Name: `PC\agent`, SID: s}, nil }
	adminOnlyAncestors = func(string) error { return nil }
	adminOnlyFolders = func(string) error { logf("folders"); return nil }
	sourceCheck = func(string) error { return nil }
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
	holdWrite = func(path string, st holdState) (bool, holdState, error) {
		logf("hold")
		if b, err := os.ReadFile(path); err == nil {
			return false, parseHold(b), nil
		}
		return true, st, os.WriteFile(path, st.bytes(), 0o644)
	}
	holdUpdate = func(path string, st holdState) error { return os.WriteFile(path, st.bytes(), 0o644) }
	holdRead = func(path string) (holdState, bool, error) {
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return holdState{}, false, nil
		}
		return parseHold(b), err == nil, err
	}
	serviceDisabledNow = func(string) (bool, error) { return f.disabled, nil }
	runnerNewPassword = func(_ string, slot int, sid *windows.SID) ([]byte, error) {
		logf("password %d", slot)
		// A password changed while the hold is there: a failure from
		// here on keeps it, so the service never logs on with the old.
		if _, err := os.Lstat(f.hold()); err != nil {
			t.Errorf("slot %d's password changed without the hold: %v", slot, err)
		}
		if !sid.Equals(f.sids[slot]) {
			t.Errorf("slot %d: a password for %s", slot, sid)
		}
		if slot == f.passwordErrSlot {
			return nil, errors.New("the policy refused it")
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
	serviceStart = func(in *Installed, _ windows.Handle) error {
		logf("start")
		// The service starts held: it tries no stored password and
		// starts no run until the hand-over passes and the hold goes.
		if _, err := os.Lstat(f.hold()); err != nil {
			t.Errorf("the service started without the hold: %v", err)
		}
		if in.Config != f.cfg {
			t.Errorf("started with the configuration %s", in.Config)
		}
		if !f.disabled && f.startErr == nil && !f.repairing {
			// The new program runs: the files in place are the new ones.
			want, _ := os.ReadFile(filepath.Join(f.src, programName))
			if b, _ := os.ReadFile(filepath.Join(f.pf, "VettID", "work", programName)); string(b) != string(want) {
				t.Errorf("started with %q in place, not %q", b, want)
			}
		}
		return f.startErr
	}
	serviceStop = func(string) error { logf("end"); return f.stopEndErr }
	return f
}

func (f *fakeUpgrade) upgrade() (Upgraded, error) {
	return Upgrade(UpgradeOptions{Name: "work", Program: filepath.Join(f.src, programName), CheckMember: f.checkMember,
		Say: func(line string) { f.said = append(f.said, line) },
		SendRunners: func(_ string, pws [][]byte) (string, error) {
			f.log = append(f.log, fmt.Sprintf("handover %d", len(pws)))
			if _, err := os.Lstat(f.hold()); err != nil {
				f.t().Errorf("the hand-over without the hold: %v", err)
			}
			if f.afterSend != nil {
				f.afterSend()
			}
			if f.sendErr != nil {
				return "Runs stay held: x", f.sendErr
			}
			return "Stored.", nil
		}})
}

func (f *fakeUpgrade) t() *testing.T { return f.tt }

func (f *fakeUpgrade) hold() string {
	return filepath.Join(f.pf, "VettID", "work", channel.UpgradeHoldName)
}

func (f *fakeUpgrade) programIs(t *testing.T, want string) {
	t.Helper()
	fileIs(t, filepath.Join(f.pf, "VettID", "work", programName), want)
}

func (f *fakeUpgrade) holdIs(t *testing.T, there bool) {
	t.Helper()
	_, err := os.Lstat(f.hold())
	if (err == nil) != there {
		t.Errorf("the hold: there %v, want %v (%v)", err == nil, there, err)
	}
}

// The upgrade's order: the checks, the hold, the stop and the sweep, the
// files, the new program's start, each run account's new password and
// entries, the hand-over, the service stopped and the hold removed.
func TestUpgradeOrder(t *testing.T) {
	f := newFakeUpgrade(t)
	u, err := f.upgrade()
	if err != nil {
		t.Fatal(err)
	}
	want := "lock check member folders hold disable stop sweep 2 folders enable start password 1 deny 1 password 2 deny 2 handover 2 end unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	f.programIs(t, "new program")
	f.holdIs(t, false)
	if len(u.Replaced) != 2 || f.disabled {
		t.Errorf("replaced %v, disabled %v", u.Replaced, f.disabled)
	}
	gone(t, filepath.Join(f.pf, "VettID", "work", programName+".old"))
}

// Each check stops the upgrade before anything is changed: no hold, the
// start as it was, the program as it was.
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
		"no run account":  {func(f *fakeUpgrade) { delete(f.sids, 2) }, "is not there. Nothing was changed. Run uninstall, then install and pair again"},
		"another SID":     {func(f *fakeUpgrade) { f.record = map[int]*windows.SID{1: f.sids[1], 2: other} }, "not this install's account"},
		"a bad record":    {func(f *fakeUpgrade) { f.recordErr = errors.New("it lets S-1-1-0 change it") }, "lets S-1-1-0"},
		"the same folder": {func(f *fakeUpgrade) { f.src = filepath.Join(f.pf, "VettID", "work") }, "is the installed program"},
		"the source folder": {func(f *fakeUpgrade) {
			sourceCheck = func(string) error { return errors.New("Users may add files to it") }
		}, "only an administrator can change"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeUpgrade(t)
			c.set(f)
			_, err := f.upgrade()
			if !errors.Is(err, ErrUpgradeStopped) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Upgrade: %v", err)
			}
			if got := strings.Join(f.log, " "); strings.Contains(got, "hold") || strings.Contains(got, "disable") {
				t.Errorf("steps: %s", got)
			}
			f.programIs(t, "x")
			f.holdIs(t, false)
		})
	}
}

// The member's own token is checked by the installed program, before the
// hold: a refusal is the member's.
func TestUpgradeChecksMemberToken(t *testing.T) {
	// An upgrade: by the new program, once it is in place.
	f := newFakeUpgrade(t)
	if _, err := f.upgrade(); err != nil {
		t.Fatal(err)
	}
	want := " " + filepath.Join(f.pf, "VettID", "work", programName)
	if len(f.tokenChecked) != 1 || !strings.HasPrefix(f.tokenChecked[0], "S-1-") || !strings.HasSuffix(f.tokenChecked[0], want) {
		t.Errorf("checked %q, want the member's SID and%s", f.tokenChecked, want)
	}
	if len(f.tokenSaw) != 1 || f.tokenSaw[0] != "new program" {
		t.Errorf("checked by %q, want the new program", f.tokenSaw)
	}
	// After the files are swapped, before the start is enabled.
	if want := "lock check member folders hold disable stop sweep 2 folders"; len(f.tokenAt) != 1 || f.tokenAt[0] != want {
		t.Errorf("checked after %q, want after %q", f.tokenAt, want)
	}
	// Refused: the old files put back, the hold removed, the start set
	// back, nothing started.
	f = newFakeUpgrade(t)
	f.tokenErr = fmt.Errorf("%w: %w", ErrTokenNotBuilt, windowsError{code: 1311, err: errors.New("no logon servers")})
	u, err := f.upgrade()
	if !errors.Is(err, ErrUpgradeStopped) || !errors.Is(err, ErrTokenNotBuilt) ||
		!strings.Contains(err.Error(), "the old files were put back") {
		t.Errorf("refused: %v", err)
	}
	// Shown in install's words: text A, with the member's name.
	if r := MemberRefusal(err); r == nil || u.Member == "" ||
		!strings.HasPrefix(Refusal(r, u.Member), u.Member+" is a domain account.") ||
		!strings.Contains(Refusal(r, u.Member), "no domain controller could be reached (no logon servers, error 1311). It installs only for an account it has checked. Connect this computer") {
		t.Errorf("as a refusal (%q): %v", u.Member, r)
	}
	f.programIs(t, "x")
	f.holdIs(t, false)
	if f.disabled {
		t.Error("the start was left disabled")
	}
	if strings.Contains(strings.Join(f.log, " "), "start") {
		t.Errorf("started: %s", strings.Join(f.log, " "))
	}

	// A repair: by the installed program it runs from, before anything
	// is changed; refused, nothing is.
	f = newFakeUpgrade(t)
	if _, err := f.repair(); err != nil {
		t.Fatal(err)
	}
	if len(f.tokenSaw) != 1 || f.tokenSaw[0] != "x" || f.tokenAt[0] != "lock check member folders" {
		t.Errorf("repair checked by %q after %q, want the installed program, before the hold", f.tokenSaw, f.tokenAt)
	}
	f = newFakeUpgrade(t)
	f.tokenErr = fmt.Errorf("%w: by its own token", ErrAdministrator)
	u, err = f.repair()
	if !errors.Is(err, ErrRepairStopped) || !errors.Is(err, ErrAdministrator) {
		t.Errorf("repair refused: %v", err)
	}
	if r := MemberRefusal(err); r == nil || !strings.HasPrefix(Refusal(r, u.Member), u.Member+" is an administrator on this computer.") {
		t.Errorf("repair as a refusal (%q): %v", u.Member, r)
	}
	if got := strings.Join(f.log, " "); strings.Contains(got, "hold") || strings.Contains(got, "stop") {
		t.Errorf("the repair changed something: %s", got)
	}
	// Any other stop is not the member's refusal.
	if MemberRefusal(fmt.Errorf("%w: the service could not be confirmed stopped", ErrUpgradeStopped)) != nil {
		t.Error("another stop taken for the member's refusal")
	}
	// A check service still listed: a note, the upgrade going on.
	f = newFakeUpgrade(t)
	f.tokenNote = "still listed"
	if u, err := f.upgrade(); err != nil || !strings.Contains(u.Note, "still listed") {
		t.Errorf("a note: %q, %v", u.Note, err)
	}
}

// A stop at the stop or the sweep changed nothing: the hold is removed
// and the start set back.
func TestUpgradeStopsAfterHold(t *testing.T) {
	for name, set := range map[string]func(f *fakeUpgrade){
		"the stop":  func(f *fakeUpgrade) { f.stopErr = errors.New("still running") },
		"the sweep": func(f *fakeUpgrade) { f.sweepErr = errors.New("process 7") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeUpgrade(t)
			set(f)
			if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeStopped) {
				t.Errorf("Upgrade: %v", err)
			}
			f.holdIs(t, false)
			f.programIs(t, "x")
			if f.disabled {
				t.Error("the start was left disabled")
			}
		})
	}
}

// A record missing, unreadable or with one run account only stops the
// upgrade and the repair before the hold, with a text that says which and
// what to do; nothing is written from the names (option b, GC #36358).
func TestUpgradeRecordUntrusted(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		one  bool
		want string
	}{
		"missing":    {err: errNoRecord, want: "is missing, so they can't be told from someone else's. Nothing was changed. Run uninstall, then install and pair again"},
		"unreadable": {err: errors.New("it is owned by S-1-5-21-9"), want: "can't be read (it is owned by S-1-5-21-9), so they can't be told"},
		"one only":   {one: true, want: "lists only one of them, so they can't be told"},
	} {
		for _, repair := range []bool{false, true} {
			f := newFakeUpgrade(t)
			f.recordErr = c.err
			if c.one {
				f.record = map[int]*windows.SID{1: f.sids[1]}
			}
			run := f.upgrade
			if repair {
				run = f.repair
			}
			_, err := run()
			stopped := ErrUpgradeStopped
			if repair {
				stopped = ErrRepairStopped
			}
			// The whole line as shown: the stop's words, then the text
			// alone.
			if !errors.Is(err, stopped) || !errors.Is(err, ErrRecordUntrusted) || !strings.HasPrefix(err.Error(), stopped.Error()+": the record of this install's run accounts, ") || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), ErrRecordUntrusted.Error()) {
				t.Errorf("%s, repair %v: %v", name, repair, err)
			}
			if got := strings.Join(f.log, " "); strings.Contains(got, "hold") || strings.Contains(got, "record") || strings.Contains(got, "disable") {
				t.Errorf("%s, repair %v: steps %s", name, repair, got)
			}
			// No member check either: on a domain member it makes and
			// starts a service.
			if len(f.tokenChecked) > 0 {
				t.Errorf("%s, repair %v: the member's token was checked", name, repair)
			}
		}
	}
}

// A new program that does not start: stopped (by the start itself), the
// start disabled, the old files put back, the hold removed, the start set
// back; no password is changed.
func TestUpgradeNoStart(t *testing.T) {
	f := newFakeUpgrade(t)
	f.startErr = errors.New("the service did not respond")
	_, err := f.upgrade()
	if !errors.Is(err, ErrUpgradeNoStart) || !strings.Contains(err.Error(), "did not respond") || !strings.Contains(err.Error(), "the old files were put back") {
		t.Errorf("Upgrade: %v", err)
	}
	want := "lock check member folders hold disable stop sweep 2 folders enable start disable enable unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	f.programIs(t, "x")
	f.holdIs(t, false)

	// One that may still run: nothing is put back, the start stays
	// disabled and the hold stays.
	f = newFakeUpgrade(t)
	f.startErr = &keepError{err: errors.New("it did not start"), why: "it could not be confirmed stopped"}
	if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeHalf) {
		t.Errorf("not confirmed stopped: %v", err)
	}
	f.holdIs(t, true)
	if !f.disabled {
		t.Error("the start was set back")
	}
}

// Old files that can't be put back: half, the start disabled, the hold
// kept, and the error never says the old ones are back.
func TestUpgradeHalf(t *testing.T) {
	f := newFakeUpgrade(t)
	f.startErr = errors.New("it did not start")
	dir := filepath.Join(f.pf, "VettID", "work")
	// The program's .old is held open without delete sharing: it can't
	// be renamed back.
	p, _ := windows.UTF16PtrFromString(filepath.Join(dir, programName+".old"))
	serviceStartReal := serviceStart
	serviceStart = func(in *Installed, h windows.Handle) error {
		hh, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { windows.CloseHandle(hh) })
		return serviceStartReal(in, h)
	}
	_, err := f.upgrade()
	if !errors.Is(err, ErrUpgradeHalf) || strings.Contains(err.Error(), "the old files were put back") {
		t.Errorf("Upgrade: %v", err)
	}
	f.holdIs(t, true)
	if !f.disabled {
		t.Error("the start was set back after a failed put-back")
	}
}

// After the new program runs, a failure keeps the files and the hold,
// with runs held or not known, and the service is stopped: before the
// first password, between the slots, at the entries, and at the
// hand-over.
func TestUpgradeRunsHeld(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(f *fakeUpgrade)
		is   error
		want string
	}{
		"slot 1's password": {func(f *fakeUpgrade) { f.passwordErrSlot = 1 }, ErrUpgradeRunsHeld, "the policy refused it"},
		"slot 2's password": {func(f *fakeUpgrade) { f.passwordErrSlot = 2 }, ErrUpgradeRunsHeld, "the policy refused it"},
		"the entries":       {func(f *fakeUpgrade) { f.denyAddErr = errors.New("a task file refused") }, ErrUpgradeRunsHeld, "a task file refused"},
		"a hold kept":       {func(f *fakeUpgrade) { f.sendErr = fmt.Errorf("%w: slot 1", ErrTasksStillHeld) }, ErrTasksStillHeld, "kept its hold"},
		"not stored":        {func(f *fakeUpgrade) { f.sendErr = errors.New("refused") }, ErrUpgradeRunsHeld, "did not store"},
		"a lost answer":     {func(f *fakeUpgrade) { f.sendErr = fmt.Errorf("%w: reading its answer", ErrHandOverNoAnswer) }, ErrUpgradeUnknown, "reading its answer"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeUpgrade(t)
			c.set(f)
			_, err := f.upgrade()
			if !errors.Is(err, c.is) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Upgrade: %v", err)
			}
			if errors.Is(err, ErrUpgradeUnknown) && errors.Is(err, ErrUpgradeRunsHeld) {
				t.Errorf("a lost answer reported as held: %v", err)
			}
			f.programIs(t, "new program")
			f.holdIs(t, true)
			got := strings.Join(f.log, " ")
			if !strings.HasSuffix(got, "end unlock") || f.disabled {
				t.Errorf("steps: %s (disabled %v)", got, f.disabled)
			}
		})
	}
	// A rerun after a hold kept goes through and removes the hold: the
	// hold already there is taken over.
	f := newFakeUpgrade(t)
	f.denyAddErr = errors.New("a task file refused")
	if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeRunsHeld) {
		t.Fatal(err)
	}
	f.log, f.denyAddErr = nil, nil
	writeFiles(t, f.src, map[string]string{programName: "newer program", launcherName: "newer launcher"})
	if _, err := f.upgrade(); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	f.programIs(t, "newer program")
	f.holdIs(t, false)
}

// An .old left in use by an earlier upgrade (a program of it still
// running, which can't be deleted but can be renamed) is moved aside,
// not a stop.
func TestSettleOldInUse(t *testing.T) {
	useTestFileSDDL(t)
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{programName: "current"})
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, programName+".old")
	b, err := os.ReadFile(filepath.Join(sys, "ping.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, b, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(old, "-n", "30", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	if err := os.Remove(old); err == nil {
		t.Skip("a running program's file could be deleted here")
	}
	swapped, _, err := swapFiles(dir, map[string][]byte{programName: []byte("new")})
	if err != nil || len(swapped) != 1 {
		t.Fatalf("swapFiles: %v, %v", swapped, err)
	}
	fileIs(t, filepath.Join(dir, programName), "new")
	fileIs(t, old, "current")
	m, _ := filepath.Glob(old + "-*")
	if len(m) != 1 {
		t.Errorf("moved aside: %v", m)
	}
}

// An inherited hold stays: upgrade 1 fails after the passwords (hold
// kept), upgrade 2 stops early, and neither the hold nor a start the
// earlier attempt left disabled is undone; upgrade 3 succeeds and clears
// both.
func TestUpgradeInheritedHold(t *testing.T) {
	f := newFakeUpgrade(t)
	f.denyAddErr = errors.New("a task file refused")
	if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeRunsHeld) {
		t.Fatal(err)
	}
	f.holdIs(t, true)
	f.log, f.denyAddErr, f.sweepErr = nil, nil, errors.New("process 7")
	if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeStopped) {
		t.Fatal(err)
	}
	f.holdIs(t, true)

	// Found disabled by an earlier attempt whose hold says it found the
	// start on demand and the files in place: a stop sets it to on demand.
	f.disabled = true
	f.log = nil
	if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeStopped) {
		t.Fatal(err)
	}
	if f.disabled {
		t.Errorf("a start the hold found on demand stays disabled: steps %v", f.log)
	}
	f.holdIs(t, true)

	// One whose hold marks the files as changing (a half-done attempt): a
	// stop leaves it disabled.
	if err := os.WriteFile(f.hold(), holdState{filesChanging: true}.bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	f.disabled = true
	f.log = nil
	if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeStopped) {
		t.Fatal(err)
	}
	if !f.disabled || strings.Contains(strings.Join(f.log, " "), "enable") {
		t.Errorf("a start disabled while the files may be of two versions was set back: steps %v", f.log)
	}
	f.holdIs(t, true)

	f.log, f.sweepErr = nil, nil
	if _, err := f.upgrade(); err != nil {
		t.Fatal(err)
	}
	f.holdIs(t, false)
	if f.disabled {
		t.Error("the start stays disabled after a success")
	}
}

// A file whose new version can't be published after the old one was
// moved aside, and whose old one can't be put back, is half: the start
// stays disabled and the hold stays.
func TestUpgradePublishHalf(t *testing.T) {
	f := newFakeUpgrade(t)
	dir := filepath.Join(f.pf, "VettID", "work")
	// A folder in the program's place once it is moved aside: the new one
	// can't be renamed in, and the old one can't be renamed back.
	origRename := renameHook
	t.Cleanup(func() { renameHook = origRename })
	renameHook = func(from, to string) {
		if strings.HasSuffix(from, programName) && strings.HasSuffix(to, ".old") {
			if err := os.MkdirAll(filepath.Join(dir, programName, "x"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, err := f.upgrade()
	if !errors.Is(err, ErrUpgradeHalf) {
		t.Errorf("Upgrade: %v", err)
	}
	f.holdIs(t, true)
	if !f.disabled {
		t.Error("the start was set back")
	}
}

// A hold that can't be removed after a hand-over that passed is a
// failure: runs stay held, and a start found disabled stays so.
func TestUpgradeHoldNotRemoved(t *testing.T) {
	f := newFakeUpgrade(t)
	f.disabled = true
	f.afterSend = func() {
		// A folder with something in it in the hold's place can't be
		// removed.
		if err := os.Remove(f.hold()); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(f.hold(), "x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_, err := f.upgrade()
	if !errors.Is(err, ErrUpgradeRunsHeld) || !strings.Contains(err.Error(), "could not be removed") {
		t.Errorf("Upgrade: %v", err)
	}
	if !f.disabled {
		t.Errorf("a start found disabled was set to on demand: steps %v", f.log)
	}
	f.holdIs(t, true)
}

// An old file in use when the new program runs is moved aside under a
// fresh name before its removal is scheduled, so its own name is free.
func TestDropOldInUse(t *testing.T) {
	dir := t.TempDir()
	ping, err := exec.LookPath("ping")
	if err != nil {
		t.Skip(err)
	}
	b, err := os.ReadFile(ping)
	if err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, programName+".old")
	if err := os.WriteFile(old, b, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(old, "-n", "30", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	saved := scheduleRemoval
	t.Cleanup(func() { scheduleRemoval = saved })
	var scheduled []string
	scheduleRemoval = func(p string) error { scheduled = append(scheduled, p); return nil }
	later, notes := dropOld(dir, []string{programName, "+" + launcherName})
	if len(later) != 1 || !strings.HasPrefix(later[0], old+"-") || len(notes) != 0 || len(scheduled) != 1 || scheduled[0] != later[0] {
		t.Fatalf("later: %v, notes %v, scheduled %v", later, notes, scheduled)
	}
	if _, err := os.Lstat(old); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the old name is still taken: %v", err)
	}
	if _, err := os.Lstat(later[0]); err != nil {
		t.Errorf("the file moved aside: %v", err)
	}

	// A removal at restart that can't be set: not listed as later, but
	// named in a note.
	if err := os.WriteFile(old, b, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd2 := exec.Command(old, "-n", "30", "127.0.0.1")
	if err := cmd2.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd2.Process.Kill(); cmd2.Wait() })
	scheduleRemoval = func(string) error { return errors.New("access is denied") }
	later, notes = dropOld(dir, []string{programName})
	if len(later) != 0 || len(notes) != 1 || !strings.Contains(notes[0], old+"-") || !strings.Contains(notes[0], "could not be set to remove it at the next restart (access is denied)") {
		t.Errorf("not scheduled: later %v, notes %q", later, notes)
	}
}

// The service's answer to a hand-over that passed is kept, to be
// printed; a failure's is in its error.
func TestUpgradeAnswered(t *testing.T) {
	f := newFakeUpgrade(t)
	u, err := f.upgrade()
	if err != nil || u.Answered != "Stored." {
		t.Errorf("Upgrade: %q, %v", u.Answered, err)
	}
	f.sendErr = fmt.Errorf("%w: x", ErrTasksStillHeld)
	if u, err := f.upgrade(); !errors.Is(err, ErrUpgradeRunsHeld) || u.Answered != "" {
		t.Errorf("held: %q, %v", u.Answered, err)
	}
}

// The Start menu's shortcuts are written again after an upgrade or a
// repair that passed, never after one that failed; a failure to write
// them is only said.
func TestUpgradeShortcuts(t *testing.T) {
	f := newFakeUpgrade(t)
	f.cutsPut = []string{`C:\PD\Start Menu\Programs\VettID\Pair work.lnk`}
	u, err := f.upgrade()
	if err != nil || f.refreshed != 1 || !slices.Equal(u.Shortcuts, f.cutsPut) || u.Note != "" {
		t.Fatalf("upgrade: %v, %d refreshes, %q, note %q", err, f.refreshed, u.Shortcuts, u.Note)
	}
	f.cutsPut, f.cutsErr = nil, errors.New("refused")
	u, err = f.repair()
	if err != nil || f.refreshed != 2 || u.Note != "The Start menu shortcuts could not be written again (refused)." {
		t.Fatalf("repair: %v, %d refreshes, note %q", err, f.refreshed, u.Note)
	}
	// Refused at the Start menu's folder: the refusal's guidance, and the
	// repair that writes them again.
	f.cutsErr = fmt.Errorf("%w: C:\\PD is a link or junction", ErrProgramsLink)
	u, err = f.upgrade()
	if want := "The Start menu shortcuts were not written again. Windows' Start menu folder shared by every user, or a folder above it, is a link or junction (C:\\PD is a link or junction), so the connector's shortcuts could end up somewhere else. On Windows as installed, none of them is. An administrator should find out why the folder named is one; don't remove the Start menu folder, which holds every program's shortcuts. Then write them again from the installed program, " + filepath.Join(f.pf, "VettID", "work", "vettid-agent.exe") + ", with vettid-agent install --repair --name work. A repair gives the run accounts new passwords and ends runs in progress."; err != nil || u.Note != want {
		t.Fatalf("upgrade, the folder refused: %v, note\n got %s\nwant %s", err, u.Note, want)
	}
	f.refreshed = 2
	// Written again, but its check in place failed: said as that.
	f.cutsPut, f.cutsErr = []string{`C:\PD\Start Menu\Programs\VettID\Pair work.lnk`}, fmt.Errorf("%w: x", errShortcutUnchecked)
	u, err = f.repair()
	if err != nil || !slices.Equal(u.Shortcuts, f.cutsPut) || !strings.HasPrefix(u.Note, "A Start menu shortcut was written again, but the check that only an administrator can change it failed (") {
		t.Fatalf("repair, a check in place failing: %v, %q, note %q", err, u.Shortcuts, u.Note)
	}
	f.refreshed = 2
	f.cutsPut, f.cutsErr = nil, nil
	f.sendErr = fmt.Errorf("%w: x", ErrTasksStillHeld)
	if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeRunsHeld) || f.refreshed != 2 {
		t.Fatalf("a failed upgrade: %v, %d refreshes", err, f.refreshed)
	}
}

// repair is upgrade's call as Repair.
func (f *fakeUpgrade) repair() (Upgraded, error) {
	return f.repairFrom(filepath.Join(f.pf, "VettID", "work", programName))
}

func (f *fakeUpgrade) repairFrom(program string) (Upgraded, error) {
	f.repairing = true
	return Repair(RepairOptions{Name: "work", Program: program, CheckMember: f.checkMember,
		SendRunners: func(_ string, pws [][]byte) (string, error) {
			f.log = append(f.log, fmt.Sprintf("handover %d", len(pws)))
			if _, err := os.Lstat(f.hold()); err != nil {
				f.t().Errorf("the hand-over without the hold: %v", err)
			}
			if f.sendErr != nil {
				return "Runs stay held: x", f.sendErr
			}
			return "Stored.", nil
		}})
}

// A repair is the upgrade's run without files: the program stays, the
// service is started as it is, and the run accounts get a new pair; its
// outcomes are the repair's own.
func TestRepair(t *testing.T) {
	f := newFakeUpgrade(t)
	dir := filepath.Join(f.pf, "VettID", "work")
	before, err := os.ReadFile(filepath.Join(dir, programName))
	if err != nil {
		t.Fatal(err)
	}
	u, err := f.repair()
	if err != nil {
		t.Fatal(err)
	}
	want := "lock check member folders hold disable stop sweep 2 folders enable start password 1 deny 1 password 2 deny 2 handover 2 end unlock"
	if got := strings.Join(f.log, " "); got != want {
		t.Errorf("steps\n got %s\nwant %s", got, want)
	}
	if len(u.Replaced) != 0 || len(u.Later) != 0 || u.Answered != "Stored." {
		t.Errorf("Repaired: %+v", u)
	}
	if after, err := os.ReadFile(filepath.Join(dir, programName)); err != nil || !bytes.Equal(after, before) {
		t.Errorf("the program changed: %v", err)
	}
	f.holdIs(t, false)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".old") || strings.HasSuffix(e.Name(), ".new") {
			t.Errorf("left in the program folder: %s", e.Name())
		}
	}

	// Its outcomes are the repair's, not the upgrade's.
	f.log, f.sweepErr = nil, errors.New("process 7")
	if _, err := f.repair(); !errors.Is(err, ErrRepairStopped) || errors.Is(err, ErrUpgradeStopped) {
		t.Errorf("a stop: %v", err)
	}
	f.holdIs(t, false)
	f.log, f.sweepErr, f.startErr = nil, nil, errors.New("the service did not respond")
	if _, err := f.repair(); !errors.Is(err, ErrRepairNoStart) || strings.Contains(err.Error(), "old files") {
		t.Errorf("no start: %v", err)
	}
	f.holdIs(t, false)
	if f.disabled {
		t.Error("the start stays disabled after a repair that did not start")
	}
	f.log, f.startErr, f.sendErr = nil, nil, fmt.Errorf("%w: x", ErrTasksStillHeld)
	if _, err := f.repair(); !errors.Is(err, ErrRepairRunsHeld) {
		t.Errorf("held: %v", err)
	}
	f.holdIs(t, true)
	f.log, f.sendErr = nil, fmt.Errorf("%w: lost", ErrHandOverNoAnswer)
	if _, err := f.repair(); !errors.Is(err, ErrRepairUnknown) {
		t.Errorf("lost: %v", err)
	}
	f.holdIs(t, true)
	f.log, f.sendErr = nil, nil
	if _, err := f.repair(); err != nil {
		t.Fatal(err)
	}
	f.holdIs(t, false)
}

// The repair's own checks stop it before the hold: a program other than
// the installed one, and files an upgrade stopped part way left.
func TestRepairChecks(t *testing.T) {
	f := newFakeUpgrade(t)
	dir := filepath.Join(f.pf, "VettID", "work")
	if _, err := f.repairFrom(filepath.Join(f.src, programName)); !errors.Is(err, ErrRepairStopped) || !strings.Contains(err.Error(), "the repair runs from the installed program") {
		t.Errorf("another program: %v", err)
	}
	for _, left := range []string{programName + ".old", launcherName + ".new"} {
		f.log = nil
		writeFiles(t, dir, map[string]string{left: "x"})
		_, err := f.repair()
		want := ", left by an earlier upgrade, was in use and could not be removed: remove it after a restart, then run the repair again"
		if strings.HasSuffix(left, ".new") {
			want = ", left by an earlier upgrade, is in the program folder: run the upgrade again, which settles it"
		}
		if !errors.Is(err, ErrRepairStopped) || !strings.Contains(err.Error(), filepath.Join(dir, left)+want) {
			t.Errorf("%s left: %v", left, err)
		}
		if got := strings.Join(f.log, " "); strings.Contains(got, "hold") || strings.Contains(got, "disable") {
			t.Errorf("%s left: steps %s", left, got)
		}
		f.holdIs(t, false)
		if err := os.Remove(filepath.Join(dir, left)); err != nil {
			t.Fatal(err)
		}
	}
	// A file moved aside by an earlier upgrade is not a stop.
	writeFiles(t, dir, map[string]string{programName + ".old-0a1b2c3d": "x"})
	f.log = nil
	if _, err := f.repair(); err != nil {
		t.Errorf("with a file moved aside: %v", err)
	}
}

// A start found disabled with no earlier hold was disabled by someone
// else: it is disabled again on success, and said so. One found with an
// earlier attempt's hold was disabled by that attempt: success sets it
// to on demand. For the upgrade and the repair.
func TestStartAsFound(t *testing.T) {
	for _, run := range []string{"upgrade", "repair"} {
		t.Run(run, func(t *testing.T) {
			f := newFakeUpgrade(t)
			do := f.upgrade
			if run == "repair" {
				do = f.repair
			}
			f.disabled = true
			u, err := do()
			if err != nil || !f.disabled || !strings.Contains(u.Note, "The service's start was disabled before this "+run+", so it is disabled again") {
				t.Errorf("disabled by someone else: disabled %v, note %q, %v", f.disabled, u.Note, err)
			}
			f.holdIs(t, false)
			if err := os.WriteFile(f.hold(), holdState{}.bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			f.disabled = true
			u, err = do()
			if err != nil || f.disabled || strings.Contains(u.Note, "disabled again") {
				t.Errorf("disabled by an earlier attempt: disabled %v, note %q, %v", f.disabled, u.Note, err)
			}
			f.holdIs(t, false)
		})
	}
}

// A start that can't be set back keeps the hold: on success (disabled
// again) and on a stop (on demand again).
func TestStartNotSetBackKeepsHold(t *testing.T) {
	f := newFakeUpgrade(t)
	saved := serviceDisable
	t.Cleanup(func() { serviceDisable = saved })
	f.disabled = true
	calls := 0
	serviceDisable = func(s string) error {
		calls++
		if calls > 1 {
			return errors.New("access is denied")
		}
		return saved(s)
	}
	if _, err := f.repair(); !errors.Is(err, ErrRepairRunsHeld) || strings.Count(err.Error(), "could not be disabled again: access is denied") != 1 {
		t.Errorf("not disabled again (said once): %v", err)
	}
	f.holdIs(t, true)
	serviceDisable = saved
	if err := os.Remove(f.hold()); err != nil {
		t.Fatal(err)
	}

	f.disabled = false
	f.sweepErr = errors.New("process 7")
	enable := serviceEnable
	t.Cleanup(func() { serviceEnable = enable })
	serviceEnable = func(string) (bool, error) { return false, errors.New("access is denied") }
	_, err := f.upgrade()
	if !errors.Is(err, ErrUpgradeStopped) || !errors.Is(err, ErrUpgradeRunsHeld) || !strings.Contains(err.Error(), "could not be set back to on demand") {
		t.Errorf("not enabled again: %v", err)
	}
	f.holdIs(t, true)
}

// The hold's state: written as read, and a line missing or not as
// written counts as yes.
func TestHoldState(t *testing.T) {
	for _, st := range []holdState{{}, {startDisabled: true}, {filesChanging: true}, {startDisabled: true, filesChanging: true}} {
		if got := parseHold(st.bytes()); got != st {
			t.Errorf("%+v read back as %+v", st, got)
		}
	}
	yes := holdState{startDisabled: true, filesChanging: true, defaulted: true}
	for what, b := range badHolds() {
		if got := parseHold(b); got != yes {
			t.Errorf("%s: %+v", what, got)
		}
	}
}

// badHolds are holds in no form the writer makes.
func badHolds() map[string][]byte {
	ok := string(holdState{}.bytes())
	return map[string][]byte{
		"an older hold":         []byte(holdFirstLine + "\n"),
		"a field missing":       []byte(holdFirstLine + "\n" + holdStartDisabled + "no\n"),
		"conflicting repeats":   []byte(ok + holdFilesChanging + "yes\n"),
		"torn":                  []byte(ok[:len(ok)-4]),
		"trailing data":         []byte(ok + "x"),
		"a value not yes or no": []byte(holdFirstLine + "\n" + holdStartDisabled + "no\n" + holdFilesChanging + "maybe\n"),
		"oversized":             append([]byte(ok), bytes.Repeat([]byte(" "), holdCap)...),
		"empty":                 nil,
	}
}

// A hold in no form the writer makes stops the repair before anything
// changes: it is kept as it is, and nothing is handed over.
func TestRepairRefusedOnBadHold(t *testing.T) {
	for what, b := range badHolds() {
		t.Run(what, func(t *testing.T) {
			f := newFakeUpgrade(t)
			if err := os.WriteFile(f.hold(), b, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := f.repair()
			if !errors.Is(err, ErrRepairStopped) || !strings.Contains(err.Error(), "may be of two versions") {
				t.Errorf("repair: %v", err)
			}
			if got := strings.Join(f.log, " "); strings.Contains(got, "handover") || strings.Contains(got, "disable") {
				t.Errorf("steps %s", got)
			}
			if after, err := os.ReadFile(f.hold()); err != nil || !bytes.Equal(after, b) {
				t.Errorf("the hold changed: %v", err)
			}
		})
	}
}

// A mark that can't be written before the swap stops the upgrade; one
// that can't be cleared after it is a note.
func TestHoldUpdateFails(t *testing.T) {
	f := newFakeUpgrade(t)
	upd := holdUpdate
	calls, failAt := 0, 1
	holdUpdate = func(path string, st holdState) error {
		calls++
		if calls == failAt {
			return errors.New("access is denied")
		}
		return upd(path, st)
	}
	if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeStopped) || !strings.Contains(err.Error(), "marking the files as changing") {
		t.Errorf("the mark not written: %v", err)
	}
	f.holdIs(t, false)
	if _, err := os.Lstat(filepath.Join(f.pf, "VettID", "work", programName+".new")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file was staged: %v", err)
	}
	calls, failAt, f.log = 0, 2, nil
	u, err := f.upgrade()
	if err != nil || !strings.Contains(u.Note, "The upgrade's hold could not be updated (access is denied)") {
		t.Errorf("the mark not cleared: note %q, %v", u.Note, err)
	}
	f.holdIs(t, false)
}

// A hold taken over that was in no form the writer makes: the start is
// disabled again on success, and the note says it may have been.
func TestStartDefaultedHold(t *testing.T) {
	f := newFakeUpgrade(t)
	if err := os.WriteFile(f.hold(), []byte(holdFirstLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	u, err := f.upgrade()
	if err != nil || !f.disabled || !strings.Contains(u.Note, "The service's start may have been (the upgrade's hold could not be read as written) disabled before this upgrade") {
		t.Errorf("disabled %v, note %q, %v", f.disabled, u.Note, err)
	}
}

// An upgrade marks the files as changing before the first rename and
// clears it once both new files run: a retry whose launcher fails after
// the program's .old was settled leaves no .new or .old, and the repair
// is still refused; an upgrade that completes lets it run.
func TestRepairRefusedAfterMixedRetry(t *testing.T) {
	f := newFakeUpgrade(t)
	dir := filepath.Join(f.pf, "VettID", "work")
	var marks []bool
	upd := holdUpdate
	holdUpdate = func(path string, st holdState) error {
		marks = append(marks, st.filesChanging)
		return upd(path, st)
	}
	// Attempt 1 stops after the passwords: the hold stays, its mark
	// cleared (both files were in place and ran).
	f.denyAddErr = errors.New("a task file refused")
	if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeRunsHeld) {
		t.Fatal(err)
	}
	if fmt.Sprint(marks) != "[true false]" {
		t.Errorf("marks %v, want set then cleared", marks)
	}
	// Attempt 2: the launcher can't be staged (a folder with something
	// in it in the way of its .new), after the program was swapped.
	f.denyAddErr = nil
	block := filepath.Join(dir, launcherName+".new")
	origRename := renameHook
	t.Cleanup(func() { renameHook = origRename })
	renameHook = func(from, to string) {
		if strings.HasSuffix(to, programName) && strings.HasSuffix(from, ".new") {
			if err := os.MkdirAll(filepath.Join(block, "x"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := f.upgrade(); err == nil {
		t.Fatal("the retry passed with its launcher blocked")
	}
	renameHook = origRename
	if err := os.RemoveAll(block); err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{programName + ".new", programName + ".old", launcherName + ".new", launcherName + ".old"} {
		if _, err := os.Lstat(filepath.Join(dir, e)); err == nil {
			os.Remove(filepath.Join(dir, e))
		}
	}
	f.holdIs(t, true)
	f.log = nil
	_, err := f.repair()
	if !errors.Is(err, ErrRepairStopped) || !strings.Contains(err.Error(), "an upgrade stopped part way while it changed the program files") {
		t.Errorf("repair after a mixed retry: %v", err)
	}
	if strings.Contains(strings.Join(f.log, " "), "handover") {
		t.Errorf("the repair handed over: %v", f.log)
	}
	f.holdIs(t, true)
	// An upgrade that completes clears it all; the repair then runs.
	f.log = nil
	if _, err := f.upgrade(); err != nil {
		t.Fatal(err)
	}
	f.holdIs(t, false)
	if _, err := f.repair(); err != nil {
		t.Errorf("repair after a completed upgrade: %v", err)
	}
}

// A start an administrator disabled stays disabled across attempts: the
// first attempt's hold keeps it, a failed hand-over keeps the hold, and
// the repair that then succeeds disables the start again.
func TestStartDisabledAcrossAttempts(t *testing.T) {
	f := newFakeUpgrade(t)
	f.disabled = true
	f.sendErr = fmt.Errorf("%w: x", ErrTasksStillHeld)
	if _, err := f.upgrade(); !errors.Is(err, ErrUpgradeRunsHeld) {
		t.Fatal(err)
	}
	f.holdIs(t, true)
	f.sendErr = nil
	f.log = nil
	u, err := f.repair()
	if err != nil || !f.disabled || !strings.Contains(u.Note, "so it is disabled again") || !strings.Contains(u.Note, "sc.exe config") {
		t.Errorf("the repair after: disabled %v, note %q, %v", f.disabled, u.Note, err)
	}
	f.holdIs(t, false)
}

// A moved-aside old file whose removal at restart can't be set, met by
// settleLeftovers, is named in a note.
func TestSettleLeftoversNotScheduled(t *testing.T) {
	useTestFileSDDL(t)
	dir := t.TempDir()
	ping, err := exec.LookPath("ping")
	if err != nil {
		t.Skip(err)
	}
	b, err := os.ReadFile(ping)
	if err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, programName+".old")
	if err := os.WriteFile(old, b, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, dir, map[string]string{programName: "current"})
	cmd := exec.Command(old, "-n", "30", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	if err := os.Remove(old); err == nil {
		t.Skip("a running program's file could be deleted here")
	}
	saved := scheduleRemoval
	t.Cleanup(func() { scheduleRemoval = saved })
	scheduleRemoval = func(string) error { return errors.New("access is denied") }
	_, notes, err := swapFiles(dir, map[string][]byte{programName: []byte("new")})
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], old+"-") || !strings.Contains(notes[0], "(access is denied)") {
		t.Errorf("notes %q, %v", notes, err)
	}
}

// The real hold functions: written, found again with its state, replaced
// through its -next copy (one a stop left is replaced too), read back;
// a hold others can change is refused. CI only (owned by Administrators).
func TestHoldFilesReal(t *testing.T) {
	requireElevatedInstall(t)
	dir := t.TempDir()
	hold := filepath.Join(dir, channel.UpgradeHoldName)
	created, st, err := writeHold(hold, holdState{startDisabled: true})
	if err != nil || !created || st != (holdState{startDisabled: true}) {
		t.Fatalf("writeHold: %v, %+v, %v", created, st, err)
	}
	created, st, err = writeHold(hold, holdState{})
	if err != nil || created || st != (holdState{startDisabled: true}) {
		t.Errorf("writeHold again: %v, %+v, %v", created, st, err)
	}
	if err := os.WriteFile(hold+"-next", []byte("left by a stop"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := updateHold(hold, holdState{startDisabled: true, filesChanging: true}); err != nil {
		t.Fatalf("updateHold: %v", err)
	}
	if _, err := os.Lstat(hold + "-next"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the -next copy is left: %v", err)
	}
	st, there, err := readHold(hold)
	if err != nil || !there || st != (holdState{startDisabled: true, filesChanging: true}) {
		t.Errorf("readHold: %+v, %v, %v", st, there, err)
	}
	if _, there, err := readHold(filepath.Join(dir, "none")); err != nil || there {
		t.Errorf("readHold of none: %v, %v", there, err)
	}
	// One the Users group may change.
	open := filepath.Join(dir, "open")
	if err := writeNewWithAccess(open, holdState{}.bytes(), "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;BU)"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readHold(open); err == nil {
		t.Error("a hold others can change was read")
	}
	if _, _, err := writeHold(open, holdState{}); err == nil {
		t.Error("a hold others can change was taken over")
	}
}

// A repair gives the service's account back its right before the start,
// read back; one that then fails takes it off again, and that right only;
// one refused (other rights, a read or read-back that fails) stops before
// the start; an undo that fails keeps the hold, whoever wrote it; an
// upgrade never gives it.
func TestRepairRegrants(t *testing.T) {
	f := newFakeUpgrade(t)
	hold := f.hold()
	steps := func() string { return strings.Join(f.log, " ") }
	noHold := func(what string) {
		t.Helper()
		if _, err := os.Lstat(hold); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the hold is left (%v)", what, err)
		}
	}
	reset := func() {
		f.log, f.rights, f.readErrs, f.addErr, f.removeErr, f.addExtra, f.undone, f.sendErr, f.startErr, f.addPreWrite = nil, nil, nil, nil, nil, "", 0, nil, nil, false
		os.Remove(hold)
	}

	// Taken off: given back before the start.
	reset()
	u, err := f.repair()
	if err != nil || !u.Regranted || f.undone != 0 || !slices.Equal(f.rights, []string{assignPrimaryToken}) {
		t.Fatalf("repair: %v, regranted %v, undone %d, rights %v", err, u.Regranted, f.undone, f.rights)
	}
	if got := steps(); !strings.Contains(got, "sweep 2 grant") || strings.Index(got, "grant") > strings.Index(got, "start") {
		t.Errorf("not given before the start: %s", got)
	}
	noHold("a repair that gave it")

	// Held already: nothing given.
	f.log, f.undone = nil, 0
	if u, err := f.repair(); err != nil || u.Regranted || strings.Contains(steps(), "grant") {
		t.Errorf("held already: %v, regranted %v, steps %s", err, u.Regranted, steps())
	}

	// The repair fails after it: that right is taken off again.
	reset()
	f.sendErr = fmt.Errorf("%w: x", ErrTasksStillHeld)
	u, err = f.repair()
	if !errors.Is(err, ErrRepairRunsHeld) || u.Regranted || f.undone != 1 || len(f.rights) != 0 {
		t.Errorf("a failed repair: %v, regranted %v, undone %d, rights %v", err, u.Regranted, f.undone, f.rights)
	}

	// Refused before the start, nothing given: other rights, or a read
	// that fails.
	for _, c := range []struct {
		what   string
		rights []string
		reads  []error
		want   string
	}{
		{"other rights", []string{"SeDebugPrivilege", assignPrimaryToken}, nil, "it holds SeDebugPrivilege, SeAssignPrimaryTokenPrivilege, not SeAssignPrimaryTokenPrivilege only"},
		{"a read that fails", nil, []error{errors.New("NTSTATUS 0xc0000022")}, "its rights could not be read: NTSTATUS 0xc0000022"},
	} {
		reset()
		f.rights, f.readErrs = c.rights, c.reads
		_, err := f.repair()
		if !errors.Is(err, ErrRepairStopped) || !strings.Contains(err.Error(), c.want) || strings.Contains(steps(), "start") || strings.Contains(steps(), "grant") {
			t.Errorf("%s: %v, steps %s", c.what, err, steps())
		}
		noHold(c.what)
	}

	// Given, then refused: taken off again (that right only: one someone
	// else added stays, for the next repair to refuse), and stopped
	// before the start.
	for _, c := range []struct {
		what  string
		set   func()
		want  string
		after []string
	}{
		{"an add that fails", func() { f.addErr = errors.New("NTSTATUS 0xc0000001") }, "it may have been given (the add failed: NTSTATUS 0xc0000001); the right this repair may have given it was taken off again", nil},
		{"a read-back that fails", func() { f.readErrs = []error{nil, errors.New("NTSTATUS 0xc0000022")} }, "it was given, but could not be read back: NTSTATUS 0xc0000022; the right this repair gave it was taken off again", nil},
		{"a read-back with another right", func() { f.addExtra = "SeDebugPrivilege" }, "it was given, but read back as [SeAssignPrimaryTokenPrivilege, SeDebugPrivilege]; the right this repair gave it was taken off again", []string{"SeDebugPrivilege"}},
	} {
		reset()
		c.set()
		_, err := f.repair()
		if !errors.Is(err, ErrRepairStopped) || err.Error() != "the connector was not repaired: the service account's right SeAssignPrimaryTokenPrivilege: "+c.want ||
			strings.Contains(steps(), "start") || f.undone != 1 || !slices.Equal(f.rights, c.after) {
			t.Errorf("%s: %v, steps %s, undone %d, rights %v", c.what, err, steps(), f.undone, f.rights)
		}
		noHold(c.what)
	}

	// An add that fails before it writes (the policy not opened): nothing
	// given, nothing taken off, nothing said as given.
	reset()
	f.addErr, f.addPreWrite = errors.New("LsaOpenPolicy: NTSTATUS 0xc0000022"), true
	if u, err := f.repair(); !errors.Is(err, ErrRepairStopped) || u.Regranted || f.undone != 0 || strings.Contains(steps(), "start") ||
		!strings.Contains(err.Error(), "it could not be given: no right was written: LsaOpenPolicy") || strings.Contains(err.Error(), "taken off") {
		t.Errorf("an add that fails before it writes: %v, regranted %v, undone %d, steps %s", err, u.Regranted, f.undone, steps())
	}
	noHold("an add that fails before it writes")

	// An undo that fails, on each path, with no earlier hold: the hold
	// this attempt wrote stays, and runs are said to stay held. A failed
	// start releases the hold before the deferred undo runs: kept all the
	// same.
	for _, c := range []struct {
		what      string
		set       func()
		regranted bool
		also      error
	}{
		{"refused at once", func() { f.addExtra = "SeDebugPrivilege" }, true, nil},
		{"an add that may have given it", func() { f.addErr = errors.New("NTSTATUS 0xc0000001") }, false, nil},
		{"a later failure", func() { f.sendErr = fmt.Errorf("%w: x", ErrTasksStillHeld) }, true, nil},
		{"a failed start", func() { f.startErr = errors.New("it did not start") }, true, ErrRepairNoStart},
	} {
		reset()
		c.set()
		f.removeErr = errors.New("NTSTATUS 0xc0000022")
		u, err := f.repair()
		if !errors.Is(err, ErrRepairRunsHeld) || u.Regranted != c.regranted || !strings.Contains(err.Error(), "could not be taken off again (NTSTATUS 0xc0000022)") ||
			(c.also != nil && !errors.Is(err, c.also)) || (!c.regranted && !strings.Contains(err.Error(), "may have given it could not be taken off again")) {
			t.Errorf("%s, the undo failing: %v, regranted %v", c.what, err, u.Regranted)
		}
		if _, herr := os.Lstat(hold); herr != nil {
			t.Errorf("%s, the undo failing: the hold is gone (%v)", c.what, herr)
		}
	}

	// Held, and the start still refused with 1297: the other required
	// privilege is named.
	reset()
	f.rights = []string{assignPrimaryToken}
	f.startErr = fmt.Errorf("starting: %w", errIncompatiblePrivilege)
	if _, err := f.repair(); !errors.Is(err, errIncompatiblePrivilege) || !strings.Contains(err.Error(), "when this repair read it back, the service's account held SeAssignPrimaryTokenPrivilege, so the next to check is the other privilege the service requires, \"Bypass traverse checking\" (SeChangeNotifyPrivilege)") {
		t.Errorf("1297 with the right held: %v", err)
	}
	f.startErr = nil

	// An upgrade never gives it.
	reset()
	if _, err := f.upgrade(); err != nil || strings.Contains(steps(), "grant") {
		t.Errorf("upgrade: %v, steps %v", err, f.log)
	}
}

// An upgrade's or a repair's error as shown: the member's refusal in
// install's words; where files are left to put back or runs stay held,
// the full error too, naming them.
func TestUpgradeErrorText(t *testing.T) {
	refused := &memberRefused{fmt.Errorf("%w: by its own token", ErrAdministrator)}
	const text = `DOM\bob is an administrator on this computer.`
	for _, c := range []struct {
		name string
		err  error
		want []string
		not  string
	}{
		{"not the member's", fmt.Errorf("%w: the service could not be confirmed stopped", ErrUpgradeStopped), []string{"the service could not be confirmed stopped"}, text},
		{"stopped", fmt.Errorf("%w: the member account DOM\\bob no longer passes install's checks: %w; the old files were put back", ErrUpgradeStopped, refused), []string{text}, "old files"},
		{"half", fmt.Errorf("%w: the member account DOM\\bob no longer passes install's checks: %w; and putting the old files back failed, so the files named may be the new or the old version: C:\\PF\\VettID\\work\\vettid-agent.exe: access denied (the old file is C:\\PF\\VettID\\work\\vettid-agent.exe.old)", ErrUpgradeHalf, refused),
			[]string{text, "\n", `the old file is C:\PF\VettID\work\vettid-agent.exe.old`}, ""},
		{"runs held", errors.Join(fmt.Errorf("%w: %w", ErrUpgradeStopped, refused), fmt.Errorf("%w: the hold could not be removed", ErrUpgradeRunsHeld)), []string{text, "\n", "the hold could not be removed"}, ""},
		{"repair half", fmt.Errorf("%w: %w; the start could not be set back", ErrRepairHalf, refused), []string{text, "\n", "the start could not be set back"}, ""},
		{"repair runs held", errors.Join(fmt.Errorf("%w: %w", ErrRepairStopped, refused), fmt.Errorf("%w: kept", ErrRepairRunsHeld)), []string{text, "\n", "kept"}, ""},
	} {
		act := ActUpgrade
		if strings.HasPrefix(c.name, "repair") {
			act = ActRepair
		}
		got := UpgradeErrorText(c.err, `DOM\bob`, act)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q lacks %q", c.name, got, w)
			}
		}
		if c.not != "" && strings.Contains(got, c.not) {
			t.Errorf("%s: %q has %q", c.name, got, c.not)
		}
	}
}

// An upgrade for a domain member asks first whether a domain controller
// answers for its domain: "no such domain" refuses with text A before
// anything is held, disabled or stopped; any other answer goes on to the
// token check. A repair, whose token check comes before any change, and
// a local member are not asked.
func TestUpgradeAsksDomainControllerFirst(t *testing.T) {
	f := newFakeUpgrade(t)
	if _, err := f.upgrade(); err != nil {
		t.Fatal(err)
	}
	if len(f.dcAsked) != 1 || f.dcAsked[0] != "S-1-5-21-1-2-3-1001" || f.dcAt[0] != "lock check member" {
		t.Errorf("asked for %q after %q, want the member before anything else", f.dcAsked, f.dcAt)
	}

	f = newFakeUpgrade(t)
	f.dcErr = fmt.Errorf("no domain controller answered for vt.lab: %w", windowsError{code: errNoSuchDomainCode, err: windows.Errno(errNoSuchDomainCode)})
	u, err := f.upgrade()
	if !errors.Is(err, ErrUpgradeStopped) || !errors.Is(err, ErrTokenNotBuilt) {
		t.Fatalf("refused: %v", err)
	}
	if got := strings.Join(f.log, " "); got != "lock check member unlock" {
		t.Errorf("did %q, want nothing past the member's check", got)
	}
	if len(f.tokenChecked) != 0 {
		t.Errorf("the token was checked too: %q", f.tokenChecked)
	}
	f.programIs(t, "x")
	f.holdIs(t, false)
	r := MemberRefusal(err)
	if r == nil || !strings.Contains(RefusalFor(r, u.Member, ActUpgrade), "no domain controller could be reached (no domain controller answered for vt.lab") {
		t.Errorf("as a refusal: %q", RefusalFor(r, u.Member, ActUpgrade))
	}

	// A repair is not asked.
	f = newFakeUpgrade(t)
	if _, err := f.repair(); err != nil {
		t.Fatal(err)
	}
	if len(f.dcAsked) != 0 {
		t.Errorf("a repair asked: %q", f.dcAsked)
	}
}

// askBeforeUpgrade: only a domain member is asked, and only "no such
// domain" refuses.
func TestAskBeforeUpgrade(t *testing.T) {
	f := install(t)
	_ = f
	old := askDomainController
	t.Cleanup(func() { askDomainController = old })
	var asked []string
	answer := error(nil)
	askDomainController = func(s *windows.SID, _ func(string)) error { asked = append(asked, s.String()); return answer }
	if err := askBeforeUpgrade(std, nil); err != nil || len(asked) != 0 {
		t.Errorf("a local member: %v, asked %q", err, asked)
	}
	if err := askBeforeUpgrade(dom, nil); err != nil || len(asked) != 1 {
		t.Errorf("a domain member answered: %v, asked %q", err, asked)
	}
	answer = windowsError{code: errNoSuchDomainCode, err: windows.Errno(errNoSuchDomainCode)}
	if err := askBeforeUpgrade(dom, nil); !errors.Is(err, ErrTokenNotBuilt) || !noDomainController(err) {
		t.Errorf("no such domain: %v", err)
	}
	if err := askBeforeUpgrade(Member{Name: `AzureAD\bob`, SID: "S-1-12-1-1-2-3-4"}, nil); err != nil {
		t.Errorf("an Entra ID member: %v", err)
	}
	if d, err := accountDomainOf(mustSID(t, dom.SID)); err != nil || d.String() != "S-1-5-21-7-8-9" {
		t.Errorf("the domain of %s: %v, %v", dom.SID, d, err)
	}
}

// Windows' own answer for a domain that can't exist is "no such domain";
// and this computer's question for a domain account it doesn't know asks
// nothing that could refuse.
func TestAskByNameReal(t *testing.T) {
	err := askByName("vettid-no-such-domain.invalid", dsIsDNSName)
	if !noDomainController(fmt.Errorf("%w: %w", ErrTokenNotBuilt, err)) || tokenCode(err) != errNoSuchDomainCode {
		t.Errorf("a domain that can't exist: %v", err)
	}
	if err := askByName("VETTIDNOSUCH", dsIsFlatName); tokenCode(err) != errNoSuchDomainCode {
		t.Errorf("a short name that can't exist: %v", err)
	}
}

// The question is asked only by a DNS name; only "no such domain" within
// the time limit refuses; any other answer, or none in time, goes on to
// the token check. It says first which domain it asks about.
func TestRealAskDomainController(t *testing.T) {
	oldName, oldAsk, oldLimit := domainDNSName, askDCByName, askTimeLimit
	t.Cleanup(func() { domainDNSName, askDCByName, askTimeLimit = oldName, oldAsk, oldLimit })
	member := mustSID(t, "S-1-5-21-7-8-9-1105")
	var dns string
	domainDNSName = func(m, d *windows.SID) string {
		if !m.Equals(member) || d.String() != "S-1-5-21-7-8-9" {
			t.Errorf("asked for %v in %v", m, d)
		}
		return dns
	}
	type asked struct {
		name  string
		flags uint32
	}
	var calls []asked
	var answer func() error
	askDCByName = func(name string, flags uint32) error {
		calls = append(calls, asked{name, flags})
		return answer()
	}
	var said []string
	say := func(l string) { said = append(said, l) }
	noDomain := windowsError{code: errNoSuchDomainCode, err: windows.Errno(errNoSuchDomainCode)}

	// No DNS name: nothing asked, nothing said.
	answer = func() error { return noDomain }
	if err := realAskDomainController(member, say); err != nil || len(calls) != 0 || len(said) != 0 {
		t.Errorf("no DNS name: %v, asked %v, said %q", err, calls, said)
	}
	dns = "vt.lab"
	if err := realAskDomainController(member, say); tokenCode(err) != errNoSuchDomainCode {
		t.Errorf("no such domain: %v", err)
	}
	if len(calls) != 1 || calls[0] != (asked{"vt.lab", dsIsDNSName}) || len(said) != 1 || said[0] != "Looking for a domain controller of vt.lab…" {
		t.Errorf("asked %v, said %q", calls, said)
	}
	for _, other := range []error{nil, windowsError{code: 1311, err: windows.Errno(1311)}, windows.Errno(1722), windows.Errno(5)} {
		answer = func() error { return other }
		if err := realAskDomainController(member, nil); err != nil {
			t.Errorf("%v: refused: %v", other, err)
		}
	}
	// No answer in time: goes on.
	askTimeLimit = 100 * time.Millisecond
	release := make(chan struct{})
	answer = func() error { <-release; return noDomain }
	start := time.Now()
	err := realAskDomainController(member, nil)
	close(release)
	if err != nil || time.Since(start) > 5*time.Second {
		t.Errorf("past the limit: %v after %s", err, time.Since(start))
	}
}

// A trusted domain's DNS name is taken only from the entry for that
// domain, and only when it has one.
func TestTrustDNSName(t *testing.T) {
	u := func(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
	domain := mustSID(t, "S-1-5-21-7-8-9")
	other := mustSID(t, "S-1-5-21-1-2-3")
	for _, c := range []struct {
		name   string
		trusts []dsDomainTrusts
		want   string
	}{
		{"none", nil, ""},
		{"another domain's", []dsDomainTrusts{{DomainSID: other, DNSDomainName: u("other.lab")}}, ""},
		{"no SID", []dsDomainTrusts{{DNSDomainName: u("vt.lab")}}, ""},
		{"no DNS name", []dsDomainTrusts{{DomainSID: domain, NetbiosDomainName: u("VT")}}, ""},
		{"an empty DNS name", []dsDomainTrusts{{DomainSID: domain, DNSDomainName: u("")}}, ""},
		{"its own", []dsDomainTrusts{{DomainSID: other, DNSDomainName: u("other.lab")}, {DomainSID: domain, DNSDomainName: u("vt.lab")}}, "vt.lab"},
	} {
		if got := trustDNSName(c.trusts, domain); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// On a computer in no domain, Windows gives no DNS name for a domain
	// it doesn't know, and asks nothing.
	if n := domainDNSName(mustSID(t, "S-1-5-21-7-8-9-1105"), domain); n != "" {
		t.Errorf("this computer gives %q for S-1-5-21-7-8-9", n)
	}
}

// A member whose SID no longer names a user account is refused in
// install's words, named by its SID; nothing is changed.
func TestUpgradeMemberNotUser(t *testing.T) {
	f := newFakeUpgrade(t)
	memberLookup = func(s string) (Member, error) {
		return Member{}, fmt.Errorf("%w: no account has the SID %s", ErrNotUser, s)
	}
	u, err := f.upgrade()
	if !errors.Is(err, ErrUpgradeStopped) || !errors.Is(err, ErrNotUser) || u.Member != "S-1-5-21-1-2-3-1001" {
		t.Fatalf("%q: %v", u.Member, err)
	}
	want := "S-1-5-21-1-2-3-1001 is not a user account on this computer, so the pairing was not upgraded. Check that the account the connector was installed for is still there, and run this again."
	if got := UpgradeErrorText(err, u.Member, ActUpgrade); got != want {
		t.Errorf("%s\nwant\n%s", got, want)
	}
	if got := strings.Join(f.log, " "); got != "lock check unlock" {
		t.Errorf("did %q", got)
	}
	f.programIs(t, "x")
	f.holdIs(t, false)
}

// A domain member's SID Windows can't name: asked as before an upgrade;
// no domain controller gives text A, otherwise "could not check". Never
// "not a user account".
func TestUpgradeMemberNotNamed(t *testing.T) {
	for _, c := range []struct {
		name  string
		dc    error
		want  error
		words string
	}{
		{"no domain controller", windowsError{code: errNoSuchDomainCode, err: windows.Errno(errNoSuchDomainCode)}, ErrTokenNotBuilt, "no domain controller could be reached"},
		{"a domain controller answers", nil, ErrNotChecked, "The connector could not check S-1-5-21-7-8-9-1105's account (Windows gave no name for its SID), so the pairing was not upgraded."},
	} {
		f := newFakeUpgrade(t)
		memberLookup = func(s string) (Member, error) { return Member{}, fmt.Errorf("%w: %s", errMemberNotNamed, s) }
		f.dcErr = c.dc
		readConfig = func(string) (channel.ServiceConfig, error) {
			return channel.ServiceConfig{Member: "S-1-5-21-7-8-9-1105"}, nil
		}
		u, err := f.upgrade()
		if !errors.Is(err, ErrUpgradeStopped) || !errors.Is(err, c.want) || errors.Is(err, ErrNotUser) {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := UpgradeErrorText(err, u.Member, ActUpgrade); !strings.Contains(got, c.words) {
			t.Errorf("%s: %s", c.name, got)
		}
		if len(f.dcAsked) != 1 || f.dcAsked[0] != "S-1-5-21-7-8-9-1105" {
			t.Errorf("%s: asked %q", c.name, f.dcAsked)
		}
		f.programIs(t, "x")
		f.holdIs(t, false)
	}
}

// One deadline over the whole question: a DNS name not found in time is
// not asked about, and an answer that comes after the deadline never
// refuses.
func TestAskDomainControllerDeadline(t *testing.T) {
	oldName, oldAsk, oldLimit, oldNow := domainDNSName, askDCByName, askTimeLimit, askNow
	t.Cleanup(func() { domainDNSName, askDCByName, askTimeLimit, askNow = oldName, oldAsk, oldLimit, oldNow })
	member := mustSID(t, "S-1-5-21-7-8-9-1105")
	noDomain := windowsError{code: errNoSuchDomainCode, err: windows.Errno(errNoSuchDomainCode)}
	asked := 0
	askDCByName = func(string, uint32) error { asked++; return noDomain }

	// The DNS name is late.
	askTimeLimit = 100 * time.Millisecond
	release := make(chan struct{})
	domainDNSName = func(_, _ *windows.SID) string { <-release; return "vt.lab" }
	if err := realAskDomainController(member, nil); err != nil || asked != 0 {
		t.Errorf("a late DNS name: %v, asked %d", err, asked)
	}
	close(release)

	// The answer "no such domain" comes, but past the deadline.
	askTimeLimit = time.Minute
	domainDNSName = func(_, _ *windows.SID) string { return "vt.lab" }
	base := time.Now()
	clock := base
	askNow = func() time.Time { return clock }
	askDCByName = func(string, uint32) error { clock = base.Add(2 * time.Minute); return noDomain }
	if err := realAskDomainController(member, nil); err != nil {
		t.Errorf("a late answer refused: %v", err)
	}
	// In time, it refuses.
	clock = base
	askDCByName = func(string, uint32) error { return noDomain }
	if err := realAskDomainController(member, nil); tokenCode(err) != errNoSuchDomainCode {
		t.Errorf("in time: %v", err)
	}
}

// A repair passes Say on: the question for a domain controller is shown
// at a repair too.
func TestRepairSays(t *testing.T) {
	f := newFakeUpgrade(t)
	memberLookup = func(s string) (Member, error) { return Member{}, fmt.Errorf("%w: %s", errMemberNotNamed, s) }
	readConfig = func(string) (channel.ServiceConfig, error) {
		return channel.ServiceConfig{Member: "S-1-5-21-7-8-9-1105"}, nil
	}
	var said []string
	askDomainController = func(_ *windows.SID, say func(string)) error {
		say("Looking for a domain controller of vt.lab…")
		return nil
	}
	_, err := Repair(RepairOptions{Name: "work", Program: filepath.Join(f.src, programName), CheckMember: f.checkMember, Say: func(l string) { said = append(said, l) }})
	if !errors.Is(err, ErrNotChecked) || len(said) != 1 {
		t.Errorf("said %q, %v", said, err)
	}
}

// Each upgrade has its own record of the check services named: within
// one, a service still listed is named once; the next names it again.
func TestUpgradeNotesPerOperation(t *testing.T) {
	oldLeft, oldRemove := checkServicesLeft, removeLeftCheckService
	t.Cleanup(func() { checkServicesLeft, removeLeftCheckService = oldLeft, oldRemove })
	checkServicesLeft = func() ([]string, error) { return []string{"vettid-agent-member-check-x"}, nil }
	removeLeftCheckService = func(n string) (string, error) { return "still listed: " + n, nil }
	for i := 0; i < 2; i++ {
		f := newFakeUpgrade(t)
		var notes []string
		checkMemberToken = func(Member, string) (string, error) {
			for j := 0; j < 2; j++ {
				n, err := RemoveMemberCheckService()
				if err != nil {
					return "", err
				}
				notes = append(notes, n)
			}
			return "", nil
		}
		if _, err := f.upgrade(); err != nil {
			t.Fatalf("upgrade %d: %v", i, err)
		}
		if len(notes) != 2 || notes[0] != "still listed: vettid-agent-member-check-x" || notes[1] != "" {
			t.Errorf("upgrade %d: %q", i, notes)
		}
	}
}

// With no domain controller reached, the substatus is left out of the
// full error that follows the refusal too.
func TestUpgradeErrorTextNoSubstatus(t *testing.T) {
	tok := windowsError{code: errNoLogonServers, err: windows.Errno(errNoLogonServers), sub: errAccountDisabled, subErr: windows.Errno(errAccountDisabled)}
	refused := &memberRefused{fmt.Errorf("%w: %w", ErrTokenNotBuilt, tok)}
	for _, held := range []error{ErrUpgradeHalf, ErrUpgradeRunsHeld} {
		err := fmt.Errorf("%w: the member account DOM\\bob: %w", held, refused)
		got := UpgradeErrorText(err, `DOM\bob`, ActUpgrade)
		if !strings.Contains(got, "no domain controller could be reached") || strings.Contains(got, "1331") || !strings.Contains(got, "\n") {
			t.Errorf("%v: %s", held, got)
		}
	}
	// A refusal from the domain controller keeps it.
	tok.code, tok.err = 1327, windows.Errno(1327) // ERROR_ACCOUNT_RESTRICTION
	if got := tok.Error(); !strings.Contains(got, "error 1331") {
		t.Errorf("with a controller: %s", got)
	}
}

// A record another program holds open is read again for a few seconds:
// one freed meanwhile lets the upgrade and the repair go on; one still
// held stops them before any change, saying to try again, not to
// uninstall and pair again.
func TestUpgradeRecordHeld(t *testing.T) {
	saved := recordRetries
	t.Cleanup(func() { recordRetries = saved })
	recordRetries = []time.Duration{0, 0, 0}
	for _, repair := range []bool{false, true} {
		for _, held := range []int{2, 100} {
			f := newFakeUpgrade(t)
			run, stopped := f.upgrade, ErrUpgradeStopped
			if repair {
				run, stopped = f.repair, ErrRepairStopped
			}
			ro, reads := recordRead, 0
			recordRead = func(dir string) (map[int]*windows.SID, error) {
				if reads++; reads <= held {
					// As the real read gives it: the path, then why.
					return nil, fmt.Errorf("%s: %w", filepath.Join(dir, sidRecordName), windows.ERROR_SHARING_VIOLATION)
				}
				return ro(dir)
			}
			_, err := run()
			if held == 2 {
				if errors.Is(err, stopped) && strings.Contains(err.Error(), "in use by another program") {
					t.Errorf("repair %v, freed: %v", repair, err)
				}
				continue
			}
			want := ", is in use by another program, so it can't be read now (" + windows.ERROR_SHARING_VIOLATION.Error() + "). Nothing was changed"
			if !errors.Is(err, stopped) || errors.Is(err, ErrNeedsReinstall) || !strings.HasPrefix(err.Error(), stopped.Error()+": the record of this install's run accounts, ") || !strings.HasSuffix(err.Error(), want) || reads != 1+len(recordRetries) {
				t.Errorf("repair %v, held: %v (read %d times)", repair, err, reads)
			}
			if got := strings.Join(f.log, " "); strings.Contains(got, "hold") || strings.Contains(got, "disable") || len(f.tokenChecked) > 0 {
				t.Errorf("repair %v, held: steps %s", repair, got)
			}
		}
	}
}
