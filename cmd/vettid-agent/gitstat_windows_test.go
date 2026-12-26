//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runslots"
)

const testRunnerSID = "S-1-5-21-1111111111-2222222222-3333333333-1001"

// gitStatRunners: each slot's runner whose account is there, once every
// folder from the state folder up is seen to let it read attributes;
// none, with why, when a lookup fails or a folder does not let it.
func TestGitStatRunners(t *testing.T) {
	origSID, origStat := localSID, statableAbove
	t.Cleanup(func() { localSID, statableAbove = origSID, origStat })
	runnerSID, _ := windows.StringToSid(testRunnerSID)
	localSID = func(_ string, slot int) (*windows.SID, bool, error) {
		return runnerSID, slot == 1, nil
	}
	var asked []string
	statableAbove = func(sid *windows.SID, dir string) error {
		asked = append(asked, sid.String()+" "+dir)
		return nil
	}
	runners, why := gitStatRunners("test", `C:\state`)
	if why != "" || runners != [runslots.Count]string{testRunnerSID, ""} || len(asked) != 1 || asked[0] != testRunnerSID+` C:\state` {
		t.Fatalf("runners %v, why %q, asked %v", runners, why, asked)
	}

	// Slot 1's runner passes, slot 2's does not: neither gets an entry.
	second, _ := windows.StringToSid("S-1-5-21-1111111111-2222222222-3333333333-1002")
	localSID = func(_ string, slot int) (*windows.SID, bool, error) {
		if slot == 1 {
			return runnerSID, true, nil
		}
		return second, true, nil
	}
	statableAbove = func(sid *windows.SID, _ string) error {
		if sid.Equals(second) {
			return errors.New(`the run account can't read the attributes of C:\x`)
		}
		return nil
	}
	if runners, why := gitStatRunners("test", `C:\state`); runners != ([runslots.Count]string{}) || !strings.Contains(why, `C:\x`) {
		t.Fatalf("a folder above refuses: runners %v, why %q", runners, why)
	}
	statableAbove = func(*windows.SID, string) error { return nil }
	localSID = func(string, int) (*windows.SID, bool, error) { return nil, false, errors.New("lookup failed") }
	if runners, why := gitStatRunners("test", `C:\state`); runners != ([runslots.Count]string{}) || !strings.Contains(why, "lookup failed") {
		t.Fatalf("a failed lookup: runners %v, why %q", runners, why)
	}
}

// statableAbove with the real access check, for this process's own
// account: two folders above that it may neither list nor read the
// attributes of are found, and named; with the read-attributes right on
// the one whose parent it can't list, nothing is.
func TestStatableAboveReal(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := u.User.Sid
	base := t.TempDir()
	p := filepath.Join(base, "p")
	a := filepath.Join(p, "a")
	b := filepath.Join(a, "b")
	if err := os.MkdirAll(b, 0o700); err != nil {
		t.Fatal(err)
	}
	set := func(path, sddl string) {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, _ := sd.DACL()
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	full := "D:P(A;OICI;FA;;;" + me.String() + ")"
	t.Cleanup(func() { set(a, full); set(p, full) })
	set(b, full)
	set(a, "D:P")
	set(p, "D:P")
	err = statableAbove(me, b)
	if err == nil || !strings.Contains(err.Error(), a) {
		t.Fatalf("two locked folders above: %v", err)
	}
	set(a, "D:P(A;;0x80;;;"+me.String()+")")
	if err := statableAbove(me, b); err != nil {
		t.Fatalf("with the read-attributes right on %s: %v", a, err)
	}
	// p is seen through its parent's list, which this account holds.
	set(p, "D:P")
	if err := statableAbove(me, b); err != nil {
		t.Fatalf("p seen through its parent: %v", err)
	}
}

// A transfer is refused, and no slot taken, when the stat entries could
// not be given at the start.
func TestReserveGitRefusedWithoutStatEntries(t *testing.T) {
	f := newRunFixture(t)
	f.ss.mu.Lock()
	f.ss.gitWhy = `the run account can't read the attributes of C:\x`
	f.ss.mu.Unlock()
	_, o, ok := f.ss.reserveGit(context.Background(), f.h, f.prog)
	if ok || o.Err == nil || o.Err.Error() != `git transfers can't be run on this computer: the run account can't read the attributes of C:\x` {
		t.Fatalf("reserved %v, %v", ok, o.Err)
	}
	for i, st := range f.ss.slots.Status() {
		if st.State != runslots.Free {
			t.Fatalf("slot %d: %v", i+1, st.State)
		}
	}
}

// While the stat entries are off, the service's start removes those an
// earlier start set (on runs and on each runs\<n>), so the lists are as
// before transfers; the slots open.
func TestOpenSlotsRemovesStatEntriesWhenOff(t *testing.T) {
	if gitStatEntries {
		t.Skip("the stat entries are on in this build")
	}
	f := newRunFixture(t)
	f.ss.Close()
	runs := filepath.Join(f.dir, "runs")
	svc := f.ss.service
	made := readListOf(t, runs)
	// The entry an earlier start with the entries on left, written here
	// directly: runs is made as on main (owned by Administrators in an
	// elevated test), which SetRunsEntries would refuse.
	sd, err := windows.SecurityDescriptorFromString("D:(A;;0x80;;;" + testRunnerSID + ")")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(runs, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= runslots.Count; n++ {
		s, err := runfolders.OpenSlotFor(filepath.Join(runs, string(rune('0'+n))), svc, testRunnerSID)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
	if readListOf(t, runs) == made {
		t.Fatal("the entry was not set")
	}
	ss := openSlots("test", f.dir, svc, testLog)
	defer ss.Close()
	if ss.slots == nil || ss.why != "" || ss.gitWhy != "" {
		t.Fatalf("slots %v, why %q, gitWhy %q", ss.slots != nil, ss.why, ss.gitWhy)
	}
	if got := readListOf(t, runs); got != made {
		t.Fatalf("runs: %s, made as %s", got, made)
	}
	base := normalList(t, runfolders.BaseList(svc))
	for n := 1; n <= runslots.Count; n++ {
		if got := readListOf(t, filepath.Join(runs, string(rune('0'+n)))); got != base {
			t.Fatalf("runs\\%d: %s", n, got)
		}
	}
}

// When the stat entries can't be made right at the start, no slot is
// opened, and why says so.
func TestOpenSlotsRefusedWhenRunsEntriesFail(t *testing.T) {
	if !gitStatEntries {
		t.Skip("the stat entries are off in this build")
	}
	orig := setRunsEntries
	t.Cleanup(func() { setRunsEntries = orig })
	setRunsEntries = func(string, string, []string) error { return errors.New("the slots' folder has an entry of its own") }
	dir, svc := testStateDir(t)
	ss := openSlots("test", dir, svc, testLog)
	defer ss.Close()
	if ss.slots != nil || !strings.Contains(ss.why, "an entry of its own") {
		t.Fatalf("slots %v, why %q", ss.slots != nil, ss.why)
	}
}

// TestOpenSlotsOffJudgesNothing: while the stat entries are off, runs is
// not judged: an entry of its own, a protected list or another owner
// stay and refuse nothing (as before them), and a failed removal of our
// entries refuses nothing either.
func TestOpenSlotsOffJudgesNothing(t *testing.T) {
	if gitStatEntries {
		t.Skip("the stat entries are on in this build")
	}
	f := newRunFixture(t)
	f.ss.Close()
	runs := filepath.Join(f.dir, "runs")
	svc := f.ss.service
	// Protected, with an entry of its own for Users.
	own := "D:P(A;OICI;FA;;;" + svc + ")(A;OICI;FA;;;SY)(A;;0x1200a9;;;BU)"
	sd, err := windows.SecurityDescriptorFromString(own)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(runs, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	before := readListOf(t, runs)
	ss := openSlots("test", f.dir, svc, testLog)
	if ss.slots == nil || ss.why != "" {
		ss.Close()
		t.Fatalf("refused: %q", ss.why)
	}
	ss.Close()
	if got := readListOf(t, runs); got != before {
		t.Fatalf("runs changed: %s, was %s", got, before)
	}
	// A removal that fails: logged, nothing refused.
	orig := removeRunsEntries
	t.Cleanup(func() { removeRunsEntries = orig })
	removeRunsEntries = func(string) error { return errors.New("access denied") }
	ss = openSlots("test", f.dir, svc, testLog)
	defer ss.Close()
	if ss.slots == nil || ss.why != "" {
		t.Fatalf("refused after a failed removal: %q", ss.why)
	}
}

func readListOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return normalList(t, sd.String())
}

func normalList(t *testing.T, sddl string) string {
	t.Helper()
	n, err := launcher.NormalList(sddl)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
