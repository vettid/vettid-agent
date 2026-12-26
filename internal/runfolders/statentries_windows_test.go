//go:build windows

package runfolders

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/launcher"
)

// Two made-up local accounts' SIDs: an entry may name a SID no account
// has.
const (
	runnerA = "S-1-5-21-1111111111-2222222222-3333333333-1001"
	runnerB = "S-1-5-21-1111111111-2222222222-3333333333-1002"
)

// A slot folder gets its runner's stat entry and nothing more; opened
// again for no runner it is BaseList again, and for another runner it
// has that one's entry only. An existing folder (BaseList, as the service
// made it before) takes the entry and gives it back.
func TestSlotStatEntry(t *testing.T) {
	logBackup(t)
	svc := selfSID(t)
	dir := filepath.Join(t.TempDir(), "slot1")
	for _, step := range []struct{ runner, want string }{
		{"", BaseList(svc)},
		{runnerA, SlotList(svc, runnerA)},
		{runnerA, SlotList(svc, runnerA)},
		{runnerB, SlotList(svc, runnerB)},
		{"", BaseList(svc)},
	} {
		s, err := OpenSlotFor(dir, svc, step.runner)
		if err != nil {
			t.Fatalf("OpenSlotFor(%q): %v", step.runner, err)
		}
		wantList(t, dir, step.want)
		s.Close()
	}
	if got := SlotList(svc, runnerA); !strings.HasSuffix(got, "(A;;0x80;;;"+runnerA+")") {
		t.Fatalf("SlotList: %s", got)
	}
	// OpenSlot, as before transfers, takes the folder with BaseList.
	s, err := OpenSlot(dir, svc)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

// Anything but BaseList with at most one stat entry is refused, and the
// list is left as it was: another entry, two stat entries, a stat entry
// that is inherited by what is made inside or holds another right, and a
// runner that is not a local account.
func TestSlotStatEntryRefused(t *testing.T) {
	logBackup(t)
	svc := selfSID(t)
	for _, extra := range []string{
		"(A;;FA;;;WD)",
		"(A;;0x80;;;" + runnerA + ")(A;;0x80;;;" + runnerB + ")",
		"(A;OICI;0x80;;;" + runnerA + ")",
		"(A;;0x81;;;" + runnerA + ")",
		"(A;;0x80;;;S-1-5-32-545)",
		"(D;;0x80;;;" + runnerA + ")",
	} {
		dir := filepath.Join(t.TempDir(), "slot1")
		s, err := OpenSlotFor(dir, svc, "")
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		setPathList(t, dir, BaseList(svc)+extra)
		before := pathList(t, dir)
		for _, runner := range []string{"", runnerA} {
			if s, err := OpenSlotFor(dir, svc, runner); err == nil {
				s.Close()
				t.Errorf("%s, runner %q: opened", extra, runner)
			}
			if got := pathList(t, dir); got != before {
				t.Errorf("%s, runner %q: the list changed to %s", extra, runner, got)
			}
		}
	}
	t.Run("another owner", func(t *testing.T) {
		// Owned by Administrators, with the list of the service it is
		// opened for: setting that owner needs an elevated process.
		if !windows.GetCurrentProcessToken().IsElevated() {
			t.Skip("needs an elevated process to set another owner")
		}
		dir := filepath.Join(t.TempDir(), "slot1")
		s, err := OpenSlotFor(dir, svc, "")
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		admins, err := windows.StringToSid("S-1-5-32-544")
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		if s, err := OpenSlotFor(dir, svc, runnerA); err == nil {
			s.Close()
			t.Error("a slot folder owned by another was opened")
		}
		wantList(t, dir, BaseList(svc))
	})
	t.Run("a junction", func(t *testing.T) {
		// A junction to a folder that is itself a good slot (with a stat
		// entry) is refused, with or without a runner, and the target's
		// list is left as it was.
		base := t.TempDir()
		target := filepath.Join(base, "target")
		s, err := OpenSlotFor(target, svc, runnerA)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		before := pathList(t, target)
		link := filepath.Join(base, "slot1")
		junction(t, link, target)
		for _, runner := range []string{"", runnerA, runnerB} {
			if s, err := OpenSlotFor(link, svc, runner); err == nil {
				s.Close()
				t.Errorf("runner %q: a junction was opened as a slot", runner)
			}
			if got := pathList(t, target); got != before {
				t.Errorf("runner %q: the target's list changed to %s", runner, got)
			}
		}
	})
	for _, runner := range []string{"S-1-5-32-545", "S-1-1-0", "nonsense", svc + "x"} {
		dir := filepath.Join(t.TempDir(), "slot1")
		if s, err := OpenSlotFor(dir, svc, runner); err == nil {
			s.Close()
			t.Errorf("runner %q taken", runner)
		}
	}
}

// runsFolder makes runs as the service does (os.Mkdir in its state
// folder, the list inherited) and answers its path and list.
func runsFolder(t *testing.T) (string, string) {
	t.Helper()
	runs := filepath.Join(t.TempDir(), "runs")
	if err := MakeRunsFolder(runs, selfSID(t)); err != nil {
		t.Fatal(err)
	}
	return runs, pathList(t, runs)
}

// MakeRunsFolder makes runs owned by the service, with the list a folder
// made there inherits and none of its own; one already there is left.
func TestMakeRunsFolder(t *testing.T) {
	svc := selfSID(t)
	base := t.TempDir()
	plain := filepath.Join(base, "plain")
	if err := os.Mkdir(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	runs := filepath.Join(base, "runs")
	if err := MakeRunsFolder(runs, svc); err != nil {
		t.Fatal(err)
	}
	if got, want := pathList(t, runs), pathList(t, plain); got != want {
		t.Fatalf("runs: %s; a folder made there: %s", got, want)
	}
	if o := ownerOf(t, runs); o != svc {
		t.Fatalf("owned by %s", o)
	}
	setPathList(t, runs, "D:P(A;;FA;;;"+svc+")")
	if err := MakeRunsFolder(runs, svc); err != nil {
		t.Fatal(err)
	}
	wantList(t, runs, "D:P(A;;FA;;;"+svc+")")
	for _, p := range []string{"runs", `C:\a\..\runs`} {
		if err := MakeRunsFolder(p, svc); err == nil {
			t.Errorf("%q taken", p)
		}
	}
}

// runs gets exactly one stat entry for each runner, its inherited
// entries kept; with none it has its inherited list again, exactly as
// made.
func TestRunsEntries(t *testing.T) {
	svc := selfSID(t)
	runs, made := runsFolder(t)
	if err := SetRunsEntries(runs, svc, nil); err != nil {
		t.Fatal(err)
	}
	if got := pathList(t, runs); got != made {
		t.Fatalf("with no runner the list changed: %s, was %s", got, made)
	}
	if err := SetRunsEntries(runs, svc, []string{runnerA, runnerB}); err != nil {
		t.Fatal(err)
	}
	got := pathList(t, runs)
	head, aces, err := splitList(got)
	if err != nil {
		t.Fatal(err)
	}
	rest, sids := dropStat(aces)
	if strings.Join(sids, " ") != runnerA+" "+runnerB || head+strings.Join(rest, "") != made {
		t.Fatalf("runs' list %s; made as %s", got, made)
	}
	if err := SetRunsEntries(runs, svc, []string{runnerB}); err != nil {
		t.Fatal(err)
	}
	if _, aces, _ := splitList(pathList(t, runs)); len(aces) == 0 {
		t.Fatal("no entries")
	} else if _, sids := dropStat(aces); len(sids) != 1 || sids[0] != runnerB {
		t.Fatalf("after one runner: %v", sids)
	}
	if err := SetRunsEntries(runs, svc, nil); err != nil {
		t.Fatal(err)
	}
	if got := pathList(t, runs); got != made {
		t.Fatalf("after none again: %s, made as %s", got, made)
	}
}

// runs is refused, and left as it is, when it has an entry of its own
// that is not a stat entry, a protected list, another owner, or is a
// link; and so are runner SIDs that are not local accounts' or repeat.
func TestRunsEntriesRefused(t *testing.T) {
	svc := selfSID(t)
	t.Run("an entry of its own", func(t *testing.T) {
		runs, made := runsFolder(t)
		_, aces, err := splitList(made)
		if err != nil {
			t.Fatal(err)
		}
		var own []string
		for _, a := range aces {
			own = append(own, strings.Replace(a, "ID", "", 1))
		}
		setPathList(t, runs, "D:"+strings.Join(own, "")) // protected, and its own
		for _, rs := range [][]string{nil, {runnerA}} {
			if err := SetRunsEntries(runs, svc, rs); err == nil {
				t.Errorf("runners %v: taken", rs)
			}
		}
		sd, err := windows.SecurityDescriptorFromString("D:(A;;FA;;;WD)")
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, _ := sd.DACL()
		// Unprotected, with an entry of its own beside the inherited ones.
		if err := windows.SetNamedSecurityInfo(runs, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
		before := pathList(t, runs)
		if err := SetRunsEntries(runs, svc, []string{runnerA}); err == nil {
			t.Error("an entry of its own was taken")
		}
		if got := pathList(t, runs); got != before {
			t.Errorf("the list changed: %s", got)
		}
	})
	t.Run("protected", func(t *testing.T) {
		// A protected list whose entries are marked inherited, written
		// as it is through a handle.
		runs, _ := runsFolder(t)
		h := openPath(t, runs, windows.READ_CONTROL|windows.WRITE_DAC)
		err := setList(h, "D:P(A;OICIID;FA;;;"+svc+")")
		windows.CloseHandle(h)
		if err != nil {
			t.Fatal(err)
		}
		before := pathList(t, runs)
		if err := SetRunsEntries(runs, svc, []string{runnerA}); err == nil {
			t.Error("a protected list was taken")
		}
		if got := pathList(t, runs); got != before {
			t.Errorf("the list changed: %s", got)
		}
	})
	t.Run("another owner", func(t *testing.T) {
		runs, _ := runsFolder(t)
		if err := SetRunsEntries(runs, "S-1-5-18", []string{runnerA}); err == nil {
			t.Error("taken with another owner")
		}
	})
	t.Run("a link", func(t *testing.T) {
		base := t.TempDir()
		target := filepath.Join(base, "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "runs")
		junction(t, link, target)
		before := pathList(t, target)
		if err := SetRunsEntries(link, svc, []string{runnerA}); err == nil {
			t.Error("a link was taken")
		}
		if got := pathList(t, target); got != before {
			t.Errorf("the link's target changed: %s", got)
		}
	})
	t.Run("runner SIDs", func(t *testing.T) {
		runs, made := runsFolder(t)
		for _, rs := range [][]string{{runnerA, runnerA}, {"S-1-5-32-545"}, {"x"}} {
			if err := SetRunsEntries(runs, svc, rs); err == nil {
				t.Errorf("runners %v taken", rs)
			}
		}
		if got := pathList(t, runs); got != made {
			t.Errorf("the list changed: %s", got)
		}
	})
}

// The stat entry's form: exactly an allow entry of 0x80 with no flags,
// for a local account.
func TestStatSID(t *testing.T) {
	n := func(sddl string) string {
		t.Helper()
		l, err := launcher.NormalList("D:" + sddl)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimPrefix(l, "D:")
	}
	if got := statSID(n(statEntry(runnerA))); got != runnerA {
		t.Errorf("a stat entry: %q", got)
	}
	for _, a := range []string{"(A;;0x81;;;" + runnerA + ")", "(A;CI;0x80;;;" + runnerA + ")", "(D;;0x80;;;" + runnerA + ")", "(A;;0x80;;;S-1-5-32-545)", "(A;;0x80;;;WD)"} {
		if got := statSID(n(a)); got != "" {
			t.Errorf("%s: %q", a, got)
		}
	}
}

// RemoveRunsEntries removes exactly the runners' stat entries and keeps
// every other entry, its own ones and a protected list included; a
// folder without them is not written; a junction is not followed.
func TestRemoveRunsEntries(t *testing.T) {
	svc := selfSID(t)
	runs, made := runsFolder(t)
	if err := SetRunsEntries(runs, svc, []string{runnerA, runnerB}); err != nil {
		t.Fatal(err)
	}
	if err := RemoveRunsEntries(runs); err != nil {
		t.Fatal(err)
	}
	if got := pathList(t, runs); got != made {
		t.Fatalf("after the removal: %s, made as %s", got, made)
	}
	// Protected, with entries of its own (Users, and 0x80 for a group and
	// a runner with inheritance): only the plain runner entry goes.
	own := "D:P(A;OICI;FA;;;" + svc + ")(A;;0x1200a9;;;BU)(A;;0x80;;;S-1-5-32-545)(A;OICI;0x80;;;" + runnerB + ")"
	setPathList(t, runs, own+"(A;;0x80;;;"+runnerA+")")
	if err := RemoveRunsEntries(runs); err != nil {
		t.Fatal(err)
	}
	wantList(t, runs, own)
	// Nothing to remove: a folder whose list can't be written is only
	// read.
	if err := RemoveRunsEntries(runs); err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := MakeRunsFolder(target, svc); err != nil {
		t.Fatal(err)
	}
	if err := SetRunsEntries(target, svc, []string{runnerA}); err != nil {
		t.Fatal(err)
	}
	before := pathList(t, target)
	link := filepath.Join(base, "runs")
	junction(t, link, target)
	if err := RemoveRunsEntries(link); err == nil {
		t.Error("a junction was followed")
	}
	if got := pathList(t, target); got != before {
		t.Errorf("the target's list changed to %s", got)
	}
}
