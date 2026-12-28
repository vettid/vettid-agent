//go:build windows

package install

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/share"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

// The rare uninstall cases, with real accounts, real scheduled-task deny
// entries and a real shared folder (AGENT-PLAN A5.5): each installs a
// pairing for real (the member made up, its token check faked, the
// service never started), changes the accounts by hand as an
// administrator would, and uninstalls for real (the service's forget
// faked). CI only: they make and delete accounts and change Windows' task
// folders.

var procNetUserSetInfoT = modnetapi32.NewProc("NetUserSetInfo")

// realPairing is a pairing installed for real, with its run accounts'
// SIDs.
type realPairing struct {
	n    string
	in   Installed
	sids map[int]*windows.SID
	prog string
}

// installReal installs a pairing of a new name for real. What any test
// leaves of it (accounts, their rights and deny entries, the service,
// the folders) is removed at the end.
func installReal(t *testing.T) *realPairing {
	t.Helper()
	return installRealFor(t, Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"})
}

// installRealFor is installReal for the member given.
func installRealFor(t *testing.T, m Member) *realPairing {
	t.Helper()
	anySource(t)
	requireElevatedInstall(t)
	prog, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	oldToken := checkMemberToken
	t.Cleanup(func() { checkMemberToken = oldToken })
	checkMemberToken = func(Member, string) (string, error) { return "", nil }
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	p := &realPairing{n: "rare" + hex.EncodeToString(b), prog: prog, sids: map[int]*windows.SID{}}
	t.Cleanup(func() { p.cleanUp(t) })
	if p.in, err = Install(Options{Name: p.n, Member: m, Program: prog}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	p.lookUp(t)
	return p
}

// lookUp reads the run accounts' SIDs now; both must be there.
func (p *realPairing) lookUp(t *testing.T) {
	t.Helper()
	for slot := 1; slot <= runner.Slots; slot++ {
		sid, ok, err := runner.LocalSID(p.n, slot)
		if err != nil || !ok {
			t.Fatalf("run account %d after install: %v, %v", slot, ok, err)
		}
		p.sids[slot] = sid
	}
}

// cleanUp removes what is left, best effort: the runner is thrown away
// after the job anyway.
func (p *realPairing) cleanUp(t *testing.T) {
	_, _ = Uninstall(UninstallOptions{Name: p.n, Forget: forgotten, KeysOverwrite: true})
	for _, sid := range p.sids {
		if acct, _, _, err := sid.LookupAccount(""); err == nil {
			deleteUser(t, acct)
		}
		_ = taskdeny.Remove(sid)
		_ = runner.RemoveAllRights(sid)
	}
}

func forgotten(string) (string, error) { return "Forgotten.", nil }

func (p *realPairing) name(t *testing.T, slot int) string {
	t.Helper()
	name, err := runner.Name(p.n, slot)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func (p *realPairing) uninstall(t *testing.T) (Uninstalled, error) {
	t.Helper()
	return Uninstall(UninstallOptions{Name: p.n, Forget: forgotten})
}

// removed fails for anything of the pairing left but its accounts: the
// service, the event source, the configuration, the state folder (the
// keys), the program folder (with the record).
func (p *realPairing) removed(t *testing.T) {
	t.Helper()
	if exists, err := realServiceExists(p.in.Service); err != nil || exists {
		t.Errorf("the service: exists %v, %v", exists, err)
	}
	if exists, err := realEventSourceExists(p.in.Service); err != nil || exists {
		t.Errorf("the event source: exists %v, %v", exists, err)
	}
	for _, d := range []string{p.in.Config, filepath.Join(filepath.Dir(p.in.Config), p.n), p.in.ProgramDir} {
		if _, err := os.Lstat(d); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v", d, err)
		}
	}
}

// kept fails unless the account of sid is there, with its rights and its
// deny entries: as it was.
func kept(t *testing.T, what string, sid *windows.SID) {
	t.Helper()
	if _, _, _, err := sid.LookupAccount(""); err != nil {
		t.Errorf("%s (%s): %v", what, sid, err)
	}
	if rights, err := runner.Rights(sid); err != nil || len(rights) == 0 {
		t.Errorf("%s (%s): rights %v, %v", what, sid, rights, err)
	}
	if err := taskdeny.Check(sid); err != nil {
		t.Errorf("%s (%s): deny entries: %v", what, sid, err)
	}
}

// goneWhole fails unless no account has sid, and nothing is left on it:
// no rights, no deny entry.
func goneWhole(t *testing.T, what string, sid *windows.SID) {
	t.Helper()
	if acct, _, _, err := sid.LookupAccount(""); !errors.Is(err, windows.ERROR_NONE_MAPPED) {
		t.Errorf("%s (%s): still %q (%v)", what, sid, acct, err)
	}
	if rights, err := runner.Rights(sid); err != nil || len(rights) != 0 {
		t.Errorf("%s (%s): rights %v, %v", what, sid, rights, err)
	}
	if err := taskdeny.Check(sid); !errors.Is(err, taskdeny.ErrMissing) {
		t.Errorf("%s (%s): deny entries: %v", what, sid, err)
	}
}

// makeUser makes a standard local user of the name given, removed at the
// end if it is still there.
func makeUser(t *testing.T, name string) *windows.SID {
	t.Helper()
	pw := make([]byte, 18)
	_, _ = rand.Read(pw)
	n, _ := windows.UTF16PtrFromString(name)
	p, _ := windows.UTF16PtrFromString(base64.RawURLEncoding.EncodeToString(pw) + "Aa1!")
	info := userInfo1{name: n, password: p, priv: 1 /* USER_PRIV_USER */, flags: 0x1 | 0x10000 /* UF_SCRIPT | UF_DONT_EXPIRE_PASSWD */}
	var parm uint32
	if r, _, _ := procNetUserAdd.Call(0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parm))); r != 0 {
		t.Fatalf("NetUserAdd %s: %d (parameter %d)", name, r, parm)
	}
	sid, _, _, err := windows.LookupSID("", name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if acct, _, _, err := sid.LookupAccount(""); err == nil {
			deleteUser(t, acct)
		}
		_ = taskdeny.Remove(sid)
		_ = runner.RemoveAllRights(sid)
	})
	return sid
}

// deleteUser deletes a local user by name, as net user /delete does.
func deleteUser(t *testing.T, name string) {
	t.Helper()
	n, _ := windows.UTF16PtrFromString(name)
	if r, _, _ := procNetUserDel.Call(0, uintptr(unsafe.Pointer(n))); r != 0 {
		t.Errorf("NetUserDel %s: %d", name, r)
	}
}

// renameUser gives a local user another name (USER_INFO_0), as Computer
// Management's Rename does.
func renameUser(t *testing.T, from, to string) {
	t.Helper()
	f, _ := windows.UTF16PtrFromString(from)
	info := struct{ name *uint16 }{}
	info.name, _ = windows.UTF16PtrFromString(to)
	var parm uint32
	if r, _, _ := procNetUserSetInfoT.Call(0, uintptr(unsafe.Pointer(f)), 0, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parm))); r != 0 {
		t.Fatalf("NetUserSetInfo %s to %s: %d (parameter %d)", from, to, r, parm)
	}
}

func randomName(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// shareReal shares a new folder, written to, with the pairing's run
// accounts as the service does: recorded in the state folder (made owned
// by the service's account, as the service makes it), the access list
// written, the record made final.
func (p *realPairing) shareReal(t *testing.T) string {
	t.Helper()
	folder := filepath.Join(os.Getenv("SystemDrive")+`\`, randomName("vtshare"))
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(folder) })
	if err := os.WriteFile(filepath.Join(folder, "file.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(filepath.Dir(p.in.Config), p.n)
	svc := channel.ServiceSID(p.in.Service)
	if err := withPrivileges(func() error {
		_, err := makeFolder(state, "O:"+svc+"G:SYD:P(A;OICI;FA;;;"+svc+")(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", true)
		return err
	}); err != nil {
		t.Fatalf("the state folder: %v", err)
	}
	a, err := share.ParseAccounts([]string{p.sids[1].String(), p.sids[2].String()}, "S-1-5-21-1-2-3-1001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := share.Begin(state, folder, true, false); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	f, err := share.Hold(folder, nil)
	if err != nil {
		t.Fatalf("Hold: %v", err)
	}
	if _, err := f.Apply(a, true); err != nil {
		f.Close()
		t.Fatalf("Apply: %v", err)
	}
	f.Close()
	if err := share.Finish(state, folder, true, false); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return folder
}

// The plain case: everything install made is removed, both run accounts
// with their rights and deny entries.
func TestUninstallReal(t *testing.T) {
	p := installReal(t)
	for slot := 1; slot <= runner.Slots; slot++ {
		kept(t, p.name(t, slot), p.sids[slot])
	}
	u, err := p.uninstall(t)
	if err != nil {
		t.Fatalf("Uninstall: %v, left %q, untouched %+v, notes %q", err, u.Left, u.Untouched, u.Notes)
	}
	p.removed(t)
	for slot := 1; slot <= runner.Slots; slot++ {
		goneWhole(t, p.name(t, slot), p.sids[slot])
	}
}

// Case 1: a run account renamed by hand before uninstall is left as it
// is, with its rights and deny entries, and named with its SID and its
// name now (exit 3); the other is removed, and nothing else stays.
func TestUninstallRealRenamed(t *testing.T) {
	p := installReal(t)
	to := randomName("vren")
	renameUser(t, p.name(t, 1), to)
	u, err := p.uninstall(t)
	if !errors.Is(err, ErrAccountsUntouched) {
		t.Fatalf("Uninstall: %v, left %q, untouched %+v", err, u.Left, u.Untouched)
	}
	if len(u.Untouched) != 1 || u.Untouched[0].Name != p.name(t, 1) || u.Untouched[0].SID != p.sids[1].String() || !strings.HasSuffix(u.Untouched[0].Now, `\`+to) || u.Untouched[0].During {
		t.Errorf("untouched: %+v", u.Untouched)
	}
	if len(u.Left) != 0 {
		t.Errorf("left: %q", u.Left)
	}
	p.removed(t)
	kept(t, "the renamed run account", p.sids[1])
	goneWhole(t, p.name(t, 2), p.sids[2])
}

// Case 2: a run account deleted by hand and another account made under
// its name, with a shared folder: that account is untouched (its rights
// and deny entries too) and named, the folder named, the deleted one's
// rights and deny entries removed by its SID; the keys, the service and
// the program are gone.
func TestUninstallRealReplaced(t *testing.T) {
	p := installReal(t)
	folder := p.shareReal(t)
	name := p.name(t, 1)
	deleteUser(t, name)
	other := makeUser(t, name)
	if err := runner.AddRights(other, []string{"SeBatchLogonRight"}); err != nil {
		t.Fatal(err)
	}
	if err := taskdeny.Add(other); err != nil {
		t.Fatal(err)
	}
	var found []string
	u, err := Uninstall(UninstallOptions{Name: p.n, Forget: forgotten, SharesFound: func(ds []string) { found = ds }})
	if !errors.Is(err, ErrAccountsUntouched) {
		t.Fatalf("Uninstall: %v, left %q, untouched %+v", err, u.Left, u.Untouched)
	}
	if len(u.Untouched) != 1 || u.Untouched[0] != (UntouchedAccount{Name: name, SID: other.String()}) {
		t.Errorf("untouched: %+v", u.Untouched)
	}
	if len(u.Unattributed) != 1 || !share.SameFolder(u.Unattributed[0], folder) || len(found) != 1 || !share.SameFolder(found[0], folder) {
		t.Errorf("unattributed %q, found %q, want %s", u.Unattributed, found, folder)
	}
	if len(u.Left) != 0 {
		t.Errorf("left: %q", u.Left)
	}
	p.removed(t)
	kept(t, "the account under the run account's name", other)
	goneWhole(t, "the run account deleted by hand", p.sids[1])
	goneWhole(t, p.name(t, 2), p.sids[2])
	// The folder keeps no entry for the run accounts install made.
	sd, err := windows.GetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	for slot := 1; slot <= runner.Slots; slot++ {
		if strings.Contains(sd.String(), p.sids[slot].String()) {
			t.Errorf("the shared folder keeps an entry for run account %d: %s", slot, sd)
		}
	}
}

// Case 3: no record of the SIDs: both accounts are left as they are and
// named, and the rest is removed.
func TestUninstallRealNoRecord(t *testing.T) {
	p := installReal(t)
	if err := os.Remove(filepath.Join(p.in.ProgramDir, sidRecordName)); err != nil {
		t.Fatal(err)
	}
	u, err := p.uninstall(t)
	if !errors.Is(err, ErrAccountsUntouched) {
		t.Fatalf("Uninstall: %v, left %q, untouched %+v", err, u.Left, u.Untouched)
	}
	want := []UntouchedAccount{{Name: p.name(t, 1), SID: p.sids[1].String()}, {Name: p.name(t, 2), SID: p.sids[2].String()}}
	if !slices.Equal(u.Untouched, want) || u.RecordUnread != "" || len(u.Left) != 0 {
		t.Errorf("untouched %+v, record %q, left %q", u.Untouched, u.RecordUnread, u.Left)
	}
	p.removed(t)
	for slot := 1; slot <= runner.Slots; slot++ {
		kept(t, p.name(t, slot), p.sids[slot])
	}
}

// Case 4: an install cut off between the two accounts, its record
// holding only the first: that one is removed, the other left and named.
func TestUninstallRealRecordOfOne(t *testing.T) {
	p := installReal(t)
	if err := writeSIDRecord(p.in.ProgramDir, map[int]*windows.SID{1: p.sids[1]}); err != nil {
		t.Fatal(err)
	}
	u, err := p.uninstall(t)
	if !errors.Is(err, ErrAccountsUntouched) {
		t.Fatalf("Uninstall: %v, left %q, untouched %+v", err, u.Left, u.Untouched)
	}
	if len(u.Untouched) != 1 || u.Untouched[0] != (UntouchedAccount{Name: p.name(t, 2), SID: p.sids[2].String()}) || len(u.Left) != 0 {
		t.Errorf("untouched %+v, left %q", u.Untouched, u.Left)
	}
	p.removed(t)
	goneWhole(t, p.name(t, 1), p.sids[1])
	kept(t, p.name(t, 2), p.sids[2])
}

// Case 5, the chain: an uninstall that leaves the accounts (no record),
// install refused while an account has a run account's name, the
// accounts deleted by hand as uninstall says, install again, which works,
// and its uninstall removes everything.
func TestUninstallRealChain(t *testing.T) {
	p := installReal(t)
	first := map[int]*windows.SID{1: p.sids[1], 2: p.sids[2]}
	if err := os.Remove(filepath.Join(p.in.ProgramDir, sidRecordName)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.uninstall(t); !errors.Is(err, ErrAccountsUntouched) {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, err := Install(Options{Name: p.n, Member: Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"}, Program: p.prog}); !errors.Is(err, ErrRunnerThere) {
		t.Fatalf("Install with the accounts left: %v", err)
	}
	if exists, err := realServiceExists(p.in.Service); err != nil || exists {
		t.Errorf("the refused install's service: exists %v, %v", exists, err)
	}
	// The hand step: net user <name> /delete, for each.
	for slot := 1; slot <= runner.Slots; slot++ {
		deleteUser(t, p.name(t, slot))
	}
	in, err := Install(Options{Name: p.n, Member: Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"}, Program: p.prog})
	if err != nil {
		t.Fatalf("Install after the hand step: %v", err)
	}
	p.in = in
	p.lookUp(t)
	t.Cleanup(func() {
		for _, sid := range first {
			_ = taskdeny.Remove(sid)
			_ = runner.RemoveAllRights(sid)
		}
	})
	for slot := 1; slot <= runner.Slots; slot++ {
		if p.sids[slot].Equals(first[slot]) {
			t.Errorf("run account %d has its old SID", slot)
		}
		kept(t, p.name(t, slot), p.sids[slot])
	}
	if u, err := p.uninstall(t); err != nil {
		t.Fatalf("the last Uninstall: %v, left %q, untouched %+v", err, u.Left, u.Untouched)
	}
	p.removed(t)
	for slot := 1; slot <= runner.Slots; slot++ {
		goneWhole(t, p.name(t, slot), p.sids[slot])
	}
}

// Case 6: upgrade and repair refuse a missing or incomplete record
// before their first change: the service, the accounts, the record and
// the program as they were, the member's token not checked. The member
// is a real local user: both look it up, and check it, before the
// record (reads only).
func TestUpgradeRealRecordUntrusted(t *testing.T) {
	user := newStandardUser(t)
	usid, _, _, err := windows.LookupSID("", user)
	if err != nil {
		t.Fatal(err)
	}
	p := installRealFor(t, Member{Name: user, SID: usid.String()})
	tokenChecked := 0
	checkMemberToken = func(Member, string) (string, error) { tokenChecked++; return "", nil }
	rec := filepath.Join(p.in.ProgramDir, sidRecordName)
	program, err := os.ReadFile(p.in.Program)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		set  func() error
		want string
	}{
		"missing":  {set: func() error { return os.Remove(rec) }, want: "is missing, so they can't be told from someone else's. Nothing was changed. Run uninstall, then install and pair again"},
		"one only": {set: func() error { return writeSIDRecord(p.in.ProgramDir, map[int]*windows.SID{1: p.sids[1]}) }, want: "lists only one of them, so they can't be told"},
	} {
		for _, repair := range []bool{false, true} {
			if err := c.set(); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(rec)
			check := func(Member) error { return nil }
			// Never reached: refused before any change.
			send := func(string, [][]byte) (string, error) {
				t.Errorf("%s, repair %v: the new passwords were handed over", name, repair)
				return "", errors.New("not expected")
			}
			var err error
			stopped := ErrUpgradeStopped
			if repair {
				stopped = ErrRepairStopped
				_, err = Repair(RepairOptions{Name: p.n, Program: p.in.Program, CheckMember: check, SendRunners: send})
			} else {
				_, err = Upgrade(UpgradeOptions{Name: p.n, Program: p.prog, CheckMember: check, SendRunners: send})
			}
			if !errors.Is(err, stopped) || !errors.Is(err, ErrNeedsReinstall) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s, repair %v: %v", name, repair, err)
			}
			if tokenChecked > 0 {
				t.Errorf("%s, repair %v: the member's token was checked", name, repair)
			}
			if after, _ := os.ReadFile(rec); !bytes.Equal(before, after) {
				t.Errorf("%s, repair %v: the record changed: %q, was %q", name, repair, after, before)
			}
			if got, err := os.ReadFile(p.in.Program); err != nil || !bytes.Equal(got, program) {
				t.Errorf("%s, repair %v: the program changed (%v)", name, repair, err)
			}
			if exists, err := realServiceExists(p.in.Service); err != nil || !exists {
				t.Errorf("%s, repair %v: the service: exists %v, %v", name, repair, exists, err)
			}
			if err := serviceCheck(p.in.Service, p.n); err != nil {
				t.Errorf("%s, repair %v: the service: %v", name, repair, err)
			}
			for slot := 1; slot <= runner.Slots; slot++ {
				if sid, ok, err := runner.LocalSID(p.n, slot); err != nil || !ok || !sid.Equals(p.sids[slot]) {
					t.Errorf("%s, repair %v: run account %d: %v %v %v", name, repair, slot, sid, ok, err)
				}
				kept(t, p.name(t, slot), p.sids[slot])
			}
			// Whole again for the next.
			if err := writeSIDRecord(p.in.ProgramDir, p.sids); err != nil {
				t.Fatal(err)
			}
		}
	}
}
