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
	"reflect"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/share"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

// The rare uninstall cases, with real accounts, real scheduled-task deny
// entries and a real shared folder (AGENT-PLAN A5.5): each installs a
// pairing for real, changes the accounts by hand as an administrator
// would, and uninstalls (or upgrades, or repairs) for real.
//
// What is faked: the member's token check, always, and its account check
// in upgrade and repair; the member's account is made up, except for
// upgrade and repair, which look it up (a real local user there). The
// service is never started, and its forget is faked: "the keys gone"
// here is the state folder removed, as the service never held any.
//
// They run only with realInstallEnv set, in an elevated process: CI's
// Windows runner, which is thrown away after the job.

// realInstallEnv is set only in the CI step that runs these.
const realInstallEnv = "VETTID_AGENT_TEST_REAL_INSTALL"

// userListKey is the runner package's list of the accounts hidden from
// the sign-in screen, whose values the tests take off again.
const userListKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList`

var procNetUserSetInfoT = modnetapi32.NewProc("NetUserSetInfo")

func requireRealInstall(t *testing.T) {
	t.Helper()
	if os.Getenv(realInstallEnv) != "1" {
		t.Skipf("set %s=1 to install and uninstall for real (CI only)", realInstallEnv)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("%s=1 needs an elevated (administrator) process", realInstallEnv)
	}
}

// realPairing is a pairing installed for real, with its run accounts'
// SIDs now and every SID one of its installs made.
type realPairing struct {
	n    string
	in   Installed
	sids map[int]*windows.SID
	made []*windows.SID
	prog string
}

const madeUpMember = "S-1-5-21-1-2-3-1001"

// installReal installs a pairing of a new name for real, for a made-up
// member.
func installReal(t *testing.T) *realPairing {
	t.Helper()
	return installRealFor(t, Member{Name: `PC\bob`, SID: madeUpMember})
}

// installRealFor is installReal for the member given. A name of 8 random
// hex digits is checked first to be free (no service, configuration,
// program folder or run account of it); only then is what the test makes
// of it removed at the end.
func installRealFor(t *testing.T, m Member) *realPairing {
	t.Helper()
	anySource(t)
	requireRealInstall(t)
	prog, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	oldToken := checkMemberToken
	t.Cleanup(func() { checkMemberToken = oldToken })
	checkMemberToken = func(Member, string) (string, error) { return "", nil }
	p := &realPairing{n: randomName("rare"), prog: prog, sids: map[int]*windows.SID{}}
	p.free(t)
	t.Cleanup(func() { p.cleanUp(t) })
	in, err := Install(Options{Name: p.n, Member: m, Program: prog})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	p.in = in
	p.lookUp(t)
	return p
}

// free fails, before anything is made, unless nothing of pairing p.n is
// on this computer.
func (p *realPairing) free(t *testing.T) {
	t.Helper()
	svc := channel.ServiceName(p.n)
	if exists, err := realServiceExists(svc); err != nil || exists {
		t.Fatalf("pairing %s: the service exists %v (%v); not touched", p.n, exists, err)
	}
	cfg, err := channel.ConfigPath(p.n)
	if err != nil {
		t.Fatal(err)
	}
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{cfg, filepath.Join(filepath.Dir(cfg), p.n), filepath.Join(pf, "VettID", p.n)} {
		if _, err := os.Lstat(d); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pairing %s: %s is there (%v); not touched", p.n, d, err)
		}
	}
	for slot := 1; slot <= runner.Slots; slot++ {
		if _, ok, err := runner.LocalSID(p.n, slot); err != nil || ok {
			t.Fatalf("pairing %s: run account %d is there %v (%v); not touched", p.n, slot, ok, err)
		}
	}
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
		p.made = append(p.made, sid)
	}
}

// cleanUp removes what is left of the pairing: the runner is thrown away
// after the job anyway, but a failure is said. What it touches was made
// by this test: the name was free before the install (free).
func (p *realPairing) cleanUp(t *testing.T) {
	exists, err := realServiceExists(channel.ServiceName(p.n))
	if err != nil {
		t.Errorf("cleanup: the service: %v", err)
	}
	there := false
	if p.in.ProgramDir != "" {
		_, perr := os.Lstat(p.in.ProgramDir)
		if perr != nil && !errors.Is(perr, os.ErrNotExist) {
			t.Errorf("cleanup: the program folder: %v", perr)
		}
		there = perr == nil
	}
	if exists || there {
		if _, err := Uninstall(UninstallOptions{Name: p.n, Forget: forgotten, KeysOverwrite: true}); err != nil && !errors.Is(err, ErrAccountsUntouched) {
			t.Errorf("cleanup: Uninstall: %v", err)
		}
	}
	// An account under a run account's name now is this test's: the name
	// was free before (free), and an account the test made itself
	// (makeUser) is removed by its own cleanup, which runs first. Its SID
	// is looked up and kept before it is deleted (an install cut off
	// before lookUp), so that its rights and deny entries go too; then
	// every SID made, a renamed one included.
	for slot := 1; slot <= runner.Slots; slot++ {
		sid, ok, err := runner.LocalSID(p.n, slot)
		switch {
		case err != nil:
			t.Errorf("cleanup: run account %d: %v", slot, err)
		case ok && !slices.ContainsFunc(p.made, sid.Equals):
			p.made = append(p.made, sid)
		}
	}
	for _, sid := range p.made {
		cleanSID(t, sid)
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, userListKey, registry.SET_VALUE)
	if err != nil {
		if !errors.Is(err, registry.ErrNotExist) {
			t.Errorf("cleanup: the hidden list: %v", err)
		}
		return
	}
	defer k.Close()
	for slot := 1; slot <= runner.Slots; slot++ {
		if err := k.DeleteValue(p.name(t, slot)); err != nil && !errors.Is(err, registry.ErrNotExist) {
			t.Errorf("cleanup: the hidden list's %s: %v", p.name(t, slot), err)
		}
	}
}

// cleanSID deletes the account of sid, if there is one, and takes its
// rights and deny entries off.
func cleanSID(t *testing.T, sid *windows.SID) {
	switch acct, _, _, err := sid.LookupAccount(""); {
	case err == nil:
		deleteUser(t, acct)
	case !errors.Is(err, windows.ERROR_NONE_MAPPED):
		t.Errorf("cleanup: the account of %s: %v", sid, err)
	}
	if err := taskdeny.Remove(sid); err != nil {
		t.Errorf("cleanup: the deny entries of %s: %v", sid, err)
	}
	if err := runner.RemoveAllRights(sid); err != nil {
		t.Errorf("cleanup: the rights of %s: %v", sid, err)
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
// keys, had the service held any), the program folder (with the record).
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

// acctState is what an account holds that uninstall's removal changes:
// its first steps are to disable the account and to take its name off the
// hidden list.
type acctState struct {
	Name     string // its name now
	Disabled bool
	Hidden   bool // listed on the hidden list
	Rights   []string
	Deny     int // deny entries on the task folders and below
}

// stateOf reads the account of sid; listed is the name looked up on the
// hidden list (a run account's, also once it is renamed).
func stateOf(t *testing.T, sid *windows.SID, listed string) acctState {
	t.Helper()
	acct, _, _, err := sid.LookupAccount("")
	if err != nil {
		t.Fatalf("%s: %v", sid, err)
	}
	r, err := runner.Check(acct)
	if err != nil || !r.Exists {
		t.Fatalf("%s (%s): %v, exists %v", acct, sid, err, r.Exists)
	}
	s := acctState{Name: acct, Disabled: r.Disabled}
	if s.Rights, err = runner.Rights(sid); err != nil {
		t.Fatalf("the rights of %s: %v", sid, err)
	}
	slices.Sort(s.Rights)
	if s.Hidden, err = runner.Hidden(listed); err != nil {
		t.Fatalf("the hidden list: %v", err)
	}
	if s.Deny, err = taskdeny.Count(sid); err != nil {
		t.Fatalf("the deny entries of %s: %v", sid, err)
	}
	return s
}

// kept fails unless the account of sid is as it was before: its name,
// enabled or not, listed or not, the same rights and the same number of
// deny entries (and it had some of each).
func kept(t *testing.T, what string, sid *windows.SID, listed string, before acctState) {
	t.Helper()
	if len(before.Rights) == 0 || before.Deny == 0 {
		t.Errorf("%s (%s) before: no rights or no deny entries: %+v", what, sid, before)
	}
	if after := stateOf(t, sid, listed); !reflect.DeepEqual(after, before) {
		t.Errorf("%s (%s):\n now %+v\n was %+v", what, sid, after, before)
	}
}

// goneWhole fails unless no account has sid, and nothing is left on it:
// no rights, no deny entry on either task folder or below.
func goneWhole(t *testing.T, what string, sid *windows.SID) {
	t.Helper()
	if acct, _, _, err := sid.LookupAccount(""); !errors.Is(err, windows.ERROR_NONE_MAPPED) {
		t.Errorf("%s (%s): still %q (%v)", what, sid, acct, err)
	}
	if rights, err := runner.Rights(sid); err != nil || len(rights) != 0 {
		t.Errorf("%s (%s): rights %v, %v", what, sid, rights, err)
	}
	if n, err := taskdeny.Count(sid); err != nil || n != 0 {
		t.Errorf("%s (%s): %d deny entries, %v", what, sid, n, err)
	}
}

// makeUser makes a standard local user of the name given; it is removed
// at the end, with what is on its SID.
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
		// Made, but its SID not known: removed by its name.
		t.Cleanup(func() { deleteUser(t, name) })
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanSID(t, sid) })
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
	t.Cleanup(func() {
		if err := os.RemoveAll(folder); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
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
	a, err := share.ParseAccounts([]string{p.sids[1].String(), p.sids[2].String()}, madeUpMember)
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

// folderList is folder's own access list, as SDDL.
func folderList(t *testing.T, folder string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// allowOn gives sid read access to folder, an explicit entry of its own,
// as an administrator would by hand.
func allowOn(t *testing.T, folder string, sid *windows.SID) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee:           windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

// The plain case: everything install made is removed, both run accounts
// with their rights and deny entries.
func TestUninstallReal(t *testing.T) {
	requireRealInstall(t)
	p := installReal(t)
	for slot := 1; slot <= runner.Slots; slot++ {
		s := stateOf(t, p.sids[slot], p.name(t, slot))
		if s.Disabled || !s.Hidden || len(s.Rights) == 0 || s.Deny == 0 {
			t.Errorf("run account %d after install: %+v", slot, s)
		}
	}
	u, err := p.uninstall(t)
	if err != nil {
		t.Fatalf("Uninstall: %v, left %q, untouched %+v, notes %q", err, u.Left, u.Untouched, u.Notes)
	}
	p.removed(t)
	for slot := 1; slot <= runner.Slots; slot++ {
		goneWhole(t, p.name(t, slot), p.sids[slot])
		if h, err := runner.Hidden(p.name(t, slot)); err != nil || h {
			t.Errorf("run account %d's name on the hidden list: %v, %v", slot, h, err)
		}
	}
}

// Case 1: a run account renamed by hand before uninstall is left as it
// is, with its rights and deny entries, and named with its SID and its
// name now (exit 3); the other is removed, and nothing else of the
// pairing stays but the old name on the hidden list, which uninstall
// leaves as it is for an account it does not touch.
func TestUninstallRealRenamed(t *testing.T) {
	requireRealInstall(t)
	p := installReal(t)
	to := randomName("vren")
	renameUser(t, p.name(t, 1), to)
	before := stateOf(t, p.sids[1], p.name(t, 1))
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
	kept(t, "the renamed run account", p.sids[1], p.name(t, 1), before)
	goneWhole(t, p.name(t, 2), p.sids[2])
}

// Case 2: a run account deleted by hand and another account made under
// its name, with a shared folder: that account is untouched (its rights,
// deny entries and its own entry on the folder too) and named, its name
// stays on the hidden list (said), the folder is named, the deleted one's
// rights and deny entries are removed by its SID, and both run accounts'
// entries on the folder are taken off; the state folder, the service and
// the program are gone.
func TestUninstallRealReplaced(t *testing.T) {
	requireRealInstall(t)
	p := installReal(t)
	folder := p.shareReal(t)
	for slot := 1; slot <= runner.Slots; slot++ {
		if !strings.Contains(folderList(t, folder), p.sids[slot].String()) {
			t.Fatalf("the shared folder has no entry for run account %d: %s", slot, folderList(t, folder))
		}
	}
	name := p.name(t, 1)
	deleteUser(t, name)
	other := makeUser(t, name)
	if err := runner.AddRights(other, []string{"SeBatchLogonRight"}); err != nil {
		t.Fatal(err)
	}
	if err := taskdeny.Add(other); err != nil {
		t.Fatal(err)
	}
	allowOn(t, folder, other)
	before := stateOf(t, other, name)
	if !before.Hidden {
		t.Errorf("the name is not on the hidden list after the hand deletion: %+v", before)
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
	if note := "The name " + name + " stays on the sign-in screen's list of hidden accounts: an account has that name now, and was left as it is."; !slices.Contains(u.Notes, note) {
		t.Errorf("notes: %q", u.Notes)
	}
	p.removed(t)
	kept(t, "the account under the run account's name", other, name, before)
	goneWhole(t, "the run account deleted by hand", p.sids[1])
	goneWhole(t, p.name(t, 2), p.sids[2])
	list := folderList(t, folder)
	for slot := 1; slot <= runner.Slots; slot++ {
		if strings.Contains(list, p.sids[slot].String()) {
			t.Errorf("the shared folder keeps an entry for run account %d: %s", slot, list)
		}
	}
	if !strings.Contains(list, other.String()) {
		t.Errorf("the shared folder lost the other account's own entry: %s", list)
	}
}

// Case 3: no record of the SIDs: both accounts are left as they are and
// named, and the rest is removed.
func TestUninstallRealNoRecord(t *testing.T) {
	requireRealInstall(t)
	p := installReal(t)
	if err := os.Remove(filepath.Join(p.in.ProgramDir, sidRecordName)); err != nil {
		t.Fatal(err)
	}
	var before [runner.Slots + 1]acctState
	for slot := 1; slot <= runner.Slots; slot++ {
		before[slot] = stateOf(t, p.sids[slot], p.name(t, slot))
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
		kept(t, p.name(t, slot), p.sids[slot], p.name(t, slot), before[slot])
	}
}

// Case 4: an install cut off between the two accounts, its record
// holding only the first: that one is removed, the other left and named.
func TestUninstallRealRecordOfOne(t *testing.T) {
	requireRealInstall(t)
	p := installReal(t)
	if err := writeSIDRecord(p.in.ProgramDir, map[int]*windows.SID{1: p.sids[1]}); err != nil {
		t.Fatal(err)
	}
	before := stateOf(t, p.sids[2], p.name(t, 2))
	u, err := p.uninstall(t)
	if !errors.Is(err, ErrAccountsUntouched) {
		t.Fatalf("Uninstall: %v, left %q, untouched %+v", err, u.Left, u.Untouched)
	}
	if len(u.Untouched) != 1 || u.Untouched[0] != (UntouchedAccount{Name: p.name(t, 2), SID: p.sids[2].String()}) || len(u.Left) != 0 {
		t.Errorf("untouched %+v, left %q", u.Untouched, u.Left)
	}
	p.removed(t)
	goneWhole(t, p.name(t, 1), p.sids[1])
	kept(t, p.name(t, 2), p.sids[2], p.name(t, 2), before)
}

// Case 5, the chain: an uninstall that leaves the accounts (no record),
// install refused while an account has a run account's name, the
// accounts deleted by hand as uninstall says, install again, which works,
// and its uninstall removes everything.
func TestUninstallRealChain(t *testing.T) {
	requireRealInstall(t)
	p := installReal(t)
	first := map[int]*windows.SID{1: p.sids[1], 2: p.sids[2]}
	if err := os.Remove(filepath.Join(p.in.ProgramDir, sidRecordName)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.uninstall(t); !errors.Is(err, ErrAccountsUntouched) {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, err := Install(Options{Name: p.n, Member: Member{Name: `PC\bob`, SID: madeUpMember}, Program: p.prog}); !errors.Is(err, ErrRunnerThere) {
		t.Fatalf("Install with the accounts left: %v", err)
	}
	if exists, err := realServiceExists(p.in.Service); err != nil || exists {
		t.Errorf("the refused install's service: exists %v, %v", exists, err)
	}
	// The hand step: net user <name> /delete, for each.
	for slot := 1; slot <= runner.Slots; slot++ {
		deleteUser(t, p.name(t, slot))
	}
	in, err := Install(Options{Name: p.n, Member: Member{Name: `PC\bob`, SID: madeUpMember}, Program: p.prog})
	if err != nil {
		t.Fatalf("Install after the hand step: %v", err)
	}
	p.in = in
	p.lookUp(t)
	for slot := 1; slot <= runner.Slots; slot++ {
		if p.sids[slot].Equals(first[slot]) {
			t.Errorf("run account %d has its old SID", slot)
		}
		if s := stateOf(t, p.sids[slot], p.name(t, slot)); s.Disabled || !s.Hidden || len(s.Rights) == 0 || s.Deny == 0 {
			t.Errorf("run account %d after the second install: %+v", slot, s)
		}
	}
	if u, err := p.uninstall(t); err != nil {
		t.Fatalf("the last Uninstall: %v, left %q, untouched %+v", err, u.Left, u.Untouched)
	}
	p.removed(t)
	for slot := 1; slot <= runner.Slots; slot++ {
		goneWhole(t, p.name(t, slot), p.sids[slot])
	}
}

// startTypeOf is the service's start type.
func startTypeOf(t *testing.T, name string) uint32 {
	t.Helper()
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := s.Config()
	if err != nil {
		t.Fatal(err)
	}
	return c.StartType
}

// Case 6: upgrade and repair refuse a missing or incomplete record
// before their first change: the record, the program (the upgrade is
// offered a new one of other bytes; a repair takes none), the service and its start type, the accounts as
// they were, no hold file, the member's token not checked and no
// password handed over. The member is a real local user: both look it
// up, and check it (faked here), before the record; reads only.
func TestUpgradeRealRecordUntrusted(t *testing.T) {
	requireRealInstall(t) // before the member's account is made
	user := newStandardUser(t)
	usid, _, _, err := windows.LookupSID("", user)
	if err != nil {
		t.Fatal(err)
	}
	p := installRealFor(t, Member{Name: user, SID: usid.String()})
	tokenChecked := 0
	checkMemberToken = func(Member, string) (string, error) { tokenChecked++; return "", nil }
	rec := filepath.Join(p.in.ProgramDir, sidRecordName)
	hold := filepath.Join(p.in.ProgramDir, channel.UpgradeHoldName)
	program, err := os.ReadFile(p.in.Program)
	if err != nil {
		t.Fatal(err)
	}
	// The new program: other bytes than the installed one, beside the
	// test's own, so that a rewrite would show.
	newProg := filepath.Join(filepath.Dir(p.prog), randomName("vnew")+".exe")
	if err := os.WriteFile(newProg, append(slices.Clone(program), []byte("another build")...), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(newProg); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	start := startTypeOf(t, p.in.Service)
	var accounts [runner.Slots + 1]acctState
	for slot := 1; slot <= runner.Slots; slot++ {
		accounts[slot] = stateOf(t, p.sids[slot], p.name(t, slot))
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
			before, berr := os.ReadFile(rec)
			if name == "missing" && !errors.Is(berr, os.ErrNotExist) || name != "missing" && berr != nil {
				t.Fatalf("%s: the record before: %v", name, berr)
			}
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
				_, err = Upgrade(UpgradeOptions{Name: p.n, Program: newProg, CheckMember: check, SendRunners: send})
			}
			if !errors.Is(err, stopped) || !errors.Is(err, ErrNeedsReinstall) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s, repair %v: %v", name, repair, err)
			}
			if tokenChecked > 0 {
				t.Errorf("%s, repair %v: the member's token was checked", name, repair)
			}
			after, aerr := os.ReadFile(rec)
			if name == "missing" && !errors.Is(aerr, os.ErrNotExist) || name != "missing" && (aerr != nil || !bytes.Equal(before, after)) {
				t.Errorf("%s, repair %v: the record changed: %q (%v), was %q (%v)", name, repair, after, aerr, before, berr)
			}
			if got, err := os.ReadFile(p.in.Program); err != nil || !bytes.Equal(got, program) {
				t.Errorf("%s, repair %v: the program changed (%v)", name, repair, err)
			}
			if _, err := os.Lstat(hold); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s, repair %v: a hold file: %v", name, repair, err)
			}
			if exists, err := realServiceExists(p.in.Service); err != nil || !exists {
				t.Fatalf("%s, repair %v: the service: exists %v, %v", name, repair, exists, err)
			}
			if err := serviceCheck(p.in.Service, p.n); err != nil {
				t.Errorf("%s, repair %v: the service: %v", name, repair, err)
			}
			if got := startTypeOf(t, p.in.Service); got != start {
				t.Errorf("%s, repair %v: the service's start type %d, was %d", name, repair, got, start)
			}
			for slot := 1; slot <= runner.Slots; slot++ {
				if sid, ok, err := runner.LocalSID(p.n, slot); err != nil || !ok || !sid.Equals(p.sids[slot]) {
					t.Errorf("%s, repair %v: run account %d: %v %v %v", name, repair, slot, sid, ok, err)
				}
				kept(t, p.name(t, slot), p.sids[slot], p.name(t, slot), accounts[slot])
			}
			// Whole again for the next.
			if err := writeSIDRecord(p.in.ProgramDir, p.sids); err != nil {
				t.Fatal(err)
			}
		}
	}
}
