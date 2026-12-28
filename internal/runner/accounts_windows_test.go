//go:build windows

package runner

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// otherUserEnv, set to 1 by the Windows CI job's step for these tests,
// lets them make real local accounts. They never run on a developer's
// computer by accident.
const otherUserEnv = "VETTID_AGENT_TEST_OTHER_USER"

func requireElevated(t *testing.T) {
	t.Helper()
	if os.Getenv(otherUserEnv) != "1" {
		t.Skipf("set %s=1 to make runner accounts (CI only)", otherUserEnv)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("%s=1 needs an elevated (administrator) process", otherUserEnv)
	}
}

// testPairing is a pairing name no real pairing uses.
func testPairing(t *testing.T) string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "test-" + hex.EncodeToString(b)
}

var procLogonUserW = modadvapi32.NewProc("LogonUserW")

// logon signs name in with pw by logon type kind (2 interactive, 3
// network, 4 batch); the caller closes the token.
func logon(name string, pw []byte, kind uint32) (windows.Token, error) {
	n, _ := windows.UTF16PtrFromString(name)
	dot, _ := windows.UTF16PtrFromString(".")
	p := utf16Password(pw)
	defer wipe16(p)
	var tok windows.Token
	if r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(&p[0])),
		uintptr(kind), 0 /* LOGON32_PROVIDER_DEFAULT */, uintptr(unsafe.Pointer(&tok))); r == 0 {
		return 0, e
	}
	return tok, nil
}

func hasGroup(t *testing.T, tok windows.Token, sid windows.WELL_KNOWN_SID_TYPE) bool {
	t.Helper()
	want, err := windows.CreateWellKnownSid(sid)
	if err != nil {
		t.Fatal(err)
	}
	g, err := tok.GetTokenGroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range g.AllGroups() {
		if a.Sid.Equals(want) && a.Attributes&windows.SE_GROUP_ENABLED != 0 {
			return true
		}
	}
	return false
}

// TestRunnerAccount makes a runner, reads it back, signs in as it each
// way, refuses to make it twice and removes it (AGENT-SEPARATE-ACCOUNT
// §3). Each measured value is asserted, and logged for the record.
func TestRunnerAccount(t *testing.T) {
	requireElevated(t)
	n := testPairing(t)
	name, err := Name(n, 1)
	if err != nil {
		t.Fatal(err)
	}
	acct, pw, err := Create(n, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(pw)
	removed := false
	t.Cleanup(func() {
		if !removed {
			if err := Remove(n, 1); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
	if acct.Name != name {
		t.Errorf("account %q, want %q", acct.Name, name)
	}

	r, err := Check(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("read back: %+v", r)
	if p := r.Problems(); len(p) > 0 {
		t.Errorf("runner not as specified: %v", p)
	}
	// Each value asserted on its own, against literals, so a change to
	// runnerRights or to Problems cannot hide a wrong account.
	if !slices.Equal(r.Rights, wantRights) {
		t.Errorf("rights %v, want exactly %v", r.Rights, wantRights)
	}
	if !r.Exists || !r.PasswordNeverExpires || r.Disabled || !r.Hidden || r.Administrator {
		t.Errorf("read back %+v, want exists, password never expires, enabled, hidden, not an administrator", r)
	}

	// The service's one logon check: the runner's own password signs it
	// on; a wrong one is refused (once: one failed attempt, far from any
	// lockout threshold).
	if err := CheckLogon(n, 1, pw); err != nil {
		t.Errorf("CheckLogon with the runner's password: %v", err)
	}
	var le *LogonError
	if err := CheckLogon(n, 1, []byte("not-the-password-1A!")); !errors.As(err, &le) || le.Code != 1326 || !le.Lasting() {
		t.Errorf("CheckLogon with a wrong password: %v, want a lasting wrong-password refusal (1326)", err)
	}

	t.Run("not made twice", func(t *testing.T) {
		_, pw2, err := Create(n, 1)
		wipe(pw2)
		if !errors.Is(err, ErrExists) {
			t.Fatalf("second Create: %v, want ErrExists", err)
		}
		// The refused second Create must not have removed the first.
		if r, err := Check(name); err != nil || !r.Exists {
			t.Fatalf("after the refused Create: exists %v, %v", r.Exists, err)
		}
	})

	t.Run("batch sign-in works", func(t *testing.T) {
		tok, err := logon(name, pw, 4)
		if err != nil {
			t.Fatalf("batch LogonUser: %v", err)
		}
		defer tok.Close()
		batch := hasGroup(t, tok, windows.WinBatchSid)
		interactive := hasGroup(t, tok, windows.WinInteractiveSid)
		t.Logf("batch token: BATCH %v, INTERACTIVE %v", batch, interactive)
		if !batch || interactive {
			t.Errorf("batch token: BATCH %v, INTERACTIVE %v; want BATCH only", batch, interactive)
		}
		u, err := tok.GetTokenUser()
		if err != nil {
			t.Fatal(err)
		}
		if !u.User.Sid.Equals(acct.SID) {
			t.Errorf("token user %v, want %v", u.User.Sid, acct.SID)
		}
	})

	for _, c := range []struct {
		what string
		kind uint32
	}{{"console sign-in refused", 2}, {"network sign-in refused", 3}} {
		t.Run(c.what, func(t *testing.T) {
			tok, err := logon(name, pw, c.kind)
			if err == nil {
				tok.Close()
				t.Fatalf("logon type %d succeeded", c.kind)
			}
			t.Logf("logon type %d: %v", c.kind, err)
			// ERROR_LOGON_TYPE_NOT_GRANTED: refused by the deny right,
			// not by a wrong password.
			if !errors.Is(err, windows.Errno(1385)) {
				t.Errorf("logon type %d: %v, want error 1385", c.kind, err)
			}
		})
	}

	if err := Remove(n, 1); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	removed = true
	r, err = Check(name)
	if err != nil {
		t.Fatal(err)
	}
	if r.Exists {
		t.Errorf("after Remove the account is still there")
	}
	if h, err := hidden(name); err != nil || h {
		t.Errorf("after Remove its hidden-list entry: %v, %v", h, err)
	}
	if _, err := logon(name, pw, 4); err == nil {
		t.Errorf("after Remove a batch sign-in still works")
	}
	if err := Remove(n, 1); err != nil {
		t.Errorf("a second Remove: %v", err)
	}
}

// TestRemoveRightsOfRemovedSID checks that Remove takes the account
// rights away, read by the SID it had: rights left behind on a deleted
// account's SID would stay in the policy.
func TestRemoveRightsOfRemovedSID(t *testing.T) {
	requireElevated(t)
	n := testPairing(t)
	acct, pw, err := Create(n, 2)
	wipe(pw)
	if err != nil {
		t.Fatal(err)
	}
	sid, err := acct.SID.Copy()
	if err != nil {
		t.Fatal(err)
	}
	if err := Remove(n, 2); err != nil {
		t.Fatal(err)
	}
	left, err := rights(sid)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) > 0 {
		t.Errorf("rights left on the removed runner's SID: %v", left)
	}
}

// wantRights is the runner's account rights as AGENT-SEPARATE-ACCOUNT §3
// names them, written out here so that a change to runnerRights fails.
var wantRights = []string{
	"SeBatchLogonRight",
	"SeDenyInteractiveLogonRight",
	"SeDenyNetworkLogonRight",
	"SeDenyRemoteInteractiveLogonRight",
}

// TestRemoveRightsOnly checks that RemoveRights takes off the rights
// named and no other, on a service-style SID (S-1-5-80) no service has.
func TestRemoveRightsOnly(t *testing.T) {
	requireElevated(t)
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	str := "S-1-5-80"
	for i := 0; i < 20; i += 4 {
		str += fmt.Sprintf("-%d", uint32(b[i])|uint32(b[i+1])<<8|uint32(b[i+2])<<16|uint32(b[i+3])<<24)
	}
	sid, err := windows.StringToSid(str)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := RemoveAllRights(sid); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	if err := AddRights(sid, []string{"SeAssignPrimaryTokenPrivilege", "SeBatchLogonRight"}); err != nil {
		t.Fatal(err)
	}
	if err := RemoveRights(sid, []string{"SeAssignPrimaryTokenPrivilege"}); err != nil {
		t.Fatal(err)
	}
	if r, err := Rights(sid); err != nil || !slices.Equal(r, []string{"SeBatchLogonRight"}) {
		t.Errorf("after removing one: %v, %v", r, err)
	}
	// Removing one not held is not an error.
	if err := RemoveRights(sid, []string{"SeAssignPrimaryTokenPrivilege"}); err != nil {
		t.Errorf("removing one not held: %v", err)
	}
	if err := RemoveAllRights(sid); err != nil {
		t.Fatal(err)
	}
	if err := RemoveRights(sid, []string{"SeAssignPrimaryTokenPrivilege"}); err != nil {
		t.Errorf("removing from an account with none: %v", err)
	}
}

func TestRunnerRightsPinned(t *testing.T) {
	if !slices.Equal(runnerRights, wantRights) {
		t.Fatalf("runnerRights %v, want %v", runnerRights, wantRights)
	}
}

// TestGroupNameNotAdopted: a local group already named like a runner is
// refused as ErrExists, and neither Create nor Remove touches it.
func TestGroupNameNotAdopted(t *testing.T) {
	requireElevated(t)
	n := testPairing(t)
	name, _ := Name(n, 1)
	g, _ := windows.UTF16PtrFromString(name)
	info := struct{ name, comment *uint16 }{name: g}
	var parm uint32
	if r, _, _ := procNetLocalGroupAdd.Call(0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&parm))); r != 0 {
		t.Fatalf("NetLocalGroupAdd: %d", r)
	}
	gsid, _, _, err := windows.LookupSID("", name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := removeAllRights(gsid); err != nil {
			t.Errorf("removing the test group's rights: %v", err)
		}
		if r, _, _ := procNetLocalGroupDel.Call(0, uintptr(unsafe.Pointer(g))); r != 0 {
			t.Errorf("NetLocalGroupDel: %d", r)
		}
	})
	// The group holds a right, so a Remove that resolved the name to the
	// group (by a bare name lookup) would strip it, and this test fails.
	if err := addRights(gsid, []string{"SeBatchLogonRight"}); err != nil {
		t.Fatal(err)
	}
	_, pw, err := Create(n, 1)
	wipe(pw)
	if !errors.Is(err, ErrExists) {
		t.Fatalf("Create over a local group: %v, want ErrExists", err)
	}
	if err := Remove(n, 1); err != nil {
		t.Fatalf("Remove with only a group of that name: %v", err)
	}
	if _, _, _, err := windows.LookupSID("", name); err != nil {
		t.Fatalf("the group is gone after Create and Remove: %v", err)
	}
	if r, err := Check(name); err != nil || r.Exists {
		t.Fatalf("Check reads the group as a runner: %+v, %v", r, err)
	}
	if got, err := rights(gsid); err != nil || !slices.Equal(got, []string{"SeBatchLogonRight"}) {
		t.Fatalf("the group's rights after Create and Remove: %v, %v; want [SeBatchLogonRight]", got, err)
	}
}

// TestDomainControllerRefused: on a domain controller the account calls
// would act on the domain's directory, so Create, Remove and Check
// refuse before any call, and LocalSID too.
func TestDomainControllerRefused(t *testing.T) {
	orig := productType
	// A pairing name no real pairing uses: if the gate ever regressed,
	// this test would make or remove an account of this name, never a
	// real runner.
	n := testPairing(t)
	t.Cleanup(func() {
		productType = orig
		for slot := 1; slot <= Slots; slot++ {
			name, _ := Name(n, slot)
			_, found, err := localUser(name)
			if err != nil {
				t.Errorf("reading %s back after the gate: %v", name, err)
				continue
			}
			if found {
				t.Errorf("the gate let %s be made", name)
				if _, err := removeByName(name, nil); err != nil {
					t.Errorf("removing %s: %v", name, err)
				}
			}
		}
	})
	for _, c := range []struct {
		pt     byte
		refuse bool
	}{{0, true}, {1, false}, {2, true}, {3, false}, {4, true}, {255, true}} {
		productType = func() byte { return c.pt }
		if err := refuseDomainController(); (err != nil) != c.refuse {
			t.Errorf("product type %d: %v, refuse %v", c.pt, err, c.refuse)
		}
	}
	productType = func() byte { return 2 }
	if _, pw, err := Create(n, 1); !errors.Is(err, ErrDomainController) || pw != nil {
		t.Errorf("Create on a domain controller: %v", err)
	}
	if err := Remove(n, 1); !errors.Is(err, ErrDomainController) {
		t.Errorf("Remove on a domain controller: %v", err)
	}
	name, _ := Name(n, 1)
	if _, err := Check(name); !errors.Is(err, ErrDomainController) {
		t.Errorf("Check on a domain controller: %v", err)
	}
	if sid, ok, err := LocalSID(n, 1); !errors.Is(err, ErrDomainController) || ok || sid != nil {
		t.Errorf("LocalSID on a domain controller: %v, %v, %v", sid, ok, err)
	}
}

var (
	procNetLocalGroupAdd = modnetapi32.NewProc("NetLocalGroupAdd")
	procNetLocalGroupDel = modnetapi32.NewProc("NetLocalGroupDel")
)

func TestNewPassword(t *testing.T) {
	if passwordLength < 32 {
		t.Fatalf("passwordLength %d, want at least 32", passwordLength)
	}
	seen := map[string]bool{}
	// firstClass counts, per class, the passwords whose first character
	// is of that class: an unshuffled password would always start with
	// the first class.
	firstClass := make([]int, len(passwordClasses))
	// inClass counts every character of every password by class.
	inClass := make([]int, len(passwordClasses))
	// seenChar counts each character over all samples.
	seenChar := map[byte]int{}
	for i := 0; i < 400; i++ {
		pw, err := newPassword()
		if err != nil {
			t.Fatal(err)
		}
		if len(pw) != 32 {
			t.Fatalf("length %d, want 32", len(pw))
		}
		for k, class := range passwordClasses {
			if strings.IndexByte(class, pw[0]) >= 0 {
				firstClass[k]++
			}
		}
		for _, class := range passwordClasses {
			if !strings.ContainsAny(string(pw), class) {
				t.Fatalf("a password has no character of %q", class)
			}
		}
		all := strings.Join(passwordClasses, "")
		for _, c := range pw {
			if !strings.ContainsRune(all, rune(c)) {
				t.Fatalf("character %q is in no class", c)
			}
			seenChar[c]++
			for k, class := range passwordClasses {
				if strings.IndexByte(class, c) >= 0 {
					inClass[k]++
				}
			}
		}
		if seen[string(pw)] {
			t.Fatal("the same password twice")
		}
		seen[string(pw)] = true
	}
	// Each class starts some passwords (400 draws; a class of 8 of 68
	// characters starts one with probability near 1 - 1e-21 overall).
	// Each class's share of all 12,800 characters is near its expected
	// share: one fixed character per password, plus 28 drawn from all 68
	// in proportion to the class's size. The band (±0.04) is about ten
	// standard deviations wide, yet a draw limited to fewer classes moves
	// a share by far more.
	total := 0
	for _, c := range passwordClasses {
		total += len(c)
	}
	free := passwordLength - len(passwordClasses)
	for k, c := range passwordClasses {
		want := (1 + float64(free)*float64(len(c))/float64(total)) / float64(passwordLength)
		got := float64(inClass[k]) / float64(400*passwordLength)
		if got < want-0.04 || got > want+0.04 {
			t.Errorf("class %q is %.3f of all characters, want %.3f ± 0.04", c, got, want)
		}
	}
	for _, class := range passwordClasses {
		for i := 0; i < len(class); i++ {
			if seenChar[class[i]] == 0 {
				t.Errorf("character %q of class %q never appeared in 400 passwords", class[i], class)
			}
		}
	}
	for k, c := range firstClass {
		if c == 0 {
			t.Errorf("no password started with a character of %q: not shuffled", passwordClasses[k])
		}
	}
}

func TestShuffleMoves(t *testing.T) {
	b := []byte("abcdefghijklmnopqrstuvwxyz012345")
	orig := string(b)
	if err := shuffle(b); err != nil {
		t.Fatal(err)
	}
	sorted, want := []byte(string(b)), []byte(orig)
	slices.Sort(sorted)
	slices.Sort(want)
	if string(sorted) != string(want) {
		t.Fatalf("shuffle changed the characters: %q", b)
	}
	if string(b) == orig {
		t.Fatalf("shuffle left 32 characters in place (chance 1 in 32!)")
	}
}

func TestReportProblems(t *testing.T) {
	r := func() []string { return append([]string(nil), wantRights...) }
	ok := Report{Exists: true, PasswordNeverExpires: true, Hidden: true, Rights: r()}
	if p := ok.Problems(); len(p) != 0 {
		t.Fatalf("a runner as specified: %v", p)
	}
	for _, c := range []struct {
		what string
		r    Report
	}{
		{"missing", Report{}},
		{"expires", Report{Exists: true, Hidden: true, Rights: r()}},
		{"disabled", Report{Exists: true, PasswordNeverExpires: true, Disabled: true, Hidden: true, Rights: r()}},
		{"shown", Report{Exists: true, PasswordNeverExpires: true, Rights: r()}},
		{"admin", Report{Exists: true, PasswordNeverExpires: true, Hidden: true, Administrator: true, Rights: r()}},
		{"no batch", Report{Exists: true, PasswordNeverExpires: true, Hidden: true, Rights: r()[1:]}},
		{"no RDP deny", Report{Exists: true, PasswordNeverExpires: true, Hidden: true, Rights: r()[:3]}},
		{"an extra right", Report{Exists: true, PasswordNeverExpires: true, Hidden: true, Rights: append(r(), "SeServiceLogonRight")}},
	} {
		if len(c.r.Problems()) == 0 {
			t.Errorf("%s: no problem found", c.what)
		}
	}
}

// TestFlagMasks: enabling clears the disabled and lockout flags and
// keeps the rest; disabling sets the disabled flag, clears lockout and
// keeps the rest.
func TestFlagMasks(t *testing.T) {
	keep := uint32(ufScript | ufDontExpirePasswd)
	for _, f := range []uint32{0, keep, keep | ufAccountDisable, keep | ufLockout, keep | ufAccountDisable | ufLockout} {
		if got := enabledFlags(f); got != f&keep {
			t.Errorf("enabledFlags(%#x) = %#x, want %#x", f, got, f&keep)
		}
		if got := disabledFlags(f); got != f&keep|ufAccountDisable {
			t.Errorf("disabledFlags(%#x) = %#x, want %#x", f, got, f&keep|ufAccountDisable)
		}
	}
}

// LocalSID finds no runner for a pairing that has none, and refuses a
// name that is not a pairing's.
func TestLocalSIDMissing(t *testing.T) {
	if err := refuseDomainController(); err != nil {
		t.Skipf("not on a workstation or member server: %v", err)
	}
	if sid, ok, err := LocalSID(testPairing(t), 1); err != nil || ok || sid != nil {
		t.Errorf("LocalSID of a pairing with no runner: %v, %v, %v", sid, ok, err)
	}
	if _, _, err := LocalSID("not a name", 1); err == nil {
		t.Error("LocalSID of a bad pairing name: no error")
	}
}

// RemoveMade removes a runner only by the SID it was made with: under
// another SID the account is left as it was, untouched; by its own it is
// removed; one already gone is removed.
func TestRemoveMade(t *testing.T) {
	requireElevated(t)
	n := testPairing(t)
	acct, pw, err := Create(n, 1)
	wipe(pw)
	if err != nil {
		t.Fatal(err)
	}
	name, _ := Name(n, 1)
	sid, err := acct.SID.Copy()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = removeByName(name, nil) })
	before, _, err := localUser(name)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := windows.StringToSid("S-1-5-21-1-2-3-4242")
	for _, s := range []*windows.SID{other, nil} {
		if err := RemoveMade(n, 1, s); !errors.Is(err, ErrNotMade) {
			t.Errorf("by %v: %v", s, err)
		}
	}
	after, found, err := localUser(name)
	if err != nil || !found || after.flags != before.flags {
		t.Errorf("left as it was: found %v, flags %#x then %#x, %v", found, before.flags, after.flags, err)
	}
	if got, err := rights(sid); err != nil || len(got) == 0 {
		t.Errorf("its rights, left: %v, %v", got, err)
	}
	if err := RemoveMade(n, 1, sid); err != nil {
		t.Fatal(err)
	}
	if _, found, err := localUser(name); err != nil || found {
		t.Errorf("removed: found %v, %v", found, err)
	}
	// Its rights stay, for the caller to take off by its SID once it is
	// known to name no account.
	if got, err := rights(sid); err != nil || len(got) == 0 {
		t.Errorf("its rights, after the removal: %v, %v", got, err)
	}
	if err := RemoveAllRights(sid); err != nil {
		t.Fatal(err)
	}
	if got, err := rights(sid); err != nil || len(got) > 0 {
		t.Errorf("its rights, taken off: %v, %v", got, err)
	}
	if err := RemoveMade(n, 1, sid); err != nil {
		t.Errorf("already gone: %v", err)
	}
}

// stillMade accepts a name with the SID it was made with, and names a
// missing account and one whose SID changed.
func TestStillMade(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	name, dom, _, err := u.User.Sid.LookupAccount("")
	host, _ := os.Hostname()
	if err != nil || !strings.EqualFold(dom, host) {
		t.Skipf("this user is not a local account (%q, %v)", dom, err)
	}
	if err := stillMade(name, u.User.Sid); err != nil {
		t.Errorf("this user: %v", err)
	}
	other, _ := windows.StringToSid("S-1-5-21-1-2-3-1001")
	if err := stillMade(name, other); err == nil || !strings.Contains(err.Error(), "its SID changed") {
		t.Errorf("another SID: %v", err)
	}
	if err := stillMade("vtdr-no-such-account", other); err == nil || !strings.Contains(err.Error(), "is no longer there") {
		t.Errorf("missing: %v", err)
	}
}
