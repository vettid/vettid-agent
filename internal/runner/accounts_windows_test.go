//go:build windows

package runner

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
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

func TestNewPassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		pw, err := newPassword()
		if err != nil {
			t.Fatal(err)
		}
		if len(pw) != passwordLength {
			t.Fatalf("length %d", len(pw))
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
		}
		if seen[string(pw)] {
			t.Fatal("the same password twice")
		}
		seen[string(pw)] = true
	}
}

func TestReportProblems(t *testing.T) {
	ok := Report{Exists: true, PasswordNeverExpires: true, Hidden: true, Rights: append([]string(nil), Rights...)}
	if p := ok.Problems(); len(p) != 0 {
		t.Fatalf("a runner as specified: %v", p)
	}
	for _, c := range []struct {
		what string
		r    Report
	}{
		{"missing", Report{}},
		{"expires", Report{Exists: true, Hidden: true, Rights: Rights}},
		{"shown", Report{Exists: true, PasswordNeverExpires: true, Rights: Rights}},
		{"admin", Report{Exists: true, PasswordNeverExpires: true, Hidden: true, Administrator: true, Rights: Rights}},
		{"no batch", Report{Exists: true, PasswordNeverExpires: true, Hidden: true, Rights: Rights[1:]}},
		{"an extra right", Report{Exists: true, PasswordNeverExpires: true, Hidden: true, Rights: append(append([]string(nil), Rights...), "SeServiceLogonRight")}},
	} {
		if len(c.r.Problems()) == 0 {
			t.Errorf("%s: no problem found", c.what)
		}
	}
}
