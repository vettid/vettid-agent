//go:build windows

package share

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runner"
)

// otherUserEnv, set to 1 by the Windows CI job's step for these tests,
// lets them make real runner accounts. They never run on a developer's
// computer by accident.
const otherUserEnv = "VETTID_AGENT_TEST_OTHER_USER"

func requireRunners(t *testing.T) {
	t.Helper()
	if os.Getenv(otherUserEnv) != "1" {
		t.Skipf("set %s=1 to make runner accounts (CI only)", otherUserEnv)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("%s=1 needs an elevated (administrator) process", otherUserEnv)
	}
}

var (
	procLogonUserW  = windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")
	procImpersonate = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateLoggedOnUser")
)

// runners makes a test pairing's two runner accounts, removed afterwards,
// and signs each in by batch, as a run's logon is: the share's accounts
// (the member is this process's user) and the runners' tokens.
func runners(t *testing.T) (Accounts, [2]windows.Token) {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	n := "test-" + hex.EncodeToString(b)
	var sids []string
	var toks [2]windows.Token
	for slot := 1; slot <= 2; slot++ {
		acct, pw, err := runner.Create(n, slot)
		if err != nil {
			t.Fatalf("making slot %d's runner: %v", slot, err)
		}
		t.Cleanup(func() {
			if err := runner.Remove(n, slot); err != nil {
				t.Errorf("removing slot %d's runner: %v", slot, err)
			}
		})
		tok, err := logonBatch(acct.Name, pw)
		clear(pw)
		if err != nil {
			t.Fatalf("signing slot %d's runner in: %v", slot, err)
		}
		t.Cleanup(func() { tok.Close() })
		toks[slot-1] = tok
		sids = append(sids, acct.SID.String())
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	a, err := ParseAccounts(sids, u.User.Sid.String())
	if err != nil {
		t.Fatal(err)
	}
	return a, toks
}

func logonBatch(name string, pw []byte) (windows.Token, error) {
	n, _ := windows.UTF16PtrFromString(name)
	dot, _ := windows.UTF16PtrFromString(".")
	p, _ := windows.UTF16FromString(string(pw))
	defer clear(p)
	var tok windows.Token
	if r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(&p[0])),
		4 /* LOGON32_LOGON_BATCH */, 0, uintptr(unsafe.Pointer(&tok))); r == 0 {
		return 0, e
	}
	return tok, nil
}

// as runs fn on one thread impersonating tok.
func as(t *testing.T, tok windows.Token, fn func() error) error {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, e := procImpersonate.Call(uintptr(tok)); r == 0 {
		t.Fatalf("impersonating: %v", e)
	}
	defer func() {
		if err := windows.RevertToSelf(); err != nil {
			panic(err) // the thread must not go back to the pool as the runner
		}
	}()
	return fn()
}

// openAs opens path with rights, as tok.
func openAs(t *testing.T, tok windows.Token, path string, rights uint32, disposition uint32) error {
	t.Helper()
	return as(t, tok, func() error {
		p, _ := windows.UTF16PtrFromString(path)
		h, err := windows.CreateFile(p, rights, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, disposition, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err == nil {
			windows.CloseHandle(h)
		}
		return err
	})
}

func denied(err error) bool { return errors.Is(err, windows.ERROR_ACCESS_DENIED) }

func owner(t *testing.T, path string) *windows.SID {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	o, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// A read-only share lets a runner read what is there and write nothing:
// no new file, no change to a file. The share's entries are for the two
// runners only (and OWNER RIGHTS and the member's); no other account,
// the service's included, gets one.
func TestRealReadOnlyShare(t *testing.T) {
	requireRunners(t)
	a, toks := runners(t)
	dir := filepath.Join(realTemp(t), "shared")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "there.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := hold(t, dir)
	if err := f.Apply(a, false); err != nil {
		t.Fatal(err)
	}
	for i, tok := range toks {
		if err := openAs(t, tok, file, windows.GENERIC_READ, windows.OPEN_EXISTING); err != nil {
			t.Errorf("runner %d reading: %v", i+1, err)
		}
		if err := openAs(t, tok, file, windows.FILE_WRITE_DATA, windows.OPEN_EXISTING); !denied(err) {
			t.Errorf("runner %d writing a file: %v, want access denied", i+1, err)
		}
		if err := openAs(t, tok, file, windows.FILE_APPEND_DATA, windows.OPEN_EXISTING); !denied(err) {
			t.Errorf("runner %d appending: %v, want access denied", i+1, err)
		}
		if err := openAs(t, tok, filepath.Join(dir, "new.txt"), windows.GENERIC_WRITE, windows.CREATE_NEW); !denied(err) {
			t.Errorf("runner %d making a file: %v, want access denied", i+1, err)
		}
		if err := openAs(t, tok, file, windows.DELETE, windows.OPEN_EXISTING); !denied(err) {
			t.Errorf("runner %d deleting: %v, want access denied", i+1, err)
		}
	}
	s := sddl(t, dir)
	for _, part := range strings.Split(strings.TrimPrefix(s, "D:"), ")(") {
		if strings.Contains(part, "ID") {
			continue // inherited from above, not the share's
		}
		if !strings.Contains(part, a.Runners[0].String()) && !strings.Contains(part, a.Runners[1].String()) &&
			!strings.Contains(part, ";OW") && !strings.Contains(part, a.Member.String()) {
			t.Errorf("an explicit entry for another account: %s (in %s)", part, s)
		}
	}
}

// With --write a runner makes a file, which it owns and the member
// controls fully. Switched to read-only, the file is the member's, and a
// runner can neither change it nor its list; a folder whose list a run
// protected loses its entries for the runners too.
func TestRealWriteThenReadOnly(t *testing.T) {
	requireRunners(t)
	a, toks := runners(t)
	dir := filepath.Join(realTemp(t), "shared")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f := hold(t, dir)
	if err := f.Apply(a, true); err != nil {
		t.Fatal(err)
	}
	made := filepath.Join(dir, "made.txt")
	private := filepath.Join(dir, "private")
	err := as(t, toks[0], func() error {
		if err := os.WriteFile(made, []byte("x"), 0o600); err != nil {
			return err
		}
		if err := os.Mkdir(private, 0o700); err != nil {
			return err
		}
		// A list of its own, protected, granting only itself.
		sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + a.Runners[0].String() + ")")
		if err != nil {
			return err
		}
		acl, _, _ := sd.DACL()
		return windows.SetNamedSecurityInfo(private, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
	})
	if err != nil {
		t.Fatalf("as runner 1, with write: %v", err)
	}
	if o := owner(t, made); !o.Equals(a.Runners[0]) {
		t.Errorf("made.txt's owner %s, want runner 1", o)
	}
	if s := sddl(t, made); !strings.Contains(s, "(A;ID;FA;;;"+a.Member.String()+")") {
		t.Errorf("made.txt doesn't give the member full control: %s", s)
	}
	if err := f.Apply(a, false); err != nil {
		t.Fatal(err)
	}
	res, err := f.GiveBack(a)
	if err != nil {
		t.Fatal(err)
	}
	if res.Owners != 2 || res.Lists != 1 {
		t.Errorf("GiveBack: %+v, want 2 owners and 1 list", res)
	}
	for _, p := range []string{made, private} {
		if o := owner(t, p); !o.Equals(a.Member) {
			t.Errorf("%s's owner %s, want the member", p, o)
		}
	}
	if err := openAs(t, toks[0], made, windows.FILE_WRITE_DATA, windows.OPEN_EXISTING); !denied(err) {
		t.Errorf("runner 1 writing made.txt: %v, want access denied", err)
	}
	if err := openAs(t, toks[0], made, windows.WRITE_DAC, windows.OPEN_EXISTING); !denied(err) {
		t.Errorf("runner 1 changing made.txt's list: %v, want access denied", err)
	}
	if err := openAs(t, toks[0], filepath.Join(private, "new.txt"), windows.GENERIC_WRITE, windows.CREATE_NEW); !denied(err) {
		t.Errorf("runner 1 making a file in its protected folder: %v, want access denied", err)
	}
}

// Write inherited from above (Authenticated Users: Modify, as under C:\)
// reaches a runner without a share's deny entries; a read-only share's
// deny entries stop it.
func TestRealInheritedWriteDenied(t *testing.T) {
	requireRunners(t)
	a, toks := runners(t)
	above := filepath.Join(realTemp(t), "above")
	dir := filepath.Join(above, "shared")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	addEntries(t, above, windows.EXPLICIT_ACCESS{AccessPermissions: WriteMask, AccessMode: windows.GRANT_ACCESS,
		Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee:     windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(mustSID(t, "S-1-5-11"))}})
	if err := openAs(t, toks[0], filepath.Join(dir, "before.txt"), windows.GENERIC_WRITE, windows.CREATE_NEW); err != nil {
		t.Fatalf("without a share, Authenticated Users' write should reach the runner: %v", err)
	}
	f := hold(t, dir)
	if err := f.Apply(a, false); err != nil {
		t.Fatal(err)
	}
	if got, err := f.OtherWrite(a); err != nil || len(got) == 0 {
		t.Errorf("OtherWrite: %v %v, want Authenticated Users named", got, err)
	}
	if err := openAs(t, toks[0], filepath.Join(dir, "after.txt"), windows.GENERIC_WRITE, windows.CREATE_NEW); !denied(err) {
		t.Errorf("with a read-only share: %v, want access denied", err)
	}
}

// GiveBack stops at a file a runner owns that has a second name (a hard
// link), and changes nothing behind a junction inside the folder.
func TestRealGiveBackLinks(t *testing.T) {
	requireRunners(t)
	a, toks := runners(t)
	base := realTemp(t)
	dir := filepath.Join(base, "shared")
	target := filepath.Join(base, "target")
	for _, d := range []string{dir, target} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The runner may write in the target, outside the share.
	addEntries(t, target, windows.EXPLICIT_ACCESS{AccessPermissions: WriteMask, AccessMode: windows.GRANT_ACCESS,
		Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee:     windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(a.Runners[0])}})
	outside := filepath.Join(target, "outside.txt")
	if err := as(t, toks[0], func() error { return os.WriteFile(outside, []byte("x"), 0o600) }); err != nil {
		t.Fatal(err)
	}
	junction(t, filepath.Join(dir, "j"), target)
	f := hold(t, dir)
	if err := f.Apply(a, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.GiveBack(a); err != nil {
		t.Fatalf("GiveBack with a junction inside: %v", err)
	}
	if o := owner(t, outside); !o.Equals(a.Runners[0]) {
		t.Errorf("a file behind the junction changed owner to %s", o)
	}
	inside := filepath.Join(dir, "inside.txt")
	err := as(t, toks[0], func() error {
		if err := os.WriteFile(inside, []byte("x"), 0o600); err != nil {
			return err
		}
		return os.Link(inside, filepath.Join(dir, "second-name.txt"))
	})
	if err != nil {
		t.Fatal(err)
	}
	var le *LinkedOwnedError
	if _, err := f.GiveBack(a); !errors.As(err, &le) {
		t.Errorf("GiveBack with a runner-owned hard link: %v", err)
	}
}
