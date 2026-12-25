//go:build windows

package share

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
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
	mkdirs(t, dir)
	file := filepath.Join(dir, "there.txt")
	writeFile(t, file)
	// Entries the folder had before the share (copies of its folder's,
	// where that is not marked auto-inherited): not the share's.
	type key struct {
		typ, flags byte
		mask       uint32
		sid        string
	}
	had := map[key]bool{}
	for _, e := range entriesOf(t, dir) {
		had[key{e.typ, e.flags, e.mask, e.sid.String()}] = true
	}
	f := hold(t, dir)
	if _, err := f.Apply(a, false); err != nil {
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
	for _, e := range entriesOf(t, dir) {
		if e.inherited() || had[key{e.typ, e.flags, e.mask, e.sid.String()}] {
			continue // inherited from above, or there before: not the share's
		}
		if !a.runner(e.sid) && e.sid.String() != ownerRightsSID && !e.sid.Equals(a.Member) {
			t.Errorf("an explicit entry for another account: %s (in %s)", e.sid, sddl(t, dir))
		}
	}
}

// With --write a runner makes files and a folder, which it owns and the
// member controls fully, and gives some lists of its own: protected and
// granting only itself, protected and granting Everyone full control, a
// NULL list, and a conditional allow entry for itself. Switched to
// read-only, each is the member's, its list is only what it inherits (not
// protected, nothing explicit, never NULL), and a runner can change
// neither it nor its list.
func TestRealWriteThenReadOnly(t *testing.T) {
	requireRunners(t)
	a, toks := runners(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	if _, err := f.Apply(a, true); err != nil {
		t.Fatal(err)
	}
	r := a.Runners[0].String()
	lists := map[string]string{
		"made.txt":     "",
		"private":      "D:P(A;OICI;FA;;;" + r + ")",
		"everyone.txt": "D:P(A;;FA;;;WD)",
		"null.txt":     "D:NO_ACCESS_CONTROL",
		"cond.txt":     "D:P(XA;;FA;;;" + r + ";(Member_of {SID(WD)}))",
	}
	err := as(t, toks[0], func() error {
		for name, list := range lists {
			p := filepath.Join(dir, name)
			var err error
			if name == "private" {
				q, _ := windows.UTF16PtrFromString(p)
				err = windows.CreateDirectory(q, nil)
			} else {
				err = makeFile(p)
			}
			if err != nil {
				return err
			}
			if list == "" {
				continue
			}
			sd, err := windows.SecurityDescriptorFromString(list)
			if err != nil {
				return err
			}
			acl, _, _ := sd.DACL()
			if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("as runner 1, with write: %v", err)
	}
	made := filepath.Join(dir, "made.txt")
	if o := owner(t, made); !o.Equals(a.Runners[0]) {
		t.Errorf("made.txt's owner %s, want runner 1", o)
	}
	full := false
	for _, e := range entriesOf(t, made) {
		if e.inherited() && e.typ == 0 && e.mask == 0x1F01FF && e.sid.Equals(a.Member) {
			full = true
		}
	}
	if !full {
		t.Errorf("made.txt doesn't give the member full control: %s", sddl(t, made))
	}
	res, err := f.Apply(a, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Owners != len(lists) {
		t.Errorf("Apply: %+v, want %d owners", res, len(lists))
	}
	for name := range lists {
		p := filepath.Join(dir, name)
		if o := owner(t, p); !o.Equals(a.Member) {
			t.Errorf("%s's owner %s, want the member", name, o)
		}
		sd := rawSD(t, p)
		acl, _, err := sd.DACL()
		if prot, _ := protected(sd); err != nil || acl == nil || prot {
			t.Errorf("%s's list is NULL or protected: %s", name, sddl(t, p))
		} else {
			es, err := aces(acl)
			if err != nil || len(es) == 0 {
				t.Errorf("%s's list: %v %s", name, err, sddl(t, p))
			}
			for _, e := range es {
				if !e.inherited() {
					t.Errorf("%s has an explicit entry for %s: %s", name, e.sid, sddl(t, p))
				}
			}
		}
		if name == "private" {
			if err := openAs(t, toks[0], filepath.Join(p, "new.txt"), windows.GENERIC_WRITE, windows.CREATE_NEW); !denied(err) {
				t.Errorf("runner 1 making a file in its protected folder: %v, want access denied", err)
			}
			continue
		}
		if err := openAs(t, toks[0], p, windows.FILE_WRITE_DATA, windows.OPEN_EXISTING); !denied(err) {
			t.Errorf("runner 1 writing %s: %v, want access denied", name, err)
		}
		if err := openAs(t, toks[0], p, windows.WRITE_DAC, windows.OPEN_EXISTING); !denied(err) {
			t.Errorf("runner 1 changing %s's list: %v, want access denied", name, err)
		}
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
	mkdirs(t, dir)
	addEntries(t, above, windows.EXPLICIT_ACCESS{AccessPermissions: WriteMask, AccessMode: windows.GRANT_ACCESS,
		Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee:     windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(mustSID(t, "S-1-5-11"))}})
	if err := openAs(t, toks[0], filepath.Join(dir, "before.txt"), windows.GENERIC_WRITE, windows.CREATE_NEW); err != nil {
		t.Fatalf("without a share, Authenticated Users' write should reach the runner: %v", err)
	}
	f := hold(t, dir)
	if _, err := f.Apply(a, false); err != nil {
		t.Fatal(err)
	}
	if got, err := f.OtherWrite(a); err != nil || len(got) == 0 {
		t.Errorf("OtherWrite: %v %v, want Authenticated Users named", got, err)
	}
	if err := openAs(t, toks[0], filepath.Join(dir, "after.txt"), windows.GENERIC_WRITE, windows.CREATE_NEW); !denied(err) {
		t.Errorf("with a read-only share: %v, want access denied", err)
	}
}

// A file a runner owns that has a second name (a hard link) stops the
// walk in every mode, and is not changed; nothing behind a junction
// inside the folder changes.
func TestRealWalkLinks(t *testing.T) {
	requireRunners(t)
	a, toks := runners(t)
	base := realTemp(t)
	dir := filepath.Join(base, "shared")
	target := filepath.Join(base, "target")
	for _, d := range []string{dir, target} {
		mkdirs(t, d)
	}
	// The runner may write in the target, outside the share.
	addEntries(t, target, windows.EXPLICIT_ACCESS{AccessPermissions: WriteMask, AccessMode: windows.GRANT_ACCESS,
		Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee:     windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(a.Runners[0])}})
	outside := filepath.Join(target, "outside.txt")
	if err := as(t, toks[0], func() error { return makeFile(outside) }); err != nil {
		t.Fatal(err)
	}
	junction(t, filepath.Join(dir, "j"), target)
	was := sddl(t, outside)
	f := hold(t, dir)
	if _, err := f.Apply(a, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Apply(a, false); err != nil {
		t.Fatalf("read-only with a junction inside: %v", err)
	}
	if o := owner(t, outside); !o.Equals(a.Runners[0]) {
		t.Errorf("a file behind the junction changed owner to %s", o)
	}
	if s := sddl(t, outside); s != was {
		t.Errorf("a file behind the junction changed its list: %s", s)
	}
	if _, err := f.Apply(a, true); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(dir, "inside.txt")
	err := as(t, toks[0], func() error {
		if err := makeFile(inside); err != nil {
			return err
		}
		return os.Link(inside, filepath.Join(dir, "second-name.txt"))
	})
	if err != nil {
		t.Fatal(err)
	}
	before := sddl(t, inside)
	var le *LinkedOwnedError
	for name, do := range map[string]func() (WalkResult, error){
		"write":     func() (WalkResult, error) { return f.Apply(a, true) },
		"read-only": func() (WalkResult, error) { return f.Apply(a, false) },
		"remove":    func() (WalkResult, error) { return f.Remove(a) },
	} {
		if _, err := do(); !errors.As(err, &le) {
			t.Errorf("%s with a runner-owned hard link: %v", name, err)
		}
		if o := owner(t, inside); !o.Equals(a.Runners[0]) {
			t.Errorf("%s: the linked file's owner changed to %s", name, o)
		}
		if s := sddl(t, inside); s != before {
			t.Errorf("%s: the linked file's list changed: %s", name, s)
		}
	}
}

// A held folder made a directory symlink in place (only an administrator
// can set one): nothing outside is reached either.
func TestRealHeldFolderMadeASymlink(t *testing.T) {
	requireRunners(t)
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	var luid windows.LUID
	p, _ := windows.UTF16PtrFromString("SeCreateSymbolicLinkPrivilege")
	if err := windows.LookupPrivilegeValue(nil, p, &luid); err != nil {
		t.Fatal(err)
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		t.Fatalf("enabling the symbolic link privilege: %v", err)
	}
	heldFolderMadeALink(t, true)
}

// setProtected gives path the protected list s, as this process.
func setProtected(t *testing.T, path, s string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(s)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

// Read-only, with real runners: a file inside whose own entry gives
// Authenticated Users modify, a protected file and a protected folder
// that give everyone write are denied to the runners; --write lets them
// write the file that inherits; a removal leaves each list as it was.
func TestRealOwnEntriesDenied(t *testing.T) {
	requireRunners(t)
	a, toks := runners(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	defer f.Close()
	sd, err := readSD(f.h)
	if err != nil {
		t.Fatal(err)
	}
	topACL, _, _ := sd.DACL()
	if err := writeList(f.h, topACL, false, true); err != nil {
		t.Fatal(err)
	}
	own, prot, protDir := filepath.Join(dir, "own.txt"), filepath.Join(dir, "prot.txt"), filepath.Join(dir, "protdir")
	writeFile(t, own)
	writeFile(t, prot)
	mkdirs(t, protDir)
	addEntries(t, own, windows.EXPLICIT_ACCESS{AccessPermissions: 0x1301bf, AccessMode: windows.GRANT_ACCESS, Inheritance: windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(mustSID(t, "S-1-5-11"))}})
	setProtected(t, prot, "D:P(A;;FA;;;WD)")
	setProtected(t, protDir, "D:P(A;OICI;FA;;;WD)")
	inDir := filepath.Join(protDir, "in.txt")
	writeFile(t, inDir)
	before := map[string]string{}
	for _, p := range []string{own, prot, protDir, inDir} {
		before[p] = aclOf(t, p)
	}
	if _, err := f.Apply(a, false); err != nil {
		t.Fatalf("read-only: %v", err)
	}
	for _, p := range []string{own, prot, inDir} {
		for i, tok := range toks {
			if err := openAs(t, tok, p, windows.FILE_WRITE_DATA, windows.OPEN_EXISTING); !denied(err) {
				t.Errorf("read-only: runner %d writing %s: %v, want access denied (%s)", i+1, filepath.Base(p), err, sddl(t, p))
			}
		}
	}
	if err := openAs(t, toks[0], filepath.Join(protDir, "new.txt"), windows.GENERIC_WRITE, windows.CREATE_NEW); !denied(err) {
		t.Errorf("read-only: runner 1 making a file in the protected folder: %v, want access denied", err)
	}
	if _, err := f.Apply(a, true); err != nil {
		t.Fatalf("--write: %v", err)
	}
	if err := openAs(t, toks[0], own, windows.FILE_WRITE_DATA, windows.OPEN_EXISTING); err != nil {
		t.Errorf("--write: runner 1 writing own.txt: %v (%s)", err, sddl(t, own))
	}
	if _, err := f.Remove(a); err != nil {
		t.Fatalf("remove: %v", err)
	}
	for p, s := range before {
		if got := aclOf(t, p); got != s {
			t.Errorf("remove: %s's list is not as it was before the share: %s", filepath.Base(p), sddl(t, p))
		}
	}
}

// The owner and the list are written in one call: a write that fails on
// a runner-owned file with a protected "Everyone: Full" list leaves it as
// it was, and the next command, read-only or a removal, gives it to the
// member with only what it inherits.
func TestRealOwnerAndListTogether(t *testing.T) {
	requireRunners(t)
	for _, then := range []string{"read-only", "remove"} {
		a, toks := runners(t)
		dir := filepath.Join(realTemp(t), "shared")
		mkdirs(t, dir)
		f := hold(t, dir)
		if _, err := f.Apply(a, true); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "r.txt")
		if err := as(t, toks[0], func() error {
			if err := makeFile(p); err != nil {
				return err
			}
			sd, _ := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
			acl, _, _ := sd.DACL()
			return windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
		}); err != nil {
			t.Fatalf("as runner 1: %v", err)
		}
		was := sddl(t, p)
		saved := entryWrite
		entryWrite = func(h windows.Handle, owner *windows.SID, acl *windows.ACL, prot, ai bool) error {
			if owner != nil {
				return windows.ERROR_ACCESS_DENIED // cut off at the owner's item
			}
			return saved(h, owner, acl, prot, ai)
		}
		_, err := f.Apply(a, false)
		entryWrite = saved
		if err == nil {
			t.Fatalf("%s: the cut-off command succeeded", then)
		}
		if got := sddl(t, p); got != was {
			t.Errorf("%s: a write that failed changed r.txt: %s", then, got)
		}
		if then == "read-only" {
			_, err = f.Apply(a, false)
		} else {
			_, err = f.Remove(a)
		}
		if err != nil {
			t.Fatalf("%s: %v", then, err)
		}
		if o := owner(t, p); !o.Equals(a.Member) {
			t.Errorf("%s: r.txt's owner %s, want the member", then, o)
		}
		sd := rawSD(t, p)
		if prot, _ := protected(sd); prot {
			t.Errorf("%s: r.txt still protected: %s", then, sddl(t, p))
		}
		for _, e := range entriesOf(t, p) {
			if !e.inherited() {
				t.Errorf("%s: r.txt keeps an entry of its own for %s: %s", then, e.sid, sddl(t, p))
			}
		}
		f.Close()
	}
}

// A folder a real runner made (under --write, at a path then shared) is
// refused in every mode, its list unchanged.
func TestRealRunnerOwnedFolderRefused(t *testing.T) {
	requireRunners(t)
	a, toks := runners(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	if _, err := f.Apply(a, true); err != nil {
		t.Fatal(err)
	}
	x := filepath.Join(dir, "x")
	if err := as(t, toks[0], func() error {
		q, _ := windows.UTF16PtrFromString(x)
		return windows.CreateDirectory(q, nil)
	}); err != nil {
		t.Fatalf("runner 1 making x: %v", err)
	}
	f.Close()
	g := hold(t, x)
	defer g.Close()
	was := aclOf(t, x)
	for name, do := range map[string]func() (WalkResult, error){
		"write":     func() (WalkResult, error) { return g.Apply(a, true) },
		"read-only": func() (WalkResult, error) { return g.Apply(a, false) },
		"remove":    func() (WalkResult, error) { return g.Remove(a) },
	} {
		var ro *RunnerOwnedError
		if _, err := do(); !errors.As(err, &ro) {
			t.Errorf("%s: %v, want RunnerOwnedError", name, err)
		}
		if got := aclOf(t, x); got != was {
			t.Errorf("%s: the list changed: %s", name, sddl(t, x))
		}
	}
}

// Why the service holds runs for a share and refuses one while a run is
// live: a handle with WRITE_DAC that a run opened under --write keeps that
// access across the switch to read-only, and a list set through it lets
// both runners write again. A share can't take that back, so no run may
// live through it.
func TestRealHandleKeptAcrossReadOnly(t *testing.T) {
	requireRunners(t)
	a, toks := runners(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	f := hold(t, dir)
	defer f.Close()
	if _, err := f.Apply(a, true); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "kept.txt")
	var h windows.Handle
	err := as(t, toks[0], func() error {
		if err := makeFile(p); err != nil {
			return err
		}
		q, _ := windows.UTF16PtrFromString(p)
		var err error
		h, err = windows.CreateFile(q, windows.WRITE_DAC|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
		return err
	})
	if err != nil {
		t.Fatalf("runner 1's handle: %v", err)
	}
	defer windows.CloseHandle(h)
	if _, err := f.Apply(a, false); err != nil {
		t.Fatalf("read-only: %v", err)
	}
	if err := openAs(t, toks[1], p, windows.FILE_WRITE_DATA, windows.OPEN_EXISTING); !denied(err) {
		t.Fatalf("read-only, before the kept handle is used: runner 2 writing: %v, want access denied", err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, _ := sd.DACL()
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatalf("the kept handle no longer sets a list (the hazard is gone; the hold may be revisited): %v", err)
	}
	for i, tok := range toks {
		if err := openAs(t, tok, p, windows.FILE_WRITE_DATA, windows.OPEN_EXISTING); err != nil {
			t.Errorf("runner %d writing after the list set through the kept handle: %v, want it to succeed (the hazard)", i+1, err)
		}
	}
}

// setPrivileged gives path the owner and protected list of the SDDL s,
// with the backup and restore privileges on, whatever its list allows
// this process.
func setPrivileged(t *testing.T, path, s string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(s)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _ := sd.Owner()
	acl, _, _ := sd.DACL()
	err = withPrivileges(func(windows.Token) error {
		h, err := ntOpen(0, `\??\`+path, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER|windows.SYNCHRONIZE, 0)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(h)
		return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, acl, nil)
	})
	if err != nil {
		t.Fatalf("setting %s on %s: %v", s, path, err)
	}
}

// A folder whose list gives Administrators, SYSTEM and this process's
// user only read, owned by another account (LOCAL SERVICE: an owner may
// always change the list), can't be opened for WRITE_DAC as it is, and is
// held and shared: Hold opens it with the backup and restore privileges
// on, as the walk opens what is inside.
func TestRealHoldWithoutWriteDAC(t *testing.T) {
	requireRunners(t)
	a := testAccounts(t)
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, dir)
	me := a.Member.String()
	setPrivileged(t, dir, "O:LSD:P(A;OICI;FA;;;LS)(A;OICI;FR;;;SY)(A;OICI;FR;;;BA)(A;OICI;FR;;;"+me+")")
	// This goroutine's thread now runs with every privilege off (a
	// process may have them on already, as CI's does), so an open made on
	// it, as Hold's was before it turned them on itself, is refused.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		t.Fatal(err)
	}
	defer windows.RevertToSelf()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, true, &tok); err != nil {
		t.Fatal(err)
	}
	err := windows.AdjustTokenPrivileges(tok, true, nil, 0, nil, nil)
	tok.Close()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := windows.UTF16PtrFromString(dir)
	if h, err := windows.CreateFile(u, windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0); err == nil {
		windows.CloseHandle(h)
		t.Fatal("the folder opened for WRITE_DAC with every privilege off: the test shows nothing")
	} else if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("a plain open: %v", err)
	}
	// Given back before the temporary folder is removed.
	t.Cleanup(func() { setPrivileged(t, dir, "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;"+me+")") })
	f, err := Hold(dir, nil)
	if err != nil {
		t.Fatalf("Hold: %v", err)
	}
	defer f.Close()
	if _, err := f.Apply(a, false); err != nil {
		t.Errorf("Apply: %v", err)
	}
	if s := sddl(t, dir); !strings.Contains(s, testRunner1) {
		t.Errorf("the runners' entries were not written: %s", s)
	}
}
