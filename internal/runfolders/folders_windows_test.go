package runfolders

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// Run is the run folders' side of runstart's start.
var _ runstart.Folders = (*Run)(nil)

const otherUserEnv = "VETTID_AGENT_TEST_OTHER_USER"

// selfSID is this process's user SID, which stands for the service in
// the tests that do not run in a service.
func selfSID(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

func openSlot(t *testing.T) (*Slot, string) {
	t.Helper()
	logBackup(t)
	svc := selfSID(t)
	dir := filepath.Join(t.TempDir(), "slot1")
	s, err := OpenSlot(dir, svc)
	if err != nil {
		t.Fatalf("OpenSlot: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s, svc
}

// pathList reads the list of the object at path, never following a link.
func pathList(t *testing.T, path string) string {
	t.Helper()
	h := openPath(t, path, windows.READ_CONTROL)
	defer windows.CloseHandle(h)
	got, err := readList(h)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func openPath(t *testing.T, path string, rights uint32) windows.Handle {
	t.Helper()
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, rights, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	return h
}

func wantList(t *testing.T, path, sddl string) {
	t.Helper()
	want, err := launcher.NormalList(sddl)
	if err != nil {
		t.Fatal(err)
	}
	if got := pathList(t, path); got != want {
		t.Errorf("%s:\n got %s\nwant %s", path, got, want)
	}
}

func wantGone(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s: %v, want it gone", path, err)
	}
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

func TestOpenSlot(t *testing.T) {
	s, svc := openSlot(t)
	wantList(t, s.Path(), BaseList(svc))
	s.Close()
	// Opened again: the same folder, checked.
	s2, err := OpenSlot(s.Path(), svc)
	if err != nil {
		t.Fatalf("OpenSlot again: %v", err)
	}
	s2.Close()
	t.Run("another list", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "slot")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if s, err := OpenSlot(dir, svc); err == nil {
			s.Close()
			t.Fatal("a folder with an inherited list was opened as a slot")
		}
	})
	t.Run("a link", func(t *testing.T) {
		base := t.TempDir()
		target := filepath.Join(base, "target")
		if s, err := OpenSlot(target, svc); err != nil {
			t.Fatal(err)
		} else {
			s.Close()
		}
		link := filepath.Join(base, "link")
		junction(t, link, target)
		if s, err := OpenSlot(link, svc); err == nil {
			s.Close()
			t.Fatal("a junction was opened as a slot")
		}
	})
	t.Run("not a SID", func(t *testing.T) {
		if _, err := OpenSlot(filepath.Join(t.TempDir(), "x"), "nobody"); err == nil {
			t.Fatal("a bad service SID was taken")
		}
	})
}

func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
}

func TestPrepareAndGrants(t *testing.T) {
	s, svc := openSlot(t)
	r, err := s.Prepare(true)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	for _, name := range made {
		wantList(t, r.Path(name), BaseList(svc))
	}
	wantGone(t, r.Path(Key))
	if kp := r.KeyPath(); filepath.Dir(kp) != r.Path(Key) || len(filepath.Base(kp)) != 32 {
		t.Errorf("KeyPath %s", kp)
	}
	if _, err := s.Prepare(false); err == nil {
		t.Fatal("a second Prepare over the first run's folders succeeded")
	}

	// Inputs already in work\in before the grant: a file and a subfolder
	// with a file; they inherit the base list.
	if err := os.WriteFile(filepath.Join(r.Path(In), "a.txt"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(r.Path(In), "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.Path(In), "sub", "b.txt"), []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretPath, err := r.WriteSecret("token.txt", []byte("not a real secret"))
	if err != nil {
		t.Fatalf("WriteSecret: %v", err)
	}
	if _, err := r.WriteSecret("other.txt", []byte("x")); err == nil {
		t.Error("a second secret file was written")
	}
	baseFile, _ := inherited(BaseList(svc), false)
	wantList(t, secretPath, baseFile)

	if err := r.GrantRun(testLogon); err != nil {
		t.Fatalf("GrantRun: %v", err)
	}
	for _, name := range runFolders {
		wantList(t, r.Path(name), RunList(svc, testLogon))
	}
	in := InList(svc, testLogon)
	inFile, _ := inherited(in, false)
	inDir, _ := inherited(in, true)
	wantList(t, r.Path(In), in)
	wantList(t, filepath.Join(r.Path(In), "a.txt"), inFile)
	wantList(t, filepath.Join(r.Path(In), "sub"), inDir)
	wantList(t, filepath.Join(r.Path(In), "sub", "b.txt"), inFile)
	wantList(t, r.Path(Secret), BaseList(svc))
	wantList(t, secretPath, baseFile)
	wantList(t, r.Path(Key), KeyList(svc, testLogon))

	if err := r.RemoveKeyEntry(testLogon); err != nil {
		t.Fatalf("RemoveKeyEntry: %v", err)
	}
	wantList(t, r.Path(Key), BaseList(svc))

	if err := r.GrantSecret(testLogon); err != nil {
		t.Fatalf("GrantSecret: %v", err)
	}
	granted := SecretGranted(svc, testLogon)
	grantedFile, _ := inherited(granted, false)
	wantList(t, r.Path(Secret), granted)
	wantList(t, secretPath, grantedFile)

	if err := r.Revoke(testLogon); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	for _, name := range append(append([]string{}, made...), Key) {
		wantList(t, r.Path(name), BaseList(svc))
	}
	wantList(t, filepath.Join(r.Path(In), "a.txt"), baseFile)
	baseDir, _ := inherited(BaseList(svc), true)
	wantList(t, filepath.Join(r.Path(In), "sub"), baseDir)
	wantList(t, filepath.Join(r.Path(In), "sub", "b.txt"), baseFile)
	wantList(t, secretPath, baseFile)

	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if n := entries(t, s.Path()); len(n) != 0 {
		t.Fatalf("left after Clear: %v", n)
	}
	// The slot is used again.
	if _, err := s.Prepare(false); err != nil {
		t.Fatalf("Prepare after Clear: %v", err)
	}
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
}

func TestGrantRefusals(t *testing.T) {
	s, svc := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Clear() })
	if err := r.GrantRun("S-1-5-21-1-2-3-1001"); err == nil {
		t.Error("GrantRun took a SID that is not a logon SID")
	}
	if err := r.RemoveKeyEntry(testLogon); err == nil {
		t.Error("RemoveKeyEntry on a run without key/")
	}
	if err := r.GrantSecret(testLogon); err == nil {
		t.Error("GrantSecret with no secret file written")
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "con", "COM1.txt", "a:b", "x.", "lpt9"} {
		if _, err := r.WriteSecret(bad, []byte("x")); err == nil {
			t.Errorf("WriteSecret took the name %q", bad)
		}
	}
	// A link in work\in is refused, never followed: the target keeps its
	// list.
	outside := t.TempDir()
	before := pathList(t, outside)
	junction(t, filepath.Join(r.Path(In), "j"), outside)
	if err := r.GrantRun(testLogon); err == nil {
		t.Error("GrantRun went over a link in work\\in")
	}
	if got := pathList(t, outside); got != before {
		t.Errorf("the link's target's list changed:\n%s\n%s", before, got)
	}
	if err := r.Revoke(testLogon); err == nil {
		t.Error("Revoke went over a link in work\\in")
	}
	// A run folder that became a link is refused.
	if err := os.Remove(r.Path(Tmp)); err != nil {
		t.Fatal(err)
	}
	junction(t, r.Path(Tmp), outside)
	r2 := &Run{slot: s}
	if err := r2.setFolder(Tmp, BaseList(svc), false); err == nil {
		t.Error("a run folder become a link was set")
	}
	if got := pathList(t, outside); got != before {
		t.Errorf("the link's target's list changed:\n%s\n%s", before, got)
	}
}

// Clear never follows a link: each link is removed as itself and its
// target, outside the slot, is left as it was.
func TestClearDoesNotFollow(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A junction inside work, a junction in place of tmp, a hard link to
	// a file outside, a read-only file, a nested tree.
	junction(t, filepath.Join(r.Path(Work), "j"), outside)
	if err := os.Remove(r.Path(Tmp)); err != nil {
		t.Fatal(err)
	}
	junction(t, r.Path(Tmp), outside)
	if err := os.Link(keep, filepath.Join(r.Path(Home), "hard.txt")); err != nil {
		t.Fatal(err)
	}
	ro := filepath.Join(r.Path(AppData), "ro.txt")
	if err := os.WriteFile(ro, []byte("ro"), 0o400); err != nil {
		t.Fatal(err)
	}
	deep := r.Path(LocalAppData)
	for i := 0; i < 20; i++ {
		deep = filepath.Join(deep, "d")
	}
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	symlinks := symlinksAllowed(t)
	if symlinks {
		if err := os.Symlink(outside, filepath.Join(r.Path(Work), "dirlink")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(keep, filepath.Join(r.Path(Out), "filelink")); err != nil {
			t.Fatal(err)
		}
	}
	// key/ made as a junction to the outside folder.
	junction(t, filepath.Join(s.Path(), Key), outside)

	err = s.Clear()
	if !errors.Is(err, ErrKeyWasLink) {
		t.Fatalf("Clear: %v, want key's link named", err)
	}
	var left Left
	if !errors.As(err, &left) || left.Folder != Key {
		t.Errorf("Clear: %v, want Left{key}", err)
	}
	if n := entries(t, s.Path()); len(n) != 0 {
		t.Fatalf("left after Clear: %v", n)
	}
	if b, err := os.ReadFile(keep); err != nil || string(b) != "keep" {
		t.Fatalf("the file outside: %q, %v", b, err)
	}
	if n := entries(t, outside); len(n) != 1 {
		t.Errorf("outside holds %v, want only keep.txt", n)
	}
	if err := s.Clear(); err != nil {
		t.Errorf("Clear on an empty slot: %v", err)
	}
}

func symlinksAllowed(t *testing.T) bool {
	t.Helper()
	dir := t.TempDir()
	err := os.Symlink(dir, filepath.Join(dir, "probe"))
	if err == nil {
		return true
	}
	if os.Getenv(otherUserEnv) == "1" {
		t.Fatalf("symbolic links cannot be made here: %v", err)
	}
	t.Logf("symbolic links not tried: %v", err)
	return false
}

// A file held open by another handle that shares deleting is removed (its
// name goes at once); one held without sharing deleting is left, the
// slot stays out of use, and the next Clear removes it.
func TestClearHeldFile(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(r.Path(Work), "shared.txt")
	held := filepath.Join(r.Path(Tmp), "held.txt")
	for _, p := range []string{shared, held} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hs := openPath(t, shared, windows.GENERIC_READ)
	defer windows.CloseHandle(hs)
	hh := func() windows.Handle {
		p, _ := windows.UTF16PtrFromString(held)
		h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}()
	err = s.Clear()
	var left Left
	if !errors.As(err, &left) || left.Folder != Tmp {
		t.Fatalf("Clear: %v, want Left{tmp}", err)
	}
	wantGone(t, shared)
	// The open handle still reads the deleted file (said plainly in the
	// spec: POSIX semantics remove the name, not an open file).
	var n uint32
	b := make([]byte, 1)
	if err := windows.ReadFile(hs, b, &n, nil); err != nil || n != 1 {
		t.Errorf("reading through the handle held across the delete: %d, %v", n, err)
	}
	windows.CloseHandle(hh)
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear after the handle closed: %v", err)
	}
	if n := entries(t, s.Path()); len(n) != 0 {
		t.Fatalf("left after Clear: %v", n)
	}
}

// A folder the run made with its own protected list that does not name
// the service: empty, it is removed through the parent's delete right;
// with something in it, the service cannot list it, and it is left (the
// slot stays out of use; the spec's runtime private folder).
func TestClearPrivateFolder(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(r.Path(Work), "empty")
	full := filepath.Join(r.Path(Tmp), "full")
	for _, p := range []string{empty, full} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(full, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// Nobody named: only the owner's implicit rights stay.
	for _, p := range []string{empty, full} {
		setPathList(t, p, "D:P")
	}
	err = s.Clear()
	var left Left
	if !errors.As(err, &left) || left.Folder != Tmp {
		t.Fatalf("Clear: %v, want Left{tmp}", err)
	}
	wantGone(t, empty)
	// The test, as the owner, gives the folder back its list; then Clear
	// removes it.
	setPathList(t, full, "D:P(A;OICI;FA;;;"+selfSID(t)+")")
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
}

func setPathList(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// logBackup logs whether this process holds the backup privilege
// enabled, which the package must not rely on (it never asks for backup
// intent).
func logBackup(t *testing.T) {
	t.Helper()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeBackupPrivilege"), &luid); err != nil {
		t.Fatal(err)
	}
	tok := windows.GetCurrentProcessToken()
	var n uint32
	windows.GetTokenInformation(tok, windows.TokenPrivileges, nil, 0, &n)
	b := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenPrivileges, &b[0], n, &n); err != nil {
		t.Fatal(err)
	}
	p := (*windows.Tokenprivileges)(unsafe.Pointer(&b[0]))
	state := "not held"
	for _, a := range p.AllPrivileges() {
		if a.Luid == luid {
			state = "held, disabled"
			if a.Attributes&windows.SE_PRIVILEGE_ENABLED != 0 {
				state = "held, enabled"
			}
		}
	}
	t.Logf("SeBackupPrivilege: %s", state)
}

// Prepare refuses a slot that is not empty, a leftover key\ included;
// after Clear the slot is used again.
func TestPrepareRefusesALeftover(t *testing.T) {
	s, _ := openSlot(t)
	if err := os.Mkdir(filepath.Join(s.Path(), Key), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Prepare(false); err == nil {
		t.Fatal("Prepare took a slot holding a leftover key")
	}
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, err := s.Prepare(false); err != nil {
		t.Fatalf("Prepare after Clear: %v", err)
	}
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
}

// A refused run whose key\ still has KeyList: Revoke sets it back to
// BaseList.
func TestRevokeKey(t *testing.T) {
	s, svc := openSlot(t)
	r, err := s.Prepare(true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Clear() })
	if err := r.GrantRun(testLogon); err != nil {
		t.Fatal(err)
	}
	wantList(t, r.Path(Key), KeyList(svc, testLogon))
	if err := r.Revoke(testLogon); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	wantList(t, r.Path(Key), BaseList(svc))
}

// GrantRun refuses a key\ already there.
func TestGrantRunRefusesAnExistingKey(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Clear() })
	if err := os.Mkdir(r.Path(Key), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := r.GrantRun(testLogon); err == nil {
		t.Fatal("GrantRun took a key folder already there")
	}
}

// GrantSecret refuses a second entry in secret\, and a secret file with a
// second name (a hard link).
func TestGrantSecretRefusals(t *testing.T) {
	t.Run("a second entry", func(t *testing.T) {
		s, _ := openSlot(t)
		r, err := s.Prepare(false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Clear() })
		if _, err := r.WriteSecret("value", []byte("x")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.Path(Secret), "other"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := r.GrantSecret(testLogon); err == nil {
			t.Fatal("GrantSecret took a second entry in secret")
		}
	})
	t.Run("a hard link", func(t *testing.T) {
		s, _ := openSlot(t)
		r, err := s.Prepare(false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Clear() })
		p, err := r.WriteSecret("value", []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		other := filepath.Join(t.TempDir(), "second-name")
		if err := os.Link(p, other); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(other) })
		if err := r.GrantSecret(testLogon); err == nil {
			t.Fatal("GrantSecret took a secret file with a second name")
		}
	})
}

// GrantRun refuses a hard link in work\in, and leaves the other name's
// file as it was.
func TestGrantRunRefusesAHardLink(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Clear() })
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := pathList(t, outside)
	if err := os.Link(outside, filepath.Join(r.Path(In), "linked.txt")); err != nil {
		t.Fatal(err)
	}
	if err := r.GrantRun(testLogon); err == nil {
		t.Fatal(`GrantRun took a hard link in work\in`)
	}
	if got := pathList(t, outside); got != before {
		t.Errorf("the other name's list changed:\n%s\n%s", before, got)
	}
}

// key\ is deleted even when its list cannot be set back: through a real
// list that refuses the service WRITE_DAC (an empty key\), and through a
// failing set with the key file inside.
func TestClearKeyWhenItsListFails(t *testing.T) {
	t.Run("WRITE_DAC refused", func(t *testing.T) {
		s, _ := openSlot(t)
		key := filepath.Join(s.Path(), Key)
		if err := os.Mkdir(key, 0o700); err != nil {
			t.Fatal(err)
		}
		// An OWNER RIGHTS entry takes the owner's implicit WRITE_DAC; no
		// entry names the service.
		setPathList(t, key, "D:P(A;;FA;;;SY)(A;;0x120000;;;OW)")
		err := s.Clear()
		var left Left
		if !errors.As(err, &left) || left.Folder != Key {
			t.Fatalf("Clear: %v, want Left{key} for the list", err)
		}
		wantGone(t, key)
	})
	t.Run("the set fails", func(t *testing.T) {
		s, _ := openSlot(t)
		r, err := s.Prepare(true)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.GrantRun(testLogon); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(r.KeyPath(), []byte("k"), 0o600); err != nil {
			t.Fatal(err)
		}
		keySetBase = func(windows.Handle, string) error { return errors.New("a test fault") }
		defer func() { keySetBase = setList }()
		err = s.Clear()
		var left Left
		if !errors.As(err, &left) || left.Folder != Key {
			t.Fatalf("Clear: %v, want Left{key} for the list", err)
		}
		wantGone(t, r.KeyPath())
		wantGone(t, r.Path(Key))
		if n := entries(t, s.Path()); len(n) != 0 {
			t.Fatalf("left after Clear: %v", n)
		}
	})
}

// Clear at a small budget deletes what it read, stops with
// ErrIncomplete, and the next passes go on until the slot is empty; a
// folder past the budget inside a run folder (emptyFolder's own stop)
// shrinks the same way.
func TestClearProgress(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		if err := os.WriteFile(filepath.Join(r.Path(Work), fmt.Sprintf("f%d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	deep := filepath.Join(r.Path(Tmp), "d")
	if err := os.Mkdir(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		if err := os.WriteFile(filepath.Join(deep, fmt.Sprintf("g%d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int {
		n := 0
		filepath.WalkDir(s.Path(), func(string, os.DirEntry, error) error { n++; return nil })
		return n
	}
	before := count()
	passes := 0
	for {
		err := s.clear(12)
		passes++
		if err == nil {
			break
		}
		if !errors.Is(err, ErrIncomplete) {
			t.Fatalf("pass %d: %v, want ErrIncomplete", passes, err)
		}
		if now := count(); now >= before {
			t.Fatalf("pass %d made no progress: %d entries, %d before", passes, now, before)
		} else {
			before = now
		}
		if passes > 30 {
			t.Fatal("no end after 30 passes")
		}
	}
	if passes < 3 {
		t.Errorf("done in %d passes: the budget did not bind", passes)
	}
	if n := entries(t, s.Path()); len(n) != 0 {
		t.Fatalf("left after the passes: %v", n)
	}
}

// A wide folder of non-empty subfolders, one more than the budget:
// every pass removes some, leaves first, until the slot is empty.
func TestClearProgressWide(t *testing.T) {
	const budget = 12
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < budget+1; i++ {
		d := filepath.Join(r.Path(Work), fmt.Sprintf("d%d", i))
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "f"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	subfolders := func() int { return len(entries(t, r.Path(Work))) }
	before := subfolders()
	for pass := 1; ; pass++ {
		err := s.clear(budget)
		if err == nil {
			break
		}
		if !errors.Is(err, ErrIncomplete) {
			t.Fatalf("pass %d: %v, want ErrIncomplete", pass, err)
		}
		now := subfolders()
		if now >= before {
			t.Fatalf("pass %d made no progress: %d subfolders, %d before", pass, now, before)
		}
		before = now
		if pass > 20 {
			t.Fatal("no end after 20 passes")
		}
	}
	if n := entries(t, s.Path()); len(n) != 0 {
		t.Fatalf("left after the passes: %v", n)
	}
}

// ErrIncomplete survives the cap on kept errors.
func TestErrListKeepsIncomplete(t *testing.T) {
	var l errList
	for i := 0; i < maxErrs+5; i++ {
		l.add(fmt.Errorf("error %d", i))
	}
	l.add(errTooMany)
	err := l.err()
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("%v does not name ErrIncomplete", err)
	}
	if len(l.errs) != maxErrs || l.more != 6 {
		t.Errorf("kept %d, counted %d", len(l.errs), l.more)
	}
}

// key\ is emptied through its own listing open even when it cannot be
// opened for DELETE; the folder is left (Left{key}) and the next Clear
// removes it.
func TestClearKeyHeldOpen(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.GrantRun(testLogon); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.KeyPath(), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Held without sharing deleting, as a process outside the job might.
	p, _ := windows.UTF16PtrFromString(r.Path(Key))
	held, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = s.Clear()
	var left Left
	if !errors.As(err, &left) || left.Folder != Key {
		windows.CloseHandle(held)
		t.Fatalf("Clear: %v, want Left{key}", err)
	}
	wantGone(t, r.KeyPath())
	windows.CloseHandle(held)
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear after the handle closed: %v", err)
	}
	wantGone(t, r.Path(Key))
}

// key\ replaced between clearKey's two opens: by another folder
// (ErrKeyChanged) or by a link (ErrKeyWasLink, seen only by the delete's
// open). Either is removed as itself and keeps the slot out of use.
func TestClearKeyReplaced(t *testing.T) {
	for _, c := range []struct {
		name string
		with func(t *testing.T, key string)
		want error
	}{
		{"another folder", func(t *testing.T, key string) {
			if err := os.Mkdir(key, 0o700); err != nil {
				t.Fatal(err)
			}
		}, ErrKeyChanged},
		{"a link", func(t *testing.T, key string) { junction(t, key, t.TempDir()) }, ErrKeyWasLink},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _ := openSlot(t)
			key := filepath.Join(s.Path(), Key)
			if err := os.Mkdir(key, 0o700); err != nil {
				t.Fatal(err)
			}
			keyBeforeDelete = func() {
				if err := os.Rename(key, filepath.Join(t.TempDir(), "moved")); err != nil {
					t.Error(err)
				}
				c.with(t, key)
			}
			defer func() { keyBeforeDelete = nil }()
			err := s.Clear()
			if !errors.Is(err, c.want) {
				t.Fatalf("Clear: %v, want %v", err, c.want)
			}
			wantGone(t, key)
		})
	}
}

// key\ replaced only while emptyKey lists it: swapped for a folder
// holding a file before the listing open, and swapped back before the
// DELETE open, so only the listing open sees another identity. It does
// not empty the replacement, and marks ErrKeyChanged.
func TestClearKeyReplacedOnlyForTheListing(t *testing.T) {
	s, _ := openSlot(t)
	key := filepath.Join(s.Path(), Key)
	if err := os.Mkdir(key, 0o700); err != nil {
		t.Fatal(err)
	}
	aside := t.TempDir()
	orig, repl := filepath.Join(aside, "orig"), filepath.Join(aside, "repl")
	keyBeforeList = func() {
		if err := os.Rename(key, orig); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(key, 0o700); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(filepath.Join(key, "f"), nil, 0o600); err != nil {
			t.Error(err)
		}
	}
	keyBeforeDelete = func() {
		if err := os.Rename(key, repl); err != nil {
			t.Error(err)
		}
		if err := os.Rename(orig, key); err != nil {
			t.Error(err)
		}
	}
	defer func() { keyBeforeList, keyBeforeDelete = nil, nil }()
	err := s.Clear()
	if !errors.Is(err, ErrKeyChanged) {
		t.Fatalf("Clear: %v, want ErrKeyChanged", err)
	}
	if _, err := os.Stat(filepath.Join(repl, "f")); err != nil {
		t.Errorf("the replacement was emptied: %v", err)
	}
	wantGone(t, key)
}

// GrantSecret grants only the file WriteSecret made: a replaced file, a
// folder in its place, or an empty secret\ is refused.
func TestGrantSecretIdentity(t *testing.T) {
	for _, c := range []struct {
		name string
		do   func(t *testing.T, path string)
	}{
		{"replaced", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("other"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"a folder", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"gone", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, svc := openSlot(t)
			r, err := s.Prepare(false)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Clear() })
			p, err := r.WriteSecret("value", []byte("x"))
			if err != nil {
				t.Fatal(err)
			}
			c.do(t, p)
			if err := r.GrantSecret(testLogon); err == nil {
				t.Fatal("GrantSecret granted what WriteSecret did not make")
			}
			wantList(t, r.Path(Secret), BaseList(svc))
		})
	}
}

func TestOpenSlotRefusesBadPaths(t *testing.T) {
	svc := selfSID(t)
	for _, p := range []string{"", "slot", `\server\share\slot`, `C:relative`, `C:\a\..\b`, `\?\C:\slot`, `C:\a\`} {
		if s, err := OpenSlot(p, svc); err == nil {
			s.Close()
			t.Errorf("OpenSlot took %q", p)
		}
	}
}

// A private store's folder has exactly PrivateList (SYSTEM and the
// service, no Administrators entry), and a file written in it inherits
// only those two; a folder with the base list is refused as a private
// store, and a private folder as a base store.
func TestPrivateStore(t *testing.T) {
	svc := selfSID(t)
	base := t.TempDir()
	dir := filepath.Join(base, "runners")
	s, err := OpenPrivateStore(dir, svc)
	if err != nil {
		t.Fatalf("OpenPrivateStore: %v", err)
	}
	defer s.Close()
	// The list pinned as a literal, not built by PrivateList.
	if got, want := pathList(t, dir), sddlNorm(t, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+svc+")"); got != want {
		t.Errorf("the folder's list: %s, want %s", got, want)
	}
	if strings.Contains(PrivateList(svc), ";BA)") {
		t.Errorf("PrivateList names Administrators: %s", PrivateList(svc))
	}
	if err := s.Write("slot1", []byte("sealed")); err != nil {
		t.Fatal(err)
	}
	if b, err := s.Read("slot1"); err != nil || string(b) != "sealed" {
		t.Fatalf("Read: %q, %v", b, err)
	}
	want, err := inherited(PrivateList(svc), false)
	if err != nil {
		t.Fatal(err)
	}
	if got := pathList(t, filepath.Join(dir, "slot1")); got != sddlNorm(t, want) {
		t.Errorf("the file's list: %s, want %s", got, want)
	}
	if st, err := OpenStore(dir, svc); err == nil {
		st.Close()
		t.Error("a private folder opened as a base store")
	}
	other := filepath.Join(base, "records")
	st, err := OpenStore(other, svc)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if ps, err := OpenPrivateStore(other, svc); err == nil {
		ps.Close()
		t.Error("a base-list folder opened as a private store")
	}
}

// sddlNorm is an SDDL list as Windows writes it back, with its own
// abbreviations (a well-known account, such as the built-in
// Administrator, is written by its alias, LA).
func sddlNorm(t *testing.T, sddl string) string {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// A flush that fails before the rename is a failed write, the old file
// kept; one that fails after it is ErrNotDurable, the new file in place.
func TestStoreWriteFlushFails(t *testing.T) {
	svc := selfSID(t)
	dir := filepath.Join(t.TempDir(), "runners")
	s, err := OpenPrivateStore(dir, svc)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Write("f", []byte("old")); err != nil {
		t.Fatal(err)
	}
	old := flushFile
	t.Cleanup(func() { flushFile = old })
	for _, c := range []struct {
		failAt  int
		durable bool
		want    string
	}{{1, true, "old"}, {2, false, "new"}} {
		calls := 0
		flushFile = func(h windows.Handle) error {
			calls++
			if calls == c.failAt {
				return windows.ERROR_IO_DEVICE
			}
			return old(h)
		}
		err := s.Write("f", []byte("new"))
		if err == nil || errors.Is(err, ErrNotDurable) == c.durable || !errors.Is(err, windows.ERROR_IO_DEVICE) {
			t.Errorf("flush %d failing: %v", c.failAt, err)
		}
		if b, err := s.Read("f"); err != nil || string(b) != c.want {
			t.Errorf("flush %d failing: read %q, %v", c.failAt, b, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "f.new")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("flush %d failing: the temporary file: %v", c.failAt, err)
		}
	}
}

// Flush flushes a file again: nil when it can, the flush's error when
// not, and an error for a file not there.
func TestStoreFlush(t *testing.T) {
	s, err := OpenPrivateStore(filepath.Join(t.TempDir(), "runners"), selfSID(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Write("f", []byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush("f"); err != nil {
		t.Errorf("Flush: %v", err)
	}
	old := flushFile
	t.Cleanup(func() { flushFile = old })
	flushFile = func(windows.Handle) error { return windows.ERROR_IO_DEVICE }
	if err := s.Flush("f"); !errors.Is(err, windows.ERROR_IO_DEVICE) {
		t.Errorf("Flush failing: %v", err)
	}
	flushFile = old
	if err := s.Flush("missing"); err == nil {
		t.Error("Flush of a missing file: no error")
	}
	if b, err := s.Read("f"); err != nil || string(b) != "data" {
		t.Errorf("after the flushes: %q, %v", b, err)
	}
}

// TestRemoveSecret: RemoveSecret deletes the secret's file WriteSecret
// made, and a second call, or one with no file written, does nothing; a
// file put in its place (another identity) is refused and left.
func TestRemoveSecret(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	t.Cleanup(func() { s.Clear() })
	if err := r.RemoveSecret(); err != nil {
		t.Errorf("with no file written: %v", err)
	}
	path, err := r.WriteSecret("token.txt", []byte("not a real secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveSecret(); err != nil {
		t.Fatalf("RemoveSecret: %v", err)
	}
	wantGone(t, path)
	if err := r.RemoveSecret(); err != nil {
		t.Errorf("a second RemoveSecret: %v", err)
	}
	// Another file in its place is not the one written.
	path, err = r.WriteSecret("token.txt", []byte("not a real secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveSecret(); err == nil {
		t.Error("a file put in the secret's place was removed")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("the other file: %v", err)
	}
}

// TestForGit: a git transfer's folders are made with BaseList; each
// grant gives them, and what an earlier command left inside them, to
// the new logon SID only (the earlier one's entries go); Revoke sets
// them and what is inside back to the base; a link, a hard link or more
// entries than the bound inside refuse the grant.
func TestForGit(t *testing.T) {
	s, svc := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Clear() })
	if err := r.ForGit(); err != nil {
		t.Fatalf("ForGit: %v", err)
	}
	if err := r.ForGit(); err == nil {
		t.Fatal("ForGit twice")
	}
	for _, name := range gitFolders {
		wantList(t, r.Path(name), BaseList(svc))
	}
	// The transfer's own folders, made by the service before the first
	// command.
	for _, d := range []string{`work\git\wd`, `work\git\home`} {
		if err := os.Mkdir(r.Path(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const logon2 = "S-1-5-5-0-777777"
	for i, logon := range []string{testLogon, logon2} {
		if err := r.GrantRun(logon); err != nil {
			t.Fatalf("grant %d: %v", i, err)
		}
		run := RunList(svc, logon)
		dir, _ := inherited(run, true)
		file, _ := inherited(run, false)
		for _, name := range gitFolders {
			wantList(t, r.Path(name), run)
		}
		wantList(t, r.Path(`work\git\wd`), dir)
		wantList(t, r.Path(`work\git\home`), dir)
		if i == 1 {
			// What the first command wrote is the second's.
			wantList(t, r.Path(`work\git\repo.git`), dir)
			wantList(t, r.Path(`work\git\repo.git\objects\pack\p.pack`), file)
			wantList(t, r.Path(`work\tmp\t.tmp`), file)
			continue
		}
		// The first command writes a repository and a temporary file.
		if err := os.MkdirAll(r.Path(`work\git\repo.git\objects\pack`), 0o700); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(r.Path(`work\git\repo.git\objects\pack\p.pack`), []byte("pack"), 0o600)
		os.WriteFile(r.Path(`work\tmp\t.tmp`), []byte("t"), 0o600)
	}
	if err := r.Revoke(logon2); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	baseDir, _ := inherited(BaseList(svc), true)
	baseFile, _ := inherited(BaseList(svc), false)
	for _, name := range gitFolders {
		wantList(t, r.Path(name), BaseList(svc))
	}
	wantList(t, r.Path(`work\git\repo.git`), baseDir)
	wantList(t, r.Path(`work\tmp\t.tmp`), baseFile)

	// A hard link inside: refused, the other name's list untouched.
	outside := filepath.Join(t.TempDir(), "outside.txt")
	os.WriteFile(outside, []byte("x"), 0o600)
	before := pathList(t, outside)
	if err := os.Link(outside, r.Path(`work\tmp\linked`)); err != nil {
		t.Fatal(err)
	}
	if err := r.GrantRun(testLogon); err == nil {
		t.Fatal(`GrantRun took a hard link in work\tmp`)
	}
	if got := pathList(t, outside); got != before {
		t.Errorf("the other name's list changed")
	}
	os.Remove(r.Path(`work\tmp\linked`))

	// A junction inside: refused, never followed.
	target := t.TempDir()
	tbefore := pathList(t, target)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", r.Path(`work\git\j`), target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if err := r.GrantRun(testLogon); err == nil {
		t.Fatal(`GrantRun took a junction in work\git`)
	}
	if got := pathList(t, target); got != tbefore {
		t.Errorf("the junction's target's list changed")
	}
	os.Remove(r.Path(`work\git\j`))

	// Past the bound: refused.
	many := r.Path(`work\tmp\many`)
	os.Mkdir(many, 0o700)
	for i := range maxEntries {
		os.WriteFile(filepath.Join(many, fmt.Sprint(i)), nil, 0o600)
	}
	if err := r.GrantRun(testLogon); err == nil {
		t.Fatal("GrantRun walked past the bound")
	}
	os.RemoveAll(many)
	if err := r.GrantRun(testLogon); err != nil {
		t.Fatalf("GrantRun once it is clean again: %v", err)
	}
}
