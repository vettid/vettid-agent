package runfolders

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/launcher"
	"github.com/vettid/vettid-agent/internal/runner"
)

var procLogonUserW = windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")

func requireElevated(t *testing.T) {
	t.Helper()
	if os.Getenv(otherUserEnv) != "1" {
		t.Skipf("set %s=1 to make a runner account (CI only)", otherUserEnv)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("%s=1 needs an elevated (administrator) process", otherUserEnv)
	}
}

// logonBatch signs the runner in as a batch logon, as the service does.
func logonBatch(t *testing.T, name string, password []byte) windows.Token {
	t.Helper()
	n, _ := windows.UTF16PtrFromString(name)
	dot, _ := windows.UTF16PtrFromString(".")
	p := make([]uint16, 0, len(password)+1)
	for _, c := range password {
		p = append(p, uint16(c))
	}
	p = append(p, 0)
	defer clear(p)
	var tok windows.Token
	if r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(&p[0])),
		4 /* LOGON32_LOGON_BATCH */, 0, uintptr(unsafe.Pointer(&tok))); r == 0 {
		t.Fatalf("LogonUser: %v", e)
	}
	return tok
}

// as runs f on a thread impersonating tok and returns f's error. A
// failure to impersonate fails the test, so it is never taken for a
// refusal of what f does.
func as(t *testing.T, tok windows.Token, f func() error) error {
	t.Helper()
	var imp windows.Token
	if err := windows.DuplicateTokenEx(tok, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &imp); err != nil {
		t.Fatal(err)
	}
	defer imp.Close()
	type result struct{ setup, err error }
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		if err := windows.SetThreadToken(nil, imp); err != nil {
			done <- result{setup: fmt.Errorf("SetThreadToken: %w", err)}
			return
		}
		done <- result{err: f()}
	}()
	r := <-done
	if r.setup != nil {
		t.Fatalf("impersonating the runner: %v", r.setup)
	}
	return r.err
}

// nativeLink gives the file at from a second name to (a full path)
// through NtSetInformationFile(FileLinkInformation) on a handle opened
// with FILE_READ_ATTRIBUTES and SYNCHRONIZE only, as against
// CreateHardLink, which opens the file with FILE_WRITE_ATTRIBUTES. The
// open's error and the link's are told apart.
func nativeLink(from, to string) (openErr, linkErr error) {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(from), windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err, nil
	}
	defer windows.CloseHandle(h)
	name := windows.StringToUTF16(`\??\` + to)
	// FILE_LINK_INFORMATION on 64-bit: ReplaceIfExists (1), pad (7),
	// RootDirectory (8), FileNameLength (4), FileName.
	buf := make([]uint64, (20+2*len(name)+7)/8)
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), 8*len(buf))
	*(*uint32)(unsafe.Pointer(&b[16])) = uint32(2 * (len(name) - 1))
	copy(b[20:], unsafe.Slice((*byte)(unsafe.Pointer(&name[0])), 2*len(name)))
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtSetInformationFile(h, &iosb, &b[0], uint32(len(b)), windows.FileLinkInformation); err != nil {
		return nil, err
	}
	return nil, nil
}

// createAs makes a file at path, failing if one is there.
func createAs(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

// createWithList makes a new file at path with the protected list sddl,
// as the launcher writes the key file.
func createWithList(path, sddl string, data []byte) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	p, _ := windows.UTF16PtrFromString(path)
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var n uint32
	return windows.WriteFile(h, data, &n, nil)
}

func denied(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, os.ErrPermission)
}

// TestRunnerReach: the run folders' lists as a real logon of a runner
// account sees them, with that logon's SID granted as the service grants
// it, through the points of a start (AGENT-SEPARATE-ACCOUNT §2 step 5,
// the key/ entry removal, the secret's grant), then the removal of what
// that logon made.
func TestRunnerReach(t *testing.T) {
	requireElevated(t)
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	pairing := "rf-" + hex.EncodeToString(b)
	acct, pw, err := runner.Create(pairing, 1)
	if err != nil {
		t.Fatalf("runner.Create: %v", err)
	}
	t.Cleanup(func() {
		if err := runner.Remove(pairing, 1); err != nil {
			t.Errorf("runner.Remove: %v", err)
		}
	})
	tok := logonBatch(t, acct.Name, pw)
	// Kept for the second logon, cleared at the end.
	defer clear(pw)
	defer tok.Close()
	logon, err := launcher.LogonSID(tok)
	if err != nil {
		t.Fatal(err)
	}

	// The slot under a folder the runner cannot list: the program reaches
	// its folders by their full paths (SeChangeNotifyPrivilege bypasses
	// the traverse check).
	s, svc := openSlot(t)
	r, err := s.Prepare(true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Clear() })
	input := filepath.Join(r.Path(In), "input.txt")
	if err := os.WriteFile(input, []byte("input"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretPath, err := r.WriteSecret("value.txt", []byte("not a real secret"))
	if err != nil {
		t.Fatal(err)
	}

	// Before step 5 the runner reaches nothing.
	if err := as(t, tok, func() error { return createAs(filepath.Join(r.Path(Work), "early.txt"), nil) }); !denied(err) {
		t.Errorf("a file made in work before the grant: %v", err)
	}
	if err := r.GrantRun(logon); err != nil {
		t.Fatalf("GrantRun: %v", err)
	}

	t.Run("run folders", func(t *testing.T) {
		for _, name := range runFolders {
			p := filepath.Join(r.Path(name), "f.txt")
			if err := as(t, tok, func() error {
				if err := createAs(p, []byte("x")); err != nil {
					return err
				}
				if b, err := os.ReadFile(p); err != nil || string(b) != "x" {
					return fmt.Errorf("read back %q, %v", b, err)
				}
				if err := os.Mkdir(filepath.Join(r.Path(name), "sub"), 0o700); err != nil {
					return err
				}
				if err := createAs(filepath.Join(r.Path(name), "sub", "g.txt"), nil); err != nil {
					return err
				}
				// What the run makes it may rename and delete.
				if err := os.Rename(p, p+".2"); err != nil {
					return err
				}
				return os.Remove(p + ".2")
			}); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			// The folder itself: no rename, no delete.
			if err := as(t, tok, func() error { return os.Rename(r.Path(name), r.Path(name)+"-moved") }); !denied(err) {
				t.Errorf("renaming %s: %v", name, err)
			}
			// What it made inside, it may remove.
			if err := as(t, tok, func() error { return os.RemoveAll(filepath.Join(r.Path(name), "sub")) }); err != nil {
				t.Errorf("removing a subfolder of %s: %v", name, err)
			}
		}
		// An empty run folder cannot be removed either.
		if err := as(t, tok, func() error { return os.Remove(r.Path(Tmp)) }); !denied(err) {
			t.Errorf("removing tmp: %v", err)
		}
	})
	t.Run("work in", func(t *testing.T) {
		if err := as(t, tok, func() error {
			b, err := os.ReadFile(input)
			if err != nil || string(b) != "input" {
				return fmt.Errorf("read %q, %v", b, err)
			}
			return nil
		}); err != nil {
			t.Errorf("reading an input: %v", err)
		}
		if err := as(t, tok, func() error { return os.WriteFile(input, []byte("changed"), 0o600) }); !denied(err) {
			t.Errorf("writing an input: %v", err)
		}
		if err := as(t, tok, func() error { return createAs(filepath.Join(r.Path(In), "new.txt"), nil) }); !denied(err) {
			t.Errorf("a file made in work\\in: %v", err)
		}
		if err := as(t, tok, func() error { return os.Remove(input) }); !denied(err) {
			t.Errorf("removing an input: %v", err)
		}
		if err := as(t, tok, func() error { return os.Rename(r.Path(In), r.Path(Work)+`\in2`) }); !denied(err) {
			t.Errorf(`renaming work\in: %v`, err)
		}
	})
	t.Run("secret before its grant", func(t *testing.T) {
		if err := as(t, tok, func() error { _, err := os.ReadFile(secretPath); return err }); !denied(err) {
			t.Errorf("reading the secret's file: %v", err)
		}
	})
	t.Run("key", func(t *testing.T) {
		// The launcher's write: a new file, by its full path, with the
		// launcher's own list for it.
		if err := as(t, tok, func() error {
			return createWithList(r.KeyPath(), launcher.KeyFileList(acct.SID.String()), []byte("key"))
		}); err != nil {
			t.Fatalf("the key file's write: %v", err)
		}
		if err := as(t, tok, func() error { return os.Mkdir(filepath.Join(r.Path(Key), "sub"), 0o700) }); !denied(err) {
			t.Errorf("a subfolder made in key: %v", err)
		}
		if err := as(t, tok, func() error { return os.Remove(r.Path(Key)) }); !denied(err) {
			t.Errorf("removing key: %v", err)
		}
		if err := as(t, tok, func() error { _, err := os.ReadDir(r.Path(Key)); return err }); !denied(err) {
			t.Errorf("listing key: %v", err)
		}
		if err := r.RemoveKeyEntry(logon); err != nil {
			t.Fatalf("RemoveKeyEntry: %v", err)
		}
		if err := as(t, tok, func() error { return createAs(filepath.Join(r.Path(Key), "more"), nil) }); !denied(err) {
			t.Errorf("a file made in key after the entry removal: %v", err)
		}
	})
	nativeLinkMade := false
	t.Run("secret after its grant", func(t *testing.T) {
		if err := r.GrantSecret(logon); err != nil {
			t.Fatalf("GrantSecret: %v", err)
		}
		if err := as(t, tok, func() error {
			b, err := os.ReadFile(secretPath)
			if err != nil || string(b) != "not a real secret" {
				return fmt.Errorf("read %d bytes, %v", len(b), err)
			}
			return nil
		}); err != nil {
			t.Errorf("reading the secret's file: %v", err)
		}
		if err := as(t, tok, func() error { return os.WriteFile(secretPath, nil, 0o600) }); !denied(err) {
			t.Errorf("writing the secret's file: %v", err)
		}
		if err := as(t, tok, func() error { return createAs(filepath.Join(r.Path(Secret), "x"), nil) }); !denied(err) {
			t.Errorf("a file made in secret: %v", err)
		}
		// A second name for the secret's file, in a folder the run may
		// write. CreateHardLink opens the file with FILE_WRITE_ATTRIBUTES,
		// which the runner does not hold; measured refused.
		link := filepath.Join(r.Path(Work), "secret-link.txt")
		if err := as(t, tok, func() error { return os.Link(secretPath, link) }); !denied(err) {
			t.Errorf("CreateHardLink to the secret's file, made in work: %v", err)
		}
		wantGone(t, link)
		// The native call on a handle with FILE_READ_ATTRIBUTES only.
		// Whatever NTFS answers, the outcome is checked: refused, and no
		// name made; or made, and then Clear must report the file in
		// secret/ as not overwritten.
		native := filepath.Join(r.Path(Work), "secret-native-link.txt")
		var openErr, linkErr error
		as(t, tok, func() error { openErr, linkErr = nativeLink(secretPath, native); return nil })
		if openErr != nil {
			t.Fatalf("opening the secret's file with FILE_READ_ATTRIBUTES as the runner: %v", openErr)
		}
		if linkErr != nil {
			t.Logf("the native link as the runner: refused (%v)", linkErr)
			if !errors.Is(linkErr, windows.STATUS_ACCESS_DENIED) {
				t.Errorf("the native link as the runner: %v, want access denied", linkErr)
			}
			wantGone(t, native)
			return
		}
		t.Logf("the native link as the runner: made")
		if _, err := os.Lstat(native); err != nil {
			t.Fatalf("the native link succeeded but its name is not there: %v", err)
		}
		nativeLinkMade = true
	})
	t.Run("another logon of the runner", func(t *testing.T) {
		// What this run makes with inherited lists, and the secret, are
		// refused to another logon of the same runner (wbl); a file the
		// run makes with its own protected list naming the runner is not
		// (said plainly in the spec).
		inheritedFile := filepath.Join(r.Path(Work), "inherited.txt")
		ownList := filepath.Join(r.Path(Work), "own-list.txt")
		if err := as(t, tok, func() error {
			if err := createAs(inheritedFile, []byte("x")); err != nil {
				return err
			}
			return createWithList(ownList, "D:P(A;;FA;;;"+acct.SID.String()+")", []byte("y"))
		}); err != nil {
			t.Fatal(err)
		}
		tok2 := logonBatch(t, acct.Name, pw)
		defer tok2.Close()
		if l2, err := launcher.LogonSID(tok2); err != nil || l2 == logon {
			t.Fatalf("the second logon's SID %s, %v: want a new one", l2, err)
		}
		for _, p := range []string{inheritedFile, secretPath} {
			if err := as(t, tok2, func() error { _, err := os.ReadFile(p); return err }); !denied(err) {
				t.Errorf("another logon reading %s: %v", filepath.Base(p), err)
			}
		}
		if err := as(t, tok2, func() error { _, err := os.ReadFile(ownList); return err }); err != nil {
			t.Errorf("another logon reading a file with its own list: %v (the spec says it is reachable)", err)
		}
	})

	// A private folder the run makes, with its own protected list naming
	// only the runner, holding a file: the service cannot empty it, and
	// the slot stays out of use (the spec's runtime private folder).
	private := filepath.Join(r.Path(Tmp), "private")
	if err := as(t, tok, func() error {
		sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + acct.SID.String() + ")")
		if err != nil {
			return err
		}
		p, _ := windows.UTF16PtrFromString(private)
		sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		if err := windows.CreateDirectory(p, &sa); err != nil {
			return err
		}
		return createAs(filepath.Join(private, "f"), nil)
	}); err != nil {
		t.Fatalf("making a private folder: %v", err)
	}
	// Everything else is gone: the key file, the secret's file and what
	// the runner made; with a second name the runner made for the
	// secret's file, secret/ is left too, and said.
	checkFirstClear(t, s, s.Clear(), nativeLinkMade)
	// The runner removes its folder; then Clear empties the slot.
	if err := as(t, tok, func() error { return os.RemoveAll(private) }); err != nil {
		t.Fatalf("the runner removing its folder: %v", err)
	}
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if n := entries(t, s.Path()); len(n) != 0 {
		t.Errorf("left after Clear: %v", n)
	}
	_ = svc
}

// leftFolders maps the folder of every Left in err's tree (not only the
// first) to its error's text.
func leftFolders(err error) map[string]string {
	m := map[string]string{}
	var walk func(error)
	walk = func(e error) {
		if l, ok := e.(Left); ok {
			m[l.Folder] += l.Err.Error()
		}
		switch u := e.(type) {
		case interface{ Unwrap() []error }:
			for _, x := range u.Unwrap() {
				walk(x)
			}
		case interface{ Unwrap() error }:
			if x := u.Unwrap(); x != nil {
				walk(x)
			}
		}
	}
	if err != nil {
		walk(err)
	}
	return m
}

// checkFirstClear checks err, a Clear of s after a run left something in
// tmp/ that Clear cannot remove: tmp/ is left and said. With linked (a
// second name made for the secret's file), secret/ is left too and the
// hard link said, as Clear keeps a folder whose entry was not wiped.
// Nothing else is left in the slot.
func checkFirstClear(t *testing.T, s *Slot, err error, linked bool) {
	t.Helper()
	got := leftFolders(err)
	if _, ok := got[Tmp]; !ok {
		t.Fatalf("Clear: %v, want Left{tmp}", err)
	}
	want := []string{Tmp}
	if linked {
		if !strings.Contains(got[Secret], "(a hard link)") {
			t.Errorf("Clear: %v, want Left{secret} saying the hard link", err)
		}
		want = []string{Secret, Tmp}
	}
	if len(got) != len(want) {
		t.Errorf("Clear left %v, want %v", got, want)
	}
	if n := entries(t, s.Path()); !slices.Equal(n, want) {
		t.Errorf("left after Clear: %v, want %v", n, want)
	}
}
