package runfolders

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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

// as runs f on a thread impersonating tok.
func as(t *testing.T, tok windows.Token, f func() error) error {
	t.Helper()
	var imp windows.Token
	if err := windows.DuplicateTokenEx(tok, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &imp); err != nil {
		t.Fatal(err)
	}
	defer imp.Close()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		if err := windows.SetThreadToken(nil, imp); err != nil {
			done <- fmt.Errorf("SetThreadToken: %w", err)
			return
		}
		done <- f()
	}()
	return <-done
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
	clear(pw)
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
	})
	t.Run("secret before its grant", func(t *testing.T) {
		if err := as(t, tok, func() error { _, err := os.ReadFile(secretPath); return err }); !denied(err) {
			t.Errorf("reading the secret's file: %v", err)
		}
	})
	t.Run("key", func(t *testing.T) {
		// The launcher's write: a new file, by its full path.
		if err := as(t, tok, func() error { return createAs(r.KeyPath(), []byte("key")) }); err != nil {
			t.Fatalf("the key file's write: %v", err)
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
	err = s.Clear()
	var left Left
	if !errors.As(err, &left) || left.Folder != Tmp {
		t.Fatalf("Clear: %v, want Left{tmp}", err)
	}
	// Everything else is gone: the key file, the secret's file and what
	// the runner made.
	if n := entries(t, s.Path()); len(n) != 1 || n[0] != Tmp {
		t.Errorf("left after Clear: %v, want only tmp", n)
	}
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
