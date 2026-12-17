//go:build !windows

package protect

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/vettid/vettid-agent/internal/state"
)

func credKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// credDir is a credentials folder with pairing n's credential in it.
func credDir(t *testing.T, n string, key []byte) string {
	t.Helper()
	dir := tmp700(t)
	if err := os.WriteFile(filepath.Join(dir, CredentialName(n)), key, 0o400); err != nil {
		t.Fatal(err)
	}
	return dir
}

func credProtector(n, dir string) *SystemdCred {
	return &SystemdCred{name: n, getenv: func(k string) string {
		if k == credentialsEnv {
			return dir
		}
		return ""
	}}
}

func TestSystemdCredReadsTheKey(t *testing.T) {
	dir := credDir(t, "work", credKey(7))
	p := credProtector("work", dir)
	k, err := p.Unwrap(nil)
	if err != nil || !bytes.Equal(k, credKey(7)) {
		t.Fatalf("Unwrap: %v", err)
	}
	if p.Name() != "systemd-cred" || p.Wipe() != nil {
		t.Error("name or wipe")
	}
	if w, err := p.Wrap(credKey(7)); err != nil || len(w) != 0 {
		t.Errorf("Wrap of the held key: %v %v", w, err)
	}
	if _, err := p.Wrap(credKey(8)); err == nil {
		t.Error("Wrap took a key that is not the credential's")
	}
	if _, err := p.Unwrap([]byte{1}); err == nil {
		t.Error("Unwrap took a wrapped key")
	}
	if got := CredentialName("work"); got != "vettid-work-data-key" {
		t.Errorf("name %q", got)
	}
}

func TestSystemdCredRefusals(t *testing.T) {
	good := credKey(1)
	type tc struct {
		name  string
		setup func(t *testing.T) (pairing, dir string)
		want  string
		miss  bool // ErrCredentialMissing
	}
	in := func(content []byte, mode os.FileMode) func(*testing.T) (string, string) {
		return func(t *testing.T) (string, string) {
			dir := tmp700(t)
			f := filepath.Join(dir, CredentialName("work"))
			if err := os.WriteFile(f, content, mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(f, mode); err != nil {
				t.Fatal(err)
			}
			return "work", dir
		}
	}
	cases := []tc{
		{"31 bytes", in(good[:31], 0o400), "not 32 bytes", false},
		{"33 bytes", in(append(append([]byte{}, good...), 1), 0o400), "not 32 bytes", false},
		{"empty", in(nil, 0o400), "not 32 bytes", false},
		{"readable by others", in(good, 0o644), "read by other accounts", false},
		{"writable", in(good, 0o600), "read by other accounts", false},
		{"others read, group too", in(good, 0o404), "read by other accounts", false},
		{"no file", func(t *testing.T) (string, string) { return "work", tmp700(t) }, "no file", true},
		{"no folder", func(t *testing.T) (string, string) { return "work", filepath.Join(tmp700(t), "gone") }, "folder is missing", true},
		{"no variable", func(t *testing.T) (string, string) { return "work", "" }, "no credentials folder", true},
		{"relative folder", func(t *testing.T) (string, string) { return "work", "creds" }, "absolute, clean", false},
		{"unclean folder", func(t *testing.T) (string, string) { return "work", tmp700(t) + "/../x" }, "absolute, clean", false},
		{"another pairing's name", func(t *testing.T) (string, string) { return "other", credDir(t, "work", good) }, "no file", true},
		{"a bad pairing name", func(t *testing.T) (string, string) { return "../x", tmp700(t) }, "not valid", false},
		{"only the sealed file", func(t *testing.T) (string, string) {
			d := tmp700(t)
			if err := os.WriteFile(filepath.Join(d, "data-key.cred"), good, 0o400); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, CredentialName("work")+".cred"), good, 0o400); err != nil {
				t.Fatal(err)
			}
			return "work", d
		}, "no file", true},
		{"a link to a good file", func(t *testing.T) (string, string) {
			d := tmp700(t)
			real := filepath.Join(tmp700(t), "real")
			if err := os.WriteFile(real, good, 0o400); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, filepath.Join(d, CredentialName("work"))); err != nil {
				t.Fatal(err)
			}
			return "work", d
		}, "is a link", false},
		{"a link to the folder", func(t *testing.T) (string, string) {
			d := credDir(t, "work", good)
			l := filepath.Join(tmp700(t), "l")
			if err := os.Symlink(d, l); err != nil {
				t.Fatal(err)
			}
			return "work", l
		}, "can't be opened as a folder", false},
		{"a folder instead of a file", func(t *testing.T) (string, string) {
			d := tmp700(t)
			if err := os.Mkdir(filepath.Join(d, CredentialName("work")), 0o700); err != nil {
				t.Fatal(err)
			}
			return "work", d
		}, "", false},
		{"two links", func(t *testing.T) (string, string) {
			d := credDir(t, "work", good)
			if err := os.Link(filepath.Join(d, CredentialName("work")), filepath.Join(tmp700(t), "x")); err != nil {
				t.Skip("no hard links here")
			}
			return "work", d
		}, "more than one link", false},
		{"a FIFO", func(t *testing.T) (string, string) {
			d := tmp700(t)
			if err := syscall.Mkfifo(filepath.Join(d, CredentialName("work")), 0o600); err != nil {
				t.Fatal(err)
			}
			return "work", d
		}, "not a regular file", false},
		{"a folder others can change", func(t *testing.T) (string, string) {
			d := credDir(t, "work", good)
			if err := os.Chmod(d, 0o777); err != nil {
				t.Fatal(err)
			}
			return "work", d
		}, "changed by other accounts", false},
		{"a folder others can read", func(t *testing.T) (string, string) {
			d := credDir(t, "work", good)
			if err := os.Chmod(d, 0o705); err != nil {
				t.Fatal(err)
			}
			return "work", d
		}, "changed by other accounts", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n, dir := c.setup(t)
			k, err := credProtector(n, dir).Unwrap(nil)
			if err == nil {
				t.Fatalf("the key was read: %x", k)
			}
			if c.want != "" && !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q lacks %q", err, c.want)
			}
			if errors.Is(err, ErrCredentialMissing) != c.miss {
				t.Errorf("missing=%v for %v", !c.miss, err)
			}
			// Exactly one class: not there, wrong size (a new key mends
			// both), or not as systemd makes it (a new key does not).
			size := strings.Contains(c.want, "not 32 bytes")
			if errors.Is(err, ErrCredentialSize) != size {
				t.Errorf("size class=%v for %v", !size, err)
			}
			if errors.Is(err, ErrCredentialUnsafe) != (!c.miss && !size) {
				t.Errorf("unsafe class=%v for %v", c.miss || size, err)
			}
			if strings.Contains(err.Error(), string(good)) {
				t.Error("the error carries the key")
			}
		})
	}
}

// The protector reads only the environment's folder, whatever else is set.
func TestSystemdCredTakesNothingElse(t *testing.T) {
	dir := credDir(t, "work", credKey(3))
	other := credDir(t, "work", credKey(4))
	t.Setenv("VETTID_DATA_KEY", string(credKey(5)))
	t.Setenv("STATE_DIRECTORY", other)
	t.Setenv(credentialsEnv, dir)
	k, err := NewSystemdCred("work").Unwrap(nil)
	if err != nil || !bytes.Equal(k, credKey(3)) {
		t.Fatalf("Unwrap: %v", err)
	}
}

// A state file made under one pairing's key does not open under another's,
// and a state file of another protector is refused by a resolver that gives
// only this one.
func TestSystemdCredWithTheStore(t *testing.T) {
	dir := credDir(t, "work", credKey(9))
	p := credProtector("work", dir)
	s, err := state.Open(filepath.Join(tmp700(t), "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Create(p, []byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(s.Path())
	if bytes.Contains(raw, []byte("wrapped_key")) || !bytes.Contains(raw, []byte(`"protector":"systemd-cred"`)) {
		t.Error("the header")
	}
	resolve := func(name string) state.Protector {
		if name == SystemdCredName {
			return p
		}
		return nil
	}
	if pt, err := s.Load(resolve); err != nil || string(pt) != `{"a":1}` {
		t.Fatalf("Load: %q %v", pt, err)
	}
	// Another pairing's key.
	q := credProtector("work", credDir(t, "work", credKey(10)))
	if _, err := s.Load(func(string) state.Protector { return q }); !errors.Is(err, state.ErrDecrypt) {
		t.Errorf("Load under another key: %v", err)
	}
	// Another protector's file under this resolver.
	other := state.Protector(NewPassphraseForTest(t))
	s2, err := state.Open(filepath.Join(tmp700(t), "s2"))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if err := s2.Create(other, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Load(resolve); !errors.Is(err, state.ErrUnknownProtector) {
		t.Errorf("a passphrase file under the systemd-cred resolver: %v", err)
	}
}

func NewPassphraseForTest(t *testing.T) *Passphrase {
	t.Helper()
	p, err := NewPassphrase([]byte("A long enough test passphrase 1!"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// tmp700 is a new folder only its owner can use, as systemd makes the
// credentials folder (a test's own folder may be group-writable under a
// umask of 002).
func tmp700(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

// systemd's own shapes: the folder 0550 and the file 0440 (an ACL's mask
// shows in the group bits), with the group this account's or root's.
func TestSystemdCredAcceptsSystemdsModes(t *testing.T) {
	dir := credDir(t, "work", credKey(6))
	f := filepath.Join(dir, CredentialName("work"))
	if err := os.Chown(f, -1, os.Getgid()); err != nil {
		t.Skip("can't set the group")
	}
	if err := os.Chmod(f, 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, -1, os.Getgid()); err != nil {
		t.Skip("can't set the group")
	}
	if err := os.Chmod(dir, 0o550); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	k, err := credProtector("work", dir).Unwrap(nil)
	if err != nil || !bytes.Equal(k, credKey(6)) {
		t.Fatalf("%v", err)
	}
	// Writable by the group: refused.
	os.Chmod(dir, 0o700)
	os.Chmod(f, 0o460)
	if _, err := credProtector("work", dir).Unwrap(nil); err == nil {
		t.Error("a file the group can write was read")
	}
}
