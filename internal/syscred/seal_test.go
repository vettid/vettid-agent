package syscred

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func testKey() []byte { return bytes.Repeat([]byte{0xA5}, 32) }

func TestSealArgs(t *testing.T) {
	want := []string{"encrypt", "--name=vettid-work-data-key", "--with-key=host+tpm2", "--tpm2-pcrs=", "--tpm2-public-key=", "-", "/etc/vettid-agent/work/data-key.cred.new"}
	if got := SealArgs("work", ModeTPM, "/etc/vettid-agent/work/data-key.cred.new"); !reflect.DeepEqual(got, want) {
		t.Errorf("TPM: %q", got)
	}
	want[2] = "--with-key=host"
	if got := SealArgs("work", ModeHost, "/etc/vettid-agent/work/data-key.cred.new"); !reflect.DeepEqual(got, want) {
		t.Errorf("host: %q", got)
	}
	if got := SealArgs("a-b", ModeTPM, "-"); got[1] != "--name=vettid-a-b-data-key" || got[len(got)-1] != "-" || got[len(got)-2] != "-" {
		t.Errorf("trial: %q", got)
	}
}

// call is one recorded step.
type fakeFS struct {
	log    *[]string
	failAt string
	hasOld bool
	oldErr error
}

func (f fakeFS) step(s string) error {
	*f.log = append(*f.log, s)
	if f.failAt == s {
		return errors.New("injected")
	}
	return nil
}
func (f fakeFS) Remove(p string) error { return f.step("remove " + filepath.Base(p)) }
func (f fakeFS) OpenOld(p string) (Old, error) {
	if err := f.step("open-old " + filepath.Base(p)); err != nil {
		return nil, err
	}
	if !f.hasOld {
		return nil, nil
	}
	return fakeOld{f}, nil
}
func (f fakeFS) CheckNew(p string) error { return f.step("check-new " + filepath.Base(p)) }
func (f fakeFS) Rename(a, b string) error {
	return f.step("rename " + filepath.Base(a) + " " + filepath.Base(b))
}
func (f fakeFS) SyncDir(string) error { return f.step("sync-dir") }

type fakeOld struct{ f fakeFS }

func (o fakeOld) Overwrite() error { return o.f.step("overwrite-old") }
func (o fakeOld) Close() error     { return o.f.step("close-old") }

type execRec struct {
	log       *[]string
	tool      string
	args, env []string
	stdin     []byte
	exit      int
	stderr    string
	err       error
}

func (e *execRec) run(_ context.Context, tool string, args, env []string, stdin []byte) ([]byte, []byte, int, error) {
	*e.log = append(*e.log, "systemd-creds")
	e.tool, e.args, e.env, e.stdin = tool, append([]string(nil), args...), append([]string(nil), env...), append([]byte(nil), stdin...)
	return nil, []byte(e.stderr), e.exit, e.err
}

func newSealer(log *[]string, f fakeFS, e *execRec) *Sealer {
	f.log, e.log = log, log
	return &Sealer{Exec: e.run, FS: f, Tool: func() (string, error) { return "/usr/bin/systemd-creds", nil }}
}

func TestSealSequence(t *testing.T) {
	var log []string
	e := &execRec{}
	s := newSealer(&log, fakeFS{hasOld: true}, e)
	key := testKey()
	warn, err := s.Seal("/etc/vettid-agent/work", "work", ModeTPM, key)
	if err != nil || warn != nil {
		t.Fatal(warn, err)
	}
	want := []string{"remove data-key.cred.new", "open-old data-key.cred", "systemd-creds", "check-new data-key.cred.new",
		"rename data-key.cred.new data-key.cred", "sync-dir", "overwrite-old"}
	if !reflect.DeepEqual(log, want) {
		t.Errorf("steps:\n%q\nwant\n%q", log, want)
	}
	if e.tool != "/usr/bin/systemd-creds" {
		t.Errorf("tool %q", e.tool)
	}
	if !reflect.DeepEqual(e.args, SealArgs("work", ModeTPM, "/etc/vettid-agent/work/data-key.cred.new")) {
		t.Errorf("args %q", e.args)
	}
	// The key is on standard input and nowhere else.
	if !bytes.Equal(e.stdin, key) {
		t.Error("the key was not on standard input")
	}
	for _, a := range append(append([]string{}, e.args...), e.env...) {
		if strings.Contains(a, string(key)) {
			t.Errorf("the key is in %q", a)
		}
	}
	if !reflect.DeepEqual(e.env, []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}) {
		t.Errorf("env %q", e.env)
	}
}

func TestSealFirstTime(t *testing.T) {
	var log []string
	s := newSealer(&log, fakeFS{}, &execRec{})
	if warn, err := s.Seal("/d", "work", ModeHost, testKey()); err != nil || warn != nil {
		t.Fatal(warn, err)
	}
	for _, l := range log {
		if strings.Contains(l, "overwrite") {
			t.Errorf("an overwrite with no old file: %q", log)
		}
	}
}

// Before the rename a failure leaves the old file and removes the new.
func TestSealFailuresBeforeTheRename(t *testing.T) {
	for _, at := range []string{"check-new data-key.cred.new", "systemd-creds"} {
		t.Run(at, func(t *testing.T) {
			var log []string
			e := &execRec{}
			f := fakeFS{hasOld: true, failAt: at}
			if at == "systemd-creds" {
				e.exit, e.stderr = 1, "Failed to seal\x1b[0m: the TPM said no\n"
			}
			s := newSealer(&log, f, e)
			warn, err := s.Seal("/d", "work", ModeTPM, testKey())
			if err == nil || warn != nil {
				t.Fatalf("%v %v", warn, err)
			}
			last := log[len(log)-2:]
			if last[0] != "remove data-key.cred.new" || last[1] != "close-old" {
				t.Errorf("cleanup: %q", log)
			}
			for _, l := range log {
				if strings.HasPrefix(l, "rename") || l == "overwrite-old" {
					t.Errorf("%q ran", l)
				}
			}
			var se *SealError
			if at == "systemd-creds" && (!errors.As(err, &se) || se.Text != "Failed to seal[0m: the TPM said no") {
				t.Errorf("error %#v", err)
			}
		})
	}
}

func TestSealRenameFailureKeepsOld(t *testing.T) {
	var log []string
	s := newSealer(&log, fakeFS{hasOld: true, failAt: "rename data-key.cred.new data-key.cred"}, &execRec{})
	if _, err := s.Seal("/d", "work", ModeTPM, testKey()); err == nil {
		t.Fatal("no error")
	}
	for _, l := range log {
		if l == "overwrite-old" {
			t.Error("the old bytes were overwritten though the new file is not in place")
		}
	}
}

func TestSealStopsBeforeTheToolWhenTheOldCannotBeHeld(t *testing.T) {
	for _, at := range []string{"remove data-key.cred.new", "open-old data-key.cred"} {
		var log []string
		s := newSealer(&log, fakeFS{failAt: at}, &execRec{})
		if _, err := s.Seal("/d", "work", ModeTPM, testKey()); err == nil {
			t.Fatalf("%s: no error", at)
		}
		for _, l := range log {
			if l == "systemd-creds" {
				t.Errorf("%s: the tool ran", at)
			}
		}
	}
}

// After the rename a failed overwrite is a warning, not a failure.
func TestSealOverwriteFailureIsAWarning(t *testing.T) {
	var log []string
	s := newSealer(&log, fakeFS{hasOld: true, failAt: "overwrite-old"}, &execRec{})
	warn, err := s.Seal("/d", "work", ModeTPM, testKey())
	if err != nil || warn == nil {
		t.Fatalf("warn %v err %v", warn, err)
	}
}

func TestSealRefusesAShortKey(t *testing.T) {
	var log []string
	s := newSealer(&log, fakeFS{}, &execRec{})
	if _, err := s.Seal("/d", "work", ModeTPM, make([]byte, 31)); err == nil || len(log) != 0 {
		t.Errorf("%v %q", err, log)
	}
}

func TestSealToolCouldNotRun(t *testing.T) {
	var log []string
	e := &execRec{err: errors.New("exec format error")}
	s := newSealer(&log, fakeFS{}, e)
	if _, err := s.Seal("/d", "work", ModeTPM, testKey()); err == nil || !strings.Contains(err.Error(), "could not be run") {
		t.Errorf("%v", err)
	}
	s.Tool = func() (string, error) { return "", errors.New("not found") }
	if _, err := s.Seal("/d", "work", ModeTPM, testKey()); err == nil {
		t.Error("no error without the tool")
	}
}

func TestCleanText(t *testing.T) {
	if got := cleanText("a\x00b\x1bc\nd\te"); got != "abc d e" {
		t.Errorf("%q", got)
	}
	if got := cleanText(strings.Repeat("x", 5000)); len(got) > maxErrText+3 {
		t.Errorf("%d", len(got))
	}
	if cleanText("  \n") == "" {
		t.Error("empty text")
	}
}

func TestHasTPM2RunsTheVerb(t *testing.T) {
	var log []string
	e := &execRec{}
	s := newSealer(&log, fakeFS{}, e)
	k, err := s.HasTPM2()
	if err != nil || k != TPMUnreadable || !reflect.DeepEqual(e.args, []string{"has-tpm2"}) || e.stdin != nil && len(e.stdin) != 0 {
		t.Errorf("%v %v %q", k, err, e.args)
	}
}

// The real file steps, on a throwaway folder, with a fake tool that writes
// what systemd-creds would.
func TestSealRealFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(_ context.Context, _ string, args, _ []string, stdin []byte) ([]byte, []byte, int, error) {
		out := args[len(args)-1]
		return nil, nil, 0, os.WriteFile(out, []byte("SEALED:"+string(stdin[:4])), 0o644)
	}
	s := &Sealer{Exec: write, Tool: func() (string, error) { return "/x", nil }}
	if err := os.WriteFile(filepath.Join(dir, CredFile), []byte("OLD-SEALED-BYTES"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A leftover, and a hard link to the old file, which a held descriptor overwrites.
	if err := os.WriteFile(filepath.Join(dir, CredNew), []byte("leftover"), 0o600); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(t.TempDir(), "old-link")
	if err := os.Link(filepath.Join(dir, CredFile), keep); err != nil {
		t.Skip("no hard links")
	}
	if warn, err := s.Seal(dir, "work", ModeHost, testKey()); err != nil || warn != nil {
		t.Fatal(warn, err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, CredFile))
	if string(got) != "SEALED:\xa5\xa5\xa5\xa5" {
		t.Errorf("data-key.cred is %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, CredNew)); !os.IsNotExist(err) {
		t.Error("data-key.cred.new is left")
	}
	st, _ := os.Stat(filepath.Join(dir, CredFile))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	// The old inode's bytes, through the link kept to it, are zeros.
	old, _ := os.ReadFile(keep)
	if !bytes.Equal(old, make([]byte, len("OLD-SEALED-BYTES"))) {
		t.Errorf("the old bytes: %q", old)
	}
}

