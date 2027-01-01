//go:build !windows

package protect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/syscred"
)

func sealTestKey() []byte { return bytes.Repeat([]byte{0xA5}, 32) }

func TestSealArgs(t *testing.T) {
	want := []string{"encrypt", "--name=vettid-work-data-key", "--with-key=host+tpm2", "--tpm2-pcrs=", "--tpm2-public-key=", "-", "/etc/vettid-agent/work/data-key.cred.new"}
	if got := CredSealArgs("work", syscred.ModeTPM, "/etc/vettid-agent/work/data-key.cred.new"); !reflect.DeepEqual(got, want) {
		t.Errorf("TPM: %q", got)
	}
	want[2] = "--with-key=host"
	if got := CredSealArgs("work", syscred.ModeHost, "/etc/vettid-agent/work/data-key.cred.new"); !reflect.DeepEqual(got, want) {
		t.Errorf("host: %q", got)
	}
	if got := CredSealArgs("a-b", syscred.ModeTPM, "-"); got[1] != "--name=vettid-a-b-data-key" || got[len(got)-1] != "-" || got[len(got)-2] != "-" {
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
func (f fakeFS) OpenOld(p string) (CredOld, error) {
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

func newSealer(log *[]string, f fakeFS, e *execRec) *CredSealer {
	f.log, e.log = log, log
	return &CredSealer{Exec: e.run, FS: f, Tool: func() (string, error) { return "/usr/bin/systemd-creds", nil },
		Systemctl: func() (string, error) { return "", errors.New("no systemctl in tests") }}
}

func TestSealSequence(t *testing.T) {
	var log []string
	e := &execRec{}
	s := newSealer(&log, fakeFS{hasOld: true}, e)
	key := sealTestKey()
	warn, err := s.seal("/etc/vettid-agent/work", "work", syscred.ModeTPM, key)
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
	if !reflect.DeepEqual(e.args, CredSealArgs("work", syscred.ModeTPM, "/etc/vettid-agent/work/data-key.cred.new")) {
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
	if warn, err := s.seal("/d", "work", syscred.ModeHost, sealTestKey()); err != nil || warn != nil {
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
			warn, err := s.seal("/d", "work", syscred.ModeTPM, sealTestKey())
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
			var se *CredSealError
			if at == "systemd-creds" && (!errors.As(err, &se) || se.Text != "Failed to seal[0m: the TPM said no") {
				t.Errorf("error %#v", err)
			}
		})
	}
}

func TestSealRenameFailureKeepsOld(t *testing.T) {
	var log []string
	s := newSealer(&log, fakeFS{hasOld: true, failAt: "rename data-key.cred.new data-key.cred"}, &execRec{})
	if _, err := s.seal("/d", "work", syscred.ModeTPM, sealTestKey()); err == nil {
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
		if _, err := s.seal("/d", "work", syscred.ModeTPM, sealTestKey()); err == nil {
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
	warn, err := s.seal("/d", "work", syscred.ModeTPM, sealTestKey())
	if err != nil || warn == nil {
		t.Fatalf("warn %v err %v", warn, err)
	}
}

func TestSealRefusesAShortKey(t *testing.T) {
	var log []string
	s := newSealer(&log, fakeFS{}, &execRec{})
	if _, err := s.seal("/d", "work", syscred.ModeTPM, make([]byte, 31)); err == nil || len(log) != 0 {
		t.Errorf("%v %q", err, log)
	}
}

func TestSealToolCouldNotRun(t *testing.T) {
	var log []string
	e := &execRec{err: errors.New("exec format error")}
	s := newSealer(&log, fakeFS{}, e)
	if _, err := s.seal("/d", "work", syscred.ModeTPM, sealTestKey()); err == nil || !strings.Contains(err.Error(), "could not be run") {
		t.Errorf("%v", err)
	}
	s.Tool = func() (string, error) { return "", errors.New("not found") }
	if _, err := s.seal("/d", "work", syscred.ModeTPM, sealTestKey()); err == nil {
		t.Error("no error without the tool")
	}
}

func TestCleanText(t *testing.T) {
	if got := credCleanText("a\x00b\x1bc\nd\te"); got != "abc d e" {
		t.Errorf("%q", got)
	}
	if got := credCleanText(strings.Repeat("x", 5000)); len(got) > maxCredErrText+3 {
		t.Errorf("%d", len(got))
	}
	if credCleanText("  \n") == "" {
		t.Error("empty text")
	}
}

func TestHasTPM2RunsTheVerb(t *testing.T) {
	var log []string
	e := &execRec{}
	s := newSealer(&log, fakeFS{}, e)
	s.Systemd = func() int { return 255 }
	k, err := s.HasTPM2()
	if err != nil || k != syscred.TPMUnreadable || !reflect.DeepEqual(e.args, []string{"has-tpm2"}) || e.stdin != nil && len(e.stdin) != 0 {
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
	s := &CredSealer{Exec: write, Tool: func() (string, error) { return "/x", nil }}
	if err := os.WriteFile(filepath.Join(dir, SealedCredFile), []byte("OLD-SEALED-BYTES"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A leftover, and the old file held open from outside, to read what the
	// overwrite leaves through it after the rename.
	if err := os.WriteFile(filepath.Join(dir, SealedCredNew), []byte("leftover"), 0o600); err != nil {
		t.Fatal(err)
	}
	keep, err := os.Open(filepath.Join(dir, SealedCredFile))
	if err != nil {
		t.Fatal(err)
	}
	defer keep.Close()
	if warn, err := s.seal(dir, "work", syscred.ModeHost, sealTestKey()); err != nil || warn != nil {
		t.Fatal(warn, err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, SealedCredFile))
	if string(got) != "SEALED:\xa5\xa5\xa5\xa5" {
		t.Errorf("data-key.cred is %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, SealedCredNew)); !os.IsNotExist(err) {
		t.Error("data-key.cred.new is left")
	}
	st, _ := os.Stat(filepath.Join(dir, SealedCredFile))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	// The old inode's bytes, through the link kept to it, are zeros.
	old, _ := io.ReadAll(keep)
	if !bytes.Equal(old, make([]byte, len("OLD-SEALED-BYTES"))) {
		t.Errorf("the old bytes: %q", old)
	}
}

// SealNew makes the key itself, seals it through standard input, and zeroes
// it; Trial does the same for the throwaway key.
func TestSealNewMakesAndZeroesTheKey(t *testing.T) {
	for _, name := range []string{"seal", "trial", "seal, tool fails", "trial, tool fails"} {
		t.Run(name, func(t *testing.T) {
			var log []string
			e := &execRec{}
			if strings.Contains(name, "fails") {
				e.exit, e.stderr = 1, "no"
			}
			s := newSealer(&log, fakeFS{}, e)
			var made []byte
			s.Rand = func(b []byte) error {
				made = b
				for i := range b {
					b[i] = byte(i + 1)
				}
				return nil
			}
			var err error
			if strings.HasPrefix(name, "trial") {
				err = s.Trial("work")
				if !reflect.DeepEqual(e.args, CredTrialTPMArgs("work")) {
					t.Errorf("args %q", e.args)
				}
			} else {
				_, err = s.SealNew("/d", "work", syscred.ModeHost)
			}
			if strings.Contains(name, "fails") == (err == nil) {
				t.Errorf("err %v", err)
			}
			if len(e.stdin) != 32 || e.stdin[0] != 1 || e.stdin[31] != 32 {
				t.Errorf("the tool was given %d bytes", len(e.stdin))
			}
			if len(made) != 32 || !bytes.Equal(made, make([]byte, 32)) {
				t.Errorf("the key is not zeroed: %x", made)
			}
		})
	}
	// No random bytes: nothing is run.
	var log []string
	s := newSealer(&log, fakeFS{}, &execRec{})
	s.Rand = func([]byte) error { return errors.New("no") }
	if _, err := s.SealNew("/d", "work", syscred.ModeHost); err == nil || len(log) != 0 {
		t.Errorf("%v %q", err, log)
	}
	if err := s.Trial("work"); err == nil || len(log) != 0 {
		t.Errorf("%v %q", err, log)
	}
	// The system's source gives 32 bytes that are not all zero.
	k := make([]byte, 32)
	if err := (&CredSealer{}).fill(k); err != nil || bytes.Equal(k, make([]byte, 32)) {
		t.Errorf("%v", err)
	}
}

// An old file that is not what a sealed key is (two links, too big, not a
// regular file) is not written to: the new key is put in place, and the
// overwrite is reported as not done.
func TestSealRealFilesLeavesAnOddOldFileAlone(t *testing.T) {
	write := func(_ context.Context, _ string, args, _ []string, stdin []byte) ([]byte, []byte, int, error) {
		return nil, nil, 0, os.WriteFile(args[len(args)-1], []byte("SEALED"), 0o644)
	}
	s := &CredSealer{Exec: write, Tool: func() (string, error) { return "/x", nil }}
	for name, set := range map[string]func(t *testing.T, path string) (watch string){
		"two links": func(t *testing.T, path string) string {
			os.WriteFile(path, []byte("OLD-SEALED-BYTES"), 0o600)
			other := filepath.Join(filepath.Dir(path), "other-name")
			if err := os.Link(path, other); err != nil {
				t.Skip("no hard links")
			}
			return other
		},
		"too big": func(t *testing.T, path string) string {
			os.WriteFile(path, bytes.Repeat([]byte("x"), maxSealedCred+1), 0o600)
			l := filepath.Join(filepath.Dir(path), "held")
			os.Link(path, l)
			os.Remove(l)
			return ""
		},
		"a FIFO": func(t *testing.T, path string) string {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Skip("no FIFO")
			}
			return ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, SealedCredFile)
			watch := set(t, path)
			warn, err := s.seal(dir, "work", syscred.ModeHost, sealTestKey())
			if err != nil {
				t.Fatal(err)
			}
			if warn == nil {
				t.Error("no report that the old bytes were not overwritten")
			}
			if got, _ := os.ReadFile(path); string(got) != "SEALED" {
				t.Errorf("the new key is not in place: %q", got)
			}
			if watch != "" {
				if b, _ := os.ReadFile(watch); string(b) != "OLD-SEALED-BYTES" {
					t.Errorf("the odd old file was written to: %q", b)
				}
			}
		})
	}
}

// A folder that can't be synced after the rename is not "could not be
// sealed": the new key is in place, and the error says so by its type.
func TestSealSyncFailureIsNotASealFailure(t *testing.T) {
	var log []string
	s := newSealer(&log, fakeFS{failAt: "sync-dir"}, &execRec{})
	_, err := s.seal("/d", "work", syscred.ModeTPM, sealTestKey())
	var nd *CredNotDurableError
	var se *CredSealError
	if !errors.As(err, &nd) || errors.As(err, &se) {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(log[len(log)-2], "rename") {
		t.Errorf("%q", log)
	}
}

// With an old file held, a failed folder sync leaves its bytes unoverwritten
// and says so (a warning beside the error); with none, there is no warning.
func TestSealSyncFailureWarnsOfTheOldFile(t *testing.T) {
	for _, held := range []bool{true, false} {
		var log []string
		s := newSealer(&log, fakeFS{failAt: "sync-dir", hasOld: held}, &execRec{})
		warn, err := s.seal("/d", "work", syscred.ModeTPM, sealTestKey())
		var nd *CredNotDurableError
		if !errors.As(err, &nd) || (warn != nil) != held {
			t.Errorf("held %v: warn %v err %v", held, warn, err)
		}
	}
}

// The tool's runner does not wait for ever on a program that holds its
// output open.
func TestCredRealExecWaitDelay(t *testing.T) {
	oldD := credWaitDelay
	credWaitDelay = 200 * time.Millisecond
	defer func() { credWaitDelay = oldD }()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	// The shell starts a sleeper that keeps standard output open.
	_, _, _, _ = credRealExec(ctx, sh, []string{"-c", "sleep 30 & sleep 30"}, []string{"PATH=/usr/bin:/bin"}, nil)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("it waited %v", d)
	}
}

// The trial (install and pair) seals to the TPM alone, so that a seal that fails
// is the TPM's failure and no host key is made.
func TestTrialTPMSealsToTheTPMAlone(t *testing.T) {
	want := []string{"encrypt", "--name=vettid-work-data-key", "--with-key=tpm2", "--tpm2-pcrs=", "--tpm2-public-key=", "-", "-"}
	if got := CredTrialTPMArgs("work"); !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
	var log []string
	e := &execRec{}
	s := newSealer(&log, fakeFS{}, e)
	s.Rand = func(b []byte) error { copy(b, sealTestKey()); return nil }
	if err := s.Trial("work"); err != nil || !reflect.DeepEqual(e.args, want) || !bytes.Equal(e.stdin, sealTestKey()) {
		t.Errorf("%v %q", err, e.args)
	}
}

// A report of systemd 252 has no libraries line; the sealer reads the
// version and classifies by it.
func TestHasTPM2ReadsTheSystemdVersion(t *testing.T) {
	report := "partial\n-firmware\n-driver\n+system\n+subsystem\n"
	for _, c := range []struct {
		version int
		want    syscred.Kind
	}{{252, syscred.TPMNone}, {253, syscred.TPMNone}, {254, syscred.TPMUnreadable}, {0, syscred.TPMUnreadable}} {
		exec := func(_ context.Context, _ string, args, _ []string, _ []byte) ([]byte, []byte, int, error) {
			return []byte(report), nil, 3, nil
		}
		s := &CredSealer{Exec: exec, Tool: func() (string, error) { return "/usr/bin/systemd-creds", nil }, Systemd: func() int { return c.version }}
		if k, err := s.HasTPM2(); err != nil || k != c.want {
			t.Errorf("systemd %d: %v %v", c.version, k, err)
		}
	}
}

// With no Systemd hook the version is read with `systemctl --version`; a
// non-zero exit, or output that isn't a version, is "not known" (0).
func TestSystemdVersionFromSystemctl(t *testing.T) {
	for _, c := range []struct {
		out  string
		exit int
		want int
	}{
		{"systemd 252 (252.39-1~deb12u2)\n+PAM +AUDIT\n", 0, 252},
		{"systemd 252 (252.39-1~deb12u2)\n", 1, 0},
		{"systemd 252~rc1 (x)\n", 0, 0},
		{"", 0, 0},
	} {
		var asked []string
		s := &CredSealer{
			Systemctl: func() (string, error) { return "/usr/bin/systemctl", nil },
			Exec: func(_ context.Context, tool string, args, _ []string, _ []byte) ([]byte, []byte, int, error) {
				asked = append(asked, tool+" "+strings.Join(args, " "))
				return []byte(c.out), nil, c.exit, nil
			},
		}
		if got := s.systemdVersion(); got != c.want || !slices.Equal(asked, []string{"/usr/bin/systemctl --version"}) {
			t.Errorf("%q exit %d: %d %q", c.out, c.exit, got, asked)
		}
	}
	// no systemctl: not known, and nothing is run
	s := &CredSealer{Systemctl: func() (string, error) { return "", errors.New("none") },
		Exec: func(context.Context, string, []string, []string, []byte) ([]byte, []byte, int, error) {
			t.Error("ran")
			return nil, nil, 0, nil
		}}
	if got := s.systemdVersion(); got != 0 {
		t.Errorf("%d", got)
	}
}
