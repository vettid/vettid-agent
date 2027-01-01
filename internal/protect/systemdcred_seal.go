//go:build !windows

package protect

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/vettid/vettid-agent/internal/state"
	"github.com/vettid/vettid-agent/internal/syscred"
)

// Sealing the data key as a systemd credential (AGENT-LINUX-RUNTIME §5;
// AGENT-PLAN §4.2, "In the separate-account mode"). It is root's side of
// the systemd-cred protector (systemdcred.go reads the unsealed key). It
// lives in this package because it handles key bytes: the key is made
// here, from the system's random source, goes to `systemd-creds encrypt`
// on standard input (never in an argument or the environment), and is
// zeroed here, so the commands that call it never hold it. What holds no
// key (parsing `has-tpm2`, the install and pair decisions) is in
// internal/syscred.

// SealedCredFile and SealedCredNew are the sealed key's file names in the pairing's
// configuration folder (AGENT-LINUX-RUNTIME §2).
const (
	SealedCredFile = "data-key.cred"
	SealedCredNew  = "data-key.cred.new"
)

// credToolPaths are where systemd-creds is, tried in order; there is no PATH
// search.
var credToolPaths = []string{"/usr/bin/systemd-creds", "/bin/systemd-creds"}

// credFixedEnv is the tool's whole environment.
var credFixedEnv = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}

// credWaitDelay is how long after the timeout the tool's output pipes may
// stay open.
var credWaitDelay = 2 * time.Second

// credRunTimeout bounds one run of the tool.
const credRunTimeout = 60 * time.Second

// maxSealedCred bounds a sealed credential: a 32-byte key sealed with a
// TPM 2.0 is well under a kilobyte.
const maxSealedCred = 64 << 10

// maxCredErrText bounds the tool's error text that is shown.
const maxCredErrText = 1024

// CredSealArgs is the argument list of `systemd-creds encrypt` for pairing n
// (AGENT-LINUX-RUNTIME §5): the key is read from standard input (`-`),
// and the sealed credential written to out ("-" is standard output, for
// the trial seal). No PCRs and no signed-PCR public key are bound, so a
// firmware or Secure Boot update, or PCR 11 changing, does not lose the key.
func CredSealArgs(n string, mode syscred.Mode, out string) []string {
	with := "host+tpm2"
	if mode == syscred.ModeHost {
		with = "host"
	}
	return []string{
		"encrypt",
		"--name=" + CredentialName(n),
		"--with-key=" + with,
		"--tpm2-pcrs=",
		"--tpm2-public-key=",
		"-",
		out,
	}
}

// CredExecFunc runs the tool with args, the fixed environment and stdin, and
// returns its standard output and error and its exit code. err is set
// only when the tool could not be run or was cut off, not for a non-zero
// exit.
type CredExecFunc func(ctx context.Context, tool string, args, env []string, stdin []byte) (stdout, stderr []byte, exit int, err error)

// CredFS is what the sealing sequence does to files; tests record it.
type CredFS interface {
	// Remove deletes path; a missing path is not an error.
	Remove(path string) error
	// OpenOld holds the old sealed file if there is one (nil, nil if not).
	OpenOld(path string) (CredOld, error)
	// CheckNew checks the new sealed file (a regular file, one link, owned
	// by root), sets its mode to 0600 and syncs it.
	CheckNew(path string) error
	Rename(from, to string) error
	SyncDir(dir string) error
}

// CredOld is the held old sealed file.
type CredOld interface {
	// Overwrite writes zeros over the file's bytes, syncs and closes it.
	Overwrite() error
	Close() error
}

// CredSealer seals keys. The zero value uses the system.
type CredSealer struct {
	Exec CredExecFunc
	FS   CredFS
	// Tool gives the tool's path.
	Tool func() (string, error)
	// Systemd gives the systemd version's number (0: not known); nil reads
	// it with `systemctl --version`. A report of `has-tpm2` is read by it
	// (systemd 252 and 253 print no libraries line).
	Systemd func() int
	// Rand fills a key with random bytes; nil is the system's source
	// (getrandom). Tests replace it.
	Rand func([]byte) error
}

func (s *CredSealer) fill(b []byte) error {
	if s.Rand != nil {
		return s.Rand(b)
	}
	_, err := io.ReadFull(rand.Reader, b)
	return err
}

// SealNew makes a new random data key, seals it as pairing n's credential
// in dir (see seal for the order), and zeroes it. It is for the pairing's
// new key and for the placeholder that stands in the key's place after
// forget and at install.
func (s *CredSealer) SealNew(dir, n string, mode syscred.Mode) (warn, err error) {
	key := make([]byte, state.DataKeyLen)
	defer clear(key)
	if err := s.fill(key); err != nil {
		return nil, errors.New("a new key could not be made")
	}
	return s.seal(dir, n, mode, key)
}

// Trial seals a throwaway random key to the TPM, to standard output, and
// drops the result: it says whether the TPM works. The key is zeroed.
func (s *CredSealer) Trial(n string) error {
	key := make([]byte, state.DataKeyLen)
	defer clear(key)
	if err := s.fill(key); err != nil {
		return errors.New("a new key could not be made")
	}
	_, err := s.run(CredSealArgs(n, syscred.ModeTPM, "-"), key)
	return err
}

// TrialTPM is Trial with the TPM alone (--with-key=tpm2): no host key is
// read or made, so a seal that fails says something about the TPM and only
// about it, and the trial creates nothing on the computer (chosen; not in
// the spec).
func (s *CredSealer) TrialTPM(n string) error {
	key := make([]byte, state.DataKeyLen)
	defer clear(key)
	if err := s.fill(key); err != nil {
		return errors.New("a new key could not be made")
	}
	_, err := s.run(CredTrialTPMArgs(n), key)
	return err
}

// CredTrialTPMArgs is the argument list of TrialTPM: the key on standard
// input, the sealed result to standard output, sealed to the TPM alone.
func CredTrialTPMArgs(n string) []string {
	a := CredSealArgs(n, syscred.ModeTPM, "-")
	a[2] = "--with-key=tpm2"
	return a
}

// credSystemctlPaths are where systemctl is, tried in order.
var credSystemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}

// systemdVersion is the systemd version's number, or 0 when it can't be read.
func (s *CredSealer) systemdVersion() int {
	if s.Systemd != nil {
		return s.Systemd()
	}
	tool, err := findCredTool(credSystemctlPaths)
	if err != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), credRunTimeout)
	defer cancel()
	out, _, exit, err := s.exec()(ctx, tool, []string{"--version"}, credFixedEnv, nil)
	if err != nil || exit != 0 {
		return 0
	}
	n, _ := syscred.ParseSystemdVersion(string(out))
	return n
}

func (s *CredSealer) exec() CredExecFunc {
	if s.Exec != nil {
		return s.Exec
	}
	return credRealExec
}

func (s *CredSealer) fs() CredFS {
	if s.FS != nil {
		return s.FS
	}
	return credRealFS{}
}

func (s *CredSealer) tool() (string, error) {
	if s.Tool != nil {
		return s.Tool()
	}
	return findCredTool(credToolPaths)
}

// CredNotDurableError: the new sealed key is in place, and syncing the
// folder failed, so it may not survive a crash. It is not "could not be
// sealed".
type CredNotDurableError struct{ Err error }

func (e *CredNotDurableError) Error() string {
	return "the folder could not be synced after the sealed key was put in place: " + e.Err.Error()
}

func (e *CredNotDurableError) Unwrap() error { return e.Err }

// CredSealError is a failed run of systemd-creds; Text is the tool's own
// error text, bounded and with control characters removed.
type CredSealError struct{ Text string }

func (e *CredSealError) Error() string { return "systemd-creds: " + e.Text }

func (s *CredSealer) run(args []string, stdin []byte) (stdout []byte, err error) {
	tool, err := s.tool()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), credRunTimeout)
	defer cancel()
	out, errOut, exit, err := s.exec()(ctx, tool, args, credFixedEnv, stdin)
	if err != nil {
		return nil, fmt.Errorf("systemd-creds could not be run: %w", err)
	}
	if exit != 0 {
		return nil, &CredSealError{Text: credCleanText(string(errOut))}
	}
	return out, nil
}

// credCleanText bounds the tool's text, keeps its printable characters and
// puts its lines on one.
func credCleanText(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxCredErrText {
		s = strings.ToValidUTF8(s[:maxCredErrText], "") + "..."
	}
	if s == "" {
		s = "it gave no reason"
	}
	return s
}

// HasTPM2 runs `systemd-creds has-tpm2` and classifies what it says.
func (s *CredSealer) HasTPM2() (syscred.Kind, error) {
	tool, err := s.tool()
	if err != nil {
		return syscred.TPMUnreadable, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), credRunTimeout)
	defer cancel()
	out, _, exit, err := s.exec()(ctx, tool, []string{"has-tpm2"}, credFixedEnv, nil)
	if err != nil {
		return syscred.TPMUnreadable, fmt.Errorf("systemd-creds could not be run: %w", err)
	}
	return syscred.ClassifyHasTPM2Systemd(string(out), exit, s.systemdVersion()), nil
}

// seal seals key as pairing n's credential in dir, in this order:
//
//  1. a leftover data-key.cred.new is removed;
//  2. the old data-key.cred, if there is one, is opened and held;
//  3. systemd-creds writes data-key.cred.new, the key on standard input;
//  4. the new file is checked, opened and synced;
//  5. it is renamed over data-key.cred and the folder synced, so the
//     credential is never missing, even if the command stops midway;
//  6. the old file's bytes are overwritten through the descriptor held
//     since step 2. That is a best effort: on a copy-on-write file system
//     or an SSD the old bytes can survive, and a sealed key alone opens
//     nothing without the TPM (or, with --no-tpm, the host key). Its
//     failure is returned as warn, not err: the new key is in place.
//
// Before the rename, any failure leaves the old file as it was and removes
// the new one. The caller clears key.
func (s *CredSealer) seal(dir, n string, mode syscred.Mode, key []byte) (warn, err error) {
	if len(key) != 32 {
		return nil, errors.New("the data key is not 32 bytes")
	}
	fs := s.fs()
	path, newPath := filepath.Join(dir, SealedCredFile), filepath.Join(dir, SealedCredNew)
	if err := fs.Remove(newPath); err != nil {
		return nil, fmt.Errorf("a leftover %s could not be removed: %w", SealedCredNew, err)
	}
	old, err := fs.OpenOld(path)
	if err != nil {
		return nil, fmt.Errorf("the old sealed key can't be opened: %w", err)
	}
	cleanup := func() {
		_ = fs.Remove(newPath)
		if old != nil {
			_ = old.Close()
		}
	}
	if _, err := s.run(CredSealArgs(n, mode, newPath), key); err != nil {
		cleanup()
		return nil, err
	}
	if err := fs.CheckNew(newPath); err != nil {
		cleanup()
		return nil, fmt.Errorf("the sealed key is not as expected: %w", err)
	}
	if err := fs.Rename(newPath, path); err != nil {
		cleanup()
		return nil, fmt.Errorf("the sealed key could not be put in place: %w", err)
	}
	if err := fs.SyncDir(dir); err != nil {
		// In place, but maybe not durable: the new key is what the next
		// start loads, and the old bytes are left alone until it is.
		if old != nil {
			_ = old.Close()
			// Not overwritten, and a rerun would hold the new file as the
			// old one: say that the old bytes may remain.
			warn = fmt.Errorf("the old sealed key's bytes were not overwritten, because the folder could not be synced")
		}
		return warn, &CredNotDurableError{Err: err}
	}
	if old != nil {
		if err := old.Overwrite(); err != nil {
			warn = fmt.Errorf("the old sealed key's bytes could not be overwritten: %w", err)
			_ = old.Close()
		}
	}
	return warn, nil
}

// credRealExec runs the tool.
func credRealExec(ctx context.Context, tool string, args, env []string, stdin []byte) ([]byte, []byte, int, error) {
	c := exec.CommandContext(ctx, tool, args...)
	c.Env = env
	c.Dir = "/"
	// A program the tool started that keeps its output open is cut off
	// after the timeout, and does not hold this command (chosen; not in the
	// spec).
	c.WaitDelay = credWaitDelay
	if stdin != nil {
		c.Stdin = bytes.NewReader(stdin)
	}
	var out, errOut credLimited
	c.Stdout, c.Stderr = &out, &errOut
	err := c.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return out.b, errOut.b, 0, nil
	case errors.As(err, &ee) && ee.Exited():
		return out.b, errOut.b, ee.ExitCode(), nil
	}
	return nil, nil, 0, err
}

// credLimited keeps the first 64 KiB written to it and drops the rest.
type credLimited struct{ b []byte }

func (l *credLimited) Write(p []byte) (int, error) {
	if room := 64<<10 - len(l.b); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		l.b = append(l.b, p[:room]...)
	}
	return len(p), nil
}

var _ io.Writer = (*credLimited)(nil)

func findCredTool(paths []string) (string, error) {
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			if err := checkCredToolOwner(p); err != nil {
				return "", err
			}
			return p, nil
		}
	}
	return "", errors.New("systemd-creds was not found in /usr/bin or /bin")
}
