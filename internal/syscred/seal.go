package syscred

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// CredFile and CredNew are the sealed key's file names in the pairing's
// configuration folder (AGENT-LINUX-RUNTIME §2).
const (
	CredFile = "data-key.cred"
	CredNew  = "data-key.cred.new"
)

// CredentialName is the credential's name for pairing n (the same string
// internal/protect reads it under).
func CredentialName(n string) string { return "vettid-" + n + "-data-key" }

// toolPaths are where systemd-creds is, tried in order; there is no PATH
// search.
var toolPaths = []string{"/usr/bin/systemd-creds", "/bin/systemd-creds"}

// fixedEnv is the tool's whole environment.
var fixedEnv = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}

// runTimeout bounds one run of the tool.
const runTimeout = 60 * time.Second

// maxCredFile bounds a sealed credential: a 32-byte key sealed with a
// TPM 2.0 is well under a kilobyte.
const maxCredFile = 64 << 10

// maxErrText bounds the tool's error text that is shown.
const maxErrText = 1024

// SealArgs is the argument list of `systemd-creds encrypt` for pairing n
// (AGENT-LINUX-RUNTIME §5): the key is read from standard input (`-`),
// and the sealed credential written to out ("-" is standard output, for
// the trial seal). No PCRs and no signed-PCR public key are bound, so a
// firmware or Secure Boot update, or PCR 11 changing, does not lose the key.
func SealArgs(n string, mode Mode, out string) []string {
	with := "host+tpm2"
	if mode == ModeHost {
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

// ExecFunc runs the tool with args, the fixed environment and stdin, and
// returns its standard output and error and its exit code. err is set
// only when the tool could not be run or was cut off, not for a non-zero
// exit.
type ExecFunc func(ctx context.Context, tool string, args, env []string, stdin []byte) (stdout, stderr []byte, exit int, err error)

// FS is what the sealing sequence does to files; tests record it.
type FS interface {
	// Remove deletes path; a missing path is not an error.
	Remove(path string) error
	// OpenOld holds the old sealed file if there is one (nil, nil if not).
	OpenOld(path string) (Old, error)
	// CheckNew checks the new sealed file (a regular file, one link, owned
	// by root), sets its mode to 0600 and syncs it.
	CheckNew(path string) error
	Rename(from, to string) error
	SyncDir(dir string) error
}

// Old is the held old sealed file.
type Old interface {
	// Overwrite writes zeros over the file's bytes, syncs and closes it.
	Overwrite() error
	Close() error
}

// Sealer seals keys. The zero value uses the system.
type Sealer struct {
	Exec ExecFunc
	FS   FS
	// Tool gives the tool's path.
	Tool func() (string, error)
}

func (s *Sealer) exec() ExecFunc {
	if s.Exec != nil {
		return s.Exec
	}
	return realExec
}

func (s *Sealer) fs() FS {
	if s.FS != nil {
		return s.FS
	}
	return realFS{}
}

func (s *Sealer) tool() (string, error) {
	if s.Tool != nil {
		return s.Tool()
	}
	return findTool(toolPaths)
}

// SealError is a failed run of systemd-creds; Text is the tool's own
// error text, bounded and with control characters removed.
type SealError struct{ Text string }

func (e *SealError) Error() string { return "systemd-creds: " + e.Text }

func (s *Sealer) run(args []string, stdin []byte) (stdout []byte, err error) {
	tool, err := s.tool()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	out, errOut, exit, err := s.exec()(ctx, tool, args, fixedEnv, stdin)
	if err != nil {
		return nil, fmt.Errorf("systemd-creds could not be run: %w", err)
	}
	if exit != 0 {
		return nil, &SealError{Text: cleanText(string(errOut))}
	}
	return out, nil
}

// cleanText bounds the tool's text, keeps its printable characters and
// puts its lines on one.
func cleanText(s string) string {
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
	if len(s) > maxErrText {
		s = strings.ToValidUTF8(s[:maxErrText], "") + "..."
	}
	if s == "" {
		s = "it gave no reason"
	}
	return s
}

// HasTPM2 runs `systemd-creds has-tpm2` and classifies what it says.
func (s *Sealer) HasTPM2() (Kind, error) {
	tool, err := s.tool()
	if err != nil {
		return TPMUnreadable, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	out, _, exit, err := s.exec()(ctx, tool, []string{"has-tpm2"}, fixedEnv, nil)
	if err != nil {
		return TPMUnreadable, fmt.Errorf("systemd-creds could not be run: %w", err)
	}
	return ClassifyHasTPM2(string(out), exit), nil
}

// Trial seals a throwaway key to the TPM, to standard output, and drops
// the result: it says whether the TPM works.
func (s *Sealer) Trial(n string, key []byte) error {
	_, err := s.run(SealArgs(n, ModeTPM, "-"), key)
	return err
}

// Seal seals key as pairing n's credential in dir, in this order:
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
func (s *Sealer) Seal(dir, n string, mode Mode, key []byte) (warn, err error) {
	if len(key) != 32 {
		return nil, errors.New("the data key is not 32 bytes")
	}
	fs := s.fs()
	path, newPath := filepath.Join(dir, CredFile), filepath.Join(dir, CredNew)
	if err := fs.Remove(newPath); err != nil {
		return nil, fmt.Errorf("a leftover %s could not be removed: %w", CredNew, err)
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
	if _, err := s.run(SealArgs(n, mode, newPath), key); err != nil {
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
		}
		return nil, fmt.Errorf("the folder could not be synced after the sealed key was put in place: %w", err)
	}
	if old != nil {
		if err := old.Overwrite(); err != nil {
			warn = fmt.Errorf("the old sealed key's bytes could not be overwritten: %w", err)
			_ = old.Close()
		}
	}
	return warn, nil
}

// realExec runs the tool.
func realExec(ctx context.Context, tool string, args, env []string, stdin []byte) ([]byte, []byte, int, error) {
	c := exec.CommandContext(ctx, tool, args...)
	c.Env = env
	c.Dir = "/"
	if stdin != nil {
		c.Stdin = bytes.NewReader(stdin)
	}
	var out, errOut limited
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

// limited keeps the first 64 KiB written to it and drops the rest.
type limited struct{ b []byte }

func (l *limited) Write(p []byte) (int, error) {
	if room := 64<<10 - len(l.b); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		l.b = append(l.b, p[:room]...)
	}
	return len(p), nil
}

var _ io.Writer = (*limited)(nil)

func findTool(paths []string) (string, error) {
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			if err := checkToolOwner(p); err != nil {
				return "", err
			}
			return p, nil
		}
	}
	return "", errors.New("systemd-creds was not found in /usr/bin or /bin")
}
