//go:build linux

package main

// The elevated pair's and forget's key steps on Linux (AGENT-LINUX-RUNTIME
// §5; AGENT-PLAN §4.2, "In the separate-account mode"; A5.6). Both run as
// root, without the service (which they stop first), under the pairing's
// lock:
//
//	pair:   lock; is there a pairing? (state-wipe --check, as the connector's
//	        account; none of it is seen by root); with one and no --restart,
//	        refused before anything is touched; the TPM check; stop the
//	        socket and the service together; with --restart, state-wipe;
//	        a new key, sealed; reset-failed; restart the service. The
//	        console exchange with it (A3.10a) follows, in pair.go.
//	forget: lock; stop; state-wipe; the TPM check; a placeholder sealed in
//	        place of the key; reset-failed; start the socket only.
//
// Root never opens a path inside the state folder: state-wipe does, started
// through a uid and gid drop to the connector's account.

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/syscred"
)

func init() {
	pairKeyStep = func(n string, restart bool, out io.Writer) (bool, int) {
		if !runningAsRoot() {
			return false, 0 // the service refuses it, with the text for it
		}
		syscall.Umask(0o077)
		return true, newKeyOps().pair(n, restart, out)
	}
	forgetKeyStep = func(n string, out, errOut io.Writer) (bool, int) {
		if !runningAsRoot() {
			return false, 0
		}
		syscall.Umask(0o077)
		return true, newKeyOps().forget(n, out, errOut)
	}
}

// runningAsRoot is strict: the real and the effective uid are both 0. (The
// sudo wrapper and the administrator checks come with a later part of A5.6.)
func runningAsRoot() bool { return os.Getuid() == 0 && os.Geteuid() == 0 }

// Texts of the elevated steps. All are NEW (chosen; not in the spec).
const (
	textNotInstalled  = "This pairing is not installed on this computer: its configuration can't be read. Nothing was changed."
	textKeyBusy       = "Another elevated command is running for this pairing. Nothing was changed."
	textAlreadyPaired = "This connector is already paired with a vault (its state folder holds a pairing, finished or not). To pair it again, run `vettid-agent pair --name %s --restart`, and remove the old pairing on your phone. Nothing was changed."
	textForgotten     = "Forgotten: this connector's keys and state are deleted. Remove the agent on your phone too."
)

// keyOps is what the elevated steps use; tests replace its parts.
type keyOps struct {
	readConfig func(n string) (channel.ServiceConfig, error)
	configDir  func(n string) string
	lock       func(n string) (func(), error)
	systemctl  func(args ...string) error
	// wipe runs state-wipe as the connector's account and returns its
	// answer line.
	wipe   func(n string, cfg channel.ServiceConfig, check bool) (string, error)
	sealer *syscred.Sealer
	random func([]byte) error
}

func newKeyOps() *keyOps {
	k := &keyOps{
		readConfig: channel.ReadServiceConfig,
		configDir:  channel.ConfigDir,
		sealer:     &syscred.Sealer{},
		random:     func(b []byte) error { _, err := io.ReadFull(rand.Reader, b); return err },
	}
	k.lock = k.takeLock
	k.systemctl = runSystemctl
	k.wipe = wipeAsConnector
	return k
}

// unitsOf are the connector's socket and service units of pairing n.
func unitsOf(n string) (socket, service string) {
	return install.ConnectorSocketUnit(n), install.ConnectorServiceUnit(n)
}

func (k *keyOps) pair(n string, restart bool, out io.Writer) int {
	say := func(format string, a ...any) { fmt.Fprintf(out, format+"\n", a...) }
	fail := func(text string) int {
		say("vettid-agent pair: %s", text)
		return 1
	}
	cfg, err := k.readConfig(n)
	if err != nil {
		return fail(textNotInstalled)
	}
	unlock, err := k.lock(n)
	if err != nil {
		return fail(err.Error())
	}
	defer unlock()

	// Is there a pairing? Asked of state-wipe, as the connector's account.
	res, err := k.wipe(n, cfg, true)
	if err != nil {
		return fail(fmt.Sprintf("the state folder could not be checked, so nothing was changed: %v", err))
	}
	if res != wipeNone && !restart {
		return fail(fmt.Sprintf(textAlreadyPaired, n))
	}
	// The TPM check, before anything is touched (chosen; not in the spec:
	// §5 puts it after the state is deleted, where a failure would have
	// discarded the pairing and made no new key).
	mode, text := k.mode(n, cfg)
	if text != "" {
		return fail(text)
	}
	socket, service := unitsOf(n)
	if err := k.systemctl("stop", "--", socket, service); err != nil {
		return fail(fmt.Sprintf("the connector could not be stopped, so nothing was changed: %v", err))
	}
	if restart && res != wipeNone {
		if got, err := k.wipe(n, cfg, false); err != nil || got != wipeWiped {
			return fail(fmt.Sprintf("the old state could not be removed: %v. The connector is stopped; run the command again.", errOr(err, got)))
		}
	}
	if text := k.sealNew(n, mode, out); text != "" {
		return fail(text)
	}
	k.resetFailed(n, out)
	if err := k.systemctl("restart", "--", service); err != nil {
		return fail(fmt.Sprintf("the new key is sealed, but the connector could not be started: %v", err))
	}
	return 0
}

func errOr(err error, got string) error {
	if err != nil {
		return err
	}
	return fmt.Errorf("it answered %q", got)
}

func (k *keyOps) forget(n string, out, errOut io.Writer) int {
	say := func(format string, a ...any) { fmt.Fprintf(out, format+"\n", a...) }
	fail := func(text string) int {
		fmt.Fprintf(errOut, "vettid-agent forget: %s\n", text)
		return 1
	}
	cfg, err := k.readConfig(n)
	if err != nil {
		return fail(textNotInstalled)
	}
	unlock, err := k.lock(n)
	if err != nil {
		return fail(err.Error())
	}
	defer unlock()
	socket, service := unitsOf(n)
	if err := k.systemctl("stop", "--", socket, service); err != nil {
		return fail(fmt.Sprintf("the connector could not be stopped, so nothing was changed: %v", err))
	}
	res, err := k.wipe(n, cfg, false)
	if err != nil {
		// Nothing was deleted: the pairing stays as it was and forget can
		// be tried again. The channel is given back.
		_ = k.systemctl("start", "--", socket)
		return fail(fmt.Sprintf("the pairing could not be forgotten, and is kept so that forget can be tried again: %v", err))
	}
	// The state is gone. The placeholder replaces the key.
	mode, text := k.mode(n, cfg)
	if text != "" {
		return fail("the state is deleted, but the key could not be replaced, and the connector stays stopped: " + text)
	}
	if text := k.sealNew(n, mode, out); text != "" {
		return fail("the state is deleted, but the key could not be replaced, and the connector stays stopped: " + text)
	}
	k.resetFailed(n, out)
	if err := k.systemctl("start", "--", socket); err != nil {
		return fail(fmt.Sprintf("the pairing is forgotten, but the connector's channel could not be started: %v", err))
	}
	if res == wipeNone {
		say("%s", textNothingToForget)
	} else {
		say("%s", textForgotten)
	}
	return 0
}

// mode decides what the key is sealed to (syscred.DecidePair), or the text
// that stops the command.
func (k *keyOps) mode(n string, cfg channel.ServiceConfig) (syscred.Mode, string) {
	kind := syscred.TPMUnreadable
	if !cfg.NoTPM {
		var err error
		kind, err = k.sealer.HasTPM2()
		if err != nil {
			return 0, syscred.TextUnreadable
		}
	}
	v := syscred.DecidePair(cfg.NoTPM, kind, func() error {
		key := make([]byte, 32)
		defer clear(key)
		if err := k.random(key); err != nil {
			return err
		}
		return k.sealer.Trial(n, key)
	})
	return v.Mode, v.Stop
}

// sealNew seals a new random key (the pairing's, or forget's placeholder)
// and zeroes it. It returns the text that stops the command, or "".
func (k *keyOps) sealNew(n string, mode syscred.Mode, out io.Writer) string {
	key := make([]byte, 32)
	defer clear(key)
	if err := k.random(key); err != nil {
		return "a new key could not be made"
	}
	warn, err := k.sealer.Seal(k.configDir(n), n, mode, key)
	if err != nil {
		var se *syscred.SealError
		if errors.As(err, &se) {
			if mode == syscred.ModeTPM {
				return syscred.TextSealFailed(se.Text)
			}
			return "systemd could not seal the connector's key: " + se.Text
		}
		return "the connector's key could not be sealed: " + err.Error()
	}
	if warn != nil {
		fmt.Fprintf(out, "Note: %v. The new key is in place.\n", warn)
	}
	return ""
}

// resetFailed clears a failed state on both units, so that the next start
// is not refused for the earlier ones (§4, "When the service can't
// start"). It is best effort: a unit that is not failed has nothing to
// clear.
func (k *keyOps) resetFailed(n string, out io.Writer) {
	socket, service := unitsOf(n)
	if err := k.systemctl("reset-failed", "--", socket, service); err != nil {
		fmt.Fprintf(out, "Note: the units' failed state could not be cleared: %v\n", err)
	}
}

// takeLock takes the pairing's lock: /etc/vettid-agent/<n>/lock, root's,
// mode 0600, made here if install did not (chosen; not in the spec: the
// file's creation is install's, a later part). The lock is held until the
// returned function runs, or the process ends.
func (k *keyOps) takeLock(n string) (func(), error) {
	dir := k.configDir(n)
	if err := channel.CheckRootFolders(dir); err != nil {
		return nil, fmt.Errorf("the configuration folder is not safe to use: %v", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("the lock can't be opened: %v", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 {
		f.Close()
		return nil, errors.New("the lock is not a file of root's")
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, fmt.Errorf("the lock's mode can't be set: %v", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.New(textKeyBusy)
		}
		return nil, fmt.Errorf("the lock can't be taken: %v", err)
	}
	return func() { f.Close() }, nil
}

// systemctlTimeout bounds one systemctl run.
const systemctlTimeout = 2 * time.Minute

// runSystemctl runs systemctl by absolute path with a fixed environment.
func runSystemctl(args ...string) error {
	path, ok := systemctlPath()
	if !ok {
		return errors.New("systemctl was not found")
	}
	ctx, cancel := context.WithTimeout(context.Background(), systemctlTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, path, args...)
	c.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	c.Dir = "/"
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %s", args[0], boundedText(string(out)))
	}
	return nil
}

// boundedText is a command's output on one line, without control
// characters, at most 300 bytes.
func boundedText(s string) string {
	s = strings.Join(strings.Fields(pairing.Sanitize(s)), " ")
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "..."
	}
	if s == "" {
		return "it gave no reason"
	}
	return s
}

// stateWipeCommand is the program, arguments and environment that run
// `state-wipe`; tests replace it.
var stateWipeCommand = func(n string, check bool) (string, []string, []string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", nil, nil, err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	// The connector's account will run it: it must be root's, in folders
	// only root can change.
	var st unix.Stat_t
	if err := unix.Stat(exe, &st); err != nil || st.Uid != 0 || st.Mode&0o022 != 0 || channel.CheckRootFolders(filepath.Dir(exe)) != nil {
		return "", nil, nil, errors.New("this program is not root's, in a folder only root can change: run it from its installed place")
	}
	args := []string{"state-wipe", "--name", n}
	if check {
		args = append(args, "--check")
	}
	return exe, args, []string{"LC_ALL=C"}, nil
}

// wipeAsConnector runs state-wipe as pairing n's connector account: the
// uid and gid of the account, the supplementary groups reset to none (Go's
// Credential does setgroups, setgid and setuid in that order in the child,
// before it runs the program), no environment, no terminal, the folder "/"
// (AGENT-LINUX-RUNTIME §8). The program checks it was dropped.
func wipeAsConnector(n string, cfg channel.ServiceConfig, check bool) (string, error) {
	u, err := user.Lookup(channel.ConnectorUser(n))
	if err != nil {
		return "", errors.New("the connector's account does not exist")
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 || gid == 0 || uint32(uid) != cfg.ConnectorUID {
		return "", errors.New("the connector's account is not the one its configuration names")
	}
	exe, args, env, err := stateWipeCommand(n, check)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, exe, args...)
	c.Env = env
	c.Dir = "/"
	c.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}},
		Setsid:     true,
	}
	var stdout, stderr limitedBuffer
	c.Stdout, c.Stderr = &stdout, &stderr
	if err := c.Run(); err != nil {
		text := strings.TrimPrefix(boundedText(stderr.String()), "vettid-agent state-wipe: ")
		return "", errors.New(text)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	switch last := lines[len(lines)-1]; last {
	case wipeNone, wipePresent, wipeWiped:
		return last, nil
	}
	return "", errors.New("state-wipe gave no answer this program reads")
}

// limitedBuffer keeps the first 8 KiB written to it.
type limitedBuffer struct{ b []byte }

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := 8<<10 - len(l.b); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		l.b = append(l.b, p[:room]...)
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string { return string(l.b) }
