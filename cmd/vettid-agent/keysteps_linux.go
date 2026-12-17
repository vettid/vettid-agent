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
//	        socket and the service together; with --restart, state-wipe
//	        (always, whatever the first look found), and without it, a
//	        second look, refusing a pairing that appeared meanwhile; a new
//	        key, sealed; reset-failed; restart the service. The lock is held
//	        through the console exchange with the service (A3.10a, in
//	        pair.go) and given up after it.
//	forget: lock; stop; state-wipe (whatever it says, the key is replaced);
//	        the TPM decision and a placeholder sealed in place of the key;
//	        reset-failed; start the socket only. A failed or partial wipe, or
//	        a failed seal, leaves the units stopped.
//
// Root never opens a path inside the state folder: state-wipe does, started
// through a uid and gid drop to the connector's account.

import (
	"context"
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
	"github.com/vettid/vettid-agent/internal/protect"
)

func init() {
	pairKeyStep = func(n string, restart bool, out io.Writer) (bool, int, func()) {
		if mixedUIDs() {
			fmt.Fprintf(out, "vettid-agent pair: %s\n", textMixedUIDs)
			return true, 1, nil
		}
		if !runningAsRoot() {
			return false, 0, nil // the service refuses it, with the text for it
		}
		syscall.Umask(0o077)
		rc, release := newKeyOps().pair(n, restart, out)
		return true, rc, release
	}
	forgetKeyStep = func(n string, out, errOut io.Writer) (bool, int) {
		if mixedUIDs() {
			fmt.Fprintf(errOut, "vettid-agent forget: %s\n", textMixedUIDs)
			return true, 1
		}
		if !runningAsRoot() {
			return false, 0
		}
		syscall.Umask(0o077)
		return true, newKeyOps().forget(n, out, errOut)
	}
}

// textMixedUIDs is said when the real and the effective uid differ (a
// setuid program, or one that dropped part of its identity): such a caller
// is refused here and never passed to the service, which would take it for
// the account its effective uid names (chosen; not in the spec).
const textMixedUIDs = "This command must run as root alone: its real and effective user ids differ, so it is refused. Run it with `sudo`."

// mixedUIDs reports whether the real and effective uid differ.
func mixedUIDs() bool { return getuid() != geteuid() }

// runningAsRoot is strict: the real and the effective uid are both 0. (The
// sudo wrapper and the administrator checks come with a later part of A5.6.)
func runningAsRoot() bool { return getuid() == 0 && geteuid() == 0 }

// getuid and geteuid are the process's real and effective uid; tests
// replace them.
var (
	getuid  = os.Getuid
	geteuid = os.Geteuid
)

func newKeyOps() *keyOps {
	k := &keyOps{
		readConfig: func(n string) (keyConfig, error) {
			c, err := channel.ReadServiceConfig(n)
			return keyConfig{NoTPM: c.NoTPM, ConnectorUID: c.ConnectorUID}, err
		},
		configDir: channel.ConfigDir,
		sealer:    &protect.CredSealer{},
	}
	k.lock = k.takeLock
	k.systemctl = runSystemctl
	k.wipe = wipeAsConnector
	return k
}

// takeLock takes the pairing's lock: /etc/vettid-agent/<n>/lock, root's,
// mode 0600, made here if install did not (chosen; not in the spec: the
// file's creation is install's, a later part). The lock is held until the
// returned function runs, or the process ends.
func (k *keyOps) takeLock(n string) (func(), error) {
	dir := k.configDir(n)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, errors.New(textNotInstalled)
	}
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

// keyStepTimeout bounds one systemctl run of the elevated key steps (a
// stop or restart may take longer than a status read) (chosen; not in the spec).
const keyStepTimeout = 2 * time.Minute

// runSystemctl runs systemctl by absolute path with a fixed environment.
func runSystemctl(args ...string) error {
	path, ok := systemctlPath()
	if !ok {
		return errors.New("systemctl was not found")
	}
	ctx, cancel := context.WithTimeout(context.Background(), keyStepTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, path, args...)
	c.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	c.Dir = "/"
	c.WaitDelay = systemctlWaitDelay
	var buf limitedBuffer
	c.Stdout, c.Stderr = &buf, &buf
	err := c.Run()
	out := buf.b
	if err != nil {
		return fmt.Errorf("systemctl %s: %s", args[0], boundedText(string(out)))
	}
	return nil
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
func wipeAsConnector(n string, cfg keyConfig, check bool) (string, error) {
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
		// The child does not outlive this command: it is killed if root's
		// command dies before it ends (a race with the thread that
		// started it is the known limit of this setting).
		Pdeathsig: syscall.SIGKILL,
	}
	var stdout, stderr limitedBuffer
	c.Stdout, c.Stderr = &stdout, &stderr
	if err := c.Run(); err != nil {
		text := strings.TrimPrefix(boundedText(stderr.String()), "vettid-agent state-wipe: ")
		var ee *exec.ExitError
		switch {
		case check:
			// A check changes nothing, whatever happened to it.
			return "", errors.New(text)
		case errors.As(err, &ee) && (ee.ExitCode() == wipePartialExit || ee.ExitCode() == wipeNotDurableExit):
			return "", &wipePartialError{err: errors.New(strings.TrimPrefix(text, "PARTIAL: ")), notDurable: ee.ExitCode() == wipeNotDurableExit}
		case errors.As(err, &ee) && ee.Exited() && ee.ExitCode() == 1:
			// A refusal before anything was touched.
			return "", errors.New(text)
		case c.Process == nil:
			// It never ran.
			return "", err
		}
		// Killed, timed out, or an exit code that is not its own: what it
		// did is not known.
		return "", &wipePartialError{err: fmt.Errorf("state-wipe did not end as it should (%v), so what it did is not known", err)}
	}
	res, err := parseWipeAnswer(stdout.String(), check)
	if err != nil && !check {
		return "", &wipePartialError{err: err}
	}
	return res, err
}

// parseWipeAnswer reads state-wipe's last line. "present" is the answer of
// a check and "wiped" of a wipe: the other way round is not an answer.
func parseWipeAnswer(stdout string, check bool) (string, error) {
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	switch last := lines[len(lines)-1]; {
	case last == wipeNone, check && last == wipePresent, !check && last == wipeWiped:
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
