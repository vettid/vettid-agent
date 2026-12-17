//go:build linux

package runhelper

// The runner's keyrings (AGENT-LINUX-RUNTIME §9, step 3). Since Linux 5.3
// the user keyring (@u), the user session keyring (@us) and the
// persistent keyring of a uid outlive its processes, so a key one run adds
// would be readable by the next run of the same slot. A sweeper, started
// by the helper as the runner (the launcher's uid drop, no new
// privileges), joins a session keyring of its own, clears @u and @us and
// invalidates the persistent keyring; the helper then confirms from
// /proc/key-users that the uid holds no keys but its own empty keyrings.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// ReasonKeys: the runner's keyrings could not be cleared or confirmed.
const ReasonKeys = "keys"

const (
	keyctlGetPersistent = 22
	keyctlInvalidate    = 21
	keyringUser         = -4 // KEY_SPEC_USER_KEYRING
	keyringUserSession  = -5 // KEY_SPEC_USER_SESSION_KEYRING
	keyringSession      = -3 // KEY_SPEC_SESSION_KEYRING

	// keysBaseline is what a uid holds when nothing of a run is left: its
	// user keyring and its user session keyring, which the kernel makes on
	// demand (measured on Linux 6.8: key-users shows them as two keys).
	keysBaseline = 2

	sweepWait = 10 * time.Second
	gcWait    = 3 * time.Second
)

// RunKeySweep is `vettid-agent run-keysweep`: run by the helper as the
// runner. It exits 0 only when every step worked.
func RunKeySweep() int {
	if unix.Geteuid() == 0 {
		return 2 // never as root
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return 1
	}
	// A session keyring of its own, so nothing it does touches another's.
	// (KEYCTL_JOIN_SESSION_KEYRING with a NULL name, on one thread: the
	// session keyring is the calling thread's.)
	runtime.LockOSThread()
	if _, _, e := syscall.Syscall(syscall.SYS_KEYCTL, unix.KEYCTL_JOIN_SESSION_KEYRING, 0, 0); e != 0 {
		return 1
	}
	for _, k := range []int{keyringUser, keyringUserSession} {
		id, err := unix.KeyctlGetKeyringID(k, true)
		if err != nil {
			return 1
		}
		if _, err := unix.KeyctlInt(unix.KEYCTL_CLEAR, id, 0, 0, 0); err != nil {
			return 1
		}
	}
	// The persistent keyring (made if absent, linked into the session
	// keyring): invalidated. A kernel without them has nothing to clear.
	id, err := unix.KeyctlInt(keyctlGetPersistent, -1, keyringSession, 0, 0)
	switch {
	case err == nil:
		if _, err := unix.KeyctlInt(keyctlInvalidate, id, 0, 0, 0); err != nil {
			return 1
		}
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EOPNOTSUPP):
	default:
		return 1
	}
	return 0
}

// ClearKeys runs the sweeper as the runner and confirms the result from
// /proc/key-users. It returns false when anything is not confirmed.
func ClearKeys(exe string, uid, gid uint32, keyUsers string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), sweepWait)
	defer cancel()
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer null.Close()
	cmd := exec.CommandContext(ctx, exe, "run-keysweep")
	cmd.Args = []string{"vettid-agent", "run-keysweep"}
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}},
		Setsid:     true,
	}
	if err := cmd.Run(); err != nil {
		return false
	}
	return confirmKeys(keyUsers, uid, gcWait)
}

// confirmKeys reads /proc/key-users until the uid's key count is at most
// the baseline (the kernel frees invalidated keys in the background), or
// the wait ends. A uid with no line holds no keys.
func confirmKeys(path string, uid uint32, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		n, err := keyCount(path, uid)
		if err != nil {
			return false
		}
		if n <= keysBaseline {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// keyCount is the number of keys /proc/key-users says the uid holds: the
// line is "<uid>: <usage> <nkeys>/<nikeys> <qnkeys>/<maxkeys> ...".
func keyCount(path string, uid uint32) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	want := strconv.FormatUint(uint64(uid), 10) + ":"
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 3 || fs[0] != want {
			continue
		}
		n, _, ok := strings.Cut(fs[2], "/")
		v, err := strconv.Atoi(n)
		if !ok || err != nil || v < 0 {
			return 0, fmt.Errorf("a key-users line does not parse")
		}
		return v, nil
	}
	return 0, sc.Err()
}
