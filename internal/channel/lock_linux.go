//go:build linux

package channel

// The pairing's lock (AGENT-LINUX-RUNTIME §2, "The elevated commands'
// lock"): /etc/vettid-agent/<n>/lock, root's, mode 0600, an flock. The
// elevated commands and the policy-check oneshot's writing of admin.json
// take it, so none of them interleave (§11.4).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ErrNotInstalled is a pairing whose configuration folder is not there.
var ErrNotInstalled = errors.New("the pairing is not installed")

// ErrLockBusy is a lock another process holds.
var ErrLockBusy = errors.New("the lock is held by another process")

// TakeLock takes the lock of the pairing whose configuration folder is dir,
// without waiting: the folder and every folder above it must be root's with
// no group or other write, and the file is made here if install did not
// (chosen; not in the spec: the file's creation is install's, a later
// part). It is held until the returned function runs, or the process ends.
func TakeLock(dir string) (func(), error) {
	return takeLockAs(dir, true)
}

// takeLockAs is TakeLock with the folder walk and the file's owner (root's)
// as production has them; tests of a throwaway folder use walk false.
func takeLockAs(dir string, root bool) (func(), error) {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotInstalled
	}
	want := configWant{walk: root, dirUID: 0}
	if !root {
		want.dirUID = uint32(os.Geteuid())
	}
	if err := checkConfigFolders(dir, want); err != nil {
		return nil, fmt.Errorf("the configuration folder is not safe to use: %v", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("the lock can't be opened: %v", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != want.dirUID || st.Nlink != 1 {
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
			return nil, ErrLockBusy
		}
		return nil, fmt.Errorf("the lock can't be taken: %v", err)
	}
	return func() { f.Close() }, nil
}
