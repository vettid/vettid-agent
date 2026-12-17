//go:build !windows

package main

// The state folder's checks and wipe of `vettid-agent state-wipe`
// (statewipe_linux.go), apart from the account checks so that they run
// wherever the unprivileged tests do.

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/state"
)

const (
	wipeNone    = "state-wipe: none"
	wipePresent = "state-wipe: present"
	wipeWiped   = "state-wipe: wiped"
)

// wipePartialError is a wipe that failed after it began to change files, or
// whose outcome is not known (the program was killed, or timed out): some of
// the state may be gone and some not. A refusal before anything was touched
// is a plain error.
type wipePartialError struct {
	err error
	// notDurable: every file is removed and only the folder's sync failed,
	// so the removal may not survive a crash.
	notDurable bool
}

func (e *wipePartialError) Error() string { return e.err.Error() }
func (e *wipePartialError) Unwrap() error { return e.err }

// wipePartialExit is state-wipe's exit code for a partial or unknown erase;
// 1 is a refusal that touched nothing. wipeNotDurableExit is its code for
// the files removed and the folder's sync failed.
const (
	wipePartialExit    = 3
	wipeNotDurableExit = 4
)

// The overwrite and the removal; tests replace them to make a failure part
// way through.
var (
	wipeZero   = zeroFile
	wipeUnlink = unix.Unlinkat
	wipeSync   = func(f *os.File) error { return f.Sync() }
)

// wipeStateFolder checks and wipes (or, with check, looks at) the state
// file and the temporary files of a write in dir, which must be a folder
// owned by uid, mode 0700, reached without following a link at its last
// element; every file must be a regular file with one link owned by uid
// (AGENT-LINUX-RUNTIME §5, step 4; §13). Nothing is touched before every
// file passed its checks, so a refusal leaves the folder as it was.
func wipeStateFolder(dir string, uid uint32, check bool) (string, error) {
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			// systemd makes the folder when the service first starts: with
			// none, there is no pairing.
			return wipeNone, nil
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return "", errors.New("the state folder is not a folder")
		}
		return "", fmt.Errorf("the state folder can't be opened: %w", err)
	}
	df := os.NewFile(uintptr(dfd), "state folder")
	defer df.Close()
	var dst unix.Stat_t
	if err := unix.Fstat(dfd, &dst); err != nil {
		return "", fmt.Errorf("the state folder can't be read: %w", err)
	}
	switch {
	case dst.Mode&unix.S_IFMT != unix.S_IFDIR:
		return "", errors.New("the state folder is not a folder")
	case dst.Uid != uid:
		return "", errors.New("the state folder is not this account's")
	case dst.Mode&0o7777 != 0o700:
		return "", errors.New("the state folder's mode is not 0700")
	}
	entries, err := df.ReadDir(-1)
	if err != nil {
		return "", fmt.Errorf("the state folder can't be listed: %w", err)
	}
	type held struct {
		name string
		f    *os.File
	}
	var files []held
	defer func() {
		for _, h := range files {
			h.f.Close()
		}
	}()
	for _, e := range entries {
		n := e.Name()
		// A leftover temporary file of an interrupted write counts as a
		// pairing's state: it holds state under the pairing's key, and is
		// wiped with it (chosen; not in the spec: the note names the state
		// file).
		if n != state.StateFileName && !state.IsTempName(n) {
			continue
		}
		// A check only looks: it opens the file read-only, so that it can
		// not change it, and a file it may not write is still seen.
		flags := unix.O_RDWR
		if check {
			flags = unix.O_RDONLY
		}
		fd, err := unix.Openat(dfd, n, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ELOOP) {
				return "", fmt.Errorf("%s is a link: refused, and nothing was changed", shown(n))
			}
			return "", fmt.Errorf("%s can't be opened (%v): refused, and nothing was changed", shown(n), err)
		}
		f := os.NewFile(uintptr(fd), n)
		files = append(files, held{n, f})
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return "", fmt.Errorf("%s can't be read: %w", shown(n), err)
		}
		switch {
		case st.Mode&unix.S_IFMT != unix.S_IFREG:
			return "", fmt.Errorf("%s is not a regular file: refused, and nothing was changed", shown(n))
		case st.Nlink != 1:
			return "", fmt.Errorf("%s has more than one link: refused, and nothing was changed", shown(n))
		case st.Uid != uid:
			return "", fmt.Errorf("%s is not owned by this account: refused, and nothing was changed", shown(n))
		}
	}
	if check {
		if len(files) == 0 {
			return wipeNone, nil
		}
		return wipePresent, nil
	}
	if len(files) == 0 {
		// Nothing is left, but a retry after a failed sync must sync before
		// it says so: the earlier removal may not be durable yet.
		if err := wipeSync(df); err != nil {
			return "", &wipePartialError{err: fmt.Errorf("the state folder could not be synced, so the removal may not be durable: %w", err), notDurable: true}
		}
		return wipeNone, nil
	}
	// From here on something may have been changed: a failure is partial,
	// and says so by its type and exit code, so that a caller does not take
	// it for a refusal that touched nothing. The overwrite is best effort
	// (a copy-on-write file system or an SSD can keep the old bytes); the
	// removal is what is certain.
	for _, h := range files {
		if err := wipeZero(h.f); err != nil {
			return "", &wipePartialError{err: fmt.Errorf("%s could not be overwritten: %w", shown(h.name), err)}
		}
		if err := wipeUnlink(dfd, h.name, 0); err != nil {
			return "", &wipePartialError{err: fmt.Errorf("%s could not be removed: %w", shown(h.name), err)}
		}
	}
	if err := wipeSync(df); err != nil {
		return "", &wipePartialError{err: fmt.Errorf("the state folder could not be synced, so the removal may not be durable: %w", err), notDurable: true}
	}
	return wipeWiped, nil
}

func shown(n string) string {
	if n == state.StateFileName {
		return "the state file"
	}
	return "a temporary state file"
}

// zeroFile writes zeros over all of f and syncs it.
func zeroFile(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	zeros := make([]byte, 64<<10)
	for off, left := int64(0), st.Size(); left > 0; {
		n := int64(len(zeros))
		if left < n {
			n = left
		}
		if _, err := f.WriteAt(zeros[:n], off); err != nil {
			return err
		}
		off += n
		left -= n
	}
	return f.Sync()
}
