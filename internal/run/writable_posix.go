//go:build !windows

package run

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// writable reports whether dir can be written by the connector's own user,
// or by its group or others, or is owned by a user other than root. The same rule holds for a --run-path
// directory and for each of its parents: a writable parent lets its
// entries be renamed, the directory included.
func writable(dir string, _ bool) (bool, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return false, fmt.Errorf("can't be checked: %w", err)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return true, nil
	}
	// Owned by anyone but root (this user included): the owner can chmod
	// it writable, whatever the mode (AGENT-PLAN §4.9). Unknown: refused.
	if uid, ok := ownerOf(fi); !ok || uid != 0 {
		return true, nil
	}
	return unix.Access(dir, unix.W_OK) == nil, nil
}

// ownerOf is a file's owner's uid, replaced by tests.
var ownerOf = func(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// serviceTokenGuard: there are no service SIDs on POSIX.
func serviceTokenGuard() error { return nil }

// plainPath: no reparse points on POSIX; links were resolved by Resolve.
func plainPath(string) error { return nil }

// samePath compares two resolved paths exactly.
func samePath(a, b string) bool { return a == b }

// adminOnlyLevel is the separate-account rule for one level. It is built
// for Windows only: nothing sets serviceRules here, and a walk that
// reached this would refuse rather than pass.
func adminOnlyLevel(dir string, _ bool) error {
	return fmt.Errorf("can't be checked: the separate-account rule is built for Windows only")
}

// folderEntries is the separate-account check of a program's folder,
// built for Windows only: it refuses rather than passes.
func folderEntries(dir string) error {
	return fmt.Errorf("the program's folder %s can't be checked: the separate-account rule is built for Windows only", dir)
}

// installEntries is the strict check of an install folder's files, built
// for Windows only: it refuses rather than passes.
func installEntries(dir string) error {
	return fmt.Errorf("the folder %s can't be checked: the separate-account rule is built for Windows only", dir)
}
