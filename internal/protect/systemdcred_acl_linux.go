//go:build linux

package protect

import (
	"errors"

	"golang.org/x/sys/unix"
)

// readACL reads the ACL xattr of an open descriptor; nil if it has none (a
// file system without ACLs, or a file with only its mode).
func readACL(fd int) ([]byte, error) {
	buf := make([]byte, 4+8*16)
	n, err := unix.Fgetxattr(fd, "system.posix_acl_access", buf)
	switch {
	case err == nil:
		return buf[:n], nil
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP):
		return nil, nil
	}
	return nil, err
}
