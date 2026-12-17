//go:build !linux && !windows

package protect

// There is no POSIX ACL xattr to read here; the mode checks stand alone.
func readACL(int) ([]byte, error) { return nil, nil }
