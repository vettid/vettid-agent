//go:build linux

package channel

// What the run helper and its client take from this package
// (AGENT-LINUX-RUNTIME §4, §6, §11.5): the helper's own activated
// socket, the connector's checks of the helper's socket before it sends
// anything, the accounts check made by the helper (root, not the
// connector's account), and the member's refusing groups.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"
)

// ActivatedUnixListener takes the socket systemd passed (LISTEN_PID
// naming this process, LISTEN_FDS exactly 1) and checks that it is a
// listening Unix stream socket bound to path and made by root. It makes
// no socket itself.
func ActivatedUnixListener(path string) (*net.UnixListener, error) {
	if !cleanAbs(path) {
		return nil, fmt.Errorf("%w: the socket's path is not absolute and clean", ErrNotActivated)
	}
	fd, err := takeActivationFD()
	if err != nil {
		return nil, err
	}
	if err := checkListening(fd, path, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	unix.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), path)
	defer f.Close() // FileListener dups it
	l, err := net.FileListener(f)
	if err != nil {
		return nil, err
	}
	ul, ok := l.(*net.UnixListener)
	if !ok {
		l.Close()
		return nil, ErrNotActivated
	}
	// The listener's own descriptor is not handed to any child (os/exec
	// marks them close-on-exec; the dup is too).
	return ul, nil
}

// dialHook is a test seam: called between the connect and the second look
// at the socket.
var dialHook = func() {}

// DialRootSocket opens the run helper's socket as the connector does
// (AGENT-LINUX-RUNTIME §4): path is not a link and is a socket owned by
// root with group gid and mode 0660, every folder above it is root's with
// no group or other write, and the server that answers runs as uid 0.
func DialRootSocket(ctx context.Context, path string, gid uint32) (*net.UnixConn, error) {
	if err := checkSocket(path, 0, 0, true); err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotService, err)
	}
	if st.Gid != gid || st.Mode&0o7777 != 0o660 {
		return nil, fmt.Errorf("%w: the socket's group or mode is not as install makes it", ErrNotService)
	}
	f, err := connectUnix(ctx, path, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := checkServer(f, 0); err != nil {
		return nil, err
	}
	dialHook()
	// The socket checked is the socket connected to: the same file again.
	var st2 unix.Stat_t
	if err := unix.Lstat(path, &st2); err != nil || st2.Ino != st.Ino || st2.Dev != st.Dev {
		return nil, fmt.Errorf("%w: the socket changed while it was opened", ErrNotService)
	}
	c, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, ErrNotService
	}
	return uc, nil
}

// CheckAccountsFor is the accounts check as the run helper makes it at
// its start: the same checks as CheckAccounts, with the connector's
// account as the one the configuration names (the helper is root, so the
// service's own uid and groups are not the connector's to compare).
func CheckAccountsFor(n string, cfg ServiceConfig) error {
	db, err := readAccountDB()
	if err != nil {
		return fmt.Errorf("the local account databases can't be read: %w", err)
	}
	return checkAccounts(db, n, cfg, cfg.ConnectorUID)
}

// ConnectorGID is the gid of the connector's own group, from the local
// database.
func ConnectorGID(n string) (uint32, error) {
	db, err := readAccountDB()
	if err != nil {
		return 0, err
	}
	g, ok := db.groupNamed(ConnectorUser(n))
	if !ok || g.gid == 0 {
		return 0, errors.New("the connector's group is not in the local database")
	}
	return g.gid, nil
}

// MemberHoldsAdminGroup reports whether the member (uid) is in one of
// the refusing groups of adminGroups, by name or gid, or has gid 0 as a
// group (AGENT-LINUX-RUNTIME §11.1's group part, which is all of §11 this
// part checks). An error means "could not check".
func MemberHoldsAdminGroup(uid uint32) (bool, error) {
	if uid == 0 {
		return true, nil
	}
	u, err := lookupUserID(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return false, err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return false, err
	}
	names, err := userGroups(uid, uint32(gid))
	if err != nil {
		return false, err
	}
	for _, g := range names {
		for _, a := range adminGroups {
			if g == a {
				return true, nil
			}
		}
	}
	return false, nil
}

// HomeOf is the home folder the local user database (the same reader the
// accounts check uses) gives the account with this uid. The uid must be
// in the database once.
func HomeOf(uid uint32) (string, error) {
	db, err := readAccountDB()
	if err != nil {
		return "", fmt.Errorf("the local account databases can't be read: %w", err)
	}
	home, n := "", 0
	for _, u := range db.users {
		if u.uid == uid {
			home = u.home
			n++
		}
	}
	if n != 1 {
		return "", errors.New("the account is not in the user database exactly once")
	}
	return home, nil
}

// AdminGroups is the list of refusing groups of AGENT-LINUX-RUNTIME §11.1
// (a copy: the run helper's checker judges the member by it).
func AdminGroups() []string { return slices.Clone(adminGroups) }
