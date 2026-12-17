//go:build linux

package admincheck

import (
	"errors"
	"os"
	"os/user"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// The time stamp folders (AGENT-LINUX-RUNTIME §11.5): the original sudo's
// and sudo-rs's (its BASE_PATH is /var/run/sudo-rs/ts, which is the second
// one). Both name a member's file by the uid (sudo since 1.9.15, sudo-rs
// always); an older sudo names it by the login name.
const (
	TicketDir     = "/run/sudo/ts"
	SudoRsTickets = "/run/sudo-rs/ts"
)

// DropTicket removes the invoking member's sudo time stamp, as the
// elevated commands (pair, forget, the elevated status) do when they start
// and again before they exit: they make the member type the sudo
// password, which opens sudo's caching window for that terminal. It is a
// best effort (chosen in §11.5): the caller ignores the error.
//
// The uid is SUDO_UID's. The uid's file is removed always, whatever the
// name lookup says; the login name's file (older sudo) only when the name
// comes from the account database (getpwuid, never $SUDO_USER), is not all
// digits (a name that is a number could be another account's uid) and holds
// no "/". owner is the uid the folder must have (0 for real). The files are
// removed with unlinkat in the opened folder, never following a link.
func DropTicket(sudoUID string, euid int, lookup func(uid string) (string, error), dir string, owner uint32) error {
	if euid != 0 || sudoUID == "" {
		return nil
	}
	uid, err := strconv.ParseUint(sudoUID, 10, 32)
	if err != nil || uid == 0 {
		return errors.New("SUDO_UID is not a user's")
	}
	id := strconv.FormatUint(uid, 10)
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil // no time stamps
		}
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != owner {
		return errors.New("the time stamp folder is not root's")
	}
	var first error
	remove := func(n string) {
		if err := unix.Unlinkat(fd, n, 0); err != nil && !errors.Is(err, unix.ENOENT) && first == nil {
			first = err
		}
	}
	remove(id)
	name, err := lookup(id)
	switch {
	case err != nil:
		if first == nil {
			first = err
		}
	case name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00"):
		if first == nil {
			first = errors.New("the account's name is not one a file can have")
		}
	case !allDigits(name):
		remove(name)
	}
	return first
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// DropInvokerTicket is DropTicket for this process: SUDO_UID from the
// environment, the account database by uid, both real folders. The first
// error is returned, and the other folder is tried all the same.
func DropInvokerTicket() error {
	lookup := func(uid string) (string, error) {
		u, err := user.LookupId(uid)
		if err != nil {
			return "", err
		}
		return u.Username, nil
	}
	var first error
	for _, d := range []string{TicketDir, SudoRsTickets} {
		if err := DropTicket(os.Getenv("SUDO_UID"), os.Geteuid(), lookup, d, 0); err != nil && first == nil {
			first = err
		}
	}
	return first
}
