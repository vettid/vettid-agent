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

// The time stamp folders (AGENT-LINUX-RUNTIME §11.5): the original sudo's,
// whose files are named by the user's name, and sudo-rs's, whose files are
// named by uid (its BASE_PATH is /var/run/sudo-rs/ts, which is this one).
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
// The uid is SUDO_UID's, and the name comes from the account database
// (getpwuid), never from $SUDO_USER; a name holding a "/" is refused. The
// original sudo names the file by the user name and sudo-rs by the uid, so
// The uid's file is removed always (sudo since 1.9.15 names its time stamp
// by uid, and sudo-rs does), and the login name's file only when the name
// is not all digits (older sudo names the file by the name; a name that is a
// number could be another account's uid). owner is the uid the folder must
// have (0 for real). The files are removed with unlinkat in the opened
// folder, never following a link.
func DropTicket(sudoUID string, euid int, lookup func(uid string) (string, error), dir string, owner uint32) error {
	if euid != 0 || sudoUID == "" {
		return nil
	}
	uid, err := strconv.ParseUint(sudoUID, 10, 32)
	if err != nil || uid == 0 {
		return errors.New("SUDO_UID is not a user's")
	}
	id := strconv.FormatUint(uid, 10)
	name, err := lookup(id)
	if err != nil {
		return err
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return errors.New("the account's name is not one a file can have")
	}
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
	names := []string{id}
	if !allDigits(name) {
		names = append(names, name)
	}
	var first error
	for _, n := range names {
		if err := unix.Unlinkat(fd, n, 0); err != nil && !errors.Is(err, unix.ENOENT) && first == nil {
			first = err
		}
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
