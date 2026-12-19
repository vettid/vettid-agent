//go:build linux

package polkitscan

import (
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// OSSource reads the real folders. Nothing is followed: a folder is opened
// O_NOFOLLOW|O_DIRECTORY and a file relative to that folder's descriptor,
// O_NOFOLLOW|O_NONBLOCK, and judged by fstat on the descriptor, so a link
// swapped in is an error and nothing is read from outside the folder (as the
// digest of internal/checker reads polkit's inputs, digest_linux.go).
type OSSource struct{}

func openDir(dir string) (int, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	switch {
	case err == nil:
		return fd, nil
	case errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) && !isLink(dir):
		return -1, ErrAbsent
	case errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR):
		return -1, ErrSymlink
	}
	return -1, err
}

func isLink(p string) bool {
	var st unix.Stat_t
	return unix.Lstat(p, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK
}

// ReadDir implements Source.
func (OSSource) ReadDir(dir string) ([]string, error) {
	fd, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), dir)
	defer f.Close()
	names, err := f.Readdirnames(MaxDirEntries + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > MaxDirEntries {
		return nil, ErrTooLarge
	}
	return names, nil
}

// linkOwner is the owner a link's target must have: root (tests change it).
var linkOwner uint32

// plainName says a link's target is a name in the same folder: not empty,
// no "/", not "." or "..", no NUL.
func plainName(n string) bool {
	return n != "" && n != "." && n != ".." && !strings.ContainsAny(n, "/\x00")
}

// ReadFile implements Source. A link in the folder is followed once, to a
// plain name of the same folder, opened O_NOFOLLOW from the folder's own
// descriptor, so a link to a link, an absolute link, or one with a "/" or
// ".." in it is ErrSymlink; the target must be a regular file owned by root
// and not writable by group or other.
func (OSSource) ReadFile(dir, name string, max int) ([]byte, error) {
	dfd, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dfd)
	const flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC
	fd, err := unix.Openat(dfd, name, flags, 0)
	linked := false
	switch {
	case err == nil:
	case errors.Is(err, unix.ENOENT):
		return nil, ErrAbsent
	case errors.Is(err, unix.ELOOP):
		buf := make([]byte, 256)
		n, rerr := unix.Readlinkat(dfd, name, buf)
		if rerr != nil || n >= len(buf) || !plainName(string(buf[:n])) {
			return nil, ErrSymlink
		}
		fd, err = unix.Openat(dfd, string(buf[:n]), flags, 0)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) {
			return nil, ErrSymlink // dangling, or a link to a link
		}
		if err != nil {
			return nil, err
		}
		linked = true
	default:
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, ErrNotRegular
	}
	if linked && (st.Uid != linkOwner || st.Mode&0o022 != 0) {
		return nil, ErrUntrusted
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, ErrTooLarge
	}
	return b, nil
}
