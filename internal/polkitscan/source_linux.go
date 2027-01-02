//go:build linux

package polkitscan

import (
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/readlog"
)

// OSSource reads the real folders. Nothing is followed: a folder is opened
// O_NOFOLLOW|O_DIRECTORY once, and its names and files are read through that
// one descriptor (a file relative to it, O_NOFOLLOW|O_NONBLOCK, judged by
// fstat on its own descriptor), so nothing is read from outside the folder
// that was listed. Before each file the folder's path is checked again to
// name that same folder (lstat, same device and inode): a folder swapped for
// a link or another folder after the listing is ErrSymlink or ErrAbsent, as
// polkitd, reading by path, would not see what was listed (as the digest of
// internal/checker reads polkit's inputs, digest_linux.go).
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

// OpenDir implements Source.
func (OSSource) OpenDir(dir string) (Folder, error) {
	fd, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &osFolder{path: dir, fd: fd, dev: uint64(st.Dev), ino: uint64(st.Ino)}, nil
}

type osFolder struct {
	path     string
	fd       int
	dev, ino uint64
}

func (f *osFolder) Close() error { return unix.Close(f.fd) }

// Names implements Folder.
func (f *osFolder) Names() ([]string, error) {
	readlog.Dir(f.path)
	// a duplicate: Readdirnames on a File would close the descriptor on Close
	nfd, err := unix.FcntlInt(uintptr(f.fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(nfd), f.path)
	defer d.Close()
	names, err := d.Readdirnames(MaxDirEntries + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > MaxDirEntries {
		return nil, ErrTooLarge
	}
	return names, nil
}

// fileOwner is the owner a rules file (and a link's target) must have: root
// (tests change it, as they don't run as root).
var fileOwner uint32

// plainName says a link's target is a name in the same folder: not empty,
// no "/", not "." or "..", no NUL.
func plainName(n string) bool {
	return n != "" && n != "." && n != ".." && !strings.ContainsAny(n, "/\x00")
}

// Check implements Folder.
func (f *osFolder) Check() error { return f.stillThere() }

// stillThere says the folder's path still names the folder that is open.
func (f *osFolder) stillThere() error {
	var st unix.Stat_t
	switch err := unix.Lstat(f.path, &st); {
	case err == nil:
	case errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR):
		return ErrAbsent
	default:
		return err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return ErrSymlink
	}
	if uint64(st.Dev) != f.dev || uint64(st.Ino) != f.ino {
		return ErrAbsent
	}
	return nil
}

// ReadFile implements Folder. A link in the folder is followed once, to a
// plain name of the same folder, opened O_NOFOLLOW from the folder's own
// descriptor, so a link to a link, an absolute link, or one with a "/" or
// ".." in it is ErrSymlink. Every file read, a link's target or not, must be
// a regular file owned by root and not writable by group or other: polkitd
// reads what it finds, and a rules file someone else can write is one that
// can change after it was scanned.
func (f *osFolder) ReadFile(name string, max int) ([]byte, error) {
	if err := f.stillThere(); err != nil {
		return nil, err
	}
	dfd := f.fd
	readlog.File(f.path + "/" + name)
	const flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC
	fd, err := unix.Openat(dfd, name, flags, 0)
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
		readlog.File(f.path + "/" + string(buf[:n]))
		fd, err = unix.Openat(dfd, string(buf[:n]), flags, 0)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) {
			return nil, ErrSymlink // dangling, or a link to a link
		}
		if err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, ErrNotRegular
	}
	if st.Uid != fileOwner || st.Mode&0o022 != 0 {
		return nil, ErrUntrusted
	}
	b, err := io.ReadAll(io.LimitReader(file, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, ErrTooLarge
	}
	return b, nil
}
