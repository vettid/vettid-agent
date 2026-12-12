//go:build unix

package files

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// folder is the output folder, held open.
type folder struct{ fd int }

// openFolder opens path element by element from the root, never
// following a link (O_NOFOLLOW at each).
func openFolder(path string) (*folder, error) {
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, e := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if e == "" {
			continue
		}
		next, err := unix.Openat(fd, e, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return nil, fmt.Errorf("%w (or not a folder): %q at %q", ErrLinkInPath, path, e)
		}
		if err != nil {
			return nil, err
		}
		fd = next
	}
	return &folder{fd: fd}, nil
}

func (d *folder) close() { unix.Close(d.fd) }

// create makes name relative to the folder, new (errExist if the name is
// taken, a link included), never through a link, and writes data; a file
// it could not fill is removed by name while that name is still it.
func (d *folder) create(name string, data []byte) error {
	fd, err := unix.Openat(d.fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if errors.Is(err, unix.EEXIST) {
		return errExist
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	werr := writeAll(fd, data)
	if werr == nil {
		werr = writeFailed()
	}
	if werr != nil {
		// The part written goes first through the file's own descriptor;
		// then the name is removed only while it is still this file. The
		// race left between that check and the unlink is within the
		// member's own folder, by the member's own processes.
		if err := unix.Ftruncate(fd, 0); err != nil {
			werr = errors.Join(werr, fmt.Errorf("emptying the part written: %w", err))
		}
		var mine, now unix.Stat_t
		if unix.Fstat(fd, &mine) == nil && unix.Fstatat(d.fd, name, &now, unix.AT_SYMLINK_NOFOLLOW) == nil &&
			mine.Dev == now.Dev && mine.Ino == now.Ino {
			if err := unix.Unlinkat(d.fd, name, 0); err != nil {
				return errors.Join(werr, fmt.Errorf("removing the part written: %w", err))
			}
		}
		return werr
	}
	return nil
}

func writeAll(fd int, b []byte) error {
	for len(b) > 0 {
		n, err := unix.Write(fd, b)
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("a write of no bytes")
		}
		b = b[n:]
	}
	return unix.Fsync(fd)
}
