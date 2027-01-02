//go:build linux

package checker

// The files of the checker and of the helper's side of them: the folder
// chain is walked one element at a time from the start, each level opened
// with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC and judged by fstat on the
// descriptor (AGENT-LINUX-CHECKER §3.3), and every file is reached relative
// to a verified descriptor, so nothing can be swapped between the check and
// the open.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/readlog"
)

// Chain names a folder to walk to: Start is opened as given ("/" in
// production), then each element of Rel, then the elements the caller adds.
// Every level, Start included, must be a folder owned by Owner (root in
// production; a test's own uid) with no group or other write.
type Chain struct {
	Start string
	Rel   []string
	Owner uint32
}

// ProdChain is pairing n's folder as production walks it: from "/".
func ProdChain(n string) Chain { return Chain{Start: "/", Rel: []string{"run", "vettid-checker", n}} }

// ErrChain is a folder of the chain that is wrong (a link, another owner,
// or open to others), or missing.
var ErrChain = errors.New("a folder of the checker's chain is wrong")

func checkLevel(fd int, owner uint32) error {
	_, err := levelRefusal(fd, owner)
	return err
}

// Open walks the chain and then elems below it, and returns the descriptor
// of the last folder, close-on-exec.
func (c Chain) Open(elems ...string) (int, error) {
	fd, r := c.open(elems)
	if r != nil {
		return -1, r.Err
	}
	return fd, nil
}

// RefusalKind is why the walk of a chain stopped at a level.
type RefusalKind int

// The causes of a refused level (AGENT-LINUX-CHECKER §3.3).
const (
	// RefusedMissing: the level is not there.
	RefusedMissing RefusalKind = iota + 1
	// RefusedLink: the level is a symbolic link.
	RefusedLink
	// RefusedNotDir: the level is something else that is not a folder.
	RefusedNotDir
	// RefusedOwner: the folder belongs to another account than the chain's.
	RefusedOwner
	// RefusedMode: the folder is open to its group or to others for writing.
	RefusedMode
	// RefusedOther: the level could not be opened or looked at for another
	// reason.
	RefusedOther
	// RefusedList: the folder was accepted, but its entries could not be
	// listed.
	RefusedList
)

// Refusal is the level at which a walk stopped, and why. Path is the
// level's own path, with no slash at its end.
type Refusal struct {
	Path string
	Kind RefusalKind
	Err  error
}

// Refused walks the chain to elems and says what stopped it, or nil if the
// walk is accepted. A missing level is a refusal of kind RefusedMissing.
func (c Chain) Refused(elems ...string) *Refusal {
	fd, r := c.open(elems)
	if r == nil {
		unix.Close(fd)
	}
	return r
}

// open is Open, with the level that stopped the walk.
func (c Chain) open(elems []string) (int, *Refusal) {
	all := append(append([]string(nil), c.Rel...), elems...)
	at := func(n int) string { return path.Join(append([]string{c.Start}, all[:n]...)...) }
	cur, err := unix.Open(c.Start, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		var st unix.Stat_t
		kind := openKind(err, func() (uint32, error) {
			err := unix.Lstat(c.Start, &st)
			return st.Mode, err
		})
		return -1, &Refusal{Path: at(0), Kind: kind, Err: fmt.Errorf("%w: %w", ErrChain, err)}
	}
	if kind, err := levelRefusal(cur, c.Owner); err != nil {
		unix.Close(cur)
		return -1, &Refusal{Path: at(0), Kind: kind, Err: err}
	}
	for i, el := range all {
		if el == "" || el == "." || el == ".." {
			unix.Close(cur)
			return -1, &Refusal{Path: at(i + 1), Kind: RefusedOther, Err: ErrChain}
		}
		next, err := unix.Openat(cur, el, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		if err != nil {
			parent := cur
			kind := openKind(err, func() (uint32, error) {
				var st unix.Stat_t
				err := unix.Fstatat(parent, el, &st, unix.AT_SYMLINK_NOFOLLOW)
				return st.Mode, err
			})
			unix.Close(cur)
			return -1, &Refusal{Path: at(i + 1), Kind: kind, Err: fmt.Errorf("%w: %w", ErrChain, err)}
		}
		unix.Close(cur)
		cur = next
		if kind, err := levelRefusal(cur, c.Owner); err != nil {
			unix.Close(cur)
			return -1, &Refusal{Path: at(i + 1), Kind: kind, Err: err}
		}
	}
	return cur, nil
}

// openKind says why an open of a level failed: a level that is not a folder
// is a link or something else, told by looking at it without following it.
func openKind(err error, look func() (mode uint32, err error)) RefusalKind {
	switch {
	case errors.Is(err, unix.ENOENT):
		return RefusedMissing
	case errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR):
		mode, lerr := look()
		switch {
		case errors.Is(lerr, unix.ENOENT):
			return RefusedMissing
		case lerr != nil:
			return RefusedOther
		case mode&unix.S_IFMT == unix.S_IFLNK:
			return RefusedLink
		}
		return RefusedNotDir
	}
	return RefusedOther
}

// levelRefusal is checkLevel with the cause.
func levelRefusal(fd int, owner uint32) (RefusalKind, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return RefusedOther, err
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return RefusedNotDir, ErrChain
	case st.Uid != owner:
		return RefusedOwner, ErrChain
	case st.Mode&0o022 != 0:
		return RefusedMode, ErrChain
	}
	return 0, nil
}

// ErrFile is a file that is not what §3.1 or §3.3 asks of it.
var ErrFile = errors.New("the file is not a regular file of the right owner, mode and size")

// ReadFileAt reads name beneath dirfd: opened with O_NOFOLLOW|O_NONBLOCK
// (a FIFO or a device can't hold the open), then fstat shows a regular
// file owned by owner with one link, mode 0600 and at most max bytes. A
// file that is not there is returned as unix.ENOENT.
func ReadFileAt(dirfd int, name string, max int64, owner uint32) ([]byte, error) {
	return ReadOwnedFileAt(dirfd, name, max, owner, -1, 0o600)
}

// ReadOwnedFileAt is ReadFileAt for a file that may have a group and a
// wider mode: with gid not -1 the file's group must be gid, and its mode
// must be exactly mode.
func ReadOwnedFileAt(dirfd int, name string, max int64, owner uint32, gid int64, mode uint32) ([]byte, error) {
	h, err := ReadOwnedFileHeld(dirfd, name, max, owner, gid, mode)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	return h.Data, nil
}

// HeldFile is a file read whole through one descriptor that stays open until
// Close, so that the file it names can be compared with the path it was
// found at afterward (StillAt). The open descriptor keeps the inode from
// being reused, so a file that was renamed over the name can't share its
// device and inode.
type HeldFile struct {
	Data []byte
	f    *os.File
	dev  uint64
	ino  uint64
}

// ReadOwnedFileHeld is ReadOwnedFileAt that keeps the descriptor open: the
// caller closes it. The checks and the read are the same, on that one
// descriptor.
func ReadOwnedFileHeld(dirfd int, name string, max int64, owner uint32, gid int64, mode uint32) (*HeldFile, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "")
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != owner || st.Nlink != 1 || st.Mode&0o7777 != mode || st.Size > max ||
		(gid >= 0 && int64(st.Gid) != gid) {
		f.Close()
		return nil, ErrFile
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		f.Close()
		if err == nil {
			err = ErrFile
		}
		return nil, err
	}
	return &HeldFile{Data: b, f: f, dev: uint64(st.Dev), ino: uint64(st.Ino)}, nil
}

// StillAt says name beneath dirfd (not followed, if it is a link) is the
// file that was read: the same device and inode. Any error is false.
func (h *HeldFile) StillAt(dirfd int, name string) bool {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false
	}
	return uint64(st.Dev) == h.dev && uint64(st.Ino) == h.ino
}

// Close closes the descriptor.
func (h *HeldFile) Close() { h.f.Close() }

// ReadRegularBounded reads the file at path whole, at most max bytes: it is
// opened without following a link at the end and without blocking (a FIFO
// does not hold the reader), and must be a regular file, or the answer is
// ErrFile, as it is for a file longer than max.
func ReadRegularBounded(path string, max int64) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "")
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, ErrFile
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, ErrFile
	}
	return b, nil
}

// readRecordAt is ReadOwnedFileAt for a file of a package manager's records,
// noted for the pass's end (readlog). It is not used for the pass's own files
// (admin.json, the record), which the pass itself writes.
func readRecordAt(dirfd int, name string, max int64, owner uint32, gid int64, mode uint32) ([]byte, error) {
	readlog.FileAt(dirfd, name)
	return ReadOwnedFileAt(dirfd, name, max, owner, gid, mode)
}

// WriteFileAt writes data as tmpName in tmpfd (created with
// O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) and renames it to dstName in
// dstfd, so a reader never sees it half written. A leftover of the same
// name is removed once and the write tried again.
func WriteFileAt(tmpfd int, tmpName string, dstfd int, dstName string, data []byte) error {
	return WriteOwnedFileAt(tmpfd, tmpName, dstfd, dstName, data, 0o600, -1, false)
}

// WriteOwnedFileAt is WriteFileAt for a file with another mode, and with
// gid not -1 another group (set before the rename, so a reader never sees
// the file with the wrong group); with sync the data and then the rename
// are made durable (the file and the folder are fsynced).
func WriteOwnedFileAt(tmpfd int, tmpName string, dstfd int, dstName string, data []byte, mode uint32, gid int, sync bool) error {
	fd, err := unix.Openat(tmpfd, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if errors.Is(err, unix.EEXIST) {
		_ = unix.Unlinkat(tmpfd, tmpName, 0)
		fd, err = unix.Openat(tmpfd, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	}
	if err != nil {
		return err
	}
	fail := func(err error) error {
		unix.Close(fd)
		_ = unix.Unlinkat(tmpfd, tmpName, 0)
		return err
	}
	if gid >= 0 {
		if err := unix.Fchown(fd, -1, gid); err != nil {
			return fail(err)
		}
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		return fail(err)
	}
	for b := data; len(b) > 0; {
		n, err := unix.Write(fd, b)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return fail(err)
		}
		b = b[n:]
	}
	if sync {
		if err := unix.Fsync(fd); err != nil {
			return fail(err)
		}
	}
	if err := unix.Close(fd); err != nil {
		_ = unix.Unlinkat(tmpfd, tmpName, 0)
		return err
	}
	if err := unix.Renameat(tmpfd, tmpName, dstfd, dstName); err != nil {
		_ = unix.Unlinkat(tmpfd, tmpName, 0)
		return err
	}
	if sync {
		return unix.Fsync(dstfd)
	}
	return nil
}

// NewID makes a request id: 16 bytes from getrandom, as 32 lowercase
// hexadecimal digits (§3.1).
func NewID() (string, error) {
	var b [16]byte
	for got := 0; got < len(b); {
		n, err := unix.Getrandom(b[got:], 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return "", err
		}
		got += n
	}
	const hex = "0123456789abcdef"
	out := make([]byte, 32)
	for i, c := range b {
		out[2*i], out[2*i+1] = hex[c>>4], hex[c&15]
	}
	return string(out), nil
}

// Boottime is CLOCK_BOOTTIME in nanoseconds: every duration of the checker
// and of the helper's wait is measured on it, never on the wall clock
// (§1, "Clocks").
// A clock that can't be read is an error, never a time: callers fail
// closed.
func Boottime() (int64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return ts.Nano(), nil
}

// BootID is this boot's id, from /proc/sys/kernel/random/boot_id.
func BootID() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	s := string(b)
	for len(s) > 0 && (s[len(s)-1] == '\n') {
		s = s[:len(s)-1]
	}
	if s == "" || len(s) > 64 {
		return "", errors.New("the boot id is not readable")
	}
	return s, nil
}
