//go:build linux

package runhelper

// How the helper reaches files (AGENT-LINUX-RUNTIME §7, "How the helper
// reaches files"). It holds a descriptor of the run root. To reach
// anything below it, it opens the parent beneath a held descriptor (one
// element, no links, no crossing a mount; see walkBeneath), makes with
// mkdirat and O_EXCL|O_NOFOLLOW creates, removes with unlinkat, and sets
// owners and modes through descriptors, never by name. Each name is one
// element, so nothing a run changes is followed and no name climbs out.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
)

// maxTreeDepth bounds the removal walk of a run's folder (chosen; not in
// the spec); a deeper tree leaves the slot out of use.
const maxTreeDepth = 512

// RunRoot is the helper's descriptor of the run root.
type RunRoot struct {
	fd   int
	path string
}

// OpenRunRoot opens the run root at path (§2): a folder, not a link,
// owned by root, mode 0711, in folders only root can change.
func OpenRunRoot(path string) (*RunRoot, error) { return openRunRoot(path, true) }

// openRunRoot is OpenRunRoot; needTmpfs false is for tests that have no
// mount to make.
func openRunRoot(path string, needTmpfs bool) (*RunRoot, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("the run root's path is not clean")
	}
	if err := channel.CheckRootFolders(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("the run root's folders: %w", err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("the run root can't be opened: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != 0 || st.Mode&0o7777 != 0o711 {
		unix.Close(fd)
		return nil, errors.New("the run root is not owned by root with mode 0711")
	}
	if needTmpfs {
		// The run root is a tmpfs of the helper's own mount namespace
		// (TemporaryFileSystem= in its unit, §6): a memory file system, on
		// another device than the folder it is mounted in. Without it the
		// runs' folders would be on the disk.
		var fs unix.Statfs_t
		var parent unix.Stat_t
		if err := unix.Fstatfs(fd, &fs); err != nil || fs.Type != unix.TMPFS_MAGIC ||
			unix.Stat(filepath.Dir(path), &parent) != nil || parent.Dev == st.Dev {
			unix.Close(fd)
			return nil, errors.New("the run root is not a tmpfs of its own")
		}
	}
	return &RunRoot{fd: fd, path: path}, nil
}

// Close closes the run root.
func (r *RunRoot) Close() error { return unix.Close(r.fd) }

// Path is the run root's path.
func (r *RunRoot) Path() string { return r.path }

// oneElement refuses a name that is not one path element.
func oneElement(name string) error {
	if !ValidName(name) {
		return errors.New("not one path element")
	}
	return nil
}

// afterStep is a test seam: called after each component's open, with the
// number of components opened so far.
var afterStep = func(int) {}

// walkBeneath opens path, relative to dirfd, one component at a time, and
// is exactly as strict as openat2 with RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS
// (AGENT-LINUX-RUNTIME §7 names that call; the helper's unit has
// RestrictSUIDSGID=yes, which makes systemd's system-call filter answer
// ENOSYS to openat2, measured on systemd 255, so the same guarantees are
// had by walking per element with openat):
//   - every component is opened with O_NOFOLLOW, so a link at any depth is
//     refused, and a component swapped for a link between two steps is
//     refused at its own step (the walk holds the previous step's
//     descriptor, never a name);
//   - a folder is opened O_DIRECTORY, a folder it only walks through is
//     opened O_PATH too; the last component takes the caller's flags;
//   - ".", ".." and empty components, and an absolute path, are refused;
//   - a component on another device than the one before is refused (the
//     RESOLVE_NO_XDEV of the old call).
//
// The descriptor returned is close-on-exec.
func walkBeneath(dirfd int, path string, flags int, mode uint32) (int, error) {
	if path == "" || path[0] == '/' {
		return -1, errors.New("not a path beneath the folder")
	}
	parts := strings.Split(path, "/")
	for _, c := range parts {
		if !ValidName(c) {
			return -1, errors.New("not one path element")
		}
	}
	cur := dirfd
	closeCur := func() {
		if cur != dirfd {
			unix.Close(cur)
		}
	}
	for n, c := range parts {
		fl := flags | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY
		m := uint32(0)
		if n < len(parts)-1 {
			fl = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
		} else {
			m = mode
		}
		var fd int
		for {
			var err error
			fd, err = unix.Openat(cur, c, fl, m)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				closeCur()
				return -1, err
			}
			break
		}
		var a, b unix.Stat_t
		if unix.Fstat(fd, &a) != nil || unix.Fstat(cur, &b) != nil || a.Dev != b.Dev {
			unix.Close(fd)
			closeCur()
			return -1, unix.EXDEV
		}
		closeCur()
		cur = fd
		afterStep(n + 1)
	}
	return cur, nil
}

// openBeneath opens one element of dirfd (see walkBeneath).
func openBeneath(dirfd int, name string, flags int, mode uint32) (int, error) {
	if err := oneElement(name); err != nil {
		return -1, err
	}
	return walkBeneath(dirfd, name, flags, mode)
}

// Test seams: the removal of an entry, and the owner change of a new run
// folder.
var (
	unlinkat = unix.Unlinkat
	ownDir   = own
)

// RunDir is a run's folder.
type RunDir struct {
	root     *RunRoot
	name     string
	fd       int
	uid, gid uint32
	secret   *os.File // the secret's file, held to overwrite it at the end
}

// The folders of a run's folder (§7).
var runSubdirs = []string{"home", "tmp", "work", "secret"}

// Path is the run's folder, or a folder of it by name.
func (d *RunDir) Path(sub ...string) string {
	return filepath.Join(append([]string{d.root.path, d.name}, sub...)...)
}

// MakeRunDir makes the run's folder and its home/, tmp/, work/ and
// secret/, each owned by the runner (uid, gid), 0700. A folder of that
// name that exists is an error. When it fails after making the folder and
// the folder could not be removed, the RunDir is returned with the error
// (never nil then), so its removal is tried again; otherwise it is nil.
func MakeRunDir(root *RunRoot, slot int, run string, uid, gid uint32) (*RunDir, error) {
	if !ValidRun(run) || (slot != 1 && slot != 2) || uid == 0 {
		return nil, errors.New("not a run of a runner")
	}
	name := RunDirName(slot, run)
	if err := unix.Mkdirat(root.fd, name, 0o700); err != nil {
		return nil, err
	}
	d := &RunDir{root: root, name: name, fd: -1, uid: uid, gid: gid}
	fail := func(err error) (*RunDir, error) {
		if rerr := d.Remove(); rerr != nil {
			return d, errors.Join(err, rerr)
		}
		return nil, err
	}
	fd, err := openBeneath(root.fd, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return fail(err)
	}
	d.fd = fd
	if err := ownDir(fd, uid, gid, 0o700); err != nil {
		return fail(err)
	}
	for _, sub := range runSubdirs {
		if err := unix.Mkdirat(fd, sub, 0o700); err != nil {
			return fail(err)
		}
		sfd, err := openBeneath(fd, sub, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return fail(err)
		}
		err = own(sfd, uid, gid, 0o700)
		unix.Close(sfd)
		if err != nil {
			return fail(err)
		}
	}
	return d, nil
}

// own sets a descriptor's owner and mode.
func own(fd int, uid, gid uint32, mode uint32) error {
	if err := unix.Fchown(fd, int(uid), int(gid)); err != nil {
		return err
	}
	return unix.Fchmod(fd, mode)
}

// WriteSecret writes the `file` secret from src (a sealed memory file,
// at most MaxSecretFile bytes) into secret/value, owned by the runner,
// 0600, and keeps the file's descriptor to overwrite it at the end.
func (d *RunDir) WriteSecret(src *os.File) error {
	st, err := fstat(src)
	if err != nil || st.Size < 0 || st.Size > MaxSecretFile {
		return errors.New("the secret can't be read")
	}
	buf := make([]byte, st.Size)
	defer clear(buf)
	for off := 0; off < len(buf); {
		n, err := unix.Pread(int(src.Fd()), buf[off:], int64(off))
		if err != nil {
			return errors.New("the secret can't be read")
		}
		if n == 0 {
			return errors.New("the secret is shorter than it said")
		}
		off += n
	}
	sfd, err := openBeneath(d.fd, "secret", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(sfd)
	vfd, err := openBeneath(sfd, "value", unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(vfd), "secret")
	d.secret = f
	for off := 0; off < len(buf); {
		n, err := unix.Write(vfd, buf[off:])
		if err != nil {
			return err
		}
		off += n
	}
	return own(vfd, d.uid, d.gid, 0o600)
}

// overwriteSecret is overwrite; a variable for tests.
var overwriteSecret = overwrite

// Remove overwrites the secret's file through the descriptor held (wherever
// a run moved or linked it), then removes the run's folder. An error means
// something is left; it is not the errors of a file that was not there. A
// step that did not finish keeps its handle, so a retry does that step
// again, and only a Remove that finished every step reports nothing left.
func (d *RunDir) Remove() error {
	var errs []error
	if d.secret != nil {
		if err := overwriteSecret(d.secret); err != nil {
			errs = append(errs, err)
		} else {
			d.secret.Close()
			d.secret = nil
		}
	}
	// The folder's descriptor is kept through the final unlinkat, so a
	// retry after a failure there empties the same folder again, not
	// whatever the name has come to mean.
	if d.fd >= 0 {
		if err := removeTree(d.fd, 0); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		if err := unlinkat(d.root.fd, d.name, unix.AT_REMOVEDIR); err != nil && err != unix.ENOENT {
			errs = append(errs, err)
		} else if d.fd >= 0 {
			unix.Close(d.fd)
			d.fd = -1
		}
	}
	return errors.Join(errs...)
}

// overwrite writes zeros over a regular file's bytes, through f.
func overwrite(f *os.File) error {
	st, err := fstat(f)
	if err != nil {
		return err
	}
	zero := make([]byte, 4096)
	for off := int64(0); off < st.Size; {
		n := int64(len(zero))
		if st.Size-off < n {
			n = st.Size - off
		}
		w, err := unix.Pwrite(int(f.Fd()), zero[:n], off)
		if err != nil {
			return err
		}
		off += int64(w)
	}
	return nil
}

// removeTree removes everything in the folder dirfd: folders are opened
// beneath it and not followed, files are unlinked, never opened.
func removeTree(dirfd, depth int) error {
	if depth > maxTreeDepth {
		return errors.New("a folder is nested too deep")
	}
	// A new open of the held folder, so each attempt reads the list from
	// its start (a duplicate of the descriptor would share the read offset
	// with the last attempt's, which a failed entry can leave at the end).
	dup, err := unix.Openat(dirfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(dup), "dir")
	names, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			errs = append(errs, err)
			continue
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			sub, err := openBeneath(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			err = removeTree(sub, depth+1)
			unix.Close(sub)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if err := unlinkat(dirfd, name, unix.AT_REMOVEDIR); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err := unlinkat(dirfd, name, 0); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
