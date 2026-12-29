//go:build linux

package runhelper

// The resolver's files for the runs (AGENT-LINUX-RUNTIME §6). resolved writes
// /run/systemd/resolve/stub-resolv.conf and resolv.conf by a rename, so a
// bind of either file keeps the inode it had when the unit started and gives
// runs the old name servers for as long as the helper lives. The unit
// instead binds resolved's whole folder, read only, into the helper's private
// view (ViewResolve), which always shows the files as they are now, and shows
// the runs a copy folder of the helper's own as /run/systemd/resolve
// (CopyDir). Before each run start the helper copies the two files from the
// view into the copy folder, so a new run has the files as they are now and
// nothing is restarted. A run that is going reads the files again, when it
// does, only up to the last copy: the copies change at a run start (chosen;
// not in the spec).
//
// What the copy does (chosen; not in the spec):
//   - the copy folder is made by systemd as root's and 0700; at its start the
//     helper makes it 0755 (no run can exist before that, since the helper
//     starts them), through a descriptor of the folder opened with
//     O_NOFOLLOW|O_DIRECTORY. If the folder is not a directory of root's or
//     the mode can't be set, no copy is made, it is logged, and the runs go on
//     without the files;
//   - each file is judged on the descriptor it is read from (opened
//     O_NOFOLLOW|O_CLOEXEC; then a regular file, owned by the resolver's
//     account or by root where there is none, not writable by group or others,
//     at most 64 KiB), not by looking at its name again;
//   - the one link allowed is stub-resolv.conf pointing to resolv.conf in the
//     same folder (resolved makes it when its stub listener is off), compared
//     as the exact text of the link, "resolv.conf": it is copied from
//     resolv.conf. Any other link is not copied;
//   - the contents are copied as they are, up to the limit; nothing is
//     interpreted;
//   - each write is to a temporary name of its own, made new (O_EXCL), mode
//     0644 (the unit's UMask is 0077), then a rename, so two starts at once,
//     or two pairings, never share a half-written file;
//   - a file that is not there has its copy removed, and one that appears
//     later is copied at the next start; a copy that fails (disk full,
//     unreadable, unsafe) removes the old copy, is logged, and the run goes on.
//
// The resolver's Varlink sockets that install kept are bound by the unit onto
// the copy folder, each by itself: systemd makes the mount point (an empty
// file) in the copy folder, and the folder's other files are renamed beside it
// without touching it. Before a run starts each must be a socket where it is
// there (a link to another kind is refused): a socket that resolved made
// again, after the unit's start, is not the one bound, and the bound one is
// dead, so glibc then uses the stub; that is a limit, not a thing the helper
// can mend (chosen; not in the spec).

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os/user"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

// ResolverFileMax is the largest file copied.
const ResolverFileMax = 64 << 10

// ResolverCopy copies the resolver's two files from the view into the copy
// folder.
type ResolverCopy struct {
	// View is the view's copy of the resolver's folder, Dir the copy folder.
	View, Dir string
	// Kept are the paths of the resolver's sockets that install kept.
	Kept []string
	// Owner is the uid the files must have; with ok false there is no
	// resolver account, and root's is the owner.
	Owner func() (uid uint32, ok bool)
	// DirUID is the owner the copy folder must have (root).
	DirUID uint32
	// Log tells the administrator what was found.
	Log func(msg string, args ...any)

	// failWrite makes the write of a copy fail (a test: a full disk).
	failWrite error

	mu     sync.Mutex
	dirfd  int
	ready  bool
	logged map[string]bool
}

// NewResolverCopy is the production copier of pairing name.
func NewResolverCopy(name string, kept []string, log func(string, ...any)) *ResolverCopy {
	return &ResolverCopy{View: ViewResolve(name), Dir: CopyDir(name), Kept: kept, Owner: resolverOwner, Log: log, dirfd: -1}
}

// resolverOwner is the uid of the account resolved runs as, found by name:
// its number differs between systems.
func resolverOwner() (uint32, bool) {
	u, err := user.Lookup("systemd-resolve")
	if err != nil {
		return 0, false
	}
	id, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(id), true
}

// logOnce says a thing once for each key, so a file that stays unsafe is not
// logged at every run start.
func (r *ResolverCopy) logOnce(key, msg string, args ...any) {
	if r.logged == nil {
		r.logged = map[string]bool{}
	}
	if r.logged[key] {
		return
	}
	r.logged[key] = true
	r.Log(msg, args...)
}

// Prepare opens the copy folder and makes it 0755. It is called when the
// helper starts, before any run can exist. If the folder is not a directory of
// root's, or the mode can't be set, no copy is made later (and the mode is not
// changed by anything else).
func (r *ResolverCopy) Prepare() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ready = false
	fd, err := unix.Open(r.Dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		r.Log("the folder of the resolver's copies can't be opened: runs go on without the files: " + err.Error())
		return
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != r.DirUID {
		unix.Close(fd)
		r.Log("the folder of the resolver's copies is not root's: runs go on without the files")
		return
	}
	if err := unix.Fchmod(fd, 0o755); err != nil {
		unix.Close(fd)
		r.Log("the folder of the resolver's copies can't be made readable: runs go on without the files: " + err.Error())
		return
	}
	if r.dirfd >= 0 {
		unix.Close(r.dirfd)
	}
	r.dirfd, r.ready = fd, true
}

// Refresh is called before each run start: the kept sockets are looked at,
// and the files are copied. It returns CodeKeptSocket if a kept socket is
// there and is not a socket (the run is refused), "" otherwise: a copy that
// fails never refuses a run.
func (r *ResolverCopy) Refresh() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range r.Kept {
		var st unix.Stat_t
		err := unix.Lstat(k, &st)
		switch {
		case err == nil && st.Mode&unix.S_IFMT == unix.S_IFSOCK:
		case err == nil:
			r.logOnce("kept:"+k, "a socket the unit keeps for runs is not a socket, so no run is made: "+k)
			return CodeKeptSocket
		case errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR):
			// Absent: the unit binds it only where it was.
		default:
			// A doubt is not an absence (as the hidden-path check treats it).
			r.logOnce("kept:"+k, "a socket the unit keeps for runs can't be looked at, so no run is made: "+k+": "+err.Error())
			return CodeKeptSocket
		}
	}
	if !r.ready {
		return ""
	}
	owner, ok := r.Owner()
	if !ok {
		owner = 0
	}
	for _, name := range ResolverFileNames {
		if err := r.copyOne(name, owner); err != nil {
			r.removeCopy(name)
			if !errors.Is(err, unix.ENOENT) {
				r.logOnce("copy:"+name, "a resolver file is not copied for runs: "+name+": "+err.Error())
			}
		} else {
			delete(r.logged, "copy:"+name)
		}
	}
	return ""
}

// removeCopy takes the copy of name away (not there is as good).
func (r *ResolverCopy) removeCopy(name string) {
	if err := unix.Unlinkat(r.dirfd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		r.logOnce("rm:"+name, "an old copy of a resolver file can't be removed: "+name+": "+err.Error())
	}
}

var errUnsafeFile = errors.New("not a regular file of the resolver's account that others can't write, or too large")

// copyOne copies one file; ENOENT means it is not there.
func (r *ResolverCopy) copyOne(name string, owner uint32) error {
	src := name
	if name == "stub-resolv.conf" {
		// The one link allowed.
		buf := make([]byte, 64)
		n, err := unix.Readlink(r.View+"/"+name, buf)
		switch {
		case err == nil:
			if string(buf[:n]) != "resolv.conf" {
				return errors.New("a link to something other than resolv.conf")
			}
			src = "resolv.conf"
		case errors.Is(err, unix.EINVAL):
			// not a link
		default:
			return err
		}
	}
	// O_NONBLOCK: a FIFO put there is not waited for; the type is judged on the
	// descriptor.
	fd, err := unix.Open(r.View+"/"+src, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != owner || st.Mode&0o022 != 0 || st.Size > ResolverFileMax {
		return errUnsafeFile
	}
	data := make([]byte, 0, st.Size)
	buf := make([]byte, 4096)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		if n == 0 {
			break
		}
		if len(data)+n > ResolverFileMax {
			return errUnsafeFile
		}
		data = append(data, buf[:n]...)
	}
	if r.failWrite != nil {
		return r.failWrite
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := "." + name + "." + hex.EncodeToString(rnd[:]) + ".tmp"
	wfd, err := unix.Openat(r.dirfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o644)
	if err != nil {
		return err
	}
	werr := error(nil)
	if err := unix.Fchmod(wfd, 0o644); err != nil {
		werr = err
	}
	for off := 0; werr == nil && off < len(data); {
		n, err := unix.Write(wfd, data[off:])
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			werr = err
			break
		}
		off += n
	}
	if cerr := unix.Close(wfd); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = unix.Renameat(r.dirfd, tmp, r.dirfd, name)
	}
	if werr != nil {
		_ = unix.Unlinkat(r.dirfd, tmp, 0)
		return werr
	}
	return nil
}

// Close releases the descriptor of the copy folder.
func (r *ResolverCopy) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dirfd >= 0 {
		unix.Close(r.dirfd)
		r.dirfd = -1
	}
	r.ready = false
}
