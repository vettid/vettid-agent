//go:build linux

package runhelper

// The resolver's files in the helper's view (AGENT-LINUX-RUNTIME §6): the unit
// binds /run/systemd/resolve/stub-resolv.conf and resolv.conf, each by itself,
// into the tmpfs it puts over /run/systemd, so the helper and the runs read
// what resolved wrote when the unit started. A bound file keeps its inode.
// resolved replaces them by a rename, and the old one then has no name (a link
// count of 0): a helper that lives for days would give runs the old name
// servers, or none if resolved started after it.
//
// ResolverCheck looks at the two files from inside, before a run starts, and
// says what the helper does (chosen; not in the spec):
//   - a file whose link count is 0 was replaced: the helper exits between
//     runs, so the socket-activated unit starts it again, and the request is
//     served by the new helper (ResolverRestart);
//   - a file that is not there, though the unit binds it with "-", was missing
//     when the unit started (resolved started later, or there is none): the
//     same, once. The helper can only look from inside, where a missing file
//     stays missing, so it keeps a marker in its checker folder under /run
//     (the one place under /run the unit may write, which outlives the unit's
//     stop; the unit's own RuntimeDirectory= does not): a second helper that
//     finds the marker goes ahead as it would without the check, so a machine
//     where the file stays missing never restarts the unit again and again
//     into systemd's start limit. The marker is removed once both files are
//     there;
//   - a file that is there but is not a regular file of the resolver's
//     account (or root's, with no account), writable by no one else, is not
//     given to runs: the run is refused (ResolverUnsafe).
//
// A run that is already going keeps the name servers it started with until it
// ends: the check is made only while no other run is going, and nothing is
// done to a run in progress.

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/checker"
)

// What the check says.
const (
	ResolverOK      = ""
	ResolverRestart = "restart" // exit between runs; the request goes to the new helper
	ResolverUnsafe  = "unsafe"  // a file is not as resolved makes it: refuse the run
)

// ResolverCheck is the helper's look at the bound files.
type ResolverCheck struct {
	// Files are the paths looked at (ResolverFiles).
	Files []string
	// Marker is the file whose presence says the helper restarted once for a
	// missing file.
	Marker string
	// Owner is the uid the files must have; with ok false there is no
	// resolver account, and root's is the owner.
	Owner func() (uid uint32, ok bool)
	// Log tells the administrator what the check found.
	Log func(msg string, args ...any)
	// lstat is unix.Lstat; a test replaces it (a link count of 0 needs a
	// bound file that was replaced).
	lstat func(string, *unix.Stat_t) error
}

// NewResolverCheck is the production check of pairing name.
func NewResolverCheck(name string, log func(string, ...any)) *ResolverCheck {
	return &ResolverCheck{Files: ResolverFiles, Marker: filepath.Join(checker.Dir(name), "resolver-restarted"), Owner: resolverOwner, Log: log}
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

// Judge is the check, to be made only while no run is going.
func (r *ResolverCheck) Judge() string {
	owner, ok := r.Owner()
	if !ok {
		owner = 0
	}
	missing := false
	for _, f := range r.Files {
		var st unix.Stat_t
		lstat := r.lstat
		if lstat == nil {
			lstat = func(p string, st *unix.Stat_t) error { return unix.Lstat(p, st) }
		}
		err := lstat(f, &st)
		switch {
		case errors.Is(err, unix.ENOENT):
			missing = true
			continue
		case err != nil:
			r.Log("a resolver file can't be looked at", "path", f)
			return ResolverUnsafe
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != owner || st.Mode&0o022 != 0 {
			r.Log("a resolver file is not a regular file of the resolver's account that others can't write", "path", f)
			return ResolverUnsafe
		}
		if st.Nlink == 0 {
			r.Log("a resolver file was replaced since the unit started: the helper exits and starts again", "path", f)
			return ResolverRestart
		}
	}
	if !missing {
		_ = os.Remove(r.Marker)
		return ResolverOK
	}
	// Missing: once.
	if _, err := os.Lstat(r.Marker); err == nil {
		return ResolverOK
	}
	f, err := os.OpenFile(r.Marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		// No marker can be made: the helper would not know it had tried, so
		// it does not.
		return ResolverOK
	}
	f.Close()
	r.Log("a resolver file is not there: the helper exits once and starts again, in case resolved started after it")
	return ResolverRestart
}
