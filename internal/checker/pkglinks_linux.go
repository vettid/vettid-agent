//go:build linux

package checker

import (
	"bytes"
	"io"
	"path"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/readlog"
)

// judgeLinks decides whether a `.policy` file's chain of links can be
// followed by the policy check's path unit (AGENT-LINUX-RUNTIME §2, "The
// policy check": it watches the polkit folders, and a change to a link or its
// target is seen only where it happens in one of them). The chain is the
// file's own path, then each link's target, in order, ending at the file that
// is read.
//
// Every place on the chain must be a direct entry of one of the watched
// folders (in.LinkDirs). The one exception is one link in /etc/alternatives
// (Debian's firewalld ships its action file that way, and update-alternatives
// retargets it without touching a polkit folder), which counts only if:
//   - it is a direct entry of that folder, which the path unit watches (the
//     unit's file says so: AltWatched), and is the only one on the chain;
//   - it is a link owned by AltOwner, in /etc/alternatives and /etc owned by
//     AltOwner and writable by neither group nor others, all judged on the
//     descriptors (chosen; not in the spec);
//   - the place before it and the place after it are in watched folders, and
//     the file that is read is never in /etc/alternatives.
//
// A link that is met on a folder of the path, so that the chain is not one
// line of links, is outside too. It returns the alternatives link that
// counted ("" for none), or the first place that is outside.
func (c *PkgChecker) judgeLinks(in PkgInput, steps []linkStep, final string, gone bool, stop string) (alt, outside string) {
	watched := func(p string) bool {
		d := path.Dir(p)
		for _, w := range in.LinkDirs {
			if d == w && path.Base(p) != "" {
				return true
			}
		}
		return false
	}
	loc := in.Path
	for _, s := range steps {
		if s.path != loc { // a link on a folder of the path, or the chain forks
			return "", s.path
		}
		switch {
		case watched(loc):
		case path.Dir(loc) == AlternativesDir && alt == "" && loc != in.Path && c.altCounts(s):
			alt = loc
		default:
			return "", loc
		}
		t := s.target
		// A ".." after a name is refused: worked out as text it can leave out
		// a folder that is not there yet, and a link that is made there later
		// would lead elsewhere with nothing watched changing. Only a target
		// that begins by climbing (and a "." anywhere) is the same as text
		// and on disk.
		if climbsAfterName(t) {
			return "", loc
		}
		if !path.IsAbs(t) {
			t = path.Join(path.Dir(s.path), t)
		}
		// The place is the lexical one: resolve met every link of the path
		// as it went, so a leading ".." in a target is resolved as it did,
		// and a chain that does not line up with it is refused above.
		loc = path.Clean(t)
		if alt == s.path && !watched(loc) { // the place after it is a watched one, directly
			return "", loc
		}
	}
	if !gone && final != loc {
		return "", final
	}
	// Where the walk stopped at something missing must be this very place:
	// otherwise a folder on the way is missing, and made later it would lead
	// elsewhere.
	if gone && stop != loc {
		return "", loc
	}
	if !watched(loc) {
		return "", loc
	}
	return alt, ""
}

// climbsAfterName says whether the link target t has a ".." element after an
// element that is a name.
func climbsAfterName(t string) bool {
	name := false
	for _, el := range strings.Split(t, "/") {
		switch el {
		case "", ".":
		case "..":
			if name {
				return true
			}
		default:
			name = true
		}
	}
	return false
}

// altCounts says whether the link s, a direct entry of /etc/alternatives,
// passes the checks of judgeLinks, on descriptors.
func (c *PkgChecker) altCounts(s linkStep) bool {
	if !c.altWatched() || strings.Contains(path.Base(s.path), "/") {
		return false
	}
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	etc, err := unix.Open(c.real("/etc"), flags, 0)
	if err != nil {
		return false
	}
	defer unix.Close(etc)
	if !c.altSafeDir(etc) {
		return false
	}
	ad, err := unix.Openat(etc, "alternatives", flags, 0)
	if err != nil {
		return false
	}
	defer unix.Close(ad)
	if !c.altSafeDir(ad) {
		return false
	}
	name := path.Base(s.path)
	readlog.FileAt(ad, name)
	var st unix.Stat_t
	if unix.Fstatat(ad, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFLNK || st.Uid != c.AltOwner {
		return false
	}
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(ad, name, buf)
	return err == nil && n < len(buf) && string(buf[:n]) == s.target
}

// altSafeDir says whether the folder open as fd is owned by AltOwner and
// writable by neither group nor others.
func (c *PkgChecker) altSafeDir(fd int) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Uid == c.AltOwner && st.Mode&0o022 == 0
}

// altWatched says whether /etc/alternatives is watched: AltWatched if set, else
// the instance of the template for it is enabled (a link of AltOwner's in
// paths.target.wants) and the template's file says that an instance watches
// its own path (a regular file of AltOwner's that is not writable by group or
// others, with the line PathChanged=%f; a last line with no newline at the end
// of the file counts, as systemd reads it).
func (c *PkgChecker) altWatched() bool {
	if c.AltWatched != nil {
		return c.AltWatched()
	}
	readlog.Entry(c.real(AlternativesWatchLink))
	var ls unix.Stat_t
	if unix.Lstat(c.real(AlternativesWatchLink), &ls) != nil || ls.Mode&unix.S_IFMT != unix.S_IFLNK || ls.Uid != c.AltOwner {
		return false
	}
	readlog.File(c.real(PolicyWatchUnit))
	fd, err := unix.Open(c.real(PolicyWatchUnit), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != c.AltOwner || st.Mode&0o022 != 0 || st.Size > 1<<20 {
		unix.Close(fd)
		return false
	}
	b, err := io.ReadAll(io.LimitReader(fdReader(fd), 1<<20+1))
	unix.Close(fd)
	return err == nil && len(b) <= 1<<20 && bytes.Contains(append(append([]byte("\n"), b...), '\n'), []byte("\nPathChanged=%f\n"))
}

type fdReader int

func (f fdReader) Read(p []byte) (int, error) {
	n, err := unix.Read(int(f), p)
	if n == 0 && err == nil {
		return 0, io.EOF
	}
	if n < 0 {
		n = 0
	}
	return n, err
}
