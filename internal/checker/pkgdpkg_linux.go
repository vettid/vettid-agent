//go:build linux

package checker

// The dpkg backend (AGENT-LINUX-RUNTIME §11.4, "How the package records are
// read"). The spec names `dpkg --verify` in "Which default" and "an
// md5sums entry" in "How the package records are read"; this reads the
// database itself, /var/lib/dpkg/info/<package>.list and <package>.md5sums,
// as root through the checker's safe readers (a folder chain of root's with
// no group or other write, files opened by descriptor below it, owned by
// root, one link, mode 0644), because the spec's rules (a file with no
// md5sums entry, a file more than one package claims, a link listed by a
// package) are rules about those files and `dpkg --verify` reports none of
// them, and because no program is run as root. Which of the two is meant is
// open (chosen; not in the spec) and the report says so.
//
// dpkg's records hold an MD5 and no size, and no link target.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The files of dpkg's database.
var (
	dpkgInfoRel  = []string{"var", "lib", "dpkg", "info"}
	dpkgDirRel   = []string{"var", "lib", "dpkg"}
	dpkgLockName = "lock-frontend" // dpkg's frontend lock (§11.4)
)

// Limits (chosen; not in the spec).
const (
	maxDpkgList = 64 << 20 // bytes of one .list file
	maxDpkgSums = 32 << 20 // bytes of one .md5sums file
	maxDpkgInfo = 1 << 17  // entries of the info folder
)

// DefaultLockWait is how long WaitLock waits for the lock (chosen; not in
// the spec: "waits until the package manager's lock is free", and a lock
// that stays for minutes keeps the result "not checked"): five minutes on
// CLOCK_BOOTTIME.
const (
	DefaultLockWait = 5 * time.Minute
	lockPoll        = 250 * time.Millisecond
)

// Dpkg is the dpkg database below Root ("" in production).
type Dpkg struct {
	Root     string
	Owner    uint32 // the owner of the folders and files: root (0) in production
	LockWait time.Duration
	Poll     time.Duration
	Now      func() (int64, error)                            // CLOCK_BOOTTIME ns (tests replace it)
	Sleep    func(ctx context.Context, d time.Duration) error // sleeps (tests replace it)
}

// NewDpkg is the production dpkg backend.
func NewDpkg() *Dpkg {
	return &Dpkg{LockWait: DefaultLockWait, Poll: lockPoll, Now: Boottime, Sleep: sleepCtx}
}

// Name is "dpkg".
func (d *Dpkg) Name() string { return "dpkg" }

func (d *Dpkg) chain(rel []string) Chain {
	start := "/"
	if d.Root != "" {
		start = d.Root
	}
	return Chain{Start: start, Rel: rel, Owner: d.Owner}
}

// WaitLock waits until nobody holds dpkg's frontend lock (an fcntl lock on
// /var/lib/dpkg/lock-frontend, which dpkg and apt take for their whole run).
// It asks with F_GETLK and takes nothing, so an apt that starts meanwhile is
// not turned away by it (chosen; not in the spec). A lock file that is not
// there is free. Past LockWait it is ErrPkgLocked; a lock that can't be
// asked about is an error.
func (d *Dpkg) WaitLock(ctx context.Context) error {
	start, err := d.Now()
	if err != nil {
		return err
	}
	for {
		held, err := d.lockHeld()
		if err != nil {
			return err
		}
		if !held {
			return nil
		}
		now, err := d.Now()
		if err != nil {
			return err
		}
		if now-start >= int64(d.LockWait) {
			return ErrPkgLocked
		}
		if err := d.Sleep(ctx, d.Poll); err != nil {
			return err
		}
	}
}

func (d *Dpkg) lockHeld() (bool, error) {
	dfd, err := d.chain(dpkgDirRel).Open()
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return false, ErrPkgNone
		}
		return false, err
	}
	defer unix.Close(dfd)
	fd, err := unix.Openat(dfd, dpkgLockName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		if absent(err) {
			return false, nil
		}
		return false, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != d.Owner {
		return false, ErrFile
	}
	fl := unix.Flock_t{Type: unix.F_WRLCK, Whence: 0, Start: 0, Len: 0}
	if err := unix.FcntlFlock(uintptr(fd), unix.F_GETLK, &fl); err != nil {
		return false, err
	}
	return fl.Type != unix.F_UNLCK, nil
}

// Lookup reads every package's .list for the paths asked, and the .md5sums
// of the packages that list one.
func (d *Dpkg) Lookup(paths []string) (map[string]PkgEntry, error) {
	info, err := d.chain(dpkgInfoRel).Open()
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return nil, ErrPkgNone
		}
		return nil, err
	}
	defer unix.Close(info)
	dup, err := unix.Dup(info)
	if err != nil {
		return nil, errUnread
	}
	f := os.NewFile(uintptr(dup), "")
	names, err := f.Readdirnames(maxDpkgInfo + 1)
	f.Close()
	if err != nil || len(names) > maxDpkgInfo {
		return nil, errUnread
	}
	sort.Strings(names)
	want := map[string]bool{}
	for _, p := range paths {
		want[p] = true
	}
	owners := map[string][]string{}
	for _, n := range names {
		pkg, ok := strings.CutSuffix(n, ".list")
		if !ok {
			continue
		}
		b, err := ReadOwnedFileAt(info, n, maxDpkgList, d.Owner, -1, 0o644)
		if err != nil {
			return nil, errUnread
		}
		for len(b) > 0 {
			line := b
			if i := bytes.IndexByte(b, '\n'); i >= 0 {
				line, b = b[:i], b[i+1:]
			} else {
				b = nil
			}
			if len(line) > 0 && line[0] == '/' && want[string(line)] {
				owners[string(line)] = append(owners[string(line)], pkg)
			}
		}
	}
	out := map[string]PkgEntry{}
	sums := map[string]map[string]string{} // package: path: md5, "" for an ambiguous one
	for p, pk := range owners {
		e := PkgEntry{Owners: pk, Size: -1}
		if len(pk) == 1 {
			m, ok := sums[pk[0]]
			if !ok {
				if m, err = d.readSums(info, pk[0]); err != nil {
					return nil, err
				}
				sums[pk[0]] = m
			}
			if s := m[p]; s != "" && s != ambiguousSum {
				e.Algo, e.Sum = "md5", s
			}
		}
		out[p] = e
	}
	return out, nil
}

// ambiguousSum marks a path an md5sums lists twice with different sums.
const ambiguousSum = "!"

// readSums reads a package's md5sums: lines "<32 hex>  <path without the
// leading slash>". A package with none has no records; a path listed twice
// with different sums has none for that path (ambiguousSum); a line that is not in the
// format makes the file unreadable.
func (d *Dpkg) readSums(info int, pkg string) (map[string]string, error) {
	b, err := ReadOwnedFileAt(info, pkg+".md5sums", maxDpkgSums, d.Owner, -1, 0o644)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return map[string]string{}, nil
		}
		return nil, errUnread
	}
	m := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		if len(line) < 35 || line[32:34] != "  " {
			return nil, errUnread
		}
		sum := line[:32]
		for _, c := range []byte(sum) {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return nil, errUnread
			}
		}
		p := "/" + strings.TrimPrefix(line[34:], "/")
		if old, seen := m[p]; seen && (old != sum || old == ambiguousSum) {
			m[p] = ambiguousSum
			continue
		}
		m[p] = sum
	}
	return m, nil
}
