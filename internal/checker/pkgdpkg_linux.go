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
// open: §11.4's dpkg records are read from the database files (chosen; not
// in the spec), and the PR says so.
//
// dpkg's records hold an MD5 and no size, and no link target.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/readlog"
)

// The files of dpkg's database.
var (
	dpkgInfoRel = []string{"var", "lib", "dpkg", "info"}
	dpkgDirRel  = []string{"var", "lib", "dpkg"}
	// dpkg's frontend lock (§11.4) and its database lock, both probed
	// (the second is chosen; not in the spec)
	dpkgLockNames = []string{"lock-frontend", "lock"}
)

// Limits (chosen; not in the spec).
const (
	maxDpkgList   = 64 << 20  // bytes of one .list file
	maxDpkgSums   = 32 << 20  // bytes of one .md5sums file
	maxDpkgInfo   = 1 << 17   // entries of the info folder
	maxDpkgStatus = 128 << 20 // bytes of /var/lib/dpkg/status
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
	loopHook func(loop, name string)                          // called in each loop of Lookup after its context check (tests)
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
	// A clock that can't be read is a lock that can't be waited for.
	clockErr := func(err error) error { return fmt.Errorf("%w: no clock: %v", ErrPkgLocked, err) }
	start, err := d.Now()
	if err != nil {
		return clockErr(err)
	}
	limit := lockLimit(ctx, d.LockWait)
	defer func() { // the pass's one wait for the lock is spent as it is waited
		if now, err := d.Now(); err == nil {
			lockCharge(ctx, time.Duration(now-start))
		}
	}()
	for {
		held, err := d.lockHeld()
		if err != nil {
			return ctxOr(ctx, err)
		}
		if held == "" {
			return nil
		}
		now, err := d.Now()
		if err != nil {
			return clockErr(err)
		}
		if now-start >= int64(limit) {
			return &PkgLockedError{File: held}
		}
		if err := d.Sleep(ctx, min(d.Poll, time.Duration(int64(limit)-(now-start)))); err != nil {
			return err
		}
	}
}

// lockHeld is the absolute path of the lock that is held, "" if none is.
func (d *Dpkg) lockHeld() (string, error) {
	for _, n := range dpkgLockNames {
		held, err := d.lockHeldOn(n)
		if held {
			return path.Join("/", path.Join(dpkgDirRel...), n), nil
		}
		if err != nil {
			return "", err
		}
	}
	return "", nil
}

// LockFree probes the locks once: nil when neither is held, ErrPkgLocked
// when one is, any other error when it can't be told.
func (d *Dpkg) LockFree() error {
	held, err := d.lockHeld()
	if err != nil {
		return err
	}
	if held != "" {
		return &PkgLockedError{File: held}
	}
	return nil
}

func (d *Dpkg) lockHeldOn(name string) (bool, error) {
	dfd, err := d.chain(dpkgDirRel).Open()
	if err != nil {
		if chainAbsent(err) {
			return false, ErrPkgNone
		}
		return false, err
	}
	defer unix.Close(dfd)
	fd, err := unix.Openat(dfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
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
func (d *Dpkg) Lookup(ctx context.Context, paths []string) (map[string]PkgEntry, error) {
	m, err := d.lookupDB(ctx, paths)
	if cerr := ctx.Err(); cerr != nil { // a canceled ctx is the answer
		return nil, cerr
	}
	return m, err
}

func (d *Dpkg) lookupDB(ctx context.Context, paths []string) (map[string]PkgEntry, error) {
	info, err := d.chain(dpkgInfoRel).Open()
	if err != nil {
		if chainAbsent(err) {
			return nil, ErrPkgNone
		}
		return nil, err
	}
	defer unix.Close(info)
	if err := d.quiet(); err != nil {
		return nil, err
	}
	diverted, err := d.readDiversions()
	if err != nil {
		return nil, err
	}
	dup, err := unix.Dup(info)
	if err != nil {
		return nil, errUnread
	}
	f := os.NewFile(uintptr(dup), "")
	readlog.DirAt(info)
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
	folder := map[string]bool{}
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if d.loopHook != nil {
			d.loopHook("list", n)
		}
		pkg, ok := strings.CutSuffix(n, ".list")
		if !ok {
			continue
		}
		b, err := readRecordAt(info, n, maxDpkgList, d.Owner, -1, 0o644)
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
			if len(line) == 0 || line[0] != '/' {
				continue
			}
			if want[string(line)] {
				owners[string(line)] = append(owners[string(line)], pkg)
			}
			// A path with another listed path below it is a folder (a
			// .list holds no types).
			for i := len(line) - 1; i > 0; i-- {
				if line[i] == '/' && want[string(line[:i])] {
					folder[string(line[:i])] = true
				}
			}
		}
	}
	var status map[string][]dpkgStatus
	if len(owners) > 0 {
		if status, err = d.readStatus(); err != nil {
			return nil, err
		}
	}
	out := map[string]PkgEntry{}
	sums := map[string]map[string]string{} // package: path: md5, ambiguousSum for an ambiguous one
	// A package whose md5sums can't be read, or is not in the format, makes
	// every path it owns StateDatabase ("pkg_database:<file>"; chosen; not in
	// the spec) and the rest of the check goes on: its paths are not judged,
	// are never recorded, and a `.policy` file or a helper among them is
	// "could not check", so it is fail-closed for that package's paths.
	badSums := map[string]bool{}
	sumsOf := func(pkg string) (map[string]string, error) {
		if badSums[pkg] {
			return nil, errUnread
		}
		m, ok := sums[pkg]
		if !ok {
			var err error
			if m, err = d.readSums(info, pkg); err != nil {
				badSums[pkg] = true
				return nil, err
			}
			sums[pkg] = m
		}
		return m, nil
	}
	for p, pk := range owners {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if d.loopHook != nil {
			d.loopHook("owner", p)
		}
		e := PkgEntry{Owners: pk, Size: -1, Folder: folder[p]}
		for _, o := range pk {
			if st := stateOf(status, o); st != "" && e.State == "" {
				e.State = st
			}
		}
		var first string
		same := true
		for i, o := range pk {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if d.loopHook != nil {
				d.loopHook("sums", o)
			}
			m, err := sumsOf(o)
			if err != nil {
				if e.State == "" {
					e.State = StateDatabase
				}
				continue
			}
			s, has := m[p]
			// What shows a regular file shipped here: an md5sums entry, a
			// Conffiles entry, or a package with no md5sums file at all,
			// whose every path may be one. A packaged empty folder (a
			// listed path with nothing below it and no such evidence)
			// looks like a link's path and passes as a link step: a stated
			// limit (chosen; not in the spec). It takes root, and leaves the
			// content genuine (the target's content is still checked). Link
			// steps are not refused in general: /etc/alternatives is full of them.
			if has || m == nil || conffile(status, o, p) {
				e.Regular = true
			}
			if s == ambiguousSum {
				s = ""
			}
			if i == 0 {
				first = s
			} else if s != first || s == "" || multiArchName(o) != multiArchName(pk[0]) {
				same = false
			}
		}
		// One package installed for two architectures (Multi-Arch: same)
		// that lists a file with equal sums is one owner (chosen; not in
		// the spec); differing sums leave it claimed more than once.
		if len(pk) > 1 && same {
			e.Owners = pk[:1]
		}
		if len(e.Owners) == 1 && first != "" {
			e.Algo, e.Sum = "md5", first
		}
		if diverted[p] {
			e.State = StateDiverted
		}
		out[p] = e
	}
	// A diverted path with no owner is still not judged.
	for _, p := range paths {
		if _, ok := out[p]; !ok && diverted[p] {
			out[p] = PkgEntry{State: StateDiverted, Size: -1}
		}
	}
	return out, nil
}

// StateDiverted is the state of a path that dpkg's diversions name, as the
// path diverted or the one it is diverted to: its real file is not the one
// the package's records are about, and this reads no further than saying so
// (chosen; not in the spec; a stated limit): the file is not checked,
// "pkg_diverted".
const StateDiverted = "diverted"

// StateDatabase is the state of a path whose owner's md5sums can't be read.
const StateDatabase = "database"

// quiet says nobody is in the middle of a change: any entry in
// /var/lib/dpkg/updates (an interrupted or running operation's journal) is
// ErrPkgUpdates (chosen; not in the spec).
func (d *Dpkg) quiet() error {
	dfd, err := d.chain(dpkgDirRel).Open()
	if err != nil {
		return errUnread
	}
	defer unix.Close(dfd)
	readlog.DirAtName(dfd, "updates") // noted before it is opened: an absent one that appears is a change
	ufd, err := unix.Openat(dfd, "updates", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return errUnread
	}
	f := os.NewFile(uintptr(ufd), "")
	defer f.Close()
	readlog.DirAt(ufd)
	var st unix.Stat_t
	if unix.Fstat(ufd, &st) != nil || st.Uid != d.Owner || st.Mode&0o022 != 0 {
		return errUnread
	}
	names, err := f.Readdirnames(-1)
	if err != nil {
		return errUnread
	}
	// dpkg reads only the entries named by digits alone (its journal of
	// updates); any other name it ignores, so this does too. A digits-only
	// name that isn't a regular file is a doubt.
	pending := false
	for _, n := range names {
		if n == "" || strings.Trim(n, "0123456789") != "" {
			continue
		}
		var est unix.Stat_t
		if unix.Fstatat(ufd, n, &est, unix.AT_SYMLINK_NOFOLLOW) != nil || est.Mode&unix.S_IFMT != unix.S_IFREG {
			return errUnread
		}
		pending = true
	}
	if pending {
		return ErrPkgUpdates
	}
	return nil
}

// readDiversions reads /var/lib/dpkg/diversions: groups of three lines (the
// path, where it is diverted to, the package). A file that is not in that
// form is unreadable; none is no diversions.
func (d *Dpkg) readDiversions() (map[string]bool, error) {
	dfd, err := d.chain(dpkgDirRel).Open()
	if err != nil {
		return nil, errUnread
	}
	defer unix.Close(dfd)
	b, err := readRecordAt(dfd, "diversions", maxDpkgSums, d.Owner, -1, 0o644)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, nil
		}
		return nil, errUnread
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if string(b) == "" {
		return nil, nil
	}
	if len(lines)%3 != 0 {
		return nil, errUnread
	}
	out := map[string]bool{}
	for i := 0; i < len(lines); i += 3 {
		if lines[i][:min(1, len(lines[i]))] != "/" || lines[i+1][:min(1, len(lines[i+1]))] != "/" {
			return nil, errUnread
		}
		out[lines[i]], out[lines[i+1]] = true, true
	}
	return out, nil
}

// multiArchName is a package's name without its architecture.
func multiArchName(pkg string) string {
	n, _, _ := strings.Cut(pkg, ":")
	return n
}

// ambiguousSum marks a path an md5sums lists twice with different sums.
const ambiguousSum = "!"

// readSums reads a package's md5sums: lines "<32 hex>  <path without the
// leading slash>". A package with none has no records; a path listed twice
// with different sums has none for that path (ambiguousSum); a line that is not in the
// format makes the file unreadable.
func (d *Dpkg) readSums(info int, pkg string) (map[string]string, error) {
	b, err := readRecordAt(info, pkg+".md5sums", maxDpkgSums, d.Owner, -1, 0o644)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, nil // no md5sums file at all: nil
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
		// as dpkg does: a leading "./" or "/" is taken off, and what is left
		// must be a clean relative path
		rel := line[34:]
		if r, ok := strings.CutPrefix(rel, "./"); ok {
			rel = r
		} else if r, ok := strings.CutPrefix(rel, "/"); ok {
			rel = r
		}
		if rel == "" || path.Clean(rel) != rel || path.IsAbs(rel) || rel == "." || strings.HasPrefix(rel, "../") {
			return nil, errUnread
		}
		p := "/" + rel
		if old, seen := m[p]; seen && (old != sum || old == ambiguousSum) {
			m[p] = ambiguousSum
			continue
		}
		m[p] = sum
	}
	return m, nil
}

// dpkg's own words of the Status field: want, flag and status.
var (
	dpkgWants  = map[string]bool{"unknown": true, "install": true, "hold": true, "deinstall": true, "purge": true}
	dpkgFlags  = map[string]bool{"ok": true, "reinstreq": true}
	dpkgStates = map[string]bool{"not-installed": true, "config-files": true, "half-installed": true, "unpacked": true,
		"half-configured": true, "triggers-awaited": true, "triggers-pending": true, "installed": true}
)

// dpkgStatus is one stanza of /var/lib/dpkg/status as far as it is read.
type dpkgStatus struct {
	arch, state string
	conf        map[string]bool // the paths of its Conffiles field
}

// stateOf is the state of the package a .list file is named for ("foo" or
// "foo:arch"): "" for `install ok installed`; else the state's word with
// "-" as "_" ("half_installed"), "want_<word>" for an installed package
// that isn't wanted installed (a hold), and "no_status" for no stanza or no
// Status line. "foo" with several stanzas must have them all installed.
func stateOf(status map[string][]dpkgStatus, list string) string {
	name, arch, qualified := strings.Cut(list, ":")
	ss := status[name]
	if len(ss) == 0 {
		return "no_status"
	}
	if qualified {
		for _, s := range ss {
			if s.arch == arch {
				return s.state
			}
		}
		return "no_status"
	}
	// An unqualified name: all stanzas installed, or exactly one installed
	// with the others only leftovers (config-files, not-installed) of an
	// earlier architecture or version (chosen; not in the spec). Any other
	// mix is the first state that isn't installed.
	installed, first := 0, ""
	leftovers := true
	for _, s := range ss {
		switch s.state {
		case "":
			installed++
		case "config_files", "not_installed":
		default:
			leftovers = false
		}
		if s.state != "" && first == "" {
			first = s.state
		}
	}
	if first == "" || installed == 1 && leftovers {
		return ""
	}
	return first
}

// conffile says whether the package a .list file is named for lists p in
// its Conffiles field (a path dpkg ships as a regular file whose md5 is
// kept there, not in md5sums).
func conffile(status map[string][]dpkgStatus, list, p string) bool {
	name, arch, qualified := strings.Cut(list, ":")
	for _, s := range status[name] {
		if (!qualified || s.arch == arch) && s.conf[p] {
			return true
		}
	}
	return false
}

// installedState is the one place that says which states of dpkg's three
// status words count as installed: "" for `install ok installed`; otherwise
// the state's word with "-" as "_" ("half_installed"), or "want_<want>_<flag>"
// for an installed package that isn't wanted installed (a hold). Whether a
// held package counts is decided here: hold is a selection, not a state, so
// `hold ok installed` is installed; deinstall, purge and the rest are not
// (chosen; not in the spec).
func installedState(want, flag, state string) string {
	switch {
	case state != "installed":
		return strings.ReplaceAll(state, "-", "_")
	case want != "install" && want != "hold" || flag != "ok":
		return "want_" + strings.ReplaceAll(want+"_"+flag, "-", "_")
	}
	return ""
}

// readStatus reads /var/lib/dpkg/status: stanzas of "Key: value" lines
// (continuation lines start with a blank), separated by empty lines. Each
// stanza's state is "" for `install ok installed`. A file that is not in
// that form, or can't be read, is unreadable (chosen; not in the spec).
func (d *Dpkg) readStatus() (map[string][]dpkgStatus, error) {
	dfd, err := d.chain(dpkgDirRel).Open()
	if err != nil {
		return nil, errUnread
	}
	defer unix.Close(dfd)
	b, err := readRecordAt(dfd, "status", maxDpkgStatus, d.Owner, -1, 0o644)
	if err != nil {
		return nil, errUnread
	}
	out := map[string][]dpkgStatus{}
	for _, stanza := range strings.Split(string(b), "\n\n") {
		var pkg, arch, status string
		var conf map[string]bool
		inConf, seen := false, false
		for _, line := range strings.Split(stanza, "\n") {
			if line == "" {
				continue
			}
			if line[0] == ' ' || line[0] == '\t' {
				// a continuation line: of Conffiles, " <path> <md5> [obsolete]"
				if f := strings.Fields(line); inConf && len(f) > 0 {
					if conf == nil {
						conf = map[string]bool{}
					}
					conf[f[0]] = true
				}
				continue
			}
			inConf = false
			k, v, ok := strings.Cut(line, ": ")
			if !ok {
				if strings.HasSuffix(line, ":") {
					inConf = strings.TrimSuffix(line, ":") == "Conffiles"
					continue // an empty field
				}
				return nil, errUnread
			}
			seen = true
			switch k {
			case "Package":
				pkg = v
			case "Architecture":
				arch = v
			case "Status":
				status = v
			case "Conffiles":
				inConf = true
			}
		}
		if !seen {
			continue
		}
		if pkg == "" {
			return nil, errUnread
		}
		st := dpkgStatus{arch: arch, conf: conf}
		w := strings.Fields(status)
		switch {
		case status == "":
			st.state = "no_status"
		case len(w) != 3:
			return nil, errUnread
		case !dpkgWants[w[0]] || !dpkgFlags[w[1]] || !dpkgStates[w[2]]:
			// only dpkg's own words; a state word is never turned into a
			// verdict (chosen; not in the spec)
			return nil, errUnread
		default:
			st.state = installedState(w[0], w[1], w[2])
		}
		out[pkg] = append(out[pkg], st)
	}
	return out, nil
}
