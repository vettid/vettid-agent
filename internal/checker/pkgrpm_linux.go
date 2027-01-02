//go:build linux

package checker

// The rpm backend (AGENT-LINUX-RUNTIME §11.4, "How the package records are
// read"). The records are read with `rpm -q --qf` and compared by this code:
// the same fail-closed digest path as dpkg's and pacman's, and `rpm -V`'s
// verdict is never used (it skips what `%verify` excludes, a `%ghost`, and
// every file it could not read, as it sees fit, and prints a changed time or
// mode the check does not count).
//
// The owners of a path are `rpm -qf`'s answer (one line for each package:
// name, epoch, version, release, architecture). Each owner is then asked for
// its records by that full name (`rpm -q <name>-[<epoch>:]<version>-<release>.<arch>`),
// and the answer names the package it is about, so an update between the two
// questions gives "not checked", never a mix of two versions: a package that
// is not there any more, that is another, or that is two, leaves its paths in
// StateDatabase.
//
// The format of the second question (rpmQueryFormat) is one record: a header
// of the package's name, epoch, version, release, architecture and digest
// algorithm; a section of eight counts, which rpm itself makes (its
// :arraysize of each array); then eight sections, one array each. Every
// string is printed raw, for every rpm version alike (the :json of rpm 4.20
// and later is not used: older rpm, 4.19 of RHEL 10 and its rebuilds among
// them, does not have it). The separators are 0x1f (after each element) and
// 0x1e (after each section).
//
// Why a raw name, link target or digest can't be taken for another, or put
// the arrays out of line: the bytes of a name can only ADD separators to what
// rpm prints, never take one away, so no name can make a count smaller. This
// code requires (1) exactly ten 0x1e, so the record has the header, the
// counts, the eight sections and nothing else (a 0x1e inside a string adds
// one); (2) eight counts that rpm made and that are all the same number n; (3)
// that each section holds exactly n elements before it is split (a 0x1f
// inside a string adds an element, and the number rpm counted is the number
// of elements without it); and so no string holds a separator, and element i
// of each section is the file i's. As a second line, every string that is
// read is valid UTF-8 and holds no control character (0x00-0x1f, 0x7f: no
// newline, no NUL), and every number is plain digits and every digest
// hexadecimal.
//
// rpm runs from a fixed absolute path with LC_ALL=C and an environment of its
// own, with the root folder as its working folder, and with --dbpath set to
// the folder this code checked and watches. It gets no HOME: rpm reads
// ~/.rpmmacros and ~/.config/rpm with one, and without one it looks for
// .rpmmacros in the working folder (measured on rpm 4.14 to 6.1), which is why
// the working folder is "/" (cmd.Dir, and the test that guards it). Any output
// on its standard error, or an exit other than the expected one, is "not
// checked".
//
// The lock is rpm's transaction lock: an fcntl write lock on
// <dbpath>/.rpm.lock (rpm's %_rpmlock_path), probed with F_GETLK for a read
// lock, which takes nothing and sees only a write lock. A reader
// (`rpm -q`) does not take it. Quiet: the database's files are looked at
// before the questions and after; a change is the same result as a lock
// taken during the read.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/readlog"
)

// The program, at a fixed absolute path.
const rpmProg = "/usr/bin/rpm"

// Limits (chosen; not in the spec).
const (
	maxRpmOut     = 256 << 20 // bytes of one answer of rpm (a package of many files)
	maxRpmFiles   = 1 << 21   // files of one package
	maxRpmOwners  = 64        // packages that list one path
	rpmLockName   = ".rpm.lock"
	rpmSepElement = "\x1f"
	rpmSepSection = "\x1e"
	rpmSections   = 8 // the arrays of the second question
)

// rpmQueryFormat is the second question's --qf (see the comment above). The
// sizes are LONGFILESIZES (FILESIZES is "(none)" for a file over 4 GB). The
// sections: names, digests, flags, verify flags, modes, sizes, link targets,
// states.
const rpmQueryFormat = "%{NAME}\x1f%{EPOCH}\x1f%{VERSION}\x1f%{RELEASE}\x1f%{ARCH}\x1f%{FILEDIGESTALGO}\x1e" +
	"%{FILENAMES:arraysize}\x1f%{FILEDIGESTS:arraysize}\x1f%{FILEFLAGS:arraysize}\x1f%{FILEVERIFYFLAGS:arraysize}\x1f" +
	"%{FILEMODES:arraysize}\x1f%{LONGFILESIZES:arraysize}\x1f%{FILELINKTOS:arraysize}\x1f%{FILESTATES:arraysize}\x1f\x1e" +
	"[%{FILENAMES}\x1f]\x1e" +
	"[%{FILEDIGESTS}\x1f]\x1e" +
	"[%{FILEFLAGS}\x1f]\x1e" +
	"[%{FILEVERIFYFLAGS}\x1f]\x1e" +
	"[%{FILEMODES}\x1f]\x1e" +
	"[%{LONGFILESIZES}\x1f]\x1e" +
	"[%{FILELINKTOS}\x1f]\x1e" +
	"[%{FILESTATES}\x1f]\x1e\n"

// rpmOwnerFormat is the first question's --qf: one line for each owner.
const rpmOwnerFormat = "%{NAME}\x1f%{EPOCH}\x1f%{VERSION}\x1f%{RELEASE}\x1f%{ARCH}\n"

// rpm's file flags and verify flags, and the file states, as rpmfiles.h has
// them.
const (
	rpmfileGhost        = 1 << 6
	rpmverifyFileDigest = 1 << 0
	rpmverifySize       = 1 << 1
	rpmStateNormal      = 0
	rpmDigestAlgoMD5    = 1
	rpmDigestAlgoSHA256 = 8
)

// RpmRun runs the program at prog (an absolute path) with args, as PacmanRun
// does.
type RpmRun = PacmanRun

// Rpm is the rpm database below Root ("" in production).
type Rpm struct {
	Root     string
	Owner    uint32 // the owner of the folders and files: root (0) in production
	LockWait time.Duration
	Poll     time.Duration
	Now      func() (int64, error)                            // CLOCK_BOOTTIME ns (tests replace it)
	Sleep    func(ctx context.Context, d time.Duration) error // sleeps (tests replace it)
	Run      RpmRun                                           // runs a program (tests replace it)

	mu      sync.Mutex
	ready   bool
	dbRel   []string // %_dbpath's elements
	dbLog   string   // %_dbpath, as the system spells it
	lockRel []string // the lock file's folder's elements
	lockLog string   // %_rpmlock_path, as the system spells it
	lockEl  string   // the lock file's name
}

// NewRpm is the production rpm backend.
func NewRpm() *Rpm {
	return &Rpm{LockWait: DefaultLockWait, Poll: lockPoll, Now: Boottime, Sleep: sleepCtx}
}

// Name is "rpm".
func (r *Rpm) Name() string { return "rpm" }

func (r *Rpm) real(s string) string {
	if r.Root == "" {
		return s
	}
	return path.Join(r.Root, s)
}

func (r *Rpm) chain(rel ...string) Chain {
	start := "/"
	if r.Root != "" {
		start = r.Root
	}
	return Chain{Start: start, Rel: rel, Owner: r.Owner}
}

// runRpm is the production RpmRun: no PATH but /usr/bin, no locale but C, no
// HOME, no standard input, the root folder as the working folder (see the
// comment at the top: it is what keeps a .rpmmacros out of rpm's reach).
func runRpm(ctx context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
	return runProgramWith(ctx, maxRpmOut, []string{"LC_ALL=C", "PATH=/usr/bin"}, prog, args...)
}

// run runs rpm under ctx: a canceled ctx kills the child at once.
func (r *Rpm) run(ctx context.Context, args ...string) ([]byte, []byte, int, error) {
	f := r.Run
	if f == nil {
		f = runRpm
	}
	return f(ctx, r.real(rpmProg), args...)
}

// findProg is the pacman backend's check of a program, for rpm's.
func (r *Rpm) findProg() (bool, error) {
	return (&Pacman{Root: r.Root, Owner: r.Owner}).findProg(rpmProg)
}

// rpmCleanAbs says whether s is a clean absolute path of plain text, not "/".
func rpmCleanAbs(s string) bool {
	return path.IsAbs(s) && path.Clean(s) == s && s != "/" && plainText(s)
}

// prepare finds rpm, its database folder and its lock file, once. No rpm is
// ErrPkgNone; an answer that is not two clean absolute paths is an error.
func (r *Rpm) prepare(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ready {
		return nil
	}
	found, err := r.findProg()
	if err != nil {
		return err
	}
	if !found {
		return ErrPkgNone
	}
	out, errb, code, err := r.run(ctx, "-E", "%{_dbpath}\n%{_rpmlock_path}")
	if err != nil || code != 0 || len(errb) != 0 {
		return fmt.Errorf("%w: rpm -E failed", errUnread)
	}
	lines := strings.Split(string(out), "\n")
	if len(lines) != 3 || lines[2] != "" {
		return fmt.Errorf("%w: rpm -E did not write two lines", errUnread)
	}
	db := strings.TrimSuffix(lines[0], "/")
	lock := lines[1]
	if !rpmCleanAbs(db) || !rpmCleanAbs(lock) {
		return fmt.Errorf("%w: rpm's database or lock path is not a clean absolute path", errUnread)
	}
	// rpm writes its -shm and -wal files and its lock files in the database
	// folder, so the unit makes only the two folders writable; a folder that
	// rpm names other than these gives pkg_database at once, before any
	// `rpm -q`, since rpm's own write would fail there (§2, §11.4).
	if db != "/var/lib/rpm" && db != "/usr/lib/sysimage/rpm" {
		return fmt.Errorf("%w: rpm's database folder is not one of the two it may write", errUnread)
	}
	r.dbLog, r.dbRel = db, strings.Split(strings.TrimPrefix(db, "/"), "/")
	r.lockLog = lock
	dir, base := path.Split(lock)
	r.lockEl = base
	r.lockRel = strings.Split(strings.Trim(dir, "/"), "/")
	r.ready = true
	return nil
}

// rpmLockFileFit says the lock file is a regular file of the owner's.
func rpmLockFileFit(st *unix.Stat_t, owner uint32) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == owner
}

// lockHeld probes the transaction lock once, without taking it: a lock file
// that is not there is free, one that is not a regular file of the owner's is
// an error.
func (r *Rpm) lockHeld(ctx context.Context) (bool, error) {
	if err := r.prepare(ctx); err != nil {
		return false, err
	}
	dfd, err := r.chain(r.lockRel...).Open()
	if err != nil {
		if chainAbsent(err) {
			return false, ErrPkgNone
		}
		return false, err
	}
	defer unix.Close(dfd)
	fd, err := unix.Openat(dfd, r.lockEl, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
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
	if !rpmLockFileFit(&st, r.Owner) {
		return false, ErrFile
	}
	// F_RDLCK: the probe reports only a lock that conflicts with a read
	// lock, which is a write lock: rpm's transaction takes one, and only a
	// writer of the file (root) can. A probe with F_WRLCK would report a read
	// lock too, which any user can take on this world-readable file (0644)
	// and so hold the check off for good.
	fl := unix.Flock_t{Type: unix.F_RDLCK, Whence: 0, Start: 0, Len: 0}
	if err := unix.FcntlFlock(uintptr(fd), unix.F_GETLK, &fl); err != nil {
		return false, err
	}
	return fl.Type != unix.F_UNLCK, nil
}

func (r *Rpm) lockText() string { return r.lockLog }

// WaitLock waits until nobody holds rpm's transaction lock. Past LockWait it
// is ErrPkgLocked, and the text names the lock file; a clock that can't be
// read is a lock that can't be waited for.
func (r *Rpm) WaitLock(ctx context.Context) error {
	if err := r.prepare(ctx); err != nil {
		return ctxOr(ctx, err)
	}
	clockErr := func(err error) error {
		return fmt.Errorf("%w: no clock: %v: %s", ErrPkgLocked, err, r.lockText())
	}
	start, err := r.Now()
	if err != nil {
		return clockErr(err)
	}
	limit := lockLimit(ctx, r.LockWait)
	defer func() { // the pass's one wait for the lock is spent as it is waited
		if now, err := r.Now(); err == nil {
			lockCharge(ctx, time.Duration(now-start))
		}
	}()
	for {
		held, err := r.lockHeld(ctx)
		if err != nil {
			return ctxOr(ctx, err)
		}
		if !held {
			return nil
		}
		now, err := r.Now()
		if err != nil {
			return clockErr(err)
		}
		if now-start >= int64(limit) {
			return fmt.Errorf("%w: %s is held", &PkgLockedError{File: r.lockText()}, r.lockText())
		}
		if err := r.Sleep(ctx, min(r.Poll, time.Duration(int64(limit)-(now-start)))); err != nil {
			return err
		}
	}
}

// LockFree probes the lock once.
func (r *Rpm) LockFree() error {
	// Asked only after a Lookup that succeeded (prepare has run, so nothing
	// is run here); the context is the background's.
	held, err := r.lockHeld(context.Background())
	if err != nil {
		return err
	}
	if held {
		return fmt.Errorf("%w: %s is held", &PkgLockedError{File: r.lockText()}, r.lockText())
	}
	return nil
}

// ---- the database's quiet

// rpmDBFiles are the files of the backends rpm has (sqlite, ndb, bdb, lmdb);
// the first four hold the packages.
var rpmDBMain = []string{"rpmdb.sqlite", "Packages.db", "Packages", "data.mdb"}

const rpmDBWal = "rpmdb.sqlite-wal"

// rpmFingerprint is what is looked at of one database file.
type rpmFingerprint struct {
	ino        uint64
	size       int64
	mtim, ctim unix.Timespec
	present    bool
}

// fingerprint reads the database's files, as the owner's regular files that
// no group or other can write: the main file or files, and the write-ahead log (looked at only when it holds
// something: a reader may create it empty). No main file is ErrPkgNone.
//
// It can't see a rewrite of the main file at the same size in the same tick
// of the file system's clock: an rpm transaction copies its pages into
// rpmdb.sqlite in place at its end and leaves the write-ahead log empty, which
// counts as absent. That needs two writes in one tick with this look between
// them. The lock, probed after the read, shows only a transaction still running
// then; one that ended before is left to this comparison. What is left is
// harmless: a package's records are one header, asked for by its full name and
// checked against it, and the file is hashed against them, so at worst a
// second package that also claims the path is missed (AGENT-LINUX-RUNTIME
// §11.4, "How the package records are read").
func (r *Rpm) fingerprint(dfd int) ([]rpmFingerprint, error) {
	var out []rpmFingerprint
	any := false
	for _, n := range append(append([]string(nil), rpmDBMain...), rpmDBWal) {
		readlog.FileAt(dfd, n)
		var st unix.Stat_t
		if err := unix.Fstatat(dfd, n, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if absent(err) {
				out = append(out, rpmFingerprint{})
				continue
			}
			return nil, errUnread
		}
		// a regular file of the owner's that no group or other can write
		// (the folders are checked the same way)
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != r.Owner || st.Mode&0o022 != 0 {
			return nil, errUnread
		}
		if n == rpmDBWal {
			if st.Size == 0 {
				out = append(out, rpmFingerprint{})
				continue
			}
		} else {
			any = true
		}
		out = append(out, rpmFingerprint{ino: st.Ino, size: st.Size, mtim: st.Mtim, ctim: st.Ctim, present: true})
	}
	if !any {
		return nil, ErrPkgNone
	}
	return out, nil
}

// ---- the questions

// rpmNEVRA is a package as rpm names it.
type rpmNEVRA struct{ name, epoch, version, release, arch string }

// String is the owner's name as Owners holds it, and the argument of the
// second question: name-[epoch:]version-release.arch.
func (n rpmNEVRA) String() string {
	ev := n.version
	if n.epoch != "" {
		ev = n.epoch + ":" + ev
	}
	return n.name + "-" + ev + "-" + n.release + "." + n.arch
}

func rpmTokenOK(s, extra string, first func(byte) bool) bool {
	if s == "" || len(s) > 255 || !first(s[0]) {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(extra, c) >= 0) {
			return false
		}
	}
	return true
}

func alnumFirst(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// parseNEVRA reads the five fields rpm prints for a package: a name, an
// epoch ("(none)" or digits), a version, a release and an architecture, each
// of the characters rpm allows there, none that rpm could take for an option,
// a pattern or a separator of the name it builds.
func parseNEVRA(f []string) (rpmNEVRA, bool) {
	if len(f) != 5 {
		return rpmNEVRA{}, false
	}
	n := rpmNEVRA{name: f[0], epoch: f[1], version: f[2], release: f[3], arch: f[4]}
	if n.epoch == "(none)" {
		n.epoch = ""
	} else if _, ok := rpmUint(n.epoch, 32); !ok {
		return rpmNEVRA{}, false
	}
	ok := rpmTokenOK(n.name, "._+-", alnumFirst) && rpmTokenOK(n.version, "._+~^", alnumFirst) &&
		rpmTokenOK(n.release, "._+~^", alnumFirst) && rpmTokenOK(n.arch, "_", alnumFirst)
	return n, ok
}

// rpmAbsentMessage says whether rpm's output is, as a whole, what it says of
// a path no package lists.
func rpmUnownedMessage(out []byte, file string) bool {
	return string(out) == "file "+file+" is not owned by any package\n"
}

// ownersOf asks `rpm -qf`: the packages that list the path, none for a path
// no package lists. Anything else, and any output on standard error, is an
// error. A line that is not a package as rpm names one is an owner that can't
// be named: its text is "?" and the second question is not asked for it.
func (r *Rpm) ownersOf(ctx context.Context, file string) ([]rpmNEVRA, error) {
	out, errb, code, err := r.run(ctx, "--dbpath", r.dbLog, "-qf", "--qf", rpmOwnerFormat, "--", file)
	if err != nil || len(errb) != 0 {
		return nil, fmt.Errorf("%w: rpm -qf", errUnread)
	}
	if code == 1 && rpmUnownedMessage(out, file) {
		return nil, nil
	}
	if code != 0 {
		return nil, fmt.Errorf("%w: rpm -qf failed", errUnread)
	}
	s, ok := strings.CutSuffix(string(out), "\n")
	if !ok || s == "" {
		return nil, fmt.Errorf("%w: rpm -qf wrote no owner", errUnread)
	}
	// the lines are counted before they are split, so that what is allocated
	// is bounded by the limit and not by what rpm wrote
	if strings.Count(s, "\n") >= maxRpmOwners {
		return nil, fmt.Errorf("%w: rpm -qf wrote too many owners", errUnread)
	}
	lines := strings.Split(s, "\n")
	var owners []rpmNEVRA
	for _, l := range lines {
		n, ok := parseNEVRA(strings.Split(l, rpmSepElement))
		if !ok {
			n = rpmNEVRA{} // an owner that can't be named
		}
		owners = append(owners, n)
	}
	return owners, nil
}

// rpmRec is what a package's records say of one path.
type rpmRec struct {
	digest string
	algo   string // "md5" or "sha256" when digest is not empty
	flags  uint32
	vflags uint32
	mode   uint32
	size   int64
	link   string
	state  int64
	count  int // how many times the path is listed
}

// rpmPkg is the wanted paths' records of one package, or nil for a package in
// doubt.
type rpmPkg map[string]*rpmRec

// readPackage asks for the package's records by its full name, and keeps those
// of the wanted paths. A package in doubt (the question failed, the answer
// is another package, or is not in the format) is nil.
func (r *Rpm) readPackage(ctx context.Context, n rpmNEVRA, want map[string]bool, canon func(string) string) rpmPkg {
	out, errb, code, err := r.run(ctx, "--dbpath", r.dbLog, "-q", "--qf", rpmQueryFormat, "--", n.String())
	if err != nil || code != 0 || len(errb) != 0 {
		return nil
	}
	m, err := parseRpmRecord(out, n, want, canon)
	if err != nil {
		return nil
	}
	return m
}

var errRpmRecord = errors.New("an rpm record is not in the format")

// rpmStrings splits a section into its elements: each ends with the element
// separator, so an empty element is kept and an empty section has none. With
// want >= 0 the section must hold exactly that many, counted before it is
// split (so a count that rpm made bounds what is allocated).
func rpmStrings(sec string, want int) ([]string, bool) {
	if want >= 0 && strings.Count(sec, rpmSepElement) != want {
		return nil, false
	}
	if sec == "" {
		return nil, true
	}
	s, ok := strings.CutSuffix(sec, rpmSepElement)
	if !ok {
		return nil, false
	}
	return strings.Split(s, rpmSepElement), true
}

// rpmText checks one string rpm printed raw (a file's name or a link's
// target): valid UTF-8 and no control character, 0x00-0x1f and 0x7f (a
// separator, a newline and a NUL among them). A string that is not valid
// UTF-8 is refused, never read with U+FFFD in its place.
func rpmText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func rpmUint(s string, bits int) (uint64, bool) {
	v, err := strconv.ParseUint(s, 10, bits)
	if err != nil || s != strconv.FormatUint(v, 10) {
		return 0, false
	}
	return v, true
}

// parseRpmRecord reads the answer of the second question. It must be exactly
// one record, of the package asked for. It returns the wanted paths' records,
// with each name as canon spells it; a path listed twice (also by two
// spellings) has count 2.
func parseRpmRecord(out []byte, asked rpmNEVRA, want map[string]bool, canon func(string) string) (rpmPkg, error) {
	// the separators are counted before the split, at every level: what is
	// allocated is bounded by what the format says, not by what rpm wrote
	if strings.Count(string(out), rpmSepSection) != rpmSections+2 {
		return nil, errRpmRecord
	}
	parts := strings.Split(string(out), rpmSepSection)
	if len(parts) != rpmSections+3 || parts[rpmSections+2] != "\n" {
		return nil, errRpmRecord
	}
	if strings.Count(parts[0], rpmSepElement) != 5 {
		return nil, errRpmRecord
	}
	h := strings.Split(parts[0], rpmSepElement)
	got, ok := parseNEVRA(h[:5])
	if !ok || len(h) != 6 || got != asked {
		return nil, errRpmRecord
	}
	algo := ""
	switch h[5] {
	case "(none)", strconv.Itoa(rpmDigestAlgoMD5):
		algo = "md5"
	case strconv.Itoa(rpmDigestAlgoSHA256):
		algo = "sha256"
	}
	// the counts rpm made: eight numbers, all the same, the file count
	counts, ok := rpmStrings(parts[1], rpmSections)
	if !ok || len(counts) != rpmSections {
		return nil, errRpmRecord
	}
	nfiles := 0
	for i, c := range counts {
		v, ok := rpmUint(c, 32)
		if !ok || v == 0 || v > maxRpmFiles || i > 0 && int(v) != nfiles {
			return nil, errRpmRecord
		}
		nfiles = int(v)
	}
	var secs [rpmSections][]string
	for i := range secs {
		v, ok := rpmStrings(parts[i+2], nfiles) // the count, before the split
		if !ok || len(v) != nfiles {
			return nil, errRpmRecord
		}
		secs[i] = v
	}
	m := rpmPkg{}
	for i := 0; i < nfiles; i++ {
		// a name or target that is not text is a record that is not read,
		// whichever file it is of
		name, link := secs[0][i], secs[6][i]
		if name == "" || !rpmText(name) || !rpmText(link) {
			return nil, errRpmRecord
		}
		name = canon(name)
		if !want[name] {
			// the numbers of a file that is not wanted are not read: a
			// record that holds one we can't read is no worse for it
			continue
		}
		rec := &rpmRec{link: link}
		if old := m[name]; old != nil {
			old.count++
			continue
		}
		rec.count = 1
		d := secs[1][i]
		if d != "" {
			if strings.Trim(d, "0123456789abcdef") != "" || algo == "" ||
				algo == "md5" && len(d) != 32 || algo == "sha256" && len(d) != 64 {
				return nil, errRpmRecord
			}
			rec.digest, rec.algo = d, algo
		}
		fl, ok1 := rpmUint(secs[2][i], 32)
		vf, ok2 := rpmUint(secs[3][i], 32)
		md, ok3 := rpmUint(secs[4][i], 32)
		sz, ok4 := rpmUint(secs[5][i], 62)
		st, ok5 := rpmUint(secs[7][i], 8)
		if !(ok1 && ok2 && ok3 && ok4 && ok5) {
			return nil, errRpmRecord
		}
		rec.flags, rec.vflags, rec.mode, rec.size, rec.state = uint32(fl), uint32(vf), uint32(md), int64(sz), int64(st)
		m[name] = rec
	}
	return m, nil
}

// entryOf makes the PkgEntry's part for one owner's record: its kind, digest,
// size and target. ok false is a record that can't be used (not checked).
func (rec *rpmRec) entryOf() (e PkgEntry, ok bool) {
	e.Size = -1
	if rec.count != 1 || rec.state != rpmStateNormal {
		// listed twice, or a file replaced by another package's, not
		// installed, or of the wrong color: the package's digest does not
		// cover what is there
		return e, false
	}
	typ := rec.mode & unix.S_IFMT
	if rec.flags&rpmfileGhost != 0 {
		// A %ghost is listed, never checked: it has no digest to compare
		// (what the package manager would make there is not in the
		// package). A ghost link has its target compared, when it has one.
		if typ == unix.S_IFLNK && rec.link != "" {
			t := rec.link
			e.Target = &t
			return e, true
		}
		return e, true
	}
	switch typ {
	case unix.S_IFLNK:
		if rec.link == "" {
			return e, false
		}
		t := rec.link
		e.Target = &t
		return e, true
	case unix.S_IFDIR:
		e.Folder = true
		return e, true
	case unix.S_IFREG:
		e.Regular = true
		// %verify(not filedigest) says the digest is not to be looked at
		if rec.vflags&rpmverifyFileDigest != 0 && rec.digest != "" {
			e.Algo, e.Sum = rec.algo, rec.digest
			if rec.vflags&rpmverifySize != 0 {
				e.Size = rec.size
			}
		}
		return e, true
	}
	return e, false
}

// Lookup asks `rpm -qf` for each path's owners and each owner's records
// (rpm -q by the full name), and compares nothing itself: the records are the
// framework's to compare with the file. A path whose owner can't be read
// consistently, listed twice, or whose file's state is not "normal", is in
// StateDatabase (not checked; chosen; not in the spec). If the database's
// files change during the read the result is the same as a lock taken during
// it.
func (r *Rpm) Lookup(ctx context.Context, paths []string) (map[string]PkgEntry, error) {
	m, err := r.lookupDB(ctx, paths)
	// A canceled ctx is the answer, whatever else went wrong or was
	// swallowed on the way (a package in doubt, a child that was killed).
	if cerr := ctx.Err(); cerr != nil {
		return nil, cerr
	}
	return m, err
}

func (r *Rpm) lookupDB(ctx context.Context, paths []string) (map[string]PkgEntry, error) {
	if err := r.prepare(ctx); err != nil {
		return nil, err
	}
	dfd, err := r.chain(r.dbRel...).Open()
	if err != nil {
		if chainAbsent(err) {
			return nil, ErrPkgNone
		}
		return nil, err
	}
	defer unix.Close(dfd)
	before, err := r.fingerprint(dfd)
	if errors.Is(err, ErrPkgNone) {
		// The folder is there and holds no database: no `rpm -q` is run, since
		// a root rpm in an empty folder that is writable makes one and answers
		// "not installed" (§2, §11.4).
		return nil, ErrPkgEmptyDB
	}
	if err != nil {
		return nil, err
	}
	out, err := r.lookup(ctx, paths)
	if err != nil {
		return nil, err
	}
	after, err := r.fingerprint(dfd)
	if err != nil {
		return nil, err
	}
	for i := range before {
		if before[i] != after[i] {
			return nil, fmt.Errorf("%w: %s changed during the read", ErrPkgLocked, r.dbLog)
		}
	}
	return out, nil
}

func (r *Rpm) lookup(ctx context.Context, paths []string) (map[string]PkgEntry, error) {
	owners := map[string][]rpmNEVRA{}
	want := map[string]bool{}
	byPkg := map[rpmNEVRA]map[string]bool{} // package: its wanted paths
	for _, f := range paths {
		// A path that isn't clean and plain is never put to rpm (it is judged
		// unreadable by the framework).
		if !path.IsAbs(f) || path.Clean(f) != f || !plainText(f) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		own, err := r.ownersOf(ctx, f)
		if err != nil {
			return nil, err
		}
		if len(own) == 0 {
			continue // no package lists it: unowned
		}
		owners[f] = own
		want[f] = true
		for _, o := range own {
			if o == (rpmNEVRA{}) {
				continue
			}
			if byPkg[o] == nil {
				byPkg[o] = map[string]bool{}
			}
			byPkg[o][f] = true
		}
	}
	out := map[string]PkgEntry{}
	if len(want) == 0 {
		return out, nil
	}
	pkgs := make([]rpmNEVRA, 0, len(byPkg))
	for n := range byPkg {
		pkgs = append(pkgs, n)
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].String() < pkgs[j].String() })
	canon := r.canon()
	recs := map[rpmNEVRA]rpmPkg{}
	for _, n := range pkgs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		recs[n] = r.readPackage(ctx, n, byPkg[n], canon)
	}
	for f, own := range owners {
		out[f] = combineRpm(own, f, recs)
	}
	return out, nil
}

// canon spells a path of a package's list as the system does, as rpm -qf does
// (it resolves the folders of the path it is asked about, with the system's
// own links): the merged-/usr aliases of the framework (/bin, /lib, ...) that
// are links to usr/<name> here lead into /usr, so a package that lists
// /lib/modules/x and one that lists /usr/lib/modules/x list one file.
func (r *Rpm) canon() func(string) string {
	var pre []string
	for a := range mergedAliases {
		readlog.Entry(r.real(a))
		if t, err := os.Readlink(r.real(a)); err == nil && t == "usr"+a {
			pre = append(pre, a+"/")
		}
	}
	return func(n string) string {
		for _, a := range pre {
			if strings.HasPrefix(n, a) {
				return "/usr" + n
			}
		}
		return n
	}
}

// combineRpm makes the entry for one path from its owners' records.
func combineRpm(own []rpmNEVRA, f string, recs map[rpmNEVRA]rpmPkg) PkgEntry {
	names := make([]string, 0, len(own))
	for _, o := range own {
		if o == (rpmNEVRA{}) {
			names = append(names, "?")
		} else {
			names = append(names, o.String())
		}
	}
	sort.Strings(names)
	doubt := PkgEntry{Owners: names, Size: -1, State: StateDatabase}
	var entries []PkgEntry
	for _, o := range own {
		m := recs[o]
		rec := m[f]
		if o == (rpmNEVRA{}) || m == nil || rec == nil {
			return doubt // a package not read, or one that does not list the path as rpm -qf said
		}
		e, ok := rec.entryOf()
		if !ok {
			return doubt
		}
		entries = append(entries, e)
	}
	e := entries[0]
	e.Owners = names
	for i := 1; i < len(entries); i++ {
		o := entries[i]
		// a link in one package, something else in another, or two targets
		if (e.Target == nil) != (o.Target == nil) || e.Target != nil && *e.Target != *o.Target {
			return doubt
		}
		e.Regular, e.Folder = e.Regular || o.Regular, e.Folder || o.Folder
	}
	if len(entries) > 1 {
		e.Algo, e.Sum, e.Size = "", "", -1
	}
	return e
}
