//go:build linux

package checker

// The package check's framework (AGENT-LINUX-RUNTIME §11.4, "Which default"
// and "How the package records are read"): which package manager is the
// system's, each path resolved through its links with every link listed by a
// package, the final regular file owned by exactly one package and unchanged
// (its digest and size; a changed time or mode alone is not a change), and
// what each file's record is in admin.json. A backend (dpkg and pacman here, rpm
// later) answers only what its database says; everything else is
// here, so the three judge alike.

import (
	"context"
	"crypto/md5" // #nosec G501: dpkg's md5sums records MD5; it is compared, not trusted for secrecy
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/readlog"
)

// PkgEntry is what a package database says about one path.
type PkgEntry struct {
	Owners []string // the packages that list the path; none: no package owns it
	// The recorded digest of the file's content: Algo is "md5" or "sha256",
	// Sum lowercase hexadecimal; "" when the database records none (dpkg
	// with no md5sums entry, rpm's %ghost, a pacman mtree entry with no
	// sha256digest).
	Algo, Sum string
	Size      int64   // the recorded size; -1 when the database records none (dpkg's md5sums holds none)
	Target    *string // the recorded target of a link; nil when the manager records none (dpkg)
	// For a manager that records no link target (dpkg), what its records
	// say about the type of the path, so a link can't stand where it shipped
	// something else: Regular, a package shipped a regular file here (an
	// md5sums entry); Folder, another listed path lies below it.
	Regular, Folder bool
	// State is the state of an owning package that is not installed
	// ("half_installed", "unpacked", "no_status", ...), "" when every owner
	// is `install ok installed`. dpkg only: its status file (chosen; not in
	// the spec).
	State string
}

// PkgBackend is one package manager's database.
type PkgBackend interface {
	Name() string
	// WaitLock returns when the manager's lock is free, ErrPkgLocked if it
	// stays held past the wait, any other error if it can't be told.
	WaitLock(ctx context.Context) error
	// LockFree probes the lock once: nil if free, ErrPkgLocked if held. It
	// is asked again after the database and the files were read.
	LockFree() error
	// Lookup answers for each path (absolute, as the system spells it). A
	// path no package lists has no key, or an entry with no owners.
	// ErrPkgNone says there is no such database here; any other error, that
	// it exists but can't be read.
	// A canceled ctx stops the read, kills a program it runs, and is the
	// error returned (ctx.Err()).
	Lookup(ctx context.Context, paths []string) (map[string]PkgEntry, error)
}

// PkgLockedError is ErrPkgLocked with the lock file that was seen held (a
// manager's own lock path). It is ErrPkgLocked for errors.Is, and its text is
// ErrPkgLocked's, so a caller that wraps it adds the detail. The records that
// changed during the read, and a clock that can't be read, are plain
// ErrPkgLocked with no file.
type PkgLockedError struct{ File string }

func (e *PkgLockedError) Error() string        { return ErrPkgLocked.Error() }
func (e *PkgLockedError) Is(target error) bool { return target == ErrPkgLocked }

// pkgLockedFile is the lock file an error says was held, "" for none.
func pkgLockedFile(err error) string {
	var le *PkgLockedError
	if errors.As(err, &le) {
		return le.File
	}
	return ""
}

// Errors of the package check.
var (
	ErrPkgLocked = errors.New("the package manager's lock stayed held")
	ErrPkgNone   = errors.New("no database of this package manager here")
	ErrPkgLoop   = errors.New("links without an end")
	// ErrPkgEmptyDB: a database folder is there and holds no database. It is
	// no database of this manager when another manager owns polkitd's program,
	// and the database that can't be read (pkg_database) when none does.
	ErrPkgEmptyDB = errors.New("the database folder holds no database")
	// ErrPkgUpdates: the manager has an operation under way or interrupted.
	ErrPkgUpdates = errors.New("the package manager has updates pending")
)

// PkgStatus is the verdict on one path.
type PkgStatus string

// The statuses. A file with status other than PkgOK or PkgAbsent is a
// finding: PkgUnowned and PkgChanged are the ones the spec counts as a
// grant (for a `.policy` file) and the others are "could not check".
const (
	PkgOK         PkgStatus = "ok"
	PkgAbsent     PkgStatus = "absent"     // the path, or a target on the way, is not there: nothing to check
	PkgUnowned    PkgStatus = "unowned"    // no package lists the file or a link on the way
	PkgChanged    PkgStatus = "changed"    // its digest or size, or a link's recorded target, differs from the database's
	PkgNoDigest   PkgStatus = "no_digest"  // owned, but the database records no digest for it
	PkgMultiple   PkgStatus = "multiple"   // more than one package lists it
	PkgUnreadable PkgStatus = "unreadable" // it, or a folder, link or record on the way, can't be read, or is not a regular file
	PkgLoop       PkgStatus = "loop"       // more links than the limit
	// PkgLinkOutside: a link chain of a `.policy` file leaves the folders the
	// policy check's path unit watches (see judgeLinks), so a change to it
	// would not be seen; PkgFile.Detail names the place.
	PkgLinkOutside PkgStatus = "link_outside"
)

// The statuses a package's state can give, spelled out (no state word of the
// database becomes a status by conversion): the states of dpkg's Status
// field, with "-" as "_", "want_<want>_<flag>" for an installed package not
// wanted installed or held, "no_status", "diverted" and "database".
var stateStatuses = func() map[string]PkgStatus {
	m := map[string]PkgStatus{}
	for _, st := range []string{"not_installed", "config_files", "half_installed", "unpacked", "half_configured",
		"triggers_awaited", "triggers_pending", "no_status", StateDiverted, StateDatabase} {
		m[st] = PkgStatus(st) // the keys are the constants above, not input
	}
	for _, w := range []string{"unknown", "install", "hold", "deinstall", "purge"} {
		for _, fl := range []string{"ok", "reinstreq"} {
			m["want_"+w+"_"+fl] = PkgStatus("want_" + w + "_" + fl)
		}
	}
	return m
}()

// stateStatus maps a state to its status; a state it doesn't know is
// unreadable (fail closed), never a status of its own.
func stateStatus(state string) PkgStatus {
	if s, ok := stateStatuses[state]; ok {
		return s
	}
	return PkgUnreadable
}

// PkgKind says why a path is checked.
type PkgKind int

// The kinds of path.
const (
	PkgPolicy PkgKind = iota // a `.policy` file whose defaults include yes
	PkgHelper                // an allowed helper program (§11.4)
)

// PkgInput is a path to check.
type PkgInput struct {
	Path string
	Kind PkgKind
	// Keep asks for the file's content (up to MaxPkgKeep bytes) in the
	// result.
	Keep bool
	// LinkDirs, when set, are the folders the policy check's path unit
	// watches for a `.policy` file's chain (the actions folders): a file that is a
	// link counts only if every step of its chain is in one of them, or
	// passes under judgeLinks' rule for /etc/alternatives. Nil: not judged.
	LinkDirs []string
}

// PkgFile is the verdict on one input, with the records it adds to
// admin.json: one for each link on the way (its path, the SHA-256 of its
// target string as the digest, the target string) and one for the final
// file (its SHA-256, no link). An allowed helper that is absent, with every
// link on the way ok, records its links and, in place of the final file, the
// component that is not there with the digest FileAbsent (see judge). Any
// other path with a verdict other than ok records nothing (chosen; not in the
// spec: a file in the list is a file that passed, so a helper that exists and
// is not in the list did not).
type PkgFile struct {
	PkgInput
	Status  PkgStatus
	Final   string // where the links lead
	Records []FileDigest
	Content []byte // when Keep was asked and the file was read
	// Detail is, for PkgLinkOutside, the first place on the chain that is
	// outside (a path, not yet made safe).
	Detail string
}

// Limits (chosen; not in the spec).
const (
	MaxPkgKeep  = 1 << 20 // bytes of a file's content kept
	maxPkgFile  = 1 << 30 // the largest file digested
	maxPkgLinks = maxHops // links followed for one path (the digest's 40)
	pkgChunk    = 64 << 10
)

// PkgChecker checks paths against the system's package database.
type PkgChecker struct {
	Root     string       // "" in production: every path is read below it (tests)
	Backends []PkgBackend // the managers the code knows
	// Polkitd lists where polkitd's program may be; the first that is there
	// decides which manager is the system's.
	Polkitd []string
	// AltWatched says whether the policy check's path unit watches
	// /etc/alternatives. Nil: the unit's file is read (PolicyWatchUnit).
	AltWatched func() bool
	// AltOwner is the uid that must own /etc, /etc/alternatives and the link
	// in it: 0 in production, the test's own uid in a test.
	AltOwner uint32

	stageHook func(stage string) // called by PackagePolicy between its steps (tests)
}

// PolkitdPrograms are where distributions put polkitd (the same list the
// bus questions use; chosen; not in the spec).
var PolkitdPrograms = []string{"/usr/lib/polkit-1/polkitd", "/usr/libexec/polkitd", "/usr/libexec/polkit-1/polkitd",
	"/lib/polkit-1/polkitd", "/usr/local/lib/polkit-1/polkitd", "/usr/local/libexec/polkitd"}

// The errors of choosing the manager (§11.4: "none, or more than one, is
// could not check polkit").
var (
	ErrPkgNoManager   = errors.New("no package manager owns polkitd's program")
	ErrPkgManyManager = errors.New("more than one package manager owns polkitd's program")
)

func (c *PkgChecker) real(p string) string {
	if c.Root == "" {
		return p
	}
	return path.Join(c.Root, p)
}

type linkStep struct{ path, target string }

// resolve follows p through its links, one component at a time. steps are
// the links met, in order; final is the real path. gone says a component or
// the target is not there, and stop is the place of the component that is not.
func (c *PkgChecker) resolve(p string) (steps []linkStep, final string, gone bool, stop string, err error) {
	if !path.IsAbs(p) || path.Clean(p) != p {
		return nil, "", false, "", errUnread
	}
	rest := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := "/"
	for len(rest) > 0 {
		el := rest[0]
		rest = rest[1:]
		switch el {
		case "", ".":
			continue
		case "..":
			cur = path.Dir(cur) // cur holds no link: each was replaced as it was met
			continue
		}
		next := path.Join(cur, el)
		readlog.Entry(c.real(next))
		var st unix.Stat_t
		if e := unix.Lstat(c.real(next), &st); e != nil {
			if errors.Is(e, unix.ENOENT) { // ENOTDIR and the rest are not "gone"
				return steps, "", true, next, nil
			}
			return nil, "", false, "", errUnread
		}
		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			cur = next
			continue
		}
		if len(steps) >= maxPkgLinks {
			return nil, "", false, "", ErrPkgLoop
		}
		t, e := os.Readlink(c.real(next))
		if e != nil || t == "" {
			return nil, "", false, "", errUnread
		}
		steps = append(steps, linkStep{next, t})
		parts := strings.Split(t, "/")
		if path.IsAbs(t) {
			cur = "/"
		}
		rest = append(parts, rest...)
	}
	return steps, cur, false, "", nil
}

// digestFile reads the regular file at real path rp (O_NOFOLLOW,
// O_NONBLOCK, judged by fstat on the descriptor): its SHA-256, the digest of
// the manager's algorithm, its size, and its content when keep.
func digestFile(ctx context.Context, rp, algo string, keep bool) (sha, other string, size int64, content []byte, err error) {
	readlog.File(rp)
	fd, e := unix.Open(rp, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if e != nil {
		return "", "", 0, nil, errUnread
	}
	f := os.NewFile(uintptr(fd), rp)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size > maxPkgFile {
		return "", "", 0, nil, errUnread
	}
	if keep {
		content = []byte{} // an empty file is empty, not unread
	}
	h256 := sha256.New()
	var h2 hash.Hash
	switch algo {
	case "md5":
		h2 = md5.New() // #nosec G401: see the import
	case "sha256":
		h2 = h256
	}
	buf := make([]byte, pkgChunk)
	for {
		if ctx.Err() != nil { // stops between chunks; the caller reports ctx's error
			return "", "", 0, nil, ctx.Err()
		}
		n, e := f.Read(buf)
		if n > 0 {
			size += int64(n)
			if size > maxPkgFile {
				return "", "", 0, nil, errUnread
			}
			h256.Write(buf[:n])
			if h2 != nil && h2 != h256 {
				h2.Write(buf[:n])
			}
			if keep && size <= MaxPkgKeep {
				content = append(content, buf[:n]...)
			}
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", "", 0, nil, errUnread
		}
	}
	if keep && size > MaxPkgKeep {
		content = nil
	}
	if size != st.Size { // changed while it was read
		return "", "", 0, nil, errUnread
	}
	sha = hex.EncodeToString(h256.Sum(nil))
	if h2 != nil {
		other = hex.EncodeToString(h2.Sum(nil))
	}
	return sha, other, size, content, nil
}

func targetSum(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

// ctxOr is ctx's error if ctx has ended, else err: whatever a read gave up
// with after its context ended is the context's error, so the caller can tell
// a cancel from a database that can't be read.
func ctxOr(ctx context.Context, err error) error {
	if cerr := ctx.Err(); cerr != nil && err != nil {
		return cerr
	}
	return err
}

// Manager picks the package manager whose database owns polkitd's program:
// none, or more than one, is an error (§11.4). A manager whose database is
// there and can't be read is that error too. The wait for a lock held during
// the first look ends when ctx does.
func (c *PkgChecker) Manager(ctx context.Context) (PkgBackend, error) {
	prog := ""
	for _, p := range c.Polkitd {
		_, final, gone, _, err := c.resolve(p)
		if err != nil {
			return nil, err
		}
		if !gone {
			prog = final
			break
		}
	}
	if prog == "" {
		return nil, ErrPkgNoManager
	}
	var owner PkgBackend
	emptyDB := false
	for _, b := range c.Backends {
		m, err := b.Lookup(ctx, []string{prog})
		if errors.Is(err, ErrPkgLocked) {
			// a change of the database during this first look is waited for
			// like a lock held: the lock is waited for, and asked once more
			if werr := b.WaitLock(ctx); werr != nil {
				return nil, werr
			}
			m, err = b.Lookup(ctx, []string{prog})
		}
		switch {
		case errors.Is(err, ErrPkgNone):
			continue
		case errors.Is(err, ErrPkgEmptyDB):
			emptyDB = true
			continue
		case err != nil:
			return nil, err
		}
		if len(m[prog].Owners) == 0 {
			continue
		}
		if owner != nil {
			return nil, ErrPkgManyManager
		}
		owner = b
	}
	if owner == nil {
		if emptyDB {
			return nil, ErrPkgEmptyDB
		}
		return nil, ErrPkgNoManager
	}
	return owner, nil
}

// Check waits for the manager's lock, and checks every input against its
// database. An error is the check as a whole not made (the lock held, no or
// many managers, a database that can't be read); a verdict of one input
// that can't be made is in its Status.
//
// The context has the last word: if it has ended when Check returns, on any
// path (the early exits and after the final probe of the lock too), the answer
// is its error and no file.
func (c *PkgChecker) Check(ctx context.Context, inputs []PkgInput) (PkgBackend, []PkgFile, error) {
	b, files, err := c.check(ctx, inputs)
	if cerr := ctx.Err(); cerr != nil {
		return b, nil, cerr
	}
	return b, files, err
}

func (c *PkgChecker) check(ctx context.Context, inputs []PkgInput) (PkgBackend, []PkgFile, error) {
	b, err := c.Manager(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err := b.WaitLock(ctx); err != nil {
		return b, nil, err
	}
	type plan struct {
		in    PkgInput
		steps []linkStep
		final string
		stat  PkgStatus
		alt   string // the link in /etc/alternatives that counts, if any
		bad   string
		gone  bool
		stop  string // where a path that is gone stops: the component that is not there
	}
	plans := make([]plan, len(inputs))
	want := map[string]bool{}
	for i, in := range inputs {
		if err := ctx.Err(); err != nil {
			return b, nil, err
		}
		pl := plan{in: in}
		steps, final, gone, stop, err := c.resolve(in.Path)
		switch {
		case errors.Is(err, ErrPkgLoop):
			pl.stat = PkgLoop
		case err != nil:
			pl.stat = PkgUnreadable
		default:
			// A link met on the way is judged even when what it leads to
			// is not there: a dangling link no package lists is unowned.
			pl.steps, pl.final, pl.gone, pl.stop = steps, final, gone, stop
			if in.Kind == PkgPolicy && len(in.LinkDirs) > 0 {
				if pl.alt, pl.bad = c.judgeLinks(in, steps, final, gone, stop); pl.bad != "" {
					pl.stat = PkgLinkOutside
					plans[i] = pl
					continue
				}
			}
			for _, s := range steps {
				want[s.path] = true
			}
			if gone {
				pl.stat = PkgAbsent
			} else {
				want[final] = true
			}
		}
		plans[i] = pl
	}
	paths := make([]string, 0, len(want))
	for p := range want {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var db map[string]PkgEntry
	if len(paths) > 0 {
		if db, err = b.Lookup(ctx, paths); err != nil {
			return b, nil, err
		}
	}
	out := make([]PkgFile, len(plans))
	for i, pl := range plans {
		if err := ctx.Err(); err != nil {
			return b, nil, err
		}
		out[i] = c.judge(ctx, b, db, pl.in, pl.steps, pl.final, pl.stop, pl.stat, pl.alt)
		out[i].Detail = pl.bad
		// A file outside the watched folders is not judged against the
		// database, but its content is read when asked for (and the file is
		// there): a `.policy` file that holds no yes needs no watch, and the
		// caller skips it as it skips any such file. Unread, it stays "not
		// checked".
		if pl.bad != "" && pl.in.Keep && !pl.gone {
			if _, _, _, content, err := digestFile(ctx, c.real(pl.final), "", true); err == nil {
				out[i].Content = content
			}
		}
	}
	// A file that stopped on a canceled ctx is not a verdict.
	if err := ctx.Err(); err != nil {
		return b, nil, err
	}
	// What was read must have been read under no lock, and with none taken
	// meanwhile: asked again now.
	if err := b.LockFree(); err != nil {
		return b, nil, err
	}
	return b, out, nil
}

// judge applies §11.4's rules to one path.
//
// stop is, for a path that is gone, the component that is not there. An
// allowed helper that is gone, with every link on the way judged ok, is
// recorded as absent (§11.4 "A helper that isn't there"): its links as they
// are and stop with the digest FileAbsent, so that a helper absent when
// judged is told from one never recorded. A `.policy` file that is gone gets
// no record: polkitd loads none, and the folders it would be in are in D.
//
// altStep is the link in /etc/alternatives that judgeLinks let count: the
// update-alternatives program makes it, and no package lists it, so it is not
// asked for an owner, nor is the link that leads into it (update-alternatives
// made it too). Only a missing owner is waived: a link that some package does
// list is judged like any link (its state, its recorded target, a file or
// folder it replaces), and the file the chain ends at is the one whose owner
// is judged.
func (c *PkgChecker) judge(ctx context.Context, b PkgBackend, db map[string]PkgEntry, in PkgInput, steps []linkStep, final, stop string, stat PkgStatus, altStep string) PkgFile {
	f := PkgFile{PkgInput: in, Status: stat, Final: final}
	if stat != "" && stat != PkgAbsent {
		return f
	}
	gone := stat == PkgAbsent
	f.Status = PkgOK
	// worse keeps the first finding that is not ok, in the order met.
	worse := func(s PkgStatus) {
		if f.Status == PkgOK {
			f.Status = s
		}
	}
	var recs []FileDigest
	// Each link on the way must be listed by a package (by more than one is
	// fine: base-files and usr-is-merged both list /lib; "more than one
	// package claims" is said of a regular file, §11.4; chosen); dpkg records no
	// target, so the target string is recorded here, and a manager that
	// does record it has it compared.
	for i, s := range steps {
		e := db[s.path]
		// update-alternatives makes both the link in /etc/alternatives and
		// the link that leads into it (Debian's firewalld: the .policy file
		// in the actions folder): no package lists either, and the file the
		// chain ends at is the one whose owner is judged.
		viaAlt := altStep != "" && i+1 < len(steps) && steps[i+1].path == altStep
		if !plainText(s.path) || !plainText(s.target) { // admin.json can't hold it
			worse(PkgUnreadable)
		}
		switch {
		case e.State != "":
			worse(stateStatus(e.State))
		case len(e.Owners) == 0:
			if s.path != altStep && !viaAlt { // the one thing waived for the two links
				worse(PkgUnowned)
			}
		case e.Target != nil && *e.Target != s.target:
			worse(PkgChanged)
		case e.Target == nil && linkReplacesSomething(s, e):
			worse(PkgChanged)
		}
		recs = append(recs, FileDigest{Path: s.path, Digest: targetSum(s.target), Link: s.target})
	}
	if gone {
		if in.Kind == PkgHelper && !plainText(stop) { // admin.json can't hold it
			worse(PkgUnreadable)
		}
		if f.Status == PkgOK {
			f.Status = PkgAbsent
			if in.Kind == PkgHelper {
				f.Records = append(recs, FileDigest{Path: stop, Digest: FileAbsent})
			}
		}
		return f
	}
	e := db[final]
	sha, other, size, content, err := digestFile(ctx, c.real(final), e.Algo, in.Keep)
	if err != nil {
		worse(PkgUnreadable)
		f.Records = nil
		return f
	}
	f.Content = content
	if !plainText(final) {
		worse(PkgUnreadable)
	}
	switch {
	case e.State != "":
		worse(stateStatus(e.State))
	case len(e.Owners) == 0:
		worse(PkgUnowned)
	case len(e.Owners) > 1:
		worse(PkgMultiple)
	case e.Sum == "":
		worse(PkgNoDigest)
	case other != e.Sum, e.Size >= 0 && size != e.Size:
		worse(PkgChanged)
	}
	recs = append(recs, FileDigest{Path: final, Digest: sha})
	if f.Status == PkgOK {
		f.Records = recs
	}
	return f
}

// mergedAliases are the links the merged /usr leaves at the root (chosen;
// not in the spec): each may be a link, and only to usr/<name>.
var mergedAliases = map[string]bool{"/bin": true, "/sbin": true, "/lib": true, "/lib32": true, "/lib64": true, "/libx32": true, "/libo32": true}

// linkReplacesSomething says whether a link met on the way stands where the
// database says a package shipped a regular file, or a folder (a manager
// that records no link target can't compare it, so a packaged file or folder
// swapped for a link would pass as "listed"). The merged-/usr aliases are
// the exception, with exactly the target usr/<name> (chosen; not in the
// spec); an alias with another target is a change.
func linkReplacesSomething(s linkStep, e PkgEntry) bool {
	if mergedAliases[s.path] {
		return s.target != "usr"+s.path
	}
	return e.Regular || e.Folder
}

// RecordsOf collects the records of the files that passed, one for each
// path (a link or a file several inputs lead through is recorded once, and so
// is a missing component several absent helpers stop at). Where two inputs of
// one round give the same path different records (a component that appeared
// between them), the first stands; the other round then reads it there, so
// the two rounds differ and the result is external:policy_changed, never
// clear.
func RecordsOf(files []PkgFile) []FileDigest {
	seen := map[string]FileDigest{}
	var out []FileDigest
	for _, f := range files {
		for _, r := range f.Records {
			if _, ok := seen[r.Path]; !ok {
				seen[r.Path] = r
				out = append(out, r)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
