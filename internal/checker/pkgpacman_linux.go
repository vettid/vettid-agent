//go:build linux

package checker

// The pacman backend (AGENT-LINUX-RUNTIME §11.4, "How the package records are
// read"): the owner from `pacman -Qqo <path>`, the database's folder from
// `pacman-conf DBPath`, and the package's `mtree` (gzip, mtree(5)) in the
// local database entry whose `desc` names that package. pacman is run with
// LC_ALL=C and an environment of its own, from fixed absolute paths found
// once, never through a PATH. pacman's own verdict (`pacman -Qkk`) is never
// used: the SHA-256 and the size of the mtree entry are compared by the
// framework, and the modification time is not.
//
// The lock is the presence of <DBPath>/db.lck.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/readlog"
)

// The programs, at fixed absolute paths.
const (
	pacmanProg     = "/usr/bin/pacman"
	pacmanConfProg = "/usr/bin/pacman-conf"
	pacmanLockName = "db.lck"
	// pacmanLocalVersionFile is the one file of the local database folder
	// that is not a package's folder.
	pacmanLocalVersionFile = "ALPM_DB_VERSION"
)

// Limits (chosen; not in the spec).
const (
	maxPacmanDesc    = 1 << 20   // bytes of one desc
	maxPacmanMtreeGz = 128 << 20 // bytes of one mtree file, compressed
	maxPacmanMtree   = 512 << 20 // bytes of one mtree, uncompressed
	maxPacmanLine    = 1 << 20   // bytes of one logical line of an mtree
	maxPacmanLocal   = 1 << 17   // entries of the local database
	maxPacmanOut     = 1 << 20   // bytes of a program's output
	pacmanRunTimeout = 60 * time.Second
)

// PacmanRun runs the program at prog (an absolute path) with args, and says
// what it wrote and how it ended. An error is a program that could not be run
// or whose output was too long; a non-zero exit is in code.
type PacmanRun func(ctx context.Context, prog string, args ...string) (stdout, stderr []byte, code int, err error)

// Pacman is the pacman database below Root ("" in production).
type Pacman struct {
	Root     string
	Owner    uint32 // the owner of the folders and files: root (0) in production
	LockWait time.Duration
	Poll     time.Duration
	// LocalLimit is the most entries the local database may have (0: the
	// default, maxPacmanLocal); tests lower it.
	LocalLimit int
	Now        func() (int64, error)                            // CLOCK_BOOTTIME ns (tests replace it)
	Sleep      func(ctx context.Context, d time.Duration) error // sleeps (tests replace it)
	Run        PacmanRun                                        // runs a program (tests replace it)
	scanHook   func(entry string)                               // called before each local entry is looked at (tests)

	mu    sync.Mutex
	ready bool
	dbRel []string // DBPath's elements
	dbLog string   // DBPath, as the system spells it
}

// NewPacman is the production pacman backend.
func NewPacman() *Pacman {
	return &Pacman{LockWait: DefaultLockWait, Poll: lockPoll, Now: Boottime, Sleep: sleepCtx}
}

// Name is "pacman".
func (p *Pacman) Name() string { return "pacman" }

func (p *Pacman) real(s string) string {
	if p.Root == "" {
		return s
	}
	return path.Join(p.Root, s)
}

func (p *Pacman) chain(rel ...string) Chain {
	start := "/"
	if p.Root != "" {
		start = p.Root
	}
	return Chain{Start: start, Rel: rel, Owner: p.Owner}
}

// limitedBuf keeps at most max bytes and fails the write that goes past it.
type limitedBuf struct {
	b    bytes.Buffer
	max  int
	over bool // a write went past max
}

var errPacmanOut = errors.New("a program's output is too long")

func (l *limitedBuf) Write(d []byte) (int, error) {
	if l.b.Len()+len(d) > l.max {
		l.over = true
		return 0, errPacmanOut
	}
	return l.b.Write(d)
}

// runProgram is the production PacmanRun: no PATH, no locale but C, no
// standard input, the root folder as the working folder.
func runProgram(ctx context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
	return runProgramWith(ctx, maxPacmanOut, []string{"LC_ALL=C", "PATH=/usr/bin"}, prog, args...)
}

// runProgramWith is runProgram with the environment and the most bytes of
// each output given (the rpm backend's answers are longer).
//
// The program runs in a process group of its own, and the whole group is
// killed when ctx ends (before the program is reaped, so the number is still
// the group's), so a child it started does not outlive a cancel. The group is also ended when the program exits, before it is
// reaped (as RunGetent does, so the group id can't have gone to another
// process); a program that leaves a process holding its output open for more
// than WaitDelay after it exited is an error, whatever its exit code was,
// because its answer can't be known to be whole.
func runProgramWith(ctx context.Context, maxOut int, env []string, prog string, args ...string) ([]byte, []byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, pacmanRunTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, args...) // #nosec G204: prog is one of the fixed paths
	cmd.Env = env
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	out, errb := &limitedBuf{max: maxOut}, &limitedBuf{max: maxOut}
	// The outputs are read from pipes of our own, so that the end of the
	// program and the end of its output are told apart.
	var pipes [2]struct{ r, w *os.File }
	for i := range pipes {
		r, w, err := os.Pipe()
		if err != nil {
			for _, p := range pipes[:i] {
				p.r.Close()
				p.w.Close()
			}
			return nil, nil, -1, err
		}
		pipes[i].r, pipes[i].w = r, w
	}
	cmd.Stdout, cmd.Stderr = pipes[0].w, pipes[1].w
	if err := cmd.Start(); err != nil {
		for _, p := range pipes {
			p.r.Close()
			p.w.Close()
		}
		return nil, nil, -1, err
	}
	pipes[0].w.Close()
	pipes[1].w.Close()
	var wg sync.WaitGroup
	var copyErr [2]error
	for i, dst := range []*limitedBuf{out, errb} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := copyPipe(dst, pipes[i].r); err != nil {
				copyErr[i] = err
				pipes[i].r.Close() // a write past the limit: the program gets EPIPE
			}
		}()
	}
	readersDone := make(chan struct{})
	go func() { wg.Wait(); close(readersDone) }()
	closeReads := func() {
		for _, p := range pipes {
			p.r.Close()
		}
	}
	pid := cmd.Process.Pid
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		var info unix.Siginfo
		for {
			if err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil); err != unix.EINTR {
				return
			}
		}
	}()
	select {
	case <-exited:
	case <-ctx.Done():
	}
	// After the program exited its output must end within WaitDelay.
	stuck := false
	if ctx.Err() == nil {
		select {
		case <-readersDone:
		case <-time.After(cmd.WaitDelay):
			stuck = true
		case <-ctx.Done():
		}
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	<-exited
	werr := cmd.Wait()
	if ctx.Err() != nil {
		closeReads()
		return nil, nil, -1, ctx.Err()
	}
	if stuck {
		closeReads()
		return nil, nil, -1, errPacmanStuck
	}
	select { // the group is dead, so the pipes end
	case <-readersDone:
	case <-time.After(3 * time.Second):
	}
	closeReads()
	if out.over || errb.over { // output that was cut is never an answer, whatever the exit
		return nil, nil, -1, errPacmanOut
	}
	// A read of a pipe that failed cuts the output short as well. Our own
	// limit (above) and our own close of the pipe are not that.
	for _, e := range copyErr {
		if e != nil && !errors.Is(e, errPacmanOut) && !errors.Is(e, os.ErrClosed) {
			return nil, nil, -1, fmt.Errorf("%w: %v", errPacmanRead, e)
		}
	}
	var ee *exec.ExitError
	switch {
	case werr == nil:
		return out.b.Bytes(), errb.b.Bytes(), 0, nil
	case errors.As(werr, &ee) && ee.ExitCode() >= 0:
		return out.b.Bytes(), errb.b.Bytes(), ee.ExitCode(), nil
	}
	return nil, nil, -1, werr
}

var errPacmanRead = errors.New("a program's output could not be read to its end")

// copyPipe copies a program's output (tests replace it).
var copyPipe = func(dst io.Writer, src io.Reader) (int64, error) { return io.Copy(dst, src) }

var errPacmanStuck = errors.New("a program left a process holding its output open")

// chainAbsent says a folder chain's open failed because a level is not there.
// Only ENOENT is that: a link (ENOTDIR under O_NOFOLLOW|O_DIRECTORY), a file
// where a folder should be, or any other error is a wrong level, not an
// absent database.
func chainAbsent(err error) bool { return errors.Is(err, unix.ENOENT) }

// run runs prog under ctx: a canceled ctx kills the child at once.
func (p *Pacman) run(ctx context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
	f := p.Run
	if f == nil {
		f = runProgram
	}
	return f(ctx, p.real(prog), args...)
}

// findProg says whether the program at prog is there and fit to run as root:
// a regular file of the owner's, executable, that no group or other can
// write, in a folder chain of the same kind. Not there is (false, nil).
func (p *Pacman) findProg(prog string) (bool, error) {
	dir, base := path.Split(prog)
	dfd, err := p.chain(strings.Split(strings.Trim(dir, "/"), "/")...).Open()
	if err != nil {
		if chainAbsent(err) {
			return false, nil
		}
		return false, err
	}
	defer unix.Close(dfd)
	var st unix.Stat_t
	if err := unix.Fstatat(dfd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if absent(err) {
			return false, nil
		}
		return false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != p.Owner || st.Mode&0o022 != 0 || st.Mode&0o111 == 0 {
		return false, errUnread
	}
	return true, nil
}

// prepare finds the programs and DBPath, once. No pacman is ErrPkgNone; a
// pacman with no pacman-conf, or a DBPath that is not a clean absolute path,
// is an error.
func (p *Pacman) prepare(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ready {
		return nil
	}
	found, err := p.findProg(pacmanProg)
	if err != nil {
		return err
	}
	if !found {
		return ErrPkgNone
	}
	found, err = p.findProg(pacmanConfProg)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%w: pacman-conf is not there", errUnread)
	}
	out, _, code, err := p.run(ctx, pacmanConfProg, "DBPath")
	if err != nil || code != 0 {
		return fmt.Errorf("%w: pacman-conf DBPath failed", errUnread)
	}
	s, ok := strings.CutSuffix(string(out), "\n")
	if !ok {
		return fmt.Errorf("%w: pacman-conf DBPath is not a line", errUnread)
	}
	if t, ok := strings.CutSuffix(s, "/"); ok && t != "" {
		s = t
	}
	if !path.IsAbs(s) || path.Clean(s) != s || s == "/" || !plainText(s) {
		return fmt.Errorf("%w: pacman-conf DBPath is not a clean absolute path", errUnread)
	}
	p.dbLog = s
	p.dbRel = strings.Split(strings.TrimPrefix(s, "/"), "/")
	p.ready = true
	return nil
}

// lockText is how the lock file is named in an error.
func (p *Pacman) lockText() string { return path.Join(p.dbLog, pacmanLockName) }

// lockHeld says whether <DBPath>/db.lck is there: its presence is the lock
// (of whatever kind it is).
func (p *Pacman) lockHeld(ctx context.Context) (bool, error) {
	if err := p.prepare(ctx); err != nil {
		return false, err
	}
	dfd, err := p.chain(p.dbRel...).Open()
	if err != nil {
		if chainAbsent(err) {
			return false, ErrPkgNone
		}
		return false, err
	}
	defer unix.Close(dfd)
	var st unix.Stat_t
	if err := unix.Fstatat(dfd, pacmanLockName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if absent(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// WaitLock waits until db.lck is gone. Past LockWait it is ErrPkgLocked, and
// the text names the file (a lock file a crashed pacman left stays for
// good); a clock that can't be read is a lock that can't be waited for.
func (p *Pacman) WaitLock(ctx context.Context) error {
	if err := p.prepare(ctx); err != nil {
		return ctxOr(ctx, err)
	}
	clockErr := func(err error) error {
		return fmt.Errorf("%w: no clock: %v: %s", ErrPkgLocked, err, p.lockText())
	}
	start, err := p.Now()
	if err != nil {
		return clockErr(err)
	}
	limit := lockLimit(ctx, p.LockWait)
	defer func() { // the pass's one wait for the lock is spent as it is waited
		if now, err := p.Now(); err == nil {
			lockCharge(ctx, time.Duration(now-start))
		}
	}()
	for {
		held, err := p.lockHeld(ctx)
		if err != nil {
			return ctxOr(ctx, err)
		}
		if !held {
			return nil
		}
		now, err := p.Now()
		if err != nil {
			return clockErr(err)
		}
		if now-start >= int64(limit) {
			return fmt.Errorf("%w: %s is there", &PkgLockedError{File: p.lockText()}, p.lockText())
		}
		if err := p.Sleep(ctx, min(p.Poll, time.Duration(int64(limit)-(now-start)))); err != nil {
			return err
		}
	}
}

// LockFree probes db.lck once.
func (p *Pacman) LockFree() error {
	// Asked only after a Lookup that succeeded (prepare has run, so nothing
	// is run here); the context is the background's.
	held, err := p.lockHeld(context.Background())
	if err != nil {
		return err
	}
	if held {
		return fmt.Errorf("%w: %s is there", &PkgLockedError{File: p.lockText()}, p.lockText())
	}
	return nil
}

// pacmanName says whether s is a package name as pacman prints one.
func pacmanName(s string) bool {
	if s == "" || len(s) > 255 || s[0] == '-' || s[0] == '.' {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("@._+-", c) >= 0) {
			return false
		}
	}
	return true
}

// ownersOf asks `pacman -Qqo`: the packages that list the path, none for a
// path no package lists. Anything else is an error.
func (p *Pacman) ownersOf(ctx context.Context, file string) ([]string, error) {
	out, errb, code, err := p.run(ctx, pacmanProg, "-Qqo", file)
	if err != nil {
		return nil, fmt.Errorf("%w: pacman -Qqo", errUnread)
	}
	if code == 1 && len(out) == 0 && unownedMessage(errb, file) {
		return nil, nil
	}
	if code != 0 {
		return nil, fmt.Errorf("%w: pacman -Qqo failed", errUnread)
	}
	s, ok := strings.CutSuffix(string(out), "\n")
	if !ok || s == "" {
		return nil, fmt.Errorf("%w: pacman -Qqo wrote no owner", errUnread)
	}
	var names []string
	for _, n := range strings.Split(s, "\n") {
		if !pacmanName(n) {
			return nil, fmt.Errorf("%w: pacman -Qqo wrote a name that is not one", errUnread)
		}
		names = append(names, n)
	}
	sort.Strings(names)
	for i := 1; i < len(names); i++ {
		if names[i] == names[i-1] {
			return nil, fmt.Errorf("%w: pacman -Qqo wrote a name twice", errUnread)
		}
	}
	return names, nil
}

// unownedMessage says whether pacman's stderr has, as a whole line, what it
// says of a path no package lists.
func unownedMessage(errb []byte, file string) bool {
	for _, l := range strings.Split(string(errb), "\n") {
		if l == "error: No package owns "+file {
			return true
		}
	}
	return false
}

// installedVersion asks `pacman -Q <name>`: the version installed.
func (p *Pacman) installedVersion(ctx context.Context, name string) (string, error) {
	out, _, code, err := p.run(ctx, pacmanProg, "-Q", name)
	if err != nil || code != 0 {
		return "", fmt.Errorf("%w: pacman -Q", errUnread)
	}
	s, ok := strings.CutSuffix(string(out), "\n")
	f := strings.Split(s, " ")
	if !ok || len(f) != 2 || f[0] != name || f[1] == "" {
		return "", fmt.Errorf("%w: pacman -Q wrote an odd line", errUnread)
	}
	return f[1], nil
}

// localEntry is one entry of the local database: its folder's name and what
// its desc says.
type localEntry struct{ dir, name, version string }

// localIndex is the local database as read: the entries by %NAME%, and the
// folders whose desc could not be read.
type localIndex struct {
	byName map[string][]localEntry
	bad    []string
	// filesBad: some entry's files list could not be read, so any path might
	// have one more owner than can be counted.
	filesBad string // the first such entry's folder
	// claims: for each wanted path, the packages whose files list has it, and
	// whether each lists it as a folder (a trailing slash).
	claims map[string]map[string]bool
}

// PkgEntryError is a damaged entry of the local database that stops the whole
// check; it names the entry's folder, and the check's code carries the name.
type PkgEntryError struct {
	Entry string
	Err   error
}

func (e *PkgEntryError) Error() string {
	return fmt.Sprintf("the local database entry %q is damaged (its files list can't be read): %v", e.Entry, e.Err)
}
func (e *PkgEntryError) Unwrap() error { return e.Err }

// pacmanAllowlist says the allowlist of plainEntryFile is applied. It is
// true; only a test (the differential against the real pacman, which shows
// the allowlist matters) sets it false. It is a variable of this package and
// not reachable from any configuration.
var pacmanAllowlist = true

// pacmanFirstOwnerOnly is a test-only switch like pacmanAllowlist: true makes
// Lookup count as owners only what `pacman -Qqo` prints (libalpm's first
// owner), as the first version of the backend did. The differential must fail
// with it, which the CI job requires.
var pacmanFirstOwnerOnly = false

// maxPacmanEntryLine is the longest line of a files or desc file accepted:
// libalpm reads with a 1,024-byte buffer, splitting a longer line in two and
// stopping at a NUL, so a line at or past 1,023 bytes is refused, not
// emulated (chosen; not in the spec).
const maxPacmanEntryLine = 1022

// plainEntryFile says whether a local entry's files or desc is accepted at
// all. What makes libalpm read a file differently from a plain read is
// refused, not emulated (chosen; not in the spec): a NUL (it stops the line), a
// CR, any other byte below 0x20 but the line feed and the tab that %BACKUP%
// lines hold (parseFiles refuses a tab in a path), DEL, a line of 1,023 bytes
// or more (libalpm's 1,024-byte buffer splits it), and a missing final line
// feed. Bytes 0x80 to 0xFF are accepted (real desc files hold UTF-8 packager
// names): libalpm reads them as they are. The
// one exception is not here: a zero-byte files list is what pacman writes for
// a package with no files, and readLocal accepts it; a zero-byte desc is
// refused.
func plainEntryFile(b []byte) bool { return plainEntryReason(b) == "" }

// plainEntryReason says why plainEntryFile refuses b ("" when it accepts): the
// first offending byte's value and place, or the length of the first long
// line. It names no content.
func plainEntryReason(b []byte) string {
	if len(b) == 0 {
		return "empty"
	}
	line, start, lineNo := 0, 0, 1
	for i, c := range b {
		if c == '\n' {
			line, start = 0, i+1
			lineNo++
			continue
		}
		if c < 0x20 && c != '\t' || c == 0x7f { // a tab is %BACKUP%'s separator
			return fmt.Sprintf("byte 0x%02x at offset %d (line %d)", c, i, lineNo)
		}
		if line++; line > maxPacmanEntryLine {
			end := bytes.IndexByte(b[start:], '\n')
			if end < 0 {
				end = len(b) - start
			}
			return fmt.Sprintf("line %d is %d bytes", lineNo, end)
		}
	}
	if b[len(b)-1] != '\n' {
		return "no final newline"
	}
	return ""
}

// maxPacmanFiles is the most bytes of one files list (chosen; not in the
// spec).
const maxPacmanFiles = 64 << 20

// parseFiles reads a local entry's files list as libalpm does: a section is
// its "%NAME%" line and the lines up to the first empty line; the sections
// pacman's local database holds are %FILES% (paths relative to the root with
// no leading slash, a folder's with a trailing one) and %BACKUP%
// (path, tab, md5), each at most once. Empty lines between sections are
// fine. What is unusual is refused, not emulated: a "%...%" line inside a
// section (libalpm would take it as data), another section name, and any
// line outside a section. It returns the wanted paths the list has, with
// whether each is a folder.
func parseFiles(b []byte, want map[string]bool) (map[string]bool, error) {
	out := map[string]bool{}
	cur := ""
	seen := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if cur == "" {
			switch {
			case l == "":
			case (l == "%FILES%" || l == "%BACKUP%") && !seen[l]:
				cur, seen[l] = l, true
			default:
				return nil, errUnread
			}
			continue
		}
		if l == "" { // the first empty line ends the section
			cur = ""
			continue
		}
		if len(l) >= 2 && l[0] == '%' && l[len(l)-1] == '%' {
			return nil, errUnread
		}
		if cur != "%FILES%" {
			continue
		}
		if strings.Contains(l, "\t") {
			return nil, errUnread
		}
		rel, dir := strings.CutSuffix(l, "/")
		if rel == "" || strings.HasPrefix(rel, "/") || path.Clean(rel) != rel || rel == "." || strings.HasPrefix(rel, "../") || rel == ".." {
			return nil, errUnread
		}
		if p := "/" + rel; want[p] {
			out[p] = out[p] || dir
		}
	}
	return out, nil
}

// parseDesc reads a desc: sections "%KEY%" followed by value lines up to an
// empty line. It returns %NAME% and %VERSION%, each of which must be there
// exactly once with one value.
func parseDesc(b []byte) (name, version string, err error) {
	var nName, nVer int
	lines := strings.Split(string(b), "\n")
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if l == "" {
			continue
		}
		if len(l) < 3 || l[0] != '%' || l[len(l)-1] != '%' {
			return "", "", errUnread
		}
		var vals []string
		for i+1 < len(lines) && lines[i+1] != "" {
			i++
			vals = append(vals, lines[i])
		}
		switch l {
		case "%NAME%":
			nName++
			if len(vals) == 1 {
				name = vals[0]
			}
		case "%VERSION%":
			nVer++
			if len(vals) == 1 {
				version = vals[0]
			}
		}
	}
	if nName != 1 || nVer != 1 || !pacmanName(name) || version == "" || !plainText(version) || strings.ContainsAny(version, "/ ") {
		return "", "", errUnread
	}
	return name, version, nil
}

// readLocal reads every entry's desc: the local database folder is
// searched by %NAME%, never by what a folder is called.
func (p *Pacman) readLocal(ctx context.Context, lfd int, want map[string]bool) (*localIndex, error) {
	dup, err := unix.Dup(lfd)
	if err != nil {
		return nil, errUnread
	}
	f := os.NewFile(uintptr(dup), "")
	readlog.DirAt(lfd)
	limit := maxPacmanLocal
	if p.LocalLimit > 0 {
		limit = p.LocalLimit
	}
	names, err := f.Readdirnames(limit + 1)
	f.Close()
	if err != nil && err != io.EOF || len(names) > limit { // an empty folder is io.EOF
		return nil, errUnread
	}
	sort.Strings(names)
	ix := &localIndex{byName: map[string][]localEntry{}, claims: map[string]map[string]bool{}}
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if n == pacmanLocalVersionFile {
			continue
		}
		if p.scanHook != nil {
			p.scanHook(n)
		}
		var st unix.Stat_t
		if err := unix.Fstatat(lfd, n, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) { // pacman removed it meanwhile; it can't be the match
				ix.bad = append(ix.bad, n)
				continue
			}
			return nil, errUnread
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
		case unix.S_IFLNK: // a link where a package's folder should be
			return nil, errUnread
		default: // not a package's folder; pacman skips it too
			continue
		}
		efd, err := unix.Openat(lfd, n, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		if err != nil {
			ix.bad = append(ix.bad, n) // a doubt for its name's prefix
			if !errors.Is(err, unix.ENOENT) {
				ix.noteBad(n) // there, and its files list can't be read
			}
			continue // (gone meanwhile: pacman was removing it)
		}
		var b, fb []byte
		var derr, ferr error
		if ferr = checkLevel(efd, p.Owner); ferr == nil {
			fb, ferr = readRecordAt(efd, "files", maxPacmanFiles, p.Owner, -1, 0o644)
			b, derr = readRecordAt(efd, "desc", maxPacmanDesc, p.Owner, -1, 0o644)
		}
		unix.Close(efd)
		if pacmanAllowlist {
			if ferr == nil && len(fb) != 0 && !plainEntryFile(fb) { // zero bytes: a package with no files
				ferr = errUnread
			}
			if derr == nil && !plainEntryFile(b) {
				derr = errUnread
			}
		}
		var listed map[string]bool
		if ferr == nil {
			listed, ferr = parseFiles(fb, want)
		}
		if ferr != nil {
			// This entry might list any path, so no path's owners can be
			// counted: the whole read fails (pkg_database).
			ix.noteBad(n)
			ix.bad = append(ix.bad, n)
			continue
		}
		name, ver := "", ""
		if ferr == nil && derr == nil && b != nil {
			name, ver, derr = parseDesc(b)
			// libalpm names an entry by its folder: a desc that says another
			// name is not trusted (chosen; not in the spec)
			if derr == nil && n != name+"-"+ver {
				derr = errUnread
			}
		}
		if derr != nil || b == nil {
			// An unreadable desc only loses the entry's name: it can't be
			// found by name (a doubt for a name that prefixes its folder),
			// but its files list counts, as an owner with no name.
			ix.bad = append(ix.bad, n)
			name = "/" + n // not a package name: a "/" starts it
		}
		for f, dir := range listed {
			if ix.claims[f] == nil {
				ix.claims[f] = map[string]bool{}
			}
			ix.claims[f][name] = ix.claims[f][name] || dir
		}
		if name[0] == '/' {
			continue
		}
		ix.byName[name] = append(ix.byName[name], localEntry{dir: n, name: name, version: ver})
	}
	return ix, nil
}

func (ix *localIndex) noteBad(n string) {
	if ix.filesBad == "" {
		ix.filesBad = n
	}
}

// find says which entry is the package name at its installed version: the
// one entry whose desc has that %NAME% (two are a doubt), in the folder
// <name>-<version> and at the version pacman reports. Anything else is no
// entry (ok false), never a guess from a folder's name; an entry whose desc
// could not be read, in a folder that might be this package's, is a doubt
// too.
func (ix *localIndex) find(name, installed string) (localEntry, bool) {
	es := ix.byName[name]
	if len(es) != 1 {
		return localEntry{}, false
	}
	for _, b := range ix.bad {
		if strings.HasPrefix(b, name+"-") { // a hint toward doubt only, never a match
			return localEntry{}, false
		}
	}
	e := es[0]
	if e.version != installed || e.dir != e.name+"-"+e.version {
		return localEntry{}, false
	}
	return e, true
}

// mtreeRec is what an mtree says of one path, as far as it is read.
type mtreeRec struct {
	typ     string
	link    string
	hasLink bool
	size    int64
	hasSize bool
	sum     string
	dup     bool
}

// Lookup counts each path's owners from every local entry's files list, asks
// `pacman -Qqo` too, and reads the mtree of each owner. `pacman -Qqo` prints
// only the first owner of what is not a folder, so the files lists decide how
// many there are, and its answer must be one of them. A package that can't be
// told apart in the local database, or whose mtree can't be read, or has no
// entry for the path or a duplicate one, leaves the path in StateDatabase
// (chosen; not in the spec: "pkg_database", not checked). If the local
// folder's times change during the read, the database changed (a whole
// install and remove can fall between the two lock probes): the same result
// as a lock taken during the read.
func (p *Pacman) Lookup(ctx context.Context, paths []string) (map[string]PkgEntry, error) {
	m, err := p.lookupDB(ctx, paths)
	// A canceled ctx is the answer, whatever else went wrong or was
	// swallowed on the way (a package in doubt, a child that was killed).
	if cerr := ctx.Err(); cerr != nil {
		return nil, cerr
	}
	return m, err
}

func (p *Pacman) lookupDB(ctx context.Context, paths []string) (map[string]PkgEntry, error) {
	if err := p.prepare(ctx); err != nil {
		return nil, err
	}
	lfd, err := p.chain(append(append([]string(nil), p.dbRel...), "local")...).Open()
	if err != nil {
		if chainAbsent(err) {
			return nil, ErrPkgNone
		}
		return nil, err
	}
	defer unix.Close(lfd)
	var before, after unix.Stat_t
	if unix.Fstat(lfd, &before) != nil {
		return nil, errUnread
	}
	out, err := p.lookup(ctx, lfd, paths)
	if err != nil {
		return nil, err
	}
	if unix.Fstat(lfd, &after) != nil {
		return nil, errUnread
	}
	if before.Mtim != after.Mtim || before.Ctim != after.Ctim {
		return nil, fmt.Errorf("%w: %s changed during the read", ErrPkgLocked, path.Join(p.dbLog, "local"))
	}
	return out, nil
}

func (p *Pacman) lookup(ctx context.Context, lfd int, paths []string) (map[string]PkgEntry, error) {
	asked := map[string][]string{} // path: what -Qqo printed (none for no owner)
	want := map[string]bool{}
	for _, f := range paths {
		// A path that isn't clean and plain is never put to pacman (it is
		// judged unreadable by the framework).
		if !path.IsAbs(f) || path.Clean(f) != f || !plainText(f) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		own, err := p.ownersOf(ctx, f)
		if err != nil {
			return nil, err
		}
		asked[f] = own
		want[f] = true
	}
	out := map[string]PkgEntry{}
	if len(want) == 0 {
		return out, nil
	}
	ix, err := p.readLocal(ctx, lfd, want)
	if err != nil {
		return nil, err
	}
	if ix.filesBad != "" {
		return nil, &PkgEntryError{Entry: ix.filesBad, Err: errUnread}
	}
	owners := map[string][]string{}
	doubt := map[string]bool{}
	byPkg := map[string]map[string]bool{} // package: its wanted paths
	for f, q := range asked {
		counted := make([]string, 0, len(ix.claims[f]))
		allDirs := true
		for n, dir := range ix.claims[f] {
			counted = append(counted, n)
			allDirs = allDirs && dir
		}
		sort.Strings(counted)
		if pacmanFirstOwnerOnly && len(q) > 0 {
			counted = q
		}
		if len(counted) == 0 && len(q) == 0 {
			continue // no package lists it: unowned
		}
		own := counted
		switch {
		case len(counted) == 0:
			own, doubt[f] = q, true // pacman names an owner no files list has
		case len(q) == 0:
			// pacman names none: a folder a package ships that is a link or
			// something else on this system (judged by what is there); for
			// anything else the two disagree
			doubt[f] = !allDirs
		default:
			for _, o := range q {
				if !contains(counted, o) {
					doubt[f] = true
				}
			}
		}
		owners[f] = own
		if doubt[f] {
			continue
		}
		for _, o := range own {
			if o[0] == '/' {
				continue // an entry whose desc can't be read
			}
			if byPkg[o] == nil {
				byPkg[o] = map[string]bool{}
			}
			byPkg[o][f] = true
		}
	}
	recs := map[string]map[string]*mtreeRec{} // package: path: record; nil map: package in doubt
	var pkgNames []string
	for n := range byPkg {
		pkgNames = append(pkgNames, n)
	}
	sort.Strings(pkgNames)
	for _, n := range pkgNames {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		recs[n] = p.readPackage(ctx, lfd, ix, n, byPkg[n])
	}
	for f, own := range owners {
		if doubt[f] {
			out[f] = PkgEntry{Owners: own, Size: -1, State: StateDatabase}
			continue
		}
		out[f] = combine(own, f, recs)
	}
	return out, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// readPackage returns the records of the wanted paths in the package's
// mtree, or nil for a package in doubt.
func (p *Pacman) readPackage(ctx context.Context, lfd int, ix *localIndex, name string, want map[string]bool) map[string]*mtreeRec {
	installed, err := p.installedVersion(ctx, name)
	if err != nil {
		return nil
	}
	e, ok := ix.find(name, installed)
	if !ok {
		return nil
	}
	efd, err := unix.Openat(lfd, e.dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(efd)
	if checkLevel(efd, p.Owner) != nil {
		return nil
	}
	gz, err := readRecordAt(efd, "mtree", maxPacmanMtreeGz, p.Owner, -1, 0o644)
	if err != nil {
		return nil // no mtree, or not a file fit to read
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil
	}
	defer zr.Close()
	m, err := parseMtree(&capReader{r: zr, left: maxPacmanMtree}, want)
	if err != nil {
		return nil
	}
	if m == nil {
		m = map[string]*mtreeRec{}
	}
	return m
}

// capReader fails, rather than ends, when more than left bytes are asked.
type capReader struct {
	r    io.Reader
	left int64
}

var errMtreeBig = errors.New("an mtree is too long")

func (c *capReader) Read(b []byte) (int, error) {
	if c.left <= 0 {
		// one more byte decides between "exactly the limit" and "past it"
		var one [1]byte
		n, err := c.r.Read(one[:])
		if n > 0 {
			return 0, errMtreeBig
		}
		return 0, err
	}
	if int64(len(b)) > c.left {
		b = b[:c.left]
	}
	n, err := c.r.Read(b)
	c.left -= int64(n)
	return n, err
}

// combine makes the entry for one path from its owners' records.
func combine(own []string, f string, recs map[string]map[string]*mtreeRec) PkgEntry {
	e := PkgEntry{Owners: own, Size: -1}
	doubt := func() PkgEntry { return PkgEntry{Owners: own, Size: -1, State: StateDatabase} }
	var rs []*mtreeRec
	anon := false // an owner whose desc can't be read: counted, its mtree not
	for _, o := range own {
		if o[0] == '/' {
			anon = true
			continue
		}
		m := recs[o]
		r := m[f]
		if m == nil || r == nil || r.dup || r.typ == "" {
			return doubt()
		}
		rs = append(rs, r)
	}
	var target *string
	for i, r := range rs {
		switch r.typ {
		case "file":
			e.Regular = true
		case "dir":
			e.Folder = true
		case "link":
			if !r.hasLink || r.link == "" || i > 0 && (target == nil || *target != r.link) {
				return doubt()
			}
			t := r.link
			target = &t
		default:
			return doubt()
		}
		if i > 0 && (rs[0].typ == "link") != (r.typ == "link") {
			return doubt() // a link in one package, something else in another
		}
	}
	if len(rs) == 0 || anon && target != nil {
		return doubt() // nothing named to read, or a link whose other owner's target is unknown
	}
	e.Target = target
	if len(rs) == 1 && rs[0].typ == "file" && rs[0].sum != "" {
		e.Algo, e.Sum = "sha256", rs[0].sum
		if rs[0].hasSize {
			e.Size = rs[0].size
		}
	}
	return e
}

// ---- mtree(5)

// mtreeUnescape decodes `\ooo` (three octal digits), the only escape mtree(5)
// has; any other backslash, and a NUL, is refused.
func mtreeUnescape(s string) (string, bool) {
	if !strings.Contains(s, `\`) {
		return s, !strings.Contains(s, "\x00")
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		if i+4 > len(s) {
			return "", false
		}
		d := s[i+1 : i+4]
		if d[0] < '0' || d[0] > '3' || d[1] < '0' || d[1] > '7' || d[2] < '0' || d[2] > '7' {
			return "", false
		}
		v := (d[0]-'0')<<6 | (d[1]-'0')<<3 | (d[2] - '0')
		if v == 0 {
			return "", false
		}
		b.WriteByte(v)
		i += 3
	}
	return b.String(), true
}

var errMtree = errors.New("an mtree is not in the format")

// mtreeKeys are the keywords this reads; every other one is ignored.
var mtreeKeys = map[string]bool{"type": true, "link": true, "size": true, "sha256digest": true}

// scanLines splits on "\n" only (a carriage return is part of the line).
func scanLines(data []byte, atEOF bool) (int, []byte, error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func mtreeSpace(r rune) bool { return r == ' ' || r == '\t' }

// parseMtree reads an mtree as mtree(5) says: `/set` and `/unset` defaults,
// `\ooo` escapes, lines continued with a backslash, `#` comment lines, the
// keywords type, link, size and sha256digest. Each name must start with "./"
// (or be "." alone, which is not recorded); what is left after the "./" must
// be a clean relative path, and a name that isn't is refused, so is any line
// it can't read. Only the paths in want are returned; one listed twice is
// marked dup.
func parseMtree(r io.Reader, want map[string]bool) (map[string]*mtreeRec, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxPacmanLine)
	sc.Split(scanLines)
	out := map[string]*mtreeRec{}
	defaults := map[string]string{}
	var cont strings.Builder
	pending := false
	for sc.Scan() {
		line := sc.Text()
		if !pending && strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			if strings.HasSuffix(line, `\`) {
				// libarchive's reader joins the next line into the comment; the
				// other reading ends it here. Neither is emulated: refused.
				return nil, errMtree
			}
			continue
		}
		if t, ok := strings.CutSuffix(line, `\`); ok {
			cont.WriteString(t)
			pending = true
			if cont.Len() > maxPacmanLine {
				return nil, errMtree
			}
			continue
		}
		if pending {
			cont.WriteString(line)
			line, pending = cont.String(), false
			cont.Reset()
			if len(line) > maxPacmanLine {
				return nil, errMtree
			}
		}
		line = strings.Trim(line, " \t")
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.FieldsFunc(line, mtreeSpace)
		switch f[0] {
		case "/set":
			kv, err := mtreeKeywords(f[1:])
			if err != nil {
				return nil, err
			}
			for k, v := range kv {
				defaults[k] = v
			}
			continue
		case "/unset":
			for _, k := range f[1:] {
				if k == "all" {
					defaults = map[string]string{}
				}
				delete(defaults, k)
			}
			continue
		}
		if f[0][0] == '/' {
			return nil, errMtree // no other special command
		}
		name, ok := mtreeUnescape(f[0])
		if !ok {
			return nil, errMtree
		}
		kv, err := mtreeKeywords(f[1:])
		if err != nil {
			return nil, err
		}
		if name == "." {
			continue
		}
		rel, ok := strings.CutPrefix(name, "./")
		if !ok || rel == "" || path.Clean(rel) != rel || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
			return nil, errMtree
		}
		p := "/" + rel
		if !want[p] {
			continue
		}
		if old, seen := out[p]; seen {
			old.dup = true
			continue
		}
		get := func(k string) (string, bool) {
			if v, ok := kv[k]; ok {
				return v, true
			}
			v, ok := defaults[k]
			return v, ok
		}
		rec := &mtreeRec{}
		rec.typ, _ = get("type")
		if v, ok := get("link"); ok {
			rec.link, rec.hasLink = v, true
		}
		if v, ok := get("size"); ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 || v != strconv.FormatInt(n, 10) {
				return nil, errMtree
			}
			rec.size, rec.hasSize = n, true
		}
		if v, ok := get("sha256digest"); ok {
			v = strings.ToLower(v)
			if len(v) != 64 || strings.Trim(v, "0123456789abcdef") != "" {
				return nil, errMtree
			}
			rec.sum = v
		}
		out[p] = rec
	}
	if err := sc.Err(); err != nil || pending {
		return nil, errMtree
	}
	return out, nil
}

// mtreeKeywords reads "key=value" words; the keys this reads are checked for
// the right form, escapes decoded, and one given twice is refused. A word
// without "=" is a flag, and the other keywords are ignored.
func mtreeKeywords(words []string) (map[string]string, error) {
	kv := map[string]string{}
	for _, w := range words {
		k, v, ok := strings.Cut(w, "=")
		if !ok || !mtreeKeys[k] {
			continue
		}
		if _, dupKey := kv[k]; dupKey {
			return nil, errMtree
		}
		dv, ok := mtreeUnescape(v)
		if !ok {
			return nil, errMtree
		}
		kv[k] = dv
	}
	return kv, nil
}
