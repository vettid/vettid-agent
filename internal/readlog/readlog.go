//go:build linux

// Package readlog records what the policy-check pass reads, as it reads it,
// and says at the pass's end which of it is not as it was read
// (AGENT-LINUX-RUNTIME §11.4, "Limits of the pass"). A change made during a
// pass starts no second pass: the path unit's trigger is not queued while
// the oneshot is activating, and a rewrite in place of a `.policy` file, the
// target of a link or the listing of a folder changes nothing the watches
// compare. So each reader notes what it is about to read, a file by its
// content, a link by its target, a folder by its names, a path that is not
// there by that, and the pass looks at all of it again at its end.
//
// Noting is a no-op while no log is active, so the readers' own tests and
// every other command are not affected. At most one log is active at a time
// (the policy-check oneshot makes one pass); a path is noted once, as it was
// first read.
package readlog

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// MaxHashed is the largest file whose content is hashed; a larger one (the
// rpm database, say) is known by its size, inode and times (chosen; not in
// the spec).
const MaxHashed = 8 << 20

// MaxAccounts is the largest account file that is read (the reader's own
// limit, checker.MaxSubgid); a larger one is known by its size, inode and
// times, as the reader refuses it.
const MaxAccounts = 4 << 20

// maxNames bounds a listing that is noted (chosen; not in the spec); a
// listing that reaches it is cut, never the same twice, and so counts as
// changed.
var maxNames = 1 << 20

type kind byte

const (
	kFile   kind = 'f' // content of a regular file, target of a link, or the type of anything else
	kDir    kind = 'd' // the names in a folder
	kEntry  kind = 'e' // the type of the entry, and a link's target; a folder's names are not read
	kFollow kind = 'F' // as kFile, and where p is a link, the content of what it leads to
	kAccts  kind = 'a' // an account file (passwd): mode, owner, group, and each line's name, uid, gid and field count
)

type note struct {
	kind kind
	path string
	sig  string
}

// Log is the record of one pass's reads.
type Log struct {
	mu    sync.Mutex
	seen  map[string]note // by kind and path
	order []string
	// unnoted: a read was made through a descriptor whose path could not be
	// read, so it could not be noted; that counts as a change.
	unnoted bool
}

var cur atomic.Pointer[Log]

// Start makes a new log the active one; Stop ends it.
func Start() *Log {
	l := &Log{seen: map[string]note{}}
	cur.Store(l)
	return l
}

// Stop makes l no longer the active log (the notes it holds stay readable).
func (l *Log) Stop() { cur.CompareAndSwap(l, nil) }

// Len is the number of paths noted.
func (l *Log) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.seen)
}

// File notes the file, link or other entry at p, to be read: a regular file
// by its content, a link by its target (the target is noted by whoever reads
// it), a path that is not there by that.
func File(p string) { note1(kFile, p) }

// FollowFile is File for a reader that follows links: where p is a link, the
// content of the file it leads to is noted too. Of a chain of links only the
// first link and the final file are noted, not each step between them: a step
// in the middle that is changed to lead to the same file is not seen (chosen;
// not in the spec).
func FollowFile(p string) { note1(kFollow, p) }

// Accounts notes the account file at p, to be read, by the file's mode, owner
// and group and each line's name, uid, gid and number of fields, and nothing
// else: a member changing their own real name (chfn) rewrites the file and is
// not a change of what was read (chosen; not in the spec). A link is followed.
// The file is opened without blocking and only a regular file is read, up to
// MaxAccounts.
func Accounts(p string) { note1(kAccts, p) }

// Dir notes the names of the folder at p, to be listed.
func Dir(p string) { note1(kDir, p) }

// Entry notes only what a lookup of p sees: its type and a link's target,
// not a file's content or a folder's names.
func Entry(p string) { note1(kEntry, p) }

// FileAt and DirAt are File and Dir for a name below an open folder.
func FileAt(dirfd int, name string) { at(kFile, dirfd, name) }

// DirAtName notes the names of the folder called name below an open folder,
// before it is opened, so that a folder that is not there is noted as absent
// and one that appears later is a change.
func DirAtName(dirfd int, name string) { at(kDir, dirfd, name) }

// UnnotedPath stands in Changed for a read that could not be noted.
const UnnotedPath = "(a descriptor whose path can't be read)"

// DirAt notes the names of the open folder.
func DirAt(fd int) {
	if cur.Load() == nil {
		return
	}
	if p, ok := fdPath(fd); ok {
		note1(kDir, p)
	}
}

func at(k kind, dirfd int, name string) {
	if cur.Load() == nil {
		return
	}
	if p, ok := fdPath(dirfd); ok {
		note1(k, p+"/"+name)
	}
}

// fdPath is the path of an open descriptor. Where it can't be had (or is a
// folder that was removed), what is read through it can't be looked at again,
// and the log says changed at its end: what can't be noted counts as changed
// (chosen; not in the spec).
func fdPath(fd int) (string, bool) {
	p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err == nil && len(p) > 0 && p[0] == '/' && !strings.HasSuffix(p, " (deleted)") {
		return p, true
	}
	if l := cur.Load(); l != nil {
		l.mu.Lock()
		l.unnoted = true
		l.mu.Unlock()
	}
	return "", false
}

func note1(k kind, p string) {
	l := cur.Load()
	if l == nil {
		return
	}
	key := string(k) + p
	l.mu.Lock()
	_, ok := l.seen[key]
	l.mu.Unlock()
	if ok {
		return
	}
	n := note{kind: k, path: p, sig: sigOf(k, p)}
	l.mu.Lock()
	if _, ok := l.seen[key]; !ok {
		l.seen[key] = n
		l.order = append(l.order, key)
	}
	l.mu.Unlock()
}

// Changed gives the paths whose state now is not what it was when noted, in
// the order they were first read. Nothing is changed by looking.
func (l *Log) Changed() []string {
	l.mu.Lock()
	unnoted := l.unnoted
	notes := make([]note, 0, len(l.order))
	for _, k := range l.order {
		notes = append(notes, l.seen[k])
	}
	l.mu.Unlock()
	var out []string
	if unnoted {
		out = append(out, UnnotedPath)
	}
	for _, n := range notes {
		if sigOf(n.kind, n.path) != n.sig {
			out = append(out, n.path)
		}
	}
	return out
}

// sigOf is the state of p as a string: it differs when what a reader of that
// kind sees differs. Whatever is there is led by its type, mode, owner and
// group, so a chmod or chown is a change; a lookup that fails is noted by its
// error, and an absence is its own state, so a path that is there later
// differs from both.
func sigOf(k kind, p string) string {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return "absent"
		}
		return "error:" + err.Error()
	}
	if k == kAccts {
		return acctsSig(p)
	}
	m := metaOf(&st)
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		t, err := os.Readlink(p)
		if err != nil {
			return m + "|link-unread"
		}
		if k == kFollow || k == kDir {
			var ts unix.Stat_t
			if err := unix.Stat(p, &ts); err != nil {
				return m + "|link:" + t + "|unreachable"
			}
			tm := metaOf(&ts)
			switch ts.Mode & unix.S_IFMT {
			case unix.S_IFREG:
				if k == kFollow {
					return m + "|link:" + t + "|" + tm + "|" + fileSig(p, true)
				}
			case unix.S_IFDIR:
				if k == kDir {
					return m + "|link:" + t + "|" + tm + "|" + dirSig(p, true)
				}
				return m + "|link:" + t + "|" + tm + "|dir"
			}
		}
		return m + "|link:" + t
	case unix.S_IFREG:
		if k != kFile && k != kFollow {
			return m + "|file"
		}
		return m + "|" + fileSig(p, false)
	case unix.S_IFDIR:
		if k != kDir {
			return m + "|dir"
		}
		return m + "|" + dirSig(p, false)
	}
	return m + "|type"
}

// metaOf is the type, mode, owner and group of a file.
func metaOf(st *unix.Stat_t) string {
	return strconv.FormatUint(uint64(st.Mode), 8) + ":" + strconv.FormatUint(uint64(st.Uid), 10) + ":" + strconv.FormatUint(uint64(st.Gid), 10)
}

// fileSig is the content of the file at p, read through the descriptor that
// was opened, whose type is looked at before anything is read: what is not a
// regular file is not read (a FIFO would block, a device would never end).
// A file over MaxHashed is known by its size, inode and times (ctime too).
func fileSig(p string, follow bool) string {
	flags := unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC
	if !follow {
		flags |= unix.O_NOFOLLOW
	}
	fd, err := unix.Open(p, flags, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return "absent"
		}
		return "file-unopened:" + err.Error()
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "file-unstatted"
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "not-regular:" + strconv.FormatUint(uint64(st.Mode&unix.S_IFMT), 8)
	}
	if st.Size > MaxHashed {
		return statSig(&st)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxHashed+1))
	if err != nil {
		return "file-unread"
	}
	if n > MaxHashed {
		return statSig(&st)
	}
	return "file:" + hex.EncodeToString(h.Sum(nil))
}

func statSig(st *unix.Stat_t) string {
	return "stat:" + strconv.FormatInt(st.Size, 10) + ":" + strconv.FormatUint(st.Ino, 10) + ":" +
		strconv.FormatInt(st.Mtim.Nano(), 10) + ":" + strconv.FormatInt(st.Ctim.Nano(), 10)
}

// dirSig is the names in the folder at p (a link to a folder is followed
// where follow). A listing cut at its limit is never the same twice, so it
// counts as changed (chosen; not in the spec).
func dirSig(p string, follow bool) string {
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC
	if !follow {
		flags |= unix.O_NOFOLLOW
	}
	fd, err := unix.Open(p, flags, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return "absent"
		}
		return "dir-unopened:" + err.Error()
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	names, err := f.Readdirnames(maxNames)
	if err != nil && !errors.Is(err, io.EOF) {
		return "dir-unread"
	}
	if len(names) >= maxNames {
		return "dir-cut:" + strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		h.Write([]byte(strconv.Itoa(len(n)) + ":" + n + "\n"))
	}
	return "dir:" + strconv.Itoa(len(names)) + ":" + hex.EncodeToString(h.Sum(nil))
}

// acctsSig is the state of an account file as the ranges read it: the name,
// uid and gid of each line (the fields after the password and the gecos are
// not part of it).
func acctsSig(p string) string {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return "absent"
		}
		return "accounts-unread:" + err.Error()
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "accounts-unstatted"
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "accounts-not-regular:" + strconv.FormatUint(uint64(st.Mode&unix.S_IFMT), 8)
	}
	meta := metaOf(&st) + "|"
	if st.Size > MaxAccounts {
		return meta + statSig(&st)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxAccounts+1))
	if err != nil {
		return meta + "accounts-unread"
	}
	if len(b) > MaxAccounts {
		return meta + statSig(&st)
	}
	h := sha256.New()
	for _, ln := range strings.Split(string(b), "\n") {
		if ln == "" || ln[0] == '#' {
			continue
		}
		fl := strings.Split(ln, ":")
		if len(fl) < 4 {
			h.Write([]byte("?" + ln + "\n"))
			continue
		}
		h.Write([]byte(fl[0] + ":" + fl[2] + ":" + fl[3] + ":" + strconv.Itoa(len(fl)) + "\n"))
	}
	return meta + "accounts:" + hex.EncodeToString(h.Sum(nil))
}
