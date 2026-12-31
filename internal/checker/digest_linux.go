//go:build linux

package checker

// Polkit's inputs and their digests (AGENT-LINUX-CHECKER §5.2 step 2): D,
// of content, and M, of inodes and ctimes.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/polkitscan"
	"github.com/vettid/vettid-agent/internal/readlog"
)

// Input is one of polkit's inputs: a folder or file that polkitd reads.
type Input struct {
	Label string // a short name for a reason: "etc.rules.d"
	Path  string
}

// Inputs are what the digest covers. Folders are the base folders, whose
// own ctimes M records (chosen; an addition to the note's list).
type Inputs struct {
	Inputs  []Input
	Folders []string
	// Root is the folder the group sources are read under ("" is the
	// system's; InputsUnder sets it).
	Root string
}

// DefaultInputs are the `actions` and `rules.d` folders and `polkitd.conf`
// under the four base folders (AGENT-LINUX-RUNTIME §2).
func DefaultInputs() Inputs { return InputsUnder("") }

// InputsUnder is DefaultInputs with every path below root (tests).
func InputsUnder(root string) Inputs {
	labels := []string{"etc", "run", "usr_local", "usr"} // the order of polkitscan.BaseFolders
	in := Inputs{Root: root}
	for i, b := range polkitscan.BaseFolders("") {
		dir := path.Join(root, b)
		in.Folders = append(in.Folders, dir)
		for _, n := range []string{"actions", "rules.d", "polkitd.conf"} {
			in.Inputs = append(in.Inputs, Input{Label: labels[i] + "." + n, Path: path.Join(dir, n)})
		}
	}
	return in
}

// RulesDirs are the rules.d folders among the inputs: the folders the scan of
// polkit's rules reads (polkitscan.ScanRules), so what it reads is what the
// digest covers, content and listing both.
func (in Inputs) RulesDirs() []string {
	var out []string
	for _, i := range in.Inputs {
		if strings.HasSuffix(i.Label, ".rules.d") {
			out = append(out, i.Path)
		}
	}
	return out
}

// maxHops is the longest chain of links the digest follows (§5.2).
const maxHops = 40 // links followed; the 41st is a marker

// SlowError says the digest took longer than its bound; Input names the
// slowest input.
type SlowError struct{ Input string }

func (e *SlowError) Error() string { return "the digest of polkit's inputs took too long" }

// UnreadableError says an input could not be read, listed or resolved for a
// reason other than being absent: an edit in it would change neither D nor
// M, so the digest fails rather than record a constant (chosen; not in the
// spec). Input names the input.
type UnreadableError struct{ Input string }

func (e *UnreadableError) Error() string { return "an input of polkit's could not be read" }

var errUnread = errors.New("unreadable")

func absent(err error) bool { return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) }

type rec struct {
	path, kind, detail string
	ino                uint64
	ctime              int64
}

type digester struct {
	now      func() int64
	deadline int64
	recs     []rec
	buf      []byte
	// capture, when not nil, keeps the content of the last regular file
	// hashed, up to capMax bytes (capOver says there was more): the bytes
	// the digest is of, for a reader that must parse what it digested.
	capture *bytes.Buffer
	capMax  int
	capOver bool
}

func (d *digester) expired() bool { return d.now() > d.deadline }

func ctimeNs(st *unix.Stat_t) int64 { return st.Ctim.Nano() }

func kindOf(mode uint32) string {
	switch mode & unix.S_IFMT {
	case unix.S_IFREG:
		return "file"
	case unix.S_IFDIR:
		return "dir"
	case unix.S_IFLNK:
		return "link"
	case unix.S_IFIFO:
		return "fifo"
	case unix.S_IFSOCK:
		return "socket"
	case unix.S_IFCHR:
		return "char"
	case unix.S_IFBLK:
		return "block"
	}
	return "other"
}

var errExpired = errors.New("expired")

// add records p, and what p leads to: a link's target as its own entry (to
// maxHops, a loop or a longer chain being a fixed marker), a file's
// content, and with list a folder's entries.
func (d *digester) add(p string, hops int, seen map[string]bool, list bool) error {
	if d.expired() {
		return errExpired
	}
	readlog.Entry(p) // what the pass saw here, looked at again at its end
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		if absent(err) {
			d.recs = append(d.recs, rec{path: p, kind: "absent"})
			return nil
		}
		return errUnread
	}
	r := rec{path: p, kind: kindOf(st.Mode), ino: st.Ino, ctime: ctimeNs(&st)}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		target, err := os.Readlink(p)
		if err != nil {
			return errUnread
		}
		r.detail = target
		d.recs = append(d.recs, r)
		if hops >= maxHops || seen[p] {
			d.recs = append(d.recs, rec{path: p, kind: "link_loop"})
			return nil
		}
		seen[p] = true
		next, err := resolveTarget(p, target)
		if err != nil {
			return errUnread
		}
		return d.add(next, hops+1, seen, list)
	case unix.S_IFREG:
		readlog.File(p)
		sum, ok, err := d.hashFile(p)
		if err != nil {
			return err
		}
		if ok {
			r.detail = sum // the inode and ctime stay lstat's, in M
		} else {
			r.kind = "other" // swapped for another type between the two calls
		}
		d.recs = append(d.recs, r)
	case unix.S_IFDIR:
		d.recs = append(d.recs, r)
		if list {
			readlog.Dir(p)
			names, err := readNames(p)
			if absent(err) {
				d.recs = append(d.recs, rec{path: p, kind: "absent"}) // gone since the lstat
				return nil
			}
			if err != nil {
				return errUnread
			}
			for _, n := range names {
				if err := d.add(path.Join(p, n), 0, map[string]bool{}, false); err != nil {
					return err
				}
			}
		}
	default:
		d.recs = append(d.recs, r) // by its type alone: nothing is opened
	}
	return nil
}

func readNames(p string) ([]string, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	names, err := f.Readdirnames(-1)
	sort.Strings(names)
	return names, err
}

// hashFile hashes a regular file in full, opened O_NOFOLLOW|O_NONBLOCK; ok
// is false if what opened is not a regular file after all, or is gone. Any
// other error to open or read it is errUnread.
func (d *digester) hashFile(p string) (sum string, ok bool, err error) {
	fd, oerr := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if oerr != nil {
		if absent(oerr) {
			return "", false, nil
		}
		return "", false, errUnread
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return "", false, errUnread
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", false, nil
	}
	h := sha256.New()
	if d.capture != nil {
		d.capture.Reset()
		d.capOver = false
	}
	if d.buf == nil {
		d.buf = make([]byte, 64<<10)
	}
	for {
		if d.expired() {
			return "", false, errExpired
		}
		n, rerr := f.Read(d.buf)
		h.Write(d.buf[:n])
		if d.capture != nil && !d.capOver {
			if d.capture.Len()+n > d.capMax {
				d.capOver = true
				d.capture.Reset()
			} else {
				d.capture.Write(d.buf[:n])
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", false, errUnread
		}
	}
	return hex.EncodeToString(h.Sum(nil)), true, nil
}

// resolveTarget is where a link at p leads, as the kernel resolves it: a
// relative target is taken from the link's real parent folder (read from
// /proc/self/fd of an O_PATH descriptor), not from p's own spelling. A
// ".." that follows a component that is itself a link would be resolved
// differently by the kernel than by a clean of the text, so it is an error
// (chosen; not in the spec).
func resolveTarget(p, target string) (string, error) {
	cur := "/"
	if !path.IsAbs(target) {
		readlog.Entry(path.Dir(p)) // the folder the target is taken from
		fd, err := unix.Open(path.Dir(p), unix.O_PATH|unix.O_DIRECTORY|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		if err != nil {
			return "", err
		}
		real, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
		unix.Close(fd)
		if err != nil {
			return "", err
		}
		cur = real
	}
	sawLink := false
	for _, e := range strings.Split(target, "/") {
		switch e {
		case "", ".":
		case "..":
			if sawLink {
				return "", errUnread
			}
			cur = path.Dir(cur)
		default:
			cur = path.Join(cur, e)
			readlog.Entry(cur) // whether a step is a link decides the answer
			var st unix.Stat_t
			if unix.Lstat(cur, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				sawLink = true
			}
		}
	}
	return cur, nil
}

// Digest computes D and M of the inputs. now is CLOCK_BOOTTIME in
// nanoseconds; bound is the whole digest's time (1 second): past it the
// error is a *SlowError naming the slowest input.
func Digest(in Inputs, now func() int64, bound int64) (dsum, msum string, err error) {
	d := &digester{now: now, deadline: now() + bound}
	slowest, slowestFor := int64(-1), ""
	for _, i := range in.Inputs {
		t0 := now()
		err := d.add(i.Path, 0, map[string]bool{}, true)
		if el := now() - t0; el > slowest {
			slowest, slowestFor = el, i.Label
		}
		switch {
		case errors.Is(err, errUnread):
			return "", "", &UnreadableError{Input: i.Label}
		case err != nil:
			return "", "", &SlowError{Input: slowestFor}
		}
	}
	for _, f := range in.Folders {
		readlog.Entry(f)
		var st unix.Stat_t
		if err := unix.Lstat(f, &st); err != nil {
			d.recs = append(d.recs, rec{path: f, kind: "base_absent"})
			continue
		}
		d.recs = append(d.recs, rec{path: f, kind: "base", ino: st.Ino, ctime: ctimeNs(&st)})
	}
	if d.expired() { // the bound holds through the end
		return "", "", &SlowError{Input: slowestFor}
	}
	return sumOf(d.recs, false), sumOf(d.recs, true), nil
}

// sumOf is the SHA-256 over the sorted, de-duplicated lines of the
// records: path, type and content for D; path, type, inode and ctime for M.
func sumOf(recs []rec, meta bool) string {
	lines := make([]string, 0, len(recs))
	for _, r := range recs {
		if meta {
			lines = append(lines, fmt.Sprintf("%s\x00%s\x00%d\x00%d", r.path, r.kind, r.ino, r.ctime))
		} else if r.kind != "base" && r.kind != "base_absent" {
			lines = append(lines, r.path+"\x00"+r.kind+"\x00"+r.detail)
		}
	}
	sort.Strings(lines)
	h := sha256.New()
	var last string
	for i, l := range lines {
		if i > 0 && l == last {
			continue
		}
		last = l
		fmt.Fprintf(h, "%d:%s\n", len(l), l) // length first: a name with a newline can't join two lines
	}
	return hex.EncodeToString(h.Sum(nil))
}
