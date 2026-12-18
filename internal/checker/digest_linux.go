//go:build linux

package checker

// Polkit's inputs and their digests (AGENT-LINUX-CHECKER §5.2 step 2): D,
// of content, and M, of inodes and ctimes.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"

	"golang.org/x/sys/unix"
)

// Input is one of polkit's inputs: a folder or file that polkitd reads.
type Input struct {
	Label string // a short name for a reason: "etc.rules.d"
	Path  string
}

// Inputs are what the digest covers. Folders are the base folders, whose
// own ctimes M records (chosen; this is an addition to the note's list,
// agreed after its review).
type Inputs struct {
	Inputs  []Input
	Folders []string
}

// DefaultInputs are the `actions` and `rules.d` folders and `polkitd.conf`
// under the four base folders (AGENT-LINUX-RUNTIME §2).
func DefaultInputs() Inputs { return InputsUnder("") }

// InputsUnder is DefaultInputs with every path below root (tests).
func InputsUnder(root string) Inputs {
	bases := []struct{ label, dir string }{
		{"etc", "/etc/polkit-1"}, {"run", "/run/polkit-1"},
		{"usr_local", "/usr/local/share/polkit-1"}, {"usr", "/usr/share/polkit-1"},
	}
	var in Inputs
	for _, b := range bases {
		dir := path.Join(root, b.dir)
		in.Folders = append(in.Folders, dir)
		for _, n := range []string{"actions", "rules.d", "polkitd.conf"} {
			in.Inputs = append(in.Inputs, Input{Label: b.label + "." + n, Path: path.Join(dir, n)})
		}
	}
	return in
}

// maxHops is the longest chain of links the digest follows (§5.2).
const maxHops = 40

// SlowError says the digest took longer than its bound; Input names the
// slowest input.
type SlowError struct{ Input string }

func (e *SlowError) Error() string { return "the digest of polkit's inputs took too long" }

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
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			d.recs = append(d.recs, rec{path: p, kind: "absent"})
		} else {
			d.recs = append(d.recs, rec{path: p, kind: "unreadable", detail: unix.ErrnoName(err.(unix.Errno))})
		}
		return nil
	}
	r := rec{path: p, kind: kindOf(st.Mode), ino: st.Ino, ctime: ctimeNs(&st)}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		target, err := os.Readlink(p)
		if err != nil {
			r.kind, r.detail = "unreadable", "readlink"
			d.recs = append(d.recs, r)
			return nil
		}
		r.detail = target
		d.recs = append(d.recs, r)
		if hops+1 >= maxHops || seen[p] {
			d.recs = append(d.recs, rec{path: p, kind: "link_loop"})
			return nil
		}
		seen[p] = true
		next := target
		if !path.IsAbs(next) {
			next = path.Join(path.Dir(p), next)
		}
		return d.add(path.Clean(next), hops+1, seen, list)
	case unix.S_IFREG:
		sum, ino, ct, ok, err := d.hashFile(p)
		if err != nil {
			return err
		}
		if ok {
			r.detail, r.ino, r.ctime = sum, ino, ct
		} else {
			r.kind = "other" // swapped for another type between the two calls
		}
		d.recs = append(d.recs, r)
	case unix.S_IFDIR:
		d.recs = append(d.recs, r)
		if list {
			names, err := readNames(p)
			if err != nil {
				d.recs = append(d.recs, rec{path: p, kind: "unreadable", detail: "list"})
				return nil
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
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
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
// is false if what opened is not a regular file after all.
func (d *digester) hashFile(p string) (sum string, ino uint64, ctime int64, ok bool, err error) {
	fd, oerr := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if oerr != nil {
		return "unreadable", 0, 0, true, nil
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", 0, 0, false, nil
	}
	h := sha256.New()
	if d.buf == nil {
		d.buf = make([]byte, 64<<10)
	}
	for {
		if d.expired() {
			return "", 0, 0, false, errExpired
		}
		n, rerr := f.Read(d.buf)
		h.Write(d.buf[:n])
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "unreadable", st.Ino, ctimeNs(&st), true, nil
		}
	}
	return hex.EncodeToString(h.Sum(nil)), st.Ino, ctimeNs(&st), true, nil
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
		if err != nil {
			return "", "", &SlowError{Input: slowestFor}
		}
	}
	for _, f := range in.Folders {
		var st unix.Stat_t
		if err := unix.Lstat(f, &st); err != nil {
			d.recs = append(d.recs, rec{path: f, kind: "base_absent"})
			continue
		}
		d.recs = append(d.recs, rec{path: f, kind: "base", ino: st.Ino, ctime: ctimeNs(&st)})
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
