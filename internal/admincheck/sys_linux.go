//go:build linux

package admincheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// System is Sys on the real machine (AGENT-LINUX-RUNTIME §11.5): it
// resolves links itself so every folder on the way is looked at, reads
// without following a link at the end, and runs programs by their fixed
// paths.
type System struct {
	// ExtraHidden are further paths the helper's unit hides (the member's
	// home when install hid it beside ProtectHome=); with UnitHidden they
	// are never read, and any input, include or time stamp folder under
	// one is "could not check".
	ExtraHidden []string
	// AllHidden says the member's home could not be looked up, so what the
	// unit hides of it is unknown: nothing is read (every read is "could
	// not check", and the run is refused as not checked), never read on a
	// guess (chosen; not in the spec).
	AllHidden bool
}

// errHidden is a read or a walk that reaches a path the unit hides.
var errHidden = errors.New("a path the helper's unit hides")

func under(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// hidden says whether p is under a path the unit hides.
func (sy System) hidden(p string) bool {
	if sy.AllHidden {
		return true
	}
	for _, d := range UnitHidden {
		if under(p, d) {
			return true
		}
	}
	for _, d := range sy.ExtraHidden {
		if d != "" && d != "/" && under(p, d) {
			return true
		}
	}
	return false
}

// CallBound is each program's time (§11.2: 4 s), and MaxOutput its output
// (1 MiB).
const (
	CallBound = 4 * time.Second
	MaxOutput = 1 << 20
)

// SetuidDirs are the folders the setuid programs are looked for in
// (§11.2).
var SetuidDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib/cargo/bin"}

func infoOf(st *unix.Stat_t) FileInfo {
	return FileInfo{UID: st.Uid, GID: st.Gid, Mode: st.Mode & 0o7777}
}

// infoAt is infoOf with the entry's access list.
func infoAt(p string, st *unix.Stat_t) FileInfo { return infoAtFollow(p, st, false) }

func infoAtFollow(p string, st *unix.Stat_t, follow bool) FileInfo {
	fi := infoOf(st)
	if !follow && st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fi
	}
	buf := make([]byte, 4096)
	get := unix.Lgetxattr
	if follow {
		get = unix.Getxattr
	}
	n, err := get(p, "system.posix_acl_access", buf)
	switch {
	case err == nil:
		fi.ACL = string(buf[:n])
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP):
	default:
		// Too long, or not readable: no judgment can be made of it.
		fi.ACLBad = true
	}
	return fi
}

// sameFile compares owner and mode (not the access list).
func sameFile(a, b FileInfo) bool { return a.UID == b.UID && a.GID == b.GID && a.Mode == b.Mode }

const maxLinks = 40

// walk resolves an absolute path component by component, as the kernel
// would, and returns the resolved path and the owner and mode of every
// non-link entry on the way, "/" first. A missing entry is fs.ErrNotExist;
// missingOK lets the walk end at the last entry that exists (resolved is
// that entry's path).
func (sy System) walk(p string, missingOK bool) (resolved string, chain []FileInfo, isDir bool, err error) {
	if !strings.HasPrefix(p, "/") || strings.IndexByte(p, 0) >= 0 {
		return "", nil, false, errors.New("not an absolute path")
	}
	var st unix.Stat_t
	if err := unix.Lstat("/", &st); err != nil {
		return "", nil, false, err
	}
	chain = []FileInfo{infoAt("/", &st)}
	cur := "/"
	isDir = true
	comps := strings.Split(p, "/")
	links := 0
	for len(comps) > 0 {
		c := comps[0]
		comps = comps[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			cur = path.Dir(cur)
			continue
		}
		next := path.Join(cur, c)
		if sy.hidden(next) {
			// Read in the unit, the path is an empty mount or missing:
			// never "not there".
			return "", nil, false, errHidden
		}
		if err := unix.Lstat(next, &st); err != nil {
			if missingOK && errors.Is(err, unix.ENOENT) {
				return cur, chain, true, nil
			}
			if errors.Is(err, unix.ENOENT) {
				return "", nil, false, fs.ErrNotExist
			}
			return "", nil, false, err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			links++
			if links > maxLinks {
				return "", nil, false, unix.ELOOP
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", nil, false, err
			}
			if strings.HasPrefix(target, "/") {
				cur = "/"
			}
			comps = append(strings.Split(target, "/"), comps...)
			continue
		}
		chain = append(chain, infoAt(next, &st))
		cur = next
		isDir = st.Mode&unix.S_IFMT == unix.S_IFDIR
		if len(comps) > 0 && !isDir && !allEmpty(comps) {
			return "", nil, false, unix.ENOTDIR
		}
	}
	return cur, chain, isDir, nil
}

func allEmpty(c []string) bool {
	for _, x := range c {
		if x != "" && x != "." {
			return false
		}
	}
	return true
}

// Input reads a regular file without following a link at its end.
func (sy System) Input(p string, max int) ([]byte, []FileInfo, error) {
	res, chain, isDir, err := sy.walk(p, false)
	if err != nil {
		return nil, nil, err
	}
	if isDir {
		return nil, nil, errors.New("a folder, not a file")
	}
	fd, err := unix.Open(res, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), "input")
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, nil, errors.New("not a regular file")
	}
	// The file read is the file the chain describes.
	if last := chain[len(chain)-1]; !sameFile(last, infoOf(&st)) {
		return nil, nil, errors.New("the file changed while it was read")
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > max {
		return nil, nil, errors.New("the file is too long")
	}
	return b, chain, nil
}

// InputDir lists a folder.
func (sy System) InputDir(p string) ([]string, []FileInfo, error) {
	res, chain, isDir, err := sy.walk(p, false)
	if err != nil {
		return nil, nil, err
	}
	if !isDir {
		return nil, nil, errors.New("not a folder")
	}
	ents, err := os.ReadDir(res)
	if err != nil {
		return nil, nil, err
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names, chain, nil
}

// Chain is the chain of p, or of the nearest folder that exists.
func (sy System) Chain(p string) ([]FileInfo, error) {
	_, chain, _, err := sy.walk(p, true)
	return chain, err
}

// Stat follows links.
func (sy System) Stat(p string) (FileInfo, error) {
	// Resolved by the walk, so a link into a path the unit hides is "could
	// not check" (never "not there") and the entry's access list is read.
	_, chain, _, err := sy.walk(p, false)
	if err != nil {
		return FileInfo{}, err
	}
	return chain[len(chain)-1], nil
}

// FindSetuid gives the resolved paths of the setuid regular files with
// these names in SetuidDirs.
func (sy System) FindSetuid(names []string) ([]string, error) {
	var out []string
	for _, d := range SetuidDirs {
		for _, n := range names {
			res, chain, isDir, err := sy.walk(path.Join(d, n), false)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				continue
			case err != nil:
				return nil, err
			case isDir:
				continue
			}
			var st unix.Stat_t
			if err := unix.Lstat(res, &st); err != nil {
				return nil, err
			}
			if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&unix.S_ISUID == 0 {
				continue
			}
			_ = chain
			if !slices.Contains(out, res) {
				out = append(out, res)
			}
		}
	}
	return out, nil
}

// CheckRoot is §6's folder checks on p's resolved path: every folder
// root's with no group or other write, and the file root's, regular, with
// no group or other write.
func (sy System) CheckRoot(p string) error {
	_, chain, isDir, err := sy.walk(p, false)
	if err != nil {
		return err
	}
	if isDir {
		return errors.New("a folder, not a program")
	}
	return checkRootChain(chain)
}

// checkRootChain is CheckRoot's judgment of a chain: every entry root's, no
// group or other write bit, and no access list that gives another account
// write access (a list that can't be read or parsed is a failure).
func checkRootChain(chain []FileInfo) error {
	for i, fi := range chain {
		if fi.UID != 0 || fi.Mode&0o022 != 0 {
			return fmt.Errorf("a file or folder on the path is not root's or can be changed (%d)", i)
		}
		if fi.ACLBad {
			return fmt.Errorf("the access list of a file or folder on the path can't be read (%d)", i)
		}
		if fi.ACL != "" {
			w, err := aclGivesOthersWrite(fi.ACL)
			if err != nil || w {
				return fmt.Errorf("the access list of a file or folder on the path may give write access (%d)", i)
			}
		}
	}
	return nil
}

// limited keeps at most max bytes and notes more, taking every write so
// the program never blocks on a full pipe.
type limited struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if room := l.max - l.buf.Len(); len(p) <= room {
		l.buf.Write(p)
	} else {
		if room > 0 {
			l.buf.Write(p[:room])
		}
		l.over = true
	}
	return len(p), nil
}

// Exec runs a program by its absolute path: no PATH search, only LC_ALL=C
// and PATH=/usr/bin:/bin, standard input from /dev/null, its own process
// group (ended with it), at most CallBound and MaxOutput.
func (sy System) Exec(ctx context.Context, program string, args []string) (ExecResult, error) {
	ctx, cancel := context.WithTimeout(ctx, CallBound)
	defer cancel()
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		return ExecResult{}, err
	}
	defer devnull.Close()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	cmd.Stdin = devnull
	out, errb := &limited{max: MaxOutput}, &limited{max: MaxOutput}
	cmd.Stdout, cmd.Stderr = out, errb
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return ExecResult{}, err
	}
	// The program's whole group is ended before its leader is reaped, so
	// the group id can't have gone to another process: wait for the leader
	// to exit without reaping it (WNOWAIT), kill the group, then reap.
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
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	<-exited
	runErr := cmd.Wait()
	res := ExecResult{Stdout: out.buf.String(), Stderr: errb.buf.String(), TooLong: out.over || errb.over}
	var ee *exec.ExitError
	switch {
	case runErr == nil:
	case errors.As(runErr, &ee):
		res.Code = ee.ExitCode()
		if ctx.Err() != nil {
			res.TimedOut = true
		}
	case ctx.Err() != nil:
		res.TimedOut = true
		return res, ctx.Err()
	default:
		return res, runErr
	}
	if ctx.Err() != nil {
		res.TimedOut = true
	}
	return res, nil
}
