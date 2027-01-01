//go:build linux

package install

// The real Maker: RealLinux makes the accounts with the system's own tools
// (useradd, groupadd, gpasswd, userdel, groupdel, each by its absolute path,
// never through PATH) and the folders and files with the descriptor calls
// of AGENT-LINUX-RUNTIME §2 (O_NOFOLLOW, O_EXCL, owner and mode set on the
// descriptor, every folder above checked as root's with no group or other
// write). Its tests are root-only (linuxmake_root_linux_test.go).

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
	runpkg "github.com/vettid/vettid-agent/internal/run"
)

// The account tools (AGENT-LINUX-RUNTIME §2 names the accounts, not the
// tools; chosen; not in the spec): the folders a distribution puts them in.
var (
	useraddPaths  = []string{"/usr/sbin/useradd", "/sbin/useradd", "/usr/bin/useradd", "/bin/useradd"}
	groupaddPaths = []string{"/usr/sbin/groupadd", "/sbin/groupadd", "/usr/bin/groupadd", "/bin/groupadd"}
	userdelPaths  = []string{"/usr/sbin/userdel", "/sbin/userdel", "/usr/bin/userdel", "/bin/userdel"}
	groupdelPaths = []string{"/usr/sbin/groupdel", "/sbin/groupdel", "/usr/bin/groupdel", "/bin/groupdel"}
	gpasswdPaths  = []string{"/usr/bin/gpasswd", "/usr/sbin/gpasswd", "/bin/gpasswd", "/sbin/gpasswd"}
)

// The shell and home of the pairing's accounts (AGENT-LINUX-RUNTIME §2).
const (
	nologinShell = "/usr/sbin/nologin"
	noHome       = "/nonexistent"
)

// errProgramDiffers is a program of another build in the program's place.
var errProgramDiffers = errors.New("a program of another build is installed there already, and installing would replace it for the pairings that use it")

func (r RealLinux) tool(paths []string) (string, error) {
	for _, p := range paths {
		st, ok, err := r.Stat(p, true)
		if err != nil {
			return "", err
		}
		if ok && st.Regular && st.Exec {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s is not on this computer", path.Base(paths[0]))
}

// CheckTools finds the tools that make and remove accounts, and the shell the
// accounts are given.
func (r RealLinux) CheckTools() error {
	for _, ps := range [][]string{useraddPaths, groupaddPaths, userdelPaths, groupdelPaths, gpasswdPaths} {
		if _, err := r.tool(ps); err != nil {
			return err
		}
	}
	st, ok, err := r.Stat(nologinShell, true)
	if err != nil {
		return err
	}
	if !ok || !st.Regular || !st.Exec {
		return fmt.Errorf("%s is not on this computer", nologinShell)
	}
	return nil
}

// do runs a tool that makes or removes an account; an exit code in ok is
// success.
func (r RealLinux) do(paths []string, ok []int, args ...string) error {
	prog, err := r.tool(paths)
	if err != nil {
		return err
	}
	_, code, err := r.Output(prog, args...)
	if err != nil {
		return err
	}
	for _, c := range ok {
		if code == c {
			return nil
		}
	}
	return fmt.Errorf("%s exited with status %d", path.Base(prog), code)
}

// passwdLine is the one line of /etc/passwd of name, as fields.
func (r RealLinux) passwdLine(name string) ([]string, error) {
	b, err := r.ReadFile(passwdFile)
	if err != nil {
		return nil, err
	}
	var found []string
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) == 7 && f[0] == name {
			if found != nil {
				return nil, fmt.Errorf("%s is on more than one line of %s", name, passwdFile)
			}
			found = f
		}
	}
	if found == nil {
		return nil, fmt.Errorf("%s is not in %s", name, passwdFile)
	}
	return found, nil
}

// groupLine is the one line of /etc/group of name, as fields.
func (r RealLinux) groupLine(name string) (f []string, exists bool, err error) {
	b, err := r.ReadFile(groupFile)
	if err != nil {
		return nil, false, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if g := strings.Split(l, ":"); len(g) == 4 && g[0] == name {
			if exists {
				return nil, true, fmt.Errorf("%s is on more than one line of %s", name, groupFile)
			}
			f, exists = g, true
		}
	}
	return f, exists, nil
}

func atou(s string) (uint32, error) {
	var v uint64
	if s == "" || len(s) > 10 {
		return 0, errors.New("not a number")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("not a number")
		}
		v = v*10 + uint64(c-'0')
	}
	if v > 0xffffffff {
		return 0, errors.New("not a number")
	}
	return uint32(v), nil
}

// AddGroup makes the system group and reads its gid.
func (r RealLinux) AddGroup(name string) (uint32, error) {
	if err := r.do(groupaddPaths, []int{0}, "--system", name); err != nil {
		return 0, err
	}
	g, _, err := r.groupLine(name)
	if err == nil && g != nil {
		var gid uint32
		if gid, err = atou(g[2]); err == nil {
			return gid, nil
		}
	}
	if err == nil {
		err = errors.New("the group is not in " + groupFile)
	}
	// It was made here, so it is taken away here.
	_ = r.RemoveGroup(name)
	return 0, err
}

// AddUser makes the system user with its own group and reads what was made:
// the shell and home must be the ones asked for, and the group the user's
// own.
func (r RealLinux) AddUser(name string) (uid, gid uint32, err error) {
	if err := r.do(useraddPaths, []int{0}, "--system", "--user-group", "--no-create-home",
		"--home-dir", noHome, "--shell", nologinShell, name); err != nil {
		return 0, 0, err
	}
	bad := func(err error) (uint32, uint32, error) {
		_ = r.RemoveUser(name)
		return 0, 0, err
	}
	f, err := r.passwdLine(name)
	if err != nil {
		return bad(err)
	}
	if uid, err = atou(f[2]); err != nil {
		return bad(err)
	}
	if gid, err = atou(f[3]); err != nil {
		return bad(err)
	}
	if f[5] != noHome || f[6] != nologinShell {
		return bad(errors.New("the account was made with another home or shell than asked for"))
	}
	g, ok, err := r.groupLine(name)
	if err != nil {
		return bad(err)
	}
	if !ok || g[2] != f[3] {
		return bad(errors.New("the account's own group was not made"))
	}
	return uid, gid, nil
}

// AddToGroup adds the user to the group with gpasswd.
func (r RealLinux) AddToGroup(user, group string) error {
	return r.do(gpasswdPaths, []int{0}, "-a", user, group)
}

// RemoveFromGroup takes the user out of the group; a user that is not in
// it is done.
func (r RealLinux) RemoveFromGroup(user, group string) error {
	err := r.do(gpasswdPaths, []int{0}, "-d", user, group)
	if err == nil {
		return nil
	}
	if g, ok, gerr := r.groupLine(group); gerr == nil && (!ok || !containsName(g[3], user)) {
		return nil
	}
	return err
}

func containsName(list, name string) bool {
	for _, m := range strings.Split(list, ",") {
		if m == name {
			return true
		}
	}
	return false
}

// RemoveUser removes the user (no home folder is touched: it has none), and
// its group of the same name if userdel left it. A user that is not there
// is done.
func (r RealLinux) RemoveUser(name string) error {
	if err := r.do(userdelPaths, []int{0, 6}, name); err != nil {
		return err
	}
	return r.RemoveGroup(name)
}

// RemoveGroup removes the group; one that is not there is done.
func (r RealLinux) RemoveGroup(name string) error {
	if _, ok, err := r.groupLine(name); err == nil && !ok {
		return nil
	}
	return r.do(groupdelPaths, []int{0, 6}, name)
}

// CheckApart is the channel's accounts check without the caller's groups.
func (RealLinux) CheckApart(n string, cfg channel.ServiceConfig, own uint32) error {
	return channel.CheckAccountsFiles(n, cfg, own)
}

// standOnParent is standOn for the folder above p; p must be a clean absolute
// path (path.Dir would clean it, and a path that is not clean names another
// folder than the one checked).
func standOnParent(p string) (string, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
		return "", fmt.Errorf("%q is not a clean absolute path", p)
	}
	return standOn(path.Dir(p))
}

// standOn checks the folder dir as a place to make things in: every level of
// the path as written is a folder of root's with no group or other write, or
// a link of root's; and the path with its links resolved, which is the one
// used, has no link and no access list on any folder (internal/run's
// separate-account rule). It returns that resolved path. A link in a system
// path (Fedora's image-based systems link /usr/local to /var/usrlocal) is
// followed by its resolved folders (AGENT-LINUX-RUNTIME §8, "Links in system
// paths").
func standOn(dir string) (string, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return "", fmt.Errorf("%q is not a clean absolute path", dir)
	}
	cur := "/"
	for _, c := range strings.Split(strings.TrimPrefix(dir, "/"), "/") {
		if c == "" {
			continue
		}
		cur = filepath.Join(cur, c)
		var st unix.Stat_t
		if err := unix.Lstat(cur, &st); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return "", fmt.Errorf("%s can't be looked at: %w", cur, os.ErrNotExist)
			}
			return "", fmt.Errorf("%s can't be looked at: %v", cur, err)
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			if st.Uid != 0 {
				return "", fmt.Errorf("%s is a link that is not root's", cur)
			}
		case unix.S_IFDIR:
			if st.Uid != 0 {
				return "", fmt.Errorf("%s is not owned by root", cur)
			}
			if st.Mode&0o022 != 0 {
				return "", fmt.Errorf("%s can be changed by other accounts", cur)
			}
		default:
			return "", fmt.Errorf("%s is not a folder", cur)
		}
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("%s can't be resolved: %v", dir, err)
	}
	if err := runpkg.AdminOnlyAncestors(real); err != nil {
		return "", err
	}
	return real, nil
}

// MakeFolder makes the folder, with the owner and mode set on its
// descriptor (it is made with mode 0700 and root's until then), or checks the
// one that is there.
func (RealLinux) MakeFolder(f FolderSpec) (bool, error) {
	parent, err := standOnParent(f.Path)
	if err != nil {
		return false, err
	}
	target := filepath.Join(parent, path.Base(f.Path))
	err = unix.Mkdir(target, 0o700)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return false, err
	}
	fd, oerr := unix.Open(target, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if oerr != nil {
		if err == nil {
			_ = unix.Rmdir(target)
		}
		return false, oerr
	}
	defer unix.Close(fd)
	if err == nil { // made here
		if err := unix.Fchown(fd, int(f.Owner), int(f.Group)); err != nil {
			_ = unix.Rmdir(target)
			return false, err
		}
		if err := unix.Fchmod(fd, f.Mode); err != nil {
			_ = unix.Rmdir(target)
			return false, err
		}
		return true, nil
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, err
	}
	mode := st.Mode & 0o7777
	switch {
	case st.Uid != f.Owner:
		return false, fmt.Errorf("%s is there already, and is owned by another account", f.Path)
	case f.Shared && (mode&f.Mode != f.Mode || mode&0o7022 != 0):
		return false, fmt.Errorf("%s is there already, and its mode is not one the connector can use (it needs %04o and no group or other write)", f.Path, f.Mode)
	case !f.Shared && (st.Gid != f.Group || mode != f.Mode):
		return false, fmt.Errorf("%s is there already, and its group or mode is not the one the connector needs (%04o)", f.Path, f.Mode)
	}
	return false, nil
}

// RemoveFolder removes an empty folder; one that is not there is done.
func (RealLinux) RemoveFolder(p string) error {
	parent, err := standOnParent(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := unix.Rmdir(filepath.Join(parent, path.Base(p))); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// RemoveFile removes a file; one that is not there is done.
func (RealLinux) RemoveFile(p string) error {
	parent, err := standOnParent(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := unix.Unlink(filepath.Join(parent, path.Base(p))); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// MakeFile makes a new file, root-owned and 0600 until its owner and mode are
// set on the descriptor, and only then writes it: a value in it is never
// readable by an account that should not read it.
func (RealLinux) MakeFile(p string, data []byte, owner, group, mode uint32) error {
	parent, err := standOnParent(p)
	if err != nil {
		return err
	}
	target := filepath.Join(parent, path.Base(p))
	fd, err := unix.Open(target, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), target)
	fail := func(err error) error {
		f.Close()
		_ = unix.Unlink(target)
		return err
	}
	if err := unix.Fchown(fd, int(owner), int(group)); err != nil {
		return fail(err)
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = unix.Unlink(target)
		return err
	}
	return nil
}

// MakeLock makes the pairing's lock file, or checks the one that is there,
// as channel.TakeLock judges it: a regular file of root's with one link and
// no link at its name. A file of another kind, owner or link count is an
// error; its mode, if wrong, is set to 0600 on the descriptor.
func (RealLinux) MakeLock(dir string) (bool, error) {
	real, err := standOn(dir)
	if err != nil {
		return false, err
	}
	target := filepath.Join(real, "lock")
	fd, err := unix.Open(target, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err == nil {
		defer unix.Close(fd)
		if err := unix.Fchown(fd, 0, 0); err != nil {
			_ = unix.Unlink(target)
			return false, err
		}
		if err := unix.Fchmod(fd, 0o600); err != nil {
			_ = unix.Unlink(target)
			return false, err
		}
		return true, nil
	}
	if !errors.Is(err, unix.EEXIST) {
		return false, err
	}
	// O_NONBLOCK: a FIFO does not hold the open (it is refused below).
	fd, err = unix.Open(target, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, fmt.Errorf("the lock file is there and can't be opened: %v", err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 {
		return false, errors.New("the lock file is there and is not a file of root's with one link")
	}
	if st.Mode&0o7777 != 0o600 {
		if err := unix.Fchmod(fd, 0o600); err != nil {
			return false, err
		}
	}
	return false, nil
}

// CopyProgram copies the running program to dst, root's, 0755, through a
// temporary file of the same folder that is linked into place (a link fails
// where dst is there, so nothing is replaced). A program of the same content
// that is there already is left as it is.
func (r RealLinux) CopyProgram(dst string) (bool, error) {
	parent, err := standOnParent(dst)
	if err != nil {
		return false, err
	}
	target := filepath.Join(parent, path.Base(dst))
	src := r.program
	if src == "" {
		exe, err := os.Executable()
		if err != nil {
			return false, err
		}
		if src, err = filepath.EvalSymlinks(exe); err != nil {
			return false, err
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return false, err
	}
	defer in.Close()
	if st, err := in.Stat(); err != nil || !st.Mode().IsRegular() {
		return false, errors.New("this program is not a regular file")
	}
	var st unix.Stat_t
	switch err := unix.Lstat(target, &st); {
	case err == nil:
		return false, sameProgram(target, &st, in)
	case !errors.Is(err, unix.ENOENT):
		return false, err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return false, err
	}
	tmp := target + ".new-" + hex.EncodeToString(rnd[:])
	fd, err := unix.Open(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return false, err
	}
	f := os.NewFile(uintptr(fd), tmp)
	fail := func(err error) (bool, error) {
		f.Close()
		_ = unix.Unlink(tmp)
		return false, err
	}
	if err := unix.Fchown(fd, 0, 0); err != nil {
		return fail(err)
	}
	if _, err := io.Copy(f, in); err != nil {
		return fail(err)
	}
	if err := unix.Fchmod(fd, 0o755); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = unix.Unlink(tmp)
		return false, err
	}
	err = os.Link(tmp, target)
	_ = unix.Unlink(tmp)
	if err != nil {
		return false, err
	}
	return true, nil
}

// sameProgram is nil when the file at target, described by st, is a program
// of root's, 0755, with one link and the content of in (read from its
// start); any other is an error.
func sameProgram(target string, st *unix.Stat_t, in *os.File) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0o7777 != 0o755 {
		return fmt.Errorf("%s is there already, and is not a program of root's with mode 0755 and one link", target)
	}
	ex, err := os.OpenFile(target, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer ex.Close()
	h1, h2 := sha256.New(), sha256.New()
	if _, err := io.Copy(h1, ex); err != nil {
		return err
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.Copy(h2, in); err != nil {
		return err
	}
	if hex.EncodeToString(h1.Sum(nil)) != hex.EncodeToString(h2.Sum(nil)) {
		return errProgramDiffers
	}
	return nil
}
