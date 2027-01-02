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
	"slices"
	"strconv"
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

// errInstallBusy is another install holding the lock of installs.
var errInstallBusy = errors.New("another install is running on this computer")

// errLockHeld is a pairing's lock that another process holds.
var errLockHeld = errors.New("the lock is held by another process")

// installLockPath is the lock every install holds (chosen; not in the spec):
// a file of root's in /run, which is empty after a restart, so it is never a
// leftover that blocks.
const installLockPath = "/run/vettid-agent-install.lock"

// The calls that take away what a failed step made, and the ones that make
// a file's owner, mode and content, are variables so that tests can fail
// them; production never changes them.
var (
	unlinkFn = unix.Unlink
	rmdirFn  = unix.Rmdir
	fchownFn = unix.Fchown
	fchmodFn = unix.Fchmod
	syncFn   = func(f *os.File) error { return f.Sync() }
	writeFn  = func(f *os.File, b []byte) error { _, err := f.Write(b); return err }
	copyFn   = func(dst *os.File, src io.Reader) error { _, err := io.Copy(dst, src); return err }
	// syncDirFn makes a folder's entries durable.
	syncDirFn = syncDir
	// configRoot is the configuration's root folder, whose folders are
	// judged by the service's own rule.
	configRoot = channel.ConfigRoot
	// beforePlace runs just before a file made beside its name is put in
	// its place; tests make the name there.
	beforePlace func()
	// afterLocked runs in RemoveLock once the lock is taken; tests put
	// another file at its name.
	afterLocked func()
)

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
	_, code, err := r.runTool(prog, args...)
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

const (
	shadowFile = "/etc/shadow"
	subuidFile = "/etc/subuid"
	subgidFile = "/etc/subgid"
)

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

// namesThere says whether a user, and a group, of the name are in /etc/passwd
// and /etc/group now.
func (r RealLinux) namesThere(name string) (user, group bool, err error) {
	b, err := r.ReadFile(passwdFile)
	if err != nil {
		return false, false, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.SplitN(l, ":", 2); f[0] == name {
			user = true
		}
	}
	if _, group, err = r.groupLine(name); err != nil {
		// Two lines of a name: it is there.
		return user, true, nil
	}
	return user, group, nil
}

// afterFailedAdd reads the files again after a tool that makes an account or a
// group failed, and takes away what this call made, whatever the tool said:
// a tool that ended late, or timed out, or failed in a script after it wrote
// the files, leaves the account behind. A name that was there before the call
// is not touched, which is also the case of a name the tool found in use
// (exit status 9). The error is the tool's, with what could not be taken away.
func (r RealLinux) afterFailedAdd(name string, hadUser, hadGroup bool, cause error) error {
	user, group, err := r.namesThere(name)
	if err != nil {
		return &LeftError{Err: cause, Left: []string{name}}
	}
	var left []string
	if user && !hadUser {
		// userdel takes the group of the same name with it, if it is there.
		if r.RemoveUser(name) != nil {
			left = append(left, name)
		}
	} else if group && !hadGroup {
		if r.RemoveGroup(name) != nil {
			left = append(left, name)
		}
	}
	if len(left) == 0 {
		return cause
	}
	return &LeftError{Err: cause, Left: left}
}

// AddGroup makes the system group and reads its gid.
func (r RealLinux) AddGroup(name string) (uint32, error) {
	hadUser, hadGroup, err := r.namesThere(name)
	if err != nil {
		return 0, err
	}
	if err := r.do(groupaddPaths, []int{0}, "--system", name); err != nil {
		return 0, r.afterFailedAdd(name, hadUser, hadGroup, err)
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
	if r.RemoveGroup(name) != nil {
		return 0, &LeftError{Err: err, Left: []string{name}}
	}
	return 0, err
}

// listedIn says whether the subordinate id file has a line (name:start:count)
// whose first field is any of the names given: the account's name, or its
// number, which the tools accept in its place.
func (r RealLinux) listedIn(file string, names ...string) (bool, error) {
	b, err := r.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if slices.Contains(names, strings.SplitN(l, ":", 2)[0]) {
			return true, nil
		}
	}
	return false, nil
}

// checkAccount reads back what AGENT-LINUX-RUNTIME §2 promises of a made
// account: the shell and home, its own group, a locked password, no range
// of subordinate ids, and no group besides its own.
func (r RealLinux) checkAccount(name string) (uid, gid uint32, err error) {
	f, err := r.passwdLine(name)
	if err != nil {
		return 0, 0, err
	}
	if uid, err = atou(f[2]); err != nil {
		return 0, 0, err
	}
	if gid, err = atou(f[3]); err != nil {
		return 0, 0, err
	}
	if f[5] != noHome || f[6] != nologinShell {
		return 0, 0, errors.New("the account was made with another home or shell than asked for")
	}
	g, ok, err := r.groupLine(name)
	if err != nil {
		return 0, 0, err
	}
	if !ok || g[2] != f[3] {
		return 0, 0, errors.New("the account's own group was not made")
	}
	sh, err := r.ReadFile(shadowFile)
	if err != nil {
		return 0, 0, err
	}
	locked := false
	for _, l := range strings.Split(string(sh), "\n") {
		if p := strings.Split(l, ":"); len(p) > 1 && p[0] == name {
			locked = strings.HasPrefix(p[1], "!") || strings.HasPrefix(p[1], "*")
			break
		}
	}
	if !locked {
		return 0, 0, errors.New("the account's password was not left locked")
	}
	// A line of a deleted account's number is the new account's too.
	uidS, gidS := strconv.FormatUint(uint64(uid), 10), strconv.FormatUint(uint64(gid), 10)
	for _, c := range []struct {
		file  string
		names []string
	}{{subuidFile, []string{name, uidS}}, {subgidFile, []string{name, uidS, gidS}}} {
		has, err := r.listedIn(c.file, c.names...)
		if err != nil {
			return 0, 0, err
		}
		if has {
			return 0, 0, errors.New("the account was given a range of subordinate ids")
		}
	}
	gb, err := r.ReadFile(groupFile)
	if err != nil {
		return 0, 0, err
	}
	for _, l := range strings.Split(string(gb), "\n") {
		if p := strings.Split(l, ":"); len(p) == 4 && containsName(p[3], name) {
			return 0, 0, errors.New("the account is a member of a group besides its own")
		}
	}
	return uid, gid, nil
}

// AddUser makes the system user with its own group and reads what was made
// (checkAccount); an account that fails the read is taken away again.
func (r RealLinux) AddUser(name string) (uid, gid uint32, err error) {
	hadUser, hadGroup, err := r.namesThere(name)
	if err != nil {
		return 0, 0, err
	}
	if err := r.do(useraddPaths, []int{0}, "--system", "--user-group", "--no-create-home",
		"--home-dir", noHome, "--shell", nologinShell, name); err != nil {
		return 0, 0, r.afterFailedAdd(name, hadUser, hadGroup, err)
	}
	if uid, gid, err = r.checkAccount(name); err != nil {
		if r.RemoveUser(name) != nil {
			return 0, 0, &LeftError{Err: err, Left: []string{name}}
		}
		return 0, 0, err
	}
	return uid, gid, nil
}

// AddToGroup adds the user to the group with gpasswd and reads back that
// the group holds the user and no one else (the group is one this run made).
func (r RealLinux) AddToGroup(user, group string) error {
	err := r.do(gpasswdPaths, []int{0}, "-a", user, group)
	if err == nil {
		g, ok, gerr := r.groupLine(group)
		switch {
		case gerr != nil:
			err = gerr
		case !ok || g[3] != user:
			err = errors.New("the group does not hold the member alone")
		default:
			return nil
		}
	}
	// What a failed or late tool did is read again and taken out.
	if g, ok, gerr := r.groupLine(group); gerr != nil || (ok && containsName(g[3], user)) {
		if r.RemoveFromGroup(user, group) != nil {
			return &LeftError{Err: err, Left: []string{membershipName(user, group)}}
		}
	}
	return err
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
	if inConfig(p) {
		return standOnConfig(path.Dir(p))
	}
	return standOn(path.Dir(p))
}

// inConfig says whether p is the configuration root or below it, whose
// folders the service reads by its own stricter rule.
func inConfig(p string) bool {
	return p == configRoot || strings.HasPrefix(p, configRoot+"/")
}

// standOnConfig checks the folder dir of the configuration, or above it,
// by the rule the service reads it with (channel.CheckRootFolders): every
// level is a folder, not a link, of root's with no group or other write;
// and none has an access list. A link is refused, also a link of root's.
func standOnConfig(dir string) (string, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return "", fmt.Errorf("%q is not a clean absolute path", dir)
	}
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%s can't be looked at: %w", dir, os.ErrNotExist)
	}
	if err := channel.CheckRootFolders(dir); err != nil {
		return "", err
	}
	if err := runpkg.AdminOnlyAncestors(dir); err != nil {
		return "", err
	}
	return dir, nil
}

// standOn checks the folder dir as a place to make things in: every level of
// the path as written is a folder of root's with no group or other write, or
// a link of root's; and the path with its links resolved, which is the one
// used, has no link and no access list on any folder (internal/run's
// separate-account rule). It returns that resolved path. A link in a system
// path (Fedora's image-based systems link /usr/local to /var/usrlocal) is
// followed by its resolved folders (AGENT-LINUX-RUNTIME §8, "Links in system
// paths"). The configuration's folders are not judged here but by
// standOnConfig.
func standOn(dir string) (string, error) {
	if inConfig(dir) {
		return standOnConfig(dir)
	}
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

// noAccessList refuses an open folder that has an access list or a default
// one (AGENT-PLAN §4.9: an access list can give an account write access
// whatever the mode says).
func noAccessList(fd int, p string) error {
	for _, a := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		_, err := unix.Fgetxattr(fd, a, nil)
		switch {
		case err == nil:
			return fmt.Errorf("%s has an access list", p)
		case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP):
		default:
			return fmt.Errorf("%s can't be checked for an access list: %v", p, err)
		}
	}
	return nil
}

// leftover collects the names of what a failed step could not take away.
type leftover struct{ names []string }

func (l *leftover) unlink(p string) {
	if err := unlinkFn(p); err != nil && !errors.Is(err, unix.ENOENT) {
		l.names = append(l.names, p)
	}
}

func (l *leftover) rmdir(p string) {
	if err := rmdirFn(p); err != nil && !errors.Is(err, unix.ENOENT) {
		l.names = append(l.names, p)
	}
}

// err is cause, with what is left if anything is.
func (l *leftover) err(cause error) error {
	if len(l.names) == 0 {
		return cause
	}
	return &LeftError{Err: cause, Left: l.names}
}

// syncDir makes a folder's entries durable.
func syncDir(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}

// placeNew puts the file tmp at target, and fails, leaving target as it is,
// when target is there (renameat2 with RENAME_NOREPLACE: no second link to
// the file is ever made, so none is left).
func placeNew(tmp, target string) error {
	if beforePlace != nil {
		beforePlace()
	}
	return unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE)
}

func randomSuffix() (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(rnd[:]), nil
}

// MakeFolder makes the folder, with the owner and mode set on its
// descriptor (it is made with mode 0700 and root's until then), or checks the
// one that is there. Neither may have an access list.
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
	madeHere := err == nil
	var lf leftover
	undo := func(err error) (bool, error) {
		if madeHere {
			lf.rmdir(target)
		}
		return false, lf.err(err)
	}
	fd, oerr := unix.Open(target, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if oerr != nil {
		return undo(oerr)
	}
	defer unix.Close(fd)
	if err := noAccessList(fd, f.Path); err != nil {
		return undo(err)
	}
	if madeHere {
		if err := fchownFn(fd, int(f.Owner), int(f.Group)); err != nil {
			return undo(err)
		}
		if err := fchmodFn(fd, f.Mode); err != nil {
			return undo(err)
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
	if err := rmdirFn(filepath.Join(parent, path.Base(p))); err != nil && !errors.Is(err, unix.ENOENT) {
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
	if err := unlinkFn(filepath.Join(parent, path.Base(p))); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// MakeFile makes a new file. It is written under a name of its own beside
// its name, root-owned and 0600 until its owner and mode are set on the
// descriptor, so that a value in it is never readable by an account that
// should not read it; synced; and then put in place without replacing (if
// the name is there already, the file is refused and the other is left
// alone), and the folder synced.
func (RealLinux) MakeFile(p string, data []byte, owner, group, mode uint32) error {
	parent, err := standOnParent(p)
	if err != nil {
		return err
	}
	target := filepath.Join(parent, path.Base(p))
	sfx, err := randomSuffix()
	if err != nil {
		return err
	}
	tmp := target + ".new-" + sfx
	fd, err := unix.Open(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	var lf leftover
	fail := func(err error) error {
		f.Close()
		lf.unlink(tmp)
		return lf.err(err)
	}
	if err := fchownFn(fd, int(owner), int(group)); err != nil {
		return fail(err)
	}
	if err := fchmodFn(fd, mode); err != nil {
		return fail(err)
	}
	if err := writeFn(f, data); err != nil {
		return fail(err)
	}
	if err := syncFn(f); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		lf.unlink(tmp)
		return lf.err(err)
	}
	if err := placeNew(tmp, target); err != nil {
		lf.unlink(tmp)
		return lf.err(err)
	}
	if err := syncDirFn(parent); err != nil {
		lf.unlink(target)
		return lf.err(err)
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
		var lf leftover
		if err := fchownFn(fd, 0, 0); err != nil {
			lf.unlink(target)
			return false, lf.err(err)
		}
		if err := fchmodFn(fd, 0o600); err != nil {
			lf.unlink(target)
			return false, lf.err(err)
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
		if err := fchmodFn(fd, 0o600); err != nil {
			return false, err
		}
	}
	return false, nil
}

// RemoveLock removes the pairing's lock file. It takes the lock first,
// without waiting, as every command that holds it takes it, and leaves the
// file if another process holds it. A file that is not there is done.
func (RealLinux) RemoveLock(dir string) error {
	real, err := standOn(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	target := filepath.Join(real, "lock")
	fd, err := unix.Open(target, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 {
		return errors.New("the lock file is not a file of root's with one link")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return &LeftError{Err: errLockHeld, Left: []string{target + " (held by another process)"}}
		}
		return err
	}
	if afterLocked != nil {
		afterLocked()
	}
	// The name must still be the file that is locked.
	var now unix.Stat_t
	if err := unix.Lstat(target, &now); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if now.Dev != st.Dev || now.Ino != st.Ino {
		return errors.New("the lock file was replaced while it was being taken away")
	}
	if err := unlinkFn(target); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// LockInstall takes the lock of installs (chosen; not in the spec): an flock
// on a file of root's, taken without waiting, held until the function that is
// returned runs or the process ends.
func (r RealLinux) LockInstall() (func() error, error) {
	p := r.installLock
	if p == "" {
		p = installLockPath
	}
	parent, err := standOnParent(p)
	if err != nil {
		return nil, err
	}
	target := filepath.Join(parent, path.Base(p))
	fd, err := unix.Open(target, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("the install lock can't be opened: %v", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 {
		unix.Close(fd)
		return nil, errors.New("the install lock is not a file of root's with one link")
	}
	if st.Mode&0o7777 != 0o600 {
		if err := fchmodFn(fd, 0o600); err != nil {
			unix.Close(fd)
			return nil, err
		}
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errInstallBusy
		}
		return nil, err
	}
	return func() error { return unix.Close(fd) }, nil
}

// openProgram opens the program to copy, once: this running program itself,
// through /proc/self/exe, which names the file that was started and not the
// path it was started by (a file renamed over that path while install waits
// for its answer is not the program that runs). Tests name another.
func (r RealLinux) openProgram() (*os.File, error) {
	p := r.program
	if p == "" {
		p = "/proc/self/exe"
	}
	return os.Open(p)
}

// CopyProgram copies the running program to dst, root's, 0755: one open of
// it serves the comparison with a program that is there already and the copy.
// The copy is written under a name of its own in the same folder, synced, and
// put in place with renameat2 and RENAME_NOREPLACE, so nothing is replaced
// and no file with two links is left; the folder is synced. A program of the
// same content that is there already is left as it is.
func (r RealLinux) CopyProgram(dst string) (bool, error) {
	parent, err := standOnParent(dst)
	if err != nil {
		return false, err
	}
	target := filepath.Join(parent, path.Base(dst))
	in, err := r.openProgram()
	if err != nil {
		return false, err
	}
	defer in.Close()
	if st, err := in.Stat(); err != nil || !st.Mode().IsRegular() {
		return false, errors.New("this program is not a regular file")
	}
	// O_NONBLOCK: a FIFO in the place does not hold the open. Everything is
	// judged on the descriptor that is opened and hashed.
	ex, err := unix.Open(target, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	switch {
	case err == nil:
		exf := os.NewFile(uintptr(ex), target)
		defer exf.Close()
		return false, sameProgram(target, exf, in)
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENXIO):
		return false, fmt.Errorf("%s is there already, and is not a program of root's with mode 0755 and one link", target)
	case !errors.Is(err, unix.ENOENT):
		return false, err
	}
	sfx, err := randomSuffix()
	if err != nil {
		return false, err
	}
	tmp := target + ".new-" + sfx
	fd, err := unix.Open(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return false, err
	}
	f := os.NewFile(uintptr(fd), tmp)
	var lf leftover
	fail := func(err error) (bool, error) {
		f.Close()
		lf.unlink(tmp)
		return false, lf.err(err)
	}
	if err := fchownFn(fd, 0, 0); err != nil {
		return fail(err)
	}
	if err := copyFn(f, in); err != nil {
		return fail(err)
	}
	if err := fchmodFn(fd, 0o755); err != nil {
		return fail(err)
	}
	if err := syncFn(f); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		lf.unlink(tmp)
		return false, lf.err(err)
	}
	if err := placeNew(tmp, target); err != nil {
		lf.unlink(tmp)
		return false, lf.err(err)
	}
	if err := syncDirFn(parent); err != nil {
		lf.unlink(target)
		return false, lf.err(err)
	}
	return true, nil
}

// sameProgram is nil when the file ex (open at target) is a program of
// root's, 0755, with one link and the content of in (read from its start); any
// other is an error. The kind, owner, mode and links are read from the
// descriptor that is hashed.
func sameProgram(target string, ex, in *os.File) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(ex.Fd()), &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0o7777 != 0o755 {
		return fmt.Errorf("%s is there already, and is not a program of root's with mode 0755 and one link", target)
	}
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
