//go:build linux

package run

// The separate-account rule on Linux (AGENT-PLAN §4.9, A5.6: "every
// program, pinned or not, must sit in an administrator-only folder",
// each folder up its path "owner root, no group or other write bit"). It
// is judged on the file's own owner and mode, never on the connector's
// account, which is not the member's: a folder the member can change
// would pass a check made as the connector.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// maxFolderEntries bounds the entries folderEntries checks in a program's
// folder (chosen; not in the spec, as on Windows): a folder with more is
// refused rather than partly read.
const maxFolderEntries = 4096

// aclAttrs are the extended attributes that hold a POSIX access list. An
// access list can give the member write access whatever the mode says
// (the mode's group bits are then the list's mask), so a path that has
// one is refused (chosen; not in the spec).
var aclAttrs = []string{"system.posix_acl_access", "system.posix_acl_default"}

// adminOnlyLevel judges one level of a resolved path: dir is not a link,
// is owned by root, has no group or other write bit, and holds no access
// list. parent is not used: on POSIX the same rule holds for the program,
// its folder and every folder above it. A level that can't be read is
// refused.
func adminOnlyLevel(dir string, _ bool) error {
	return adminOnlyAt1(dir)
}

func adminOnlyAt1(path string) error {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return fmt.Errorf("can't be checked: %w", err)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return errors.New("is a link")
	}
	if st.Uid != 0 {
		return errors.New("is not owned by root")
	}
	if st.Mode&0o022 != 0 {
		return errors.New("can be changed by a group or others")
	}
	for _, a := range aclAttrs {
		if _, err := unix.Lgetxattr(path, a, nil); err == nil {
			return errors.New("has an access list")
		} else if !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
			return fmt.Errorf("can't be checked: %w", err)
		}
	}
	return nil
}

// folderEntries checks every file and link directly in dir by the same
// rule (a program loads what sits beside it): a link must be owned by
// root and lead to a path that passes too. Plain subfolders are not
// checked. A folder of more than maxFolderEntries entries is refused.
func folderEntries(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("the program's folder %s can't be checked: %w", dir, err)
	}
	defer f.Close()
	names, err := f.Readdirnames(maxFolderEntries + 1)
	if err != nil {
		return fmt.Errorf("the program's folder %s can't be checked: %w", dir, err)
	}
	if len(names) > maxFolderEntries {
		return fmt.Errorf("the program's folder %s holds more than %d entries and can't be checked", dir, maxFolderEntries)
	}
	for _, name := range names {
		p := dir + "/" + name
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			return fmt.Errorf("%s can't be checked: %w", p, err)
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			continue
		case unix.S_IFLNK:
			if st.Uid != 0 {
				return fmt.Errorf("%s is a link not owned by root; it must be one only an administrator can change", p)
			}
			if err := chainAdminOnly(p); err != nil {
				return fmt.Errorf("%s leads somewhere that %w; it must be one only an administrator can change", p, err)
			}
			continue
		}
		if err := adminOnlyAt1(p); err != nil {
			return fmt.Errorf("%s %w; it must be one only an administrator can change", p, err)
		}
	}
	return nil
}

// installEntries is the strict check of an install folder's files: on
// POSIX the same as folderEntries.
func installEntries(dir string) error { return folderEntries(dir) }

// maxLinkHops bounds the links followed by chainAdminOnly.
const maxLinkHops = 40

// chainAdminOnly follows the path p (absolute) as the kernel does, one
// element at a time from "/", and applies the admin-only rule to everything
// that decides where it leads: every folder passed through, every link on
// the way (owned by root, in a folder that passes) and the final file. A
// link's target is walked as written: a ".." steps up from the folder the
// walk has reached, not from where the text says (the walk through a link
// to a folder elsewhere and then ".." comes out in that folder's parent).
// A safe leaf reached through a folder or a link others can change is
// refused.
func chainAdminOnly(p string) error {
	if !filepath.IsAbs(p) {
		return errors.New("is not an absolute path")
	}
	cur := "/"
	if err := adminOnlyAt1(cur); err != nil {
		return fmt.Errorf("has %s, which %w", cur, err)
	}
	queue := strings.Split(p[1:], "/")
	hops := 0
	// cur is a folder unless the walk has just reached a file: components
	// that remain after one ("file/.", "file/..", a trailing slash) are
	// ENOTDIR for the kernel, so the path is refused, not walked on.
	curDir := true
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		switch c {
		case "", ".", "..":
			if !curDir {
				return fmt.Errorf("can't be checked: %s is not a folder", cur)
			}
		}
		switch c {
		case "", ".":
			continue
		case "..":
			// cur is a folder with no link in it: its parent is the text's.
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, c)
		var st unix.Stat_t
		if err := unix.Lstat(next, &st); err != nil {
			return fmt.Errorf("can't be checked: %w", err)
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			hops++
			if hops > maxLinkHops {
				return errors.New("passes through too many links")
			}
			if st.Uid != 0 {
				return fmt.Errorf("passes through the link %s, which is not owned by root", next)
			}
			target, err := os.Readlink(next)
			if err != nil {
				return fmt.Errorf("can't be checked: %w", err)
			}
			if strings.HasPrefix(target, "/") {
				cur = "/"
			}
			queue = append(strings.Split(target, "/"), queue...)
			continue
		}
		if err := adminOnlyAt1(next); err != nil {
			return fmt.Errorf("passes through %s, which %w", next, err)
		}
		cur = next
		curDir = st.Mode&unix.S_IFMT == unix.S_IFDIR
	}
	return nil
}

// dirAttribute reports whether the entry at p is a folder; any link
// counts as one, so it is checked rather than passed by.
func dirAttribute(p string) (bool, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return false, err
	}
	return fi.IsDir() || fi.Mode()&os.ModeSymlink != 0, nil
}
