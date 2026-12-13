package files

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// maxSuffix is the highest numbered suffix WriteNew tries (chosen; not in
// the spec).
const maxSuffix = 99

// ErrLinkInPath: the output folder, or a folder above it, is a link.
var ErrLinkInPath = errors.New("the output folder's path holds a link")

// ErrNotFinalPath: the output folder was named by a path other than its
// final path, with no link found in it (another case, an 8.3 short name,
// a \\?\ prefix, a SUBST or mapped drive, a folder-mounted volume). It is
// refused like a link, and kept apart so the caller can say plainly to
// choose the folder again.
var ErrNotFinalPath = errors.New("the output folder is not named by its final path")

// errExist: the name is taken (WriteNew tries the next).
var errExist = errors.New("the name is taken")

// Test hooks, nil outside tests: beforeOpen runs after the check by path
// and before the folder is opened, afterOpen once its handle is checked,
// and failWrite, when it answers an error, fails a write after its bytes.
var (
	beforeOpen, afterOpen func()
	failWrite             func() error
)

// WriteNew writes data into folder (a clean absolute path) as a new file
// named name, the stub's side of the copy-back (VAULT-MESSAGING §10.11;
// AGENT-PLAN §4.9: the stub resolves the destination from a handle). It
// returns the name written.
//
// The folder is opened once, never through a link: on Windows by handle
// with FILE_FLAG_OPEN_REPARSE_POINT, then checked on that handle (a
// folder, not a name-surrogate reparse point: a symbolic link, a junction
// or a mount point, while a cloud-file placeholder folder is not a link)
// and by its final path, which must be the folder asked for, so a folder
// above it swapped for a link is refused; on Linux and macOS element by
// element from the root with O_NOFOLLOW. Each candidate name is created
// relative to that handle, exclusively (never over an existing file, and
// never through a link at that name), with a numbered suffix when the name
// is taken ("report (1).txt", up to maxSuffix, each still a flat name). A
// file it created and could not fill is removed: on Windows by its own
// handle; elsewhere by name, only while that name is still the file
// created. Folders above it are first checked by path too, for a plain
// refusal.
//
// The stub runs as the member, who can write the folder anyway; the
// checks keep a link made by the agent from turning the copy-back to
// another place, and keep a member's file from being overwritten.
func WriteNew(folder, name string, data []byte) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	if !filepath.IsAbs(folder) || filepath.Clean(folder) != folder {
		return "", fmt.Errorf("%q is not a clean absolute path", folder)
	}
	if err := noLinkIn(folder); err != nil {
		return "", err
	}
	if beforeOpen != nil {
		beforeOpen()
	}
	d, err := openFolder(folder)
	if err != nil {
		return "", err
	}
	defer d.close()
	if afterOpen != nil {
		afterOpen()
	}
	for i := 0; i <= maxSuffix; i++ {
		n := suffixed(name, i)
		if i > 0 && ValidName(n) != nil {
			return "", fmt.Errorf("no free name for %q", name)
		}
		err := d.create(n, data)
		if errors.Is(err, errExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("writing %q: %w", n, err)
		}
		return n, nil
	}
	return "", fmt.Errorf("no free name for %q: %d numbered names taken", name, maxSuffix)
}

// writeFailed is failWrite's answer, nil outside tests.
func writeFailed() error {
	if failWrite == nil {
		return nil
	}
	return failWrite()
}

// suffixed is name with " (i)" before its extension (i > 0); a name with
// no extension, or only a leading dot, takes it at the end.
func suffixed(name string, i int) string {
	if i == 0 {
		return name
	}
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	if base == "" {
		base, ext = name, ""
	}
	return fmt.Sprintf("%s (%d)%s", base, i, ext)
}

// noLinkIn refuses a folder that is not a folder, or whose path holds a
// link at any element, checked by path.
func noLinkIn(folder string) error {
	for p := folder; ; {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		link, err := isLink(p, fi)
		if err != nil {
			return err
		}
		if link {
			return fmt.Errorf("%w: %q", ErrLinkInPath, p)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%q is not a folder: %w", p, fs.ErrInvalid)
		}
		up := filepath.Dir(p)
		if up == p {
			return nil
		}
		p = up
	}
}
