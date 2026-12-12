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

// WriteNew writes data into folder (an absolute path) as a new file named
// name, the stub's side of the copy-back (VAULT-MESSAGING §10.11): never
// over an existing file and never through a link at that name (the file
// is created exclusively: a name taken, a link included, is not opened),
// with a numbered suffix if the name is taken ("report (1).txt", up to
// maxSuffix), and never through a link in the destination: the folder
// and each folder above it must not be a link (isLink: a symbolic link;
// on Windows any name-surrogate reparse point, so a junction or a mount
// point too, while a cloud-file placeholder folder is not a link). It
// returns the name written. A file it created and could not fill is
// removed.
//
// The stub runs as the member, who can write the folder anyway; the
// checks keep a link made by the agent from turning the copy-back to
// another place, and keep a member's file from being overwritten. The
// folder is checked by path and then opened by path: a link swapped in
// between by the member's own processes is not caught (the final name is,
// since it is created exclusively).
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
	for i := 0; i <= maxSuffix; i++ {
		n := suffixed(name, i)
		if i > 0 && ValidName(n) != nil {
			return "", fmt.Errorf("no free name for %q", name)
		}
		p := filepath.Join(folder, n)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, werr := f.Write(data)
		if werr == nil {
			werr = f.Sync()
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(p)
			return "", fmt.Errorf("writing %q: %w", n, werr)
		}
		return n, nil
	}
	return "", fmt.Errorf("no free name for %q: %d numbered names taken", name, maxSuffix)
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
// link at any element.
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
			return fmt.Errorf("%q is not a folder", p)
		}
		up := filepath.Dir(p)
		if up == p {
			return nil
		}
		p = up
	}
}
