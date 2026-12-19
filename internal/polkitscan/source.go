package polkitscan

import "errors"

// What a Source says when a read is not a plain success.
var (
	ErrAbsent     = errors.New("absent")                         // no such folder or file
	ErrSymlink    = errors.New("a link")                         // a link where a folder or file should be
	ErrNotRegular = errors.New("not a regular file")             // a file of another type
	ErrTooLarge   = errors.New("over the bound")                 // a file or a folder over its bound
	ErrUntrusted  = errors.New("not owned by root, or writable") // a link's target not owned by root, or writable by group or other
)

func isErr(err, target error) bool { return errors.Is(err, target) }

// Source is where the rules come from: the folders of polkitd, in
// production through OSSource (source_linux.go), in tests from memory.
type Source interface {
	// ReadDir lists the names in a folder: ErrAbsent if there is none,
	// ErrSymlink if the folder is itself a link, ErrTooLarge if it holds
	// more than MaxDirEntries names.
	ReadDir(dir string) ([]string, error)
	// ReadFile reads dir/name in full: ErrAbsent, ErrNotRegular, ErrTooLarge if
	// it is over max bytes, and for a link: it is followed only if it names a
	// plain file of the same folder (no "/", not "." or ".."), that is no link
	// itself, is a regular file owned by root and not writable by group or
	// other; any other link (absolute, leaving the folder, to a link, dangling)
	// is ErrSymlink, and an untrusted target ErrUntrusted. The bytes are the
	// target's.
	ReadFile(dir, name string, max int) ([]byte, error)
}

// MaxDirEntries bounds the names of one folder.
const MaxDirEntries = 4096

// DefaultDirs are the folders polkitd reads rules from, under root ("" in
// production): /etc/polkit-1 and /usr/share/polkit-1 are what polkit's
// source reads (polkitbackendjsauthority.cpp, rules_dirs), and /run and
// /usr/local/share are the other two AGENT-LINUX-RUNTIME §2 watches. Reading
// all four is a superset of what an upstream build loads, so sound.
func DefaultDirs(root string) []string {
	var out []string
	for _, b := range []string{"/etc/polkit-1", "/run/polkit-1", "/usr/local/share/polkit-1", "/usr/share/polkit-1"} {
		out = append(out, root+b+"/rules.d")
	}
	return out
}
