package polkitscan

import "errors"

// What a Source says when a read is not a plain success.
var (
	ErrAbsent     = errors.New("absent")                         // no such folder or file
	ErrSymlink    = errors.New("a link")                         // a link where a folder or file should be
	ErrNotRegular = errors.New("not a regular file")             // a file of another type
	ErrTooLarge   = errors.New("over the bound")                 // a file or a folder over its bound
	ErrUntrusted  = errors.New("not owned by root, or writable") // a file (or a link's target) not owned by root, or writable by group or other
)

func isErr(err, target error) bool { return errors.Is(err, target) }

// Source is where the rules come from: the folders of polkitd, in
// production through OSSource (source_linux.go), in tests from memory.
type Source interface {
	// OpenDir opens a folder: ErrAbsent if there is none, ErrSymlink if the
	// folder is itself a link.
	OpenDir(dir string) (Folder, error)
}

// Folder is one opened folder: the names are listed from it and the files
// read from it, so a folder replaced after the listing is not read in its
// place. The folder must also still be what its path names before each file
// is read and, for every folder, once after the last file is read (Check),
// else the answer is ErrSymlink (it became a link) or ErrAbsent (it is gone
// or is another folder), because polkitd, reading by path, would not see
// what was listed. A change after that last check is a change after the scan.
type Folder interface {
	// Names lists the names: ErrTooLarge if there are more than MaxDirEntries.
	Names() ([]string, error)
	// ReadFile reads name in full: ErrAbsent, ErrNotRegular, ErrTooLarge if
	// it is over max bytes, and ErrUntrusted if it is not owned by root or is
	// writable by group or other. A link is followed only if it names a plain
	// file of the same folder (no "/", not "." or ".."), that is no link
	// itself and meets the same test; any other link (absolute, leaving the
	// folder, to a link, dangling) is ErrSymlink. The bytes are the target's.
	ReadFile(name string, max int) ([]byte, error)
	// Check says the folder's path still names this folder: ErrSymlink if it
	// became a link, ErrAbsent if it is gone or is another folder.
	Check() error
	Close() error
}

// MaxDirEntries bounds the names of one folder.
const MaxDirEntries = 4096

// BaseFolders are the four base folders polkitd reads from (and that the
// digest of internal/checker covers), under root ("" in production): the one
// list both use, in the order polkit reads them. /etc/polkit-1 and
// /usr/share/polkit-1 are what polkit's source reads
// (polkitbackendjsauthority.cpp, rules_dirs), and /run and /usr/local/share
// are the other two AGENT-LINUX-RUNTIME §2 watches. Reading all four is a
// superset of what an upstream build loads, so sound.
func BaseFolders(root string) []string {
	var out []string
	for _, b := range []string{"/etc/polkit-1", "/run/polkit-1", "/usr/local/share/polkit-1", "/usr/share/polkit-1"} {
		out = append(out, root+b)
	}
	return out
}

// DefaultDirs are the rules.d folders of BaseFolders.
func DefaultDirs(root string) []string {
	var out []string
	for _, b := range BaseFolders(root) {
		out = append(out, b+"/rules.d")
	}
	return out
}
