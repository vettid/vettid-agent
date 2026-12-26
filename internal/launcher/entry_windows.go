//go:build windows

package launcher

// The hold of an entry (AGENT-SEPARATE-ACCOUNT 0.1.7 §3 (c); owner
// decision a, GC #24192). A folder can be turned into a junction in place
// only while it is empty. So when the working folder is listable, the
// launcher holds one entry in it, without delete sharing, and gives the
// hold to the program like the folder's: while the program runs the entry
// cannot be deleted, renamed or moved, so the folder cannot become empty,
// and no junction or symbolic link can be set on it (measured:
// vettid/vettid-agent#89). An empty or unlistable folder is left as is,
// and the checks around the resume apply. A folder whose entries are all
// reparse points holds a link itself (0.1.8, measured in 0.1.23): a
// symbolic link, junction or mount point on NTFS, opened as the link and
// never followed; a folder with no such link to hold is refused as "the
// working folder not openable" (or "in use"), never run unheld.
//
// A failure to open or read the listing of a listable folder refuses the
// run (step "cwd_list", "the start"), and so does an AccessCheck that
// fails rather than answers (step "cwd_rights", "an access list"); an
// entry that cannot be opened, is a reparse point or whose
// rights the program's token is not granted is passed over for the next.
// When there are entries to try and none can be held, the run is refused
// (owner decisions a, GC #24215 and #24385): with one or more held open
// by another program, at step "cwd_entries_busy" ("the working folder in
// use", NoEntryBusy); with none so, at step "cwd_entries_denied" ("the
// working folder not openable", NoEntryDenied).

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// entryScanLimit bounds the candidates the launcher reads to choose one
// (AGENT-SEPARATE-ACCOUNT §3 (c)): the listing is read to its end or
// until it has this many entries that are not reparse points, whichever
// comes first. Reparse points do not count toward it.
const entryScanLimit = 4096

// entryLinkLimit bounds the links of a measured class the launcher reads
// to choose one, when the folder holds only reparse points (0.1.8: the
// first 4,096 read). A var only so a test can lower it.
var entryLinkLimit = 4096

// entryReadLimit bounds the whole read, reparse points included (chosen;
// not in the spec): a folder of many reparse points stops the listing
// here, before its end. A var only so a test can lower it.
var entryReadLimit = 65536

// EntryFolderRights and EntryFileRights are the rights of the held entry's
// handle, in the launcher and in the program: FILE_TRAVERSE for a
// subfolder and FILE_READ_DATA for a file (each a right the sharing check
// counts, so the open holds the entry), with FILE_READ_ATTRIBUTES and
// SYNCHRONIZE.
const (
	EntryFolderRights = windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	EntryFileRights   = windows.FILE_READ_DATA | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
)

// LinkHoldRights are the rights of the launcher's own open of a held link
// (0.1.8): FILE_EXECUTE (FILE_TRAVERSE), a right the sharing check counts
// for files and folders alike, with READ_CONTROL for the AccessCheck.
// EntryLinkRights are the rights of the program's copy: metadata only,
// so it can neither read nor map the link's data. The sharing reservation
// belongs to the launcher's file object, which the copy keeps, so the
// hold is the same (measured, 0.1.23).
const (
	LinkHoldRights  = windows.FILE_EXECUTE | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE | windows.READ_CONTROL
	EntryLinkRights = windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
)

// The reparse tags of the measured link classes (0.1.23): a symbolic
// link (file or folder), and a junction or mount point, which share one
// tag. No other tag is ever held.
const (
	tagSymlink    = 0xA000000C // IO_REPARSE_TAG_SYMLINK
	tagMountPoint = 0xA0000003 // IO_REPARSE_TAG_MOUNT_POINT
)

// measuredLink says whether a reparse tag is of a measured link class.
func measuredLink(tag uint32) bool { return tag == tagSymlink || tag == tagMountPoint }

// The reasons no entry is held, as the report says them.
const (
	NoEntryNotListable = "none held: the folder is not listable"
	NoEntryEmpty       = "none held: the folder is empty"
	NoEntryBusy        = "none held: one or more entries are held open by another program"
	NoEntryDenied      = "none held: the program may open no entry"
)

// The kinds of a held entry, as the report says them.
const (
	EntryFolder = "folder"
	EntryFile   = "file"
	EntryLink   = "link"
)

// heldEntry is the entry the launcher holds: its handle (with the hold's
// rights only), its id and the rights to give the program.
type heldEntry struct {
	h      windows.Handle
	id     string
	rights uint32
	link   bool
}

// kind is the entry's kind: a link, or by the rights it was held with.
func (e *heldEntry) kind() string {
	switch {
	case e.link:
		return EntryLink
	case e.rights == EntryFolderRights:
		return EntryFolder
	}
	return EntryFile
}

// rebuiltFolders are subfolder names that build tools and package
// managers commonly delete and make again; holding one would make such a
// tool fail for the whole run, so they are tried after every other
// subfolder (chosen; not in the spec). The names are compared ignoring
// case.
var rebuiltFolders = map[string]bool{
	"build": true, "dist": true, "out": true, "target": true, "bin": true, "obj": true,
	"node_modules": true, ".cache": true, ".dart_tool": true, ".gradle": true, ".next": true,
	"__pycache__": true, ".pytest_cache": true, ".tox": true, ".venv": true, "venv": true,
	"coverage": true, "tmp": true, "temp": true,
}

// entryOrder is the order the candidates are tried in (chosen; not in the
// spec): `.git`, then the other subfolders, then the rebuilt ones, then
// the files, each in listing order. A file is last because editors and
// tools often replace a file by renaming another over it, which a held
// file refuses.
func entryOrder(dirs, files []string) (order []string, isDir []bool) {
	var first, middle, last []string
	for _, d := range dirs {
		switch l := strings.ToLower(d); {
		case l == ".git":
			first = append(first, d)
		case rebuiltFolders[l]:
			last = append(last, d)
		default:
			middle = append(middle, d)
		}
	}
	for _, group := range [][]string{first, middle, last} {
		for _, d := range group {
			order, isDir = append(order, d), append(isDir, true)
		}
	}
	for _, f := range files {
		order, isDir = append(order, f), append(isDir, false)
	}
	return order, isDir
}

// holdEntry lists the held folder through a relative open of its handle,
// up to entryScanLimit entries, and holds the first candidate in
// entryOrder that can be held. Each is opened relative to the folder's
// handle, never following a link, sharing read and write and never
// delete; it must not be a reparse point, and the program's token must be
// granted the entry's rights (AccessCheck), else it is passed over. It
// returns the entry, or none and the reason, and whether the listing was
// read to its end. When the listing gives no entry that is not a reparse
// point (read to its end, or stopped at entryReadLimit), and only then, a
// link is held instead (holdLink). With none held, the reason is
// NoEntryEmpty only for a listing read to its end with nothing in it;
// otherwise it is NoEntryBusy if one or more candidate was held open by
// another program, else NoEntryDenied (which also covers a candidate
// whose id could not be read or that became a reparse point since the
// listing, and links none of which may be held; fail closed). The
// launcher refuses either.
func holdEntry(folder windows.Handle, program windows.Token, listable bool) (e *heldEntry, none string, ended bool, err error) {
	if !listable {
		return nil, NoEntryNotListable, false, nil
	}
	l, err := listEntries(folder, entryScanLimit, entryLinkLimit, entryReadLimit)
	if err != nil {
		return nil, "", false, fmt.Errorf("%w: %w", errEntryList, err)
	}
	dirs, files, ended := l.dirs, l.files, l.ended
	if len(dirs)+len(files)+l.links == 0 && ended {
		return nil, NoEntryEmpty, true, nil
	}
	if len(dirs)+len(files) == 0 {
		e, none, err := holdLink(folder, program, l)
		return e, none, ended, err
	}
	order, isDir := entryOrder(dirs, files)
	busy := 0
	for i, name := range order {
		rights, opts := uint32(EntryFileRights), uint32(windows.FILE_NON_DIRECTORY_FILE)
		if isDir[i] {
			rights, opts = EntryFolderRights, windows.FILE_DIRECTORY_FILE
		}
		e, inUse, err := tryEntry(folder, program, name, rights, opts)
		if err != nil {
			return nil, "", ended, fmt.Errorf("%w: %q: %w", errEntryAccessCheck, name, err)
		}
		if e != nil {
			return e, "", ended, nil
		}
		if inUse {
			busy++
		}
	}
	if busy > 0 {
		return nil, NoEntryBusy, ended, nil
	}
	return nil, NoEntryDenied, ended, nil
}

// holdLink holds a link when the folder has no entry that is not a
// reparse point (0.1.8): only a link of a measured class, on NTFS (the
// file system's name read through the held folder's handle, exactly
// "NTFS"; a failed read counts as not NTFS), in entryOrder (`.git`, other
// folders, rebuilt folders, then files) among the first entryLinkLimit
// read. Busy or denied links are passed over as other entries are.
func holdLink(folder windows.Handle, program windows.Token, l listing) (*heldEntry, string, error) {
	if len(l.linkDirs)+len(l.linkFiles) == 0 || !onNTFS(folder) {
		return nil, NoEntryDenied, nil
	}
	order, _ := entryOrder(l.linkDirs, l.linkFiles)
	busy := 0
	for _, name := range order {
		e, inUse, err := tryLink(folder, program, name)
		if err != nil {
			return nil, "", fmt.Errorf("%w: %q: %w", errEntryAccessCheck, name, err)
		}
		if e != nil {
			return e, "", nil
		}
		if inUse {
			busy++
		}
	}
	if busy > 0 {
		return nil, NoEntryBusy, nil
	}
	return nil, NoEntryDenied, nil
}

// tryLink opens one link as itself, relative to the folder's handle,
// never following it, with LinkHoldRights, sharing read and write and
// never delete, and keeps it if it still reads, through the handle, as a
// link of a measured class, the program's token is granted the copy's
// rights on it (AccessCheck) and its id can be read. inUse and err are as
// tryEntry's.
func tryLink(folder windows.Handle, program windows.Token, name string) (e *heldEntry, inUse bool, err error) {
	h, err := relativeOpen(folder, name, LinkHoldRights, folderHoldShare, 0)
	if err != nil {
		return nil, entryInUse(err), nil
	}
	keep := false
	defer func() {
		if !keep {
			windows.CloseHandle(h)
		}
	}()
	if tag, err := attributeTag(h); err != nil || !isLink(tag.FileAttributes) || !measuredLink(tag.ReparseTag) {
		return nil, false, nil
	}
	granted, err := entryAccess(h, program)
	if err != nil {
		return nil, false, err
	}
	if granted&EntryLinkRights != EntryLinkRights {
		return nil, false, nil // denied: passed over
	}
	id, err := fileID(h)
	if err != nil {
		return nil, false, nil
	}
	keep = true
	return &heldEntry{h: h, id: id, rights: EntryLinkRights, link: true}, false, nil
}

// onNTFS says whether the volume of h is NTFS by its file system's name,
// exactly; a failed read says it is not.
func onNTFS(h windows.Handle) bool {
	name, err := volumeFS(h)
	return err == nil && name == "NTFS"
}

// volumeFS reads the file system's name of h's volume; a var only so a
// test can give another.
var volumeFS = fileSystemName

// fileSystemName is the name of the file system of h's volume.
func fileSystemName(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, nil, &buf[0], uint32(len(buf))); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}

// errEntryList is a failure to list a listable folder ("the start");
// errEntryAccessCheck is an AccessCheck on an entry that failed rather
// than answered ("an access list"). Either refuses the run.
var (
	errEntryList        = errors.New("listing the working folder")
	errEntryAccessCheck = errors.New("the access check of an entry")
)

// entryAccess is the AccessCheck of an entry with the program's token; a
// test fault makes it fail.
var entryAccess = func(h windows.Handle, program windows.Token) (uint32, error) {
	if hook("entry-access-fail") {
		return 0, errors.New("a test fault")
	}
	return programAccess(h, program)
}

// entryInUse says whether an open failed because another handle holds
// the entry: a sharing violation, or a delete pending on it (which an
// open sees as access denied).
func entryInUse(err error) bool {
	return errors.Is(err, windows.STATUS_SHARING_VIOLATION) || errors.Is(err, windows.STATUS_DELETE_PENDING)
}

// listing is what listEntries read: the entries that are not reparse
// points (dirs, files), the count of reparse points (links), the names
// of those of a measured link class (linkDirs, linkFiles: the listing's
// tag, checked again through the handle when one is held), and whether
// the listing was read to its end.
type listing struct {
	dirs, files         []string
	links               int
	linkDirs, linkFiles []string
	ended               bool
}

// listEntries reads the names in the folder, but not "." and "..", in
// listing order, until the listing ends, limit names that are not
// reparse points are read, or total names are read. Entries the listing
// marks as reparse points are counted in links, and those of a measured
// class (by the tag the listing gives) are kept, up to linkLimit, apart
// from the others. ended says the listing was read to its end.
func listEntries(folder windows.Handle, limit, linkLimit, total int) (l listing, err error) {
	if hook("cwd-list-fail") {
		return l, errors.New("a test fault")
	}
	list, err := relativeOpen(folder, "", windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE, folderHoldShare, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return l, fmt.Errorf("opening the folder to list it: %w", err)
	}
	defer windows.CloseHandle(list)
	seen := 0
	full := func() bool { return len(l.dirs)+len(l.files) >= limit || seen >= total }
	buf := make([]uint64, 8192) // 64 KiB, 8-byte aligned
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), 8*len(buf))
	for class := uint32(windows.FileFullDirectoryRestartInfo); !full(); class = windows.FileFullDirectoryInfo {
		err := windows.GetFileInformationByHandleEx(list, class, &b[0], uint32(len(b)))
		if class == windows.FileFullDirectoryRestartInfo && hook("list-not-found") {
			err = windows.ERROR_FILE_NOT_FOUND
		}
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			l.ended = true
			break
		}
		if class == windows.FileFullDirectoryRestartInfo && errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			// Nothing at all, not even "." and "..": only an empty volume
			// root lists so. Anywhere else the listing failed.
			root, rerr := isVolumeRoot(folder)
			if rerr != nil || !root {
				return listing{}, fmt.Errorf("listing the folder found no entry, not even \".\", and it is not a volume root (%v): %w", rerr, err)
			}
			l.ended = true
			break
		}
		if err != nil {
			return listing{}, fmt.Errorf("listing the folder: %w", err)
		}
		for off := 0; ; {
			// FILE_FULL_DIR_INFO: NextEntryOffset (0), FileAttributes (56),
			// FileNameLength (60), EaSize (64: a reparse point's tag),
			// FileName (68).
			next := *(*uint32)(unsafe.Pointer(&b[off]))
			attrs := *(*uint32)(unsafe.Pointer(&b[off+56]))
			n := *(*uint32)(unsafe.Pointer(&b[off+60]))
			tag := *(*uint32)(unsafe.Pointer(&b[off+64]))
			name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&b[off+68])), n/2))
			if name != "." && name != ".." {
				seen++
				switch {
				case attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
					l.links++
					switch {
					case !measuredLink(tag) || len(l.linkDirs)+len(l.linkFiles) >= linkLimit:
					case attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
						l.linkDirs = append(l.linkDirs, name)
					default:
						l.linkFiles = append(l.linkFiles, name)
					}
				case attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
					l.dirs = append(l.dirs, name)
				default:
					l.files = append(l.files, name)
				}
			}
			if next == 0 || full() {
				break
			}
			off += int(next)
		}
	}
	return l, nil
}

// isVolumeRoot says whether the folder h is a volume root: its final
// path is a drive's root, as `C:\`.
func isVolumeRoot(h windows.Handle) (bool, error) {
	p, err := finalPath(h)
	if err != nil {
		return false, err
	}
	return len(p) == 3 && p[1] == ':' && p[2] == '\\', nil
}

// tryEntry opens one candidate with the hold's rights and READ_CONTROL
// (for the AccessCheck), and keeps it if it is not a reparse point (read
// through the handle, so a change since the listing counts), the
// program's token is granted rights on it and its id can be read. inUse
// says the open failed because another handle holds the entry; err is an
// AccessCheck that failed rather than answered, which refuses the run.
func tryEntry(folder windows.Handle, program windows.Token, name string, rights, opts uint32) (e *heldEntry, inUse bool, err error) {
	h, err := relativeOpen(folder, name, rights|windows.READ_CONTROL, folderHoldShare, opts)
	if err != nil {
		return nil, entryInUse(err), nil
	}
	keep := false
	defer func() {
		if !keep {
			windows.CloseHandle(h)
		}
	}()
	if tag, err := attributeTag(h); err != nil || isLink(tag.FileAttributes) {
		return nil, false, nil
	}
	granted, err := entryAccess(h, program)
	if err != nil {
		return nil, false, err
	}
	if granted&rights != rights {
		return nil, false, nil // denied: passed over
	}
	id, err := fileID(h)
	if err != nil {
		return nil, false, nil
	}
	keep = true
	return &heldEntry{h: h, id: id, rights: rights}, false, nil
}

// relativeOpen opens name relative to the folder handle root (the folder
// itself when name is ""), never following a link, for backup intent.
func relativeOpen(root windows.Handle, name string, rights, share, opts uint32) (windows.Handle, error) {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: root, ObjectName: n}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&h, rights, &oa, &iosb, nil, 0, share, windows.FILE_OPEN,
		opts|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0); err != nil {
		return 0, fmt.Errorf("NtCreateFile: %w", err)
	}
	return h, nil
}
