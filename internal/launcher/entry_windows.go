//go:build windows

package launcher

// The hold of an entry (AGENT-SEPARATE-ACCOUNT 0.1.7 §3 (c); owner
// decision a, GC #24192). A folder can be turned into a junction in place
// only while it is empty. So when the working folder is listable, the
// launcher holds one entry in it, without delete sharing, and gives the
// hold to the program like the folder's: while the program runs the entry
// cannot be deleted, renamed or moved, so the folder cannot become empty,
// and no junction or symbolic link can be set on it (measured:
// vettid/vettid-agent#89). An empty, unlistable or unholdable folder is
// left as is, and the checks around the resume apply.

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// entryScanLimit bounds the entries the launcher reads to choose one
// (chosen; not in the spec): it stops at the first subfolder, and gives up
// on holding one after this many entries.
const entryScanLimit = 4096

// EntryFolderRights and EntryFileRights are the rights of the held entry's
// handle, in the launcher and in the program: FILE_TRAVERSE for a
// subfolder and FILE_READ_DATA for a file (each a right the sharing check
// counts, so the open holds the entry), with FILE_READ_ATTRIBUTES and
// SYNCHRONIZE.
const (
	EntryFolderRights = windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	EntryFileRights   = windows.FILE_READ_DATA | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
)

// The reasons no entry is held, as the report says them.
const (
	NoEntryNotListable = "none held: the folder is not listable"
	NoEntryEmpty       = "none held: the folder is empty"
	NoEntryUnholdable  = "none held: no entry could be held"
)

// heldEntry is the entry the launcher holds: its handle (with the hold's
// rights only), its id and the rights to give the program.
type heldEntry struct {
	h      windows.Handle
	id     string
	rights uint32
}

// holdEntry lists the held folder through a relative open of its handle
// and holds its first subfolder, else its first file, in listing order.
// Each is opened relative to the folder's handle, never following a link,
// sharing read and write and never delete; the program's token must be
// granted the entry's rights (AccessCheck), else the entry is passed over.
// It returns the entry, or none and the reason.
func holdEntry(folder windows.Handle, program windows.Token, listable bool) (*heldEntry, string, error) {
	if !listable {
		return nil, NoEntryNotListable, nil
	}
	list, err := relativeOpen(folder, "", windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE, folderHoldShare, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return nil, "", fmt.Errorf("opening the folder to list it: %w", err)
	}
	defer windows.CloseHandle(list)
	var dirs, files []string
	seen := 0
	buf := make([]uint64, 8192) // 64 KiB, 8-byte aligned
	for class := uint32(windows.FileFullDirectoryRestartInfo); seen < entryScanLimit && len(dirs) == 0; class = windows.FileFullDirectoryInfo {
		err := windows.GetFileInformationByHandleEx(list, class, (*byte)(unsafe.Pointer(&buf[0])), uint32(8*len(buf)))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("listing the folder: %w", err)
		}
		b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), 8*len(buf))
		for off := 0; ; {
			// FILE_FULL_DIR_INFO: NextEntryOffset (0), FileAttributes (56),
			// FileNameLength (60), FileName (68).
			next := *(*uint32)(unsafe.Pointer(&b[off]))
			attrs := *(*uint32)(unsafe.Pointer(&b[off+56]))
			n := *(*uint32)(unsafe.Pointer(&b[off+60]))
			name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&b[off+68])), n/2))
			if name != "." && name != ".." {
				seen++
				if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
					dirs = append(dirs, name)
				} else {
					files = append(files, name)
				}
			}
			if next == 0 || seen >= entryScanLimit {
				break
			}
			off += int(next)
		}
	}
	if seen == 0 {
		return nil, NoEntryEmpty, nil
	}
	try := func(name string, rights, opts uint32) *heldEntry {
		h, err := relativeOpen(folder, name, rights|windows.READ_CONTROL, folderHoldShare, opts)
		if err != nil {
			return nil
		}
		granted, err := programAccess(h, program)
		if err != nil || granted&rights != rights {
			windows.CloseHandle(h)
			return nil
		}
		id, err := fileID(h)
		if err != nil {
			windows.CloseHandle(h)
			return nil
		}
		return &heldEntry{h: h, id: id, rights: rights}
	}
	for _, d := range dirs {
		if e := try(d, EntryFolderRights, windows.FILE_DIRECTORY_FILE); e != nil {
			return e, "", nil
		}
	}
	for _, f := range files {
		if e := try(f, EntryFileRights, windows.FILE_NON_DIRECTORY_FILE); e != nil {
			return e, "", nil
		}
	}
	return nil, NoEntryUnholdable, nil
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
