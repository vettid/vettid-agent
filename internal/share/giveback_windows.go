//go:build windows

package share

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Bounds of GiveBack's walk (chosen; not in the spec).
const (
	maxEntries = 1_000_000
	maxDepth   = 512
)

// GiveBackResult is what GiveBack did.
type GiveBackResult struct {
	// Owners: entries a runner owned, now the member's. Lists: entries
	// whose own (explicit) entries for a runner were taken out.
	Owners, Lists int
}

// GiveBack walks what is inside the folder and, for each entry a runner
// owns, makes the member its owner; for each entry with an explicit entry
// for a runner (a list a run set for itself, which inherits nothing from
// the folder), takes those entries out. A read-only share and a removal
// run it (AGENT-PLAN A5.5a and the build notes: a runner that owns a file
// from an earlier share with --write keeps the owner's implicit rights,
// and a list it protected keeps its entries). Each entry is opened
// relative to its folder's open handle, never following a link: a link
// is changed as itself and never entered. It runs with the backup and
// restore privileges enabled on its own thread (an administrator may have
// no entry in a list a run set). A runner's entries are taken out of a
// file with more than one name (a hard link) too: that only takes access
// away. But a runner-owned file with more than one name stops the walk
// (ErrLinkedOwned): making the member its owner would give the member a
// file whose other name may be outside the folder (a run's key file, say).
func (f *Folder) GiveBack(a Accounts) (GiveBackResult, error) {
	var res GiveBackResult
	err := withPrivileges(func() error {
		budget := maxEntries
		return giveBackUnder(f.h, "", a, 0, &budget, &res)
	})
	return res, err
}

// giveBackUnder visits what is in the folder held as h (rel its path
// inside the share).
func giveBackUnder(h windows.Handle, rel string, a Accounts, depth int, budget *int, res *GiveBackResult) error {
	if depth > maxDepth {
		return fmt.Errorf("%s: folders nested deeper than %d", show(rel), maxDepth)
	}
	l, err := ntOpen(h, "", windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return fmt.Errorf("%s: opening it to list it: %w", show(rel), err)
	}
	names, err := listNames(l, budget)
	windows.CloseHandle(l)
	if err != nil {
		return fmt.Errorf("%s: %w", show(rel), err)
	}
	for _, name := range names {
		path := name
		if rel != "" {
			path = rel + `\` + name
		}
		c, err := ntOpen(h, name, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, 0)
		if err != nil {
			return fmt.Errorf("%s: opening it: %w", path, err)
		}
		err = giveBackEntry(c, path, a, depth, budget, res)
		windows.CloseHandle(c)
		if err != nil {
			return err
		}
	}
	return nil
}

// giveBackEntry changes one entry, open as c, and enters it if it is a
// folder and not a link.
func giveBackEntry(c windows.Handle, path string, a Accounts, depth int, budget *int, res *GiveBackResult) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(c, &info); err != nil {
		return fmt.Errorf("%s: reading it: %w", path, err)
	}
	link := info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	dir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	sd, err := windows.GetSecurityInfo(c, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: reading its access: %w", path, err)
	}
	if owner, _, err := sd.Owner(); err == nil && owner != nil && a.runner(owner) {
		if !dir && info.NumberOfLinks > 1 {
			return &LinkedOwnedError{Path: path}
		}
		if err := windows.SetSecurityInfo(c, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, a.Member, nil, nil, nil); err != nil {
			return fmt.Errorf("%s: making the member its owner: %w", path, err)
		}
		res.Owners++
	}
	acl, _, err := sd.DACL()
	if err == nil && acl != nil {
		n := 0
		err := eachACE(acl, func(i int, ace *windows.ACCESS_ALLOWED_ACE, sid *windows.SID) (bool, error) {
			if ace.Header.AceFlags&windows.INHERITED_ACE != 0 || !a.runner(sid) {
				return false, nil
			}
			if r, _, e := procDeleteAce.Call(uintptr(unsafe.Pointer(acl)), uintptr(i)); r == 0 {
				return false, fmt.Errorf("deleting an entry: %w", e)
			}
			n++
			return true, nil
		})
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if n > 0 {
			if err := setList(c, sd, acl); err != nil {
				return fmt.Errorf("%s: writing its access list: %w", path, err)
			}
			res.Lists++
		}
	}
	if dir && !link {
		return giveBackUnder(c, path, a, depth+1, budget, res)
	}
	return nil
}

// LinkedOwnedError: a file inside that a runner owns has more than one
// name (a hard link). It is not given to the member; an administrator
// deletes the name inside the folder, and runs share again.
type LinkedOwnedError struct{ Path string }

func (e *LinkedOwnedError) Error() string {
	return fmt.Sprintf("%s is owned by a run account and has more than one name (a hard link), so it is not given to the member; delete it from the folder, then run share again", e.Path)
}

// show is a path inside the share for a message: "the folder" for its top.
func show(rel string) string {
	if rel == "" {
		return "the folder"
	}
	return rel
}

// ntOpen opens name relative to the folder handle root (the folder itself
// for ""), never following a link (FILE_OPEN_REPARSE_POINT), for backup
// (the caller has the privileges enabled), with synchronous I/O.
func ntOpen(root windows.Handle, name string, rights, opts uint32) (windows.Handle, error) {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: root, ObjectName: n}
	oa.Length = uint32(unsafe.Sizeof(oa))
	opts |= windows.FILE_OPEN_REPARSE_POINT | windows.FILE_OPEN_FOR_BACKUP_INTENT | windows.FILE_SYNCHRONOUS_IO_NONALERT
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&h, rights, &oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, opts, 0, 0); err != nil {
		return 0, err
	}
	return h, nil
}

// errTooMany: the walk found more entries than its budget.
var errTooMany = fmt.Errorf("more than %d entries inside", maxEntries)

// listNames reads the names in the folder h (opened with
// FILE_LIST_DIRECTORY), but "." and "..", one taken from budget for each.
func listNames(h windows.Handle, budget *int) ([]string, error) {
	var names []string
	buf := make([]uint64, 8192) // 64 KiB, 8-byte aligned
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), 8*len(buf))
	for class := uint32(windows.FileFullDirectoryRestartInfo); ; class = windows.FileFullDirectoryInfo {
		err := windows.GetFileInformationByHandleEx(h, class, &b[0], uint32(len(b)))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return names, nil
		}
		if err != nil {
			return nil, fmt.Errorf("listing it: %w", err)
		}
		for off := 0; ; {
			// FILE_FULL_DIR_INFO: NextEntryOffset (0), FileNameLength
			// (60), FileName (68).
			next := *(*uint32)(unsafe.Pointer(&b[off]))
			n := *(*uint32)(unsafe.Pointer(&b[off+60]))
			name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&b[off+68])), n/2))
			if name != "." && name != ".." {
				if *budget--; *budget < 0 {
					return nil, errTooMany
				}
				names = append(names, name)
			}
			if next == 0 {
				break
			}
			off += int(next)
		}
	}
}
