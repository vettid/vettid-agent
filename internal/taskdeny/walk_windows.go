//go:build windows

package taskdeny

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// item is one file or folder a walk visits, open as itself: never a
// link's target.
type item struct {
	path     string
	dir, top bool
	// link: a reparse point, visited as itself and never entered.
	link bool
	h    windows.Handle
}

// The rights each walk's open asks for: to read the list; with write, to
// change it. A folder is listed through a handle reopened from its own
// with the list right (listUnder), so no file is opened to read its data.
const (
	readRights  = windows.READ_CONTROL | windows.SYNCHRONIZE | windows.FILE_READ_ATTRIBUTES
	writeRights = readRights | windows.WRITE_DAC
)

// walkHeld visits root, then every file and folder under it, each opened
// relative to its parent's open handle (never by its path again), not
// following a link: a link is visited as itself and not entered, so a
// folder swapped for a link meanwhile can't send the walk elsewhere. A
// folder stays open while its contents are visited. A root that is a link
// is refused. An error from fn or from an open stops the walk.
func walkHeld(root string, write bool, fn func(it item) error) error {
	rights := uint32(readRights)
	if write {
		rights = writeRights
	}
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return err
	}
	rh, err := windows.CreateFile(p, rights, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("opening the task folder %s: %w", root, err)
	}
	defer windows.CloseHandle(rh)
	dir, link, err := kind(rh)
	if err != nil {
		return fmt.Errorf("the task folder %s: %w", root, err)
	}
	if !dir || link {
		return fmt.Errorf("the task folder %s is not a folder, or is a link", root)
	}
	if err := fn(item{path: root, dir: true, top: true, h: rh}); err != nil {
		return err
	}
	return visitUnder(rh, root, rights, fn)
}

// visitUnder visits what is in the folder held open as h. It lists and
// opens through a handle reopened from h with the list right: an open of
// the empty name relative to h, the same folder, never its name looked up
// again.
func visitUnder(h windows.Handle, dirPath string, rights uint32, fn func(it item) error) error {
	dh, err := openChild(h, "", windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.SYNCHRONIZE)
	if err != nil {
		return fmt.Errorf("opening the task folder %s to list it: %w", dirPath, err)
	}
	defer windows.CloseHandle(dh)
	names, err := listNames(dh)
	if err != nil {
		return fmt.Errorf("listing the task folder %s: %w", dirPath, err)
	}
	for _, n := range names {
		p := filepath.Join(dirPath, n)
		ch, err := openChild(dh, n, rights)
		if err != nil {
			return fmt.Errorf("opening %s: %w", p, err)
		}
		dir, link, err := kind(ch)
		if err == nil {
			err = fn(item{path: p, dir: dir, link: link, h: ch})
		}
		if err == nil && dir && !link {
			err = visitUnder(ch, p, rights, fn)
		}
		windows.CloseHandle(ch)
		if err != nil {
			return err
		}
	}
	return nil
}

// openChild opens name relative to the folder handle dh, as itself
// (FILE_OPEN_REPARSE_POINT), with backup intent: an administrator whose
// thread holds the backup and restore privileges (withBackup) reaches
// what its list would refuse it.
func openChild(dh windows.Handle, name string, rights uint32) (windows.Handle, error) {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dh, ObjectName: n}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, rights, &oa, &iosb, nil, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_OPEN, windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return 0, err
	}
	return h, nil
}

// kind reads whether h is a folder, and whether it is a link.
func kind(h windows.Handle) (dir, link bool, err error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return false, false, err
	}
	return fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0, fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

// listNames reads the names in the folder h, but "." and "..".
func listNames(h windows.Handle) ([]string, error) {
	var names []string
	buf := make([]uint64, 8192) // 64 KiB, 8-byte aligned
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), 8*len(buf))
	for class := uint32(windows.FileFullDirectoryRestartInfo); ; class = windows.FileFullDirectoryInfo {
		err := windows.GetFileInformationByHandleEx(h, class, &b[0], uint32(len(b)))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		for off := 0; ; {
			// FILE_FULL_DIR_INFO: NextEntryOffset (0), FileNameLength
			// (60), FileName (68).
			next := *(*uint32)(unsafe.Pointer(&b[off]))
			n := *(*uint32)(unsafe.Pointer(&b[off+60]))
			name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&b[off+68])), n/2))
			if name != "." && name != ".." {
				names = append(names, name)
			}
			if next == 0 {
				break
			}
			off += int(next)
		}
	}
}

var procAdjustTokenPrivileges = windows.NewLazySystemDLL("advapi32.dll").NewProc("AdjustTokenPrivileges")

// withBackup runs fn on one thread impersonating this process, with the
// backup and restore privileges enabled on that thread's own token
// only, so the walk's opens reach task files whose lists name no
// administrator. The process token is not changed, and the thread
// reverts before withBackup returns. A process that can't enable them
// (not an elevated administrator) runs fn without: its opens then reach
// only what the lists grant it.
func withBackup(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		return fn()
	}
	defer windows.RevertToSelf()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, true, &tok); err == nil {
		for _, name := range []string{"SeBackupPrivilege", "SeRestorePrivilege"} {
			var luid windows.LUID
			p, _ := windows.UTF16PtrFromString(name)
			if windows.LookupPrivilegeValue(nil, p, &luid) != nil {
				continue
			}
			tp := windows.Tokenprivileges{PrivilegeCount: 1}
			tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
			procAdjustTokenPrivileges.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
		}
		tok.Close()
	}
	return fn()
}
