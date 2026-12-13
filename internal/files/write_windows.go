//go:build windows

package files

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileAddFile is FILE_ADD_FILE.
const fileAddFile = 0x2

// folder is the output folder, held open.
type folder struct{ h windows.Handle }

// openFolder opens path (checked by noLinkIn) without following a link at
// its last element, and checks the handle: a folder, not a link, and its
// final path the one asked for.
func openFolder(path string) (*folder, error) {
	u, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(u, windows.FILE_LIST_DIRECTORY|fileAddFile|windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	d := &folder{h: h}
	if err := d.check(path); err != nil {
		d.close()
		return nil, err
	}
	return d, nil
}

// check refuses a handle that is not a folder, is a link, or whose final
// path is not exactly path (a folder above it swapped for a link).
func (d *folder) check(path string) error {
	var info struct {
		FileAttributes uint32
		ReparseTag     uint32
	}
	if err := windows.GetFileInformationByHandleEx(d.h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && info.ReparseTag&nameSurrogate != 0 {
		return fmt.Errorf("%w: %q", ErrLinkInPath, path)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("%q is not a folder", path)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(d.h, &buf[0], uint32(len(buf)), 0) // VOLUME_NAME_DOS
	if err != nil {
		return err
	}
	if n >= uint32(len(buf)) {
		return errors.New("the folder's final path is too long")
	}
	final := windows.UTF16ToString(buf[:n])
	switch {
	case strings.HasPrefix(final, `\\?\UNC\`):
		final = `\\` + final[len(`\\?\UNC\`):]
	case strings.HasPrefix(final, `\\?\`):
		final = final[len(`\\?\`):]
	}
	// Compared exactly, byte for byte: a folder in a case-sensitive
	// directory may differ from another only by case. A path that is not
	// the folder's final path (an 8.3 short name, a SUBST or mapped
	// drive, a folder-mounted volume, another case) is refused; the stub
	// resolves the chosen folder to its final path when it is chosen.
	// The refusal is ErrLinkInPath when a link is now found in the path
	// (one swapped in after the check by path), ErrNotFinalPath otherwise;
	// either way nothing is written.
	if final != path {
		if err := noLinkIn(path); errors.Is(err, ErrLinkInPath) {
			return fmt.Errorf("%w: %q is reached as %q", ErrLinkInPath, path, final)
		}
		return fmt.Errorf("%w: %q is reached as %q", ErrNotFinalPath, path, final)
	}
	return nil
}

func (d *folder) close() { windows.CloseHandle(d.h) }

// create makes name relative to the folder's handle, new (errExist if
// the name is taken, a link included), never through a link, and writes
// data; a file it could not fill is deleted by its own handle.
func (d *folder) create(name string, data []byte) error {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: d.h, ObjectName: n}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|windows.DELETE|windows.SYNCHRONIZE,
		&oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL, 0, windows.FILE_CREATE,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
		return errExist
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	werr := writeAll(h, data)
	if werr == nil {
		werr = writeFailed()
	}
	if werr != nil {
		del := struct{ DeleteFile bool }{true}
		if err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&del)), uint32(unsafe.Sizeof(del))); err != nil {
			return errors.Join(werr, fmt.Errorf("removing the part written: %w", err))
		}
		return werr
	}
	return nil
}

func writeAll(h windows.Handle, b []byte) error {
	for len(b) > 0 {
		var n uint32
		if err := windows.WriteFile(h, b, &n, nil); err != nil {
			return err
		}
		if n == 0 {
			return errors.New("a write of no bytes")
		}
		b = b[n:]
	}
	return windows.FlushFileBuffers(h)
}
