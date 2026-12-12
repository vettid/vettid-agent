//go:build windows

package files

import (
	"io/fs"
	"unsafe"

	"golang.org/x/sys/windows"
)

// nameSurrogate is the reparse tag bit of a tag that names another
// object (IO_REPARSE_TAG_* with the surrogate bit: symbolic links,
// junctions and mount points; not cloud-file placeholders or
// deduplicated files).
const nameSurrogate = 0x20000000

// isLink says whether p is a link: a reparse point whose tag is a name
// surrogate, read on p itself, not followed.
func isLink(p string, fi fs.FileInfo) (bool, error) {
	if fi.Mode()&fs.ModeSymlink != 0 {
		return true, nil
	}
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false, err
	}
	h, err := windows.CreateFile(u, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)
	var info struct {
		FileAttributes uint32
		ReparseTag     uint32
	}
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return false, err
	}
	return info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && info.ReparseTag&nameSurrogate != 0, nil
}
