package runfolders

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/launcher"
)

// Store is a folder of the service's own state holding small files (the
// run slots' durable records), opened and checked as a slot's folder is
// (OpenSlot): owned by the service with BaseList, so only the service,
// SYSTEM and Administrators reach it, and held open, so it cannot be
// renamed or removed. Its files are opened relative to it, never
// following a link.
type Store struct {
	path string
	root windows.Handle
}

// maxStoreFile bounds a file Read reads.
const maxStoreFile = 4096

// OpenStore opens the store's folder at path, a clean absolute path on a
// drive, making it if it is missing, owned by service with BaseList.
func OpenStore(path, service string) (*Store, error) {
	if !launcher.ValidSID(service) {
		return nil, fmt.Errorf("the service SID %q is not a SID", service)
	}
	h, err := openOwned(path, service, "the store's folder")
	if err != nil {
		return nil, err
	}
	return &Store{path: path, root: h}, nil
}

// OpenPrivateStore is OpenStore with PrivateList: owned by service, and
// only the service and SYSTEM reach it, not Administrators (the runner
// passwords' folder). A folder there with any other owner or list is
// refused.
func OpenPrivateStore(path, service string) (*Store, error) {
	if !launcher.ValidSID(service) {
		return nil, fmt.Errorf("the service SID %q is not a SID", service)
	}
	h, err := openOwnedList(path, service, PrivateList(service), "the store's folder")
	if err != nil {
		return nil, err
	}
	return &Store{path: path, root: h}, nil
}

// Close releases the store's folder.
func (s *Store) Close() error {
	if s.root == 0 {
		return nil
	}
	err := windows.CloseHandle(s.root)
	s.root = 0
	return err
}

// Read reads the file name, at most maxStoreFile bytes. A missing file
// is an error matching os.ErrNotExist; anything else that stops the read
// (the folder unreachable, a link, a hard link, a folder) is another
// error.
func (s *Store) Read(name string) ([]byte, error) {
	if !validFileName(name) {
		return nil, fmt.Errorf("the name %q", name)
	}
	h, err := ntCreate(s.root, name, windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, nil)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
		return nil, fmt.Errorf("%s: %w", name, os.ErrNotExist)
	}
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", name, err)
	}
	defer windows.CloseHandle(h)
	if _, err := plainEntry(h); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	b := make([]byte, maxStoreFile+1)
	n := 0
	for n < len(b) {
		var got uint32
		if err := windows.ReadFile(h, b[n:], &got, nil); err != nil {
			return nil, fmt.Errorf("reading %s: %w", name, err)
		}
		if got == 0 {
			break
		}
		n += int(got)
	}
	if n > maxStoreFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, maxStoreFile)
	}
	return b[:n], nil
}

// Write replaces the file name durably: any old temporary file is
// removed, a new one (name.new) is made, written and flushed, renamed
// over name relative to the folder, and flushed again. The new file
// takes the folder's list (BaseList).
func (s *Store) Write(name string, data []byte) error {
	if !validFileName(name) || len(data) > maxStoreFile {
		return fmt.Errorf("the name %q or its size", name)
	}
	tmp := name + ".new"
	if err := s.Remove(tmp); err != nil {
		return err
	}
	h, err := ntCreate(s.root, tmp, windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|windows.DELETE|windows.SYNCHRONIZE,
		0, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_WRITE_THROUGH, nil)
	if err != nil {
		return fmt.Errorf("making %s: %w", tmp, err)
	}
	defer windows.CloseHandle(h)
	err = func() error {
		var put uint32
		if err := windows.WriteFile(h, data, &put, nil); err != nil || int(put) != len(data) {
			return fmt.Errorf("writing %s: %d of %d bytes, %v", tmp, put, len(data), err)
		}
		if err := flushFile(h); err != nil {
			return fmt.Errorf("flushing %s: %w", tmp, err)
		}
		return renameIn(h, s.root, name)
	}()
	if err != nil {
		// Not renamed: the new file is deleted when the handle closes,
		// and the old one, if any, is as it was.
		deleteHandle(h)
		return fmt.Errorf("writing %s: %w", name, err)
	}
	// Renamed: the rename is the file's metadata, flushed with it. A
	// failed flush leaves the new file in place (never deleted here): it
	// is ErrNotDurable, not a failed write.
	if err := flushFile(h); err != nil {
		return fmt.Errorf("%w: flushing %s: %w", ErrNotDurable, name, err)
	}
	return nil
}

// Flush flushes the file name again: for one Write left ErrNotDurable,
// nil once it is known to be durable.
func (s *Store) Flush(name string) error {
	if !validFileName(name) {
		return fmt.Errorf("the name %q", name)
	}
	h, err := ntCreate(s.root, name, windows.FILE_WRITE_DATA|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, nil)
	if err != nil {
		return fmt.Errorf("opening %s to flush it: %w", name, err)
	}
	defer windows.CloseHandle(h)
	if err := flushFile(h); err != nil {
		return fmt.Errorf("flushing %s: %w", name, err)
	}
	return nil
}

// flushFile flushes a file (a test makes it fail).
var flushFile = windows.FlushFileBuffers

// ErrNotDurable: Write put the new file in place, but whether it would
// outlast a power loss is not known (its last flush failed). Readers see
// it now.
var ErrNotDurable = errors.New("written, but whether it is durable is not known")

// Remove removes the file name, as itself, never following a link, and
// confirms it gone. A file already gone is removed.
func (s *Store) Remove(name string) error {
	if !validFileName(name) {
		return fmt.Errorf("the name %q", name)
	}
	h, err := ntCreate(s.root, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, nil)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("opening %s to remove it: %w", name, err)
	}
	err = deleteHandle(h)
	windows.CloseHandle(h)
	if err != nil {
		return fmt.Errorf("removing %s: %w", name, err)
	}
	if err := confirmGone(s.root, name); err != nil {
		return fmt.Errorf("removing %s: %w", name, err)
	}
	return nil
}

// Within says whether the store's folder is, or is inside, the slot's
// folder or the other way round, by the final paths of both open
// folders.
func (s *Store) Within(sl *Slot) (bool, error) {
	a, err := finalPath(s.root)
	if err != nil {
		return false, err
	}
	b, err := finalPath(sl.root)
	if err != nil {
		return false, err
	}
	a, b = strings.ToUpper(a), strings.ToUpper(b)
	return a == b || strings.HasPrefix(a, b+`\`) || strings.HasPrefix(b, a+`\`), nil
}

func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", fmt.Errorf("reading a folder's final path: %w", err)
	}
	if int(n) >= len(buf) {
		return "", errors.New("a folder's final path is too long")
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// fileRenameInformationEx is FileRenameInformationEx, the class of
// NtSetInformationFile.
const fileRenameInformationEx = 65

// fileRenameInfo is FILE_RENAME_INFORMATION with the Flags of
// FileRenameInformationEx.
type fileRenameInfo struct {
	Flags          uint32
	RootDirectory  windows.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

// renameIn renames the open file h to name in the folder root, replacing
// a file there (as itself: a link is replaced, never followed), with
// POSIX semantics.
func renameIn(h, root windows.Handle, name string) error {
	n, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}
	n = n[:len(n)-1]
	// The size the system expects: the structure, then the name.
	size := int(unsafe.Sizeof(fileRenameInfo{})) + 2*len(n)
	buf := make([]uint64, (size+7)/8)
	ri := (*fileRenameInfo)(unsafe.Pointer(&buf[0]))
	ri.Flags = windows.FILE_RENAME_REPLACE_IF_EXISTS | windows.FILE_RENAME_POSIX_SEMANTICS
	ri.RootDirectory = root
	ri.FileNameLength = uint32(2 * len(n))
	copy(unsafe.Slice(&ri.FileName[0], len(n)), n)
	var iosb windows.IO_STATUS_BLOCK
	return windows.NtSetInformationFile(h, &iosb, (*byte)(unsafe.Pointer(ri)), uint32(size), fileRenameInformationEx)
}
