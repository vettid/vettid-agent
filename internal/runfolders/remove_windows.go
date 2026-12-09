package runfolders

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Left is what a Clear could not remove, or found as a link where it
// must not be: the slot stays out of use, and status names the folder.
// It names only the run folder (work, key, …), never what is inside it.
type Left struct {
	Folder string
	Err    error
}

func (l Left) Error() string { return fmt.Sprintf("%s: %v", l.Folder, l.Err) }
func (l Left) Unwrap() error { return l.Err }

// ErrKeyWasLink: key/ had become a link. It was removed as one, never
// followed; the slot still stays out of use.
var ErrKeyWasLink = errors.New("key had become a link (a reparse point); it was removed as one")

// Clear removes everything in the slot's folder: key/ first, then the
// other run folders and anything else there. It is the removal at every
// end of a run, after the run's job has ended, and the start pass at the
// service's start, before the slot is used. It never follows a link: it
// opens every entry with FILE_OPEN_REPARSE_POINT, removes a reparse
// point as itself and never descends through one, and deletes with
// POSIX semantics, the read-only attribute ignored. Each removal is
// confirmed by a no-follow open that must find nothing, and the slot's
// folder by listing it empty. Every folder is tried; what is left is
// returned as Left errors, joined, and the slot stays out of use.
func (s *Slot) Clear() error {
	var errs []error
	if err := s.clearKey(); err != nil {
		errs = append(errs, Left{Folder: Key, Err: err})
	}
	names, err := listNames(s.root)
	if err != nil {
		return errors.Join(append(errs, Left{Folder: ".", Err: err})...)
	}
	for _, name := range names {
		if strings.EqualFold(name, Key) {
			continue // tried above; what is left is named there
		}
		if err := removeEntry(s.root, name, 1); err != nil {
			errs = append(errs, Left{Folder: name, Err: err})
		}
	}
	if left, err := listNames(s.root); err != nil {
		errs = append(errs, Left{Folder: ".", Err: err})
	} else if len(left) > 0 && len(errs) == 0 {
		errs = append(errs, Left{Folder: ".", Err: fmt.Errorf("%d entries are still there", len(left))})
	}
	return errors.Join(errs...)
}

// clearKey removes key/: if it is a link, as itself, and the slot stays
// out of use; if it is a folder, it first sets its list back to BaseList
// (the logon SID's entry, if still there, removed; a failure is kept and
// the delete goes on), then deletes everything in it and key/ itself.
func (s *Slot) clearKey() error {
	h, err := ntCreate(s.root, Key, windows.DELETE|windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("opening it: %w", err)
	}
	attrs, err := attributes(h)
	if err != nil {
		windows.CloseHandle(h)
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		err := deleteHandle(h)
		windows.CloseHandle(h)
		if err == nil {
			err = confirmGone(s.root, Key)
		}
		return errors.Join(ErrKeyWasLink, err)
	}
	var errs []error
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		if err := setList(h, BaseList(s.service)); err != nil {
			errs = append(errs, fmt.Errorf("removing the logon SID's entry: %w", err))
		}
	}
	windows.CloseHandle(h)
	if err := removeEntry(s.root, Key, 1); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// removeEntry removes name in the folder parent, never following a
// link: a reparse point is deleted as itself; a folder is emptied first,
// to maxDepth. The removal is confirmed by a no-follow open.
func removeEntry(parent windows.Handle, name string, depth int) error {
	h, err := ntCreate(parent, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
	if err != nil {
		return fmt.Errorf("opening an entry to delete it: %w", err)
	}
	err = deleteOpen(h, depth)
	// With POSIX semantics the name goes when this handle closes, so the
	// check comes after the close.
	windows.CloseHandle(h)
	if err != nil {
		return err
	}
	return confirmGone(parent, name)
}

// deleteOpen empties the entry open as h if it is a folder (not a
// reparse point) and marks it deleted.
func deleteOpen(h windows.Handle, depth int) error {
	attrs, err := attributes(h)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		if depth > maxDepth {
			return errors.New("a folder is nested too deep to remove")
		}
		if err := emptyFolder(h, depth); err != nil {
			// A folder whose own list does not let the service list it
			// can still be deleted through its parent's delete right if
			// it is empty; if it is not, the delete fails and the
			// listing's error is the one kept.
			if errors.Is(err, errCannotList) && deleteHandle(h) == nil {
				return nil
			}
			return err
		}
	}
	return deleteHandle(h)
}

// errCannotList: a folder could not be opened to list it.
var errCannotList = errors.New("a folder could not be opened to list it")

// emptyFolder removes everything in the folder h, listing it through a
// second no-follow handle, then lists it again: it must be empty.
func emptyFolder(h windows.Handle, depth int) error {
	l, err := ntCreate(h, "", windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return fmt.Errorf("%w: %w", errCannotList, err)
	}
	defer windows.CloseHandle(l)
	names, err := listNames(l)
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		if err := removeEntry(l, name, depth+1); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	left, err := listNames(l)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		return fmt.Errorf("a folder still holds %d entries", len(left))
	}
	return nil
}

// fileDispositionInfoEx is FILE_DISPOSITION_INFO_EX.
type fileDispositionInfoEx struct{ Flags uint32 }

// deleteHandle deletes the object open as h (with DELETE) with POSIX
// semantics, the read-only attribute ignored: the name goes at once,
// even while another handle that shares deleting is open.
func deleteHandle(h windows.Handle) error {
	d := fileDispositionInfoEx{Flags: windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS |
		windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE}
	if err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&d)), uint32(unsafe.Sizeof(d))); err != nil {
		return fmt.Errorf("deleting: %w", err)
	}
	return nil
}

// confirmGone checks with a no-follow open that nothing is at name in
// parent any more.
func confirmGone(parent windows.Handle, name string) error {
	h, err := ntCreate(parent, name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
	if err == nil {
		windows.CloseHandle(h)
		return errors.New("still there after its delete")
	}
	if !errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
		return fmt.Errorf("the check after the delete: %w", err)
	}
	return nil
}
