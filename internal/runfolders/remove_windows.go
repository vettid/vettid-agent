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

// ErrIncomplete: a Clear stopped after maxClear entries; what is left
// keeps the slot out of use.
var ErrIncomplete = fmt.Errorf("the cleanup stopped after %d entries", maxClear)

// maxClear bounds how many entries one Clear lists (chosen; not in the
// spec).
const maxClear = 1 << 16

// maxErrs bounds how many errors a removal keeps; the rest are counted.
const maxErrs = 8

// errList keeps the first maxErrs errors and counts the rest.
type errList struct {
	errs []error
	more int
}

func (l *errList) add(err error) {
	switch {
	case err == nil:
	case len(l.errs) < maxErrs:
		l.errs = append(l.errs, err)
	default:
		l.more++
	}
}

func (l *errList) err() error {
	if l.more > 0 {
		return errors.Join(append(l.errs, fmt.Errorf("and %d more", l.more))...)
	}
	return errors.Join(l.errs...)
}

// Clear removes everything in the slot's folder: key/ first, then the
// other run folders and anything else there. It is the removal at every
// end of a run, after the run's job has ended, and the start pass at the
// service's start, before the slot is used. It never follows a link: it
// opens every entry with FILE_OPEN_REPARSE_POINT, removes a reparse
// point as itself and never descends through one, and deletes with
// POSIX semantics, the read-only attribute ignored. Each removal is
// confirmed by a no-follow open that must find nothing, and the slot's
// folder by listing it empty. Every folder is tried; what is left is
// returned as Left errors, joined, and the slot stays out of use. It
// lists at most maxClear entries; past that it stops with ErrIncomplete.
func (s *Slot) Clear() error {
	var errs errList
	budget := maxClear
	if err := s.clearKey(&budget); err != nil {
		errs.add(Left{Folder: Key, Err: err})
	}
	names, err := listNames(s.root, &budget)
	if err != nil {
		errs.add(Left{Folder: ".", Err: incomplete(err)})
		return errs.err()
	}
	for _, name := range names {
		if strings.EqualFold(name, Key) {
			continue // tried above; what is left is named there
		}
		if err := removeEntry(s.root, name, 1, &budget); err != nil {
			errs.add(Left{Folder: name, Err: incomplete(err)})
		}
	}
	left := 1
	if names, err := listNames(s.root, &left); err != nil && !errors.Is(err, errTooMany) {
		errs.add(Left{Folder: ".", Err: err})
	} else if (len(names) > 0 || err != nil) && len(errs.errs) == 0 {
		errs.add(Left{Folder: ".", Err: errors.New("entries are still there")})
	}
	return errs.err()
}

// incomplete marks a removal that ran out of its budget with
// ErrIncomplete.
func incomplete(err error) error {
	if errors.Is(err, errTooMany) {
		return errors.Join(ErrIncomplete, err)
	}
	return err
}

// keySetBase sets key/'s list back to BaseList; a variable so a test can
// make it fail.
var keySetBase = setList

// clearKey removes key/. It first reads what is there through an open
// asking only for its attributes: a link is removed as itself and the
// slot stays out of use (ErrKeyWasLink). A folder gets its list set back
// to BaseList (the logon SID's entry, if still there, removed) through
// an open of its own; whatever fails before the delete is kept, and the
// delete goes on, through removeEntry's own open.
func (s *Slot) clearKey(budget *int) error {
	var errs errList
	link := false
	h, err := ntCreate(s.root, Key, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
	switch {
	case errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND):
		return nil
	case err != nil:
		errs.add(fmt.Errorf("opening it to read what it is: %w", err))
	default:
		attrs, err := attributes(h)
		windows.CloseHandle(h)
		switch {
		case err != nil:
			errs.add(err)
		case attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
			link = true
		case attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
			errs.add(s.keyBase())
		}
	}
	errs.add(removeEntry(s.root, Key, 1, budget))
	if link {
		return errors.Join(ErrKeyWasLink, errs.err())
	}
	return errs.err()
}

// keyBase sets key/'s list back to BaseList through a no-follow open
// with READ_CONTROL and WRITE_DAC.
func (s *Slot) keyBase() error {
	h, err := ntCreate(s.root, Key, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return fmt.Errorf("opening it to remove the logon SID's entry: %w", err)
	}
	defer windows.CloseHandle(h)
	if err := isFolder(h); err != nil {
		return err
	}
	if err := keySetBase(h, BaseList(s.service)); err != nil {
		return fmt.Errorf("removing the logon SID's entry: %w", err)
	}
	return nil
}

// removeEntry removes name in the folder parent, never following a
// link: a reparse point is deleted as itself; a folder is emptied first,
// to maxDepth. The removal is confirmed by a no-follow open.
func removeEntry(parent windows.Handle, name string, depth int, budget *int) error {
	h, err := ntCreate(parent, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
	if err != nil {
		return fmt.Errorf("opening an entry to delete it: %w", err)
	}
	err = deleteOpen(h, depth, budget)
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
func deleteOpen(h windows.Handle, depth int, budget *int) error {
	attrs, err := attributes(h)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		if depth > maxDepth {
			return errors.New("a folder is nested too deep to remove")
		}
		if err := emptyFolder(h, depth, budget); err != nil {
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
func emptyFolder(h windows.Handle, depth int, budget *int) error {
	l, err := ntCreate(h, "", windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return fmt.Errorf("%w: %w", errCannotList, err)
	}
	defer windows.CloseHandle(l)
	names, err := listNames(l, budget)
	if err != nil {
		return err
	}
	var errs errList
	for _, name := range names {
		err := removeEntry(l, name, depth+1, budget)
		if errors.Is(err, errTooMany) {
			return err // out of budget: stop here
		}
		errs.add(err)
	}
	if err := errs.err(); err != nil {
		return err
	}
	one := 1
	left, err := listNames(l, &one)
	if err != nil || len(left) > 0 {
		return errors.Join(errors.New("a folder is not empty after its entries were deleted"), err)
	}
	return nil
}

// fileDispositionInfoEx is FILE_DISPOSITION_INFO_EX.
type fileDispositionInfoEx struct{ Flags uint32 }

// deleteHandle deletes the object open as h (with DELETE) with POSIX
// semantics, the read-only attribute ignored: the name goes when h
// closes, even while another handle that shares deleting is open.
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
