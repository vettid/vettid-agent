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

// ErrKeyWasLink: key/ had become a link. It is removed as one, never
// followed (once what was found is kept, Slot.KeyFound); the slot still
// stays out of use.
var ErrKeyWasLink = errors.New("key had become a link (a reparse point); it is removed as one, never followed")

// ErrKeyChanged: key/ was not the same object when it was deleted as
// when it was first read (it was replaced in between). What is there is
// removed as itself, never followed (once what was found is kept,
// Slot.KeyFound); the slot still stays out of use.
var ErrKeyChanged = errors.New("key was replaced while it was removed; what is there is removed as itself")

// ErrIncomplete: a Clear listed its budget of entries and stopped; what
// it read was deleted, the rest is left, and the slot stays out of use
// until a later Clear goes on.
var ErrIncomplete = errors.New("the cleanup stopped at its budget of entries")

// maxClear bounds how many entries one Clear lists (chosen; not in the
// spec).
const maxClear = 1 << 16

// maxErrs bounds how many errors a removal keeps; the rest are counted.
const maxErrs = 8

// maxTop bounds how many entries of the slot's folder itself a Clear
// lists (the run folders; chosen).
const maxTop = 64

// listChunk is how many entries a removal lists at a time before it
// removes them (chosen).
const listChunk = 64

// errList keeps the first maxErrs errors and counts the rest; whether
// any of them was a stop at the budget is kept apart, so ErrIncomplete
// is never lost to the cap.
type errList struct {
	errs       []error
	more       int
	incomplete bool
}

func (l *errList) add(err error) {
	if errors.Is(err, errTooMany) || errors.Is(err, ErrIncomplete) {
		l.incomplete = true
	}
	switch {
	case err == nil:
	case len(l.errs) < maxErrs:
		l.errs = append(l.errs, err)
	default:
		l.more++
	}
}

func (l *errList) err() error {
	errs := l.errs
	if l.more > 0 {
		errs = append(errs, fmt.Errorf("and %d more", l.more))
	}
	if l.incomplete {
		errs = append([]error{ErrIncomplete}, errs...)
	}
	return errors.Join(errs...)
}

// Clear removes everything in the slot's folder: key/ first, then the
// other run folders and anything else there. A plain file in secret/
// (the secret's file) is overwritten before it is deleted (AGENT-PLAN
// §4.9, "overwritten and deleted"; overwriteOpen). key/'s key file is
// only deleted: the launcher writes it as the runner with a list that
// gives the service no write (KeyFileList, AGENT-SEPARATE-ACCOUNT §2),
// and the service deletes it through key/'s delete-child right. It is
// the removal at every
// end of a run, after the run's job has ended, and the start pass at the
// service's start, before the slot is used. It never follows a link: it
// opens every entry with FILE_OPEN_REPARSE_POINT, removes a reparse
// point as itself and never descends through one, and deletes with
// POSIX semantics, the read-only attribute ignored. Each removal is
// confirmed by a no-follow open that must find nothing, and the slot's
// folder by listing it empty. Every folder is tried; what is left is
// returned as Left errors, joined, and the slot stays out of use. It
// lists at most maxClear entries: it deletes what it read, then stops
// with ErrIncomplete, so each Clear makes progress.
func (s *Slot) Clear() error { return s.clear(maxClear) }

func (s *Slot) clear(budget int) error {
	var errs errList
	if err := s.clearKey(&budget); err != nil {
		errs.add(Left{Folder: Key, Err: err})
	}
	// The slot's folder holds only what the service made there (the run
	// folders); its listing is bounded apart and not charged.
	top := maxTop
	names, err := listNames(s.root, &top)
	if err != nil {
		errs.add(Left{Folder: ".", Err: err})
		if !errors.Is(err, errTooMany) {
			return errs.err()
		}
	}
	for _, name := range names {
		if strings.EqualFold(name, Key) {
			continue // tried above; what is left is named there
		}
		if err := removeEntry(s.root, name, 1, &budget, strings.EqualFold(name, Secret)); err != nil {
			errs.add(Left{Folder: name, Err: err})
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

// ClearKey removes key/ alone, as Clear does first. At a run's end whose
// job could not be confirmed empty, the key file is deleted at once while
// the other run folders wait for the end to be confirmed (the slot stays
// out of use). What is left is returned as Left{key}.
func (s *Slot) ClearKey() error {
	budget := maxClear
	if err := s.clearKey(&budget); err != nil {
		return Left{Folder: Key, Err: err}
	}
	return nil
}

// keySetBase sets key/'s list back to BaseList; a variable so a test can
// make it fail.
var keySetBase = setList

// clearKey removes key/. It first reads what is there, and its
// identity, through an open asking only for its attributes. A folder
// gets its list set back to BaseList (the logon SID's entry, if still
// there, removed) through an open of its own, and is emptied through a
// listing open of its own; then key/ itself is deleted through a DELETE
// open. Whatever fails is kept and the next step goes on. A link, seen
// by either open, is removed as itself and keeps the slot out of use
// (ErrKeyWasLink), and so does an object whose identity changed between
// the two opens (ErrKeyChanged).
func (s *Slot) clearKey(budget *int) error {
	var errs errList
	var first fileIdentity
	link, known, changed := false, false, false
	h, err := ntCreate(s.root, Key, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
	switch {
	case errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND):
		return nil
	case err != nil:
		errs.add(fmt.Errorf("opening it to read what it is: %w", err))
	default:
		attrs, err := attributes(h)
		if err == nil {
			first, err = identityOf(h)
		}
		windows.CloseHandle(h)
		switch {
		case err != nil:
			errs.add(err)
		case attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
			link, known = true, true
		case attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
			known = true
			errs.add(s.keyBase())
			if keyBeforeList != nil {
				keyBeforeList() // tests only
			}
			same, err := s.emptyKey(budget, first)
			if !same {
				changed = true
			}
			errs.add(err)
		default:
			known = true
		}
	}
	if keyBeforeDelete != nil {
		keyBeforeDelete() // tests only
	}
	h, err = ntCreate(s.root, Key, windows.DELETE|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
	switch {
	case errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND):
	case err != nil:
		errs.add(fmt.Errorf("opening it to delete it: %w", err))
	default:
		attrs, err := attributes(h)
		var id fileIdentity
		if err == nil {
			id, err = identityOf(h)
		}
		if err == nil {
			if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				link = true
			}
			if known && id != first {
				changed = true
			}
			// What was found is kept (KeyFound) before what shows it
			// goes; if it cannot be kept, key/ stays.
			if (link || changed) && s.KeyFound != nil {
				if kerr := s.KeyFound(keyMarks(link, changed)); kerr != nil {
					err = fmt.Errorf("it is kept until what was found is kept: %w", kerr)
				}
			}
		}
		if err == nil {
			// A replacement is removed with what it holds, never
			// following a link: it is in the slot's folder, which is the
			// service's, and the slot stays out of use (ErrKeyChanged).
			err = deleteOpen(h, 1, budget, false)
		}
		// With POSIX semantics the name goes when this handle closes.
		windows.CloseHandle(h)
		if err == nil {
			err = confirmGone(s.root, Key)
		}
		errs.add(err)
	}
	return errors.Join(keyMarks(link, changed), errs.err())
}

// keyMarks is ErrKeyWasLink and ErrKeyChanged as found, joined.
func keyMarks(link, changed bool) error {
	var marks []error
	if link {
		marks = append(marks, ErrKeyWasLink)
	}
	if changed {
		marks = append(marks, ErrKeyChanged)
	}
	return errors.Join(marks...)
}

// keyBeforeList runs before emptyKey's listing open, and keyBeforeDelete
// before the DELETE open; tests only.
var keyBeforeList, keyBeforeDelete func()

// emptyKey deletes everything in key/ through a listing open of its own,
// apart from the open that deletes key/ itself, so the key file goes even
// when key/ cannot be opened for DELETE. It checks the folder it opened
// is the one first read (same reports so); one that is not is not
// emptied, and the DELETE open removes it as itself.
func (s *Slot) emptyKey(budget *int, first fileIdentity) (same bool, err error) {
	l, err := ntCreate(s.root, Key, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return true, fmt.Errorf("opening it to empty it: %w", err)
	}
	defer windows.CloseHandle(l)
	if err := isFolder(l); err != nil {
		return true, err
	}
	if id, err := identityOf(l); err != nil {
		return true, err
	} else if id != first {
		return false, nil
	}
	// Delete only: the service cannot write the runner's key file (see
	// Clear).
	return true, emptyListed(l, 1, budget, false)
}

// fileIdentity is FILE_ID_INFO: the volume serial number and the 128-bit
// file id, unique on ReFS as well as NTFS.
type fileIdentity struct {
	Volume uint64
	ID     [16]byte
}

// identityOf reads the identity of the object open as h.
func identityOf(h windows.Handle) (fileIdentity, error) {
	var id fileIdentity
	if err := windows.GetFileInformationByHandleEx(h, windows.FileIdInfo, (*byte)(unsafe.Pointer(&id)), uint32(unsafe.Sizeof(id))); err != nil {
		return fileIdentity{}, fmt.Errorf("reading its identity: %w", err)
	}
	return id, nil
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
// to maxDepth. With wipe, a plain file (at any depth) is overwritten
// first (overwriteOpen); one that could not be is still deleted, and the
// error kept. The removal is confirmed by a no-follow open.
func removeEntry(parent windows.Handle, name string, depth int, budget *int, wipe bool) error {
	rights := uint32(windows.DELETE | windows.FILE_READ_ATTRIBUTES)
	if wipe {
		rights |= windows.FILE_WRITE_DATA | windows.SYNCHRONIZE
	}
	h, err := ntCreate(parent, name, rights,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
	var werr error
	wipeThis := wipe
	if err != nil && wipe {
		// Not open for writing (a read-only file, or a folder the service
		// may not add to): opened to delete only. A plain file is then
		// deleted unwiped, and why kept; a folder's files are still
		// overwritten, each through its own open.
		werr = fmt.Errorf("opening an entry to overwrite it: %w", err)
		wipeThis = false
		h, err = ntCreate(parent, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
		if err == nil {
			// Not a file overwriteOpen would write: no overwrite failed.
			// A failed read keeps the error: the entry may be a plain
			// file deleted unwiped.
			switch dir, perr := entryCheck(h); {
			case isHardLink(perr):
				werr = errors.Join(werr, errHardLinked(perr))
			case perr == nil && dir, isNotPlain(perr):
				werr = nil
			case perr != nil:
				werr = errors.Join(werr, fmt.Errorf("reading an entry to overwrite it: %w", perr))
			}
		}
	}
	if err != nil {
		return errors.Join(werr, fmt.Errorf("opening an entry to delete it: %w", err))
	}
	if wipeThis {
		werr = overwriteOpen(h)
	}
	err = deleteOpen(h, depth, budget, wipe)
	// With POSIX semantics the name goes when this handle closes, so the
	// check comes after the close.
	windows.CloseHandle(h)
	if err != nil {
		return errors.Join(werr, err)
	}
	return errors.Join(werr, confirmGone(parent, name))
}

// maxOverwrite bounds the file overwriteOpen overwrites: a secret's value
// is at most 16 KiB, so a larger file was not written by the service as
// a secret, and is only deleted (chosen; not in the spec).
const maxOverwrite = 1 << 20

// entryCheck is plainEntry; a test may make it fail.
var entryCheck = plainEntry

// overwriteFlush is windows.FlushFileBuffers for overwriteOpen; a test
// may make it fail.
var overwriteFlush = windows.FlushFileBuffers

// errHardLinked says a file with more than one name was deleted here but
// not overwritten: its other name, which may not be the run's, keeps what
// it holds. It is reported, so the slot is not taken as wiped.
func errHardLinked(err error) error {
	return fmt.Errorf("not overwritten, only this name deleted (its other name keeps what it holds): %w", err)
}

// overwriteOpen writes zeros over the plain file open as h (with
// FILE_WRITE_DATA and SYNCHRONIZE), to its length, and flushes it. A
// folder, a link, a device or a file larger than maxOverwrite is left as
// it is: nil, nothing written. A file with more than one name (a hard
// link: its other name may be a file that is not the run's) is left as
// it is too, and reported (errHardLinked). A failed read of what the
// entry is is an error: it may be a plain file.
//
// The overwrite is best effort, not an erasure: it replaces what the
// file holds, but the disk may keep the old bytes elsewhere. An SSD
// usually writes the zeros to new blocks and frees the old ones only
// later. NTFS compression, Volume Shadow Copies, File History and
// backups can keep earlier copies, and the file system's log or the
// page file may hold parts of it. Only the file's own content is
// overwritten.
func overwriteOpen(h windows.Handle) error {
	dir, err := entryCheck(h)
	switch {
	case isHardLink(err):
		return errHardLinked(err)
	case isNotPlain(err):
		return nil
	case err != nil:
		return fmt.Errorf("reading an entry to overwrite it: %w", err)
	case dir:
		return nil
	}
	var si fileStandardInfo
	if err := windows.GetFileInformationByHandleEx(h, windows.FileStandardInfo, (*byte)(unsafe.Pointer(&si)), uint32(unsafe.Sizeof(si))); err != nil {
		return fmt.Errorf("reading a file's length to overwrite it: %w", err)
	}
	if si.EndOfFile <= 0 || si.EndOfFile > maxOverwrite {
		return nil
	}
	zeros := make([]byte, min(si.EndOfFile, 64<<10))
	for off := int64(0); off < si.EndOfFile; {
		chunk := zeros[:min(int64(len(zeros)), si.EndOfFile-off)]
		ov := windows.Overlapped{Offset: uint32(off), OffsetHigh: uint32(off >> 32)}
		var n uint32
		if err := windows.WriteFile(h, chunk, &n, &ov); err != nil || n == 0 {
			return fmt.Errorf("overwriting a file: %v (%d of %d written)", err, off, si.EndOfFile)
		}
		off += int64(n)
	}
	if err := overwriteFlush(h); err != nil {
		return fmt.Errorf("flushing an overwritten file: %w", err)
	}
	return nil
}

// deleteOpen empties the entry open as h if it is a folder (not a
// reparse point), with wipe overwriting its plain files, and marks it
// deleted.
func deleteOpen(h windows.Handle, depth int, budget *int, wipe bool) error {
	attrs, err := attributes(h)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		if depth > maxDepth {
			return errors.New("a folder is nested too deep to remove")
		}
		if err := emptyFolder(h, depth, budget, wipe); err != nil {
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
// second no-follow handle (emptyListed).
func emptyFolder(h windows.Handle, depth int, budget *int, wipe bool) error {
	l, err := ntCreate(h, "", windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return fmt.Errorf("%w: %w", errCannotList, err)
	}
	defer windows.CloseHandle(l)
	return emptyListed(l, depth, budget, wipe)
}

// emptyListed deletes what is in the folder l, a chunk at a time: it
// lists at most listChunk entries it has not tried yet, removes each
// (going down into a folder) before it lists again, and charges the
// budget one for each entry it tries. So a leaf always goes before more
// is listed, and each pass makes progress while the budget is well above
// maxDepth (Clear's 65,536 against 256): a chain of folders deeper than
// the budget would stop before its leaf every time. Past the budget it
// stops with errTooMany. An entry that could not be removed is kept
// apart and not tried again in this pass, but a later pass lists and
// tries it again, uncharged in the listing: entries that can never be
// removed and list first can take a pass's whole budget, so a slot
// holding many of them stays out of use until the elevated repair (it
// fails closed). At the end the folder must list empty.
func emptyListed(l windows.Handle, depth int, budget *int, wipe bool) error {
	var errs errList
	failed := map[string]bool{}
	for {
		if *budget <= 0 {
			errs.add(errTooMany)
			return errs.err()
		}
		// Enough to see past the entries already failed.
		want := len(failed) + min(listChunk, *budget)
		n := want
		names, err := listNames(l, &n)
		more := errors.Is(err, errTooMany)
		if err != nil && !more {
			errs.add(err)
			return errs.err()
		}
		for _, name := range names {
			if failed[name] {
				continue
			}
			if *budget <= 0 {
				errs.add(errTooMany) // untried entries are left
				return errs.err()
			}
			*budget--
			if err := removeEntry(l, name, depth+1, budget, wipe); err != nil {
				failed[name] = true
				errs.add(err)
				if errors.Is(err, errTooMany) {
					return errs.err()
				}
			}
		}
		if !more {
			break
		}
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
