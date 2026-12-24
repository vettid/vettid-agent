//go:build windows

package share

import (
	"bytes"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Bounds of the walk (chosen; not in the spec).
const (
	maxEntries = 1_000_000
	maxDepth   = 512
	// maxLinked is how many paths of member-owned files with a second
	// name the walk keeps for the client to show.
	maxLinked = 5
)

// WalkResult is what the walk inside the folder did.
type WalkResult struct {
	// Owners: entries a runner owned, now the member's, with a list of
	// only what they inherit. Lists: entries whose list was rewritten.
	Owners, Lists int
	// Linked counts the member-owned files inside with a second name (a
	// hard link), which may be outside the folder; LinkedPaths holds the
	// first few, as paths inside the folder.
	Linked      int
	LinkedPaths []string
}

// walkHook, when set (by tests), is called between listing a folder and
// opening each name in it, with the name's path inside the share.
var walkHook func(rel string)

// walk carries the folder's list, already written through its handle h
// and read back as top, down to everything inside, itself: each entry is
// opened relative to its folder's handle, never following a link, and
// held without delete sharing while it is changed and, for a folder,
// while its own entries are walked; so neither it nor a folder above it
// can be renamed meanwhile. A held folder can still be made a junction or
// a directory symlink in place once it is empty, but every name then
// opened relative to its handle is refused (measured:
// STATUS_REPARSE_POINT_NOT_RESOLVED, with or without OBJ_DONT_REPARSE), so
// the walk stops there and nothing outside is reached. A folder's list is
// written before it is listed: what is created in it meanwhile inherits
// the new list as it is made. A link is changed as itself, never
// entered. Windows' own propagation (by path) is never used.
//
// Each entry's new list is its explicit entries plus what its folder's
// inheritable entries give it (inherit). With giveBack (a read-only
// share, and a removal):
//   - an entry a runner owns is given to the member, and its list
//     becomes only what it inherits (a run under --write may have set any
//     list on what it made: protected, NULL, conditional entries, write
//     for Everyone);
//   - an explicit entry for a runner is taken out of any other list.
//
// A file with a second name (a hard link) may have that name outside the
// folder: one a runner owns stops the walk (LinkedOwnedError); one the
// member owns is changed and counted; one anyone else owns stops the
// walk (LinkedError). An entry whose list can't be read or written, or
// holds an entry of a kind not known, stops the walk; so does a NULL list
// on anything a runner does not own. Every list written is read back.
func walk(h windows.Handle, top *windows.SECURITY_DESCRIPTOR, a Accounts, giveBack bool, tok windows.Token) (WalkResult, error) {
	var res WalkResult
	budget := maxEntries
	w := walker{a: a, giveBack: giveBack, tok: tok, budget: &budget, res: &res}
	return res, w.under(h, top, "", 0)
}

type walker struct {
	a        Accounts
	giveBack bool
	tok      windows.Token
	budget   *int
	res      *WalkResult
}

// under walks what is in the folder held as h, whose list is sd.
func (w *walker) under(h windows.Handle, sd *windows.SECURITY_DESCRIPTOR, rel string, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%s: folders nested deeper than %d; make the folder shallower, or share a folder further down", show(rel), maxDepth)
	}
	l, err := ntOpen(h, "", windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return fmt.Errorf("%s: opening it to list it: %w", show(rel), err)
	}
	names, dirs, err := listNames(l, w.budget)
	windows.CloseHandle(l)
	if err != nil {
		return fmt.Errorf("%s: %w", show(rel), err)
	}
	for k, name := range names {
		path := name
		if rel != "" {
			path = rel + `\` + name
		}
		if walkHook != nil {
			walkHook(path)
		}
		// A folder, as listed, is opened as a folder only and with
		// FILE_TRAVERSE: a handle with only the other rights takes no
		// part in sharing checks, so without it the folder could still
		// be renamed while it is held (measured). Anything else is opened
		// as a non-folder only and without it (on a file it is
		// FILE_EXECUTE, which would make the open fail against a handle
		// that doesn't share read): a file is never entered, so it need
		// not be held. Swapped between the listing and the open, the
		// open fails, and the walk stops.
		rights := uint32(windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
		opts := uint32(windows.FILE_NON_DIRECTORY_FILE)
		if dirs[k] {
			rights, opts = rights|fileTraverse, windows.FILE_DIRECTORY_FILE
		}
		c, err := ntOpen(h, name, rights, opts)
		if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
			continue // gone since the listing
		}
		if err != nil {
			return fmt.Errorf("%s: opening it: %w", path, err)
		}
		err = w.entry(c, sd, path, depth)
		windows.CloseHandle(c)
		if err != nil {
			return err
		}
	}
	return nil
}

// entry changes one entry, open as c in a folder whose list is parent,
// and walks it if it is a folder and not a link.
func (w *walker) entry(c windows.Handle, parent *windows.SECURITY_DESCRIPTOR, path string, depth int) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(c, &info); err != nil {
		return fmt.Errorf("%s: reading it: %w", path, err)
	}
	link := info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	dir := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if dir && link {
		// Only a name surrogate (a junction, a symbolic link, a mount
		// point) leads elsewhere and is not entered. Another reparse
		// point folder (a cloud placeholder, say) holds what is in it:
		// leaving it out would leave runners' access inside it while
		// the record says it is gone; entering it is not safe either.
		tag, err := reparseTag(c)
		if err != nil {
			return fmt.Errorf("%s: reading its reparse point: %w", path, err)
		}
		if tag&nameSurrogate == 0 {
			return fmt.Errorf("%s: it is a special folder (a cloud folder, say: reparse tag %#x), which share does not change; move it out of the folder, then run share again", path, tag)
		}
	}
	old, err := readSD(c)
	if err != nil {
		return fmt.Errorf("%s: reading its access: %w", path, err)
	}
	owner, _, err := old.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("%s: it has no owner", path)
	}
	group, _, _ := old.Group()
	runnerOwned := w.a.runner(owner)
	if !dir && info.NumberOfLinks > 1 {
		switch {
		case runnerOwned:
			return &LinkedOwnedError{Path: path}
		case !owner.Equals(w.a.Member):
			return &LinkedError{Path: path, Owner: accountName(owner)}
		}
		w.res.Linked++
		if len(w.res.LinkedPaths) < maxLinked {
			w.res.LinkedPaths = append(w.res.LinkedPaths, path)
		}
	}
	oldACL, _, err := old.DACL()
	if err != nil {
		return fmt.Errorf("%s: reading its access list: %w", path, err)
	}
	oldProt, err := protected(old)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	newOwner, prot := owner, oldProt
	var explicit [][]byte
	switch {
	case w.giveBack && runnerOwned:
		// Only what it inherits: nothing explicit, not protected.
		newOwner, prot = w.a.Member, false
	case oldACL == nil:
		return fmt.Errorf("%s: it has a NULL access list (anyone may do anything); give it a list, then run share again", path)
	default:
		es, err := aces(oldACL)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		for _, e := range es {
			if e.inherited() || (w.giveBack && w.a.runner(e.sid)) {
				continue
			}
			explicit = append(explicit, e.raw)
		}
	}
	next, err := w.newSD(parent, newOwner, group, explicit, prot, dir)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	defer freeSD(next)
	made, _, err := next.DACL()
	if err != nil || made == nil {
		return fmt.Errorf("%s: its new access list could not be made", path)
	}
	nextACL, err := canonical(made)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	ai := autoInherited(next)
	if !newOwner.Equals(owner) {
		o, err := windows.NewSecurityDescriptor()
		if err == nil {
			err = o.SetOwner(newOwner, false)
		}
		if err == nil {
			err = windows.SetKernelObjectSecurity(c, windows.OWNER_SECURITY_INFORMATION, o)
		}
		if err != nil {
			return fmt.Errorf("%s: making the member its owner: %w", path, err)
		}
		w.res.Owners++
	}
	if !bytes.Equal(aclBytes(oldACL), aclBytes(nextACL)) || oldProt != prot || autoInherited(old) != ai {
		if err := writeList(c, nextACL, prot, ai); err != nil {
			return fmt.Errorf("%s: writing its access list: %w", path, err)
		}
		w.res.Lists++
	}
	if err := readBack(c, newOwner, nextACL, prot, ai); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if dir && !link {
		return w.under(c, next, path, depth+1)
	}
	return nil
}

// newSD is what an entry gets: owner, group, the explicit entries and,
// unless prot, what its folder's list parent gives it.
func (w *walker) newSD(parent *windows.SECURITY_DESCRIPTOR, owner, group *windows.SID, explicit [][]byte, prot, dir bool) (*windows.SECURITY_DESCRIPTOR, error) {
	acl, err := buildACL(explicit)
	if err != nil {
		return nil, err
	}
	creator, err := windows.NewSecurityDescriptor()
	if err == nil {
		err = creator.SetOwner(owner, false)
	}
	if err == nil && group != nil {
		err = creator.SetGroup(group, false)
	}
	if err == nil {
		err = creator.SetDACL(acl, true, false)
	}
	if err == nil && prot {
		err = creator.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED)
	}
	if err != nil {
		return nil, err
	}
	return inherit(parent, creator, dir, w.tok)
}

// nameSurrogate is the reparse tag bit of a reparse point that names
// another file or folder (IsReparseTagNameSurrogate).
const nameSurrogate = 0x20000000

// reparseTag reads the reparse tag of the object open as h
// (FILE_ATTRIBUTE_TAG_INFO).
func reparseTag(h windows.Handle) (uint32, error) {
	var info struct{ FileAttributes, ReparseTag uint32 }
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return 0, err
	}
	return info.ReparseTag, nil
}

// readBack checks the object open as h has owner, list acl, and its
// protection and auto-inherited marks as prot and ai.
func readBack(h windows.Handle, owner *windows.SID, acl *windows.ACL, prot, ai bool) error {
	sd, err := readSD(h)
	if err != nil {
		return fmt.Errorf("reading its access back: %w", err)
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil || !o.Equals(owner) {
		return errors.New("its owner, read back, is not the one written")
	}
	got, _, err := sd.DACL()
	if err != nil || got == nil || !bytes.Equal(aclBytes(got), aclBytes(acl)) {
		return errors.New("its access list, read back, is not the one written")
	}
	if p, err := protected(sd); err != nil || p != prot || autoInherited(sd) != ai {
		return errors.New("its access list's protection, read back, is not the one written")
	}
	return nil
}

// LinkedOwnedError: a file inside that a runner owns has more than one
// name (a hard link), whose other name may be outside the folder (a
// run's key file, say). It is not changed; an administrator deletes the
// name inside the folder, and runs share again.
type LinkedOwnedError struct{ Path string }

func (e *LinkedOwnedError) Error() string {
	return fmt.Sprintf("%s is owned by a run account and has more than one name (a hard link), so it is not changed; delete it from the folder, then run share again", e.Path)
}

// LinkedError: a file inside owned by neither the member nor a runner
// has more than one name (a hard link), whose other name may be outside
// the folder. It is not changed.
type LinkedError struct{ Path, Owner string }

func (e *LinkedError) Error() string {
	return fmt.Sprintf("%s has more than one name (a hard link) and is owned by %s, not you, so it is not changed; move it out of the folder, then run share again", e.Path, e.Owner)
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
// (the backup and restore privileges are used where enabled), with
// synchronous I/O, without delete sharing.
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
var errTooMany = fmt.Errorf("more than %d entries inside; share a folder further down, or move some out", maxEntries)

// listNames reads the names in the folder h (opened with
// FILE_LIST_DIRECTORY), but "." and "..", one taken from budget for each,
// and whether each is a folder.
func listNames(h windows.Handle, budget *int) ([]string, []bool, error) {
	var names []string
	var dirs []bool
	buf := make([]uint64, 8192) // 64 KiB, 8-byte aligned
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), 8*len(buf))
	for class := uint32(windows.FileFullDirectoryRestartInfo); ; class = windows.FileFullDirectoryInfo {
		err := windows.GetFileInformationByHandleEx(h, class, &b[0], uint32(len(b)))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return names, dirs, nil
		}
		if err != nil {
			return nil, nil, fmt.Errorf("listing it: %w", err)
		}
		for off := 0; ; {
			// FILE_FULL_DIR_INFO: NextEntryOffset (0), FileAttributes
			// (56), FileNameLength (60), FileName (68).
			next := *(*uint32)(unsafe.Pointer(&b[off]))
			attrs := *(*uint32)(unsafe.Pointer(&b[off+56]))
			n := *(*uint32)(unsafe.Pointer(&b[off+60]))
			name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&b[off+68])), n/2))
			if name != "." && name != ".." {
				if *budget--; *budget < 0 {
					return nil, nil, errTooMany
				}
				names = append(names, name)
				dirs = append(dirs, attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0)
			}
			if next == 0 {
				break
			}
			off += int(next)
		}
	}
}
