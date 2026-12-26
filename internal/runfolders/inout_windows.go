package runfolders

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/files"
)

// The files a run is handed and hands back (AGENT-PLAN A3.10d;
// AGENT-SEPARATE-ACCOUNT §6; VAULT-MESSAGING §10.11): the service writes
// the inputs into the run's work\in before the run's grants, and reads
// the named outputs from its work\out once the run's job is confirmed
// empty and closed. The stub (the member) reads the inputs and writes the
// outputs; the service never opens a member folder.

// WriteInputs writes the inputs (checked by files.CheckInputs: names,
// caps, and each one's received bytes exactly its approved size) into
// work\in, each a new file, before the run's grants: GrantRun then gives
// the run's logon SID read and execute on them through work\in's list,
// so the program can read them and not change them. A failure stops the
// run before it starts.
func (r *Run) WriteInputs(in []files.Input) error {
	if err := files.CheckInputs(in); err != nil {
		return err
	}
	if len(in) == 0 {
		return nil
	}
	dir, err := r.open(In, fileAddFile|windows.FILE_TRAVERSE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(dir)
	for _, f := range in {
		h, err := ntCreate(dir, f.Name, windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, 0,
			windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_WRITE_THROUGH, nil)
		if err != nil {
			return fmt.Errorf("writing the input %q: %w", f.Name, err)
		}
		err = writeAll(h, f.Data)
		windows.CloseHandle(h)
		if err != nil {
			return fmt.Errorf("writing the input %q: %w", f.Name, err)
		}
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

// ReadOutputs reads the named outputs (checked by
// files.CheckOutputNames) from work\out; the caller calls it only once
// the run's job is confirmed empty and closed, so no process of the run
// can change them meanwhile. Each element of the path is opened without
// following a link; if work or work\out itself is a reparse point (a run
// could turn either into a mount point), nothing is read and every output is
// files.ReasonLink. Each output, opened relative to work\out, never
// through a link, is copied only if it is a regular file, not a reparse
// point, with a link count of 1, owned by runner (the slot's runner SID),
// and within the caps; otherwise it gets the reason, is not read, and
// reports no size. An output past the file cap is dropped; once one would
// pass the total cap, it and every output after it are dropped
// (files.ReasonSize; "the rest", chosen). Any other refusal to open or
// read an output fails the whole copy-back: nothing is returned. The
// bytes are not redacted here.
func (r *Run) ReadOutputs(names []string, runner string) ([]files.Output, error) {
	if err := files.CheckOutputNames(names); err != nil {
		return nil, err
	}
	out := make([]files.Output, len(names))
	for i, n := range names {
		out[i] = files.Output{Name: n}
	}
	dir, err := r.open(Out, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE)
	if err != nil {
		if r.isLink(Work) || r.isLink(Out) {
			for i := range out {
				out[i].Reason = files.ReasonLink
			}
			return out, nil
		}
		return nil, err
	}
	defer windows.CloseHandle(dir)
	var total int64
	full := false // the total cap is reached: the rest is dropped
	fail := func(err error) ([]files.Output, error) {
		for i := range out {
			clear(out[i].Data)
		}
		return nil, err
	}
	for i := range out {
		o := &out[i]
		if full {
			o.Reason = files.ReasonSize
			continue
		}
		h, err := openOutput(dir, o.Name)
		switch {
		case errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND), errors.Is(err, windows.STATUS_OBJECT_NAME_INVALID):
			// A flat name NTFS cannot hold (`*`, `?`, `"`, `<`, `>`,
			// `|`) cannot be in work\out either: missing (chosen; not in
			// the spec).
			o.Reason = files.ReasonMissing
			continue
		case errors.Is(err, windows.STATUS_FILE_IS_A_DIRECTORY):
			o.Reason = files.ReasonLink // not a regular file
			continue
		case errors.Is(err, windows.STATUS_ACCESS_DENIED):
			// Its list does not let the service read it: a file the
			// runner did not leave as made (chosen; not in the spec).
			o.Reason = files.ReasonOwner
			continue
		case err != nil:
			// Fails closed: nothing is copied (a sharing violation or an
			// oplock means a process still holds the file).
			return fail(fmt.Errorf("opening the output %q: %w", o.Name, err))
		}
		reason, size, err := checkOutput(h, runner)
		if err == nil && reason == "" {
			switch {
			case size > files.MaxFileBytes:
				reason = files.ReasonSize
			case total+size > files.MaxTotalBytes:
				reason, full = files.ReasonSize, true
			default:
				o.Data, err = readExactly(h, size)
				total += size
			}
		}
		windows.CloseHandle(h)
		if err != nil {
			return fail(fmt.Errorf("the output %q: %w", o.Name, err))
		}
		o.Reason, o.Copied = reason, reason == ""
		if o.Copied {
			o.Size = size // a file not copied reports no size
		}
	}
	return out, nil
}

// ErrOutputRefused: OpenOutput's file is not one the service reads: a
// reparse point, a folder, a link count over 1, an owner other than the
// runner, or work or work\out itself a reparse point.
var ErrOutputRefused = errors.New("the run's output is not a regular file of its own owned by its runner")

// OpenOutput opens one output in work\out for the service to read in
// full, as ReadOutputs opens each (a git transfer's fetched bundle,
// AGENT-PLAN §4.9 "Git transfers"; too large to read into memory): each
// element without following a link, the file shared for reading only and
// without waiting on an oplock, checked on its handle (a regular file,
// not a reparse point, link count 1, owned by runner). The caller calls
// it only once the run's job is confirmed empty and closed, and reads
// exactly size bytes, confirming nothing follows. A file that is not
// there is os.ErrNotExist; one refused, ErrOutputRefused.
func (r *Run) OpenOutput(name, runner string) (f *os.File, size int64, err error) {
	if err := files.CheckOutputNames([]string{name}); err != nil {
		return nil, 0, err
	}
	dir, err := r.open(Out, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE)
	if err != nil {
		if r.isLink(Work) || r.isLink(Out) {
			return nil, 0, ErrOutputRefused
		}
		return nil, 0, err
	}
	defer windows.CloseHandle(dir)
	h, err := openOutput(dir, name)
	switch {
	case errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND):
		return nil, 0, os.ErrNotExist
	case errors.Is(err, windows.STATUS_FILE_IS_A_DIRECTORY), errors.Is(err, windows.STATUS_ACCESS_DENIED):
		return nil, 0, ErrOutputRefused
	case err != nil:
		return nil, 0, err
	}
	reason, size, err := checkOutput(h, runner)
	switch {
	case err != nil:
		windows.CloseHandle(h)
		return nil, 0, err
	case reason != "":
		windows.CloseHandle(h)
		return nil, 0, fmt.Errorf("%w (%s)", ErrOutputRefused, reason)
	}
	return os.NewFile(uintptr(h), name), size, nil
}

// statusOplockBreakInProgress is STATUS_OPLOCK_BREAK_IN_PROGRESS: with
// FILE_COMPLETE_IF_OPLOCKED, the open completed while another handle's
// oplock is being broken.
const statusOplockBreakInProgress = windows.NTStatus(0x00000108)

// errOplocked: another handle holds an oplock on the output.
var errOplocked = errors.New("another handle holds an oplock on it")

// openOutput opens a named output relative to work\out's handle: never
// through a link (FILE_OPEN_REPARSE_POINT), not a folder, shared for
// reading only, and without waiting on another handle's oplock
// (FILE_COMPLETE_IF_OPLOCKED: an oplock held means a process still has
// the file open, and the open is refused rather than waited on).
func openOutput(dir windows.Handle, name string) (windows.Handle, error) {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dir, ObjectName: n}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE,
		&oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ, windows.FILE_OPEN,
		windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_NON_DIRECTORY_FILE|windows.FILE_COMPLETE_IF_OPLOCKED, 0, 0)
	var st windows.NTStatus
	switch {
	case err == nil:
		return h, nil
	case errors.As(err, &st) && uint32(st) < 0x80000000:
		// A success or information status: the file was opened, but not
		// as asked (an oplock being broken).
		if h != 0 {
			windows.CloseHandle(h)
		}
		if st == statusOplockBreakInProgress {
			return 0, errOplocked
		}
		return 0, err
	default:
		return 0, err
	}
}

// isLink says whether name (Work or Out) is a reparse point, read
// without following it, element by element from the slot's folder; for
// telling a link from another refusal to open work\out.
func (r *Run) isLink(name string) bool {
	h, err := ntCreate(r.slot.root, Work, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	if name == Out {
		if a, err := attributes(h); err != nil || a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return false // work itself is the link: asked about apart
		}
		o, err := ntCreate(h, "out", windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
		if err != nil {
			return false
		}
		defer windows.CloseHandle(o)
		h = o
	}
	a, err := attributes(h)
	return err == nil && a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// checkOutput is the reason an opened output is not copied ("" when it
// is), and its size: a reparse point, a folder or a link count over 1 is
// files.ReasonLink, an owner other than runner files.ReasonOwner.
func checkOutput(h windows.Handle, runner string) (string, int64, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return "", 0, err
	}
	size := int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow)
	switch {
	case fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0, fi.NumberOfLinks != 1:
		return files.ReasonLink, size, nil
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", 0, fmt.Errorf("reading the owner: %w", err)
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil {
		return "", 0, fmt.Errorf("reading the owner: %v", err)
	}
	if o.String() != runner {
		return files.ReasonOwner, size, nil
	}
	return "", size, nil
}

// readExactly reads size bytes from h, and confirms nothing follows.
func readExactly(h windows.Handle, size int64) ([]byte, error) {
	b := make([]byte, size)
	for off := 0; off < len(b); {
		var n uint32
		if err := windows.ReadFile(h, b[off:], &n, nil); err != nil {
			clear(b)
			return nil, err
		}
		if n == 0 {
			clear(b)
			return nil, fmt.Errorf("%d bytes read of %d", off, size)
		}
		off += int(n)
	}
	// The end: a synchronous read at the end of a file reads nothing
	// (or answers ERROR_HANDLE_EOF); anything else is not the end.
	var one [1]byte
	var n uint32
	switch err := windows.ReadFile(h, one[:], &n, nil); {
	case err == nil && n == 0, errors.Is(err, windows.ERROR_HANDLE_EOF):
		return b, nil
	case err == nil:
		clear(b)
		return nil, errors.New("the file grew while it was read")
	default:
		clear(b)
		return nil, err
	}
}
