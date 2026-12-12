package runfolders

import (
	"errors"
	"fmt"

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
// could turn either into a junction), nothing is read and every output is
// files.ReasonLink. Each output, opened relative to work\out, never
// through a link, is copied only if it is a regular file, not a reparse
// point, with a link count of 1, owned by runner (the slot's runner SID),
// and within the caps; otherwise it gets the reason, and is not read.
// Past a cap the rest is dropped (files.ReasonSize). The bytes are not
// redacted here.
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
	for i := range out {
		o := &out[i]
		h, err := ntCreate(dir, o.Name, windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, nil)
		switch {
		case errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND):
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
			return nil, fmt.Errorf("opening the output %q: %w", o.Name, err)
		}
		reason, size, err := checkOutput(h, runner)
		if err == nil && reason == "" {
			switch {
			case size > files.MaxFileBytes || total+size > files.MaxTotalBytes:
				reason = files.ReasonSize
			default:
				o.Data, err = readExactly(h, size)
				total += size
			}
		}
		windows.CloseHandle(h)
		if err != nil {
			return nil, fmt.Errorf("the output %q: %w", o.Name, err)
		}
		o.Reason, o.Size, o.Copied = reason, size, reason == ""
	}
	return out, nil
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
			return nil, err
		}
		if n == 0 {
			return nil, fmt.Errorf("%d bytes read of %d", off, size)
		}
		off += int(n)
	}
	var one [1]byte
	var n uint32
	if err := windows.ReadFile(h, one[:], &n, nil); err == nil && n != 0 {
		return nil, errors.New("the file grew while it was read")
	}
	return b, nil
}
