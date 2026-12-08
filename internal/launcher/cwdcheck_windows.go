//go:build windows

package launcher

// The service's working-folder checks around the program's resume
// (AGENT-SEPARATE-ACCOUNT 0.1.7 §3 (c); owner decision a, GC #24013). The
// held folder's handle stops a rename, move or delete of the folder or a
// folder above it, but not an empty folder turned in place into a
// junction, which the loader follows when it opens the working folder by
// its path. So the service checks the folder just before the resume and
// reads the program's working folder after it; on a failure it ends the
// job and refuses the run as "the resume". They detect; they do not
// prevent. They live here, beside the report they read, for the service
// (A3.10c, its start path); the launcher does not call them. proc needs
// the service's entry on the program's process (ServiceOnProgramProcess:
// SYNCHRONIZE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ and
// PROCESS_DUP_HANDLE).

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CwdBeforeResume checks the held folder just before the resume, through
// the program's own hold, not by its path (the service's account is
// granted nothing on a member's folder and holds no impersonation
// privilege). It requires:
//   - the report's handle value and folder id present and well formed;
//   - the program's working-folder slot still empty (the loader sets it
//     only after the resume);
//   - through a duplicate of the handle the launcher put into the program
//     (rep.CwdHandle): a disk file, a folder, not a reparse point
//     (FileAttributeTagInfo), whose final path is exactly rep.CwdFinal
//     and whose id is rep.CwdID.
//
// An in-place junction is set on that same folder object, so it shows
// through the handle; the folders above cannot become junctions or mount
// points while they hold it (both need an empty folder), and the hold
// stops renames. A change made after this check wins the race; the check
// after the resume is for that. Any failure refuses the run as "the
// resume", before the secret's grant.
//
// On success it returns the service's own duplicate of the held handle,
// kept for the run and closed after the run's end check (HeldCwd).
func CwdBeforeResume(proc windows.Handle, rep *Report) (*HeldCwd, error) {
	h, err := heldDuplicate(proc, rep)
	if err != nil {
		return nil, err
	}
	if err := checkHeld(h, rep); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	e, err := heldEntryDuplicate(proc, rep)
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &HeldCwd{h: h, entry: e}, nil
}

// heldEntryDuplicate checks the report's entry: either a held entry (a
// handle value and an id) or the reason none is held. For a held entry it
// duplicates it out of the program and requires a disk file whose id is
// the report's and whose final path's parent is the folder's final path,
// exactly. It returns the service's duplicate, or 0 with none held.
func heldEntryDuplicate(proc windows.Handle, rep *Report) (windows.Handle, error) {
	switch {
	case rep.CwdEntryHandle == 0 && rep.CwdEntryID == "":
		switch rep.CwdEntryNone {
		case NoEntryNotListable, NoEntryEmpty, NoEntryUnholdable:
			return 0, nil
		}
		return 0, errors.New("the report names no held entry and no reason")
	case rep.CwdEntryHandle == 0 || rep.CwdEntryHandle > 1<<32 || !validFileID(rep.CwdEntryID) || rep.CwdEntryNone != "":
		return 0, errors.New("the report's held entry is not valid")
	}
	var h windows.Handle
	if err := windows.DuplicateHandle(proc, windows.Handle(rep.CwdEntryHandle), windows.CurrentProcess(), &h, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return 0, fmt.Errorf("duplicating the program's held entry: %w", err)
	}
	fail := func(err error) (windows.Handle, error) {
		windows.CloseHandle(h)
		return 0, err
	}
	if ft, err := windows.GetFileType(h); err != nil || ft != windows.FILE_TYPE_DISK {
		return fail(fmt.Errorf("the held entry is not a disk file (%d, %v)", ft, err))
	}
	id, err := fileID(h)
	if err != nil {
		return fail(fmt.Errorf("the held entry's id: %w", err))
	}
	if id != rep.CwdEntryID {
		return fail(errors.New("the held entry is not the one reported"))
	}
	final, err := finalPath(h)
	if err != nil {
		return fail(err)
	}
	i := strings.LastIndex(final, `\`)
	if i < 0 || final[:i] != strings.TrimRight(rep.CwdFinal, `\`) {
		return fail(errors.New("the held entry is not in the working folder"))
	}
	return h, nil
}

// heldDuplicate checks the report's fields and the empty slot and
// duplicates the program's held handle.
func heldDuplicate(proc windows.Handle, rep *Report) (windows.Handle, error) {
	if rep.CwdHandle == 0 || rep.CwdHandle > 1<<32 || !validFileID(rep.CwdID) || rep.CwdFinal == "" {
		return 0, errors.New("the report's working-folder handle or id is absent or not valid")
	}
	slot, err := curDirHandle(proc)
	if err != nil {
		return 0, err
	}
	if slot != 0 {
		return 0, errors.New("the program's working-folder slot is set before the resume")
	}
	var h windows.Handle
	if err := windows.DuplicateHandle(proc, windows.Handle(rep.CwdHandle), windows.CurrentProcess(), &h, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return 0, fmt.Errorf("duplicating the program's working-folder handle: %w", err)
	}
	return h, nil
}

// checkHeld is the check through the held handle's duplicate.
func checkHeld(h windows.Handle, rep *Report) error {
	if ft, err := windows.GetFileType(h); err != nil || ft != windows.FILE_TYPE_DISK {
		return fmt.Errorf("the working-folder handle is not a disk file (%d, %v)", ft, err)
	}
	tag, err := attributeTag(h)
	if err != nil {
		return err
	}
	if isLink(tag.FileAttributes) {
		return errors.New("the working folder is now a reparse point")
	}
	if tag.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("the working-folder handle is not a folder")
	}
	final, err := finalPath(h)
	if err != nil {
		return err
	}
	if final != rep.CwdFinal {
		return errors.New("the working folder's final path is not the one reported")
	}
	id, err := fileID(h)
	if err != nil {
		return fmt.Errorf("the working folder's id: %w", err)
	}
	if id != rep.CwdID {
		return errors.New("the working folder is not the one reported")
	}
	return nil
}

// attributeTag reads FileAttributeTagInfo through h (FILE_READ_ATTRIBUTES).
func attributeTag(h windows.Handle) (struct{ FileAttributes, ReparseTag uint32 }, error) {
	var tag struct{ FileAttributes, ReparseTag uint32 }
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&tag)), uint32(unsafe.Sizeof(tag))); err != nil {
		return tag, fmt.Errorf("the working folder's attributes: %w", err)
	}
	return tag, nil
}

func isLink(attrs uint32) bool { return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 }

// HeldCwd is the service's own duplicate of the program's held
// working-folder handle (and of its held entry, if any), taken by
// CwdBeforeResume and kept for the run
// (owner decision b, GC #24113): after the job ends, BecameLink says
// whether the folder was turned into a link during the run, which the
// run's result and status then say. It also holds the folder until
// Close.
type HeldCwd struct{ h, entry windows.Handle }

// BecameLink reads, through the service's duplicate, whether the held
// folder is now a reparse point. It is read after the job ends.
func (c *HeldCwd) BecameLink() (bool, error) {
	tag, err := attributeTag(c.h)
	if err != nil {
		return false, err
	}
	return isLink(tag.FileAttributes), nil
}

// HoldsEntry says whether the service holds an entry of the folder.
func (c *HeldCwd) HoldsEntry() bool { return c.entry != 0 }

// Close closes the service's duplicates (the folder's and the entry's),
// in the slot's cleanup.
func (c *HeldCwd) Close() error {
	if c == nil {
		return nil
	}
	var err error
	for _, h := range []*windows.Handle{&c.entry, &c.h} {
		if *h != 0 {
			if e := windows.CloseHandle(*h); e != nil && err == nil {
				err = e
			}
			*h = 0
		}
	}
	return err
}

// CwdCheckLimit bounds the whole check after the resume.
const CwdCheckLimit = 2 * time.Second

// ErrProgramExited is the check after the resume finding the program
// gone before its working folder was read, told apart from a failed read
// by the program's exit state, so the service can log which it was. The
// run is refused either way.
var ErrProgramExited = errors.New("the program exited before its working folder was read")

// cwdBeforeRead, when set (tests only), runs in the worker before the
// check after the resume's first read: it delays the read until the
// program has changed its folder or exited.
var cwdBeforeRead func()

// errNoHandle is the loader not having set the working-folder handle
// within CwdCheckLimit.
var errNoHandle = errors.New("no working-folder handle")

// CwdAfterResume checks the program's working folder as its loader opened
// it, right after the resume. A worker reads the handle in the program's
// process parameters (CurrentDirectory.Handle) until the loader has set it
// to a value that is not the held handle's, duplicates it with no access,
// requires a disk file and compares its final path with the held folder's
// (rep.CwdFinal) exactly: both come from one folder by the same call
// (FILE_NAME_NORMALIZED, the DOS volume name), and ignoring case would let
// a case-sensitive parent pass a sibling. CwdCheckLimit covers the whole
// check: at the limit this thread ends the job, which also frees a query
// the worker is blocked in.
//
// For a 32-bit program (WoW64) the 32-bit process parameters are read,
// which the 32-bit loader sets.
//
// workerDone is closed once the worker has returned and closed its
// handles; until then the service keeps the slot out of use and proc
// open.
//
// On any failure (a mismatch, a failed read, the program gone, no handle
// within the limit) the job is ended before it returns, and the run is
// refused as "the resume". The error says which; ErrProgramExited is the
// program gone. A `stdin` secret is written only after this check passes
// (owner decision b, GC #24113).
func CwdAfterResume(proc, job windows.Handle, rep *Report) (workerDone <-chan struct{}, err error) {
	var stop atomic.Bool
	result := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished) // after loaderCheck has closed its handles
		result <- loaderCheck(proc, rep, &stop)
	}()
	endJob := func(err error) error {
		if terr := windows.TerminateJobObject(job, 1); terr != nil {
			return fmt.Errorf("%w; ending the job: %v", err, terr)
		}
		return err
	}
	timer := time.NewTimer(CwdCheckLimit)
	defer timer.Stop()
	select {
	case err := <-result:
		if err != nil {
			return finished, endJob(err)
		}
		return finished, nil
	case <-timer.C:
	}
	// At the limit the decision is made, once: the run is refused, and a
	// result the worker gives later does not undo it. The job is ended
	// first, which also frees a query the worker is blocked in; the
	// worker's last error is added if it stops in time.
	stop.Store(true)
	err = endJob(fmt.Errorf("the working-folder check did not finish within %v", CwdCheckLimit))
	select {
	case last := <-result:
		return finished, fmt.Errorf("%w: %w", err, last)
	case <-time.After(time.Second):
		return finished, err
	}
}

// loaderCheck is CwdAfterResume's worker. A failed read of a live
// program is read again until the limit: a 32-bit program's process
// parameters are made after the resume, and a read while they are being
// made can fail (measured: a partial ReadProcessMemory). A failed read of
// a program that has exited ends the check with ErrProgramExited.
func loaderCheck(proc windows.Handle, rep *Report, stop *atomic.Bool) error {
	if cwdBeforeRead != nil {
		cwdBeforeRead() // tests only
	}
	last := errNoHandle
	for !stop.Load() {
		h, err := curDirHandle(proc)
		if err == nil && h == 0 {
			continue
		}
		if err == nil && uint64(h) == rep.CwdHandle {
			return errors.New("the program's working-folder slot holds the held handle")
		}
		var got string
		if err == nil {
			got, err = folderOfHandle(proc, h)
		}
		if err != nil {
			if exited(proc) {
				return fmt.Errorf("%w (%v)", ErrProgramExited, err)
			}
			last = err
			continue
		}
		if got != rep.CwdFinal {
			return errors.New("the program's working folder is not the folder held")
		}
		return nil
	}
	return last
}

// exited reports whether the program has exited.
func exited(proc windows.Handle) bool {
	ev, err := windows.WaitForSingleObject(proc, 0)
	return err == nil && ev == windows.WAIT_OBJECT_0
}

// folderOfHandle duplicates the handle value h of proc with no access,
// requires a disk file and returns its final path. A final path needs no
// access right (the loader's handle holds no FILE_READ_ATTRIBUTES).
func folderOfHandle(proc, h windows.Handle) (string, error) {
	var dup windows.Handle
	if err := windows.DuplicateHandle(proc, h, windows.CurrentProcess(), &dup, 0, false, 0); err != nil {
		return "", fmt.Errorf("duplicating the working-folder handle: %w", err)
	}
	defer windows.CloseHandle(dup)
	if ft, err := windows.GetFileType(dup); err != nil || ft != windows.FILE_TYPE_DISK {
		return "", fmt.Errorf("the working-folder handle is not a disk file (%d, %v)", ft, err)
	}
	return finalPath(dup)
}

// curDirHandle reads the handle value in the process's
// CurrentDirectory: for a 32-bit (WoW64) process, in its 32-bit process
// parameters; otherwise in the native ones. Process parameters not yet
// made read as an empty slot.
func curDirHandle(proc windows.Handle) (windows.Handle, error) {
	var wow bool
	if err := windows.IsWow64Process(proc, &wow); err != nil {
		return 0, fmt.Errorf("IsWow64Process: %w", err)
	}
	if wow {
		return curDirHandle32(proc)
	}
	return curDirHandleNative(proc)
}

func curDirHandleNative(proc windows.Handle) (windows.Handle, error) {
	var pbi windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(proc, windows.ProcessBasicInformation, unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), nil); err != nil {
		return 0, fmt.Errorf("NtQueryInformationProcess: %w", err)
	}
	var params uintptr
	off := unsafe.Offsetof(windows.PEB{}.ProcessParameters)
	if err := windows.ReadProcessMemory(proc, uintptr(unsafe.Pointer(pbi.PebBaseAddress))+off, (*byte)(unsafe.Pointer(&params)), unsafe.Sizeof(params), nil); err != nil {
		return 0, fmt.Errorf("reading the process parameters' address: %w", err)
	}
	if params == 0 {
		return 0, nil
	}
	a := params + unsafe.Offsetof(windows.RTL_USER_PROCESS_PARAMETERS{}.CurrentDirectory) + unsafe.Offsetof(windows.CURDIR{}.Handle)
	var h windows.Handle
	if err := windows.ReadProcessMemory(proc, a, (*byte)(unsafe.Pointer(&h)), unsafe.Sizeof(h), nil); err != nil {
		return 0, fmt.Errorf("reading the working-folder handle: %w", err)
	}
	return h, nil
}

// The 32-bit layouts (WoW64): PEB32.ProcessParameters at 0x10;
// RTL_USER_PROCESS_PARAMETERS32.CurrentDirectory at 0x24, a CURDIR32 of a
// UNICODE_STRING32 (8 bytes) and a 32-bit Handle, so the handle at 0x2c.
const (
	peb32ProcessParameters = 0x10
	params32CurDirHandle   = 0x2c
	processWow64Info       = 26 // ProcessWow64Information: the PEB32's address
)

func curDirHandle32(proc windows.Handle) (windows.Handle, error) {
	var peb32 uintptr
	if err := windows.NtQueryInformationProcess(proc, processWow64Info, unsafe.Pointer(&peb32), uint32(unsafe.Sizeof(peb32)), nil); err != nil {
		return 0, fmt.Errorf("NtQueryInformationProcess (WoW64): %w", err)
	}
	if peb32 == 0 {
		return 0, errors.New("a WoW64 process with no 32-bit PEB")
	}
	var params uint32
	if err := windows.ReadProcessMemory(proc, peb32+peb32ProcessParameters, (*byte)(unsafe.Pointer(&params)), 4, nil); err != nil {
		return 0, fmt.Errorf("reading the 32-bit process parameters' address: %w", err)
	}
	if params == 0 {
		return 0, nil
	}
	var h uint32
	if err := windows.ReadProcessMemory(proc, uintptr(params)+params32CurDirHandle, (*byte)(unsafe.Pointer(&h)), 4, nil); err != nil {
		return 0, fmt.Errorf("reading the 32-bit working-folder handle: %w", err)
	}
	return windows.Handle(h), nil
}
