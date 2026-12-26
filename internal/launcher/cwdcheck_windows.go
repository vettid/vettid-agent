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
	"math"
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
	e, final, err := heldEntryDuplicate(proc, rep, h)
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &HeldCwd{h: h, entry: e, entryName: final[strings.LastIndex(final, `\`)+1:]}, nil
}

// heldEntryDuplicate checks the report's entry: either a held entry (a
// handle value, an id and a kind) or the reason none is held. For a held
// entry it duplicates it out of the program and requires a disk file
// whose id is the report's, of the kind reported, and whose final path's
// parent is the folder's final path, exactly. A folder or a file must not
// read as a reparse point. A `link` (0.1.8) must still read as a link of
// a measured class; another measured class is accepted, because the
// program's copy has metadata rights only, which the service reads for
// itself (a copy granted more than EntryLinkRights refuses). The
// folder's file system, read through the service's own duplicate cwd,
// must be exactly "NTFS" (a failed read refuses). A link become ordinary
// (its reparse point removed, or a placeholder the binaries do not see)
// or of an unmeasured class refuses, as does an ordinary entry become a
// reparse point. The reason and the entry must agree with the report's
// listability: "not listable" exactly when the folder is not, and an
// entry only in a listable folder; "empty" only for a listing the
// launcher read to its end. "Only reparse points" is refused in any
// report (0.1.8). It returns the service's duplicate and the entry's
// final path, or 0 with none held.
func heldEntryDuplicate(proc windows.Handle, rep *Report, cwd windows.Handle) (windows.Handle, string, error) {
	switch {
	case rep.CwdEntryHandle == 0 && rep.CwdEntryID == "" && rep.CwdEntryKind == "":
		switch rep.CwdEntryNone {
		case NoEntryEmpty:
			if rep.CwdListable && rep.CwdListEnded {
				return 0, "", nil
			}
		case NoEntryNotListable:
			if !rep.CwdListable {
				return 0, "", nil
			}
		default:
			return 0, "", errors.New("the report names no held entry and no reason")
		}
		return 0, "", errors.New("the report's reason for no held entry does not match the folder's listability or the listing's end")
	case rep.CwdEntryHandle == 0 || rep.CwdEntryHandle > math.MaxUint32 || !validFileID(rep.CwdEntryID) || rep.CwdEntryNone != "" ||
		(rep.CwdEntryKind != EntryFolder && rep.CwdEntryKind != EntryFile && rep.CwdEntryKind != EntryLink) || !rep.CwdListable:
		return 0, "", errors.New("the report's held entry is not valid")
	}
	var h windows.Handle
	if err := windows.DuplicateHandle(proc, windows.Handle(rep.CwdEntryHandle), windows.CurrentProcess(), &h, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return 0, "", fmt.Errorf("duplicating the program's held entry: %w", err)
	}
	fail := func(err error) (windows.Handle, string, error) {
		windows.CloseHandle(h)
		return 0, "", err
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
	tag, err := attributeTag(h)
	if err != nil {
		return fail(err)
	}
	if rep.CwdEntryKind == EntryLink {
		// The duplicate has the program's copy's access (DUPLICATE_SAME_ACCESS).
		granted, err := handleRights(h)
		if err != nil {
			return fail(fmt.Errorf("the rights of the program's copy of the held link: %w", err))
		}
		if granted&^EntryLinkRights != 0 {
			return fail(fmt.Errorf("the program's copy of the held link has rights beyond FILE_READ_ATTRIBUTES|SYNCHRONIZE (%#x)", granted))
		}
		if !isLink(tag.FileAttributes) || !measuredLink(tag.ReparseTag) {
			return fail(fmt.Errorf("the held link is no longer a link of a measured class (attributes %#x, tag %#x)", tag.FileAttributes, tag.ReparseTag))
		}
		if fs, err := volumeFS(cwd); err != nil || fs != "NTFS" {
			return fail(fmt.Errorf("the held link is not on NTFS (%q, %v)", fs, err))
		}
	} else if isLink(tag.FileAttributes) || (tag.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != (rep.CwdEntryKind == EntryFolder) {
		return fail(errors.New("the held entry is a reparse point or not of the kind reported"))
	}
	final, err := finalPath(h)
	if err != nil {
		return fail(err)
	}
	// The folder's final path ends in a separator only at a volume root
	// (`C:\`); the entry's parent is compared without it.
	folder := strings.TrimSuffix(rep.CwdFinal, `\`)
	i := strings.LastIndex(final, `\`)
	if folder == "" || i <= 0 || final[:i] != folder {
		return fail(errors.New("the held entry is not in the working folder"))
	}
	return h, final, nil
}

// heldDuplicate checks the report's fields and the empty slot and
// duplicates the program's held handle.
func heldDuplicate(proc windows.Handle, rep *Report) (windows.Handle, error) {
	if rep.CwdHandle == 0 || rep.CwdHandle > math.MaxUint32 || !validFileID(rep.CwdID) || rep.CwdFinal == "" {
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

var procNtQueryObject = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryObject")

// handleRights is the access h was granted: NtQueryObject's
// ObjectBasicInformation (PUBLIC_OBJECT_BASIC_INFORMATION: Attributes,
// GrantedAccess, HandleCount, PointerCount, Reserved[10]).
func handleRights(h windows.Handle) (uint32, error) {
	var info [14]uint32
	if st, _, _ := procNtQueryObject.Call(uintptr(h), 0 /* ObjectBasicInformation */, uintptr(unsafe.Pointer(&info[0])), unsafe.Sizeof(info), 0); st != 0 {
		return 0, windows.NTStatus(st)
	}
	return info[1], nil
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

// reparseNameSurrogate is the reparse tag bit that marks a reparse point
// standing for another named entity (IsReparseTagNameSurrogate): a mount
// point (junction), a symbolic link, a WSL symbolic link. A cloud
// placeholder's or a deduplicated file's tag does not have it.
const reparseNameSurrogate = 0x20000000

// redirects says whether a reparse tag stands for another named entity.
func redirects(tag uint32) bool { return tag&reparseNameSurrogate != 0 }

// HeldCwd is the service's own duplicate of the program's held
// working-folder handle (and of its held entry, if any), taken by
// CwdBeforeResume and kept for the run
// (owner decision b, GC #24113): after the job ends, BecameLink says
// whether the folder was turned into a link during the run, which the
// run's result and status then say. It also holds the folder until
// Close.
type HeldCwd struct {
	h, entry  windows.Handle
	entryName string
}

// BecameLink reads once, through the service's duplicate, after the job
// ends, whether the held folder is now a link to another folder: a
// reparse point whose tag is a name surrogate (a junction or a symbolic
// link). tag is the folder's reparse tag when it is a reparse point of
// any kind, else 0; a reparse point that is not a link (a cloud
// placeholder, for one) gives link false and its tag, for the service to
// log, not the message for a link. The check before the resume refuses
// every reparse point; this one says only what the sample supports. A
// change undone before the read is not seen.
func (c *HeldCwd) BecameLink() (link bool, tag uint32, err error) {
	t, err := attributeTag(c.h)
	if err != nil {
		return false, 0, err
	}
	if !isLink(t.FileAttributes) {
		return false, 0, nil
	}
	return redirects(t.ReparseTag), t.ReparseTag, nil
}

// HoldsEntry says whether the service holds an entry of the folder.
func (c *HeldCwd) HoldsEntry() bool { return c.entry != 0 }

// EntryName is the held entry's name in the folder, from the final path
// of the service's own duplicate (for `status`), or "" with none held.
func (c *HeldCwd) EntryName() string { return c.entryName }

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

// ErrCwdCheckLimit is the check after the resume not finishing within
// CwdCheckLimit. It takes precedence: an error the worker gives after
// the stop (which the job's end itself may cause, as ErrProgramExited) is
// added as text only, not as an error to match.
var ErrCwdCheckLimit = errors.New("the working-folder check did not finish in time")

// ErrJobNotEnded is ending the run's job having failed after a failed
// check after the resume: the program may still be running, and the
// slot's cleanup stays pending. Wrapped beside the check's own error, so
// the service can tell "job ended" from "may be running" with errors.Is.
var ErrJobNotEnded = errors.New("ending the job failed; the program may still be running")

// errNoHandle is the loader not having set the working-folder handle
// within CwdCheckLimit.
var errNoHandle = errors.New("no working-folder handle")

// cwdCheckDone and cwdBeforeDecide, when set (tests only), delay the
// worker's result after its check and the decision before it is taken,
// so a result can complete after the deadline while both are ready.
// cwdBeforeSend delays only the handoff of a result already stamped.
var cwdCheckDone, cwdBeforeDecide, cwdBeforeSend func()

// cwdReadPause is the pause between two reads of the program's slot.
const cwdReadPause = 100 * time.Microsecond

// CwdAfterResume reads the program's working folder right after the
// resume. A worker reads the handle in the program's process parameters
// (CurrentDirectory.Handle) until the loader has set it to a value that is
// not the held handle's, duplicates it with no access, requires a disk
// file and compares its final path with the held folder's (rep.CwdFinal)
// exactly: both come from one folder by the same call
// (FILE_NAME_NORMALIZED, the DOS volume name), and ignoring case would let
// a case-sensitive parent pass a sibling. A match says only that the
// folder seen then is the held one, not where the loader started the
// program: the program runs while it is read and may have changed its
// folder, or been started elsewhere and moved back, before the read. A
// legitimate early change of folder is refused.
//
// The deadline is taken, on the monotonic clock, before the worker
// starts; CwdCheckLimit covers the whole check. The decision is made
// once, when the first of the result and the limit is seen: a result is
// taken only if the worker finished it before the deadline and it has
// reached the decision by then; otherwise the run is refused
// (ErrCwdCheckLimit), and a result that comes later does not undo it,
// even one finished just before the deadline (failing closed). At the
// limit the job is ended, which stops the program; a query the worker is
// blocked in may or may not return then.
//
// For a 32-bit program (WoW64) the 32-bit process parameters are read,
// which the 32-bit loader sets.
//
// workerDone is closed once the worker has returned and closed its
// handles; until then the service keeps the slot out of use and proc
// open, whatever the result.
//
// On any failure (a mismatch, a failed read, the program gone, no handle
// within the limit) the job is ended before it returns, and the run is
// refused as "the resume". The error says which; ErrProgramExited is the
// program gone. If ending the job fails too, the error also wraps
// ErrJobNotEnded: the run
// is refused all the same, the program may still be running, and the
// slot's cleanup (ending the job, closing it) stays pending, with the slot
// held until it is done and workerDone is closed. A `stdin` secret is
// written only after this check passes (owner decision b, GC #24113).
func CwdAfterResume(proc, job windows.Handle, rep *Report) (workerDone <-chan struct{}, err error) {
	deadline := time.Now().Add(CwdCheckLimit) // carries the monotonic clock
	type outcome struct {
		err error
		at  time.Time
	}
	var stop atomic.Bool
	result := make(chan outcome, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished) // after loaderCheck has closed its handles
		err := loaderCheck(proc, rep, deadline, &stop)
		if cwdCheckDone != nil {
			cwdCheckDone() // tests only
		}
		o := outcome{err, time.Now()}
		if cwdBeforeSend != nil {
			cwdBeforeSend() // tests only
		}
		result <- o
	}()
	endJob := func(err error) error {
		if terr := windows.TerminateJobObject(job, 1); terr != nil {
			return fmt.Errorf("%w; %w (%v)", err, ErrJobNotEnded, terr)
		}
		return err
	}
	if cwdBeforeDecide != nil {
		cwdBeforeDecide() // tests only
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	// Whichever of the two is ready first, a result the worker has
	// already given is the one decided on, by when it was finished.
	var got *outcome
	select {
	case o := <-result:
		got = &o
	case <-timer.C:
		select {
		case o := <-result:
			got = &o
		default:
		}
	}
	if got != nil && got.at.Before(deadline) {
		if got.err != nil {
			return finished, endJob(got.err)
		}
		return finished, nil
	}
	late := got
	// The limit is reached: the run is refused. The job is ended first;
	// the worker's last error is added if it has one in time.
	stop.Store(true)
	err = endJob(fmt.Errorf("%w (%v)", ErrCwdCheckLimit, CwdCheckLimit))
	if late == nil {
		select {
		case o := <-result:
			late = &o
		case <-time.After(time.Second):
		}
	}
	if late != nil && late.err != nil {
		err = fmt.Errorf("%w: %v", err, late.err) // text only: ErrCwdCheckLimit decides
	}
	return finished, err
}

// loaderCheck is CwdAfterResume's worker. It reads until the deadline,
// pausing briefly between reads. A failed read of a live program is read
// again: a 32-bit program's process parameters are made after the
// resume, and a read while they are being made can fail (measured: a
// partial ReadProcessMemory). A failed read of a program that has exited
// ends the check with ErrProgramExited.
func loaderCheck(proc windows.Handle, rep *Report, deadline time.Time, stop *atomic.Bool) error {
	if cwdBeforeRead != nil {
		cwdBeforeRead() // tests only
	}
	last := errNoHandle
	for first := true; !stop.Load() && time.Now().Before(deadline); first = false {
		if !first {
			time.Sleep(cwdReadPause)
		}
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
