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
// (A3.10c, its start path); the launcher does not call them.

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CwdBeforeResume checks the held folder just before the resume, through
// the program's own hold, not by its path (the service's account is
// granted nothing on a member's folder and holds no impersonation
// privilege): it duplicates the handle the launcher put into the program
// (rep.CwdHandle; proc needs PROCESS_DUP_HANDLE) and requires, through
// it, a folder that is not a reparse point (FileAttributeTagInfo), whose
// final path is still rep.CwdFinal by the system's case rule, and whose
// volume serial number and file index are the report's. An in-place
// junction is set on that same folder object, so it shows through the
// handle; the folders above cannot become junctions or mount points while
// they hold it (both need an empty folder), and the hold stops renames. A
// change made after this check wins the race; the check after the resume
// is for that. Any failure refuses the run as "the resume".
func CwdBeforeResume(proc windows.Handle, rep *Report) error {
	if rep.CwdHandle == 0 {
		return errors.New("the report names no working-folder handle")
	}
	var h windows.Handle
	if err := windows.DuplicateHandle(proc, windows.Handle(rep.CwdHandle), windows.CurrentProcess(), &h, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return fmt.Errorf("duplicating the program's working-folder handle: %w", err)
	}
	defer windows.CloseHandle(h)
	var tag struct{ FileAttributes, ReparseTag uint32 }
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&tag)), uint32(unsafe.Sizeof(tag))); err != nil {
		return fmt.Errorf("the working folder's attributes: %w", err)
	}
	if tag.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("the working folder is now a reparse point")
	}
	if tag.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("the working-folder handle is not a folder")
	}
	final, err := finalPath(h)
	if err != nil {
		return err
	}
	if !sameOrdinalIgnoreCase(strings.TrimRight(final, `\`), strings.TrimRight(rep.CwdFinal, `\`)) {
		return errors.New("the working folder's final path is not the one reported")
	}
	vol, idx, err := fileID(h)
	if err != nil {
		return fmt.Errorf("the working folder's identity: %w", err)
	}
	if vol != rep.CwdVolume || idx != rep.CwdIndex {
		return errors.New("the working folder is not the one reported")
	}
	return nil
}

// CwdCheckLimit is how long the check after the resume waits for the
// loader to set the program's working-folder handle.
const CwdCheckLimit = 2 * time.Second

// CwdAfterResume checks the program's working folder as its loader opened
// it, right after the resume: it reads the handle in the program's
// process parameters (CurrentDirectory.Handle), duplicates it and compares
// its final path with the held folder's (rep.CwdFinal) by the system's
// case rule. The comparison is by final path because the loader's handle
// holds no FILE_READ_ATTRIBUTES; a final path needs no right. It reads
// until the loader has set the handle, for at most CwdCheckLimit. A
// mismatch, a failed read or no handle by then is an error, and the run
// is refused. proc needs PROCESS_QUERY_LIMITED_INFORMATION,
// PROCESS_VM_READ and PROCESS_DUP_HANDLE (ServiceOnProgramProcess).
func CwdAfterResume(proc windows.Handle, rep *Report) error {
	end := time.Now().Add(CwdCheckLimit)
	var last error
	for {
		got, err := loaderFolder(proc)
		if err == nil {
			if !sameOrdinalIgnoreCase(strings.TrimRight(got, `\`), strings.TrimRight(rep.CwdFinal, `\`)) {
				return errors.New("the program's working folder is not the folder held")
			}
			return nil
		}
		last = err
		if time.Now().After(end) {
			return fmt.Errorf("the program's working folder not read within %v: %w", CwdCheckLimit, last)
		}
	}
}

// errNoHandle is the loader not having set the working-folder handle yet.
var errNoHandle = errors.New("no working-folder handle")

// loaderFolder is the final path of the program's working-folder handle.
func loaderFolder(proc windows.Handle) (string, error) {
	h, err := curDirHandle(proc)
	if err != nil {
		return "", err
	}
	if h == 0 {
		return "", errNoHandle
	}
	var dup windows.Handle
	if err := windows.DuplicateHandle(proc, h, windows.CurrentProcess(), &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return "", fmt.Errorf("duplicating the working-folder handle: %w", err)
	}
	defer windows.CloseHandle(dup)
	return finalPath(dup)
}

// curDirHandle reads the handle value in the process's
// RTL_USER_PROCESS_PARAMETERS.CurrentDirectory.
func curDirHandle(proc windows.Handle) (windows.Handle, error) {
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
		return 0, errors.New("no process parameters")
	}
	a := params + unsafe.Offsetof(windows.RTL_USER_PROCESS_PARAMETERS{}.CurrentDirectory) + unsafe.Offsetof(windows.CURDIR{}.Handle)
	var h windows.Handle
	if err := windows.ReadProcessMemory(proc, a, (*byte)(unsafe.Pointer(&h)), unsafe.Sizeof(h), nil); err != nil {
		return 0, fmt.Errorf("reading the working-folder handle: %w", err)
	}
	return h, nil
}
