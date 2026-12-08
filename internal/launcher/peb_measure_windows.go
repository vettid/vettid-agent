//go:build windows

package launcher

// (measurement branch, not for merge) Reading and writing another
// process's current-directory slot in its process parameters
// (RTL_USER_PROCESS_PARAMETERS.CurrentDirectory: the DOS path and the
// handle), for the working-folder measurements.

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// curDirAddr is the address of the process's CurrentDirectory (CURDIR)
// in its process parameters.
func curDirAddr(proc windows.Handle) (uintptr, error) {
	var pbi windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(proc, windows.ProcessBasicInformation, unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), nil); err != nil {
		return 0, err
	}
	var params uintptr
	off := unsafe.Offsetof(windows.PEB{}.ProcessParameters)
	if err := windows.ReadProcessMemory(proc, uintptr(unsafe.Pointer(pbi.PebBaseAddress))+off, (*byte)(unsafe.Pointer(&params)), unsafe.Sizeof(params), nil); err != nil {
		return 0, err
	}
	if params == 0 {
		return 0, errors.New("no process parameters yet")
	}
	return params + unsafe.Offsetof(windows.RTL_USER_PROCESS_PARAMETERS{}.CurrentDirectory), nil
}

// CurDir reads the process's current-directory handle value and DOS path.
func CurDir(proc windows.Handle) (windows.Handle, string, error) {
	a, err := curDirAddr(proc)
	if err != nil {
		return 0, "", err
	}
	var cd windows.CURDIR
	if err := windows.ReadProcessMemory(proc, a, (*byte)(unsafe.Pointer(&cd)), unsafe.Sizeof(cd), nil); err != nil {
		return 0, "", err
	}
	n := int(cd.DosPath.Length / 2)
	if n == 0 || cd.DosPath.Buffer == nil {
		return cd.Handle, "", nil
	}
	buf := make([]uint16, n)
	if err := windows.ReadProcessMemory(proc, uintptr(unsafe.Pointer(cd.DosPath.Buffer)), (*byte)(unsafe.Pointer(&buf[0])), uintptr(2*n), nil); err != nil {
		return cd.Handle, "", err
	}
	return cd.Handle, windows.UTF16ToString(buf), nil
}

// SetCurDirHandle writes h into the process's current-directory handle.
func SetCurDirHandle(proc, h windows.Handle) error {
	a, err := curDirAddr(proc)
	if err != nil {
		return err
	}
	return windows.WriteProcessMemory(proc, a+unsafe.Offsetof(windows.CURDIR{}.Handle), (*byte)(unsafe.Pointer(&h)), unsafe.Sizeof(h), nil)
}
