//go:build windows

package launcher

// (measurement branch, not for merge) Variants the measurement tests
// select with VETTID_MEASURE_VARIANT in the launcher's environment, run
// after the held folder's duplicate into the suspended program:
//   - m1: open the existing entry VETTID_MEASURE_ENTRY in the folder
//     (FILE_READ_DATA|SYNCHRONIZE, sharing read and write, no delete) and
//     duplicate it into the program like the folder;
//   - m1p: plant a file in the (empty) folder, held the same way;
//   - m2: write the folder's duplicate into the program's native
//     CurrentDirectory.Handle with the low bits 3
//     (RTL_USER_PROC_CURDIR_INHERIT);
//   - m2-32: the same into the 32-bit process parameters, if made yet.
// It returns what it did, for the report's measure field.

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func measureVariant(proc windows.Handle, cwd string, dup windows.Handle) string {
	v := os.Getenv("VETTID_MEASURE_VARIANT")
	switch v {
	case "", "a":
		return v
	case "m1", "m1p":
		path := os.Getenv("VETTID_MEASURE_ENTRY")
		disp := uint32(windows.OPEN_EXISTING)
		if v == "m1p" {
			path, disp = filepath.Join(cwd, ".vettid-hold"), windows.CREATE_NEW
		}
		h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.FILE_READ_DATA|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, disp, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return v + " open: " + err.Error()
		}
		defer windows.CloseHandle(h)
		var e windows.Handle
		if err := windows.DuplicateHandle(windows.CurrentProcess(), h, proc, &e, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
			return v + " dup: " + err.Error()
		}
		return fmt.Sprintf("%s entry %s held as %#x", v, filepath.Base(path), e)
	case "m2":
		a, err := nativeSlotAddr(proc)
		if err != nil {
			return "m2: " + err.Error()
		}
		val := uintptr(dup) | 3
		if err := windows.WriteProcessMemory(proc, a, (*byte)(unsafe.Pointer(&val)), unsafe.Sizeof(val), nil); err != nil {
			return "m2 write: " + err.Error()
		}
		return fmt.Sprintf("m2 wrote %#x into the native slot", val)
	case "m2-32":
		var peb32 uintptr
		if err := windows.NtQueryInformationProcess(proc, processWow64Info, unsafe.Pointer(&peb32), uint32(unsafe.Sizeof(peb32)), nil); err != nil || peb32 == 0 {
			return fmt.Sprintf("m2-32: no PEB32 (%v)", err)
		}
		var params uint32
		if err := windows.ReadProcessMemory(proc, peb32+peb32ProcessParameters, (*byte)(unsafe.Pointer(&params)), 4, nil); err != nil {
			return "m2-32 read: " + err.Error()
		}
		if params == 0 {
			return "m2-32: no 32-bit process parameters before the resume"
		}
		val := uint32(dup) | 3
		if err := windows.WriteProcessMemory(proc, uintptr(params)+params32CurDirHandle, (*byte)(unsafe.Pointer(&val)), 4, nil); err != nil {
			return "m2-32 write: " + err.Error()
		}
		return fmt.Sprintf("m2-32 wrote %#x into the 32-bit slot", val)
	}
	return "unknown variant " + v
}

func nativeSlotAddr(proc windows.Handle) (uintptr, error) {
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
		return 0, fmt.Errorf("no process parameters")
	}
	return params + unsafe.Offsetof(windows.RTL_USER_PROCESS_PARAMETERS{}.CurrentDirectory) + unsafe.Offsetof(windows.CURDIR{}.Handle), nil
}
