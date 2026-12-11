//go:build windows

// Package sentinel is test support for the separate-account mode's
// handle isolation on Windows: whether a handle value another process
// held names the same file in this process. It is used by the
// launcher's launchertest build and by runstart's tests, never by a
// release build.
//
// A file is named by its identity (volume serial number and file
// index), not by its path, so the same file reads the same in every
// process however its path is spelt. A value reads "held" only when the
// handle is a file with that identity, and "not held" only when the
// handle is positively not it: no such handle here, a handle to another
// kind of object, a pipe or console, or another file. Anything else
// reads "unknown", so a check that cannot tell is never taken for "not
// held".
package sentinel

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Results' prefixes.
const (
	Held    = "held"
	NotHeld = "not held"
	Unknown = "unknown"
)

// Value is "<handle value> <volume serial> <file index>" for h, a file
// handle in this process.
func Value(h windows.Handle) (string, error) {
	vol, idx, err := identity(h)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d %x %x", h, vol, idx), nil
}

// Check says what the handle value in v (Value's form) names in this
// process: Held, NotHeld with why, or Unknown with why.
func Check(v string) string {
	var h uintptr
	var vol uint32
	var idx uint64
	if n, err := fmt.Sscanf(v, "%d %x %x", &h, &vol, &idx); err != nil || n != 3 || h == 0 {
		return Unknown + " (unreadable: " + v + ")"
	}
	if r, done := byType(objectType(windows.Handle(h))); done {
		return r
	}
	if r, done := byFileType(windows.GetFileType(windows.Handle(h))); done {
		return r
	}
	gv, gi, err := identity(windows.Handle(h))
	switch {
	case err != nil:
		return fmt.Sprintf("%s (the file's identity: %v)", Unknown, err)
	case gv == vol && gi == idx:
		return Held
	}
	return fmt.Sprintf("%s (the value names another file)", NotHeld)
}

// byType is Check's answer from the handle's object type, or done false
// for a File, which Check goes on to read. A failure other than
// STATUS_INVALID_HANDLE is Unknown; Check cannot reach one with the
// buffer it passes (no access is needed for the type), so the tests
// call byType with one.
func byType(typ string, err error) (r string, done bool) {
	switch {
	case errors.Is(err, windows.STATUS_INVALID_HANDLE):
		return NotHeld + " (no such handle here)", true
	case err != nil:
		return fmt.Sprintf("%s (the handle's type: %v)", Unknown, err), true
	case typ != "File":
		return fmt.Sprintf("%s (the value names an object of type %s)", NotHeld, typ), true
	}
	return "", false
}

// byFileType is Check's answer from a File's type (GetFileType), or done
// false for a file on disk, which Check goes on to read. A pipe or a
// character device (a console) is not the sentinel, and its identity may
// not be readable at all; any other type, including one Windows adds
// later, is Unknown, as is a failed query.
func byFileType(ft uint32, err error) (r string, done bool) {
	switch ft {
	case windows.FILE_TYPE_DISK:
		return "", false
	case windows.FILE_TYPE_PIPE, windows.FILE_TYPE_CHAR:
		return fmt.Sprintf("%s (a pipe or character device, type %d)", NotHeld, ft), true
	case windows.FILE_TYPE_UNKNOWN:
		// GetFileType returns FILE_TYPE_UNKNOWN with no error for a type
		// it does not know; x/sys reports that as EINVAL.
		if err == nil || errors.Is(err, syscall.EINVAL) {
			return Unknown + " (the file's type is not known)", true
		}
		return fmt.Sprintf("%s (the file's type: %v)", Unknown, err), true
	}
	return fmt.Sprintf("%s (the file's type %#x is not one this check knows)", Unknown, ft), true
}

// Control is Check on a handle this process opens to its own image:
// Held when the check works here, so a NotHeld from the same process is
// a finding, not a check that cannot say Held.
func Control() string {
	exe, err := os.Executable()
	if err != nil {
		return Unknown + " (" + err.Error() + ")"
	}
	n, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return Unknown + " (" + err.Error() + ")"
	}
	h, err := windows.CreateFile(n, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return Unknown + " (" + err.Error() + ")"
	}
	defer windows.CloseHandle(h)
	v, err := Value(h)
	if err != nil {
		return Unknown + " (" + err.Error() + ")"
	}
	return Check(v)
}

// IsNotHeld says whether a Check result is NotHeld.
func IsNotHeld(r string) bool { return strings.HasPrefix(r, NotHeld+" ") }

func identity(h windows.Handle) (uint32, uint64, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return 0, 0, err
	}
	return fi.VolumeSerialNumber, uint64(fi.FileIndexHigh)<<32 | uint64(fi.FileIndexLow), nil
}

var procNtQueryObject = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryObject")

// objectTypeInformation is NtQueryObject's information class for the
// object's type (PUBLIC_OBJECT_TYPE_INFORMATION).
const objectTypeInformation = 2

// objectType is the kernel object type of h ("File", "Event", ...);
// windows.STATUS_INVALID_HANDLE when there is no such handle.
func objectType(h windows.Handle) (string, error) {
	buf := make([]uint64, 128) // 1 KiB, aligned: the type name follows the header
	var n uint32
	st, _, _ := procNtQueryObject.Call(uintptr(h), objectTypeInformation,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*8), uintptr(unsafe.Pointer(&n)))
	if st != 0 {
		return "", windows.NTStatus(st)
	}
	name := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
	return name.String(), nil
}
