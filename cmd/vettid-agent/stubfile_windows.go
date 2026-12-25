//go:build windows

package main

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// openBundle opens the push's bundle at path for reading, as the stub's
// own user (the agent's): an absolute path on a drive, never a network
// or device path; the file itself, never a link or junction it names
// (FILE_FLAG_OPEN_REPARSE_POINT); a file on a disk with one name only,
// checked on the open handle. Others may read it while it is open, none
// may write it.
func openBundle(path string) (*os.File, error) {
	if err := bundlePathForm(path); err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, errBundleForm("the bundle's path is not in its form")
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_SEQUENTIAL_SCAN, 0)
	if err != nil {
		return nil, errBundleForm("the bundle can't be opened")
	}
	if err := checkBundleHandle(h); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// bundlePathForm refuses a path that is not absolute on a drive letter:
// UNC (\\server\share), device (\\.\, \\?\) and NT (\??\) paths among
// them.
func bundlePathForm(path string) error {
	norm := strings.ReplaceAll(path, "/", `\`)
	switch {
	case strings.HasPrefix(norm, `\\`), strings.HasPrefix(norm, `\??\`):
		return errBundleForm("the bundle's path is a network or device path; give a file on a local drive")
	case len(norm) < 3 || norm[1] != ':' || norm[2] != '\\' || !isASCIILetter(norm[0]):
		return errBundleForm("the bundle's path is not absolute on a drive")
	case strings.ContainsRune(norm, 0):
		return errBundleForm("the bundle's path is not in its form")
	}
	return nil
}

func isASCIILetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// checkBundleHandle: a disk file (not a device or pipe), not a link or
// junction, not a folder, with one name.
func checkBundleHandle(h windows.Handle) error {
	if t, err := windows.GetFileType(h); err != nil || t != windows.FILE_TYPE_DISK {
		return errBundleForm("the bundle is not a regular file")
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return errBundleForm("the bundle can't be read")
	}
	switch {
	case fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return errBundleForm("the bundle is a link; give the file itself")
	case fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
		return errBundleForm("the bundle is not a regular file")
	case fi.NumberOfLinks != 1:
		return errBundleForm("the bundle has more than one name (a hard link); give a file of its own")
	}
	return nil
}
