//go:build windows

package main

import (
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// openBundle opens the push's bundle at path for reading, as the stub's
// own user (the agent's): an absolute path on a fixed local drive (not a
// mapped network drive), never a network or device path; the file
// itself, never a link or junction it names
// (FILE_FLAG_OPEN_REPARSE_POINT); a file on a disk with one name only,
// on a fixed local drive by the path it was opened at (a link or
// junction in a parent folder may lead elsewhere), checked on the open
// handle. Others may read it while it is open, none may write it.
func openBundle(path string) (*os.File, error) {
	if err := bundlePathForm(path); err != nil {
		return nil, err
	}
	// The drive is checked before the open, so that a mapped network
	// drive is never reached.
	if err := fixedDrive(path[:2] + `\`); err != nil {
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
	if err := openedOnFixedDrive(h); err != nil {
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

// driveType is windows.GetDriveType; replaced by tests.
var driveType = windows.GetDriveType

// fixedDrive refuses a drive root ("C:\") that is not a fixed local
// disk: a mapped network drive, a removable or optical drive, a RAM disk
// or a drive that isn't there (chosen; not in the spec: as the run
// folders' drive).
func fixedDrive(root string) error {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return errBundleForm("the bundle's path is not in its form")
	}
	if driveType(p) != windows.DRIVE_FIXED {
		return errBundleForm("the bundle is not on a fixed local drive; give a file on a local disk")
	}
	return nil
}

// fileNameNormalizedDOS is FILE_NAME_NORMALIZED|VOLUME_NAME_DOS (both
// 0); fileNameNormalizedGUID is FILE_NAME_NORMALIZED|VOLUME_NAME_GUID.
const (
	fileNameNormalizedDOS  = 0
	fileNameNormalizedGUID = 1
)

// finalPathName is windows.GetFinalPathNameByHandle's answer for h, in
// the form flags asks; replaced by tests.
var finalPathName = func(h windows.Handle, flags uint32) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), flags)
	if err != nil || n == 0 || int(n) >= len(buf) {
		return "", errors.New("no final path")
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// openedOnFixedDrive checks where the handle was opened, with every link
// and junction in its folders followed: by its path, on a drive letter
// of a fixed local disk, not a network share; and by its volume, a fixed
// local disk too, so a disk mounted in a folder of a fixed drive (a
// removable one, say) is not taken for that drive.
func openedOnFixedDrive(h windows.Handle) error {
	final, err := finalPathName(h, fileNameNormalizedDOS)
	if err != nil {
		return errBundleForm("the bundle's place can't be read")
	}
	root, err := bundleFinalPathForm(final)
	if err != nil {
		return err
	}
	if err := fixedDrive(root); err != nil {
		return err
	}
	byVolume, err := finalPathName(h, fileNameNormalizedGUID)
	if err != nil {
		return errBundleForm("the bundle's volume can't be read; give a file on a local disk")
	}
	vol, err := bundleVolumeRoot(byVolume)
	if err != nil {
		return err
	}
	return fixedDrive(vol)
}

// bundleVolumeRoot answers the volume root ("\\?\Volume{...}\") of a
// path a file was opened at, by its volume.
func bundleVolumeRoot(final string) (string, error) {
	rest, ok := strings.CutPrefix(final, `\\?\Volume{`)
	end := strings.Index(rest, `}\`)
	if !ok || end < 0 {
		return "", errBundleForm("the bundle's volume is not a local disk; give a file on a local disk")
	}
	return final[:len(`\\?\Volume{`)+end+2], nil
}

// bundleFinalPathForm answers the drive root ("C:\\") of a path a file
// was opened at (\\?\C:\...); one on a network share (\\?\UNC\...) or
// on a volume with no drive letter is refused.
func bundleFinalPathForm(final string) (string, error) {
	rest, ok := strings.CutPrefix(final, `\\?\`)
	if !ok || len(rest) < 3 || rest[1] != ':' || rest[2] != '\\' || !isASCIILetter(rest[0]) {
		return "", errBundleForm("the bundle is on a network share or another device by a link in its path; give a file on a local disk")
	}
	return rest[:3], nil
}
