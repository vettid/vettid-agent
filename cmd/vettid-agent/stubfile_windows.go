//go:build windows

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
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
// handle. Others may read it while it is open, none may write it. A
// device's name in the path (C:\x\NUL, COM1) opens that device, which
// the handle's check refuses as not a disk file; nothing is read from
// it. A file a cloud folder keeps only as a placeholder is fetched by
// that folder's provider when it is read, before its bytes are sent:
// the stub reads what the member's own folder gives.
func openBundle(path string) (*os.File, error) {
	if err := bundlePathForm(path); err != nil {
		return nil, err
	}
	// The drive is checked before the open, so that a mapped network
	// drive is never reached.
	if err := fixedDrive(path[:2] + `\`); err != nil {
		return nil, err
	}
	if err := parentsNotRemote(path); err != nil {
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

// bundleLstat and bundleReadlink are os.Lstat and os.Readlink; replaced
// by tests (a link to a share needs a privilege to make).
var (
	bundleLstat    = os.Lstat
	bundleReadlink = os.Readlink
)

// parentsNotRemote reads the bundle's folders, from the drive's root
// down, before the file is opened, so that a link among them that names
// a network share is refused before the share is reached: each folder's
// own entry is read, never followed, and a link's target is read as
// written; one naming a drive or volume is judged by that drive's type
// (fixedDrive), without going there. The walk goes as far as it can
// without following a link: it stops at the first link (or other
// reparse point) that names a local place, or whose target can't be
// read. What lies past it (a further
// link, say) is not seen here, and a share it names is reached at the
// open; the check on the open handle (openedOnFixedDrive) is the one
// that decides. A folder that can't be read is left to the open too.
func parentsNotRemote(path string) error {
	dir := filepath.Dir(path)
	parts := strings.Split(dir[3:], `\`)
	at := dir[:3]
	for _, part := range parts {
		if part == "" {
			continue
		}
		at = filepath.Join(at, part)
		fi, err := bundleLstat(at)
		if err != nil {
			return nil
		}
		if fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
			continue
		}
		target, err := bundleReadlink(at)
		if err != nil {
			return nil
		}
		root, ok := targetRoot(target, fi.Mode()&fs.ModeIrregular != 0)
		if !ok {
			return errBundleForm("the bundle's path has a link to a network share or another device; give a file on a local disk")
		}
		if root != "" {
			// A drive or volume the link names, by its type (a mapped
			// network drive among them), not by going there.
			return fixedDrive(root)
		}
		return nil
	}
	return nil
}

// targetRoot reads a link's target as written: the root of the drive
// (C:\) or volume (\\?\Volume{...}\) it names; "" for a symbolic link's
// path from its own drive's root (\...) or relative to its folder; ok
// false for a share (\\server\share, \\?\UNC\...), a device, or a form
// not known here. A junction (or other reparse point that is not a
// symbolic link) names an absolute place, so only a drive's or a
// volume's form is taken from it: anything else, such as what is left of
// \??\GLOBALROOT\... once its prefix is read away, is refused, never
// taken as relative. A first part GLOBALROOT is refused in any case.
func targetRoot(target string, junction bool) (root string, ok bool) {
	t := strings.ReplaceAll(target, "/", `\`)
	for _, p := range []string{`\\?\`, `\??\`} {
		if rest, found := strings.CutPrefix(t, p); found {
			if len(rest) >= 3 && isASCIILetter(rest[0]) && rest[1] == ':' && rest[2] == '\\' {
				return rest[:3], true
			}
			if v, err := bundleVolumeRoot(`\\?\` + rest); err == nil {
				return v, true
			}
			return "", false
		}
	}
	switch {
	case strings.HasPrefix(t, `\\`):
		return "", false
	case len(t) >= 2 && t[1] == ':':
		if len(t) >= 3 && isASCIILetter(t[0]) && t[2] == '\\' {
			return t[:3], true
		}
		return "", false // a drive-relative path (C:x)
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(t, `\`), `\`)
	if junction || strings.EqualFold(first, "GLOBALROOT") {
		return "", false
	}
	return "", true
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
