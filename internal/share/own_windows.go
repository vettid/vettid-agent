package share

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// OwnFolders are the connector's own folders, %ProgramData%\VettID and
// %ProgramFiles%\VettID, from Windows' known folders, each as written and
// as its final path (a link followed): a share may not be, hold or be
// inside either. One that can't be read is an error: the check would be
// incomplete.
func OwnFolders() ([]string, error) {
	var out []string
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramData, windows.FOLDERID_ProgramFiles} {
		p, err := windows.KnownFolderPath(id, 0)
		if err != nil {
			return nil, err
		}
		dir := filepath.Join(p, "VettID")
		out = append(out, dir)
		final, err := followedPath(dir)
		switch {
		case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		case err != nil:
			return nil, fmt.Errorf("%s: %w", dir, err)
		default:
			if !strings.EqualFold(final, dir) {
				out = append(out, final)
			}
		}
	}
	return out, nil
}

// followedPath is path's final path, links followed.
func followedPath(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	if int(n) >= len(buf) {
		return "", errors.New("its final path is too long")
	}
	s := windows.UTF16ToString(buf[:n])
	if t, ok := strings.CutPrefix(s, `\\?\`); ok && !strings.HasPrefix(t, `UNC\`) {
		return t, nil
	}
	return s, nil
}

// SystemError: the folder is, holds or is inside one of Windows' own
// folders, which share does not change (chosen; not in the spec).
type SystemError struct{ Folder string }

func (e *SystemError) Error() string {
	return fmt.Sprintf("it is, holds or is inside the system folder %s, which share does not change", e.Folder)
}

// CheckSystem refuses a share of final (a held folder's final path) that
// is the Windows folder or either Program Files folder, or is inside or
// above one, or is ProgramData or the folder that holds the users'
// profiles itself, or above one; a member's own folders inside the
// profiles' folder pass. With the backup and restore privileges, Hold
// opens such folders; a removal of one that has a record still goes
// through (it is not checked).
func CheckSystem(final string) error {
	type kf struct {
		id     *windows.KNOWNFOLDERID
		inside bool // a folder inside it is refused too
	}
	for _, k := range []kf{
		{windows.FOLDERID_Windows, true},
		{windows.FOLDERID_ProgramFiles, true},
		{windows.FOLDERID_ProgramFilesX86, true},
		{windows.FOLDERID_ProgramData, false},
		{windows.FOLDERID_UserProfiles, false},
	} {
		p, err := windows.KnownFolderPath(k.id, 0)
		if err != nil {
			if k.id == windows.FOLDERID_ProgramFilesX86 {
				continue // none on a 32-bit system
			}
			return fmt.Errorf("the system's folders can't be read: %w", err)
		}
		paths := []string{p}
		if f, err := followedPath(p); err == nil && !strings.EqualFold(f, p) {
			paths = append(paths, f)
		}
		for _, d := range paths {
			if within(d, final) || (k.inside && within(final, d)) {
				return &SystemError{Folder: d}
			}
		}
	}
	return nil
}
