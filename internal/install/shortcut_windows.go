package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/run"
)

// The Start menu's shortcuts (AGENT-PLAN A5.5, AGENT-SEPARATE-ACCOUNT §5):
// pair and forget run elevated, from the administrator-only program, by
// the shortcuts in the Start menu shared by every user, in a folder of
// VettID's own that only an administrator can change. (chosen; not in the
// spec) Their names, their folder and the window that stays open until a
// key is pressed.

// shortcutsFolderName is the folder in the Start menu's shared programs.
const shortcutsFolderName = "VettID"

// shortcutCommands are the commands with a shortcut, and their titles.
var shortcutCommands = []struct{ cmd, title, about string }{
	{"pair", "Pair", "Pair the VettID agent connector %s with your vault (needs an administrator)"},
	{"forget", "Forget", "Remove the VettID agent connector %s's pairing from this computer (needs an administrator)"},
}

// WaitKeyFlag is the flag the shortcuts give their command, so that the
// window Windows opened for it stays open until a key is pressed.
const WaitKeyFlag = "--wait-key"

// shortcutSDDL is each shortcut file's own list, protected from the
// folder's: Administrators and SYSTEM change it, Users read and run it
// (a test seam).
var shortcutSDDL = "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;BU)"

// shortcutsFolder is the Start menu's VettID folder, shared by every
// user: %ProgramData%\Microsoft\Windows\Start Menu\Programs\VettID.
func shortcutsFolder() (string, error) {
	p, err := knownFolder(windows.FOLDERID_CommonPrograms)
	if missingFolder(err) {
		return "", fmt.Errorf("%w: Windows has no path for it (%v)", ErrProgramsMissing, err)
	}
	if err != nil {
		return "", fmt.Errorf("the Start menu's shared programs folder: %w", err)
	}
	return filepath.Join(p, shortcutsFolderName), nil
}

// shortcutPaths are pairing n's shortcuts in folder.
func shortcutPaths(n, folder string) []string {
	var ps []string
	for _, c := range shortcutCommands {
		ps = append(ps, filepath.Join(folder, c.title+" "+n+".lnk"))
	}
	return ps
}

// shortcut is one shortcut's path, its link and its file.
type shortcut struct {
	path string
	link Link
	b    []byte
}

// shortcutsFor are pairing n's shortcuts to the program in programDir,
// which must be there (the shell's item ID list is made from it).
func shortcutsFor(n, programDir, folder string) ([]shortcut, error) {
	program := filepath.Join(programDir, programName)
	id, err := idList(program)
	if err != nil {
		return nil, err
	}
	var out []shortcut
	for i, c := range shortcutCommands {
		l := Link{
			Target:      program,
			IDList:      id,
			Args:        c.cmd + " --name " + n + " " + WaitKeyFlag,
			Dir:         programDir,
			Description: fmt.Sprintf(c.about, n),
			RunAs:       true,
		}
		b, err := l.Bytes()
		if err != nil {
			return nil, err
		}
		out = append(out, shortcut{shortcutPaths(n, folder)[i], l, b})
	}
	return out, nil
}

// shortcutsParentRights are the rights on the shared programs folder that
// would let someone else put a folder or file in VettID's place, or give
// themselves those rights.
const shortcutsParentRights = fileAddFile | fileAddSubdirectory | windows.WRITE_DAC | windows.WRITE_OWNER

// checkShortcutsParent checks the shared programs folder, as Windows
// made it, and each folder above it up to the drive's root, each a
// folder and not a link:
//   - the programs folder: no one but an administrator may add a file or
//     a folder to it, or change its permissions or owner (Windows lets
//     some accounts delete what is in it; the VettID folder in it has its
//     own list);
//   - the Start Menu folder above it: no one but an administrator may
//     replace it or add a folder to it, so no one else can put a new
//     programs folder there;
//   - each folder above that: no one but an administrator may replace it
//     (Windows lets Users add folders to C:\ and C:\ProgramData).
//
// Then the rest of the program folder's rule (adminOnlyAncestors). A
// link or a file is ErrProgramsLink, a folder others can change
// ErrProgramsFolder, one not there ErrProgramsMissing, one the rest of the
// rule refuses ErrProgramsPlace, and one that could not be read
// errFolderUnchecked; each names the folder.
var checkShortcutsParent = func(parent string) error {
	// Each level is there and a folder, from the drive's root down: the
	// highest that is missing, a file or a link is the one named.
	var levels []string
	for d := parent; ; d = filepath.Dir(d) {
		levels = append(levels, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	for i := len(levels) - 1; i >= 0; i-- {
		h, err := openProgramsLevel(levels[i])
		if err != nil {
			return err
		}
		windows.CloseHandle(h)
	}
	if err := checkProgramsLevel(parent, shortcutsParentRights, "add to it or change its permissions"); err != nil {
		return err
	}
	menu := filepath.Dir(parent)
	if err := checkProgramsLevel(menu, admincheck.ReplaceRights|fileAddSubdirectory, "replace it or add a folder to it"); err != nil {
		return err
	}
	for d := menu; filepath.Dir(d) != d; {
		d = filepath.Dir(d)
		if err := checkProgramsLevel(d, admincheck.ReplaceRights, "replace it"); err != nil {
			return err
		}
	}
	if err := adminOnlyAncestors(menu); err != nil {
		if errors.Is(err, run.ErrUnchecked) || errors.Is(err, admincheck.ErrUnreadable) {
			return fmt.Errorf("above %s, a folder %w: %v", parent, errFolderUnchecked, err)
		}
		return fmt.Errorf("%w: above %s, %v", ErrProgramsPlace, parent, err)
	}
	return nil
}

// openProgramsLevel opens one level of checkShortcutsParent's walk, by
// one handle that follows no link, for its access: one not there is
// ErrProgramsMissing, a link or a file ErrProgramsLink, one that could
// not be opened or read errFolderUnchecked.
func openProgramsLevel(dir string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, fmt.Errorf("%s %w: %w", dir, errFolderUnchecked, err)
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if missingFolder(err) {
		return 0, fmt.Errorf("%w: %s is not there", ErrProgramsMissing, dir)
	}
	if err != nil {
		return 0, fmt.Errorf("%s %w: %w", dir, errFolderUnchecked, err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s %w: %w", dir, errFolderUnchecked, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%w: %s is a link or junction", ErrProgramsLink, dir)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%w: %s %w", ErrProgramsLink, dir, errProgramsNotFolder)
	}
	return h, nil
}

// missingFolder says whether err is Windows' answer that a folder is not
// there, as an error code or as the HRESULT a shell call gives for it
// (compared in its low 32 bits, all an HRESULT has).
func missingFolder(err error) bool {
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return true
	}
	var e syscall.Errno
	return errors.As(err, &e) && (uint32(e) == 0x80070002 || uint32(e) == 0x80070003)
}

// checkProgramsLevel checks one folder of checkShortcutsParent's walk, by
// one handle that follows no link: a folder, not a link, that no one but
// an administrator holds rights on (what says what they would allow).
func checkProgramsLevel(dir string, rights uint32, what string) error {
	h, err := openProgramsLevel(dir)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s %w (its access): %w", dir, errFolderUnchecked, err)
	}
	if err := admincheck.AdminOnly(sd, rights); err != nil {
		if errors.Is(err, admincheck.ErrUnreadable) {
			return fmt.Errorf("%s %w: %w", dir, errFolderUnchecked, err)
		}
		return fmt.Errorf("%w: %s lets someone other than an administrator %s (%v)", ErrProgramsFolder, dir, what, err)
	}
	return nil
}

// openNoLinkFolder opens path as a folder, never through a link, with
// READ_CONTROL and extra, sharing no delete (so it can't be moved or
// removed while it is held), and refuses a link or a file.
func openNoLinkFolder(path string, extra uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|fileTraverse|extra, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, fmt.Errorf("%s %w: %w", path, errFolderUnchecked, err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%s %w: %w", path, errFolderUnchecked, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("%w: %s is a link or not a folder", ErrSharedFolder, path)
	}
	return h, nil
}

// holdShortcuts checks the folders above the VettID folder in the Start
// menu (checkShortcutsParent), opens it (with DELETE, so it can be
// removed through this handle), checks that only an administrator can
// change it, and holds it: while it is held it can't be moved or
// replaced, so names in it are its own.
func holdShortcuts(folder string) (windows.Handle, error) {
	if err := checkShortcutsParent(filepath.Dir(folder)); err != nil {
		return 0, err
	}
	h, err := openNoLinkFolder(folder, windows.DELETE)
	if err != nil {
		return 0, err
	}
	if err := shortcutsFolderCheck(folder, h); err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}

// shortcutsFolderCheck checks the held VettID folder h as one only an
// administrator can change (a test seam).
var shortcutsFolderCheck = func(folder string, h windows.Handle) error {
	return folderRefusal(folder, checkFolderHandle(h, false))
}

// holdShortcutsFolder makes the VettID folder in the Start menu if it is
// not there, with an access list of its own (Administrators and SYSTEM
// change it, Users read it), after checking the folders above it, and
// holds it (holdShortcuts, which checks them again). made: this call
// made it.
func holdShortcutsFolder(folder string) (h windows.Handle, made bool, err error) {
	if err := checkShortcutsParent(filepath.Dir(folder)); err != nil {
		return 0, false, err
	}
	if made, err = makeFolder(folder, sharedFolderSDDL, false); err != nil {
		return 0, false, err
	}
	if h, err = holdShortcuts(folder); err != nil {
		if made {
			err = withCleanup(err, removeIfThere(folder))
		}
		return 0, false, err
	}
	return h, made, nil
}

// checkShortcutFile checks the shortcut at path, not through a link, as
// only an administrator can change it (a test seam).
var checkShortcutFile = func(path string) error {
	h, err := openNoLink(path)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := adminOnlyFile(h); err != nil {
		return fmt.Errorf("the shortcut %s: %w", path, err)
	}
	return nil
}

// madeShortcuts is what makeShortcuts made, for removeShortcuts.
type madeShortcuts struct {
	folder     string
	madeFolder bool
	files      []string
}

// makeShortcuts makes pairing n's shortcuts, refusing any that is there.
// What it made is returned, for removeShortcuts, also when it fails.
func makeShortcuts(n, programDir string) (m madeShortcuts, err error) {
	folder, err := shortcutsFolder()
	if err != nil {
		return m, err
	}
	cuts, err := shortcutsFor(n, programDir, folder)
	if err != nil {
		return m, err
	}
	h, madeFolder, err := holdShortcutsFolder(folder)
	if err != nil {
		return m, err
	}
	defer windows.CloseHandle(h)
	m = madeShortcuts{folder: folder, madeFolder: madeFolder}
	for _, c := range cuts {
		// Made new (CREATE_NEW): a file there already, ERROR_FILE_EXISTS,
		// is not this attempt's, and stays; nothing is left of a write
		// that fails.
		if err := writeNewWithAccess(c.path, c.b, shortcutSDDL); err != nil {
			return m, fmt.Errorf("writing %s: %w", c.path, err)
		}
		m.files = append(m.files, c.path)
		// Checked by handle, apart from its making: a file this attempt
		// made and then refused is removed with the rest.
		if err := checkShortcutFile(c.path); err != nil {
			return m, err
		}
	}
	return m, nil
}

// removeShortcuts removes the shortcuts made, by their names in the
// held folder, and the folder if it was made and is empty, through its
// handle.
func removeShortcuts(m madeShortcuts) error {
	if !m.madeFolder && len(m.files) == 0 {
		return nil
	}
	h, err := holdShortcuts(m.folder)
	if err != nil {
		return fmt.Errorf("the Start menu folder %s was not touched: %w", m.folder, err)
	}
	defer windows.CloseHandle(h)
	var errs []error
	for i := len(m.files) - 1; i >= 0; i-- {
		if _, err := removeInHeld(h, filepath.Base(m.files[i])); err != nil {
			errs = append(errs, fmt.Errorf("removing %s: %w", m.files[i], err))
		}
	}
	if m.madeFolder && len(errs) == 0 {
		if err := removeHeldFolder(h); err != nil {
			errs = append(errs, fmt.Errorf("removing %s: %w", m.folder, err))
		}
	}
	return errors.Join(errs...)
}

// removeInHeld removes name, a file or a link (never what it points to),
// from the held folder dh; gone is false when it was not there.
func removeInHeld(dh windows.Handle, name string) (gone bool, err error) {
	h, err := openRelative(dh, name)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)
	// FILE_DISPOSITION_DELETE | POSIX_SEMANTICS: the name goes at once.
	flags := uint32(0x1 | 0x2)
	if err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&flags)), 4); err != nil {
		return false, err
	}
	return true, nil
}

// removeHeldFolder removes the held folder h if it is empty
// (ERROR_DIR_NOT_EMPTY otherwise).
func removeHeldFolder(h windows.Handle) error {
	flags := uint32(0x1 | 0x2)
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&flags)), 4)
}

// errShortcutUnchecked: a shortcut was written again, but the check of
// the file in place failed.
var errShortcutUnchecked = errors.New("written again, but its check in place failed")

// RefreshShortcuts writes pairing n's shortcuts again, both of them, for
// an upgrade or a repair: each written as <name>.new and moved over the
// one there, whatever is there (what a shortcut runs is its item ID
// list, which a compare of its text would miss). It reports what it
// wrote.
func RefreshShortcuts(n, programDir string) ([]string, error) {
	folder, err := shortcutsFolder()
	if err != nil {
		return nil, err
	}
	cuts, err := shortcutsFor(n, programDir, folder)
	if err != nil {
		return nil, err
	}
	h, _, err := holdShortcutsFolder(folder)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	var put []string
	for i, c := range cuts {
		next := c.path + ".new"
		if _, err := removeInHeld(h, filepath.Base(next)); err != nil {
			return put, fmt.Errorf("removing %s: %w", next, err)
		}
		if err := writeNewWithAccess(next, c.b, shortcutSDDL); err != nil {
			return put, fmt.Errorf("writing %s: %w", next, err)
		}
		if err := checkShortcutFile(next); err != nil {
			_, rerr := removeInHeld(h, filepath.Base(next))
			return put, withCleanup(err, rerr)
		}
		if err := renameOver(next, c.path); err != nil {
			_, rerr := removeInHeld(h, filepath.Base(next))
			return put, withCleanup(err, rerr)
		}
		put = append(put, c.path)
		if err := checkShortcutFile(c.path); err != nil {
			err = fmt.Errorf("%w: %s: %w", errShortcutUnchecked, c.path, err)
			for _, r := range cuts[i+1:] {
				err = fmt.Errorf("%w; %s was not written again", err, r.path)
			}
			return put, err
		}
	}
	return put, nil
}

// uninstallShortcuts removes pairing n's shortcuts, by their names in
// the held VettID folder, and that folder once no other pairing's are in
// it, naming what is left.
func uninstallShortcuts(n string, u *Uninstalled) {
	folder, err := shortcutsFolder()
	if err != nil {
		u.Left = append(u.Left, fmt.Sprintf("the Start menu shortcuts (%v)", err))
		return
	}
	if _, err := os.Lstat(folder); errors.Is(err, os.ErrNotExist) {
		return
	}
	h, err := holdShortcuts(folder)
	if err != nil {
		u.Left = append(u.Left, fmt.Sprintf("the Start menu shortcuts in %s (%v, so nothing in it was touched)", folder, err))
		return
	}
	defer windows.CloseHandle(h)
	for _, p := range shortcutPaths(n, folder) {
		for _, f := range []string{p + ".new", p} {
			gone, err := removeInHeld(h, filepath.Base(f))
			if err != nil {
				u.Left = append(u.Left, fmt.Sprintf("%s (%v)", f, err))
				continue
			}
			if gone && f == p {
				u.Removed = append(u.Removed, "the Start menu shortcut "+p)
			}
		}
	}
	// Another pairing's shortcuts keep it.
	if err := removeHeldFolder(h); err == nil {
		u.Removed = append(u.Removed, "the Start menu folder "+folder)
	} else if !errors.Is(err, windows.ERROR_DIR_NOT_EMPTY) {
		u.Left = append(u.Left, fmt.Sprintf("the Start menu folder %s (%v)", folder, err))
	}
}
