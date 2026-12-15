package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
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

// shortcutsFolder is the Start menu's VettID folder, shared by every
// user: %ProgramData%\Microsoft\Windows\Start Menu\Programs\VettID.
func shortcutsFolder() (string, error) {
	p, err := knownFolder(windows.FOLDERID_CommonPrograms)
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

// holdShortcutsFolder makes the VettID folder in the Start menu if it is
// not there, with an access list of its own (Administrators and SYSTEM
// change it, Users read it; the shared programs folder above it lets some
// accounts delete what is in it), checks that only an administrator can
// change it, and holds it open. made: this call made it.
func holdShortcutsFolder(folder string) (h windows.Handle, made bool, err error) {
	// The folder above, as Windows made it: a folder, not a link. Its own
	// access list is Windows'.
	if err := notLink(filepath.Dir(folder)); err != nil {
		return 0, false, err
	}
	if made, err = makeFolder(folder, sharedFolderSDDL, false); err != nil {
		return 0, false, err
	}
	if h, err = holdFolder(folder, false); err != nil {
		if made {
			err = withCleanup(err, removeIfThere(folder))
		}
		return 0, false, err
	}
	return h, made, nil
}

// makeShortcuts makes pairing n's shortcuts, refusing any that is there.
// What it made is returned, for removeShortcuts, also when it fails.
func makeShortcuts(n, programDir string) (madeFolder bool, made []string, err error) {
	folder, err := shortcutsFolder()
	if err != nil {
		return false, nil, err
	}
	cuts, err := shortcutsFor(n, programDir, folder)
	if err != nil {
		return false, nil, err
	}
	h, madeFolder, err := holdShortcutsFolder(folder)
	if err != nil {
		return false, nil, err
	}
	defer windows.CloseHandle(h)
	for _, c := range cuts {
		// Made new, as the program's files are: owned by Administrators,
		// the folder's list inherited.
		if err := writeNewWithAccess(c.path, c.b, ownedByAdministrators); err != nil {
			return madeFolder, made, err
		}
		made = append(made, c.path)
	}
	return madeFolder, made, nil
}

// removeShortcuts removes the shortcuts made, and the folder if it was
// made and is empty.
func removeShortcuts(madeFolder bool, made []string) error {
	var errs []error
	for i := len(made) - 1; i >= 0; i-- {
		errs = append(errs, removeIfThere(made[i]))
	}
	if madeFolder && len(made) > 0 {
		errs = append(errs, removeIfThere(filepath.Dir(made[0])))
	}
	return errors.Join(errs...)
}

// RefreshShortcuts puts back pairing n's shortcuts where they are missing
// or do something else (another target, arguments, folder, comment, or
// not run as an administrator; a file not in the shape the installer
// writes), for an upgrade or a repair: each written as <name>.new and
// moved over the one there. It reports what it put back.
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
	for _, c := range cuts {
		// One that does the same is kept: its item ID list may differ
		// only by the program file's size and times.
		if old, err := readNoLink(c.path); err == nil {
			if l, err := parseLink(old); err == nil && sameLink(l, c.link) {
				continue
			}
		}
		next := c.path + ".new"
		if err := removeIfThere(next); err != nil {
			return put, err
		}
		if err := writeNewWithAccess(next, c.b, ownedByAdministrators); err != nil {
			return put, err
		}
		if err := renameOver(next, c.path); err != nil {
			return put, withCleanup(err, removeIfThere(next))
		}
		put = append(put, c.path)
	}
	return put, nil
}

// uninstallShortcuts removes pairing n's shortcuts, and the VettID folder
// once no other pairing's are in it, naming what is left.
func uninstallShortcuts(n string, u *Uninstalled) {
	folder, err := shortcutsFolder()
	if err != nil {
		u.Left = append(u.Left, fmt.Sprintf("the Start menu shortcuts (%v)", err))
		return
	}
	if _, err := os.Lstat(folder); errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := notLink(folder); err != nil {
		u.Left = append(u.Left, fmt.Sprintf("the Start menu shortcuts in %s (%v, so nothing in it was touched)", folder, err))
		return
	}
	for _, p := range shortcutPaths(n, folder) {
		for _, f := range []string{p + ".new", p} {
			if _, err := os.Lstat(f); errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err := os.Remove(f); err != nil {
				u.Left = append(u.Left, fmt.Sprintf("%s (%v)", f, err))
				continue
			}
			if f == p {
				u.Removed = append(u.Removed, "the Start menu shortcut "+p)
			}
		}
	}
	// Another pairing's shortcuts keep it.
	if err := os.Remove(folder); err == nil {
		u.Removed = append(u.Removed, "the Start menu folder "+folder)
	} else if !errors.Is(err, windows.ERROR_DIR_NOT_EMPTY) {
		u.Left = append(u.Left, fmt.Sprintf("the Start menu folder %s (%v)", folder, err))
	}
}
