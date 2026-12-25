//go:build !windows && !linux

package run

import (
	"fmt"
	"os"
)

// adminOnlyLevel is the separate-account rule for one level. It is built
// for Windows and Linux only: nothing sets serviceRules elsewhere, and a
// walk that reached this would refuse rather than pass.
func adminOnlyLevel(dir string, _ bool) error {
	return fmt.Errorf("can't be checked: the separate-account rule is built for Windows and Linux only")
}

// folderEntries is the separate-account check of a program's folder,
// built for Windows and Linux only: it refuses rather than passes.
func folderEntries(dir string) error {
	return fmt.Errorf("the program's folder %s can't be checked: the separate-account rule is built for Windows and Linux only", dir)
}

// installEntries is the strict check of an install folder's files, built
// for Windows and Linux only: it refuses rather than passes.
func installEntries(dir string) error {
	return fmt.Errorf("the folder %s can't be checked: the separate-account rule is built for Windows and Linux only", dir)
}

// dirAttribute reports whether the entry at p is a folder; any link
// counts as one, so it is checked rather than passed by.
func dirAttribute(p string) (bool, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return false, err
	}
	return fi.IsDir() || fi.Mode()&os.ModeSymlink != 0, nil
}
