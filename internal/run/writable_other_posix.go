//go:build !windows && !linux

package run

import (
	"fmt"
	"io/fs"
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

// dirAttribute reports whether a folder listing's entry is a folder,
// from the listing's type; any link counts as one, so it is checked
// rather than passed by.
func dirAttribute(e fs.DirEntry) (bool, error) {
	return e.IsDir() || e.Type()&fs.ModeSymlink != 0, nil
}
