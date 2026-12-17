//go:build !windows && !linux

package run

import "fmt"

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
