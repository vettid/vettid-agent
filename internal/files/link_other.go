//go:build !windows

package files

import "io/fs"

// isLink says whether p (fi from os.Lstat) is a symbolic link.
func isLink(_ string, fi fs.FileInfo) (bool, error) {
	return fi.Mode()&fs.ModeSymlink != 0, nil
}
