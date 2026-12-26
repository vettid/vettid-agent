//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// openBundle opens the push's bundle at path for reading: an absolute
// path; the file itself, never a symbolic link (O_NOFOLLOW); a regular
// file with one name only, checked on the open handle. O_NONBLOCK keeps
// a FIFO from holding the open.
func openBundle(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return nil, errBundleForm("the bundle's path is not absolute")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, errBundleForm("the bundle is a link; give the file itself")
		}
		return nil, errBundleForm("the bundle can't be opened")
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, errBundleForm("the bundle is not a regular file")
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	switch {
	case st == nil || !fi.Mode().IsRegular():
		f.Close()
		return nil, errBundleForm("the bundle is not a regular file")
	case uint64(st.Nlink) != 1:
		f.Close()
		return nil, errBundleForm("the bundle has more than one name (a hard link); give a file of its own")
	}
	return f, nil
}
