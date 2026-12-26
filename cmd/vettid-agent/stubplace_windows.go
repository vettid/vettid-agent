//go:build windows

package main

import (
	"errors"
	"fmt"
	"io/fs"

	"golang.org/x/sys/windows"
)

// placeBundle gives the downloaded file at part the name final, in one
// step, only if final is free (MoveFileEx without
// MOVEFILE_REPLACE_EXISTING, nor MOVEFILE_COPY_ALLOWED: both are in one
// folder). The file never has two names, so a download of the same
// bundle at the same moment, or after a stop, finds it with one. A name
// taken answers an error that is fs.ErrExist.
func placeBundle(part, final string) error {
	from, err := windows.UTF16PtrFromString(part)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(final)
	if err != nil {
		return err
	}
	switch err := windows.MoveFileEx(from, to, 0); {
	case err == nil:
		return nil
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS), errors.Is(err, windows.ERROR_FILE_EXISTS):
		return fmt.Errorf("%w: %v", fs.ErrExist, err)
	default:
		return err
	}
}
