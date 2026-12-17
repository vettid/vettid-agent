//go:build windows

package syscred

import "errors"

// There is no systemd on Windows: nothing here can seal.

var errNoSystemd = errors.New("systemd credentials are for Linux")

func checkToolOwner(string) error { return errNoSystemd }

type realFS struct{}

func (realFS) Remove(string) error         { return errNoSystemd }
func (realFS) OpenOld(string) (Old, error) { return nil, errNoSystemd }
func (realFS) CheckNew(string) error       { return errNoSystemd }
func (realFS) Rename(_, _ string) error    { return errNoSystemd }
func (realFS) SyncDir(string) error        { return errNoSystemd }
