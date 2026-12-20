//go:build !linux

package polkitscan

import "errors"

// OSSource is not available off Linux: polkit's folders are read only
// there, and the answer is "could not read" (Undecided).
type OSSource struct{}

var errUnsupported = errors.New("polkitscan: reading polkit's folders is for Linux")

// OpenDir implements Source.
func (OSSource) OpenDir(string) (Folder, error) { return nil, errUnsupported }
