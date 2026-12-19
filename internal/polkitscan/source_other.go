//go:build !linux

package polkitscan

import "errors"

// OSSource is not available off Linux: polkit's folders are read only
// there, and the answer is "could not read" (Undecided).
type OSSource struct{}

var errUnsupported = errors.New("polkitscan: reading polkit's folders is for Linux")

// ReadDir implements Source.
func (OSSource) ReadDir(string) ([]string, error) { return nil, errUnsupported }

// ReadFile implements Source.
func (OSSource) ReadFile(string, string, int) ([]byte, error) { return nil, errUnsupported }
