//go:build !windows

package share

import "errors"

// CheckFolder refuses every folder: shares are built for Windows only
// (AGENT-PLAN A5.5a; Linux comes with A5.6).
func CheckFolder(path string, own []string) error {
	return errors.New("shared folders are not built for this system")
}
