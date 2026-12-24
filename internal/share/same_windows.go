//go:build windows

package share

import "strings"

// sameFolder: Windows paths are compared without regard to case.
func sameFolder(a, b string) bool { return strings.EqualFold(a, b) }
