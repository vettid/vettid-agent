//go:build windows

package share

import "strings"

// sameFolder: Windows paths are compared without regard to case.
func sameFolder(a, b string) bool { return strings.EqualFold(a, b) }

// under reports whether child is a folder inside parent, at any depth.
func under(child, parent string) bool {
	p := strings.TrimSuffix(parent, `\`) + `\`
	return len(child) > len(p) && strings.EqualFold(child[:len(p)], p)
}
