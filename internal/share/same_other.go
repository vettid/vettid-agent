//go:build !windows

package share

import "strings"

// sameFolder: paths are compared byte for byte.
func sameFolder(a, b string) bool { return a == b }

// under reports whether child is a folder inside parent, at any depth.
func under(child, parent string) bool {
	p := strings.TrimSuffix(parent, "/") + "/"
	return strings.HasPrefix(child, p) && len(child) > len(p)
}
