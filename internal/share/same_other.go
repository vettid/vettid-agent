//go:build !windows

package share

// sameFolder: paths are compared byte for byte.
func sameFolder(a, b string) bool { return a == b }
