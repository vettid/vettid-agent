//go:build windows && runtest

package runfolders

// The run packages' test seams, built only with the runtest tag, which
// no release build uses (scripts/check-release-binaries refuses a tagged
// binary). The run slots' tests build with it.

// SetKeyBeforeDelete sets a function run before a key/ removal's DELETE
// open (nil: none). It is for the tests of what a slot does with a key/
// replaced there (the run slots), as runstart.PendingError is.
func SetKeyBeforeDelete(f func()) { keyBeforeDelete = f }
