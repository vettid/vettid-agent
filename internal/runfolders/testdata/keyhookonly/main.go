//go:build windows

// keyhookonly calls runfolders.SetKeyBeforeDelete outside a test binary,
// where it must panic (TestSetKeyBeforeDeleteTestsOnly).
package main

import "github.com/vettid/vettid-agent/internal/runfolders"

func main() {
	runfolders.SetKeyBeforeDelete(func() {})
}
