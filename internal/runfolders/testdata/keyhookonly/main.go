//go:build windows

// keyhookonly calls runfolders.SetKeyBeforeDelete: it builds only with
// the runtest tag (runslots' TestSeamsOnlyWithTag).
package main

import "github.com/vettid/vettid-agent/internal/runfolders"

func main() {
	runfolders.SetKeyBeforeDelete(func() {})
}
