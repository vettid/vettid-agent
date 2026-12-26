//go:build runtest

package gittransfer

// AllowLocalHTTP lets t reach a test server at http://127.0.0.1:<port>,
// the runtest build's end-to-end transfer only: absent from every other
// build (scripts/check-release-binaries refuses a tagged binary).
func AllowLocalHTTP(t *Transfer) { t.allowHTTP = true }
