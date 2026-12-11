//go:build windows && runtest

package runstart

// The run packages' test seams, built only with the runtest tag, which
// no release build uses (scripts/check-release-binaries refuses a tagged
// binary). The run slots' tests build with it.

// PendingError is a refusal at step whose cleanup is pending, with retry
// as that cleanup (Finish). It is for the tests of what holds a refused
// start until its cleanup is done (the run slots); Start makes its own.
func PendingError(step string, err error, retry func() error) *Error {
	return &Error{Step: step, Pending: true, Err: err, retry: retry}
}
