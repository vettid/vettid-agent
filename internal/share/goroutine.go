package share

import "errors"

// errNotReturned is what onOwnGoroutine gives when its function ended
// without returning (a panic, or runtime.Goexit).
var errNotReturned = errors.New("the work ended without returning, so it is not known to be done")

// onOwnGoroutine runs fn on a goroutine of its own and gives its error.
// The error starts as errNotReturned and only fn's return replaces it, so
// a panic or a Goexit inside fn never reaches the caller as success.
func onOwnGoroutine(fn func() error) error {
	done := make(chan error, 1)
	go func() {
		err := errNotReturned
		defer func() { done <- err }()
		err = fn()
	}()
	return <-done
}
