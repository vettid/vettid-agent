package share

import (
	"errors"
	"runtime"
	"testing"
)

// A function that ends without returning (Goexit runs the deferred calls
// as a panic does, without ending the test) is an error, never success;
// a return gives its own error, nil included.
func TestOnOwnGoroutine(t *testing.T) {
	if err := onOwnGoroutine(func() error { runtime.Goexit(); return nil }); !errors.Is(err, errNotReturned) {
		t.Errorf("Goexit: %v, want errNotReturned", err)
	}
	if err := onOwnGoroutine(func() error { return nil }); err != nil {
		t.Errorf("return nil: %v", err)
	}
	e := errors.New("x")
	if err := onOwnGoroutine(func() error { return e }); err != e {
		t.Errorf("return e: %v", err)
	}
}
