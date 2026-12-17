//go:build linux

package runhelper

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A connection the client gives up on (the helper says it could not start,
// or says nothing in time) is closed, not left open.
func TestClientClosesWhenItGivesUp(t *testing.T) {
	a, b := connPair(t)
	hc := NewConn(b)
	_ = hc.Send(Message{Type: TypeError, Code: CodeWord(CodeHelperNotReady)})
	_, err := newClient(context.Background(), a)
	var se *StartError
	if !errors.As(err, &se) {
		t.Fatalf("%v", err)
	}
	_ = hc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := hc.Read(); err == nil {
		t.Error("the helper's side still reads a message: the socket was not closed")
	}

	a, b = connPair(t)
	hc = NewConn(b)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := newClient(ctx, a); err == nil || err.Error() != "the run helper did not answer" {
		t.Fatalf("%v", err)
	}
	_ = hc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := hc.Read(); err == nil {
		t.Error("a client that gave up after the wait left its socket open")
	}
}
