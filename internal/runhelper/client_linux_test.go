//go:build linux

package runhelper

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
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
	if _, _, err := hc.Read(); !errors.Is(err, io.EOF) {
		t.Errorf("the socket was not closed: %v", err)
	}

	a, b = connPair(t)
	hc = NewConn(b)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := newClient(ctx, a); err == nil || err.Error() != "the run helper did not answer" {
		t.Fatalf("%v", err)
	}
	_ = hc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := hc.Read(); !errors.Is(err, io.EOF) {
		t.Errorf("a client that gave up after the wait left its socket open: %v", err)
	}
}

// A start the helper refuses before it admits it is answered with the
// error and then `ended`: the run's messages are all delivered, the run is
// then forgotten and its channel ends.
func TestClientRefusedStartEnds(t *testing.T) {
	a, b := connPair(t)
	hc := NewConn(b)
	for i := 1; i <= 2; i++ {
		clean := true
		_ = hc.Send(Message{Type: TypeSlot, Slot: i, Clean: &clean})
	}
	c, err := newClient(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	run, err := c.Check()
	if err != nil {
		t.Fatal(err)
	}
	_ = hc.SetDeadline(time.Now().Add(5 * time.Second))
	got, _, err := hc.Read()
	if err != nil || got.Type != TypeCheck {
		t.Fatalf("%+v %v", got, err)
	}
	clean := true
	_ = hc.Send(Message{Type: TypeError, Run: run.ID, Code: CodeWord(CodeBadRequest)})
	_ = hc.Send(Message{Type: TypeEnded, Run: run.ID, Clean: &clean})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m1, err1 := run.Next(ctx)
	m2, err2 := run.Next(ctx)
	if err1 != nil || err2 != nil || m1.Type != TypeError || m2.Type != TypeEnded {
		t.Fatalf("%+v %v / %+v %v", m1, err1, m2, err2)
	}
	if _, err := run.Next(ctx); !errors.Is(err, ErrClosed) {
		t.Errorf("after ended: %v", err)
	}
	c.mu.Lock()
	n := len(c.runs)
	c.mu.Unlock()
	if n != 0 {
		t.Errorf("%d runs still held", n)
	}
}

// A whole connect, the dial's retries and the wait for the helper's word
// together, is bounded by ten seconds.
func TestConnectContextIsTenSeconds(t *testing.T) {
	ctx, cancel := connectContext(context.Background())
	defer cancel()
	dl, ok := ctx.Deadline()
	if !ok {
		t.Fatal("no deadline")
	}
	if d := time.Until(dl); d > 10*time.Second || d < 9*time.Second {
		t.Errorf("the bound is %v", d)
	}
}

// A connection that the reader ended (the helper closed it) is closed on
// this side as well.
func TestClientReaderEndClosesTheSocket(t *testing.T) {
	a, b := connPair(t)
	hc := NewConn(b)
	for i := 1; i <= 2; i++ {
		clean := true
		_ = hc.Send(Message{Type: TypeSlot, Slot: i, Clean: &clean})
	}
	c, err := newClient(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	hc.Close()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader did not end")
	}
	if err := c.conn.c.SetDeadline(time.Now()); err == nil {
		t.Error("the connection is still open after the reader ended")
	}
}

// ConnectTo bounds the dial and the wait for the helper's word together:
// the dial gets the connect's context, and a helper that never speaks ends
// the connect at that bound with the not-answering error.
func TestConnectToUsesTheWholeConnectBound(t *testing.T) {
	a, b := connPair(t)
	defer b.Close()
	old := dialRootSocket
	t.Cleanup(func() { dialRootSocket = old })
	var deadline time.Time
	dialRootSocket = func(ctx context.Context, path string, gid uint32) (*net.UnixConn, error) {
		deadline, _ = ctx.Deadline()
		return a, nil
	}
	parent, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := ConnectTo(parent, "/x", 1)
	// Its time ran out: ErrNoAnswer, with its text, and a DeadlineExceeded.
	if !errors.Is(err, ErrNoAnswer) || !errors.Is(err, context.DeadlineExceeded) || err.Error() != "the run helper did not answer" {
		t.Fatalf("a helper that never speaks: %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("the connect took %v", time.Since(start))
	}
	if deadline.IsZero() {
		t.Error("the dial had no deadline")
	}
	// Without a nearer parent the bound is connectWait.
	dialRootSocket = func(ctx context.Context, path string, gid uint32) (*net.UnixConn, error) {
		deadline, _ = ctx.Deadline()
		return nil, errors.New("stop")
	}
	_, _ = ConnectTo(context.Background(), "/x", 1)
	if d := time.Until(deadline); d > connectWait || d < connectWait-time.Second {
		t.Errorf("the dial's bound is %v", d)
	}
}

// A run's cleanup lets go of its own registration only: a later
// registration of the same id is not touched.
func TestClientForgetsOnlyItsOwnRegistration(t *testing.T) {
	a, b := connPair(t)
	hc := NewConn(b)
	for i := 1; i <= 2; i++ {
		clean := true
		_ = hc.Send(Message{Type: TypeSlot, Slot: i, Clean: &clean})
	}
	c, err := newClient(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r1, err := c.register("same")
	if err != nil {
		t.Fatal(err)
	}
	r1.Done()
	r2, err := c.register("same")
	if err != nil {
		t.Fatal(err)
	}
	r1.Done()
	c.forget(r1)
	c.mu.Lock()
	cur := c.runs["same"]
	c.mu.Unlock()
	if cur != r2.ch {
		t.Error("a finished run's cleanup dropped a later registration of its id")
	}
	r2.Done()
	c.mu.Lock()
	n := len(c.runs)
	c.mu.Unlock()
	if n != 0 {
		t.Errorf("%d runs still held", n)
	}
}

// An `admin` message with a detail crosses the real Conn and Client: the
// client's reader does not end the connection, and the run gets the message
// as it was sent.
func TestClientDeliversAnAdminDetail(t *testing.T) {
	a, b := connPair(t)
	hc := NewConn(b)
	for i := 1; i <= 2; i++ {
		clean := true
		_ = hc.Send(Message{Type: TypeSlot, Slot: i, Clean: &clean})
	}
	c, err := newClient(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	run, err := c.Check()
	if err != nil {
		t.Fatal(err)
	}
	_ = hc.SetDeadline(time.Now().Add(5 * time.Second))
	if got, _, err := hc.Read(); err != nil || got.Type != TypeCheck {
		t.Fatalf("%+v %v", got, err)
	}
	sent := Message{Type: TypeAdmin, Run: run.ID, Gen: 2, Result: AdminNotChecked,
		Reasons: []string{checker.CodeGroupsDiffer}, Detail: "pid 7 (sleep)"}
	if err := hc.Send(sent); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := run.Next(ctx)
	if err != nil || got.Detail != "pid 7 (sleep)" || got.Gen != 2 || got.Result != AdminNotChecked {
		t.Fatalf("%+v %v", got, err)
	}
	if !c.Alive() {
		t.Error("the connection ended")
	}
}
