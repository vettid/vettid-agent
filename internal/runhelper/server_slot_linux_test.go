//go:build linux

package runhelper

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// setSlotHooks sets the teardown seams for one test.
func setSlotHooks(t *testing.T, freed, closed func()) {
	t.Helper()
	set := func(p *atomic.Pointer[func()], f func()) {
		if f == nil {
			p.Store(nil)
			return
		}
		p.Store(&f)
	}
	t.Cleanup(func() { set(&afterSlotFreed, nil); set(&afterConnClosed, nil) })
	set(&afterSlotFreed, freed)
	set(&afterConnClosed, closed)
}

// slotServer runs Serve on a socket whose peer is this process.
func slotServer(t *testing.T, h *Helper) (dial func() *Conn, done chan error) {
	t.Helper()
	h.cfg.Svc.ConnectorUID = uint32(os.Getuid())
	l := listenUnix(t)
	ctx, cancel := context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- h.Serve(ctx, l) }()
	t.Cleanup(func() { cancel(); <-done })
	dial = func() *Conn {
		uc, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { uc.Close() })
		c := NewConn(uc)
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		return c
	}
	return dial, done
}

// served reads the two slot messages of a served connection.
func served(c *Conn) error {
	for i := 0; i < 2; i++ {
		if _, _, err := c.Read(); err != nil {
			return err
		}
	}
	return nil
}

// drainToEOF reads until the helper closes the connection.
func drainToEOF(t *testing.T, c *Conn) {
	t.Helper()
	for {
		if _, _, err := c.Read(); err != nil {
			return
		}
	}
}

// The next connection is served at once after the helper has closed the
// last one, however long the last one's goroutine takes to return.
func TestNextConnectionServedAfterTheCloseAtOnce(t *testing.T) {
	var delayed atomic.Bool
	setSlotHooks(t, func() { time.Sleep(50 * time.Millisecond) }, func() {
		if delayed.CompareAndSwap(false, true) {
			time.Sleep(600 * time.Millisecond)
		}
	})
	h := testHelper(t)
	dial, _ := slotServer(t, h)
	c1 := dial()
	if err := served(c1); err != nil {
		t.Fatal(err)
	}
	// A message of the helper's own type ends the connection from the
	// helper's side.
	if err := c1.Send(Message{Type: TypeSlot, Slot: 1}); err != nil {
		t.Fatal(err)
	}
	drainToEOF(t, c1)
	start := time.Now()
	c2 := dial()
	if err := served(c2); err != nil {
		t.Fatalf("the next connection was refused after the close: %v", err)
	}
	if d := time.Since(start); d > 400*time.Millisecond {
		t.Errorf("the next connection was served after %v", d)
	}
}

// The end of an old connection, arriving while a new one is served, does
// not give the new one's place back: a third connection is still refused.
func TestOldConnectionsEndDoesNotFreeTheNewOnesPlace(t *testing.T) {
	hold := make(chan struct{})
	entered := make(chan struct{})
	var first sync.Once
	setSlotHooks(t, nil, func() {
		first.Do(func() { close(entered); <-hold })
	})
	h := testHelper(t)
	dial, _ := slotServer(t, h)
	c1 := dial()
	if err := served(c1); err != nil {
		t.Fatal(err)
	}
	_ = c1.Send(Message{Type: TypeSlot, Slot: 1})
	drainToEOF(t, c1)
	<-entered // c1's serveConn is held after its close
	c2 := dial()
	if err := served(c2); err != nil {
		t.Fatalf("the second connection was not served: %v", err)
	}
	refused := func(when string) {
		c := dial()
		if _, _, err := c.Read(); err == nil {
			t.Fatalf("a connection was served %s", when)
		}
	}
	refused("while the second was open")
	close(hold)
	time.Sleep(100 * time.Millisecond) // the old end reaches Serve
	refused("after the old connection's end")
	h.mu.Lock()
	holder := h.holder
	h.mu.Unlock()
	if holder == 0 {
		t.Fatal("the new connection's place was given back")
	}
	c2.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.mu.Lock()
		holder = h.holder
		h.mu.Unlock()
		if holder == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if holder != 0 {
		t.Fatal("the place was not given back at the new connection's end")
	}
}

// A token gives back its place once and only its own.
func TestFreeSlotIsByTheOwnerAndOnce(t *testing.T) {
	h := testHelper(t)
	h.holder, h.holderSeq = 1, 1
	h.freeSlot(2)
	if h.holder != 1 {
		t.Fatal("another token freed the place")
	}
	h.freeSlot(1)
	if h.holder != 0 {
		t.Fatal("the owner did not free the place")
	}
	h.holder, h.holderSeq = 2, 2 // the next owner
	h.freeSlot(1)                // the old owner again
	if h.holder != 2 {
		t.Fatal("the old owner freed the new owner's place")
	}
	h.freeSlot(0)
	if h.holder != 2 {
		t.Fatal("token 0 freed a place")
	}
}

// Every way out of serveConnHolding gives the place back before the socket
// is closed, and closes it.
func TestPlaceIsFreeBeforeTheCloseOnEveryExit(t *testing.T) {
	for _, tc := range []string{"connector closes", "bad message", "cancel", "shutdown after a hidden path", "panic"} {
		t.Run(tc, func(t *testing.T) {
			h := testHelper(t)
			var freed atomic.Bool
			var holderAtFree atomic.Uint64
			holderAtFree.Store(99)
			setSlotHooks(t, func() {
				freed.Store(true)
				h.mu.Lock()
				holderAtFree.Store(h.holder)
				h.mu.Unlock()
			}, nil)
			a, b := connPair(t)
			h.mu.Lock()
			h.holder, h.holderSeq = 1, 1
			h.mu.Unlock()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc == "panic" {
				old := afterIDState
				t.Cleanup(func() { afterIDState = old })
				afterIDState = func(*idSet, string) { panic("test panic") }
			}
			ended := make(chan any, 1)
			go func() {
				defer func() { ended <- recover() }()
				h.serveConnHolding(ctx, NewConn(a), 1)
			}()
			c := NewConn(b)
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if err := served(c); err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "connector closes":
				// Nothing of the helper's closing to observe from the
				// peer; its own close is the trigger.
				c.Close()
			case "bad message":
				_ = c.Send(Message{Type: TypeSlot, Slot: 1})
			case "cancel":
				cancel()
			case "shutdown after a hidden path":
				h.onHidden("test")
			case "panic":
				id, _ := NewRunID()
				_ = c.Send(Message{Type: TypeCheck, Run: id})
			}
			if tc != "connector closes" {
				drainToEOF(t, c) // the helper's close
				if !freed.Load() || holderAtFree.Load() != 0 {
					t.Fatalf("the close was seen with the place not free (freed %v, holder %d)", freed.Load(), holderAtFree.Load())
				}
				h.mu.Lock()
				got := h.holder
				h.mu.Unlock()
				if got != 0 {
					t.Fatalf("holder %d at the close", got)
				}
			}
			select {
			case r := <-ended:
				if (r != nil) != (tc == "panic") {
					t.Fatalf("recovered %v", r)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("serveConnHolding did not return")
			}
			if !freed.Load() || holderAtFree.Load() != 0 {
				t.Fatalf("the place was not given back (freed %v)", freed.Load())
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.holder != 0 {
				t.Fatalf("holder %d at the end", h.holder)
			}
		})
	}
}

// holderFreeWithin polls the helper's place until it is free, up to d.
func holderFreeWithin(h *Helper, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		h.mu.Lock()
		free := h.holder == 0
		h.mu.Unlock()
		if free {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// slowRetryHelper is a helper whose slot 1 is out of use (a stuck key) and
// whose idle retry blocks in the cleanup until the returned func is called.
func slowRetryHelper(t *testing.T) (h *Helper, entered chan struct{}, unblock func()) {
	t.Helper()
	h = testHelper(t)
	h.cfg.RetryEvery = 10 * time.Millisecond
	h.slots[0].reasons = []string{ReasonKeys}
	entered = make(chan struct{})
	block := make(chan struct{})
	var once, once2 sync.Once
	h.cfg.Cleaners[0].Keys = func() bool {
		once.Do(func() { close(entered) })
		<-block
		return false
	}
	unblock = func() { once2.Do(func() { close(block) }) }
	t.Cleanup(unblock)
	return h, entered, unblock
}

// A slot's idle retry that is slow does not keep the place: a connector
// that closed and dials again is served at once.
func TestSlowIdleRetryDoesNotRefuseTheNextConnection(t *testing.T) {
	h, entered, unblock := slowRetryHelper(t)
	dial, _ := slotServer(t, h)
	c1 := dial()
	if err := served(c1); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the idle retry did not start")
	}
	c1.Close()
	if !holderFreeWithin(h, 2*time.Second) {
		t.Fatal("the place was not given back while the idle retry was slow")
	}
	c2 := dial()
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	if err := served(c2); err != nil {
		t.Fatalf("the next connection was refused: %v", err)
	}
	unblock()
}

// A request sent after a hidden path, while the idle retry is slow, fails
// at once (the connection is closed) and is not left unanswered.
func TestRequestAfterAHiddenPathFailsAtOnceWhileTheIdleRetryIsSlow(t *testing.T) {
	h, entered, unblock := slowRetryHelper(t)
	dial, _ := slotServer(t, h)
	c1 := dial()
	if err := served(c1); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the idle retry did not start")
	}
	h.onHidden("test")
	// The connection ends by the hidden path; a request after that finds it
	// closed.
	time.Sleep(200 * time.Millisecond)
	id, _ := NewRunID()
	_ = c1.Send(Message{Type: TypeCheck, Run: id})
	start := time.Now()
	_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
	for {
		if _, _, err := c1.Read(); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("the request was left unanswered")
			}
			break
		}
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("the failure took %v", d)
	}
	unblock()
}

// The place is not given back while a goroutine of the connection that the
// teardown waits for (here the hidden-path watcher, held in the wait for a
// run's end) is still going.
func TestPlaceIsKeptWhileTheConnectionsWatcherGoes(t *testing.T) {
	h := testHelper(t)
	h.live.Add(1) // a run that has not ended
	released := false
	t.Cleanup(func() {
		if !released {
			h.live.Done()
		}
	})
	dial, _ := slotServer(t, h)
	c1 := dial()
	if err := served(c1); err != nil {
		t.Fatal(err)
	}
	h.onHidden("test") // the watcher waits in h.live.Wait()
	time.Sleep(100 * time.Millisecond)
	c1.Close()
	if holderFreeWithin(h, 300*time.Millisecond) {
		t.Fatal("the place was given back with the connection's watcher still going")
	}
	released = true
	h.live.Done()
	if !holderFreeWithin(h, 5*time.Second) {
		t.Fatal("the place was not given back after the watcher ended")
	}
}

// The place is given back only after the connection's runs and checks have
// ended.
func TestPlaceIsFreeOnlyAfterTheRunsHaveEnded(t *testing.T) {
	h := testHelper(t)
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	started := make(chan struct{})
	h.cfg.Admin = func(uint32) AdminResult {
		close(started)
		<-release
		return AdminResult{Result: AdminClear, Gen: 1}
	}
	dial, _ := slotServer(t, h)
	c1 := dial()
	if err := served(c1); err != nil {
		t.Fatal(err)
	}
	id, _ := NewRunID()
	if err := c1.Send(Message{Type: TypeCheck, Run: id}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the check did not start")
	}
	c1.Close()
	if holderFreeWithin(h, 300*time.Millisecond) {
		t.Fatal("the place was given back while a check was still going")
	}
	free()
	if !holderFreeWithin(h, 5*time.Second) {
		t.Fatal("the place was not given back after the check ended")
	}
}
