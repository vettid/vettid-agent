package filexfer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestRequestLineWithinStall: a channel that sends no request line is
// answered bad_request within Stall; nothing waits for ever on it.
func TestRequestLineWithinStall(t *testing.T) {
	s, c := newStore(t)
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	rec := &deadlines{conn: a}
	// The deadline is read from the store's clock.
	c.t = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	old := Stall
	Stall = 200 * time.Millisecond
	t.Cleanup(func() { Stall = old })
	done := make(chan error, 1)
	go func() { done <- s.Serve(rec, alice) }()
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(b).ReadString('\n')
	if err != nil || !strings.Contains(line, `"error":"bad_request"`) {
		t.Fatalf("with no request: %q, %v", line, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	got := rec.set()
	if len(got) < 2 || !got[0].Equal(c.t.Add(Stall)) || !got[1].IsZero() {
		t.Fatalf("read deadlines set %v; want the store's now plus Stall (%v), then none", got, c.t.Add(Stall))
	}
}

// deadlines records the read deadlines set on a conn.
type deadlines struct {
	conn net.Conn
	mu   sync.Mutex
	got  []time.Time
}

func (d *deadlines) Read(p []byte) (int, error)       { return d.conn.Read(p) }
func (d *deadlines) Write(p []byte) (int, error)      { return d.conn.Write(p) }
func (d *deadlines) SetWriteDeadline(time.Time) error { return nil }
func (d *deadlines) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	d.got = append(d.got, t)
	d.mu.Unlock()
	// The store's clock stands still: the pipe gets a real deadline
	// instead, so the read ends.
	if !t.IsZero() {
		t = time.Now().Add(100 * time.Millisecond)
	}
	return d.conn.SetReadDeadline(t)
}

func (d *deadlines) set() []time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.got)
}

// blockedReader gives its first byte, then waits until released.
type blockedReader struct {
	started chan struct{}
	release chan struct{}
	first   bool
}

func (r *blockedReader) Read(p []byte) (int, error) {
	if !r.first {
		r.first = true
		close(r.started)
		p[0] = 'x'
		return 1, nil
	}
	<-r.release
	return 0, io.ErrUnexpectedEOF
}

// underWay is the one reference in s whose file isn't whole yet.
func underWay(t *testing.T, s *Store) string {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for ref, e := range s.files {
		if e.path == "" {
			return ref
		}
	}
	t.Fatal("no file under way")
	return ""
}

// TestNotUsableUnderWay: a file still being written can't be taken (an
// upload) or sent (a fetched bundle), even by its own user with its
// reference: only a whole file is handed over.
func TestNotUsableUnderWay(t *testing.T) {
	s, _ := newStore(t)
	up := &blockedReader{started: make(chan struct{}), release: make(chan struct{})}
	upDone := make(chan error, 1)
	go func() {
		_, err := s.Receive(alice, 3, sha256.Sum256([]byte("xyz")), up)
		upDone <- err
	}()
	<-up.started
	ref := underWay(t, s)
	if _, err := s.Take(ref, alice); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("taking an upload under way: %v", err)
	}
	close(up.release)
	<-upDone

	down := &blockedReader{started: make(chan struct{}), release: make(chan struct{})}
	downDone := make(chan error, 1)
	go func() {
		_, err := s.OfferFile(context.Background(), alice, down, 3)
		downDone <- err
	}()
	<-down.started
	ref = underWay(t, s)
	if d, err := s.Send(ref, alice); !errors.Is(err, ErrUnknownRef) {
		if d != nil {
			d.Close()
		}
		t.Fatalf("sending a fetched bundle under way: %v", err)
	}
	close(down.release)
	<-downDone

	// Whole, the same are handed over.
	body := []byte("xyz")
	r, err := s.Receive(alice, 3, sha256.Sum256(body), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if tk, err := s.Take(r, alice); err != nil {
		t.Fatalf("a whole upload: %v", err)
	} else {
		tk.Release()
	}
}
