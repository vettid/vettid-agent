package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/filexfer"
)

// connectAs hands the host a client of op whose token user is user.
func (th *testHost) connectAs(t *testing.T, op channel.Op, user string) *fakeClient {
	t.Helper()
	server, client := net.Pipe()
	fc := &fakeClient{Conn: client, answer: make(chan string, 1), closed: make(chan struct{})}
	var once sync.Once
	closeS := func() error {
		once.Do(func() { close(fc.closed) })
		return server.Close()
	}
	c := &hostConn{rw: server, op: op, user: user,
		accept: func() error { fc.answer <- "accept"; return nil },
		refuse: func(err error) error {
			fc.answer <- err.Error()
			return closeS()
		},
		close:       closeS,
		setDeadline: server.SetDeadline,
	}
	select {
	case th.clients <- c:
	case <-time.After(5 * time.Second):
		t.Fatal("the host took no client")
	}
	t.Cleanup(func() { client.Close() })
	return fc
}

// TestFileOpRefusedWhenOff: with transfers off (no store) the file
// operation is refused before anything is read.
func TestFileOpRefusedWhenOff(t *testing.T) {
	th := startHost(t, time.Hour)
	fc := th.connectAs(t, channel.OpFile, "S-1-5-21-1-1001")
	if a := fc.waitAnswer(t); a != channel.ErrNotAllowed.Error() {
		t.Fatalf("answer %q", a)
	}
}

// TestFileOpUploads: with a store, the member's upload is kept for its
// token user, and another user can't take it; a client with no user is
// refused.
func TestFileOpUploads(t *testing.T) {
	th := startHost(t, time.Hour)
	st, err := filexfer.Open(filepath.Join(t.TempDir(), "files"))
	if err != nil {
		t.Fatal(err)
	}
	th.h.Files = st
	if a := th.connectAs(t, channel.OpFile, "").waitAnswer(t); a != channel.ErrNotAllowed.Error() {
		t.Fatalf("no user: %q", a)
	}
	fc := th.connectAs(t, channel.OpFile, "S-1-5-21-1-1001")
	if a := fc.waitAnswer(t); a != "accept" {
		t.Fatalf("answer %q", a)
	}
	body := bytes.Repeat([]byte("b"), 100000)
	_ = fc.SetDeadline(time.Now().Add(10 * time.Second))
	ref, err := filexfer.Upload(fc, int64(len(body)), sha256.Sum256(body), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Take(ref, "S-1-5-21-1-1002"); !errors.Is(err, filexfer.ErrUnknownRef) {
		t.Fatalf("another user: %v", err)
	}
	tk, err := st.Take(ref, "S-1-5-21-1-1001")
	if err != nil || tk.Size != int64(len(body)) {
		t.Fatalf("Take: %+v, %v", tk, err)
	}
	tk.Release()
}
