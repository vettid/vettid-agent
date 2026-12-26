package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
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

// TestFileUploadEndsWithThePairing: an upload under way when an
// administrator's forget or pair begins is ended at once (not after the
// stall), answered cleared, and leaves no file; the next upload works.
func TestFileUploadEndsWithThePairing(t *testing.T) {
	for _, op := range []channel.Op{channel.OpForget, channel.OpPair} {
		t.Run(string(op), func(t *testing.T) {
			th := startHost(t, time.Hour)
			dir := filepath.Join(t.TempDir(), "files")
			st, err := filexfer.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			th.h.Files = st
			fc := th.connectAs(t, channel.OpFile, "S-1-5-21-1-1001")
			if a := fc.waitAnswer(t); a != "accept" {
				t.Fatalf("answer %q", a)
			}
			body := bytes.Repeat([]byte("b"), 100000)
			sum := sha256.Sum256(body)
			_ = fc.SetDeadline(time.Now().Add(20 * time.Second))
			req := `{"kind":"bundle","dir":"up","length":100000,"sha256":"` + filexfer.SumHex(sum) + `"}` + "\n"
			if _, err := fc.Write(append([]byte(req), body[:1000]...)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
			adm := th.connect(t, op)
			if a := adm.waitAnswer(t); a != "accept" {
				t.Fatalf("%s: %q", op, a)
			}
			line, err := bufio.NewReader(fc).ReadString('\n')
			if err != nil || !strings.Contains(line, `"error":"cleared"`) {
				t.Fatalf("the upload under way: %q, %v; want cleared", line, err)
			}
			ents, _ := os.ReadDir(dir)
			if len(ents) != 0 {
				t.Fatalf("files left: %v", ents)
			}
			small := []byte("abc")
			if _, err := st.Receive("S-1-5-21-1-1001", 3, sha256.Sum256(small), bytes.NewReader(small)); err != nil {
				t.Fatalf("an upload after: %v", err)
			}
		})
	}
}

// TestFileOpBoundToItsPairing: no file channel is admitted while pair or
// forget runs or waits; one admitted before a pair or forget, whose
// request comes after it, is answered cleared and leaves no file, before
// a byte of the upload is read.
func TestFileOpBoundToItsPairing(t *testing.T) {
	for _, op := range []channel.Op{channel.OpForget, channel.OpPair} {
		t.Run(string(op), func(t *testing.T) {
			th := startHost(t, time.Hour)
			dir := filepath.Join(t.TempDir(), "files")
			st, err := filexfer.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			th.h.Files = st
			th.h.mu.Lock()
			th.h.exclusive = true
			th.h.mu.Unlock()
			if a := th.connectAs(t, channel.OpFile, "S-1-5-21-1-1001").waitAnswer(t); a != channel.ErrInUse.Error() {
				t.Fatalf("during pair or forget: %q", a)
			}
			th.h.releaseExclusive()
			fc := th.connectAs(t, channel.OpFile, "S-1-5-21-1-1001")
			if a := fc.waitAnswer(t); a != "accept" {
				t.Fatalf("answer %q", a)
			}
			adm := th.connect(t, op)
			if a := adm.waitAnswer(t); a != "accept" {
				t.Fatalf("%s: %q", op, a)
			}
			body := []byte("abc")
			_ = fc.SetDeadline(time.Now().Add(10 * time.Second))
			req := `{"kind":"bundle","dir":"up","length":3,"sha256":"` + filexfer.SumHex(sha256.Sum256(body)) + `"}` + "\n"
			if _, err := fc.Write([]byte(req)); err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(fc).ReadString('\n')
			if err != nil || !strings.Contains(line, `"error":"cleared"`) {
				t.Fatalf("a request after the %s: %q, %v; want cleared", op, line, err)
			}
			if ents, _ := os.ReadDir(dir); len(ents) != 0 {
				t.Fatalf("files left: %v", ents)
			}
		})
	}
}

// TestFileOpRefusesAnAdministrator: a member found an administrator is
// refused the file operation before anything is read, and what the
// store holds for it goes, as with the pairing.
func TestFileOpRefusesAnAdministrator(t *testing.T) {
	th := startHost(t, time.Hour)
	st, err := filexfer.Open(filepath.Join(t.TempDir(), "files"))
	if err != nil {
		t.Fatal(err)
	}
	th.h.Files = st
	body := []byte("a bundle")
	ref, err := st.OfferFile(t.Context(), "S-1-5-21-1-1001", bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	th.h.MemberAdmin = func() bool { return true }
	if a := th.connectAs(t, channel.OpFile, "S-1-5-21-1-1001").waitAnswer(t); a != channel.ErrMemberIsAdmin.Error() {
		t.Fatalf("answer %q", a)
	}
	if _, err := st.Send(ref, "S-1-5-21-1-1001"); !errors.Is(err, filexfer.ErrUnknownRef) {
		t.Fatalf("the store kept the member's bundle: %v", err)
	}
}

// TestFileOpGenerationAtAdmission: the store's generation is read before
// the look for pair or forget: one that clears the store after that look
// and before the channel is accepted still has the channel's request
// answered cleared, never served in the next pairing.
func TestFileOpGenerationAtAdmission(t *testing.T) {
	th := startHost(t, time.Hour)
	dir := filepath.Join(t.TempDir(), "files")
	st, err := filexfer.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	th.h.Files = st
	// The member check runs after the look and before the accept: a
	// pairing that ends there clears the store.
	th.h.MemberAdmin = func() bool { st.Clear(); return false }
	fc := th.connectAs(t, channel.OpFile, "S-1-5-21-1-1001")
	if a := fc.waitAnswer(t); a != "accept" {
		t.Fatalf("answer %q", a)
	}
	body := []byte("abc")
	_ = fc.SetDeadline(time.Now().Add(10 * time.Second))
	req := `{"kind":"bundle","dir":"up","length":3,"sha256":"` + filexfer.SumHex(sha256.Sum256(body)) + `"}` + "\n"
	if _, err := fc.Write(append([]byte(req), body...)); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(fc).ReadString('\n')
	if err != nil || !strings.Contains(line, `"error":"cleared"`) {
		t.Fatalf("a channel admitted before a clear: %q, %v; want cleared", line, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("files left: %v", ents)
	}
}
