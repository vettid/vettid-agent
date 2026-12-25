package filexfer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// serve runs the store's Serve for user on one end of a pipe and
// returns the other.
func serve(t *testing.T, s *Store, user string) (net.Conn, <-chan error) {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- s.Serve(a, user); a.Close() }()
	t.Cleanup(func() { b.Close() })
	return b, done
}

// TestUploadAndDownload: an upload over the wire gives a reference the
// uploader's request takes; an offered file downloads once, checked.
func TestUploadAndDownload(t *testing.T) {
	s, _ := newStore(t)
	s.now = time.Now
	body := bytes.Repeat([]byte("pack"), 50000)
	c, _ := serve(t, s, alice)
	ref, err := Upload(c, int64(len(body)), sha256.Sum256(body), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	tk, err := s.Take(ref, alice)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(tk.Path); !bytes.Equal(got, body) {
		t.Fatal("the kept upload differs")
	}
	tk.Release()

	ref, err = s.OfferFile(context.Background(), alice, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	c, _ = serve(t, s, bob)
	if _, err := Fetch(c, ref, MaxBundle, io.Discard); !isRefused(err, "unknown_ref") {
		t.Fatalf("another user's download: %v", err)
	}
	var got bytes.Buffer
	c, _ = serve(t, s, alice)
	if n, err := Fetch(c, ref, MaxBundle, &got); err != nil || n != int64(len(body)) || !bytes.Equal(got.Bytes(), body) {
		t.Fatalf("Fetch: %d, %v", n, err)
	}
	got.Reset()
	c, _ = serve(t, s, alice)
	if _, err := Fetch(c, ref, MaxBundle, &got); err != nil || !bytes.Equal(got.Bytes(), body) {
		t.Fatalf("a second download: %v", err)
	}
	s.Forget(ref)
	c, _ = serve(t, s, alice)
	if _, err := Fetch(c, ref, MaxBundle, io.Discard); !isRefused(err, "unknown_ref") {
		t.Fatalf("after Forget: %v", err)
	}
}

func isRefused(err error, code string) bool {
	var re *RefusedError
	return errors.As(err, &re) && re.Code == code
}

// TestUploadMismatch: bytes that differ from the announced SHA-256 give
// no reference and leave nothing.
func TestUploadMismatch(t *testing.T) {
	s, _ := newStore(t)
	s.now = time.Now
	body := []byte("the bytes")
	c, _ := serve(t, s, alice)
	if _, err := Upload(c, int64(len(body)), sha256.Sum256([]byte("other")), bytes.NewReader(body)); !isRefused(err, "file_mismatch") {
		t.Fatalf("Upload: %v", err)
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files kept: %v", got)
	}
}

// TestDownloadChecks: the client keeps nothing past the announced length
// or with another SHA-256, and refuses a length over its bound.
func TestDownloadChecks(t *testing.T) {
	sum := sha256.Sum256([]byte("abc"))
	for name, c := range map[string]struct {
		answer string
		max    int64
		ok     bool
	}{
		"good":      {`{"length":3,"sha256":"` + SumHex(sum) + `"}` + "\nabc", 10, true},
		"other sum": {`{"length":3,"sha256":"` + SumHex(sha256.Sum256([]byte("abd"))) + `"}` + "\nabc", 10, false},
		"short":     {`{"length":4,"sha256":"` + SumHex(sum) + `"}` + "\nabc", 10, false},
		"over max":  {`{"length":3,"sha256":"` + SumHex(sum) + `"}` + "\nabc", 2, false},
		"unknown":   {`{"length":3,"sha256":"` + SumHex(sum) + `","x":1}` + "\nabc", 10, false},
	} {
		a, b := net.Pipe()
		go func() {
			bufio.NewReader(a).ReadString('\n')
			io.WriteString(a, c.answer)
			a.Close()
		}()
		_, err := Fetch(b, "r", c.max, io.Discard)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		b.Close()
	}
}

// TestServeRefusesBadRequests: a line not in the form, another kind, a
// long line, an upload without its sum or with a reference, a download
// with a length: each refused, nothing kept.
func TestServeRefusesBadRequests(t *testing.T) {
	s, _ := newStore(t)
	s.now = time.Now
	sum := SumHex(sha256.Sum256([]byte("x")))
	for name, c := range map[string]struct{ line, code string }{
		"not JSON":       {"hello", "bad_request"},
		"unknown member": {`{"kind":"bundle","dir":"up","length":1,"sha256":"` + sum + `","path":"C:\\x"}`, "bad_request"},
		"another kind":   {`{"kind":"input","dir":"up","length":1,"sha256":"` + sum + `"}`, "unknown_kind"},
		"no sum":         {`{"kind":"bundle","dir":"up","length":1}`, "bad_request"},
		"up with a ref":  {`{"kind":"bundle","dir":"up","length":1,"sha256":"` + sum + `","ref":"r"}`, "bad_request"},
		"zero length":    {`{"kind":"bundle","dir":"up","length":0,"sha256":"` + sum + `"}`, "bad_request"},
		"too large":      {`{"kind":"bundle","dir":"up","length":268435457,"sha256":"` + sum + `"}`, "file_too_large"},
		"down with size": {`{"kind":"bundle","dir":"down","ref":"r","length":1}`, "bad_request"},
		"down, no ref":   {`{"kind":"bundle","dir":"down"}`, "bad_request"},
		"another dir":    {`{"kind":"bundle","dir":"sideways","ref":"r"}`, "bad_request"},
		"two objects":    {`{"kind":"bundle","dir":"down","ref":"r"}{}`, "bad_request"},
		"a long line":    {strings.Repeat("x", 5000), "bad_request"},
	} {
		c2, done := serve(t, s, alice)
		go io.WriteString(c2, c.line+"\n")
		r := bufio.NewReader(c2)
		line, _ := r.ReadString('\n')
		if !strings.Contains(line, `"error":"`+c.code+`"`) {
			t.Errorf("%s: %q", name, line)
		}
		c2.Close()
		<-done
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files kept: %v", got)
	}
}

// TestAnswerHasAWriteDeadline: an answer to a stub that never reads ends
// within Stall: the write has a deadline.
func TestAnswerHasAWriteDeadline(t *testing.T) {
	s, _ := newStore(t)
	s.now = time.Now
	old := Stall
	Stall = 200 * time.Millisecond
	t.Cleanup(func() { Stall = old })
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	done := make(chan error, 1)
	go func() { done <- s.Serve(a, alice) }()
	// A request refused at once; its answer is never read.
	if _, err := b.Write([]byte("{\"kind\":\"other\",\"dir\":\"up\"}\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("the unread answer: %v, want a deadline", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the answer's write waits for ever")
	}
}
