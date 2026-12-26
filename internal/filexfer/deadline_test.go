package filexfer

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
)

// An upload's deadline is decided by the store under its lock, not by
// its timer: one whole only at its deadline is not published, and one
// whose deadline passed is not taken, before any timer has run.
func TestUploadDeadlineInTheStore(t *testing.T) {
	body := []byte("a bundle")
	sum := sha256.Sum256(body)

	s, c := newStore(t)
	s.beforePublish = func(string) { c.t = c.t.Add(TTL) }
	if _, err := s.Receive(alice, int64(len(body)), sum, bytes.NewReader(body)); !errors.Is(err, ErrExpired) {
		t.Fatalf("whole at its deadline: %v, want ErrExpired", err)
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files kept: %v", got)
	}

	s, c = newStore(t)
	ref, err := s.Receive(alice, int64(len(body)), sum, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(TTL)
	if _, err := s.Take(ref, alice); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("taken at its deadline: %v", err)
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files kept: %v", got)
	}

	s, c = newStore(t)
	ref, err = s.Receive(alice, int64(len(body)), sum, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(TTL - 1)
	tk, err := s.Take(ref, alice)
	if err != nil {
		t.Fatalf("taken just before its deadline: %v", err)
	}
	tk.Release()
}
