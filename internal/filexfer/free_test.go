package filexfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
)

// TestFreeMargin: a new file must leave MinFree on the volume after the
// files under way, for an upload and for a fetched bundle alike.
func TestFreeMargin(t *testing.T) {
	s, _ := newStore(t)
	s.minFree = 50
	s.free = func(string) (uint64, error) { return 100, nil }
	body := bytes.Repeat([]byte("z"), 51)
	if _, err := s.Receive(alice, 51, sha256.Sum256(body), bytes.NewReader(body)); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("an upload leaving 49 of a margin of 50: %v, want ErrNoRoom", err)
	}
	if _, err := s.OfferFile(context.Background(), alice, bytes.NewReader(body), 51); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("a fetched bundle leaving 49: %v, want ErrNoRoom", err)
	}
	if _, err := s.Receive(alice, 50, sha256.Sum256(body[:50]), bytes.NewReader(body[:50])); err != nil {
		t.Fatalf("an upload leaving the margin: %v", err)
	}
	if _, err := s.OfferFile(context.Background(), alice, bytes.NewReader(body[:50]), 50); err != nil {
		t.Fatalf("a fetched bundle leaving the margin: %v", err)
	}
	if fresh, err := Open(t.TempDir()); err != nil || fresh.minFree != MinFree {
		t.Fatalf("a store opened: margin %v, %v", fresh.minFree, err)
	}
}
