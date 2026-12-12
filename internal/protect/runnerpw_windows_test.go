//go:build windows

package protect

import (
	"bytes"
	"errors"
	"testing"
)

// A runner password seals and opens for this account; the blob holds no
// copy of it in the clear; an altered blob, a blob of another form or a
// state file's wrapped key is refused, and a state file's key never opens
// a sealed password's blob.
func TestRunnerPassword(t *testing.T) {
	pw := []byte("Aa1!-not-a-real-runner-password-0123456789")
	blob, err := SealRunnerPassword(pw)
	if err != nil {
		t.Fatalf("SealRunnerPassword: %v", err)
	}
	if bytes.Contains(blob, pw) {
		t.Fatal("the sealed blob holds the password in the clear")
	}
	got, err := OpenRunnerPassword(blob)
	if err != nil || !bytes.Equal(got, pw) {
		t.Fatalf("OpenRunnerPassword: %v (the same bytes: %v)", err, bytes.Equal(got, pw))
	}
	clear(got)

	altered := append([]byte(nil), blob...)
	altered[len(altered)-1] ^= 1
	if _, err := OpenRunnerPassword(altered); !errors.Is(err, ErrRunnerPWRefused) {
		t.Errorf("an altered blob: %v", err)
	}
	for _, bad := range [][]byte{nil, {runnerPWBlobVersion}, append([]byte{2}, blob[1:]...), blob[:len(blob)-1]} {
		if _, err := OpenRunnerPassword(bad); !errors.Is(err, ErrRunnerPWRefused) {
			t.Errorf("a blob of another form (%d bytes): %v", len(bad), err)
		}
	}

	key := bytes.Repeat([]byte{7}, 32)
	wrapped, err := NewDPAPI().Wrap(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRunnerPassword(wrapped); !errors.Is(err, ErrRunnerPWRefused) {
		t.Errorf("a state file's wrapped key opened as a runner password: %v", err)
	}
	if _, err := NewDPAPI().Unwrap(blob); err == nil {
		t.Error("a sealed runner password opened as a state file's key")
	}

	for _, n := range []int{0, maxRunnerPasswordSize + 1} {
		if _, err := SealRunnerPassword(bytes.Repeat([]byte{'a'}, n)); err == nil {
			t.Errorf("a password of %d bytes sealed", n)
		}
	}
	if _, err := SealRunnerPassword(bytes.Repeat([]byte{'a'}, maxRunnerPasswordSize)); err != nil {
		t.Errorf("a password of %d bytes: %v", maxRunnerPasswordSize, err)
	}
}
