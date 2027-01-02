//go:build linux

package checker

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// ReadRegularBounded reads a regular file whole and refuses anything else
// without waiting on it: a FIFO that has no writer, a link at the end, a
// folder, and a file longer than the limit.
func TestReadRegularBounded(t *testing.T) {
	dir := t.TempDir()
	put := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	plain := put("plain", "abc")
	if b, err := ReadRegularBounded(plain, 3); err != nil || string(b) != "abc" {
		t.Errorf("%q %v", b, err)
	}
	if _, err := ReadRegularBounded(plain, 2); !errors.Is(err, ErrFile) {
		t.Errorf("a file past the limit: %v", err)
	}
	if b, err := ReadRegularBounded(put("empty", ""), 0); err != nil || len(b) != 0 {
		t.Errorf("empty: %q %v", b, err)
	}
	if _, err := ReadRegularBounded(filepath.Join(dir, "none"), 3); !errors.Is(err, unix.ENOENT) {
		t.Errorf("missing: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(plain, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularBounded(link, 10); err == nil {
		t.Error("a link at the end was followed")
	}
	if _, err := ReadRegularBounded(dir, 10); !errors.Is(err, ErrFile) {
		t.Errorf("a folder: %v", err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadRegularBounded(fifo, 10); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrFile) {
			t.Errorf("a FIFO: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO held the reader")
	}
}

// The account file LoadSubgid reads when there is a line to judge is read the
// same way: a link, a FIFO and a folder in its place are "could not check",
// never followed or waited on.
func TestLoadSubgidPasswdMustBeARegularFile(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "subgid")
	if err := os.WriteFile(sub, []byte("alice:100000:10\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "real")
	if err := os.WriteFile(real, []byte("alice:x:1000:1000::/home/alice:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if st, err := LoadSubgid(sub, real, 1000); err != nil || len(st.Ranges) != 1 {
		t.Fatalf("a plain file: %+v %v", st, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{"link": link, "fifo": fifo, "folder": dir} {
		done := make(chan error, 1)
		go func() { _, err := LoadSubgid(sub, p, 1000); done <- err }()
		select {
		case err := <-done:
			var se *SubgidError
			if !errors.As(err, &se) {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the read waited", name)
		}
	}
}
