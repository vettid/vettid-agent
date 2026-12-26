package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// placeBundle puts a file under a free name, never over a taken one: the
// name taken is fs.ErrExist, and both files are left as they were. On
// Windows the part file's name is gone at once (one step).
func TestPlaceBundle(t *testing.T) {
	dir := t.TempDir()
	part, final := filepath.Join(dir, "a.part"), filepath.Join(dir, "a.bundle")
	if err := os.WriteFile(part, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := placeBundle(part, final); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(final); err != nil || string(b) != "one" {
		t.Fatalf("the placed file: %q %v", b, err)
	}
	if _, err := os.Lstat(part); runtime.GOOS == "windows" && !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the part's name after the move: %v", err)
	}
	os.Remove(part)
	if err := os.WriteFile(part, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := placeBundle(part, final); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("over a taken name: %v", err)
	}
	if b, err := os.ReadFile(final); err != nil || string(b) != "one" {
		t.Fatalf("the file there was changed: %q %v", b, err)
	}
	if b, err := os.ReadFile(part); err != nil || string(b) != "two" {
		t.Fatalf("the part file: %q %v", b, err)
	}
}
