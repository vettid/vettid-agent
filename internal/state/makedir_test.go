package state

import (
	"os"
	"path/filepath"
	"testing"
)

// MakeDir makes a missing state directory (and its parents) private to
// this user, as Open would, takes no lock (Open then works), and refuses
// a file in its place.
func TestMakeDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "state")
	if err := MakeDir(dir); err != nil {
		t.Fatalf("MakeDir: %v", err)
	}
	if err := MakeDir(dir); err != nil {
		t.Fatalf("MakeDir again: %v", err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open after MakeDir: %v", err)
	}
	s.Close()
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MakeDir(file); err == nil {
		t.Error("MakeDir over a file: no error")
	}
	if err := MakeDir(""); err == nil {
		t.Error("MakeDir with no name: no error")
	}
}
