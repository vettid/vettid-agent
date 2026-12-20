//go:build linux

package channel

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func lockDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "n")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The lock excludes a second taker until it is given up, and its file is
// made 0600.
func TestTakeLockExcludes(t *testing.T) {
	dir := lockDir(t)
	rel, err := takeLockAs(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := takeLockAs(dir, false); !errors.Is(err, ErrLockBusy) {
		t.Fatalf("a second taker: %v", err)
	}
	if st, err := os.Stat(filepath.Join(dir, "lock")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	rel()
	rel2, err := takeLockAs(dir, false)
	if err != nil {
		t.Fatalf("after it was given up: %v", err)
	}
	rel2()
}

func TestTakeLockRefusals(t *testing.T) {
	if _, err := takeLockAs(filepath.Join(t.TempDir(), "none"), false); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("%v", err)
	}
	dir := lockDir(t)
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := takeLockAs(dir, false); err == nil || errors.Is(err, ErrLockBusy) {
		t.Fatalf("a folder others can change: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", filepath.Join(dir, "lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := takeLockAs(dir, false); err == nil || errors.Is(err, ErrLockBusy) {
		t.Fatalf("a link as the lock: %v", err)
	}
}
