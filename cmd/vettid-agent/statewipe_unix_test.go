//go:build !windows

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/vettid/vettid-agent/internal/state"
)

func wipeDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "n")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func me() uint32 { return uint32(os.Getuid()) }

func TestStateWipeOverwritesAndRemoves(t *testing.T) {
	d := wipeDir(t)
	sf := filepath.Join(d, state.StateFileName)
	tmp := filepath.Join(d, "."+state.StateFileName+".0123456789abcdef0123456789abcdef.tmp")
	lock := filepath.Join(d, state.LockFileName)
	for _, f := range []string{sf, tmp, lock} {
		if err := os.WriteFile(f, []byte("SECRET STATE BYTES"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A second name for the state file's inode, kept outside, would show
	// the overwrite; with two links the wipe refuses, so look through a
	// descriptor held open instead.
	held, err := os.Open(sf)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if got, err := wipeStateFolder(d, me(), true); err != nil || got != wipePresent {
		t.Fatalf("check: %q %v", got, err)
	}
	if _, err := os.Stat(sf); err != nil {
		t.Fatal("check removed the file")
	}
	got, err := wipeStateFolder(d, me(), false)
	if err != nil || got != wipeWiped {
		t.Fatalf("wipe: %q %v", got, err)
	}
	for _, f := range []string{sf, tmp} {
		if _, err := os.Lstat(f); !os.IsNotExist(err) {
			t.Errorf("%s is left", filepath.Base(f))
		}
	}
	if _, err := os.Lstat(lock); err != nil {
		t.Error("the lock file was removed")
	}
	b := make([]byte, 18)
	if _, err := held.ReadAt(b, 0); err != nil || !bytes.Equal(b, make([]byte, 18)) {
		t.Errorf("the bytes were not overwritten: %q %v", b, err)
	}
	if got, err := wipeStateFolder(d, me(), false); err != nil || got != wipeNone {
		t.Errorf("second wipe: %q %v", got, err)
	}
	if got, err := wipeStateFolder(d, me(), true); err != nil || got != wipeNone {
		t.Errorf("second check: %q %v", got, err)
	}
}

func TestStateWipeRefusals(t *testing.T) {
	sfName := state.StateFileName
	tmpName := "." + state.StateFileName + ".0123456789abcdef0123456789abcdef.tmp"
	tests := []struct {
		name  string
		plant func(t *testing.T, d string)
		want  string
		uid   int // added to the owner's uid
	}{
		{"a link to a file", func(t *testing.T, d string) {
			target := filepath.Join(t.TempDir(), "target")
			os.WriteFile(target, []byte("OUTSIDE"), 0o600)
			if err := os.Symlink(target, filepath.Join(d, sfName)); err != nil {
				t.Fatal(err)
			}
		}, "is a link", 0},
		{"a dangling link", func(t *testing.T, d string) {
			os.Symlink("/nonexistent/x", filepath.Join(d, sfName))
		}, "is a link", 0},
		{"a link as a temporary file", func(t *testing.T, d string) {
			os.Symlink("/etc/passwd", filepath.Join(d, tmpName))
		}, "is a link", 0},
		{"a FIFO", func(t *testing.T, d string) {
			if err := syscall.Mkfifo(filepath.Join(d, sfName), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file", 0},
		{"a FIFO as a temporary file", func(t *testing.T, d string) {
			if err := syscall.Mkfifo(filepath.Join(d, tmpName), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file", 0},
		{"a folder", func(t *testing.T, d string) {
			os.Mkdir(filepath.Join(d, sfName), 0o700)
		}, "nothing was changed", 0},
		{"two links", func(t *testing.T, d string) {
			os.WriteFile(filepath.Join(d, sfName), []byte("x"), 0o600)
			if err := os.Link(filepath.Join(d, sfName), filepath.Join(t.TempDir(), "other")); err != nil {
				t.Skip("no hard links")
			}
		}, "more than one link", 0},
		{"a folder owned by another account", func(t *testing.T, d string) {
			os.WriteFile(filepath.Join(d, sfName), []byte("x"), 0o600)
		}, "not this account's", 1}, // the folder's owner differs first
	}
	for _, c := range tests {
		for _, check := range []bool{false, true} {
			name := c.name + " (wipe)"
			if check {
				name = c.name + " (check)"
			}
			t.Run(name, func(t *testing.T) {
				d := wipeDir(t)
				c.plant(t, d)
				before := listing(t, d)
				_, err := wipeStateFolder(d, me()+uint32(c.uid), check)
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("error %v, want %q", err, c.want)
				}
				if after := listing(t, d); after != before {
					t.Errorf("the folder changed: %q -> %q", before, after)
				}
			})
		}
	}
}

// A file owned by another account is refused (here: the folder is the
// caller's and the file check is for another uid, which only the folder
// check can tell apart unprivileged; the root tests plant a real one).
func TestStateWipeFolderChecks(t *testing.T) {
	d := wipeDir(t)
	if err := os.Chmod(d, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := wipeStateFolder(d, me(), false); err == nil || !strings.Contains(err.Error(), "mode is not 0700") {
		t.Errorf("a 0750 folder: %v", err)
	}
	// The folder itself a link.
	real := wipeDir(t)
	l := filepath.Join(t.TempDir(), "l")
	if err := os.Symlink(real, l); err != nil {
		t.Fatal(err)
	}
	if _, err := wipeStateFolder(l, me(), false); err == nil || !strings.Contains(err.Error(), "not a folder") {
		t.Errorf("a linked folder: %v", err)
	}
	// No folder yet (the service never started): no pairing, and nothing made.
	none := filepath.Join(t.TempDir(), "none")
	if got, err := wipeStateFolder(none, me(), false); err != nil || got != wipeNone {
		t.Errorf("a missing folder: %q %v", got, err)
	}
	if _, err := os.Lstat(none); err == nil {
		t.Error("the folder was made")
	}
}

func listing(t *testing.T, d string) string {
	t.Helper()
	es, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		fi, _ := os.Lstat(filepath.Join(d, e.Name()))
		out = append(out, e.Name()+":"+fi.Mode().String())
	}
	return strings.Join(out, ",")
}

// A check opens read-only: a state file the account may read but not write
// is seen as present, and a wipe, which needs to write it, is refused.
func TestStateWipeCheckOpensReadOnly(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes any file")
	}
	d := wipeDir(t)
	sf := filepath.Join(d, state.StateFileName)
	if err := os.WriteFile(sf, []byte("STATE"), 0o400); err != nil {
		t.Fatal(err)
	}
	if got, err := wipeStateFolder(d, me(), true); err != nil || got != wipePresent {
		t.Errorf("check: %q %v", got, err)
	}
	if got, err := wipeStateFolder(d, me(), false); err == nil {
		t.Errorf("a wipe of a read-only file: %q", got)
	}
	if b, _ := os.ReadFile(sf); string(b) != "STATE" {
		t.Error("the file changed")
	}
}

// A failure after the first file was touched is partial, and says so by its
// type, whichever step failed; a refusal before that is a plain error. The
// files already removed stay removed.
func TestStateWipeFailuresAfterTheFirstChangeArePartial(t *testing.T) {
	oldZ, oldU, oldS := wipeZero, wipeUnlink, wipeSync
	defer func() { wipeZero, wipeUnlink, wipeSync = oldZ, oldU, oldS }()
	for _, c := range []struct {
		name string
		zero func(*os.File) error
		unl  func(int, string, int) error
		want string
	}{
		{"the overwrite fails", func(*os.File) error { return syscall.EIO }, oldU, "overwritten"},
		{"the removal fails", oldZ, func(int, string, int) error { return syscall.EIO }, "removed"},
		{"the folder's sync fails", oldZ, oldU, "synced"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := wipeDir(t)
			for _, n := range []string{state.StateFileName, state.LockFileName} {
				os.WriteFile(filepath.Join(d, n), []byte("S"), 0o600)
			}
			wipeZero, wipeUnlink = c.zero, c.unl
			if strings.Contains(c.name, "sync") {
				wipeSync = func(*os.File) error { return syscall.EIO }
			}
			_, err := wipeStateFolder(d, me(), false)
			var partial *wipePartialError
			if !errors.As(err, &partial) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%v", err)
			}
		})
	}
	// A refusal before the first change is not partial.
	d := wipeDir(t)
	os.WriteFile(filepath.Join(d, state.StateFileName), []byte("S"), 0o600)
	os.Symlink("x", filepath.Join(d, "."+state.StateFileName+".0123456789abcdef0123456789abcdef.tmp"))
	wipeZero, wipeUnlink = func(*os.File) error { return syscall.EIO }, oldU
	_, err := wipeStateFolder(d, me(), false)
	var partial *wipePartialError
	if err == nil || errors.As(err, &partial) {
		t.Errorf("a refusal: %v", err)
	}
}

// After a failed folder sync the files are gone, and a retry has nothing to
// remove: it still syncs, and says none only once the sync works.
func TestStateWipeRetryAfterAFailedSync(t *testing.T) {
	oldS := wipeSync
	defer func() { wipeSync = oldS }()
	d := wipeDir(t)
	os.WriteFile(filepath.Join(d, state.StateFileName), []byte("S"), 0o600)
	fail := true
	wipeSync = func(*os.File) error {
		if fail {
			return syscall.EIO
		}
		return nil
	}
	for i := 0; i < 2; i++ { // the first removes the files; the second has none
		_, err := wipeStateFolder(d, me(), false)
		var partial *wipePartialError
		if !errors.As(err, &partial) || !partial.notDurable {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	// A check does not sync, and sees nothing.
	if got, err := wipeStateFolder(d, me(), true); err != nil || got != wipeNone {
		t.Errorf("check: %q %v", got, err)
	}
	fail = false
	if got, err := wipeStateFolder(d, me(), false); err != nil || got != wipeNone {
		t.Errorf("the third: %q %v", got, err)
	}
}
