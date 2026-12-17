//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/vettid/vettid-agent/internal/state"
)

// The real runStateWipe: a failed removal ends with exit 3 and "PARTIAL:",
// a failed folder sync with exit 4, and a refusal that touched nothing with
// exit 1. (The check of the uid drop is replaced; the root tests run it.)
func TestRunStateWipeExitCodes(t *testing.T) {
	oldV, oldR, oldU, oldS := wipeVerify, wipeStateRoot, wipeUnlink, wipeSync
	defer func() { wipeVerify, wipeStateRoot, wipeUnlink, wipeSync = oldV, oldR, oldU, oldS }()
	root := t.TempDir()
	wipeStateRoot = root
	wipeVerify = func(string) (uint32, error) { return uint32(os.Getuid()), nil }
	mk := func(t *testing.T) {
		d := filepath.Join(root, "work")
		os.RemoveAll(d)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		os.Chmod(d, 0o700)
		os.WriteFile(filepath.Join(d, state.StateFileName), []byte("S"), 0o600)
		wipeUnlink, wipeSync = oldU, oldS
	}
	run := func() (int, string, string) {
		var o, e bytes.Buffer
		rc := runStateWipe([]string{"--name", "work"}, &o, &e)
		return rc, o.String(), e.String()
	}
	mk(t)
	wipeUnlink = func(int, string, int) error { return syscall.EIO }
	if rc, _, e := run(); rc != 3 || !strings.Contains(e, "PARTIAL:") {
		t.Errorf("unlink fails: rc %d %q", rc, e)
	}
	mk(t)
	wipeSync = func(*os.File) error { return syscall.EIO }
	if rc, _, e := run(); rc != 4 || !strings.Contains(e, "PARTIAL:") {
		t.Errorf("sync fails: rc %d %q", rc, e)
	}
	mk(t)
	os.Symlink("x", filepath.Join(root, "work", "."+state.StateFileName+".0123456789abcdef0123456789abcdef.tmp"))
	if rc, _, e := run(); rc != 1 || strings.Contains(e, "PARTIAL") {
		t.Errorf("refusal: rc %d %q", rc, e)
	}
	mk(t)
	if rc, o, _ := run(); rc != 0 || !strings.Contains(o, wipeWiped) {
		t.Errorf("good: rc %d %q", rc, o)
	}
}
