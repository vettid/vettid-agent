//go:build !windows

package protect

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestRealFSRefusals(t *testing.T) {
	dir := t.TempDir()
	fs := credRealFS{}
	// A link where the old file is: refused, not followed.
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("x"), 0o600)
	os.Symlink(target, filepath.Join(dir, "l"))
	if _, err := fs.OpenOld(filepath.Join(dir, "l")); err == nil {
		t.Error("a link was opened as the old file")
	}
	if err := fs.CheckNew(filepath.Join(dir, "l")); err == nil {
		t.Error("a link passed as the new file")
	}
	// A folder, an empty file.
	os.Mkdir(filepath.Join(dir, "d"), 0o700)
	if err := fs.CheckNew(filepath.Join(dir, "d")); err == nil {
		t.Error("a folder passed")
	}
	os.WriteFile(filepath.Join(dir, "empty"), nil, 0o600)
	if err := fs.CheckNew(filepath.Join(dir, "empty")); err == nil {
		t.Error("an empty file passed")
	}
	// A FIFO.
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err == nil {
		if err := fs.CheckNew(filepath.Join(dir, "fifo")); err == nil {
			t.Error("a FIFO passed")
		}
	}
	// Two links.
	os.WriteFile(filepath.Join(dir, "a"), []byte("sealed"), 0o600)
	if os.Link(filepath.Join(dir, "a"), filepath.Join(dir, "b")) == nil {
		if err := fs.CheckNew(filepath.Join(dir, "a")); err == nil {
			t.Error("a file with two links passed")
		}
	}
	// A missing old file is not an error.
	if o, err := fs.OpenOld(filepath.Join(dir, "none")); o != nil || err != nil {
		t.Errorf("%v %v", o, err)
	}
	if err := fs.Remove(filepath.Join(dir, "none")); err != nil {
		t.Error(err)
	}
}
