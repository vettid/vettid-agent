//go:build windows

package share

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// holdOplock takes an oplock of kind fsctl on path, from a handle of its
// own, and never answers its break: closed at the test's end.
func holdOplock(t *testing.T, path string, fsctl uint32) {
	t.Helper()
	u, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	ov := &windows.Overlapped{HEvent: ev}
	if err := windows.DeviceIoControl(h, fsctl, nil, 0, nil, 0, nil, ov); err != windows.ERROR_IO_PENDING {
		t.Fatalf("the oplock was not granted: %v", err)
	}
	t.Cleanup(func() {
		windows.CloseHandle(h)
		windows.CloseHandle(ev)
		_ = ov
	})
}

// FSCTL_REQUEST_OPLOCK_LEVEL_1 and FSCTL_REQUEST_BATCH_OPLOCK.
const (
	fsctlOplockLevel1 = 0x00090000
	fsctlOplockBatch  = 0x00090008
)

// A file another program holds an oplock on, never answering its break,
// does not hold up a walk: it stops at once with ErrOplocked, which a
// caller may try again.
func TestWalkNotHeldByOplock(t *testing.T) {
	for _, kind := range []uint32{fsctlOplockLevel1, fsctlOplockBatch} {
		dir := filepath.Join(realTemp(t), "shared")
		mkdirs(t, dir)
		p := filepath.Join(dir, "held.txt")
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		holdOplock(t, p, kind)
		f := hold(t, dir)
		done := make(chan error, 1)
		go func() {
			_, err := f.Remove(testAccounts(t))
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrOplocked) {
				t.Errorf("oplock %#x: %v, want ErrOplocked", kind, err)
			}
			t.Logf("oplock %#x: %v", kind, err)
		case <-time.After(10 * time.Second):
			t.Fatalf("oplock %#x: the walk waited on another handle's oplock", kind)
		}
		f.Close()
	}
}

// A walk past its deadline stops with ErrOutOfTime before its next entry.
func TestWalkDeadline(t *testing.T) {
	dir := filepath.Join(realTemp(t), "shared")
	mkdirs(t, filepath.Join(dir, "a"))
	f := hold(t, dir)
	defer f.Close()
	f.SetDeadline(time.Now().Add(-time.Second))
	if _, err := f.Remove(testAccounts(t)); !errors.Is(err, ErrOutOfTime) {
		t.Errorf("past its deadline: %v", err)
	}
	f.SetDeadline(time.Time{})
	if _, err := f.Remove(testAccounts(t)); err != nil {
		t.Errorf("no deadline: %v", err)
	}
}
