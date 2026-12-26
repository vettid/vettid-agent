//go:build windows

package gittransfer

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/windows"
)

// A folder looked at again after it could not be listed is counted
// once: what a failed walk of it counted is taken back before the next.
// Here the folder can't be listed at first (its list denied to this
// user); at the reread it can, and one of its files can't be read until
// that walk has failed, so the walk that fails has counted its other
// file already.
func TestMeasureRereadCountsOnce(t *testing.T) {
	work := t.TempDir()
	sub := filepath.Join(work, "s")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	f1, f2 := filepath.Join(sub, "a"), filepath.Join(sub, "b")
	os.WriteFile(f1, make([]byte, 10), 0o600)
	os.WriteFile(f2, make([]byte, 100), 0o600)
	tok, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := tok.User.Sid.String()
	setList := func(sddl string) {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(sub, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	open := "D:P(A;OICI;FA;;;" + me + ")"
	setList("D:P(D;;0x1;;;" + me + ")(A;OICI;FA;;;" + me + ")")
	t.Cleanup(func() { setList(open) })
	if _, err := os.ReadDir(sub); err == nil {
		t.Skip("the list is not denied here")
	}
	old := lstat
	t.Cleanup(func() { lstat = old })
	var mu sync.Mutex
	f2Reads, opened := 0, false
	lstat = func(q string) (os.FileInfo, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case q == sub && !opened:
			opened = true
			setList(open)
		case q == f2:
			f2Reads++
			if f2Reads <= rereadTries+1 {
				return nil, &os.PathError{Op: "GetFileAttributesEx", Path: q, Err: os.ErrPermission}
			}
		}
		return old(q)
	}
	n, err := measure(context.Background(), work, maxWork)
	if err != nil || n != 110 {
		t.Fatalf("measured %d, %v; want 110 (each file once)", n, err)
	}
}
