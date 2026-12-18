//go:build windows

package runfolders

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// holdOpen opens path for reading, sharing read, write and delete, so a
// Clear can overwrite and delete it while the test still reads what the
// file holds after.
func holdOpen(t *testing.T, path string) windows.Handle {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("holding %s: %v", filepath.Base(path), err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
	return h
}

// heldBytes reads n bytes from the start of the held file.
func heldBytes(t *testing.T, h windows.Handle, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	var got uint32
	ov := windows.Overlapped{}
	if err := windows.ReadFile(h, b, &got, &ov); err != nil {
		t.Fatalf("reading a held file: %v", err)
	}
	return b[:got]
}

func zeros(b []byte) bool { return len(b) > 0 && bytes.Count(b, []byte{0}) == len(b) }

// TestClearOverwrites: Clear overwrites the secret's file before it
// deletes it, and leaves the key file and the other run folders' files
// as they are (deleted, not overwritten: the service cannot write the
// runner's key file); a file with a second name (a hard link) in
// secret/ is deleted there and not overwritten, so its other name keeps
// what it holds.
func TestClearOverwrites(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(true)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if err := r.GrantRun(testLogon); err != nil { // makes key/
		t.Fatalf("GrantRun: %v", err)
	}
	secret := []byte("not a real secret, but the bytes of one")
	secretPath, err := r.WriteSecret("token.txt", secret)
	if err != nil {
		t.Fatal(err)
	}
	keyBody := []byte("not a real key either")
	if err := os.WriteFile(r.KeyPath(), keyBody, 0o600); err != nil {
		t.Fatal(err)
	}
	workBody := []byte("work output")
	workPath := filepath.Join(r.Path(Work), "out.txt")
	if err := os.WriteFile(workPath, workBody, 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(filepath.Dir(s.Path()), "other.txt")
	otherBody := []byte("a file that is not the run's")
	if err := os.WriteFile(other, otherBody, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(other, filepath.Join(r.Path(Secret), "linked")); err != nil {
		t.Fatal(err)
	}
	hs, hk, hw := holdOpen(t, secretPath), holdOpen(t, r.KeyPath()), holdOpen(t, workPath)
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	wantGone(t, secretPath)
	wantGone(t, r.KeyPath())
	wantGone(t, workPath)
	if got := heldBytes(t, hs, len(secret)); !zeros(got) || len(got) != len(secret) {
		t.Errorf("the secret's file after Clear: %q", got)
	}
	if got := heldBytes(t, hk, len(keyBody)); !bytes.Equal(got, keyBody) {
		t.Errorf("the key file after Clear: %q, want it as it was (deleted, not overwritten)", got)
	}
	if got := heldBytes(t, hw, len(workBody)); !bytes.Equal(got, workBody) {
		t.Errorf("a work file after Clear: %q, want it as it was (deleted, not overwritten)", got)
	}
	if got, err := os.ReadFile(other); err != nil || !bytes.Equal(got, otherBody) {
		t.Errorf("the hard link's other name: %q %v", got, err)
	}
}

// TestRemoveSecretOverwrites: RemoveSecret overwrites the secret's file
// before it deletes it.
func TestRemoveSecretOverwrites(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	t.Cleanup(func() { s.Clear() })
	secret := []byte("not a real secret")
	path, err := r.WriteSecret("token.txt", secret)
	if err != nil {
		t.Fatal(err)
	}
	h := holdOpen(t, path)
	if err := r.RemoveSecret(); err != nil {
		t.Fatalf("RemoveSecret: %v", err)
	}
	wantGone(t, path)
	if got := heldBytes(t, h, len(secret)); !zeros(got) || len(got) != len(secret) {
		t.Errorf("the secret's file after RemoveSecret: %q", got)
	}
}

// TestClearReadOnlySecretFile: a read-only file in secret/ cannot be
// opened to be overwritten: Clear still deletes it, and says so (the
// slot stays out of use until a later Clear finds secret/ gone).
func TestClearReadOnlySecretFile(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(true)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	ro := filepath.Join(r.Path(Secret), "token.txt")
	if err := os.WriteFile(ro, []byte("not a real secret"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := s.Clear(); err == nil {
		t.Error("Clear did not say the secret's file was not overwritten")
	}
	wantGone(t, ro)
	if err := s.Clear(); err != nil {
		t.Errorf("a second Clear: %v", err)
	}
}

// TestClearFolderNotWritable: a folder in secret/ the service may delete
// but not add to is no overwrite failure: Clear
// opens it to delete only, still overwrites the files in it, each
// through its own open, and removes it all with no error.
func TestClearFolderNotWritable(t *testing.T) {
	s, svc := openSlot(t)
	r, err := s.Prepare(true)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if err := r.GrantRun(testLogon); err != nil {
		t.Fatalf("GrantRun: %v", err)
	}
	sub := filepath.Join(r.Path(Secret), "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	body := []byte("not a real secret")
	inner := filepath.Join(sub, "f")
	if err := os.WriteFile(inner, body, 0o600); err != nil {
		t.Fatal(err)
	}
	held := holdOpen(t, inner)
	// The folder's own entries: adding a file denied, the rest allowed;
	// the file keeps the entries it had.
	h, err := ntCreate(s.root, filepath.Join(Secret, "sub"), windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = setList(h, "D:P(D;;0x2;;;"+svc+")(A;;FA;;;"+svc+")")
	windows.CloseHandle(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	wantGone(t, sub)
	if got := heldBytes(t, held, len(body)); !zeros(got) || len(got) != len(body) {
		t.Errorf("the file in the folder after Clear: %q", got)
	}
}
