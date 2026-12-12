//go:build windows

package runslots

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The passwords' store: a password stored for a slot opens again (also
// after the folder is reopened), its file holds no copy in the clear, a
// refusal mark is kept until a new password is stored, and a bad slot is
// refused.
func TestPasswords(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runners")
	svc := selfSID(t)
	p, err := OpenPasswords(dir, svc)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := p.Get(1); ok || err != nil {
		t.Fatalf("Get with nothing stored: %v, %v", ok, err)
	}
	pw := []byte("Aa1!-a-throwaway-test-password")
	if err := p.Set(1, pw); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "slot1.password")); err != nil || bytes.Contains(b, pw) {
		t.Fatalf("the stored file: holds the password in the clear %v, %v", bytes.Contains(b, pw), err)
	}
	if err := p.Refuse(1, "the runner account refused its stored password"); err != nil {
		t.Fatal(err)
	}
	p.Close()

	p, err = OpenPasswords(dir, svc)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	got, ok, err := p.Get(1)
	if err != nil || !ok || !bytes.Equal(got, pw) {
		t.Fatalf("Get after reopening: %v, %v (same bytes %v)", ok, err, bytes.Equal(got, pw))
	}
	clear(got)
	if why, refused, err := p.Refused(1); err != nil || !refused || !strings.Contains(why, "refused") {
		t.Errorf("the refusal mark after reopening: %q %v %v", why, refused, err)
	}
	if _, refused, err := p.Refused(2); refused || err != nil {
		t.Errorf("slot 2's mark: %v %v", refused, err)
	}
	if err := p.Set(1, []byte("Bb2@-another-test-password")); err != nil {
		t.Fatal(err)
	}
	if _, refused, err := p.Refused(1); refused || err != nil {
		t.Errorf("the mark after a new password: %v %v", refused, err)
	}
	for _, slot := range []int{0, 3} {
		if err := p.Set(slot, pw); err == nil {
			t.Errorf("Set slot %d: no error", slot)
		}
		if _, _, err := p.Get(slot); err == nil {
			t.Errorf("Get slot %d: no error", slot)
		}
	}
}
