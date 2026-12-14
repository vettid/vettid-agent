//go:build windows

package runslots

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The passwords' store: both passwords stored as one generation open
// again (also after the folder is reopened); the file holds neither in
// the clear; the marks of a generation (attempt, refused) are read back,
// and a new generation starts with none and removes the old ones; a
// wrong count, a bad slot or generation, and an altered file are
// refused.
func TestPasswords(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runners")
	svc := selfSID(t)
	p, err := OpenPasswords(dir, svc)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := p.Load(); ok || err != nil {
		t.Fatalf("Load with nothing stored: %v, %v", ok, err)
	}
	pws := [][]byte{[]byte("Aa1!-first-test-password"), []byte("Bb2@-second-test-password")}
	if err := p.Set(pws[:1]); err == nil {
		t.Error("Set with one password: no error")
	}
	if err := p.Set(pws); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, passwordsFile))
	if err != nil || bytes.Contains(b, pws[0]) || bytes.Contains(b, pws[1]) {
		t.Fatalf("the stored file: holds a password in the clear, or %v", err)
	}
	s, ok, err := p.Load()
	if err != nil || !ok {
		t.Fatalf("Load: %v, %v", ok, err)
	}
	gen := s.Generation
	if err := p.Begin(gen, 2); err != nil {
		t.Fatal(err)
	}
	if err := p.Refuse(gen, 1, "the runner account refused its stored password"); err != nil {
		t.Fatal(err)
	}
	p.Close()

	p, err = OpenPasswords(dir, svc)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, ok, err = p.Load()
	if err != nil || !ok || s.Generation != gen {
		t.Fatalf("Load after reopening: %v, %v, generation %q (was %q)", ok, err, s.Generation, gen)
	}
	for i, want := range pws {
		got, err := s.Open(i + 1)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("slot %d's password: %v (the same bytes %v)", i+1, err, bytes.Equal(got, want))
		}
		clear(got)
	}
	if m, why, err := p.MarkOf(gen, 1); m != Refused || !strings.Contains(why, "refused") || err != nil {
		t.Errorf("slot 1's mark: %v %q %v", m, why, err)
	}
	if m, _, err := p.MarkOf(gen, 2); m != Attempted || err != nil {
		t.Errorf("slot 2's mark (a leftover attempt): %v %v", m, err)
	}
	if err := p.End(gen, 2); err != nil {
		t.Fatal(err)
	}
	if m, _, err := p.MarkOf(gen, 2); m != NotTried || err != nil {
		t.Errorf("slot 2's mark after End: %v %v", m, err)
	}
	if err := p.Begin(gen, 2); err != nil {
		t.Fatal(err)
	}

	// A new generation: no marks, and the old ones are gone.
	if err := p.Set([][]byte{[]byte("Cc3#-third"), []byte("Dd4$-fourth")}); err != nil {
		t.Fatal(err)
	}
	s2, _, err := p.Load()
	if err != nil || s2.Generation == gen {
		t.Fatalf("a new generation: %q (was %q), %v", s2.Generation, gen, err)
	}
	for slot := 1; slot <= Count; slot++ {
		if m, _, err := p.MarkOf(s2.Generation, slot); m != NotTried || err != nil {
			t.Errorf("slot %d's mark in the new generation: %v %v", slot, m, err)
		}
		for _, kind := range []string{"attempt", "refused"} {
			if _, err := os.Stat(filepath.Join(dir, markName(gen, slot, kind))); !os.IsNotExist(err) {
				t.Errorf("the old generation's %s mark for slot %d: %v", kind, slot, err)
			}
		}
	}

	for _, slot := range []int{0, 3} {
		if _, err := s2.Open(slot); err == nil {
			t.Errorf("Open slot %d: no error", slot)
		}
		if err := p.Begin(s2.Generation, slot); err == nil {
			t.Errorf("Begin slot %d: no error", slot)
		}
	}
	if err := p.Begin("not-a-generation", 1); err == nil {
		t.Error("Begin with a bad generation: no error")
	}

	// An altered file is refused, not read.
	if err := os.WriteFile(filepath.Join(dir, passwordsFile), append(b, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Load(); err == nil {
		t.Error("an altered passwords' file loaded")
	}
}

// A task hold is kept across a reopen until cleared, with its reason.
func TestTaskHold(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runners")
	svc := selfSID(t)
	p, err := OpenPasswords(dir, svc)
	if err != nil {
		t.Fatal(err)
	}
	if why, held := p.TaskHold(); held {
		t.Fatalf("held from the start: %q", why)
	}
	if err := p.HoldTasks("runs are held: a test"); err != nil {
		t.Fatal(err)
	}
	p.Close()
	if p, err = OpenPasswords(dir, svc); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if why, held := p.TaskHold(); !held || why != "runs are held: a test" {
		t.Errorf("after a reopen: %v %q", held, why)
	}
	for i := 0; i < 2; i++ {
		if err := p.ClearTaskHold(); err != nil {
			t.Fatalf("ClearTaskHold %d: %v", i+1, err)
		}
	}
	if why, held := p.TaskHold(); held {
		t.Errorf("after ClearTaskHold: %q", why)
	}
}
