package runfolders

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/vettid/vettid-agent/internal/files"
)

// The inputs are written into work\in, each new; a received size that
// is not the approved one, or a bad name, writes nothing and refuses the
// run; a name written already is refused (never overwritten).
func TestWriteInputs(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	in := []files.Input{{Name: "a.txt", Approved: 5, Data: []byte("hello")}, {Name: "empty", Approved: 0}}
	if err := r.WriteInputs(in); err != nil {
		t.Fatalf("WriteInputs: %v", err)
	}
	for _, f := range in {
		b, err := os.ReadFile(filepath.Join(r.Path(In), f.Name))
		if err != nil || !bytes.Equal(b, f.Data) {
			t.Errorf("work\\in\\%s: %q, %v", f.Name, b, err)
		}
	}
	if err := r.WriteInputs([]files.Input{{Name: "a.txt", Approved: 1, Data: []byte("x")}}); err == nil {
		t.Error("an input written twice: no error")
	}
	if b, _ := os.ReadFile(filepath.Join(r.Path(In), "a.txt")); string(b) != "hello" {
		t.Errorf("work\\in\\a.txt after a second write: %q", b)
	}
	for name, bad := range map[string][]files.Input{
		"a size not approved": {{Name: "b.txt", Approved: 2, Data: []byte("abc")}},
		"a reserved name":     {{Name: "CON.txt", Approved: 0}},
	} {
		if err := r.WriteInputs(bad); err == nil {
			t.Errorf("%s: no error", name)
		}
		if _, err := os.Lstat(filepath.Join(r.Path(In), bad[0].Name)); err == nil {
			t.Errorf("%s: the file was written", name)
		}
	}
}

// The outputs: a regular file owned by the runner is copied; a missing
// name, a folder, and a file with a second hard link are not; a file
// past the per-file cap, and the rest past the total cap, are dropped.
func TestReadOutputs(t *testing.T) {
	s, svc := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	out := r.Path(Out)
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(out, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("ok.txt", []byte("result"))
	write("linked.txt", []byte("x"))
	if err := os.Link(filepath.Join(out, "linked.txt"), filepath.Join(out, "second.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(out, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	write("big.bin", make([]byte, files.MaxFileBytes+1))
	// The service's SID stands for the slot's runner here: the test's
	// account owns what it writes.
	got, err := r.ReadOutputs([]string{"ok.txt", "missing.txt", "dir", "linked.txt", "big.bin"}, svc)
	if err != nil {
		t.Fatalf("ReadOutputs: %v", err)
	}
	want := map[string]string{"ok.txt": "", "missing.txt": files.ReasonMissing, "dir": files.ReasonLink,
		"linked.txt": files.ReasonLink, "big.bin": files.ReasonSize}
	for _, o := range got {
		if o.Reason != want[o.Name] || o.Copied != (want[o.Name] == "") {
			t.Errorf("%s: copied %v, reason %q; want %q", o.Name, o.Copied, o.Reason, want[o.Name])
		}
		if o.Copied != (o.Data != nil) {
			t.Errorf("%s: copied %v with %d bytes read", o.Name, o.Copied, len(o.Data))
		}
	}
	if got[0].Size != 6 || string(got[0].Data) != "result" {
		t.Errorf("ok.txt: %d bytes, %q", got[0].Size, got[0].Data)
	}
	// Another account's file: owner, not copied.
	if got, err := r.ReadOutputs([]string{"ok.txt"}, "S-1-5-18"); err != nil || got[0].Reason != files.ReasonOwner || got[0].Data != nil {
		t.Errorf("an output not owned by the runner: %+v, %v", got, err)
	}
	// The total cap: four files at the per-file cap fill it; the fifth is
	// dropped, unread.
	var names []string
	for _, n := range []string{"t1", "t2", "t3", "t4", "t5"} {
		write(n, make([]byte, files.MaxFileBytes))
		names = append(names, n)
	}
	got, err = r.ReadOutputs(names, svc)
	if err != nil {
		t.Fatal(err)
	}
	for i, o := range got {
		if wantCopied := i < 4; o.Copied != wantCopied || (!wantCopied && o.Reason != files.ReasonSize) {
			t.Errorf("%s past the total cap: copied %v, reason %q", o.Name, o.Copied, o.Reason)
		}
	}
	if _, err := r.ReadOutputs([]string{"a/b"}, svc); err == nil {
		t.Error("a name that is not flat: no error")
	}
}

// A run that turns work\out into a junction (here to a folder holding a
// file of that name) gets nothing read: every output is link, and the
// junction's target is untouched.
func TestReadOutputsWorkOutJunction(t *testing.T) {
	s, svc := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "state.json"), []byte("the service's state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(r.Path(Out)); err != nil {
		t.Fatal(err)
	}
	junction(t, r.Path(Out), target)
	t.Cleanup(func() { os.Remove(r.Path(Out)) })
	got, err := r.ReadOutputs([]string{"state.json", "other"}, svc)
	if err != nil {
		t.Fatalf("ReadOutputs through a junction: %v", err)
	}
	for _, o := range got {
		if o.Copied || o.Reason != files.ReasonLink || o.Data != nil {
			t.Errorf("%s through a junction: %+v", o.Name, o)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(target, "state.json")); string(b) != "the service's state" {
		t.Errorf("the junction's target changed: %q", b)
	}
}

// An output that is a symbolic link (to a file of the service's) is
// link, never followed.
func TestReadOutputsSymlink(t *testing.T) {
	if !symlinksAllowed(t) {
		t.Skip("symbolic links cannot be made here")
	}
	s, svc := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(secret, []byte("the service's state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(r.Path(Out), "out.txt")); err != nil {
		t.Fatal(err)
	}
	got, err := r.ReadOutputs([]string{"out.txt"}, svc)
	if err != nil || got[0].Copied || got[0].Reason != files.ReasonLink || got[0].Data != nil {
		t.Errorf("a symbolic link: %+v, %v", got, err)
	}
}

// A run that turns work itself into a junction gets nothing read either.
func TestReadOutputsWorkJunction(t *testing.T) {
	s, svc := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if err := os.MkdirAll(filepath.Join(target, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "out", "state.json"), []byte("the service's state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(r.Path(Work)); err != nil {
		t.Fatal(err)
	}
	junction(t, r.Path(Work), target)
	t.Cleanup(func() { os.Remove(r.Path(Work)) })
	got, err := r.ReadOutputs([]string{"state.json"}, svc)
	if err != nil || got[0].Copied || got[0].Reason != files.ReasonLink || got[0].Data != nil {
		t.Errorf("work a junction: %+v, %v", got, err)
	}
}
