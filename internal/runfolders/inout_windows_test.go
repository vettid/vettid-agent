package runfolders

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/files"
	"github.com/vettid/vettid-agent/internal/redact"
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
	s, _ := openSlot(t)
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
	junction(t, filepath.Join(out, "j"), t.TempDir())
	t.Cleanup(func() { os.Remove(filepath.Join(out, "j")) })
	// The owner of what this test writes stands for the slot's runner
	// (the test's account, or Administrators when it is elevated).
	runner := ownerOf(t, filepath.Join(out, "ok.txt"))
	got, err := r.ReadOutputs([]string{"ok.txt", "missing.txt", "dir", "linked.txt", "big.bin", "j"}, runner)
	if err != nil {
		t.Fatalf("ReadOutputs: %v", err)
	}
	want := map[string]string{"ok.txt": "", "missing.txt": files.ReasonMissing, "dir": files.ReasonLink,
		"linked.txt": files.ReasonLink, "big.bin": files.ReasonSize, "j": files.ReasonLink}
	for _, o := range got {
		if o.Reason != want[o.Name] || o.Copied != (want[o.Name] == "") {
			t.Errorf("%s: copied %v, reason %q; want %q", o.Name, o.Copied, o.Reason, want[o.Name])
		}
		if o.Copied != (o.Data != nil) || (!o.Copied && o.Size != 0) {
			t.Errorf("%s: copied %v with %d bytes read, size %d", o.Name, o.Copied, len(o.Data), o.Size)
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
	// dropped, unread, and so is the rest, a small file included.
	// t4 is 10 bytes short of the cap, so ok.txt (6 bytes) would still
	// fit after t5 is dropped: it is dropped all the same.
	var names []string
	for _, n := range []string{"t1", "t2", "t3", "t4", "t5"} {
		size := files.MaxFileBytes
		if n == "t4" {
			size -= 10
		}
		write(n, make([]byte, size))
		names = append(names, n)
	}
	names = append(names, "ok.txt")
	got, err = r.ReadOutputs(names, runner)
	if err != nil {
		t.Fatal(err)
	}
	for i, o := range got {
		if wantCopied := i < 4; o.Copied != wantCopied || (!wantCopied && (o.Reason != files.ReasonSize || o.Data != nil)) {
			t.Errorf("%s past the total cap: copied %v, reason %q", o.Name, o.Copied, o.Reason)
		}
	}
	if _, err := r.ReadOutputs([]string{"a/b"}, runner); err == nil {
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

// An output swapped for a symbolic link (to a file of the service's)
// after the run is link, never followed.
func TestReadOutputsSymlink(t *testing.T) {
	if !symlinksAllowed(t) {
		t.Skip("symbolic links cannot be made here")
	}
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(secret, []byte("the service's state"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The run wrote out.txt, then it was swapped for a link.
	p := filepath.Join(r.Path(Out), "out.txt")
	if err := os.WriteFile(p, []byte("the run's"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := ownerOf(t, p)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, p); err != nil {
		t.Fatal(err)
	}
	got, err := r.ReadOutputs([]string{"out.txt"}, runner)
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

// ownerOf is path's owner SID.
func ownerOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	o, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	return o.String()
}

// A secret across a 64 KiB boundary of a file read back is redacted:
// the file is read whole before it is redacted.
func TestReadOutputsRedactAcrossReads(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "stand-in-secret-across"
	data := strings.Repeat("a", 65536-7) + secret + strings.Repeat("b", 3<<20)
	p := filepath.Join(r.Path(Out), "out.bin")
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := r.ReadOutputs([]string{"out.bin"}, ownerOf(t, p))
	if err != nil || !got[0].Copied {
		t.Fatalf("ReadOutputs: %+v, %v", got, err)
	}
	files.RedactOutputs(got, redact.NewSet([]byte(secret)))
	if !got[0].Redacted || bytes.Contains(got[0].Data, []byte(secret)) || !bytes.Contains(got[0].Data, []byte("a"+redact.Mark+"b")) {
		t.Errorf("redacted %v, %d bytes", got[0].Redacted, got[0].Size)
	}
}

// An output another handle holds an oplock on (a process of the run's
// still open on it) is not waited on: the copy-back refuses at once and
// returns nothing. One held open without read sharing is refused too.
func TestReadOutputsHeld(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(r.Path(Out), "held.txt")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := ownerOf(t, p)
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(ev)
	ov := windows.Overlapped{HEvent: ev}
	const fsctlRequestOplockLevel1 = 0x00090000
	if err := windows.DeviceIoControl(h, fsctlRequestOplockLevel1, nil, 0, nil, 0, nil, &ov); err != windows.ERROR_IO_PENDING {
		t.Fatalf("the oplock was not granted: %v", err)
	}
	done := make(chan error, 1)
	var got []files.Output
	go func() {
		var err error
		got, err = r.ReadOutputs([]string{"held.txt"}, runner)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || got != nil {
			t.Errorf("an output under an oplock: %+v, %v", got, err)
		}
		t.Logf("an output under an oplock: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the copy-back waited on another handle's oplock")
	}

	q := filepath.Join(r.Path(Out), "locked.txt")
	if err := os.WriteFile(q, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	uq, _ := windows.UTF16PtrFromString(q)
	l, err := windows.CreateFile(uq, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(l)
	if got, err := r.ReadOutputs([]string{"locked.txt"}, runner); err == nil || got != nil {
		t.Errorf("an output held without read sharing: %+v, %v", got, err)
	}
}

// Four outputs at the file cap are exactly the total cap: all copied.
func TestReadOutputsAtTheTotalCap(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, n := range []string{"c1", "c2", "c3", "c4"} {
		if err := os.WriteFile(filepath.Join(r.Path(Out), n), make([]byte, files.MaxFileBytes), 0o600); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	got, err := r.ReadOutputs(names, ownerOf(t, filepath.Join(r.Path(Out), "c1")))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range got {
		if !o.Copied || o.Size != files.MaxFileBytes {
			t.Errorf("%s at the total cap: copied %v, size %d", o.Name, o.Copied, o.Size)
		}
	}
}

// A name NTFS cannot hold is missing, and the other outputs are still
// read.
func TestReadOutputsNameNTFSRefuses(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(r.Path(Out), "ok.txt")
	if err := os.WriteFile(p, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	names := []string{"a*b.txt", "q?.txt", `say"hi"`, "<x>", "p|q", "ok.txt"}
	got, err := r.ReadOutputs(names, ownerOf(t, p))
	if err != nil {
		t.Fatalf("ReadOutputs: %v", err)
	}
	for _, o := range got[:5] {
		if o.Copied || o.Reason != files.ReasonMissing {
			t.Errorf("%q: %+v", o.Name, o)
		}
	}
	if !got[5].Copied || string(got[5].Data) != "ok" {
		t.Errorf("ok.txt beside them: %+v", got[5])
	}
}

// An output another handle holds open for writing (a process that could
// still change it) is not read: the open shares reading only, so the
// copy-back fails and returns nothing.
func TestReadOutputsHeldForWriting(t *testing.T) {
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(r.Path(Out), "w.txt")
	if err := os.WriteFile(p, []byte("w"), 0o600); err != nil {
		t.Fatal(err)
	}
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if got, err := r.ReadOutputs([]string{"w.txt"}, ownerOf(t, p)); err == nil || got != nil {
		t.Errorf("an output held for writing: %+v, %v", got, err)
	}
}

// An output really owned by another account (SYSTEM, set with the
// restore privilege) is owner, not read, while one owned by the runner
// beside it is copied. Elevated only (CI).
func TestReadOutputsAnotherOwner(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		if os.Getenv(otherUserEnv) == "1" {
			t.Fatal("not elevated")
		}
		t.Skip("needs an elevated administrator (CI)")
	}
	s, _ := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(r.Path(Out), "mine.txt")
	theirs := filepath.Join(r.Path(Out), "theirs.txt")
	for _, p := range []string{mine, theirs} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runner := ownerOf(t, mine)
	system, _ := windows.StringToSid("S-1-5-18")
	withPrivilege(t, "SeRestorePrivilege", func() {
		if err := windows.SetNamedSecurityInfo(theirs, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, system, nil, nil, nil); err != nil {
			t.Fatalf("setting the owner: %v", err)
		}
	})
	if o := ownerOf(t, theirs); o != "S-1-5-18" {
		t.Fatalf("theirs.txt is owned by %s", o)
	}
	got, err := r.ReadOutputs([]string{"mine.txt", "theirs.txt"}, runner)
	if err != nil {
		t.Fatal(err)
	}
	if !got[0].Copied || got[1].Copied || got[1].Reason != files.ReasonOwner || got[1].Data != nil || got[1].Size != 0 {
		t.Errorf("mine.txt %+v; theirs.txt %+v", got[0], got[1])
	}
}

// withPrivilege runs f on this thread impersonating the process's token
// with privilege enabled, and reverts.
func withPrivilege(t *testing.T, privilege string, f func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		t.Fatal(err)
	}
	defer windows.RevertToSelf()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, false, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(privilege), &luid); err != nil {
		t.Fatal(err)
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		t.Fatal(err)
	}
	f()
}

// readExactly reads exactly size bytes and the end: a file longer than
// size is refused, and so is a read that fails (a handle without read
// access); each returns no bytes.
func TestReadExactly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	open := func(access uint32) windows.Handle {
		t.Helper()
		u, _ := windows.UTF16PtrFromString(p)
		h, err := windows.CreateFile(u, access, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := open(windows.GENERIC_READ)
	b, err := readExactly(h, 10)
	windows.CloseHandle(h)
	if err != nil || string(b) != "0123456789" {
		t.Errorf("the whole file: %q, %v", b, err)
	}
	h = open(windows.GENERIC_READ)
	b, err = readExactly(h, 9)
	windows.CloseHandle(h)
	if err == nil || b != nil {
		t.Errorf("a file longer than its size: %q, %v", b, err)
	}
	h = open(windows.FILE_READ_ATTRIBUTES)
	b, err = readExactly(h, 10)
	windows.CloseHandle(h)
	if err == nil || b != nil {
		t.Errorf("a read that fails: %q, %v", b, err)
	}
	// Size 0 reads nothing before the end: the final read itself fails.
	h = open(windows.FILE_READ_ATTRIBUTES)
	b, err = readExactly(h, 0)
	windows.CloseHandle(h)
	if err == nil || b != nil {
		t.Errorf("a final read that fails: %q, %v", b, err)
	}
}

// OpenOutput: a regular file owned by the runner is opened, its size
// read on the handle, and held against writes and deletes while open;
// a missing name is os.ErrNotExist; a folder, a second hard link, a
// junction, another owner, and work\out a junction are refused; a name
// that is not flat is refused before anything is opened; a file held for
// writing is an error.
func TestOpenOutput(t *testing.T) {
	s, svc := openSlot(t)
	r, err := s.Prepare(false)
	if err != nil {
		t.Fatal(err)
	}
	out := r.Path(Out)
	p := filepath.Join(out, "fetched.bundle")
	body := bytes.Repeat([]byte("b"), 3<<20)
	if err := os.WriteFile(p, body, 0o600); err != nil {
		t.Fatal(err)
	}
	runner := ownerOf(t, p)
	f, size, err := r.OpenOutput("fetched.bundle", runner)
	if err != nil || size != int64(len(body)) {
		t.Fatalf("OpenOutput: %d, %v", size, err)
	}
	if err := os.WriteFile(p, []byte("changed"), 0o600); err == nil {
		t.Error("the file was written while the service held it")
	}
	if err := os.Remove(p); err == nil {
		t.Error("the file was removed while the service held it")
	}
	got, err := io.ReadAll(f)
	f.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("read %d bytes, %v", len(got), err)
	}
	if _, _, err := r.OpenOutput("missing", runner); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if err := os.Mkdir(filepath.Join(out, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(p, filepath.Join(out, "second")); err != nil {
		t.Fatal(err)
	}
	junction(t, filepath.Join(out, "j"), t.TempDir())
	t.Cleanup(func() { os.Remove(filepath.Join(out, "j")) })
	for _, name := range []string{"dir", "second", "fetched.bundle", "j"} {
		if f, _, err := r.OpenOutput(name, runner); !errors.Is(err, ErrOutputRefused) {
			if f != nil {
				f.Close()
			}
			t.Errorf("%s (two names, or not a file): %v", name, err)
		}
	}
	os.Remove(filepath.Join(out, "second"))
	if _, _, err := r.OpenOutput("fetched.bundle", "S-1-5-18"); !errors.Is(err, ErrOutputRefused) {
		t.Errorf("another owner: %v", err)
	}
	if _, _, err := r.OpenOutput(`a\b`, runner); err == nil || errors.Is(err, ErrOutputRefused) {
		t.Errorf("a name that is not flat: %v", err)
	}
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if f, _, err := r.OpenOutput("fetched.bundle", runner); err == nil {
		f.Close()
		t.Error("a file held for writing was opened")
	}
	windows.CloseHandle(h)
	// work\out a junction: refused, the target untouched.
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "state.json"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(out)
	junction(t, out, target)
	t.Cleanup(func() { os.Remove(out) })
	if _, _, err := r.OpenOutput("state.json", svc); !errors.Is(err, ErrOutputRefused) {
		t.Errorf("through work\\out a junction: %v", err)
	}
}
