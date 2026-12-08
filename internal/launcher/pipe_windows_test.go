//go:build windows

package launcher

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"golang.org/x/sys/windows"
)

// TestPipeOpenExact: the run pipes grant the logon SID exactly
// FILE_WRITE_DATA|SYNCHRONIZE (report) and
// FILE_READ_DATA|FILE_READ_ATTRIBUTES|SYNCHRONIZE (secret). Here they
// grant this user just that. CreateFile is refused on the report pipe,
// because it adds FILE_READ_ATTRIBUTES; openPipe asks for exactly the
// rights and moves data on both. Runs as any user.
func TestPipeOpenExact(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := u.User.Sid.String()
	w := &world{t: t, service: "S-1-5-18", logon: me}

	rp := w.pipe(true, fmt.Sprintf("D:P(A;;FA;;;SY)(A;;0x100002;;;%s)", me))
	n, _ := windows.UTF16PtrFromString(rp.name)
	h, err := windows.CreateFile(n, reportPipeRights, 0, nil, windows.OPEN_EXISTING, windows.SECURITY_SQOS_PRESENT|0x00010000, 0)
	if err == nil {
		windows.CloseHandle(h)
		t.Fatal("CreateFile opened the write-only report pipe; the exact open is not needed")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("CreateFile on the report pipe: %v", err)
	}
	c, err := openPipe(rp.name, reportPipeRights)
	if err != nil {
		t.Fatalf("openPipe on the report pipe: %v", err)
	}
	if err := WriteFrame(&handleWriter{h: c}, &Report{Kind: KindEarly, LogonSID: "S-1-5-5-0-1"}); err != nil {
		t.Fatalf("writing a frame: %v", err)
	}
	windows.CloseHandle(c)
	if r, err := ReadFrame(rp); err != nil || r.LogonSID != "S-1-5-5-0-1" {
		t.Fatalf("reading the frame: %+v, %v", r, err)
	}

	sp := w.pipe(false, fmt.Sprintf("D:P(A;;0x100081;;;SY)(A;;0x100081;;;%s)", me))
	c, err = openPipe(sp.name, secretPipeRights)
	if err != nil {
		t.Fatalf("openPipe on the secret pipe: %v", err)
	}
	defer windows.CloseHandle(c)
	// As the service does: one write, flushed (it returns once the
	// reader has read it all), then the pipe closed.
	wrote := make(chan error, 1)
	go func() {
		_, err := (&handleWriter{h: sp.h}).Write([]byte("value"))
		_ = windows.FlushFileBuffers(sp.h)
		windows.CloseHandle(sp.h)
		sp.h = 0
		wrote <- err
	}()
	got, err := readAll(c, MaxFrame)
	if werr := <-wrote; werr != nil {
		t.Fatal(werr)
	}
	if err != nil || !bytes.Equal(got, []byte("value")) {
		t.Fatalf("reading the secret pipe: %q, %v", got, err)
	}

	for _, bad := range []string{`\\host\pipe\vettid-run-0123456789abcdef`, `\\.\pipe\`, `\\.\pipe\a\b`, `C:\x`} {
		if _, err := openPipe(bad, reportPipeRights); err == nil {
			t.Errorf("openPipe(%q) opened", bad)
		}
	}
}
