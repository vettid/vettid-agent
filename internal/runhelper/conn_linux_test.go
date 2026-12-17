//go:build linux

package runhelper

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func connPair(t *testing.T) (a, b *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "sp")
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c.(*net.UnixConn)
	}
	return mk(fds[0]), mk(fds[1])
}

func pipeFiles(t *testing.T, n int) []*os.File {
	t.Helper()
	var out []*os.File
	for i := 0; i < n; i++ {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		out = append(out, r)
	}
	return out
}

func TestConnDescriptorsArriveWithTheFirstByte(t *testing.T) {
	a, b := connPair(t)
	ca, cb := NewConn(a), NewConn(b)
	files := pipeFiles(t, 3)
	m := goodStart()
	if err := ca.Send(m, files...); err != nil {
		t.Fatal(err)
	}
	got, recv, err := cb.Read()
	if err != nil || got.Run != goodRun || len(recv) != 3 {
		t.Fatalf("%+v %d %v", got, len(recv), err)
	}
	for _, f := range recv {
		// close-on-exec, as MSG_CMSG_CLOEXEC makes them.
		fl, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
		if err != nil || fl&unix.FD_CLOEXEC == 0 {
			t.Errorf("a received descriptor is not close-on-exec: %v %v", fl, err)
		}
		f.Close()
	}
	// A message with none.
	if err := ca.Send(Message{Type: TypeRefuse, Run: goodRun}); err != nil {
		t.Fatal(err)
	}
	got, recv, err = cb.Read()
	if err != nil || got.Type != TypeRefuse || len(recv) != 0 {
		t.Fatalf("%+v %d %v", got, len(recv), err)
	}
}

// Descriptors that arrive with any other read than a frame's first are
// refused and closed, and the connection is ended (§7).
func TestConnDescriptorsOnALaterReadAreRefused(t *testing.T) {
	a, b := connPair(t)
	cb := NewConn(b)
	frame, _ := Marshal(Message{Type: TypeRefuse, Run: goodRun})
	if _, err := a.Write(frame[:6]); err != nil {
		t.Fatal(err)
	}
	f := pipeFiles(t, 1)[0]
	oob := unix.UnixRights(int(f.Fd()))
	if _, _, err := a.WriteMsgUnix(frame[6:], oob, nil); err != nil {
		t.Fatal(err)
	}
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, files, err := cb.Read(); err == nil || len(files) != 0 {
		t.Fatalf("accepted: %v %d", err, len(files))
	}
}

// More descriptors than the buffer holds: the kernel truncates the control
// data, and the frame is refused.
func TestConnTruncatedControlDataIsRefused(t *testing.T) {
	a, b := connPair(t)
	cb := NewConn(b)
	frame, _ := Marshal(goodStart())
	var fds []int
	for _, f := range pipeFiles(t, 40) {
		fds = append(fds, int(f.Fd()))
	}
	if _, _, err := a.WriteMsgUnix(frame, unix.UnixRights(fds...), nil); err != nil {
		t.Skipf("the kernel refused 40 descriptors: %v", err)
	}
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, files, err := cb.Read(); err == nil || len(files) != 0 {
		t.Fatalf("accepted: %v %d", err, len(files))
	}
}

func TestConnRefusesABadFrameAndEOF(t *testing.T) {
	a, b := connPair(t)
	cb := NewConn(b)
	if _, err := a.Write([]byte{0, 0, 0, 5, 'n', 'o', 'p', 'e', '!'}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cb.Read(); err == nil {
		t.Error("a bad body accepted")
	}
	a.Close()
	if _, _, err := cb.Read(); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("end of stream: %v", err)
	}
}

func TestPeerCred(t *testing.T) {
	a, _ := connPair(t)
	cred, err := NewConn(a).PeerCred()
	if err != nil || int(cred.Uid) != os.Getuid() {
		t.Fatalf("%v %v", cred, err)
	}
}

// A frame of no bytes or over MaxFrame is refused before its body is read.
func TestConnRefusesFramesOutsideTheLimit(t *testing.T) {
	for _, n := range []uint32{0, MaxFrame + 1, 1 << 31, 0xffffffff} {
		a, b := connPair(t)
		cb := NewConn(b)
		if _, err := a.Write([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}); err != nil {
			t.Fatal(err)
		}
		_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, _, err := cb.Read(); !errors.Is(err, ErrFrame) {
			t.Errorf("length %d: %v", n, err)
		}
	}
	// One of exactly MaxFrame is read to its end (and then refused as
	// not a message, not as too long).
	a, b := connPair(t)
	cb := NewConn(b)
	go func() {
		hdr := []byte{0, 0x10, 0, 0}
		_, _ = a.Write(hdr)
		_, _ = a.Write(make([]byte, MaxFrame))
	}()
	_ = b.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, _, err := cb.Read(); err == nil {
		t.Errorf("a frame of MaxFrame zero bytes: %v", err)
	}
}

// The first byte of a frame is read alone: descriptors sent with the
// header's second byte are refused as arriving on a later read.
func TestConnByteZeroAlone(t *testing.T) {
	a, b := connPair(t)
	cb := NewConn(b)
	frame, _ := Marshal(Message{Type: TypeRefuse, Run: goodRun})
	if _, err := a.Write(frame[:1]); err != nil {
		t.Fatal(err)
	}
	f := pipeFiles(t, 1)[0]
	if _, _, err := a.WriteMsgUnix(frame[1:], unix.UnixRights(int(f.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	_ = b.SetReadDeadline(time.Now().Add(3 * time.Second))
	done := make(chan struct{})
	var files []*os.File
	var rerr error
	go func() { _, files, rerr = cb.Read(); close(done) }()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("the read did not end")
	}
	if rerr == nil || len(files) != 0 {
		t.Fatalf("descriptors with byte one accepted: %v %d", rerr, len(files))
	}
}
