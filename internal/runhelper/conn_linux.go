//go:build linux

package runhelper

// The helper's connection (AGENT-LINUX-RUNTIME §7, "Receiving
// descriptors"): frames over a Unix stream socket, descriptors with
// SCM_RIGHTS on a `start` only, received close-on-exec and only with a
// frame's first byte.

import (
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// maxFDs is the most descriptors a frame may carry: the program, the
// three streams, the secret and the inputs (files.MaxInputs is 16).
const maxFDs = 4 + 1 + 16

// Conn is one connection of the protocol, on either end.
type Conn struct {
	c  *net.UnixConn
	wm sync.Mutex // one writer at a time
}

// NewConn wraps c.
func NewConn(c *net.UnixConn) *Conn { return &Conn{c: c} }

// Close closes the connection.
func (c *Conn) Close() error { return c.c.Close() }

// PeerCred is the peer's credentials from SO_PEERCRED, taken now.
func (c *Conn) PeerCred() (*unix.Ucred, error) {
	rc, err := c.c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	var serr error
	if err := rc.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return cred, serr
}

// closeAll closes every file.
func closeAll(fs []*os.File) {
	for _, f := range fs {
		if f != nil {
			f.Close()
		}
	}
}

// readPart reads exactly len(buf) bytes. Every receive carries a control
// buffer: any descriptor that arrives is taken and returned (with the
// first read's only legitimate), and a cut-short control message is an
// error (the descriptors that did arrive are closed).
func (c *Conn) readPart(buf []byte, first bool) ([]*os.File, error) {
	var all []*os.File
	oob := make([]byte, unix.CmsgSpace(4*maxFDs))
	for off := 0; off < len(buf); {
		n, oobn, flags, _, err := c.c.ReadMsgUnix(buf[off:], oob)
		fds, perr := parseRights(oob[:oobn])
		all = append(all, fds...)
		if perr != nil || flags&unix.MSG_CTRUNC != 0 || (len(fds) > 0 && !(first && off == 0)) {
			closeAll(all)
			return nil, ErrFrame
		}
		if err != nil {
			closeAll(all)
			if errors.Is(err, io.EOF) && (off > 0 || !first) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if n == 0 {
			closeAll(all)
			return nil, io.EOF
		}
		off += n
	}
	return all, nil
}

// parseRights takes the descriptors of the control messages; any other
// control message is refused (the descriptors are closed).
func parseRights(oob []byte) ([]*os.File, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	var files []*os.File
	var bad error
	for _, m := range msgs {
		if m.Header.Level != unix.SOL_SOCKET || m.Header.Type != unix.SCM_RIGHTS {
			bad = ErrFrame
			continue
		}
		fds, err := unix.ParseUnixRights(&m)
		if err != nil {
			bad = ErrFrame
			continue
		}
		for _, fd := range fds {
			unix.CloseOnExec(fd) // received so already; a belt for a kernel that ignored the flag
			files = append(files, os.NewFile(uintptr(fd), "received"))
		}
	}
	if bad != nil {
		closeAll(files)
		return nil, bad
	}
	return files, nil
}

// Read reads one message and the descriptors that came with its first
// byte. The caller owns the files and says which types may carry any:
// Read itself returns them for any type, and ReadChecked refuses them.
func (c *Conn) Read() (Message, []*os.File, error) {
	var h [4]byte
	// Byte zero alone (AGENT-LINUX-RUNTIME §7): the descriptors that come
	// with a frame are taken with its first byte and no other.
	files, err := c.readPart(h[:1], true)
	if err != nil {
		return Message{}, nil, err
	}
	if _, err := c.readPart(h[1:], false); err != nil {
		closeAll(files)
		return Message{}, nil, err
	}
	n := uint32(h[0])<<24 | uint32(h[1])<<16 | uint32(h[2])<<8 | uint32(h[3])
	if n == 0 || n > MaxFrame {
		closeAll(files)
		return Message{}, nil, ErrFrame
	}
	body := make([]byte, n)
	more, err := c.readPart(body, false)
	if err != nil {
		closeAll(files)
		return Message{}, nil, err
	}
	if len(more) > 0 { // readPart refuses these; kept for safety
		closeAll(files)
		closeAll(more)
		return Message{}, nil, ErrFrame
	}
	m, err := Unmarshal(body)
	if err != nil {
		closeAll(files)
		return Message{}, nil, err
	}
	return m, files, nil
}

// Send writes one message, with files (if any) attached to its first
// byte. The files stay the caller's.
func (c *Conn) Send(m Message, files ...*os.File) error {
	frame, err := Marshal(m)
	if err != nil {
		return err
	}
	c.wm.Lock()
	defer c.wm.Unlock()
	var oob []byte
	if len(files) > 0 {
		fds := make([]int, len(files))
		for i, f := range files {
			fds[i] = int(f.Fd())
		}
		oob = unix.UnixRights(fds...)
	}
	n, _, err := c.c.WriteMsgUnix(frame, oob, nil)
	if err != nil {
		return err
	}
	for n < len(frame) {
		k, err := c.c.Write(frame[n:])
		if err != nil {
			return err
		}
		n += k
	}
	runtime.KeepAlive(files)
	return nil
}

// SetDeadline sets the read and write deadline (the zero time clears it).
func (c *Conn) SetDeadline(t time.Time) error { return c.c.SetDeadline(t) }
