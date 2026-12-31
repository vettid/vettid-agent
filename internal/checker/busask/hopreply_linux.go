//go:build linux

package busask

// The hop's reply (AGENT-LINUX-RUNTIME §11.4): everything the hop says is
// the member's word, since it runs as the member. It says one line of a
// fixed form, "pid <decimal>\n", in at most MaxHopReply bytes, on a channel
// only it can write to; anything else is "could not check".
//
// The channel is a FIFO the checker makes in a folder only root can enter
// (FifoBase), given to systemd as the hop unit's standard output
// (StandardOutput=file:<fifo>). The checker keeps the read end. No
// descriptor is passed on the bus: busask's bus connections take no unix
// descriptors. The hop sees the checker gone (its write end gets POLLERR once
// the read end is closed, however the checker ended) and stops what it
// started (chosen; not in the spec).

import (
	"errors"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// MaxHopReply is the most bytes a reply may have, newline included: "pid "
// and at most seven digits (the kernel's pid_max is 4194304, 2^22).
const MaxHopReply = 32

// maxPid is the kernel's largest pid_max.
const maxPid = 1 << 22

var errHopReply = errors.New("the hop's reply is not the fixed form")

// HopReplyLine is the one line the hop says.
func HopReplyLine(pid int) []byte { return []byte("pid " + strconv.Itoa(pid) + "\n") }

// ParseHopReply takes every byte read from the channel: exactly
// "pid <decimal>\n", the decimal with no sign, no leading zero and no more
// than seven digits, a pid above 1 and at most 2^22. Extra bytes after the
// newline, a missing newline, a wrong form or a zero, negative or huge pid
// are errors. The channel is read only until the first newline has come, so
// bytes written after that read are never seen at all (not an error: the
// line is the whole reply; chosen, not in the spec).
func ParseHopReply(b []byte) (int, error) {
	if len(b) > MaxHopReply || len(b) < len("pid 2\n") || string(b[:4]) != "pid " || b[len(b)-1] != '\n' {
		return 0, errHopReply
	}
	d := b[4 : len(b)-1]
	if len(d) > 7 || d[0] == '0' {
		return 0, errHopReply
	}
	n := 0
	for _, c := range d {
		if c < '0' || c > '9' {
			return 0, errHopReply
		}
		n = n*10 + int(c-'0')
	}
	if n <= 1 || n > maxPid {
		return 0, errHopReply
	}
	return n, nil
}

// replyChan is the channel on the checker.
type replyChan interface {
	// Path is the FIFO that systemd opens as the hop's standard output.
	Path() string
	SetReadDeadline(t time.Time) error
	Read(p []byte) (int, error)
	// Release closes the checker's own write end, once the hop has opened its
	// own (its unit is active): the end of the hop is then an end of file.
	Release()
	// Close closes the channel and removes its FIFO and folder.
	Close() error
}

// FifoBase is the folder, root's alone (mode 0700), in which each reply
// FIFO gets a folder of its own. It is under /run/systemd so that the FIFO
// carries the label systemd may write to under SELinux (init_var_run_t,
// inherited from the folder; measured on Fedora 45: a FIFO anywhere else
// under /run is refused to init_t) (chosen; not in the spec).
const FifoBase = "/run/systemd/vettid-agent"

// fifoChan is a FIFO in a folder of its own that only root can enter. Root
// holds the read end, opened before the start so that systemd's open of the
// write end does not wait, and a write end of its own so that the read end
// never reports an end of file before the hop has opened its side: the end
// of the hop is seen from its unit's state instead. The hop sees the
// checker gone (its write end gets POLLERR once the read end is closed).
type fifoChan struct {
	dir  string
	path string
	r, w *os.File
}

func newFifo(base string) (replyChan, error) {
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(base, "hop-")
	if err != nil {
		return nil, err
	}
	c := &fifoChan{dir: dir, path: dir + "/out"}
	if err := unix.Mkfifo(c.path, 0o600); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	if c.r, err = os.OpenFile(c.path, os.O_RDONLY|syscall.O_NONBLOCK, 0); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	if c.w, err = os.OpenFile(c.path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err != nil {
		c.r.Close()
		os.RemoveAll(dir)
		return nil, err
	}
	return c, nil
}

func (c *fifoChan) Release()                          { c.w.Close() }
func (c *fifoChan) Path() string                      { return c.path }
func (c *fifoChan) SetReadDeadline(t time.Time) error { return c.r.SetReadDeadline(t) }
func (c *fifoChan) Read(p []byte) (int, error)        { return c.r.Read(p) }
func (c *fifoChan) Close() error {
	c.w.Close()
	err := c.r.Close()
	_ = os.Remove(c.path)
	_ = os.Remove(c.dir)
	return err
}
