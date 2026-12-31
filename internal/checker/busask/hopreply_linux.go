//go:build linux

package busask

// The hop's reply (AGENT-LINUX-RUNTIME §11.4): everything the hop says is
// the member's word, since it runs as the member. It says one line of a
// fixed form, "pid <decimal>\n", in at most MaxHopReply bytes, on a channel
// only it can write to; anything else is "could not check".
//
// The channel is a pipe the checker makes: its write end is handed to
// systemd in StartTransientUnit itself (StandardOutputFileDescriptor=, a
// unix fd on the bus, as `systemd-run --pipe` hands its own) and becomes the
// hop's standard output, the only descriptor of it. No file, socket or name
// exists for another process to write to or for the member to open, and
// nothing in the file system is left behind. The checker keeps the read end;
// the hop sees the checker gone (its write end gets POLLERR once the read end
// is closed, however the checker ended) and stops what it started. Chosen
// over a root-owned FIFO or socket in the checker's folder, which the member
// would have to reach and which SELinux's init_t may not write (measured on
// Fedora 45) (chosen; not in the spec).

import (
	"errors"
	"os"
	"strconv"
	"time"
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
	// Peer is the end handed to systemd for the hop's standard output.
	Peer() *os.File
	// ClosePeer closes the checker's own copy of it, once systemd has it:
	// the reader then sees the end of file when the hop's side is gone.
	ClosePeer()
	SetReadDeadline(t time.Time) error
	Read(p []byte) (int, error)
	// Close closes both ends.
	Close() error
}

type pipeChan struct{ r, w *os.File }

func newPipe() (replyChan, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	return &pipeChan{r, w}, nil
}

func (c *pipeChan) Peer() *os.File                    { return c.w }
func (c *pipeChan) ClosePeer()                        { c.w.Close() }
func (c *pipeChan) SetReadDeadline(t time.Time) error { return c.r.SetReadDeadline(t) }
func (c *pipeChan) Read(p []byte) (int, error)        { return c.r.Read(p) }
func (c *pipeChan) Close() error {
	c.w.Close()
	return c.r.Close()
}
