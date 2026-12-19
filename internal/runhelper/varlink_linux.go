//go:build linux

package runhelper

// The helper's own Varlink question (AGENT-LINUX-CHECKER §8): what a socket
// under /run/systemd serves, asked with org.varlink.service.GetInfo on a
// connection the helper opens itself, in at most a second.

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// infoWait is the time a socket has to answer GetInfo (§8: 1 second).
const infoWait = time.Second

// maxInfoReply bounds the reply read (chosen; not in the spec).
const maxInfoReply = 64 << 10

// afterOpenPath is a test seam: called between the opening of the socket's
// file and the connection to it.
var afterOpenPath = func() {}

var errNoAnswer = errors.New("the socket did not answer GetInfo")

// varlinkInterfaces asks the socket at path what it serves. The socket is
// opened once, by its name without following a link (O_PATH), and judged
// and connected to through that descriptor, so a link or a rename put in
// its place meanwhile can't redirect the connection; the identity returned
// is that of the file asked. An error is a socket that can't answer: not
// a socket, a connection that fails, a reply that is late, too long, an
// error, not what GetInfo says, or one that does not serve
// org.varlink.service.
func varlinkInterfaces(p string, wait time.Duration) ([]string, ident, error) {
	fd, err := unix.Open(p, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ident{}, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, ident{}, err
	}
	id := identOf(&st)
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil, id, errNoAnswer
	}
	afterOpenPath()
	ifs, err := askInfo("/proc/self/fd/"+strconv.Itoa(fd), wait)
	return ifs, id, err
}

func askInfo(path string, wait time.Duration) ([]string, error) {
	// One deadline for the connection and the reply: the second a socket has
	// (§8) is not given twice.
	end := time.Now().Add(wait)
	c, err := (&net.Dialer{Deadline: end}).Dial("unix", path)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(end)
	if _, err := c.Write([]byte(`{"method":"org.varlink.service.GetInfo"}` + "\x00")); err != nil {
		return nil, err
	}
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if i := bytes.IndexByte(buf, 0); i >= 0 {
			// The frame is what comes before the terminator, whole or not in
			// the one read: a reply over the bound is none, though it ends.
			if i > maxInfoReply {
				return nil, errNoAnswer
			}
			buf = buf[:i]
			break
		}
		if err != nil || len(buf) > maxInfoReply {
			return nil, errNoAnswer
		}
	}
	var r struct {
		Error      string `json:"error"`
		Parameters *struct {
			Interfaces []string `json:"interfaces"`
		} `json:"parameters"`
	}
	if err := json.Unmarshal(buf, &r); err != nil || r.Error != "" || r.Parameters == nil {
		return nil, errNoAnswer
	}
	if !slices.Contains(r.Parameters.Interfaces, "org.varlink.service") {
		return nil, errNoAnswer // every Varlink service serves it; an empty list is no answer
	}
	return r.Parameters.Interfaces, nil
}

// allAllowed says whether every interface is one of the allowed five,
// matched exactly.
func allAllowed(ifs []string) bool {
	for _, i := range ifs {
		if !slices.Contains(allowedInterfaces, i) {
			return false
		}
	}
	return true
}
