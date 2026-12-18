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
	"time"
)

// infoWait is the time a socket has to answer GetInfo (§8: 1 second).
const infoWait = time.Second

// maxInfoReply bounds the reply read (chosen; not in the spec).
const maxInfoReply = 64 << 10

var errNoAnswer = errors.New("the socket did not answer GetInfo")

// varlinkInterfaces asks the socket at path what it serves. An error is a
// socket that can't answer: a connection that fails, a reply that is late,
// too long, an error, or not what GetInfo says.
func varlinkInterfaces(path string, wait time.Duration) ([]string, error) {
	c, err := net.DialTimeout("unix", path, wait)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(wait))
	if _, err := c.Write([]byte(`{"method":"org.varlink.service.GetInfo"}` + "\x00")); err != nil {
		return nil, err
	}
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if i := bytes.IndexByte(buf, 0); i >= 0 {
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
