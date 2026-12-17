//go:build linux

package main

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/vettid/vettid-agent/internal/install"
)

// On Linux systemd's socket starts the service when the stub connects, so
// the stub only dials (stubStartService stays nil). It asks systemd why a
// channel that isn't the service's is there only to say the service's own
// reason, when it stopped with a code of its own.
func init() { stubServiceRefusal = serviceRefusal }

// systemctlPaths are where systemctl is, tried in order; no PATH search.
// Tests replace it.
var systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}

func systemctlPath() (string, bool) {
	for _, p := range systemctlPaths {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, true
		}
	}
	return "", false
}

// How long systemctl may take, and how long after that its output pipe
// may stay open (a program it started that holds the pipe is cut off);
// tests shorten them.
var (
	systemctlTimeout   = 5 * time.Second
	systemctlWaitDelay = 2 * time.Second
)

// maxSystemctlOutput bounds what is read of systemctl's answer; four
// properties fit in far less. More than that is no answer.
const maxSystemctlOutput = 64 << 10

// cappedBuffer keeps at most max bytes and notes any more, still taking
// every write so the program never blocks on a full pipe.
type cappedBuffer struct {
	buf  []byte
	max  int
	over bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - len(c.buf); len(p) <= room {
		c.buf = append(c.buf, p...)
	} else {
		c.buf = append(c.buf, p[:room]...)
		c.over = true
	}
	return len(p), nil
}

// serviceRefusal: a *serviceRefusedError if pairing n's service is failed
// with one of its own exit codes (as systemd's properties say), else nil,
// also when the state can't be read. `systemctl show` answers any user.
func serviceRefusal(n string) error {
	ctx, cancel := context.WithTimeout(context.Background(), systemctlTimeout)
	defer cancel()
	path, ok := systemctlPath()
	if !ok {
		return nil
	}
	c := exec.CommandContext(ctx, path, "show", "--property=ActiveState,SubState,Result,ExecMainStatus", "--", install.ConnectorServiceUnit(n))
	c.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	c.WaitDelay = systemctlWaitDelay
	out := &cappedBuffer{max: maxSystemctlOutput}
	c.Stdout = out
	if err := c.Run(); err != nil || out.over {
		return nil
	}
	return parseRefusal(string(out.buf))
}

// parseRefusal reads `systemctl show`'s properties: the unit failed, or
// waits to restart, after exiting with one of the service's own codes.
func parseRefusal(out string) error {
	props := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			props[k] = v
		}
	}
	// failed, or waiting to start again (Restart=on-failure holds the
	// unit in auto-restart for RestartSec after each failed start).
	stopped := props["ActiveState"] == "failed" || (props["ActiveState"] == "activating" && props["SubState"] == "auto-restart")
	// start-limit-hit: the last exit's status is kept, and the stub finds
	// the socket gone.
	if !stopped || (props["Result"] != "exit-code" && props["Result"] != "start-limit-hit") {
		return nil
	}
	code, err := strconv.ParseUint(props["ExecMainStatus"], 10, 32)
	if err != nil || !((code >= uint64(codeConfig) && code <= uint64(codeKeyUnsafe)) || code == uint64(codeCredentials)) {
		return nil
	}
	return &serviceRefusedError{code: uint32(code)}
}
