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

// serviceRefusal: a *serviceRefusedError if pairing n's service is failed
// with one of its own exit codes (as systemd's properties say), else nil,
// also when the state can't be read. `systemctl show` answers any user.
func serviceRefusal(n string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	path, ok := systemctlPath()
	if !ok {
		return nil
	}
	c := exec.CommandContext(ctx, path, "show", "--property=ActiveState,SubState,Result,ExecMainStatus", "--", install.ConnectorServiceUnit(n))
	c.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	out, err := c.Output()
	if err != nil {
		return nil
	}
	return parseRefusal(string(out))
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
	if err != nil || !((code >= uint64(codeConfig) && code <= uint64(codeKey)) || code == uint64(codeCredentials)) {
		return nil
	}
	return &serviceRefusedError{code: uint32(code)}
}
