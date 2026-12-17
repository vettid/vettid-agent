//go:build linux

package main

import (
	"context"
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

// systemctlPath is systemctl's absolute path; tests replace it.
var systemctlPath = "/usr/bin/systemctl"

// serviceRefusal: a *serviceRefusedError if pairing n's service is failed
// with one of its own exit codes (as systemd's properties say), else nil,
// also when the state can't be read. `systemctl show` answers any user.
func serviceRefusal(n string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, systemctlPath, "show", "--property=ActiveState,SubState,Result,ExecMainStatus", "--", install.ConnectorServiceUnit(n))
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
	if !stopped || props["Result"] != "exit-code" {
		return nil
	}
	code, err := strconv.ParseUint(props["ExecMainStatus"], 10, 32)
	if err != nil || code < uint64(codeConfig) || code > uint64(codeChannel) {
		return nil
	}
	return &serviceRefusedError{code: uint32(code)}
}
