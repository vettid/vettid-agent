package runhelper

import (
	"errors"
	"strings"
)

// CheckCorePattern judges /proc/sys/kernel/core_pattern (AGENT-LINUX-RUNTIME
// §6, "Core dumps"): a crashed run's core holds its secret. Accepted: a
// plain file pattern, which writes nothing for a run whose hard limit is 1,
// and systemd-coredump. Refused: apport, any other handler, and the socket
// forms (`@`, `@@`) of Linux 6.16 and later.
func CheckCorePattern(p string) error {
	p = strings.TrimRight(p, "\n\x00")
	switch {
	case p == "":
		return errors.New("the core pattern is empty or unreadable")
	case strings.HasPrefix(p, "@"):
		return errors.New("the core pattern is a socket handler")
	case !strings.HasPrefix(p, "|"):
		return nil // a file pattern
	}
	fields := strings.Fields(strings.TrimPrefix(p, "|"))
	if len(fields) == 0 {
		return errors.New("the core pattern is a handler with no program")
	}
	switch fields[0] {
	case "/lib/systemd/systemd-coredump", "/usr/lib/systemd/systemd-coredump":
		return nil
	}
	return errors.New("the core pattern is a handler the helper does not know (apport and others are refused)")
}
