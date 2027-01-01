package runhelper

import (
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
		return &CoreHandlerError{Handler: "an empty core pattern", msg: "the core pattern is empty or unreadable"}
	case strings.HasPrefix(p, "@"):
		return &CoreHandlerError{Handler: p, msg: "the core pattern is a socket handler"}
	case !strings.HasPrefix(p, "|"):
		return nil // a file pattern
	}
	fields := strings.Fields(strings.TrimPrefix(p, "|"))
	if len(fields) == 0 {
		return &CoreHandlerError{Handler: p, msg: "the core pattern is a handler with no program"}
	}
	switch fields[0] {
	case "/lib/systemd/systemd-coredump", "/usr/lib/systemd/systemd-coredump":
		return nil
	}
	return &CoreHandlerError{Handler: fields[0], Apport: fields[0] == ApportProgram,
		msg: "the core pattern is a handler the helper does not know (apport and others are refused)"}
}

// ApportProgram is Ubuntu's crash reporter, the handler install tells the
// person how to turn off.
const ApportProgram = "/usr/share/apport/apport"

// CoreHandlerError is a core pattern CheckCorePattern refuses. Handler
// names what the computer hands crashed programs' memory to (the program's
// path, or the pattern for a socket form); Apport says it is Ubuntu's crash
// reporter.
type CoreHandlerError struct {
	Handler string
	Apport  bool
	msg     string
}

func (e *CoreHandlerError) Error() string { return e.msg }
