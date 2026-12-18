//go:build linux

package checker

import (
	"io"
	"time"

	"golang.org/x/sys/unix"
)

// Wait is the checker's own program in the mode that only waits (the
// no-session subject, AGENT-LINUX-RUNTIME §11.5): it sets NoNewPrivs, says
// so with one byte, and sleeps until it is killed or WaitBound passes. It
// reads and writes nothing else and holds no descriptor but its output.
func Wait(out io.WriteCloser) int {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return 1
	}
	if _, err := out.Write([]byte("r")); err != nil {
		return 1
	}
	_ = out.Close()
	time.Sleep(WaitBound)
	return 0
}
