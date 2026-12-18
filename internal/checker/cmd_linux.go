//go:build linux

package checker

import (
	"os"
	"os/exec"
	"syscall"
)

// newCmd is the waiting program's command: as the member with its groups,
// in a session of its own (not a logind one), killed when the checker dies,
// an empty environment, no input, and the pipe for its one byte as its only
// output. Go closes every other descriptor at exec.
func newCmd(path string, args []string, ready *os.File, uid, gid uint32, groups []uint32) *exec.Cmd {
	cmd := exec.Command(path, args...)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdout = ready
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: groups},
		Setsid:     true,
		Pdeathsig:  syscall.SIGKILL,
	}
	return cmd
}
