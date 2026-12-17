//go:build linux

package runhelper

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
)

// The helper's exit codes at its start, read from systemd by the elevated
// status (chosen; not in the spec).
const (
	ExitConfig   = 120 // the configuration file is missing or fails its check
	ExitAccounts = 121 // the accounts are not kept apart
	ExitSocket   = 122 // the socket systemd passed is not the helper's
	ExitRunRoot  = 123 // the run root is not as install makes it, or its tmpfs is not there
	ExitCgroup   = 124 // the helper's cgroup can't be set up
	ExitProgram  = 125 // the helper's program is not in a root-owned place
	ExitCore     = 126 // the core handler is one the helper refuses
	ExitNotUnit  = 127 // not started by its socket
)

// Start is the helper's own start (AGENT-LINUX-RUNTIME §6): it checks its
// socket, reads its root-owned configuration, checks the accounts as the
// service does, the program it will start the launcher from, the core
// handler, the run root and its cgroup, and returns the helper and the
// listener. The int is the exit code when the error is not nil.
func Start(name string, log *slog.Logger) (*Helper, *net.UnixListener, int, error) {
	l, err := channel.ActivatedUnixListener(SocketPath(name))
	if err != nil {
		if errors.Is(err, channel.ErrNotActivated) {
			return nil, nil, ExitNotUnit, err
		}
		return nil, nil, ExitSocket, err
	}
	fail := func(code int, err error) (*Helper, *net.UnixListener, int, error) {
		l.Close()
		return nil, nil, code, err
	}
	cfg, err := channel.ReadServiceConfig(name)
	if err != nil {
		return fail(ExitConfig, err)
	}
	if err := channel.CheckAccountsFor(name, cfg); err != nil {
		return fail(ExitAccounts, err)
	}
	var gids [2]uint32
	for i := range gids {
		u, err := user.LookupId(strconv.FormatUint(uint64(cfg.RunnerUIDs[i]), 10))
		if err != nil {
			return fail(ExitAccounts, err)
		}
		g, err := strconv.ParseUint(u.Gid, 10, 32)
		if err != nil || g == 0 {
			return fail(ExitAccounts, errors.New("a runner's group is not usable"))
		}
		gids[i] = uint32(g)
	}
	exe, err := os.Executable()
	if err == nil {
		err = checkProgram(exe)
	}
	if err != nil {
		return fail(ExitProgram, err)
	}
	read := func() (string, error) {
		b, err := os.ReadFile("/proc/sys/kernel/core_pattern")
		return string(b), err
	}
	if p, err := read(); err != nil || CheckCorePattern(p) != nil {
		return fail(ExitCore, errors.New("the core handler is one the helper refuses"))
	}
	root, err := OpenRunRoot(RunRootPath(name))
	if err != nil {
		return fail(ExitRunRoot, err)
	}
	cg, err := OpenCgroups("/sys/fs/cgroup")
	if err != nil {
		root.Close()
		return fail(ExitCgroup, err)
	}
	h := New(Config{
		Name: name, Svc: cfg, RunnerGIDs: gids, Root: root, Cg: cg, CgroupRoot: "/sys/fs/cgroup",
		LauncherPath: exe, Admin: GroupCheck, CorePattern: read, Log: log,
		Cleaners: [2]*Cleaner{
			NewCleaner(cfg.RunnerUIDs[0], channel.RunnerUser(name, 1)),
			NewCleaner(cfg.RunnerUIDs[1], channel.RunnerUser(name, 2)),
		},
	})
	return h, l, 0, nil
}

// checkProgram checks the program the launcher is started from: a regular
// file owned by root with no group or other write, in folders only root
// can change (§6, "Its own start").
func checkProgram(exe string) error {
	if err := channel.CheckRootFolders(filepath.Dir(exe)); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Lstat(exe, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0o022 != 0 {
		return fmt.Errorf("the helper's program is not a root-owned file others can't change")
	}
	return nil
}
