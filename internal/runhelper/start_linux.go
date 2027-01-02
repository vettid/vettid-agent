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
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/admincheck"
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
	ExitKernel   = 128 // the kernel is older than 5.14
)

// kernelGate refuses a kernel older than 5.14 or one whose release can't
// be read.
func kernelGate() error {
	if !kernelAtLeastStrict(5, 14) {
		return errors.New("the kernel is older than 5.14 or its release is not readable")
	}
	return nil
}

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
	return startWith(name, l, cfg, log)
}

// startWith is Start from the point the configuration is read.
func startWith(name string, l *net.UnixListener, cfg channel.ServiceConfig, log *slog.Logger) (*Helper, *net.UnixListener, int, error) {
	// From here the connector's uid is known: a start that fails is
	// answered to the connection that started it (NotReady) before the
	// helper exits with the code, so the connector refuses at once and
	// does not wait for a helper that is not coming.
	notReady := func(code int, word string, err error) (*Helper, *net.UnixListener, int, error) {
		return nil, nil, code, &NotReady{L: l, UID: cfg.ConnectorUID, Code: word, Err: err}
	}
	// The helper needs cgroup.kill (Linux 5.14): without it a run that
	// ignores SIGTERM could not be ended as a whole, and the run path needs
	// faccessat2 (5.8) too. An older or unreadable release is refused (the
	// version is read strictly), and the key baseline of the sweeper's
	// confirmation was measured on kernels of this age (chosen; not in the
	// spec).
	if err := kernelGate(); err != nil {
		return notReady(ExitKernel, CodeHelperNotReady, err)
	}
	if err := channel.CheckAccountsFor(name, cfg); err != nil {
		return notReady(ExitAccounts, CodeHelperNotReady, err)
	}
	var gids [2]uint32
	for i := range gids {
		u, err := user.LookupId(strconv.FormatUint(uint64(cfg.RunnerUIDs[i]), 10))
		if err != nil {
			return notReady(ExitAccounts, CodeHelperNotReady, err)
		}
		g, err := strconv.ParseUint(u.Gid, 10, 32)
		if err != nil || g == 0 {
			return notReady(ExitAccounts, CodeHelperNotReady, errors.New("a runner's group is not usable"))
		}
		gids[i] = uint32(g)
	}
	// An empty home in the account database means the member has no home
	// folder: there is nothing to protect, and the launcher's check of it
	// is not made (a home that is named is always checked).
	memberHome, err := channel.HomeOf(cfg.MemberUID)
	if err != nil {
		return notReady(ExitAccounts, CodeHelperNotReady, err)
	}
	exe, err := os.Executable()
	if err == nil {
		err = checkProgram(exe)
	}
	if err != nil {
		return notReady(ExitProgram, CodeHelperNotReady, err)
	}
	read := func() (string, error) {
		b, err := os.ReadFile("/proc/sys/kernel/core_pattern")
		return string(b), err
	}
	if p, err := read(); err != nil || CheckCorePattern(p) != nil {
		return notReady(ExitCore, CodeCoreHandler, errors.New("the core handler is one the helper refuses"))
	}
	root, err := OpenRunRoot(RunRootPath(name))
	if err != nil {
		return notReady(ExitRunRoot, CodeHelperNotReady, err)
	}
	cg, err := OpenCgroups("/sys/fs/cgroup")
	if err != nil {
		root.Close()
		return notReady(ExitCgroup, CodeHelperNotReady, err)
	}
	// What the unit hides is checked from here on (AGENT-LINUX-CHECKER §8).
	// varlink.json is read once: the unit's list was made from it. With no
	// file every run and proxy is refused as "not checked" (install always
	// writes it); a file that is there and not usable refuses every run
	// and proxy.
	vf, vstate := readVarlinkState(name)
	switch vstate {
	case VarlinkBad:
		log.Warn("varlink.json is not usable", "code", HiddenFile)
	case VarlinkMissing:
		log.Warn("varlink.json is not there; install --upgrade writes it", "code", HiddenNoFile)
	}
	// The resolver's files for the runs: the copy folder is made readable
	// now, before the helper serves, so before any run exists.
	var kept []string
	for _, k := range vf.Kept {
		kept = append(kept, k.Path)
	}
	rc := NewResolverCopy(name, kept, log.Warn)
	rc.Prepare()
	rc.Refresh()
	hc := HiddenConfig{File: vf, State: vstate, Log: log}
	if hiddenTestConfig != nil {
		hiddenTestConfig(&hc)
	}
	guard := NewHiddenGuard(hc)
	ac := NewAdminChecker(cfg, unitSystem(cfg.MemberUID), startExternal(name, cfg.MemberUID, log))
	h := New(Config{
		Name: name, Svc: cfg, MemberHome: memberHome, RunnerGIDs: gids, Root: root, Cg: cg, CgroupRoot: "/sys/fs/cgroup",
		LauncherPath: exe, Hidden: guard, Resolver: rc, Admin: ac.Check, AdminProxy: ac.CheckProxy, CorePattern: read, Log: log,
		Cleaners: [2]*Cleaner{
			NewCleaner(cfg.RunnerUIDs[0], gids[0], channel.RunnerUser(name, 1), exe),
			NewCleaner(cfg.RunnerUIDs[1], gids[1], channel.RunnerUser(name, 2), exe),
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

// NotReady is the error of a start that failed after the configuration was
// read. The listener is still open: Answer serves the one connection that
// started the helper with the refusal, so the connector does not wait
// (chosen; not in the spec: §6 has the helper exit; the exit code is the
// same).
type NotReady struct {
	L    *net.UnixListener
	UID  uint32 // the connector's uid
	Code string // the refusal's word, for the connector
	Err  error
}

func (e *NotReady) Error() string { return e.Err.Error() }
func (e *NotReady) Unwrap() error { return e.Err }

// Answer waits a few seconds for the connection that started the helper,
// sends an `error` message with the word if the peer is the connector, and
// closes the listener. Anyone else is closed on, unanswered.
func (e *NotReady) Answer() {
	defer e.L.Close()
	for i := 0; i < 3; i++ {
		_ = e.L.SetDeadline(time.Now().Add(2 * time.Second))
		c, err := e.L.AcceptUnix()
		if err != nil {
			return
		}
		conn := NewConn(c)
		if cred, err := conn.PeerCred(); err == nil && cred.Uid == e.UID {
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			_ = conn.Send(Message{Type: TypeError, Code: CodeWord(e.Code)})
			conn.Close()
			return
		}
		conn.Close()
	}
}

// unitSystem is the checker's view of the machine from inside the helper's
// unit: what the unit hides (its list, the link-resolved forms, and the
// member's home, which install makes inaccessible when it is outside what
// ProtectHome= hides). A member whose home can't be looked up leaves the
// helper starting but every check "could not check" (AllHidden): the
// helper does not refuse to start (status says why runs are refused), and
// nothing is read on a guess.
func unitSystem(uid uint32) admincheck.System {
	sy := admincheck.System{ExtraHidden: admincheck.ResolvedHidden(filepath.EvalSymlinks)}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		sy.AllHidden = true
		return sy
	}
	sy.ExtraHidden = append(sy.ExtraHidden, homeHidden(u.HomeDir, filepath.EvalSymlinks)...)
	return sy
}

// homeHidden is the member's home as the unit hides it: the home as the
// account database names it and its link-resolved form (a home that is a
// link, or under one, is read by either name).
func homeHidden(home string, eval func(string) (string, error)) []string {
	if home == "" {
		return nil
	}
	out := []string{home}
	if r, err := eval(home); err == nil && r != "" && r != home && r != "/" {
		out = append(out, r)
	}
	return out
}

// absentVarlinkIsMissing says that an absent varlink.json is "not checked":
// every run and proxy is refused. It is always so outside the tests: install
// writes the file with the unit's hidden list, so a helper that finds none was
// not set up by install (or lost the file) and hides only the two fixed
// paths, whatever its unit says about itself. No look at where the unit was
// loaded from is made. The runtest build turns it off for the root tests
// whose hand-made units have no file, unless a test seam asks for it.
var absentVarlinkIsMissing = true

// readVarlinkState reads pairing n's varlink.json and says what it found; no
// file is VarlinkMissing where absentVarlinkIsMissing says so.
func readVarlinkState(n string) (VarlinkFile, VarlinkState) {
	vf, st := ReadVarlinkFile(n)
	if st == VarlinkAbsent && absentVarlinkIsMissing {
		st = VarlinkMissing
	}
	return vf, st
}

// hiddenTestConfig is a seam of the runtest build: it changes the guard's
// configuration (the root tests point it at a tree of their own).
var hiddenTestConfig func(*HiddenConfig)
