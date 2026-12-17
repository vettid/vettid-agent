//go:build linux

package runhelper

// The launcher (AGENT-LINUX-RUNTIME §8): `vettid-agent run-launcher`, which
// the helper starts as the slot's runner, in the run's cgroup, in its own
// session, with only the run's standard streams (0, 1, 2), the program's
// sealed memory file (3) and a socket to the helper (4). It opens the
// run's folder as the runner, one element at a time, tells the helper
// which folder that is, and on the helper's `go` changes into it and
// replaces itself with the program.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The launcher's descriptors.
const (
	launcherProgramFD = 3
	launcherCtlFD     = 4
	// maxLauncherFrame is the longest frame between the helper and the
	// launcher: a start's own limit with room for the framing.
	maxLauncherFrame = MaxFrame + 4096
)

// launchReq is what the helper sends the launcher: the folder to open,
// the program's argv and the environment, exactly as the connector sent
// them.
type launchReq struct {
	Cwd  string   `json:"cwd"`
	Argv []string `json:"argv"`
	Env  []string `json:"env"`
	// Home is the member's home folder (from the helper's own reading of
	// the account database): the runner must not be able to open it.
	Home string `json:"home,omitempty"`
}

// launchAns is the launcher's answer: the final path of the held folder
// and whether the runner may write there, or the reason it could not
// open it (a fixed word).
type launchAns struct {
	Final    string `json:"final,omitempty"`
	Writable bool   `json:"writable,omitempty"`
	Err      string `json:"err,omitempty"`
}

// launchGo is the helper's decision.
type launchGo struct {
	Go bool `json:"go"`
}

func writeJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxLauncherFrame {
		return ErrFrame
	}
	h := make([]byte, 4)
	binary.BigEndian.PutUint32(h, uint32(len(b)))
	_, err = w.Write(append(h, b...))
	return err
}

func readJSON(r io.Reader, v any) error {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || n > maxLauncherFrame {
		return ErrFrame
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// The launcher's failure words, sent to the helper.
const (
	lErrNoSys    = "no_faccessat2"
	lErrOpen     = "cwd_not_allowed"
	lErrSearch   = "cwd_not_searchable"
	lErrKeyring  = "keyring"
	lErrPrivs    = "no_new_privs"
	lErrRequest  = "request"
	lErrHome     = "member_home_open"
	lErrReadlink = "readlink"
	lErrLaunch   = "launch" // after the go: the program was not started
)

// RunLauncher is the launcher's whole life. It returns only on failure
// (the exit code); on success the program replaces it.
func RunLauncher() int {
	// Linux keeps no_new_privs and the session keyring per thread: every
	// step below and the execve run on this one.
	runtime.LockOSThread()
	ctl := os.NewFile(launcherCtlFD, "ctl")
	if ctl == nil {
		return 1
	}
	answer := func(a launchAns) int {
		_ = writeJSON(ctl, a)
		return 1
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return answer(launchAns{Err: lErrPrivs})
	}
	// A session keyring of the run's own (KEYCTL_JOIN_SESSION_KEYRING with
	// a NULL name), so a key one run puts there is not found by the next.
	if _, _, e := syscall.Syscall(syscall.SYS_KEYCTL, 1 /* KEYCTL_JOIN_SESSION_KEYRING */, 0, 0); e != 0 {
		return answer(launchAns{Err: lErrKeyring})
	}
	var req launchReq
	if err := readJSON(ctl, &req); err != nil {
		return answer(launchAns{Err: lErrRequest})
	}
	if req.Home != "" {
		// §8 step 2: the member's home is closed to the runner (the unit's
		// InaccessiblePaths= or the folder's own mode). Only a refused
		// open (EACCES, EPERM) or an absent folder is accepted; an open
		// that works, or any other error, fails the run.
		if !homeClosed(req.Home) {
			return answer(launchAns{Err: lErrHome})
		}
	}
	dirfd, final, writable, code := openFolder(req.Cwd)
	if code != "" {
		return answer(launchAns{Err: code})
	}
	if err := writeJSON(ctl, launchAns{Final: final, Writable: writable}); err != nil {
		return 1
	}
	var g launchGo
	if err := readJSON(ctl, &g); err != nil || !g.Go {
		return 1
	}
	// From here a failure is told to the helper (lErrLaunch) over the
	// socket, which stays open until the exec closes it: the helper then
	// knows the program never ran, whatever status the launcher exits with
	// (the program can exit with any).
	fail := func() int {
		_ = writeJSON(ctl, launchAns{Err: lErrLaunch})
		return 1
	}
	if err := unix.Fchdir(dirfd); err != nil {
		return fail()
	}
	unix.Close(dirfd)
	// Every descriptor above 2 close-on-exec, the program's and the
	// socket included: the kernel opens the image before it closes them.
	if _, _, e := syscall.Syscall(unix.SYS_CLOSE_RANGE, 3, ^uintptr(0)&0xffffffff, unix.CLOSE_RANGE_CLOEXEC); e != 0 {
		return fail()
	}
	if n, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || n != 1 {
		return fail()
	}
	_ = syscall.Exec("/proc/self/fd/"+strconv.Itoa(launcherProgramFD), req.Argv, req.Env)
	return fail()
}

// openFolder opens path (absolute, clean) as the current user, one
// element at a time from /, with O_PATH|O_DIRECTORY|O_NOFOLLOW, so a link
// anywhere in it, or a folder above it that can't be searched, fails the
// open. It checks the held folder itself (search permission, which an
// O_PATH open does not check) and reads its final path from the
// descriptor and whether it is writable. ENOSYS from faccessat2 is an
// error: there is no fallback.
func openFolder(path string) (fd int, final string, writable bool, code string) {
	if err := ValidCwdForLauncher(path); err != nil {
		return -1, "", false, lErrOpen
	}
	cur, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", false, lErrOpen
	}
	if path != "/" {
		for _, el := range strings.Split(path[1:], "/") {
			next, err := unix.Openat(cur, el, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			unix.Close(cur)
			if err != nil {
				return -1, "", false, lErrOpen
			}
			cur = next
		}
	}
	x, err := faccessat2Self(cur, unix.X_OK)
	switch {
	case errors.Is(err, unix.ENOSYS):
		unix.Close(cur)
		return -1, "", false, lErrNoSys
	case err != nil || !x:
		unix.Close(cur)
		return -1, "", false, lErrSearch
	}
	w, err := faccessat2Self(cur, unix.W_OK)
	if errors.Is(err, unix.ENOSYS) {
		unix.Close(cur)
		return -1, "", false, lErrNoSys
	}
	final, err = os.Readlink("/proc/self/fd/" + strconv.Itoa(cur))
	if err != nil {
		unix.Close(cur)
		return -1, "", false, lErrReadlink
	}
	return cur, final, w, ""
}

// homeClosed says whether the runner can neither list nor search the
// member's home: the folder opens only as a path (O_PATH needs no right on
// the folder itself), and faccessat2 on that descriptor, with the
// effective ids, must refuse both read and search (a home of mode 0711 is
// searchable, so a known name inside it can be opened). A path that does
// not open because of a refused or absent component counts as closed; any
// other error, or a faccessat2 that is missing, is not.
func homeClosed(home string) bool {
	fd, err := unix.Open(home, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOENT)
	}
	defer unix.Close(fd)
	for _, mode := range []uint32{unix.R_OK, unix.X_OK} {
		ok, err := faccessat2Self(fd, mode)
		if err != nil || ok {
			return false
		}
	}
	return true
}

// faccessat2Self asks whether the calling user has mode on the folder fd
// holds, with the effective ids (AT_EACCESS), through faccessat2 itself.
// EACCES and EROFS are "no", not an error.
func faccessat2Self(fd int, mode uint32) (bool, error) {
	empty, _ := syscall.BytePtrFromString("")
	_, _, e := syscall.Syscall6(unix.SYS_FACCESSAT2, uintptr(fd), uintptr(unsafe.Pointer(empty)), uintptr(mode),
		uintptr(unix.AT_EMPTY_PATH|unix.AT_EACCESS), 0, 0)
	switch e {
	case 0:
		return true, nil
	case unix.EACCES, unix.EROFS, unix.EPERM:
		return false, nil
	}
	return false, e
}

// ValidCwdForLauncher is the launcher's own check of the path it is
// given: absolute, no empty, "." or ".." element, no NUL. (The /tmp rule
// is the helper's, which knows the approved path.)
func ValidCwdForLauncher(p string) error {
	if !strings.HasPrefix(p, "/") || strings.IndexByte(p, 0) >= 0 {
		return errors.New("not absolute")
	}
	if p == "/" {
		return nil
	}
	for _, el := range strings.Split(p[1:], "/") {
		if el == "" || el == "." || el == ".." {
			return errors.New("not clean")
		}
	}
	return nil
}

// Launched is a started launcher, from the helper's side.
type Launched struct {
	Cmd *exec.Cmd
	ctl *net.UnixConn
	// Done is closed when the process has exited; Wait's result is then
	// in ExitCode and Signal.
	Done     chan struct{}
	ExitCode int
	Signal   string

	// After the go the socket stays open until the exec closes it; a word
	// on it means the launcher failed (ctlEnd closes when it is read to
	// its end).
	failed atomic.Bool
	ctlEnd chan struct{}
}

// LaunchSpec is what the helper starts the launcher with.
type LaunchSpec struct {
	Path     string // the launcher program (this program)
	UID, GID uint32
	CgroupFD int
	Program  *os.File
	Streams  [3]*os.File
}

// StartLauncher starts `run-launcher` as the runner: Go's SysProcAttr with
// the runner's ids and no supplementary groups, a session of its own, and
// CLONE_INTO_CGROUP, so it is never outside the run's cgroup. Its
// environment is empty. Its descriptors are the streams, the program (3)
// and the helper's socket (4); every other descriptor of the helper is
// close-on-exec.
func StartLauncher(s LaunchSpec) (*Launched, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	mine, theirs := os.NewFile(uintptr(fds[0]), "ctl"), os.NewFile(uintptr(fds[1]), "ctl-child")
	defer theirs.Close()
	defer mine.Close()
	cmd := &exec.Cmd{
		Path:       s.Path,
		Args:       []string{"vettid-agent", "run-launcher"},
		Env:        []string{},
		Dir:        "/",
		Stdin:      s.Streams[0],
		Stdout:     s.Streams[1],
		Stderr:     s.Streams[2],
		ExtraFiles: []*os.File{s.Program, theirs},
		SysProcAttr: &syscall.SysProcAttr{
			Credential:  &syscall.Credential{Uid: s.UID, Gid: s.GID, Groups: []uint32{}},
			Setsid:      true,
			UseCgroupFD: true,
			CgroupFD:    s.CgroupFD,
		},
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c, err := net.FileConn(mine)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	l := &Launched{Cmd: cmd, ctl: c.(*net.UnixConn), Done: make(chan struct{}), ctlEnd: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				l.Signal = ws.Signal().String()
			}
		}
		l.ExitCode = cmd.ProcessState.ExitCode()
		close(l.Done)
	}()
	return l, nil
}

// Open sends the folder to open and the program's argv and env, and reads
// the launcher's answer, within wait.
func (l *Launched) Open(ctx context.Context, cwd string, argv, env []string, home string, wait time.Duration) (final string, writable bool, code string, err error) {
	_ = l.ctl.SetDeadline(time.Now().Add(wait))
	defer l.ctl.SetDeadline(time.Time{})
	if err := writeJSON(l.ctl, launchReq{Cwd: cwd, Argv: argv, Env: env, Home: home}); err != nil {
		return "", false, "", fmt.Errorf("the launcher can't be written to: %w", err)
	}
	var a launchAns
	if err := readJSON(l.ctl, &a); err != nil {
		return "", false, "", fmt.Errorf("the launcher did not answer: %w", err)
	}
	if a.Err != "" {
		return "", false, a.Err, nil
	}
	return a.Final, a.Writable, "", nil
}

// Decide sends the go (true) or the refusal to the launcher. A refusal
// closes the helper's end of the socket; a go keeps it, to learn whether
// the launcher failed before it started the program (LaunchFailed).
func (l *Launched) Decide(ok bool) error {
	err := writeJSON(l.ctl, launchGo{Go: ok})
	if !ok || err != nil {
		l.ctl.Close()
		close(l.ctlEnd)
		return err
	}
	go func() {
		defer close(l.ctlEnd)
		var a launchAns
		if readJSON(l.ctl, &a) == nil && a.Err == lErrLaunch {
			l.failed.Store(true)
		}
	}()
	return nil
}

// LaunchFailed says whether the launcher failed after the go, before the
// program ran. Call it after Done has closed.
func (l *Launched) LaunchFailed() bool {
	select {
	case <-l.ctlEnd:
	case <-time.After(5 * time.Second):
	}
	return l.failed.Load()
}

// Close closes the helper's end of the socket (the process is ended by
// the cgroup's kill).
func (l *Launched) Close() { l.ctl.Close() }
