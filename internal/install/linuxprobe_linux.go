//go:build linux

package install

// The real LinuxSystem: the probes of `vettid-agent install` on Linux. Each
// program is run by its absolute path with a fixed argument list and an
// environment of its own, never through PATH.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/protect"
	runpkg "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/syscred"
)

// probeTimeout bounds each program a probe runs, and runtimeMaxSec the
// transient unit the mqueue probe starts.
const (
	probeTimeout = 60 * time.Second
	runtimeMaxS  = "RuntimeMaxSec=30"
)

// probeWaitDelay bounds the wait for a program's output after it ended or
// was killed (a program it started may keep the pipe open); a var for tests.
var probeWaitDelay = 5 * time.Second

// maxProbeOut bounds what a probe reads of a program's output or of a file.
const maxProbeOut = 1 << 20

// errTooLong is a program's output or a file that is longer than is read: it
// is refused, not cut.
var errTooLong = errors.New("its output is longer than is read")

// RealLinux is the computer's own LinuxSystem. The fields are for tests; the
// zero value uses the computer.
type RealLinux struct {
	exec   func(prog, stdin string, args ...string) (string, int, error)
	statfs func(path string, st *unix.Statfs_t) error
	stat   func(p string, follow bool) (FileStat, bool, error)
	swap   swapOps
	sealer *protect.CredSealer
	// program is the program CopyProgram copies; empty is this one.
	program string
	// readFile, if set, stands for ReadFile (tests of the read-back).
	readFile func(p string) ([]byte, error)
	// installLock is the file LockInstall locks; empty is installLockPath.
	installLock string
}

// Euid is the effective uid.
func (RealLinux) Euid() int { return os.Geteuid() }

// ReadFile reads a file of at most maxProbeOut bytes; a longer one is an
// error.
func (r RealLinux) ReadFile(p string) ([]byte, error) {
	if r.readFile != nil {
		return r.readFile(p)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxProbeOut+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxProbeOut {
		return nil, errTooLong
	}
	return b, nil
}

// Stat looks at p (lstat, or stat to follow links): only ENOENT and
// ENOTDIR say it is not there.
func (r RealLinux) Stat(p string, follow bool) (FileStat, bool, error) {
	if r.stat != nil {
		return r.stat(p, follow)
	}
	var st unix.Stat_t
	var err error
	if follow {
		err = unix.Stat(p, &st)
	} else {
		err = unix.Lstat(p, &st)
	}
	switch {
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
		return FileStat{}, false, nil
	case err != nil:
		return FileStat{}, false, err
	}
	return FileStat{
		Regular: st.Mode&unix.S_IFMT == unix.S_IFREG,
		Dir:     st.Mode&unix.S_IFMT == unix.S_IFDIR,
		Exec:    st.Mode&0o111 != 0,
		Size:    st.Size,
	}, true, nil
}

// ReadDir lists a folder's entries.
func (RealLinux) ReadDir(p string) ([]string, error) {
	es, err := os.ReadDir(p)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(es))
	for i, e := range es {
		names[i] = e.Name()
	}
	return names, nil
}

// KernelRelease is uname's release.
func (RealLinux) KernelRelease() (string, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", err
	}
	return unix.ByteSliceToString(u.Release[:]), nil
}

// cgroup2Magic says whether a statfs type is the unified hierarchy's.
func cgroup2Magic(t int64) bool { return t == unix.CGROUP2_SUPER_MAGIC }

// CgroupV2 says whether /sys/fs/cgroup is a cgroup2 file system.
func (r RealLinux) CgroupV2() (bool, error) {
	sf := r.statfs
	if sf == nil {
		sf = unix.Statfs
	}
	var st unix.Statfs_t
	if err := sf("/sys/fs/cgroup", &st); err != nil {
		return false, err
	}
	return cgroup2Magic(int64(st.Type)), nil
}

type limitedBuffer struct {
	b    bytes.Buffer
	max  int
	over bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > l.max {
		l.over = true
		p = p[:l.max-l.b.Len()]
	}
	l.b.Write(p)
	return len(p), nil
}

// run runs prog by its path, with standard input stdin, and returns what it
// wrote to its standard output and its exit code. The error is for a program
// that could not be started, ran past the time, was ended by a signal, or
// wrote more than is read (such output is refused, not cut).
func run(prog, stdin string, args ...string) (string, int, error) {
	return runBounded(nil, probeTimeout, prog, stdin, args...)
}

// runTool is run for a program that makes or removes an account: it runs in
// a process group of its own, so that a Ctrl-C to install's group does not
// end it half way (the install holds that signal back and finishes or undoes
// its work; a caught signal is the default again in a child). A program
// that runs past the time is ended with its whole group, its own children
// included.
func runTool(prog, stdin string, args ...string) (string, int, error) {
	return runBounded(&syscall.SysProcAttr{Setpgid: true}, probeTimeout, prog, stdin, args...)
}

// runBounded is run with the process attributes and the time given.
func runBounded(attr *syscall.SysProcAttr, limit time.Duration, prog, stdin string, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Dir = "/"
	cmd.WaitDelay = probeWaitDelay
	if attr != nil {
		cmd.SysProcAttr = attr
		if attr.Setpgid {
			cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		}
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out := &limitedBuffer{max: maxProbeOut}
	cmd.Stdout = out
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return "", -1, fmt.Errorf("%s ran too long", prog)
	case out.over:
		return "", -1, fmt.Errorf("%s: %w", prog, errTooLong)
	case err == nil:
		return out.b.String(), 0, nil
	case errors.As(err, &ee) && ee.Exited():
		return out.b.String(), ee.ExitCode(), nil
	case errors.As(err, &ee):
		return "", -1, fmt.Errorf("%s was ended by a signal", prog)
	}
	return "", -1, err
}

func (r RealLinux) run(prog, stdin string, args ...string) (string, int, error) {
	if r.exec != nil {
		return r.exec(prog, stdin, args...)
	}
	return run(prog, stdin, args...)
}

// runTool runs an account tool (see runTool).
func (r RealLinux) runTool(prog string, args ...string) (string, int, error) {
	if r.exec != nil {
		return r.exec(prog, "", args...)
	}
	return runTool(prog, "", args...)
}

// Output runs prog with args.
func (r RealLinux) Output(prog string, args ...string) (string, int, error) {
	return r.run(prog, "", args...)
}

func (r RealLinux) credSealer() *protect.CredSealer {
	if r.sealer != nil {
		return r.sealer
	}
	return &protect.CredSealer{}
}

// HasTPM2 is the sealer's own reading of `systemd-creds has-tpm2`
// (protect.CredSealer.HasTPM2), with the systemd's version.
func (r RealLinux) HasTPM2() (syscred.Kind, error) { return r.credSealer().HasTPM2() }

// TrialSeal is the sealer's trial with the TPM alone
// (protect.CredSealer.Trial): a throwaway key sealed to the TPM 2.0 to
// standard output and dropped, with no host key read or made. Only a run of
// systemd-creds that failed the seal is ErrTrialSealFailed, as the elevated
// pair's check counts it.
func (r RealLinux) TrialSeal(n string) error {
	err := r.credSealer().Trial(n)
	var se *protect.CredSealError
	if errors.As(err, &se) {
		return fmt.Errorf("%w: %v", syscred.ErrTrialSealFailed, err)
	}
	return err
}

// The programs the mqueue probe runs: fixed paths.
var (
	systemRunPaths = []string{"/usr/bin/systemd-run", "/bin/systemd-run"}
	statPaths      = []string{"/usr/bin/stat", "/bin/stat"}
)

// mqueueMagic is the f_type of a mqueue file system (linux/magic.h,
// MQUEUE_MAGIC), as `stat -f -c %t` prints it.
const mqueueMagic = "19800202"

var (
	mqueueIDRE   = regexp.MustCompile(`^[0-9]+:[0-9]+\n?$`)
	mqueueTypeRE = regexp.MustCompile(`^[0-9a-f]+\n?$`)
)

// mqueueSide stats /dev/mqueue with the stat program, run through prefix
// (nothing for the host, systemd-run and its properties for the unit): its
// device and inode, and its file system's type, which must be mqueue's.
// Each answer is exactly one line of the form it is read in.
func (r RealLinux) mqueueSide(prefix []string, stat string) (id string, err error) {
	ask := func(re *regexp.Regexp, what string, args ...string) (string, error) {
		argv := append(append([]string{}, prefix...), stat)
		argv = append(argv, args...)
		out, code, err := r.run(argv[0], "", argv[1:]...)
		switch {
		case err != nil:
			return "", err
		case code != 0:
			return "", fmt.Errorf("the %s exited %d", what, code)
		case !re.MatchString(out):
			return "", fmt.Errorf("the %s gave an answer that is not read", what)
		}
		return strings.TrimSuffix(out, "\n"), nil
	}
	if id, err = ask(mqueueIDRE, "device and inode", "-L", "-c", "%d:%i", "/dev/mqueue"); err != nil {
		return "", err
	}
	typ, err := ask(mqueueTypeRE, "file system type", "-L", "-f", "-c", "%t", "/dev/mqueue")
	if err != nil {
		return "", err
	}
	if typ != mqueueMagic {
		return "", errors.New("/dev/mqueue is not a message queue file system")
	}
	return id, nil
}

// PrivateMqueue runs a transient unit with PrivateIPC=yes that stats
// /dev/mqueue, and the same stat program on the host, and compares the
// device and inode: private only when both are message queue file systems
// and the numbers differ. Anything else the probes answer is an error.
func (r RealLinux) PrivateMqueue() (bool, error) {
	lk := &looker{sys: r}
	runProg := firstExisting(lk, systemRunPaths)
	statProg := firstExisting(lk, statPaths)
	if lk.err != nil {
		return false, lk.err
	}
	if runProg == "" || statProg == "" {
		return false, errors.New("systemd-run or stat is not there")
	}
	host, err := r.mqueueSide(nil, statProg)
	if err != nil {
		return false, fmt.Errorf("on the host: %w", err)
	}
	unit, err := r.mqueueSide([]string{runProg, "--wait", "--pipe", "--quiet", "--collect", "-p", "PrivateIPC=yes", "-p", runtimeMaxS}, statProg)
	if err != nil {
		return false, fmt.Errorf("in the unit: %w", err)
	}
	return unit != host, nil
}

// swapOps are the steps of the noswap probe, which tests replace.
type swapOps interface {
	// Isolate gives the calling thread a mount namespace of its own, in
	// which nothing it mounts is seen elsewhere.
	Isolate() error
	Mount(fstype, target, data string, flags uintptr) error
	Mkdir(p string) error
	Unmount(p string) error
}

type realSwapOps struct{}

func (realSwapOps) Isolate() error {
	// A thread of Go's runtime shares its file-system information with
	// the others, which a mount namespace needs not to.
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		return err
	}
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		return err
	}
	return unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
}
func (realSwapOps) Mount(fstype, target, data string, flags uintptr) error {
	return unix.Mount("vettid-probe", target, fstype, flags, data)
}
func (realSwapOps) Mkdir(p string) error   { return unix.Mkdir(p, 0o700) }
func (realSwapOps) Unmount(p string) error { return unix.Unmount(p, 0) }

// The probe's places, inside its own mount namespace.
const (
	swapProbeRun = "/run"
	swapProbeDir = "/run/vettid-noswap"
)

// probeNoSwap is the steps: in a mount namespace of its own, a small tmpfs
// over /run, a folder in it (mode 0700), and on the folder a 1 MiB tmpfs
// with noswap. EINVAL from that last mount alone says the option is not
// known (false, nil); every other failure, and a failed unmount, is the
// error. The probe is in a namespace nothing else sees, so a signal leaves
// nothing behind: the mounts go with it, and the host's /run is not touched.
func probeNoSwap(ops swapOps) (bool, error) {
	if err := ops.Isolate(); err != nil {
		return false, fmt.Errorf("a private mount namespace: %w", err)
	}
	flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
	if err := ops.Mount("tmpfs", swapProbeRun, "size=1M,mode=0755", flags); err != nil {
		return false, fmt.Errorf("a tmpfs for the probe: %w", err)
	}
	cleanup := func(err error) (bool, error) {
		if uerr := ops.Unmount(swapProbeRun); uerr != nil && err == nil {
			err = fmt.Errorf("the probe's tmpfs could not be unmounted: %w", uerr)
		}
		return false, err
	}
	if err := ops.Mkdir(swapProbeDir); err != nil {
		return cleanup(fmt.Errorf("a folder for the probe: %w", err))
	}
	err := ops.Mount("tmpfs", swapProbeDir, "size=1M,noswap,mode=0700", flags)
	if errors.Is(err, unix.EINVAL) {
		ok, cerr := cleanup(nil)
		return ok, cerr
	}
	if err != nil {
		return cleanup(fmt.Errorf("the tmpfs with noswap: %w", err))
	}
	if err := ops.Unmount(swapProbeDir); err != nil {
		return cleanup(fmt.Errorf("the probe's tmpfs with noswap could not be unmounted: %w", err))
	}
	if _, err := cleanup(nil); err != nil {
		return false, err
	}
	return true, nil
}

// NoSwap runs probeNoSwap on a thread that is never given back, and never
// the process's main thread: the thread, and the mount namespace it made,
// end with the goroutine.
func (r RealLinux) NoSwap() (bool, error) {
	ops := r.swap
	if ops == nil {
		ops = realSwapOps{}
	}
	var ok bool
	var err error
	runOffMainThread(func() { ok, err = probeNoSwap(ops) })
	return ok, err
}

// isMainThread says the calling thread is the process's main thread (its
// thread id is the process id). Tests replace it.
var isMainThread = func() bool { return unix.Gettid() == unix.Getpid() }

// runOffMainThread runs f on a thread locked to it and never unlocked, so the
// thread ends when f's goroutine does and takes whatever f changed in it (a
// mount namespace) with it. Go doesn't end the main thread that way: it
// parks it, and its namespace would last until the process ends, where
// /proc/self would show it. So a goroutine that finds itself on the main
// thread holds it, which keeps any other goroutine off it, and runs f from a
// goroutine of its own, on another thread; then it gives the main thread
// back, unchanged.
func runOffMainThread(f func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if isMainThread() {
			runOffMainThread(f)
			runtime.UnlockOSThread()
			return
		}
		f() // the thread is not unlocked: it ends with this goroutine
	}()
	<-done
}

// CheckRunPaths is internal/run's --run-path check under the separate-
// account rules, which only a folder owned by root with no group or other
// write, and with no access list, passes (AGENT-PLAN §4.9).
func (RealLinux) CheckRunPaths(paths []string) ([]string, error) {
	runpkg.UseServiceRules()
	return runpkg.CheckRunPaths(paths)
}
