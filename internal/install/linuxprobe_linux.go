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
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/protect"
	"github.com/vettid/vettid-agent/internal/syscred"
)

// probeTimeout bounds each program a probe runs.
const probeTimeout = 60 * time.Second

// maxProbeOut bounds what a probe reads of a program's output or of a file.
const maxProbeOut = 1 << 20

// RealLinux is the computer's own LinuxSystem.
type RealLinux struct{}

// Euid is the effective uid.
func (RealLinux) Euid() int { return os.Geteuid() }

// ReadFile reads a file of at most maxProbeOut bytes.
func (RealLinux) ReadFile(p string) ([]byte, error) {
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
		return nil, errors.New("the file is too long")
	}
	return b, nil
}

// Exists is lstat's answer.
func (RealLinux) Exists(p string) bool {
	var st unix.Stat_t
	return unix.Lstat(p, &st) == nil
}

// KernelRelease is uname's release.
func (RealLinux) KernelRelease() (string, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", err
	}
	return unix.ByteSliceToString(u.Release[:]), nil
}

// CgroupV2 says whether /sys/fs/cgroup is a cgroup2 file system.
func (RealLinux) CgroupV2() (bool, error) {
	var st unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &st); err != nil {
		return false, err
	}
	return st.Type == unix.CGROUP2_SUPER_MAGIC, nil
}

type limitedBuffer struct {
	b   bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > l.max {
		p = p[:l.max-l.b.Len()]
	}
	l.b.Write(p)
	return len(p), nil
}

// run runs prog by its path, with standard input stdin, and returns what it
// wrote to its standard output and its exit code. The error is for a
// program that could not be started, or that ran past the time.
func run(prog, stdin string, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, args...)
	cmd.Env = []string{"LC_ALL=C"}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out := &limitedBuffer{max: maxProbeOut}
	cmd.Stdout = out
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return out.b.String(), 0, nil
	case errors.As(err, &ee) && ctx.Err() == nil:
		return out.b.String(), ee.ExitCode(), nil
	}
	return "", -1, err
}

// Output runs prog with args.
func (RealLinux) Output(prog string, args ...string) (string, int, error) {
	return run(prog, "", args...)
}

// TrialSeal is the sealer's own trial (protect.CredSealer.Trial): a
// throwaway key sealed to the TPM 2.0 to standard output and dropped. Only
// a run of systemd-creds that failed the seal is ErrTrialSealFailed, as
// the elevated pair's check counts it.
func (RealLinux) TrialSeal(n string) error {
	err := (&protect.CredSealer{}).Trial(n)
	var se *protect.CredSealError
	if errors.As(err, &se) {
		return fmt.Errorf("%w: %v", syscred.ErrTrialSealFailed, err)
	}
	return err
}

// The program the transient unit runs: fixed paths.
var mqueueStatProgs = []string{"/usr/bin/stat", "/bin/stat"}

// PrivateMqueue runs a transient unit with PrivateIPC=yes that prints the
// device and inode of /dev/mqueue, and compares them with the host's own.
func (r RealLinux) PrivateMqueue() (bool, error) {
	runProg := firstExisting(r, []string{"/usr/bin/systemd-run", "/bin/systemd-run"})
	statProg := firstExisting(r, mqueueStatProgs)
	if runProg == "" || statProg == "" {
		return false, errors.New("systemd-run or stat is not there")
	}
	var st unix.Stat_t
	if err := unix.Stat("/dev/mqueue", &st); err != nil {
		return false, err
	}
	host := fmt.Sprintf("%d:%d", st.Dev, st.Ino)
	out, code, err := run(runProg, "", "--wait", "--pipe", "--quiet", "--collect", "-p", "PrivateIPC=yes", statProg, "-L", "-c", "%d:%i", "/dev/mqueue")
	if err != nil {
		return false, err
	}
	if code != 0 {
		return false, fmt.Errorf("the transient unit exited %d", code)
	}
	return mqueuePrivate(host, out), nil
}

// mqueuePrivate compares the host's device and inode of /dev/mqueue with
// the unit's: private only when both are there and differ.
func mqueuePrivate(host, unit string) bool {
	unit = strings.TrimSpace(unit)
	return host != "" && unit != "" && host != unit
}

// NoSwap mounts a 1 MiB tmpfs with noswap on a fresh folder under /run and
// removes both again. EINVAL says the kernel doesn't take the option; the
// other errors are returned as they are, with false.
func (RealLinux) NoSwap() (bool, error) {
	dir, err := os.MkdirTemp("/run", "vettid-noswap-")
	if err != nil {
		return false, err
	}
	defer os.Remove(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		return false, err
	}
	if err := unix.Mount("vettid-noswap", dir, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=1M,noswap,mode=0700"); err != nil {
		return false, err
	}
	if err := unix.Unmount(dir, 0); err != nil {
		// Left mounted: say so rather than remove a mount point in use.
		return true, fmt.Errorf("the probe's tmpfs could not be unmounted: %w", err)
	}
	return true, nil
}
