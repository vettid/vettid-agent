//go:build linux

package admincheck

import (
	"context"
	"errors"
	"io/fs"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// The access probes of AGENT-LINUX-RUNTIME §11.5: they run on a locked
// operating-system thread of the helper that sets its supplementary
// groups, file-system gid and file-system uid to the member's by raw
// system calls (per thread), makes the probes, and is then discarded with
// its thread, never returned to the runtime. File and socket access is
// then judged as the member's: setfsuid to a uid other than 0 drops the
// thread's file-system capabilities (CAP_DAC_OVERRIDE and the rest). A
// probe only connects (non-blocking, with a time limit) or opens (for
// reading, non-blocking), and closes; it sends nothing.

// probeShare is the time one socket may stay "would block" before the
// probe gives up (a service whose queue is full or that never answers).
const probeShare = 1500 * time.Millisecond

// onEndableThread runs f on a locked thread that ends with it (never
// unlocked, so the thread goes with the goroutine and its ids with it).
// The process's main thread is the one the runtime keeps, parked for good,
// when a locked goroutine exits on it: a goroutine that finds itself there
// holds that thread, locked and unchanged, while another goroutine, which
// can not be given the main thread meanwhile, does the work on a thread
// that ends (chosen; not in the spec).
func onEndableThread(f func() []answer) []answer {
	done := make(chan []answer, 1)
	go func() {
		runtime.LockOSThread()
		if unix.Gettid() == unix.Getpid() {
			r := onEndableThread(f)
			runtime.UnlockOSThread()
			done <- r
			return
		}
		done <- f()
	}()
	return <-done
}

// answer is one probe's result from the thread.
type answer struct {
	i   int
	err error // nil: reached; otherwise the errno
	bad bool  // the probe itself could not be made
}

// Probe makes the probes of targets as who.
func (System) Probe(ctx context.Context, who Subject, targets []ProbeTarget) []ProbeResult {
	// The parent, as root, resolves each target and describes its chain.
	type job struct {
		t        ProbeTarget
		resolved string
		chain    []FileInfo
		acl      bool
		missing  bool
	}
	jobs := make([]job, len(targets))
	for i, t := range targets {
		j := job{t: t}
		res, chain, isDir, err := walk(t.Path, false)
		switch {
		case err != nil || isDir:
			j.missing = true
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				j.missing = false // unreadable: could not check, never "no"
				j.chain = nil
			}
		default:
			j.resolved, j.chain = res, chain
			j.acl = hasACL(res)
		}
		jobs[i] = j
	}
	out := make([]ProbeResult, len(targets))
	for i, j := range jobs {
		out[i] = ProbeResult{Target: j.t, Resolved: j.resolved, Status: ProbeCouldNot}
		if j.missing {
			out[i].Status = ProbeNo
		}
	}
	type todo struct {
		i    int
		path string
		sock bool
	}
	var work []todo
	for i, j := range jobs {
		if !j.missing && j.chain != nil {
			work = append(work, todo{i, j.t.Path, j.t.Socket})
		}
	}
	if len(work) == 0 {
		return out
	}
	probes := func() []answer {
		ans := make([]answer, 0, len(work))
		if err := becomeMember(who); err != nil {
			for _, w := range work {
				ans = append(ans, answer{i: w.i, bad: true})
			}
			return ans
		}
		for _, w := range work {
			var err error
			if w.sock {
				err = connectProbe(w.path)
			} else {
				err = openProbe(w.path)
			}
			ans = append(ans, answer{i: w.i, err: err})
		}
		return ans
	}
	done := make(chan []answer, 1)
	go func() { done <- onEndableThread(probes) }()
	var ans []answer
	select {
	case ans = <-done:
	case <-ctx.Done():
		return out // every unanswered probe stays "could not"
	}
	for _, a := range ans {
		j := jobs[a.i]
		switch {
		case a.bad:
		case a.err == nil:
			out[a.i].Status = ProbeReached
		case errors.Is(a.err, unix.ECONNREFUSED), errors.Is(a.err, unix.ENOENT), errors.Is(a.err, unix.ENOTDIR):
			out[a.i].Status = ProbeNo
		case errors.Is(a.err, unix.EACCES), errors.Is(a.err, unix.EPERM):
			// A denial the file's owner, mode and access list would not
			// make is another layer's (SELinux, AppArmor): could not check.
			want := uint32(4)
			if j.t.Socket {
				want = 2
			}
			if !j.acl && !modeAllows(who, j.chain, want) {
				out[a.i].Status = ProbeNo
			}
		}
	}
	return out
}

// becomeMember sets this thread's groups, file-system gid and file-system
// uid to the subject's, and checks them.
func becomeMember(who Subject) error {
	gids := make([]int, 0, len(who.GIDs))
	for _, g := range who.GIDs {
		gids = append(gids, int(g))
	}
	if err := unix.Setgroups(gids); err != nil {
		return err
	}
	_, _ = unix.SetfsgidRetGid(int(who.User.GID))
	_, _ = unix.SetfsuidRetUid(int(who.User.UID))
	// Both calls return the previous id and never an error; reading it
	// back says whether they took.
	gu, _ := unix.SetfsuidRetUid(-1)
	gg, _ := unix.SetfsgidRetGid(-1)
	if gu != int(who.User.UID) || gg != int(who.User.GID) {
		return unix.EPERM
	}
	return nil
}

func connectProbe(p string) error {
	if len(p) >= 108 {
		return unix.ENAMETOOLONG
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return unix.EIO
	}
	defer unix.Close(fd)
	deadline := time.Now().Add(probeShare)
	for {
		err = unix.Connect(fd, &unix.SockaddrUnix{Name: p})
		if err == nil {
			return nil
		}
		if err != unix.EAGAIN && err != unix.EINPROGRESS && err != unix.EINTR {
			return err
		}
		if time.Now().After(deadline) {
			return unix.ETIMEDOUT
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func openProbe(p string) error {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	unix.Close(fd)
	return nil
}

// hasACL says whether a path carries a POSIX access list (or whether that
// can't be told).
func hasACL(p string) bool {
	buf := make([]byte, 1)
	for _, name := range []string{"system.posix_acl_access"} {
		_, err := unix.Getxattr(p, name, buf)
		switch {
		case err == nil, errors.Is(err, unix.ERANGE):
			return true
		case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP):
		default:
			return true
		}
	}
	return false
}

// modeAllows says whether the owner and mode bits of every folder (search)
// and of the last entry (want: 4 read, 2 write) allow the subject.
func modeAllows(s Subject, chain []FileInfo, want uint32) bool {
	for i, fi := range chain {
		need := uint32(1)
		if i == len(chain)-1 {
			need = want
		}
		var bits uint32
		switch {
		case fi.UID == s.User.UID:
			bits = fi.Mode >> 6
		case s.InGID(fi.GID):
			bits = fi.Mode >> 3
		default:
			bits = fi.Mode
		}
		if bits&need == 0 {
			return false
		}
	}
	return true
}
