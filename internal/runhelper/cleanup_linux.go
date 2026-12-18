//go:build linux

package runhelper

// Slot cleanup (AGENT-LINUX-RUNTIME §9): a slot is used again only when
// every process of its runner is gone and what the runner owned in the
// kernel and in the places a run may write is gone or confirmed absent;
// anything that can't be confirmed keeps the slot out of use, with a
// fixed reason `status` turns into its text.
//
// What this part does not do, said plainly: there is no sweeper running
// as the runner, so SysV IPC objects and message queues the runner owns
// are found and keep the slot out of use rather than being removed
// (removing another uid's SysV objects needs CAP_IPC_OWNER, which the
// helper's unit does not give). The runner's user keyrings are cleared by a
// sweeper run as the runner (keys_linux.go).

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The reasons a slot is out of use: fixed words (the connector's status
// has the text of each).
const (
	ReasonProcess  = "process"      // a process of the runner is still there
	ReasonProcUID  = "process_uid"  // a process holds the runner's uid only as its effective or file-system uid
	ReasonIPC      = "ipc"          // a SysV IPC object or a POSIX message queue of the runner is left
	ReasonFiles    = "files"        // a file of the runner is left in /tmp, /var/tmp or /dev/shm
	ReasonCrash    = "crash"        // a crash report or core of the runner
	ReasonJobs     = "jobs"         // a cron or at job, a linger file or a user manager of the runner
	ReasonRunDir   = "run_folder"   // the run's folder could not be removed
	ReasonCgroup   = "cgroup"       // the run's cgroup could not be emptied and removed
	ReasonUnread   = "unconfirmed"  // something could not be read, so nothing is confirmed
	ReasonHelper   = "helper_start" // the helper's own start found the slot unclean
	killRounds     = 5              // §9 step 2: at most 5 rounds (chosen)
	killRoundPause = 50 * time.Millisecond
)

// Cleaner confirms and finishes one slot's cleanup.
type Cleaner struct {
	UID  uint32
	Name string // the runner's account name

	// The places it reads, replaced by tests.
	Proc       string   // /proc
	TempDirs   []string // /tmp, /var/tmp, /dev/shm
	Mqueue     string   // /dev/mqueue
	SysVIPC    []string // /proc/sysvipc/shm, sem, msg
	CrashDirs  []string // /var/crash, /var/lib/systemd/coredump
	CronFiles  []string // this runner's crontab files
	AtDirs     []string // the at spools
	LingerFile string
	UserMgr    string // the user manager's cgroup folder

	// Keys clears the runner's keyrings and confirms it (the real one runs
	// the sweeper as the runner: ClearKeys); a variable for tests. Nil
	// means this cleaner has no sweeper, and the slot is not confirmed.
	Keys func() bool

	// Kill ends a process of the runner by a pidfd it checks (the real
	// one is killPID); a variable for tests.
	Kill func(pid int, uid uint32) error
	// Pause waits between kill rounds.
	Pause func()
}

// NewCleaner is the cleaner of the runner uid, name, with the system's
// places.
func NewCleaner(uid, gid uint32, name, exe string) *Cleaner {
	u := strconv.FormatUint(uint64(uid), 10)
	return &Cleaner{
		UID: uid, Name: name, Proc: "/proc",
		TempDirs:   []string{"/tmp", "/var/tmp", "/dev/shm"},
		Mqueue:     "/dev/mqueue",
		SysVIPC:    []string{"/proc/sysvipc/shm", "/proc/sysvipc/sem", "/proc/sysvipc/msg"},
		CrashDirs:  []string{"/var/crash", "/var/lib/systemd/coredump"},
		CronFiles:  []string{"/var/spool/cron/crontabs/" + name, "/var/spool/cron/" + name},
		AtDirs:     []string{"/var/spool/cron/atjobs", "/var/spool/at"},
		LingerFile: "/var/lib/systemd/linger/" + name,
		UserMgr:    "/sys/fs/cgroup/user.slice/user-" + u + ".slice/user@" + u + ".service",
		Keys:       func() bool { return ClearKeys(exe, uid, gid, "/proc/key-users") },
		Kill:       killPID, Pause: func() { time.Sleep(killRoundPause) },
	}
}

// Run does steps 2 to 5 of §9 (step 1, the cgroup, and the run's folder,
// are the caller's) and returns the reasons the slot can't be used again;
// none means clean.
func (c *Cleaner) Run() []string {
	var out []string
	add := func(r string) {
		for _, x := range out {
			if x == r {
				return
			}
		}
		out = append(out, r)
	}
	for _, r := range c.endProcesses() {
		add(r)
	}
	// The sweeper runs only when no process of the runner is left: one
	// still there could add keys behind it (and the slot is out of use for
	// that already). Keys are then not looked at; the next try does.
	if len(out) == 0 {
		if c.Keys == nil || !c.Keys() {
			add(ReasonKeys)
		}
		// The scan again after the sweeper has exited: nothing of the
		// runner may be there but what the sweeper's own end left.
		for _, r := range c.endProcesses() {
			add(r)
		}
	}
	if !c.ipcAndQueues() {
		add(ReasonIPC)
	}
	if !c.temps() {
		add(ReasonFiles)
	}
	if !c.crash() {
		add(ReasonCrash)
	}
	if !c.jobs() {
		add(ReasonJobs)
	}
	return out
}

// uidsOf reads a process's real, effective, saved and file-system uid.
func uidsOf(statusPath string) ([4]uint32, error) {
	f, err := os.Open(statusPath)
	if err != nil {
		return [4]uint32{}, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		rest, ok := strings.CutPrefix(sc.Text(), "Uid:")
		if !ok {
			continue
		}
		fs := strings.Fields(rest)
		if len(fs) != 4 {
			return [4]uint32{}, errors.New("a Uid line is not four numbers")
		}
		var u [4]uint32
		for i, s := range fs {
			v, err := strconv.ParseUint(s, 10, 32)
			if err != nil {
				return [4]uint32{}, err
			}
			u[i] = uint32(v)
		}
		return u, nil
	}
	return [4]uint32{}, errors.New("no Uid line")
}

// scan lists the processes that have the runner's uid: those whose real or
// saved uid it is (kill reaches them), and those that have it only as the
// effective or file-system uid. A process that vanishes while the scan
// runs is skipped; a failed read of the list is an error.
func (c *Cleaner) scan() (killable, other []int, err error) {
	ents, err := os.ReadDir(c.Proc)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range ents {
		pid, perr := strconv.Atoi(e.Name())
		if perr != nil || pid <= 0 {
			continue
		}
		u, err := uidsOf(filepath.Join(c.Proc, e.Name(), "status"))
		if err != nil {
			if _, serr := os.Stat(filepath.Join(c.Proc, e.Name())); serr != nil {
				continue // gone
			}
			return nil, nil, err
		}
		switch {
		case u[0] == c.UID || u[2] == c.UID:
			killable = append(killable, pid)
		case u[1] == c.UID || u[3] == c.UID:
			other = append(other, pid)
		}
	}
	return killable, other, nil
}

// endProcesses is step 2: kill every process of the runner, by pidfd, in
// at most killRounds rounds until a scan finds none. A process that has
// the uid only as its effective or file-system uid is not killed here: it
// is another program's doing, and the slot stays out of use.
func (c *Cleaner) endProcesses() []string {
	for round := 0; round < killRounds; round++ {
		killable, other, err := c.scan()
		if err != nil {
			return []string{ReasonUnread}
		}
		if len(killable) == 0 {
			if len(other) > 0 {
				return []string{ReasonProcUID}
			}
			return nil
		}
		for _, pid := range killable {
			_ = c.Kill(pid, c.UID)
		}
		c.Pause()
	}
	killable, other, err := c.scan()
	switch {
	case err != nil:
		return []string{ReasonUnread}
	case len(killable) > 0:
		return []string{ReasonProcess}
	case len(other) > 0:
		return []string{ReasonProcUID}
	}
	return nil
}

// killPIDHook is a test seam: a kill by the cleaner that fails (-tags runtest).
var killPIDHook func() error

// killPID sends SIGKILL to pid through a pidfd, after the pidfd is open
// and the process behind it is confirmed to have the runner's uid: the
// descriptor pins the process, so a recycled pid can't be hit.
func killPID(pid int, uid uint32) error {
	if killPIDHook != nil {
		if err := killPIDHook(); err != nil {
			return err
		}
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	u, err := uidsOf("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return err
	}
	if u[0] != uid && u[2] != uid {
		return errors.New("not the runner's process")
	}
	return unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
}

// ipcAndQueues is step 3, confirmed by reading: no SysV object whose owner
// or creator is the runner (the kernel lists both), and no POSIX message
// queue it owns (a queue found is unlinked, then looked at again).
func (c *Cleaner) ipcAndQueues() bool {
	ok := true
	for _, p := range c.SysVIPC {
		found, err := ipcOwned(p, c.UID)
		if err != nil || found {
			ok = false
		}
	}
	if ents, err := os.ReadDir(c.Mqueue); err == nil {
		for _, e := range ents {
			p := filepath.Join(c.Mqueue, e.Name())
			var st unix.Stat_t
			switch err := unix.Lstat(p, &st); {
			case errors.Is(err, unix.ENOENT):
				continue // gone
			case err != nil:
				ok = false // can't be looked at: not confirmed
				continue
			}
			if st.Uid != c.UID {
				continue
			}
			if err := unix.Unlink(p); err != nil && !errors.Is(err, unix.ENOENT) {
				ok = false
			}
			if err := unix.Lstat(p, &st); !errors.Is(err, unix.ENOENT) {
				ok = false // still there, or not confirmed gone
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		ok = false
	}
	return ok
}

// ipcOwned reads one of /proc/sysvipc's tables: whether a row has uid or
// cuid equal to uid. An absent table is "none"; a table whose header has
// no uid and cuid columns can't be read.
func ipcOwned(path string, uid uint32) (bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return false, errors.New("an IPC table is empty")
	}
	var uidCol, cuidCol = -1, -1
	for i, h := range strings.Fields(sc.Text()) {
		switch h {
		case "uid":
			uidCol = i
		case "cuid":
			cuidCol = i
		}
	}
	if uidCol < 0 || cuidCol < 0 {
		return false, errors.New("an IPC table has no owner columns")
	}
	want := strconv.FormatUint(uint64(uid), 10)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) <= uidCol || len(fs) <= cuidCol {
			return false, errors.New("an IPC table row is short")
		}
		if fs[uidCol] == want || fs[cuidCol] == want {
			return true, nil
		}
	}
	return false, sc.Err()
}

// temps is step 4's walk: every file the runner owns in the helper's
// /tmp, /var/tmp and /dev/shm is removed, by a walk that opens only
// folders (O_DIRECTORY|O_NOFOLLOW) and unlinks the rest, never opening a
// file, so a FIFO can't block it. The walk runs twice (the other slot's
// run shares these folders and could move a file behind it), and a file
// of the runner still found is "not clean".
func (c *Cleaner) temps() bool {
	// A folder swapped for a link, or a name that vanished, between the
	// look and the open is not an error of the walk: it is the other
	// slot's run moving things, and the pass is made again (at most
	// tempAttempts times); what is still there after that is not clean.
	for attempt := 0; attempt < tempAttempts; attempt++ {
		for pass := 0; pass < 2; pass++ {
			for _, d := range c.TempDirs {
				if err := sweepOwned(d, c.UID); err != nil {
					return false
				}
			}
		}
		left := false
		for _, d := range c.TempDirs {
			l, err := ownedLeft(d, c.UID)
			if err != nil {
				return false
			}
			left = left || l
		}
		if !left {
			return true
		}
	}
	return false
}

// afterLook is a test seam: called between the look at a folder and its
// open.
var afterLook = func(string) {}

// tempAttempts bounds the passes of temps (chosen; not in the spec).
const tempAttempts = 3

// moved says that a name changed under the walk: gone, or no longer the
// folder it was a moment ago.
func moved(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR)
}

// sweepOwned removes what uid owns under dir (dir itself stays).
func sweepOwned(dir string, uid uint32) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	defer unix.Close(fd)
	_, err = sweepFD(fd, uid, 0)
	return err
}

// sweepFD removes what uid owns in the folder fd, and says whether the
// folder itself was left with entries of other owners (so its own owner
// can't be removed with it).
func sweepFD(fd int, uid uint32, depth int) (nonEmpty bool, err error) {
	if depth > maxTreeDepth {
		return true, errors.New("a folder is nested too deep")
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return true, err
	}
	f := os.NewFile(uintptr(dup), "dir")
	names, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return true, err
	}
	var errs []error
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if !errors.Is(err, unix.ENOENT) {
				errs = append(errs, err)
			}
			continue
		}
		isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
		if isDir {
			afterLook(name)
			sub, err := openBeneath(fd, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				if !moved(err) {
					errs = append(errs, err)
				}
				// What it is now is looked at by the verification.
				nonEmpty = true
				continue
			}
			left, serr := sweepFD(sub, uid, depth+1)
			unix.Close(sub)
			if serr != nil {
				errs = append(errs, serr)
			}
			if st.Uid == uid && !left && serr == nil {
				if err := unix.Unlinkat(fd, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
					errs = append(errs, err)
					nonEmpty = true
				}
			} else {
				nonEmpty = true
			}
			continue
		}
		if st.Uid == uid {
			if err := unix.Unlinkat(fd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, err)
				nonEmpty = true
			}
			continue
		}
		nonEmpty = true
	}
	return nonEmpty, errors.Join(errs...)
}

// ownedLeft reports whether anything under dir is still owned by uid
// (looked at without opening files).
func ownedLeft(dir string, uid uint32) (bool, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return true, err
	}
	defer unix.Close(fd)
	return ownedLeftFD(fd, uid, 0)
}

func ownedLeftFD(fd int, uid uint32, depth int) (bool, error) {
	if depth > maxTreeDepth {
		return true, errors.New("a folder is nested too deep")
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return true, err
	}
	f := os.NewFile(uintptr(dup), "dir")
	names, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return true, err
	}
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return true, err
		}
		if st.Uid == uid {
			return true, nil
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			sub, err := openBeneath(fd, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				if moved(err) {
					return true, nil // changed under the look: not confirmed, the pass is made again
				}
				return true, err
			}
			left, err := ownedLeftFD(sub, uid, depth+1)
			unix.Close(sub)
			if left || err != nil {
				return true, err
			}
		}
	}
	return false, nil
}

// crash is the backstop of §6 ("Core dumps"): a crash report or core that
// the runner owns or that names its uid keeps the slot out of use.
func (c *Cleaner) crash() bool {
	u := "." + strconv.FormatUint(uint64(c.UID), 10) + "."
	for _, d := range c.CrashDirs {
		ents, err := os.ReadDir(d)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false
		}
		for _, e := range ents {
			var st unix.Stat_t
			if unix.Lstat(filepath.Join(d, e.Name()), &st) != nil {
				return false
			}
			if st.Uid == c.UID || strings.Contains(e.Name(), u) || strings.Contains(e.Name(), "_"+strconv.FormatUint(uint64(c.UID), 10)+".") {
				return false
			}
		}
	}
	return true
}

// jobs is step 5 (a check only; owner a, GC #15969): no crontab, no `at`
// job, no linger file and no user manager of the runner. A run can't make
// one (§9 step 5), so a find means something else did, and the slot stays
// out of use until an administrator removes it.
func (c *Cleaner) jobs() bool {
	for _, p := range c.CronFiles {
		if _, err := os.Lstat(p); err == nil || !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	for _, d := range c.AtDirs {
		ents, err := os.ReadDir(d)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false
		}
		for _, e := range ents {
			var st unix.Stat_t
			if unix.Lstat(filepath.Join(d, e.Name()), &st) != nil || st.Uid == c.UID {
				return false
			}
		}
	}
	for _, p := range []string{c.LingerFile, c.UserMgr} {
		if _, err := os.Lstat(p); err == nil || !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}
