//go:build linux

package checker

// The scan of the groups the member holds (AGENT-LINUX-RUNTIME §11.4
// "Groups", §11.5; AGENT-LINUX-CHECKER §3.2 step 3): polkitd judges a caller
// on the bus by the groups its process holds, and a rule can grant on a
// group's absence, so every process of the member's has its held groups
// (/proc/<pid>/status) compared as an exact set with the group database's.
// Anything this cannot be sure of is not checked, with a code of its own.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"

	"github.com/vettid/vettid-agent/internal/channel"
	"golang.org/x/sys/unix"
)

// maxStatus bounds a /proc/<pid>/status read: 65,536 groups of ten digits
// stay far below it (chosen; not in the spec).
const maxStatus = 4 << 20

// identityMapEnd is the count in the one line of a /proc/<pid>/uid_map or
// gid_map of the first user namespace: the identity over every id.
const identityMapEnd = 4294967295

// ProcGroups is the production GroupScan.
type ProcGroups struct {
	// Proc is the /proc folder ("/proc").
	Proc string
	// Mountinfo is the file that says how /proc is mounted
	// (Proc + "/self/mountinfo").
	Mountinfo string
	// Mount is the mount point of Proc in that file ("/proc").
	Mount string
	// DB gives the member's groups from the group database, its primary gid
	// first (getgrouplist). Nil uses DatabaseGroups.
	DB func(uid uint32) (gid uint32, groups []uint32, err error)
	// ManagerPID gives the MainPID of the member's user manager,
	// user@<uid>.service, read from the systemd manager over the bus. Nil, or
	// an error, leaves the (sd-pam) exemption unproven: an error is
	// "groups_proc" where the exemption would decide, never a guess.
	ManagerPID func(ctx context.Context, uid uint32) (int, error)
	// Subgid holds the member's /etc/subgid ranges the scan found clean
	// (DecideSubgid gives them, and only under a clean verdict whose digests
	// still match): outside the first user namespace a gid in them is
	// accepted as fewer real groups (§11.4). Nil accepts none, and any group
	// beyond the database's is "groups_differ", as before.
	Subgid SubgidAccept
	// ManagerStart, when not 0, is the start time the manager must have: the
	// one the caller accepted with the pid (the checker's result). The scan
	// reads the start right after the pid and, when it is another, has no
	// manager (no "(sd-pam)" is exempt), whatever the pid. The exemption then
	// holds the parent descriptor it opens to that same start time
	// (chosen; not in the spec).
	ManagerStart uint64

	// GroupsRoot is the folder the group sources are read under ("" is the
	// system's: tests give another).
	GroupsRoot string
	// GroupsUserdb is the folder of systemd's userdb sockets ("" is the real
	// one under GroupsRoot; the run helper gives its view of it,
	// ReadGroupSources).
	GroupsUserdb string

	// afterManager is called once the manager's pid and start time are read;
	// tests change the process there.
	afterManager func()
	// listDir lists a folder given by a descriptor and a name; nil is
	// dirNames. Tests put errors and changes between listings here.
	listDir func(fd int, name string) ([]string, error)
	// statOwner gives the owner of a name of a folder given by a descriptor
	// (fstatat, symlinks not followed); nil is the real one. Tests inject it.
	statOwner func(fd int, name string) (uint32, error)
	// fstatOwner gives the owner of an open folder (fstat); nil is the real
	// one. Tests inject it.
	fstatOwner func(fd int) (uint32, error)
	// maxSeen overrides the bound on the threads remembered (tests).
	maxSeen int
}

func (g *ProcGroups) owner(fd int, name string) (uint32, error) {
	if g.statOwner != nil {
		return g.statOwner(fd, name)
	}
	var st unix.Stat_t
	if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, err
	}
	return st.Uid, nil
}

func (g *ProcGroups) ownerFd(fd int) (uint32, error) {
	if g.fstatOwner != nil {
		return g.fstatOwner(fd)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, err
	}
	return st.Uid, nil
}

func (g *ProcGroups) list(fd int, name string) ([]string, error) {
	if g.listDir != nil {
		return g.listDir(fd, name)
	}
	return dirNames(fd, name)
}

func (g *ProcGroups) proc() string {
	if g.Proc == "" {
		return "/proc"
	}
	return g.Proc
}

// DatabaseGroups is the member's groups from the group database: its
// primary gid, and the list with the primary gid first. The builds are
// static and read no network source (AGENT-LINUX-RUNTIME §1).
func DatabaseGroups(uid uint32) (uint32, []uint32, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return 0, nil, err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return 0, nil, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return 0, nil, err
	}
	out := []uint32{uint32(gid)}
	for _, s := range ids {
		v, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return 0, nil, err
		}
		if uint32(v) != uint32(gid) {
			out = append(out, uint32(v))
		}
	}
	return uint32(gid), out, nil
}

// hostPIDNamespace is the name of the first PID namespace, as
// readlink(/proc/self/ns/pid) gives it (PROC_PID_INIT_INO).
const hostPIDNamespace = "pid:[4026531836]"

// Scan is the whole scan; "" says every process and thread of the member's
// holds exactly the groups the database gives (or fewer, in a user namespace
// of its own), and every one with a uid of root's among its four holds
// exactly the member's database set or root's as its groups. When it says
// otherwise, detail names the process (its pid and program) where one is the
// cause.
//
// Scan is the exact rule: a thread in the first user namespace holds exactly
// the database's set. A caller that has shown, inside its own digest window,
// that no polkit rule grants on a group's absence uses ScanSubset.
func (g *ProcGroups) Scan(ctx context.Context, uid uint32) (code, detail string) {
	return g.ScanSubset(ctx, uid, false)
}

// ScanManager is Scan that also says which user manager it read over the
// bus, if it read one: its MainPID and the start time of the process at that
// pid, read right after (field 22 of its stat file). It is zero when the scan
// never needed the manager, or could not read its start time.
func (g *ProcGroups) ScanManager(ctx context.Context, uid uint32) (code, detail string, mgr Manager) {
	return g.ScanSubsetManager(ctx, uid, false)
}

// ProcGroups is the pass's subset-capable scan.
var _ SubsetGroupScan = (*ProcGroups)(nil)

// ScanSubset is Scan with the subset rule when subset is true: a thread of
// the member's with no uid of root's, in the first user namespace (or whose
// namespace map can't be read), that holds a strict subset of the database's
// set (the empty set included) is accepted, as one outside the first user
// namespace is. Root-uid threads stay exact, extra groups stay
// "groups_differ", and so do the Gid fields outside the set. The caller sets
// subset only when the scan of polkit's rules (polkitscan.ScanRules) said
// None within the pass's two readings of polkit's inputs
// (AGENT-LINUX-CHECKER §3.2 step 3). The subset rule is chosen; not in the
// spec.
func (g *ProcGroups) ScanSubset(ctx context.Context, uid uint32, subset bool) (code, detail string) {
	code, detail, _ = g.ScanSubsetManager(ctx, uid, subset)
	return code, detail
}

// ScanSubsetManager is ScanSubset that also says which user manager it read,
// as ScanManager does.
//
// The scan first needs /etc/group to be the only source of memberships, read
// before and after it (AGENT-LINUX-RUNTIME §11.4, "Group sources"): a source
// that isn't, or a change in them during the scan, is groups_source.
func (g *ProcGroups) ScanSubsetManager(ctx context.Context, uid uint32, subset bool) (code, detail string, mgr Manager) {
	gs, changed := aroundGroupSources(g.GroupsRoot, g.GroupsUserdb, func() {
		code, detail, mgr = g.scanSubsetManager(ctx, uid, subset)
	})
	if gs.Refuse {
		return CodeGroupsSource, gs.Detail, Manager{}
	}
	if changed {
		return CodeGroupsSource, "", Manager{}
	}
	return code, detail, mgr
}

func (g *ProcGroups) scanSubsetManager(ctx context.Context, uid uint32, subset bool) (code, detail string, mgr Manager) {
	db := g.DB
	if db == nil {
		db = DatabaseGroups
	}
	gid, list, err := db(uid)
	if err != nil || len(list) == 0 {
		return CodeGroupsDB, "", Manager{}
	}
	want := map[uint32]bool{gid: true}
	for _, v := range list {
		want[v] = true
	}
	// Root's set too: a thread with a uid of root's must hold exactly the
	// member's set or root's, so a database that can't give root's is as
	// much an error as one that can't give the member's (chosen; not in the
	// spec).
	rgid, rlist, err := db(0)
	if err != nil || len(rlist) == 0 {
		return CodeGroupsDB, "", Manager{}
	}
	rootWant := map[uint32]bool{rgid: true}
	for _, v := range rlist {
		rootWant[v] = true
	}
	proc := g.proc()
	// The scan must see the host's processes: the checker is in the host's
	// PID namespace (§11.5), and runs with the file-system ids the hidepid
	// judgment below assumes (effective and file-system uid and gid 0).
	if l, err := os.Readlink(proc + "/self/ns/pid"); err != nil || l != hostPIDNamespace {
		return CodeGroupsProc, "", Manager{}
	}
	own, err := readBounded(proc+"/self/status", maxStatus)
	if err != nil {
		return CodeGroupsProc, "", Manager{}
	}
	ost, err := ParseStatus(own)
	if err != nil || ost.NSpid != 1 || ost.Gids[1] != 0 || ost.Gids[3] != 0 || ost.Uids[1] != 0 || ost.Uids[3] != 0 {
		return CodeGroupsProc, "", Manager{}
	}
	// The checker's own maps are the identity, or unmapped gids read as
	// 65534 (§11.4).
	for _, m := range []string{"uid_map", "gid_map"} {
		b, err := readBounded(proc+"/self/"+m, 4<<10)
		if err != nil || !IdentityMap(b) {
			return CodeGroupsProc, "", Manager{}
		}
	}
	mi := g.Mountinfo
	if mi == "" {
		mi = proc + "/self/mountinfo"
	}
	mount := g.Mount
	if mount == "" {
		mount = "/proc"
	}
	if b, err := readBounded(mi, 4<<20); err != nil || HidesProcesses(b, mount) != "" {
		return CodeGroupsProc, "", Manager{}
	}
	rootFd, err := unix.Open(proc, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return CodeGroupsProc, "", Manager{}
	}
	defer unix.Close(rootFd)
	sc := &scanState{g: g, ctx: ctx, subsetOK: subset, uid: uid, primary: gid, want: want, rootWant: rootWant, rootFd: rootFd,
		seen: map[threadKey]bool{}, done: map[int]bool{}, minChild: map[int]child{}}
	// Rounds go on until one finds nothing to do: /proc is listed, and every
	// pid not read completely yet is read; a name that is gone before its
	// threads are read counts as something found, so another round follows,
	// and a process that is born after a listing, or ends before it is
	// visited, is never taken for nothing. Once such a round is quiet, one
	// pass reads the task folder of every process read before (a thread
	// added later, a pid that was reused: its start time is another), and
	// a last quiet round follows it; a pass that found something (a member's
	// thread added, an id reused, a name gone and not excused) is followed
	// by another pass. A walk that never settles is the budget's end.
	if code, detail := walkSettled(ctx, sc.round); code != "" {
		return code, detail, sc.manager()
	}
	code, detail = sc.finish()
	return code, detail, sc.manager()
}

// maxSeen bounds the threads a scan remembers (chosen; not in the spec): 1<<20
// of them is a quarter of the highest pid_max (1<<22), and about 50 MB of
// map, far above what a machine of one member runs; more is the budget's end,
// never a clear answer.
const maxSeen = 1 << 20

// threadKey names a thread for the length of its life: its id and the start
// time of that id (field 22 of its stat file), so an id that is reused is
// another thread.
type threadKey struct {
	tid   int
	start uint64
}

// walkSettled runs round until a round reads nothing new. round gives the
// number of new things it read, and a code (with a detail) to stop with. The
// context is looked at before each round and again after it, before the walk
// is called done, so a context that ends during the last round is the
// budget's end and never a completed walk. A round of another listing (a
// helper's, say) can use it as it is.
func walkSettled(ctx context.Context, round func() (fresh int, code, detail string)) (string, string) {
	for {
		if ctx.Err() != nil {
			return CodeBudget, ""
		}
		fresh, code, detail := round()
		if code != "" {
			return code, detail
		}
		if ctx.Err() != nil {
			return CodeBudget, ""
		}
		if fresh == 0 {
			return "", ""
		}
	}
}

// round is one round of the walk: a cheap round (see cheap), and, when one is
// quiet, the pass over everything read before (see pass), after which one
// more cheap round must be quiet too; a pass that found anything is followed
// by another.
func (sc *scanState) round() (int, string, string) {
	n, code, detail := sc.cheap()
	if code != "" || n > 0 || sc.verified {
		return n, code, detail
	}
	// A verifying pass that found anything (a thread or a reused id read,
	// a name gone before it was read) is followed by another one, not only
	// by a cheap round: the walk is done only after a pass that found
	// nothing, and the quiet cheap round that follows it.
	found, code, detail := sc.pass(true)
	sc.verified = found == 0
	return 1, code, detail
}

// cheap lists /proc and reads only the pids not read completely yet. It gives
// what it found: threads read, and names that were gone before their threads
// were read.
func (sc *scanState) cheap() (int, string, string) {
	return sc.pass(false)
}

// pass is a walk over a /proc listing. In a cheap pass (all false) the pids
// read completely before are skipped; in the verifying pass (all true) every
// listed pid's task folder is listed again, and a thread whose id and start
// time were not read is read. What the verifying pass finds is counted, and
// one that found anything is followed by another (see round); it counts a
// new thread only when its status is in the scan's scope (IsMember), and a
// name that is gone before it is read unless it is excused (see another)
// (chosen; not in the spec): on a machine where other accounts' and root's
// long-lived processes (a browser, a JVM, a thread pool) start and end
// threads all the time, counting those would keep the pass from ever being
// quiet and every scan would end as the budget's. The member's own thread
// churn still counts, so a member who hops is never clear.
func (sc *scanState) pass(all bool) (int, string, string) {
	sc.verifying = all
	names, err := sc.g.list(sc.rootFd, ".")
	if err != nil {
		return 0, CodeGroupsProc, ""
	}
	// The owner of every name that is to be read, right after the listing,
	// from the same descriptor (see another).
	others := map[string]bool{}
	for _, name := range names {
		if pid, ok := pidName(name); ok && (all || !sc.done[pid]) {
			others[name] = sc.another(sc.rootFd, name)
		}
	}
	found := 0
	for _, name := range names {
		pid, ok := pidName(name)
		if !ok || (!all && sc.done[pid]) {
			continue
		}
		if sc.ctx.Err() != nil {
			return found, CodeBudget, ""
		}
		fresh, gone, ignored, code, detail := sc.process(name, pid, others[name])
		// A verifying pass counts only what it finds in a pid read completely
		// before (a thread added, an id reused): a process that is new is the
		// cheap rounds' business, and on a busy machine there always is one.
		if !all || sc.done[pid] {
			found += fresh + gone
		}
		if !all && gone == 0 && ignored == 0 && code == "" {
			sc.done[pid] = true
		}
		if code != "" {
			return found, code, detail
		}
	}
	return found, "", ""
}

// another says a name of a folder is owned by an account that is neither the
// member nor root, as it was when the name was listed. The owner of a
// /proc/<pid> or /proc/<pid>/task/<tid> folder is the process's effective
// uid, so a name that is gone before it is read, and was owned by another
// account, was a process of another account: it is not a finding (chosen;
// not in the spec), where one owned by the member or by root, one whose
// owner could not be read, and every other is. The record is of one listing,
// the one the name came from, and is never kept for a later one; and it is
// looked at only for a name that could not be opened: a name that is read is
// judged by what it is when read, whoever owned the pid before, so a pid
// reused by a process of the member's between the listing and the read has
// its groups judged. A process of the member's whose real uid is the
// member's and effective uid another's (not root's) is owned by that other
// account: if it ends before it is read, it is not found either.
func (sc *scanState) another(fd int, name string) bool {
	uid, err := sc.g.owner(fd, name)
	return err == nil && uid != sc.uid && uid != 0
}

// anotherFd is another for a folder that is already open (a process or
// thread that was opened and is gone before it is read), by the owner of the
// descriptor. It is a defense: on Linux a folder of a task that has been
// reaped reports root as its owner, so in practice the answer is false and
// such a name is always counted (the conservative result).
func (sc *scanState) anotherFd(fd int) bool {
	uid, err := sc.g.ownerFd(fd)
	return err == nil && uid != sc.uid && uid != 0
}

// openAt opens a folder relative to a descriptor; the descriptor is the
// process's own, so every read of it is of that one process (a pid reused
// meanwhile is never read).
func openAt(fd int, name string) (int, error) {
	return unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

// dirNames lists a folder given by a descriptor and a name.
func dirNames(fd int, name string) ([]string, error) {
	d, err := openAt(fd, name)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(d), "")
	defer f.Close()
	return f.Readdirnames(-1)
}

// readDirFD lists the folder an open descriptor names (the descriptor stays
// the caller's), so a folder that was checked is the one that is read. The
// names are read, and each entry's type is asked of the folder itself
// (fstatat, a link not followed), never taken from the file system's own
// type field: where a file system gives none, os.File.ReadDir looks the
// name up from the file's name, which a descriptor-only file has not, and
// every entry would vanish without an error. An entry that is gone by the
// time it is asked about is left out.
func readDirFD(fd int) ([]os.DirEntry, error) {
	d, err := openAt(fd, ".")
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(d), "folder")
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	return entriesAt(fd, names)
}

// fdEntry is an os.DirEntry whose type came from fstatat.
type fdEntry struct {
	name string
	mode fs.FileMode
}

func (e fdEntry) Name() string               { return e.name }
func (e fdEntry) IsDir() bool                { return e.mode.IsDir() }
func (e fdEntry) Type() fs.FileMode          { return e.mode.Type() }
func (e fdEntry) Info() (fs.FileInfo, error) { return nil, errors.New("not read") }

// entriesAt asks the folder fd for the type of each name.
func entriesAt(fd int, names []string) ([]os.DirEntry, error) {
	out := make([]os.DirEntry, 0, len(names))
	for _, n := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return nil, err
		}
		out = append(out, fdEntry{n, statMode(st.Mode)})
	}
	return out, nil
}

// statMode is the file mode bits of a stat's mode, as io/fs spells the type.
func statMode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	switch m & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= fs.ModeDir
	case unix.S_IFLNK:
		mode |= fs.ModeSymlink
	case unix.S_IFIFO:
		mode |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= fs.ModeSocket
	case unix.S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		mode |= fs.ModeDevice
	}
	return mode
}

// readAt reads a file of a folder given by a descriptor, at most limit
// bytes.
func readAt(fd int, name string, limit int64) ([]byte, error) {
	d, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(d), "")
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("too long")
	}
	return b, nil
}

// pidName reads a /proc entry's name as a pid: plain decimal digits.
func pidName(s string) (int, bool) {
	if s == "" || len(s) > 10 {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n > 0
}

// gone says an error means the process ended: the only error a scan skips.
func gone(err error) bool { return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) }

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("too long")
	}
	return b, nil
}

// process lists the task folder of one /proc entry and reads every thread
// of it not read yet (a thread can hold other ids than its leader). It gives
// the number it read, the number of names (the pid, or a thread) that were
// gone before they were read, and the number of those that were owned by
// another account (see another) and so are not counted.
func (sc *scanState) process(name string, pid int, other bool) (fresh, vanished, ignored int, code, detail string) {
	pfd, err := openAt(sc.rootFd, name)
	if err != nil {
		if gone(err) {
			return 0, 1 - b2i(other), b2i(other), "", ""
		}
		return 0, 0, 0, CodeGroupsProc, "pid " + strconv.Itoa(pid)
	}
	defer unix.Close(pfd)
	names, err := sc.g.list(pfd, "task")
	if err != nil {
		if gone(err) {
			o := sc.anotherFd(pfd)
			return 0, 1 - b2i(o), b2i(o), "", ""
		}
		return 0, 0, 0, CodeGroupsProc, "pid " + strconv.Itoa(pid)
	}
	owners := make([]bool, len(names))
	for i, tn := range names {
		owners[i] = sc.another(pfd, "task/"+tn)
	}
	for i, tn := range names {
		if _, ok := pidName(tn); !ok {
			return fresh, vanished, ignored, CodeGroupsProc, "pid " + strconv.Itoa(pid)
		}
		if sc.ctx.Err() != nil {
			return fresh, vanished, ignored, CodeBudget, ""
		}
		st, code, detail := sc.thread(pfd, pid, tn)
		switch st {
		case threadNew:
			fresh++
		case threadNewOutside:
			if !sc.verifying {
				fresh++
			}
		case threadGone:
			if owners[i] {
				ignored++
			} else {
				vanished++
			}
		case threadGoneOpenedOther:
			ignored++
		case threadGoneOpened:
			vanished++
		}
		if code != "" {
			return fresh, vanished, ignored, code, detail
		}
		if len(sc.seen) > sc.limit() {
			return fresh, vanished, ignored, CodeBudget, ""
		}
	}
	return fresh, vanished, ignored, "", ""
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (sc *scanState) limit() int {
	if sc.g.maxSeen > 0 {
		return sc.g.maxSeen
	}
	return maxSeen
}

// startTime is the start time in a stat file: the field after the program's
// name, which may hold spaces and parentheses, so the last ")" ends it.
func startTime(b []byte) (uint64, error) {
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, errors.New("no program name in stat")
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 {
		return 0, errors.New("short stat")
	}
	return strconv.ParseUint(f[19], 10, 64)
}

// What thread found: a thread read before (by its id and start time), one
// read now, or one that was gone before it could be read.
const (
	threadOld = iota
	threadNew
	threadGone
	// Gone after it was opened: the owner is of the open folder (another
	// account's, or not).
	threadGoneOpenedOther
	threadGoneOpened
	// Read now, and not in the scan's scope (not the member's): see pass.
	threadNewOutside
)

// thread reads one task of a process (the process's main thread is one),
// unless it was read. Its program is read through the descriptor that was
// judged.
func (sc *scanState) thread(pfd, pid int, tn string) (int, string, string) {
	tid, _ := pidName(tn)
	who := "pid " + strconv.Itoa(pid)
	if tid != pid {
		who += " thread " + strconv.Itoa(tid)
	}
	tfd, err := openAt(pfd, "task/"+tn)
	if err != nil {
		if gone(err) {
			return threadGone, "", ""
		}
		return threadOld, CodeGroupsProc, who
	}
	defer unix.Close(tfd)
	sb, err := readAt(tfd, "stat", 4<<10)
	if err != nil {
		if gone(err) {
			if sc.anotherFd(tfd) {
				return threadGoneOpenedOther, "", ""
			}
			return threadGoneOpened, "", ""
		}
		return threadOld, CodeGroupsProc, who
	}
	start, err := startTime(sb)
	if err != nil {
		return threadOld, CodeGroupsProc, who
	}
	key := threadKey{tid, start}
	if sc.seen[key] {
		return threadOld, "", ""
	}
	sc.seen[key] = true
	sc.outside = false
	code, detail := sc.judge(pfd, tfd, pid, tid, start, who)
	if sc.outside {
		return threadNewOutside, code, detail
	}
	return threadNew, code, detail
}

// judge compares one thread with the database.
func (sc *scanState) judge(pfd, tfd, pid, tid int, start uint64, who string) (string, string) {
	named := func() string {
		b, err := readAt(tfd, "comm", 256)
		if err != nil {
			return who
		}
		return who + " (" + SafeName(strings.TrimSpace(string(b))) + ")"
	}
	b, err := readAt(tfd, "status", maxStatus)
	if err != nil {
		if gone(err) {
			return "", ""
		}
		return CodeGroupsProc, named()
	}
	st, err := ParseStatus(b)
	if err != nil {
		return CodeGroupsProc, named()
	}
	if tid == pid {
		// Every process's start time, by its parent: the oldest child of the
		// user manager is the one the exemption below can name.
		c, ok := sc.minChild[st.PPid]
		switch {
		case !ok || start < c.start:
			sc.minChild[st.PPid] = child{pid: pid, start: start}
		case start == c.start && pid != c.pid:
			c.tie = true
			sc.minChild[st.PPid] = c
		}
	}
	if !st.IsMember(sc.uid) || sc.helperProbeThread(pfd, st) {
		sc.outside = true
		return "", ""
	}
	if st.hasRootUid() {
		// A thread with a uid of root's among its four passes only if its
		// Groups line is exactly the member's database set or root's, with
		// Gid values as rootThreadOK allows,
		// whatever its user namespace; no subset is accepted and the
		// "(sd-pam)" exemption does not apply (chosen; not in the spec).
		if ok, gid := sc.rootThreadOK(st); !ok {
			d := named()
			if gid != "" {
				d += " gid " + gid
			}
			return CodeGroupsDiffer, d
		}
		return "", ""
	}
	first, err := firstUserNamespace(tfd)
	if err != nil {
		if gone(err) {
			return "", ""
		}
		return CodeGroupsProc, named()
	}
	ok, gid := sc.compare(st, first)
	if ok {
		if sc.subsetOK && sdPamShaped(st, first, pid, tid, sc.want) {
			// The subset rule accepts the (sd-pam) child (no groups), but the
			// helper's exact scan exempts it only by the manager this result
			// names: read the manager here as the exemption would, so a clear
			// answer names it. Its answer changes nothing here; a manager
			// that can't be read is named by nothing, and the helper then
			// refuses (chosen; not in the spec).
			_, _, _ = sc.userManagerChild(st, tfd)
		}
		return "", ""
	}
	// The groups of a process outside the first user namespace that are
	// beyond the database's are accepted only inside the member's subgid
	// ranges the scan found clean (compare, ProcGroups.Subgid); any other
	// group, and every subgid when no clean verdict was given, is
	// "groups_differ".
	d := named()
	if gid != "" {
		d += " gid " + gid
	}
	if sdPamShaped(st, first, pid, tid, sc.want) {
		main, exempt, err := sc.userManagerChild(st, tfd)
		if err != nil {
			return CodeGroupsProc, named()
		}
		if exempt {
			// Whether it is the manager's oldest child is known when every
			// process has been read (finish).
			sc.pending = append(sc.pending, exemption{main: main, pid: pid, start: start, detail: d})
			return "", ""
		}
	}
	return CodeGroupsDiffer, d
}

// sdPamShaped says a thread has the user manager's "(sd-pam)" child's shape:
// a process (not another of its threads) in the first user namespace, of that
// name, with no supplementary groups and Gid values in the member's set.
func sdPamShaped(st Status, first bool, pid, tid int, want map[uint32]bool) bool {
	return first && tid == pid && st.Name == "(sd-pam)" && len(st.Groups) == 0 && subset(gidSet(st.Gids), want)
}

// child is the oldest process read of a parent: its pid and start time, and
// whether another process shares that start time.
type child struct {
	pid   int
	start uint64
	tie   bool
}

// exemption is an "(sd-pam)" process that passed every condition but the
// last, which needs all processes read.
type exemption struct {
	main   int
	pid    int
	start  uint64
	detail string
}

// finish decides the exemptions: the real "(sd-pam)" is forked by the user
// manager before any unit is, so it is the manager's oldest child. A process
// that moved itself into the manager's init.scope, which an account can do
// from a service of its own (its parent is the manager's then, as the real
// one's is), is younger. Two children that share the least start time (a
// clock tick) leave no one the oldest: nothing is exempt then.
func (sc *scanState) finish() (string, string) {
	for _, e := range sc.pending {
		if c, ok := sc.minChild[e.main]; !ok || c.pid != e.pid || c.tie {
			return CodeGroupsDiffer, e.detail
		}
	}
	return "", ""
}

// compare says whether the process holds what the database gives, and, if
// not, the first gid that differs ("" if none can be named). In the first
// user namespace its Groups line is exactly the database's list, the primary
// gid included, as a login holds it; outside it, a subset of it. Each of the four Gid values is in the
// database's set.
func (sc *scanState) compare(st Status, first bool) (bool, string) {
	for _, v := range st.Gids {
		if !sc.want[v] {
			return false, strconv.FormatUint(uint64(v), 10)
		}
	}
	groups := map[uint32]bool{}
	for _, v := range st.Groups {
		groups[v] = true
	}
	switch {
	case first && sameSet(groups, sc.want):
		return true, ""
	case !first && subset(groups, sc.want):
		// Outside the first user namespace fewer groups are accepted
		// (§11.4).
		return true, ""
	case !first && sc.subgidFewer(groups):
		// A process outside the first user namespace (a rootless container
		// whose image gives its root supplementary groups) holds gids that
		// map to the member's subgids: accepted as fewer real groups only
		// for a gid inside a range the scan found clean (ProcGroups.Subgid,
		// §11.4). Any other group beyond the database's is not.
		return true, ""
	case first && sc.subsetOK && subset(groups, sc.want):
		// Fewer groups in the first user namespace (or a thread whose
		// namespace map can't be read, which counts as the first), with
		// no polkit rule that grants on a group's absence: under None any
		// namespace accepts the same subset, so the fallback opens nothing.
		// Root-uid threads never get here (judge sends them to
		// rootThreadOK).
		return true, ""
	}
	// The first group that is in the process and not in the database's set,
	// else the first the database gives that the process lacks.
	var extra, missing []uint32
	for v := range groups {
		if !sc.want[v] {
			extra = append(extra, v)
		}
	}
	for v := range sc.want {
		if !groups[v] {
			missing = append(missing, v)
		}
	}
	slices.Sort(extra)
	slices.Sort(missing)
	switch {
	case len(extra) > 0:
		return false, strconv.FormatUint(uint64(extra[0]), 10)
	case len(missing) > 0:
		return false, strconv.FormatUint(uint64(missing[0]), 10)
	}
	return false, ""
}

// subgidFewer says every group is the database's or inside an accepted subgid
// range. The four Gid fields are compared with the database's set alone
// (compare's first loop): a gid in a range is accepted among the groups only
// (chosen; not in the spec, which says "groups").
func (sc *scanState) subgidFewer(groups map[uint32]bool) bool {
	if len(sc.g.Subgid) == 0 {
		return false
	}
	for v := range groups {
		if !sc.want[v] && !sc.g.Subgid.Has(v) {
			return false
		}
	}
	return true
}

// RunHelperUnitPrefix is what the name of a run helper's service unit begins
// with (install.RunHelperServiceUnit gives "<prefix><name>.service"; a test
// in that package holds the two together).
const RunHelperUnitPrefix = "vettid-runhelper-"

// helperProbeThread says a thread is a run helper's access probe
// (AGENT-LINUX-RUNTIME §11.5): the probe sets only its file-system uid and gid
// to the member's, so its real, effective and saved uids are all root's, and
// it runs in a run helper's own cgroup, whole-path equal to
// /system.slice/vettid-runhelper-<name>.service/supervisor (the unit has
// Delegate=yes, so the helper moves itself into that leaf; the unit's own path
// is accepted too, for the helper before it has moved), read from the
// process's cgroup file through the scan's descriptor for that process, the
// one its status is read through. Only root can place such a thread: a
// thread the member started can't be in a system unit's cgroup and can't have
// root's real, effective and saved uids, so the skip trusts root. A process of a run has the member's uids (and
// a cgroup folder of its own), and a thread with the member's real, effective
// or saved uid is judged whatever its cgroup. Such a probe is outside the
// scan's scope, as the scan would otherwise judge a helper's own probe
// whenever two checks overlap or the checker scans while a helper probes
// (chosen; not in the spec).
//
// The probe's groups are not looked at, so they can't hide a group: the probe
// sets them from the account data of the check that makes it (becomeMember,
// from Subject.GIDs, built from /etc/passwd and /etc/group read at the start
// of that check, not from this scan's own database read), and the thread ends
// with the probe, at most a few seconds on. Those groups can differ from this
// scan's only when the account files changed between the two reads, for the
// length of one probe (chosen; not in the spec).
func (sc *scanState) helperProbeThread(pfd int, st Status) bool {
	if st.Uids[0] != 0 || st.Uids[1] != 0 || st.Uids[2] != 0 {
		return false
	}
	cg, err := readAt(pfd, "cgroup", 64<<10)
	if err != nil {
		return false
	}
	return RunHelperCgroup(cgroupLine(string(cg)))
}

// RunHelperCgroup says a cgroup path is exactly a run helper unit's, or its
// "supervisor" leaf: /system.slice/vettid-runhelper-<name>.service[/supervisor]
// with <name> a valid pairing name. No other path matches, whatever it
// contains or begins with.
func RunHelperCgroup(path string) bool {
	rest, ok := strings.CutPrefix(path, "/system.slice/"+RunHelperUnitPrefix)
	if !ok {
		return false
	}
	rest, _ = strings.CutSuffix(rest, "/supervisor")
	name, ok := strings.CutSuffix(rest, ".service")
	return ok && channel.ValidName(name)
}

// rootThreadOK judges a thread with a uid of root's among its four: its
// Groups line must be exactly the member's database set or exactly root's.
// With the member's groups each of the four Gid values must be in the
// member's set; with root's groups each may be in either set, because su
// ("su -" to root) calls initgroups for the target before it forks its
// waiting parent, and only the child changes the gids: the parent holds the
// member's primary gid in all four Gid fields and root's groups (chosen; not
// in the spec). When it refuses, it names the gid at fault, if there is one.
func (sc *scanState) rootThreadOK(st Status) (bool, string) {
	groups := map[uint32]bool{}
	for _, v := range st.Groups {
		groups[v] = true
	}
	gidsIn := func(ok func(uint32) bool) (bool, string) {
		for _, v := range st.Gids {
			if !ok(v) {
				return false, strconv.FormatUint(uint64(v), 10)
			}
		}
		return true, ""
	}
	switch {
	case sameSet(groups, sc.want):
		return gidsIn(func(v uint32) bool { return sc.want[v] })
	case sameSet(groups, sc.rootWant):
		return gidsIn(func(v uint32) bool { return sc.want[v] || sc.rootWant[v] })
	}
	// The smallest group held that is in neither set; none when every
	// group held is in one of them (a mix, or a set short of a group), as
	// no single gid is then the one at fault.
	var outside []uint32
	for v := range groups {
		if !sc.want[v] && !sc.rootWant[v] {
			outside = append(outside, v)
		}
	}
	if len(outside) == 0 {
		return false, ""
	}
	return false, strconv.FormatUint(uint64(slices.Min(outside)), 10)
}

func gidSet(l [4]uint32) map[uint32]bool {
	m := map[uint32]bool{}
	for _, v := range l {
		m[v] = true
	}
	return m
}

// scanState is one scan's own state: its descriptor of /proc and the one
// read of the user manager's MainPID, made when an exemption needs it.
type scanState struct {
	g   *ProcGroups
	ctx context.Context
	// subsetOK accepts a strict subset in the first user namespace, for a
	// thread without a root uid (compare).
	subsetOK bool
	uid      uint32
	want     map[uint32]bool
	// rootWant is root's database set, read once per scan.
	rootWant map[uint32]bool
	rootFd   int
	primary  uint32
	// seen is every thread read, by id and start time; minChild the least
	// start time of the processes of each parent; pending the exemptions to
	// decide at the end.
	seen     map[threadKey]bool
	minChild map[int]child
	done     map[int]bool
	verified bool
	// verifying is set while the verifying pass runs; outside is set by
	// judge when the thread it read is not in the scan's scope.
	verifying bool
	outside   bool
	pending   []exemption
	main      int
	mainErr   error
	read      bool
	// mainStart is the start time of the process at main, read right after
	// the pid, 0 when it could not be.
	mainStart uint64
}

// manager is the user manager the scan read, if it read one with its start
// time.
func (sc *scanState) manager() Manager {
	if !sc.read || sc.mainErr != nil || sc.mainStart == 0 {
		return Manager{}
	}
	return Manager{PID: sc.main, Start: sc.mainStart}
}

// ProcStartTime is the start time (field 22 of /proc/<pid>/stat) of the
// process with the pid, in the first PID namespace's /proc.
func ProcStartTime(proc string, pid int) (uint64, error) {
	b, err := readBounded(proc+"/"+strconv.Itoa(pid)+"/stat", 4<<10)
	if err != nil {
		return 0, err
	}
	return startTime(b)
}

// noManagerPID is above every pid (pid_max is at most 1<<22): no process is
// its child.
const noManagerPID = 1 << 30

func (sc *scanState) managerPID() (int, error) {
	if !sc.read {
		sc.read = true
		switch {
		case sc.g.ManagerPID == nil:
			sc.mainErr = errors.New("no way to read the user manager's pid")
		default:
			sc.main, sc.mainErr = sc.g.ManagerPID(sc.ctx, sc.uid)
			if sc.mainErr == nil && sc.main <= 1 {
				sc.mainErr = errors.New("no main pid")
			}
			if sc.mainErr == nil {
				// Read now, next to the pid: a start time that can't be
				// read leaves the manager unrecorded, not guessed.
				if st, err := ProcStartTime(sc.g.proc(), sc.main); err == nil {
					sc.mainStart = st
				}
				if want := sc.g.ManagerStart; want != 0 && sc.mainStart != want {
					// Not the process the caller accepted: no manager.
					sc.main, sc.mainStart = noManagerPID, 0
				}
				if sc.g.afterManager != nil {
					sc.g.afterManager()
				}
			}
		}
	}
	return sc.main, sc.mainErr
}

// userManagerChild says the parent of a process is the member's service
// manager (§11.4's one exemption, the user manager's "(sd-pam)" child). The
// parent is the MainPID of user@<uid>.service, read from the systemd manager
// over the bus; and, as conditions on top of that and never instead of it
// (chosen; not in the spec), a process of the member's, in the first user
// namespace, a child of PID 1, in the init.scope of that unit. err is set
// when the MainPID could not be read: the exemption can't be decided.
func (sc *scanState) userManagerChild(st Status, tfd int) (int, bool, error) {
	main, err := sc.managerPID()
	if err != nil {
		return 0, false, err
	}
	if st.PPid != main {
		return 0, false, nil
	}
	// The child's own cgroup is the manager's init.scope too. That alone
	// proves little (an account can move a process of a service of its own
	// there): the oldest-child rule at the end (finish) is what binds it.
	u := strconv.FormatUint(uint64(sc.uid), 10)
	initScope := "/user.slice/user-" + u + ".slice/user@" + u + ".service/init.scope"
	own, err := readAt(tfd, "cgroup", 64<<10)
	if err != nil || cgroupLine(string(own)) != initScope {
		return 0, false, nil
	}
	pfd, err := openAt(sc.rootFd, strconv.Itoa(st.PPid))
	if err != nil {
		return 0, false, nil
	}
	defer unix.Close(pfd)
	// The parent opened is the process the pid was read for: when a start
	// time was read next to the pid, the one through this descriptor is the
	// same. Another, or none, is not the manager (a pid that was reused). A
	// start time that could not be read at all leaves the exemption to the
	// conditions below.
	if sc.mainStart != 0 {
		sb, err := readAt(pfd, "stat", 64<<10)
		if err != nil {
			return 0, false, nil
		}
		if got, err := startTime(sb); err != nil || got != sc.mainStart {
			return 0, false, nil
		}
	}
	b, err := readAt(pfd, "status", maxStatus)
	if err != nil {
		return 0, false, nil
	}
	pst, err := ParseStatus(b)
	if err != nil || !pst.AllUids(sc.uid) || pst.PPid != 1 {
		return 0, false, nil
	}
	if first, err := firstUserNamespace(pfd); err != nil || !first {
		return 0, false, nil
	}
	cg, err := readAt(pfd, "cgroup", 64<<10)
	if err != nil {
		return 0, false, nil
	}
	return main, cgroupLine(string(cg)) == initScope, nil
}

func cgroupLine(cg string) string {
	for _, line := range strings.Split(cg, "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			return p
		}
	}
	return ""
}

// firstUserNamespace reads a process's uid_map and gid_map: the first user
// namespace has the identity over every id. A map that can't be read is
// taken as the first namespace, so the process is compared exactly; only a
// process that is gone is an error.
func firstUserNamespace(fd int) (bool, error) {
	first := true
	for _, m := range []string{"uid_map", "gid_map"} {
		b, err := readAt(fd, m, 4<<10)
		if err != nil {
			if gone(err) {
				return false, err
			}
			continue
		}
		if !IdentityMap(b) {
			first = false
		}
	}
	return first, nil
}

func sameSet(a, b map[uint32]bool) bool { return len(a) == len(b) && subset(a, b) }

func subset(a, b map[uint32]bool) bool {
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// IdentityMap says a uid_map or gid_map is the identity over every id: one
// line, three plain decimal fields, "0 0 4294967295". A file longer than the
// 4 KiB the scan reads (more than a few hundred ranges) can't be the identity
// and is an error to the reader, which is not the first namespace's map.
func IdentityMap(b []byte) bool {
	line := strings.TrimSuffix(string(b), "\n")
	if strings.ContainsRune(line, '\n') {
		return false
	}
	f := strings.Fields(line)
	if len(f) != 3 {
		return false
	}
	return f[0] == "0" && f[1] == "0" && f[2] == strconv.FormatUint(identityMapEnd, 10)
}

// Status is what the scan reads of /proc/<pid>/status.
type Status struct {
	Name   string
	PPid   int
	Uids   [4]uint32
	Gids   [4]uint32
	Groups []uint32
	// NSpid is the number of ids on the NSpid line (one in the host's PID
	// namespace), 0 if there is no such line.
	NSpid int
}

// IsMember says whether the scan covers a process or thread: any of its four
// uids (real, effective, saved, file-system) is the member's. A setuid-root
// program the member started (newgrp, sudo before it drops) has the member's
// real uid and root's effective uid and still holds the caller's groups; a
// thread that is the member's only by its saved or file-system uid can return
// to it. Every such thread is judged; those with a uid of root's among their
// four are held to the stricter rule of judge (rootThreadOK). This is wider than
// AGENT-LINUX-RUNTIME §11.4 says (chosen; not in the spec).
//
// A known refusal (chosen; not in the spec): "su - other" run by the member,
// for another non-root account, leaves a parent process with the member's
// real uid and root's other uids that holds the target's groups for the
// whole session; it is neither the member's set nor root's, so the scan says
// "groups_differ" while that session lasts. "su -" to root is not refused:
// its waiting parent holds root's set. pkexec changes its credentials step by
// step after the authorization, so a scan in that window refuses for a moment
// and a retry clears it (chosen; not in the spec). The same goes for sudo
// (PERM_RUNAS) and su for an instant: they pass through the member's Gid with
// the target's Groups. When the target is root that is rootThreadOK's shape
// (root's groups, the Gid values in either set) and is not refused;
// when the target is another account it is a momentary refusal that a retry
// clears (chosen; not in the spec).
func (s Status) IsMember(uid uint32) bool {
	return slices.Contains(s.Uids[:], uid)
}

// hasRootUid says one of the four uids is root's.
func (s Status) hasRootUid() bool {
	return slices.Contains(s.Uids[:], 0)
}

// AllUids says all four uids are uid.
func (s Status) AllUids(uid uint32) bool {
	return s.Uids == [4]uint32{uid, uid, uid, uid}
}

var errStatus = errors.New("unreadable status")

// ParseStatus reads the Name, PPid, Uid, Gid and Groups lines, each exactly
// once and well formed; anything else is an error, never a guess.
func ParseStatus(b []byte) (Status, error) {
	var st Status
	seen := map[string]bool{}
	for _, line := range bytes.Split(b, []byte{'\n'}) {
		key, val, ok := strings.Cut(string(line), ":")
		if !ok {
			continue
		}
		switch key {
		case "Name", "PPid", "Uid", "Gid", "Groups", "NSpid":
		default:
			continue
		}
		if seen[key] {
			return Status{}, errStatus
		}
		seen[key] = true
		f := strings.Fields(val)
		switch key {
		case "NSpid":
			st.NSpid = len(f)
		case "Name":
			st.Name = strings.TrimSpace(val)
		case "PPid":
			n, err := strconv.Atoi(strings.Join(f, ""))
			if len(f) != 1 || err != nil || n < 0 {
				return Status{}, errStatus
			}
			st.PPid = n
		case "Uid", "Gid":
			if len(f) != 4 {
				return Status{}, errStatus
			}
			var a [4]uint32
			for i, s := range f {
				n, err := strconv.ParseUint(s, 10, 32)
				if err != nil {
					return Status{}, errStatus
				}
				a[i] = uint32(n)
			}
			if key == "Uid" {
				st.Uids = a
			} else {
				st.Gids = a
			}
		case "Groups":
			for _, s := range f {
				n, err := strconv.ParseUint(s, 10, 32)
				if err != nil {
					return Status{}, errStatus
				}
				st.Groups = append(st.Groups, uint32(n))
			}
		}
	}
	if !seen["Name"] || !seen["PPid"] || !seen["Uid"] || !seen["Gid"] || !seen["Groups"] {
		return Status{}, errStatus
	}
	return st, nil
}

// HidesProcesses reads /proc's mount in a mountinfo file as the kernel
// judges the checker, which runs as root with gid 0, no other group and
// without CAP_SYS_PTRACE (§11.4): hidepid=1 or 2 hides nothing from a member
// of the mount's gid= group (gid 0 when none is given); hidepid=4 hides the
// member's processes whatever the group; an unknown mode counts as hiding
// (chosen). It returns "" when nothing is hidden, and otherwise why
// (never shown in a result). A mount that is not there is "no mount".
func HidesProcesses(mountinfo []byte, mount string) string {
	var super, fstype string
	found := false
	for _, line := range strings.Split(string(mountinfo), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		lf := strings.Fields(left)
		rf := strings.Fields(right)
		if len(lf) < 5 || len(rf) < 3 || lf[4] != mount {
			continue
		}
		// The last mount at the point is the one on top, whatever it is.
		super, fstype, found = rf[2], rf[0], true
	}
	if !found {
		return "no mount"
	}
	if fstype != "proc" {
		return "not proc"
	}
	mode, gid := "0", "0"
	for _, o := range strings.Split(super, ",") {
		k, v, _ := strings.Cut(o, "=")
		switch k {
		case "hidepid":
			mode = v
		case "gid":
			gid = v
		}
	}
	switch mode {
	case "0", "off":
		return ""
	case "1", "noaccess", "2", "invisible":
		if n, err := strconv.ParseUint(gid, 10, 32); err == nil && n == 0 {
			return ""
		}
		return "gid"
	case "4", "ptraceable":
		return "ptraceable"
	}
	return "mode"
}
