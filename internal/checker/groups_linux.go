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
	"os"
	"os/user"
	"strconv"
	"strings"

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
// of its own). When it says otherwise, detail names the process (its pid and
// program) where one is the cause.
func (g *ProcGroups) Scan(ctx context.Context, uid uint32) (code, detail string) {
	db := g.DB
	if db == nil {
		db = DatabaseGroups
	}
	gid, list, err := db(uid)
	if err != nil || len(list) == 0 {
		return CodeGroupsDB, ""
	}
	want := map[uint32]bool{gid: true}
	for _, v := range list {
		want[v] = true
	}
	proc := g.proc()
	// The scan must see the host's processes: the checker is in the host's
	// PID namespace (§11.5), and runs with the file-system ids the hidepid
	// judgment below assumes (effective and file-system gid 0).
	if l, err := os.Readlink(proc + "/self/ns/pid"); err != nil || l != hostPIDNamespace {
		return CodeGroupsProc, ""
	}
	own, err := readBounded(proc+"/self/status", maxStatus)
	if err != nil {
		return CodeGroupsProc, ""
	}
	ost, err := ParseStatus(own)
	if err != nil || ost.NSpid != 1 || ost.Gids[1] != 0 || ost.Gids[3] != 0 {
		return CodeGroupsProc, ""
	}
	// The checker's own maps are the identity, or unmapped gids read as
	// 65534 (§11.4).
	for _, m := range []string{"uid_map", "gid_map"} {
		b, err := readBounded(proc+"/self/"+m, 4<<10)
		if err != nil || !IdentityMap(b) {
			return CodeGroupsProc, ""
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
		return CodeGroupsProc, ""
	}
	rootFd, err := unix.Open(proc, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return CodeGroupsProc, ""
	}
	defer unix.Close(rootFd)
	ents, err := dirNames(rootFd, ".")
	if err != nil {
		return CodeGroupsProc, ""
	}
	sc := &scanState{g: g, ctx: ctx, uid: uid, want: want, rootFd: rootFd}
	for _, name := range ents {
		if ctx.Err() != nil {
			return CodeBudget, ""
		}
		pid, ok := pidName(name)
		if !ok {
			continue
		}
		if code, detail := sc.process(name, pid); code != "" {
			return code, detail
		}
	}
	return "", ""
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

// process judges one /proc entry: every thread of it is judged as a process
// is (a thread can hold other ids than its leader). "" when nothing is
// wrong; a process or thread that is gone is skipped.
func (sc *scanState) process(name string, pid int) (string, string) {
	pfd, err := openAt(sc.rootFd, name)
	if err != nil {
		if gone(err) {
			return "", ""
		}
		return CodeGroupsProc, ""
	}
	defer unix.Close(pfd)
	tids, err := dirNames(pfd, "task")
	if err != nil {
		if gone(err) {
			return "", ""
		}
		return CodeGroupsProc, ""
	}
	for _, tn := range tids {
		tid, ok := pidName(tn)
		if !ok {
			return CodeGroupsProc, ""
		}
		if code := sc.thread(pfd, tn); code != "" {
			d := "pid " + strconv.Itoa(pid)
			if tid != pid {
				d += " thread " + strconv.Itoa(tid)
			}
			return code, d + programOf(pfd, tn)
		}
	}
	return "", ""
}

// programOf is " (name)" of a thread's program, made safe; "" if it can't be
// read.
func programOf(pfd int, tn string) string {
	tfd, err := openAt(pfd, "task/"+tn)
	if err != nil {
		return ""
	}
	defer unix.Close(tfd)
	b, err := readAt(tfd, "comm", 256)
	if err != nil {
		return ""
	}
	return " (" + SafeDetail(strings.TrimSpace(string(b))) + ")"
}

// thread judges one task of a process (the process's main thread is one).
func (sc *scanState) thread(pfd int, tn string) string {
	tfd, err := openAt(pfd, "task/"+tn)
	if err != nil {
		if gone(err) {
			return ""
		}
		return CodeGroupsProc
	}
	defer unix.Close(tfd)
	b, err := readAt(tfd, "status", maxStatus)
	if err != nil {
		if gone(err) {
			return ""
		}
		return CodeGroupsProc
	}
	st, err := ParseStatus(b)
	if err != nil {
		return CodeGroupsProc
	}
	if !st.IsMember(sc.uid) {
		return ""
	}
	first, err := firstUserNamespace(tfd)
	if err != nil {
		if gone(err) {
			return ""
		}
		return CodeGroupsProc
	}
	held := map[uint32]bool{}
	for _, v := range st.Gids {
		held[v] = true
	}
	for _, v := range st.Groups {
		held[v] = true
	}
	switch {
	case first && sameSet(held, sc.want):
		return ""
	case !first && subset(held, sc.want):
		// Outside the first user namespace fewer groups are accepted
		// (§11.4).
		return ""
	}
	// The groups of a process outside the first user namespace that are
	// beyond the database's, and so any gid inside the member's /etc/subgid
	// ranges, are not accepted here (chosen; not in the spec): the spec
	// accepts them only on the strength of the overlap scan of those ranges
	// (getent, the policy-check oneshot's admin.json half), which is not
	// built. Until it is, such a process is "groups_differ", the member's
	// rootless containers with subgid groups included.
	if first && st.Name == "(sd-pam)" && len(st.Groups) == 0 && subset(gidSet(st.Gids), sc.want) {
		ok, err := sc.userManagerChild(st)
		if err != nil {
			return CodeGroupsProc
		}
		if ok {
			return ""
		}
	}
	return CodeGroupsDiffer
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
	g       *ProcGroups
	ctx     context.Context
	uid     uint32
	want    map[uint32]bool
	rootFd  int
	main    int
	mainErr error
	read    bool
}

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
func (sc *scanState) userManagerChild(st Status) (bool, error) {
	main, err := sc.managerPID()
	if err != nil {
		return false, err
	}
	if st.PPid != main {
		return false, nil
	}
	pfd, err := openAt(sc.rootFd, strconv.Itoa(st.PPid))
	if err != nil {
		return false, nil
	}
	defer unix.Close(pfd)
	b, err := readAt(pfd, "status", maxStatus)
	if err != nil {
		return false, nil
	}
	pst, err := ParseStatus(b)
	if err != nil || !pst.AllUids(sc.uid) || pst.PPid != 1 {
		return false, nil
	}
	if first, err := firstUserNamespace(pfd); err != nil || !first {
		return false, nil
	}
	cg, err := readAt(pfd, "cgroup", 64<<10)
	if err != nil {
		return false, nil
	}
	u := strconv.FormatUint(uint64(sc.uid), 10)
	return cgroupLine(string(cg)) == "/user.slice/user-"+u+".slice/user@"+u+".service/init.scope", nil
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

// IdentityMap says a uid_map or gid_map is the identity over every id.
func IdentityMap(b []byte) bool {
	f := strings.Fields(string(b))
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

// IsMember says whether the scan covers a process or thread: its effective
// uid is the member's, or its real uid is the member's and its effective uid
// is not root's. polkit judges a bus caller by its effective uid (a
// unix-process subject by its /proc uid), so a process whose effective uid is
// the member's is covered whatever its real one; and a process whose
// effective uid is root's (sudo after it has authenticated, which also
// switches to root's groups) can't ask polkit as the member. A program setuid
// to another account is covered. AGENT-LINUX-RUNTIME §11.4 says all four uids
// are the member's; this is chosen, not in the spec.
func (s Status) IsMember(uid uint32) bool {
	return s.Uids[1] == uid || (s.Uids[0] == uid && s.Uids[1] != 0)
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
