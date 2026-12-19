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
	"fmt"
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
}

// NewProcGroups is the production scan.
func NewProcGroups() *ProcGroups { return &ProcGroups{} }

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

// Scan is the whole scan; "" says every process of the member's holds
// exactly the groups the database gives (or fewer, in a user namespace of
// its own).
func (g *ProcGroups) Scan(ctx context.Context, uid uint32) string {
	db := g.DB
	if db == nil {
		db = DatabaseGroups
	}
	gid, list, err := db(uid)
	if err != nil || len(list) == 0 {
		return CodeGroupsDB
	}
	want := map[uint32]bool{gid: true}
	for _, v := range list {
		want[v] = true
	}
	proc := g.proc()
	// The checker's own maps are the identity, or unmapped gids read as
	// 65534 (§11.4).
	for _, m := range []string{"uid_map", "gid_map"} {
		b, err := readBounded(proc+"/self/"+m, 4<<10)
		if err != nil || !IdentityMap(b) {
			return CodeGroupsProc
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
		return CodeGroupsProc
	}
	ents, err := os.ReadDir(proc)
	if err != nil {
		return CodeGroupsProc
	}
	for _, ent := range ents {
		if ctx.Err() != nil {
			return CodeBudget
		}
		pid, ok := pidName(ent.Name())
		if !ok {
			continue
		}
		if code := g.process(proc, pid, uid, want); code != "" {
			return code
		}
	}
	return ""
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

// process judges one /proc entry: "" when it is not the member's, is gone, or
// holds what it should.
func (g *ProcGroups) process(proc string, pid int, uid uint32, want map[uint32]bool) string {
	dir := fmt.Sprintf("%s/%d", proc, pid)
	b, err := readBounded(dir+"/status", maxStatus)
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
	if !st.AllUids(uid) {
		return ""
	}
	first, err := firstUserNamespace(dir)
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
	case first && sameSet(held, want):
		return ""
	case !first && subset(held, want):
		// Outside the first user namespace fewer groups are accepted
		// (§11.4). A gid beyond the database's is not, as the subgid
		// ranges' acceptance rests on a scan that is not built in the
		// checker (chosen; not in the spec).
		return ""
	}
	if first && st.Name == "(sd-pam)" && len(st.Groups) == 0 && g.userManagerChild(proc, st, uid) {
		return ""
	}
	return CodeGroupsDiffer
}

// userManagerChild says the parent of a process is the member's service
// manager (§11.4's one exemption, the user manager's "(sd-pam)" child): the
// parent is a process of the member's, in the first user namespace, a child
// of PID 1, in the init.scope of user@<uid>.service (chosen; not in the
// spec, which says the parent is the MainPID of that unit: the pid is found
// from the cgroup, not from the bus).
func (g *ProcGroups) userManagerChild(proc string, st Status, uid uint32) bool {
	if st.PPid <= 1 {
		return false
	}
	dir := fmt.Sprintf("%s/%d", proc, st.PPid)
	b, err := readBounded(dir+"/status", maxStatus)
	if err != nil {
		return false
	}
	pst, err := ParseStatus(b)
	if err != nil || !pst.AllUids(uid) || pst.PPid != 1 {
		return false
	}
	if first, err := firstUserNamespace(dir); err != nil || !first {
		return false
	}
	cg, err := readBounded(dir+"/cgroup", 64<<10)
	if err != nil {
		return false
	}
	u := strconv.FormatUint(uint64(uid), 10)
	return cgroupLine(string(cg)) == "/user.slice/user-"+u+".slice/user@"+u+".service/init.scope"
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
func firstUserNamespace(dir string) (bool, error) {
	first := true
	for _, m := range []string{"uid_map", "gid_map"} {
		b, err := readBounded(dir+"/"+m, 4<<10)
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
}

// AllUids says all four uids are uid: the processes the scan covers
// (§11.4).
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
		case "Name", "PPid", "Uid", "Gid", "Groups":
		default:
			continue
		}
		if seen[key] {
			return Status{}, errStatus
		}
		seen[key] = true
		f := strings.Fields(val)
		switch key {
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
	if len(seen) != 5 {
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
	var super string
	found := false
	for _, line := range strings.Split(string(mountinfo), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		lf := strings.Fields(left)
		rf := strings.Fields(right)
		if len(lf) < 5 || len(rf) < 3 || lf[4] != mount || rf[0] != "proc" {
			continue
		}
		super, found = rf[2], true // the last one is the one on top
	}
	if !found {
		return "no mount"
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
