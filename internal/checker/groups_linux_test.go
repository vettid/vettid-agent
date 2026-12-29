//go:build linux

package checker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const identity = "         0          0 4294967295\n"

// fakeProc is a /proc folder of files: the scan's own maps and mount, and
// the processes put in it.
type fakeProc struct {
	t    *testing.T
	root string
	// owner gives the owner of a name (fstatat on a real /proc); nil is the
	// member's.
	owner func(fd int, name string) (uint32, error)
	// fowner gives the owner of an open folder (fstat); nil is the member's.
	fowner func(fd int) (uint32, error)
}

func (f *fakeProc) fstatOwner(fd int) (uint32, error) {
	if f.fowner != nil {
		return f.fowner(fd)
	}
	return 1000, nil
}

func (f *fakeProc) statOwner(fd int, name string) (uint32, error) {
	if f.owner != nil {
		return f.owner(fd, name)
	}
	return 1000, nil
}

func newFakeProc(t *testing.T) *fakeProc {
	t.Helper()
	f := &fakeProc{t: t, root: t.TempDir()}
	f.write("self/uid_map", identity)
	f.write("self/gid_map", identity)
	f.write("self/mountinfo", "29 23 0:26 / /proc rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw\n")
	f.write("self/status", statusText("checker", 1, 0, 0))
	f.link("self/ns/pid", hostPIDNamespace)
	return f
}

func (f *fakeProc) write(rel, content string) {
	f.t.Helper()
	p := filepath.Join(f.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeProc) link(rel, target string) {
	f.t.Helper()
	p := filepath.Join(f.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	_ = os.Remove(p)
	if err := os.Symlink(target, p); err != nil {
		f.t.Fatal(err)
	}
}

func statusText(name string, ppid int, uid uint32, gid uint32, groups ...uint32) string {
	var g []string
	for _, v := range groups {
		g = append(g, fmt.Sprint(v))
	}
	return fmt.Sprintf("Name:\t%s\nUmask:\t0022\nState:\tS (sleeping)\nPid:\t1\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nGroups:\t%s\nNStgid:\t1\nNSpid:\t1\n",
		name, ppid, uid, uid, uid, uid, gid, gid, gid, gid, strings.Join(g, " "))
}

// proc puts a process of the member's in the folder.
func (f *fakeProc) proc(pid int, status string) {
	f.write(fmt.Sprintf("%d/status", pid), status)
	f.write(fmt.Sprintf("%d/uid_map", pid), identity)
	f.write(fmt.Sprintf("%d/gid_map", pid), identity)
	f.thread(pid, pid, status)
	f.write(fmt.Sprintf("%d/task/%d/comm", pid, pid), nameOf(status)+"\n")
}

// thread puts a task in a process's folder.
func (f *fakeProc) thread(pid, tid int, status string) {
	f.write(fmt.Sprintf("%d/task/%d/status", pid, tid), status)
	f.write(fmt.Sprintf("%d/task/%d/uid_map", pid, tid), identity)
	f.write(fmt.Sprintf("%d/task/%d/gid_map", pid, tid), identity)
	f.setStart(pid, tid, uint64(1000+tid))
}

// setStart gives a task its start time (field 22 of its stat file).
func (f *fakeProc) setStart(pid, tid int, start uint64) {
	f.write(fmt.Sprintf("%d/task/%d/stat", pid, tid), fmt.Sprintf("%d (x y) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 %d 0 0\n", tid, start))
}

func nameOf(status string) string {
	l, _, _ := strings.Cut(status, "\n")
	return strings.TrimSpace(strings.TrimPrefix(l, "Name:"))
}

func (f *fakeProc) scan(db func(uint32) (uint32, []uint32, error)) string {
	code, _ := f.scanDetail(db, nil)
	return code
}

func (f *fakeProc) scanDetail(db func(uint32) (uint32, []uint32, error), mgr func(context.Context, uint32) (int, error)) (string, string) {
	if db == nil {
		db = func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil }
	}
	return (&ProcGroups{GroupsRoot: passRoot(f.t), Proc: f.root, DB: db, ManagerPID: mgr, statOwner: f.statOwner, fstatOwner: f.fstatOwner}).Scan(context.Background(), 1000)
}

func TestScanDecisions(t *testing.T) {
	const m = 1000
	for name, c := range map[string]struct {
		set  func(f *fakeProc)
		want string
	}{
		"no process at all": {func(*fakeProc) {}, ""},
		"exactly the database's, the primary among them": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4, 27))
		}, ""},
		"the primary only in Gid:, not among the groups": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 27, 4))
		}, CodeGroupsDiffer},
		"Gid 4 with the groups 4 and 27: the primary gid 1000 is held by nothing": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 4, 4, 27))
		}, CodeGroupsDiffer},
		"Gid 1000 with the groups 4 and 27": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 4, 27))
		}, CodeGroupsDiffer},
		"the order and a repeat do not matter": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 27, 4, 27, 1000))
		}, ""},
		"one group fewer": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4))
		}, CodeGroupsDiffer},
		"no supplementary group at all": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000))
		}, CodeGroupsDiffer},
		"one group more": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4, 27, 27000))
		}, CodeGroupsDiffer},
		"a group more that the database does not name": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4, 27, 54321))
		}, CodeGroupsDiffer},
		"a gid value that is another of the database's": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 4, 1000, 4, 27))
		}, ""},
		"a gid of the process that is outside the database's": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 999, 1000, 4, 27))
		}, CodeGroupsDiffer},
		"another account's process with other groups": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, 1001, 1001))
		}, ""},
		"a process that is the member's only by its saved and file-system uid, with root's groups wrong": {func(f *fakeProc) {
			f.proc(10, strings.Replace(statusText("a", 1, m, 1000), "Uid:\t1000\t1000\t1000\t1000", "Uid:\t0\t0\t1000\t1000", 1))
		}, CodeGroupsDiffer},
		"entries that are not pids": {func(f *fakeProc) {
			f.write("sys/status", "garbage")
			f.write("0/status", "garbage")
			f.write("1x/status", "garbage")
			f.write("-5/status", "garbage")
		}, ""},
		"a status that can't be read": {func(f *fakeProc) {
			f.setStart(10, 10, 1010)
			if err := os.MkdirAll(filepath.Join(f.root, "10", "task", "10", "status"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, CodeGroupsProc},
		"a status that is garbage": {func(f *fakeProc) { f.setStart(10, 10, 1010); f.write("10/task/10/status", "hello\n") }, CodeGroupsProc},
		"a status with no Groups line": {func(f *fakeProc) {
			f.proc(10, strings.Replace(statusText("a", 1, m, 1000, 4), "Groups:\t4\n", "", 1))
		}, CodeGroupsProc},
		"a gid beyond the database's, in a user namespace of its own": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4, 27, 100000))
			f.write("10/task/10/gid_map", "         0     100000      65536\n")
		}, CodeGroupsDiffer},
		"fewer groups in a user namespace of its own": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000))
			f.write("10/task/10/uid_map", "         0       1000          1\n         1     100000      65536\n")
		}, ""},
		"fewer groups when only the gid map is not the identity": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000))
			f.write("10/task/10/gid_map", "         0       1000          1\n")
		}, ""},
		"maps that can't be read are the first namespace, compared exactly": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4))
			os.Remove(filepath.Join(f.root, "10", "task", "10", "uid_map"))
			os.Remove(filepath.Join(f.root, "10", "task", "10", "gid_map"))
			os.MkdirAll(filepath.Join(f.root, "10", "task", "10", "uid_map"), 0o755)
			os.MkdirAll(filepath.Join(f.root, "10", "task", "10", "gid_map"), 0o755)
		}, CodeGroupsDiffer},
		"a map that is the identity but not over every id is not the first namespace": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000))
			f.write("10/task/10/uid_map", "         0          0       4294\n")
		}, ""},
		"the checker's own map is not the identity": {func(f *fakeProc) {
			f.write("self/gid_map", "         0     100000      65536\n")
		}, CodeGroupsProc},
		"the checker's own map can't be read": {func(f *fakeProc) { os.Remove(filepath.Join(f.root, "self", "uid_map")) }, CodeGroupsProc},
		"hidepid hides processes": {func(f *fakeProc) {
			f.write("self/mountinfo", "29 23 0:26 / /proc rw - proc proc rw,hidepid=2,gid=1001\n")
		}, CodeGroupsProc},
		"no mount of /proc to read": {func(f *fakeProc) { f.write("self/mountinfo", "") }, CodeGroupsProc},
		"no mountinfo":              {func(f *fakeProc) { os.Remove(filepath.Join(f.root, "self", "mountinfo")) }, CodeGroupsProc},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeProc(t)
			c.set(f)
			if got := f.scan(nil); got != c.want {
				t.Errorf("%q, want %q", got, c.want)
			}
		})
	}
}

func TestScanTheGroupDatabase(t *testing.T) {
	f := newFakeProc(t)
	f.proc(10, statusText("a", 1, 1000, 1000, 1000, 4, 27))
	for name, c := range map[string]struct {
		db   func(uint32) (uint32, []uint32, error)
		want string
	}{
		"a member the database does not know": {func(uint32) (uint32, []uint32, error) { return 0, nil, errors.New("no such user") }, CodeGroupsDB},
		"a database that fails, with a list": {func(uint32) (uint32, []uint32, error) {
			return 1000, []uint32{1000, 4, 27}, errors.New("failed half way")
		}, CodeGroupsDB},
		"a database that gives no group":    {func(uint32) (uint32, []uint32, error) { return 1000, nil, nil }, CodeGroupsDB},
		"a database whose list is the held": {func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 27, 4}, nil }, ""},
		"a database with one group more":    {func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27, 5}, nil }, CodeGroupsDiffer},
		"the primary alone from a database that lists no more": {func(uint32) (uint32, []uint32, error) {
			return 1000, []uint32{1000, 4, 27}, nil
		}, ""},
	} {
		if got := f.scan(c.db); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// The database is asked about the member of the scan first, then about
	// root.
	var asked []uint32
	_, _ = (&ProcGroups{GroupsRoot: passRoot(f.t), Proc: f.root, DB: func(u uint32) (uint32, []uint32, error) { asked = append(asked, u); return 1000, []uint32{1000}, nil }}).Scan(context.Background(), 4242)
	if !slices.Equal(asked, []uint32{4242, 0}) {
		t.Errorf("asked for %v", asked)
	}
}

func TestScanEndsWithItsContext(t *testing.T) {
	f := newFakeProc(t)
	f.proc(10, statusText("a", 1, 1000, 1000, 1000, 4, 27))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, _ := (&ProcGroups{GroupsRoot: passRoot(f.t), Proc: f.root, DB: func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil }}).Scan(ctx, 1000); got != CodeBudget {
		t.Errorf("%q", got)
	}
}

// The user manager's "(sd-pam)" child is the one exemption (§11.4).
func TestScanSdPamExemption(t *testing.T) {
	const m = 1000
	const cg = "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n"
	build := func(f *fakeProc) {
		f.proc(20, statusText("systemd", 1, m, 1000, 1000, 4, 27))
		f.write("20/cgroup", cg)
		f.proc(21, statusText("(sd-pam)", 20, m, 1000))
		f.write("21/task/21/cgroup", cg)
	}
	for name, c := range map[string]struct {
		mod  func(f *fakeProc)
		want string
	}{
		"as measured":      {func(*fakeProc) {}, ""},
		"another name":     {func(f *fakeProc) { f.proc(21, statusText("sd-pam", 20, m, 1000)) }, CodeGroupsDiffer},
		"it holds a group": {func(f *fakeProc) { f.proc(21, statusText("(sd-pam)", 20, m, 1000, 4)) }, CodeGroupsDiffer},
		"its own cgroup is another": {func(f *fakeProc) {
			f.write("21/task/21/cgroup", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n")
		}, CodeGroupsDiffer},
		"its own cgroup can't be read": {func(f *fakeProc) { os.Remove(filepath.Join(f.root, "21", "task", "21", "cgroup")) }, CodeGroupsDiffer},
		"its gids are beyond the database's": {func(f *fakeProc) {
			f.proc(21, strings.Replace(statusText("(sd-pam)", 20, m, 1000), "Gid:\t1000\t1000\t1000\t1000", "Gid:\t1000\t1000\t1000\t99", 1))
		}, CodeGroupsDiffer},
		"its parent is in another cgroup": {func(f *fakeProc) { f.write("20/cgroup", "0::/user.slice/user-1000.slice/session-3.scope\n") }, CodeGroupsDiffer},
		"its parent has no cgroup":        {func(f *fakeProc) { os.Remove(filepath.Join(f.root, "20", "cgroup")) }, CodeGroupsDiffer},
		"its parent is another account's": {func(f *fakeProc) { f.proc(20, statusText("systemd", 1, 1001, 1001)); f.write("20/cgroup", cg) }, CodeGroupsDiffer},
		"its parent is not a child of PID 1": {func(f *fakeProc) {
			f.proc(20, statusText("systemd", 5, m, 1000, 1000, 4, 27))
			f.write("20/cgroup", cg)
		}, CodeGroupsDiffer},
		"its parent is gone":                           {func(f *fakeProc) { os.RemoveAll(filepath.Join(f.root, "20")) }, CodeGroupsDiffer},
		"its parent is PID 1":                          {func(f *fakeProc) { f.proc(21, statusText("(sd-pam)", 1, m, 1000)) }, CodeGroupsDiffer},
		"its parent is in a user namespace of its own": {func(f *fakeProc) { f.write("20/uid_map", "0 1000 1\n") }, CodeGroupsDiffer},
		"an older child of the manager": {func(f *fakeProc) {
			f.proc(23, statusText("x", 20, m, 1000, 1000, 4, 27))
			f.setStart(23, 23, 5)
		}, CodeGroupsDiffer},
		"a younger child of the manager": {func(f *fakeProc) {
			f.proc(23, statusText("x", 20, m, 1000, 1000, 4, 27))
			f.setStart(23, 23, 99999)
		}, ""},
		"another child of the manager in the same tick": {func(f *fakeProc) {
			f.proc(23, statusText("x", 20, m, 1000, 1000, 4, 27))
			f.setStart(23, 23, 1021)
		}, CodeGroupsDiffer},
		"a second one, younger, that moved into the scope": {func(f *fakeProc) {
			f.proc(23, statusText("(sd-pam)", 20, m, 1000))
			f.write("23/task/23/cgroup", cg)
			f.setStart(23, 23, 99999)
		}, CodeGroupsDiffer},
		"another unit's cgroup": {func(f *fakeProc) {
			f.write("20/cgroup", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n")
		}, CodeGroupsDiffer},
	} {
		f := newFakeProc(t)
		build(f)
		c.mod(f)
		// In either order of the listing: the answer does not depend on which
		// of two processes is read first.
		for _, rev := range []bool{false, true} {
			g := &ProcGroups{GroupsRoot: passRoot(f.t), Proc: f.root, ManagerPID: func(context.Context, uint32) (int, error) { return 20, nil },
				DB: func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil },
				listDir: func(fd int, name string) ([]string, error) {
					names, err := dirNames(fd, name)
					slices.Sort(names)
					if rev {
						slices.Reverse(names)
					}
					return names, err
				}}
			if got, _ := g.Scan(context.Background(), 1000); got != c.want {
				t.Errorf("%s (reversed: %v): %q, want %q", name, rev, got, c.want)
			}
		}
	}
	// The parent is the user manager's MainPID read over the bus, never
	// found by its place alone.
	for name, c := range map[string]struct {
		mgr  func(context.Context, uint32) (int, error)
		want string
	}{
		"another pid is the manager's":    {func(context.Context, uint32) (int, error) { return 99, nil }, CodeGroupsDiffer},
		"the manager's pid can't be read": {func(context.Context, uint32) (int, error) { return 0, errors.New("no such unit") }, CodeGroupsProc},
		"the manager's pid is 1":          {func(context.Context, uint32) (int, error) { return 1, nil }, CodeGroupsProc},
		"no way to read it":               {nil, CodeGroupsProc},
	} {
		f := newFakeProc(t)
		build(f)
		if got, _ := f.scanDetail(nil, c.mgr); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// It is asked once per scan, and only when an exemption needs it.
	f := newFakeProc(t)
	build(f)
	f.proc(22, statusText("(sd-pam)", 20, m, 1000))
	f.write("22/task/22/cgroup", cg)
	f.setStart(22, 22, 1021) // the same tick as the first
	asked := 0
	// (Two of them in the same tick: neither is the oldest.)
	if got, _ := f.scanDetail(nil, func(context.Context, uint32) (int, error) { asked++; return 20, nil }); got != CodeGroupsDiffer || asked != 1 {
		t.Errorf("%q, asked %d times", got, asked)
	}
	f = newFakeProc(t)
	f.proc(10, statusText("a", 1, m, 1000, 1000, 4, 27))
	if got, _ := f.scanDetail(nil, func(context.Context, uint32) (int, error) { asked++; return 0, errors.New("x") }); got != "" || asked != 1 {
		t.Errorf("not asked when no exemption is wanted: %q, %d", got, asked)
	}
}

func TestParseStatus(t *testing.T) {
	good := statusText("x y", 7, 1000, 1000, 5, 6)
	st, err := ParseStatus([]byte(good))
	if err != nil || st.Name != "x y" || st.PPid != 7 || !st.AllUids(1000) || st.AllUids(1001) ||
		len(st.Groups) != 2 || st.Groups[0] != 5 || st.Gids != [4]uint32{1000, 1000, 1000, 1000} {
		t.Errorf("%+v %v", st, err)
	}
	if st, err := ParseStatus([]byte(statusText("x", 7, 1000, 1000))); err != nil || len(st.Groups) != 0 {
		t.Errorf("an empty Groups line: %+v %v", st, err)
	}
	for name, bad := range map[string]string{
		"empty":            "",
		"duplicate Groups": good + "Groups:\t1\n",
		"duplicate Uid":    good + "Uid:\t1\t1\t1\t1\n",
		"three uids":       strings.Replace(good, "Uid:\t1000\t1000\t1000\t1000", "Uid:\t1000\t1000\t1000", 1),
		"five gids":        strings.Replace(good, "Gid:\t1000\t1000\t1000\t1000", "Gid:\t1\t1\t1\t1\t1", 1),
		"a letter":         strings.Replace(good, "Groups:\t5 6", "Groups:\t5 x", 1),
		"a sign":           strings.Replace(good, "Groups:\t5 6", "Groups:\t5 -6", 1),
		"too big":          strings.Replace(good, "Groups:\t5 6", "Groups:\t5 4294967296", 1),
		"no PPid":          strings.Replace(good, "PPid:\t7\n", "", 1),
		"two PPids":        strings.Replace(good, "PPid:\t7", "PPid:\t7 8", 1),
		"no Name":          strings.Replace(good, "Name:\tx y\n", "", 1),
	} {
		if _, err := ParseStatus([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestIdentityMap(t *testing.T) {
	for in, want := range map[string]bool{
		"0 0 4294967295\n\n":            false,
		identity:                        true,
		"0 0 4294967295\t":              true,
		"00 0 4294967295":               false,
		"0 0 +4294967295":               false,
		"0 0 4294967295 4294967295":     false,
		"0\n0\n4294967295\n":            false,
		"0 0 4294967295":                true,
		"0 0 4294967295\n0 0 1\n":       false,
		"0 100000 65536\n":              false,
		"0 0 65536\n":                   false,
		"1 1 4294967294\n":              false,
		"0 0\n":                         false,
		"":                              false,
		"0 0 4294967295 0 0 4294967295": false,
	} {
		if IdentityMap([]byte(in)) != want {
			t.Errorf("%q", in)
		}
	}
}

func TestHidesProcesses(t *testing.T) {
	line := func(super string) string { return "29 23 0:26 / /proc rw,nosuid - proc proc " + super + "\n" }
	for name, c := range map[string]struct {
		in   string
		hide bool
	}{
		"no option":                          {line("rw"), false},
		"hidepid=0":                          {line("rw,hidepid=0"), false},
		"hidepid=off":                        {line("rw,hidepid=off"), false},
		"hidepid=1, no gid":                  {line("rw,hidepid=1"), false},
		"hidepid=2, gid 0":                   {line("rw,hidepid=2,gid=0"), false},
		"hidepid=invisible, no gid":          {line("rw,hidepid=invisible"), false},
		"hidepid=noaccess, gid 0":            {line("rw,gid=0,hidepid=noaccess"), false},
		"hidepid=2, another gid":             {line("rw,hidepid=2,gid=1001"), true},
		"hidepid=1, a gid that is no number": {line("rw,hidepid=1,gid=x"), true},
		"hidepid=4":                          {line("rw,hidepid=4"), true},
		"hidepid=4, gid 0":                   {line("rw,hidepid=4,gid=0"), true},
		"hidepid=ptraceable":                 {line("rw,hidepid=ptraceable,gid=0"), true},
		"hidepid=3":                          {line("rw,hidepid=3"), true},
		"an unknown name":                    {line("rw,hidepid=secret"), true},
		"no mount of /proc":                  {"36 35 98:0 / /mnt rw - ext4 /dev/x rw\n", true},
		"a /proc that is not proc":           {"29 23 0:26 / /proc rw - tmpfs tmpfs rw,hidepid=0\n", true},
		"the last mount is on top":           {line("rw,hidepid=2,gid=1001") + line("rw"), false},
		"the last mount hides":               {line("rw") + line("rw,hidepid=4"), true},
		"a mount with fewer fields":          {"29 23 - proc proc rw\n", true},
	} {
		got := HidesProcesses([]byte(c.in), "/proc")
		if (got != "") != c.hide {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestPidName(t *testing.T) {
	for in, want := range map[string]bool{"1": true, "4194304": true, "": false, "0": false, "01": true, "x": false, "1a": false, "-1": false, "12345678901": false} {
		if _, ok := pidName(in); ok != want {
			t.Errorf("%q: %v", in, ok)
		}
	}
}

func TestScanHostEnvironment(t *testing.T) {
	for name, set := range map[string]func(f *fakeProc){
		"not the host's PID namespace": func(f *fakeProc) { f.link("self/ns/pid", "pid:[4026532999]") },
		"no PID namespace link":        func(f *fakeProc) { os.Remove(filepath.Join(f.root, "self", "ns", "pid")) },
		"a nested PID namespace (NSpid lists two)": func(f *fakeProc) {
			f.write("self/status", strings.Replace(statusText("c", 1, 0, 0), "NSpid:\t1", "NSpid:\t1\t1", 1))
		},
		"no NSpid line": func(f *fakeProc) {
			f.write("self/status", strings.Replace(statusText("c", 1, 0, 0), "NSpid:\t1\n", "", 1))
		},
		"own status unreadable": func(f *fakeProc) { os.Remove(filepath.Join(f.root, "self", "status")) },
		"effective gid is not 0": func(f *fakeProc) {
			f.write("self/status", strings.Replace(statusText("c", 1, 0, 0), "Gid:\t0\t0\t0\t0", "Gid:\t0\t5\t0\t0", 1))
		},
		"file-system gid is not 0": func(f *fakeProc) {
			f.write("self/status", strings.Replace(statusText("c", 1, 0, 0), "Gid:\t0\t0\t0\t0", "Gid:\t0\t0\t0\t7", 1))
		},
		"/proc is a tmpfs on top": func(f *fakeProc) {
			f.write("self/mountinfo", "29 23 0:26 / /proc rw - proc proc rw\n40 29 0:30 / /proc rw - tmpfs tmpfs rw\n")
		},
		"/proc is a bind of something else on top": func(f *fakeProc) {
			f.write("self/mountinfo", "29 23 0:26 / /proc rw - proc proc rw\n40 29 8:1 /x /proc rw - ext4 /dev/sda1 rw\n")
		},
	} {
		f := newFakeProc(t)
		f.proc(10, statusText("a", 1, 1000, 1000, 1000, 4, 27))
		set(f)
		if got := f.scan(nil); got != CodeGroupsProc {
			t.Errorf("%s: %q", name, got)
		}
	}
	// A saved gid that is not 0 does not matter, and a proc over proc is fine.
	f := newFakeProc(t)
	f.write("self/status", strings.Replace(statusText("c", 1, 0, 0), "Gid:\t0\t0\t0\t0", "Gid:\t5\t0\t9\t0", 1))
	f.write("self/mountinfo", "29 23 0:26 / /proc rw - proc proc rw\n40 29 0:30 / /proc rw - proc proc rw\n")
	if got := f.scan(nil); got != "" {
		t.Errorf("%q", got)
	}
}

// Every thread is judged as a process is (a thread can hold other ids than
// its leader).
func TestScanThreads(t *testing.T) {
	const m = 1000
	for name, c := range map[string]struct {
		set    func(f *fakeProc)
		want   string
		detail string
	}{
		"threads that hold what they should": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4, 27))
			f.thread(10, 11, statusText("a", 1, m, 1000, 1000, 4, 27))
		}, "", ""},
		"a thread with fewer groups": {func(f *fakeProc) {
			f.proc(10, statusText("srv", 1, m, 1000, 1000, 4, 27))
			f.thread(10, 11, statusText("srv", 1, m, 1000, 1000))
			f.write("10/task/11/comm", "worker\n")
		}, CodeGroupsDiffer, "pid 10 thread 11 (worker) gid 4"},
		"a thread of a root process that is the member's": {func(f *fakeProc) {
			f.proc(10, statusText("srv", 1, 0, 0))
			f.thread(10, 11, statusText("srv", 1, m, 1000))
			f.write("10/task/11/comm", "probe\n")
		}, CodeGroupsDiffer, "pid 10 thread 11 (probe) gid 4"},
		"a thread whose status can't be read": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4, 27))
			f.setStart(10, 11, 1011)
			os.MkdirAll(filepath.Join(f.root, "10", "task", "11", "status"), 0o755)
		}, CodeGroupsProc, "pid 10 thread 11"},
		"a task folder that is not a number": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4, 27))
			os.MkdirAll(filepath.Join(f.root, "10", "task", "x"), 0o755)
		}, CodeGroupsProc, "pid 10"},
		"the program's name is made safe": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000))
			f.write("10/task/10/comm", "a b\x01$(x)\n")
		}, CodeGroupsDiffer, "pid 10 (a b???x?) gid 4"},
	} {
		f := newFakeProc(t)
		c.set(f)
		got, detail := f.scanDetail(nil, nil)
		if got != c.want || detail != c.detail {
			t.Errorf("%s: %q %q, want %q %q", name, got, detail, c.want, c.detail)
		}
	}
}

// A process is scanned when any of its four uids is the member's. Here the
// groups (none, gid 7) are the database's for no one, so a process in scope
// is "groups_differ", root's included.
func TestScanUidScope(t *testing.T) {
	with := func(uids string) string {
		return strings.Replace(statusText("a", 1, 7, 7), "Uid:\t7\t7\t7\t7", "Uid:\t"+uids, 1)
	}
	for name, c := range map[string]struct {
		uids string
		want string
	}{
		"all four":         {"1000\t1000\t1000\t1000", CodeGroupsDiffer},
		"real only":        {"1000\t5\t6\t7", CodeGroupsDiffer},
		"effective only":   {"5\t1000\t6\t7", CodeGroupsDiffer},
		"saved only":       {"5\t6\t1000\t7", CodeGroupsDiffer},
		"file-system only": {"5\t6\t7\t1000", CodeGroupsDiffer},
		"real only, effective root (setuid-root program, sudo)": {"1000\t0\t0\t0", CodeGroupsDiffer},
		"effective only, the rest root":                         {"0\t1000\t0\t0", CodeGroupsDiffer},
		"saved and file-system":                                 {"0\t0\t1000\t1000", CodeGroupsDiffer},
		"no uid the member's":                                   {"1001\t1002\t1003\t1004", ""},
		"root's only":                                           {"0\t0\t0\t0", ""},
	} {
		f := newFakeProc(t)
		f.proc(10, with(c.uids))
		if got := f.scan(nil); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// IsMember on its own: each uid position alone is the member's.
	if !(Status{Uids: [4]uint32{1000, 1, 2, 3}}).IsMember(1000) || !(Status{Uids: [4]uint32{1, 1000, 2, 3}}).IsMember(1000) ||
		!(Status{Uids: [4]uint32{1, 2, 1000, 3}}).IsMember(1000) || !(Status{Uids: [4]uint32{1, 2, 3, 1000}}).IsMember(1000) ||
		(Status{Uids: [4]uint32{1, 2, 3, 4}}).IsMember(1000) {
		t.Error("IsMember is not any of the four uids")
	}
}

// A thread with a uid of root's among its four passes only holding exactly
// the member's database set or root's; a subset (an empty set included), a
// group more, or the exemptions of other threads do not pass it.
func TestScanRootUidThreads(t *testing.T) {
	db := func(uid uint32) (uint32, []uint32, error) {
		if uid == 0 {
			return 0, []uint32{0, 5}, nil
		}
		return 1000, []uint32{1000, 4, 27}, nil
	}
	root := func(uids, gid string, groups string) string {
		s := strings.Replace(statusText("a", 1, 7, 7), "Uid:\t7\t7\t7\t7", "Uid:\t"+uids, 1)
		s = strings.Replace(s, "Gid:\t7\t7\t7\t7", "Gid:\t"+gid, 1)
		return strings.Replace(s, "Groups:\t\n", "Groups:\t"+groups+"\n", 1)
	}
	for name, c := range map[string]struct {
		status string
		db     func(uint32) (uint32, []uint32, error)
		want   string
	}{
		"exactly the member's set":                                               {root("1000\t0\t0\t0", "1000\t1000\t1000\t1000", "1000 4 27"), db, ""},
		"exactly root's set":                                                     {root("1000\t0\t0\t0", "0\t0\t0\t0", "0 5"), db, ""},
		"root's set, order and a repeat do not matter":                           {root("0\t0\t1000\t0", "0\t0\t0\t0", "5 0 5"), db, ""},
		"a subset of the member's set":                                           {root("1000\t0\t0\t0", "1000\t1000\t1000\t1000", "1000 4"), db, CodeGroupsDiffer},
		"no supplementary group at all (empty set)":                              {root("1000\t0\t0\t0", "1000\t1000\t1000\t1000", ""), db, CodeGroupsDiffer},
		"a subset of root's set":                                                 {root("1000\t0\t0\t0", "0\t0\t0\t0", "0"), db, CodeGroupsDiffer},
		"a group more than the member's set":                                     {root("1000\t0\t0\t0", "1000\t1000\t1000\t1000", "1000 4 27 99"), db, CodeGroupsDiffer},
		"a group more than root's set":                                           {root("1000\t0\t0\t0", "0\t0\t0\t0", "0 5 4"), db, CodeGroupsDiffer},
		"a mix of the two sets":                                                  {root("1000\t0\t0\t0", "0\t0\t0\t0", "0 5 4 27 1000"), db, CodeGroupsDiffer},
		"root's groups with the member's gid (su - to root, its waiting parent)": {root("1000\t0\t0\t0", "1000\t1000\t1000\t1000", "0 5"), db, ""},
		"the member's groups with gid 0":                                         {root("1000\t0\t0\t0", "0\t0\t0\t0", "1000 4 27"), db, CodeGroupsDiffer},
		"the member's groups, one Gid field root's":                              {root("1000\t0\t0\t0", "1000\t1000\t5\t1000", "1000 4 27"), db, CodeGroupsDiffer},
		"the member's groups, Gid fields all in the member's set":                {root("1000\t0\t0\t0", "1000\t4\t27\t1000", "1000 4 27"), db, ""},
		"Gid fields in the union, one from each set":                             {root("1000\t0\t0\t0", "1000\t0\t5\t4", "0 5"), db, ""},
		"root's set cannot be read: the scan is an error, as for the member's": {root("1000\t0\t0\t0", "1000\t1000\t1000\t1000", "1000 4 27"), func(u uint32) (uint32, []uint32, error) {
			if u == 0 {
				return 0, nil, errors.New("no root")
			}
			return db(u)
		}, CodeGroupsDB},
		"root's set is empty": {root("1000\t0\t0\t0", "1000\t1000\t1000\t1000", "1000 4 27"), func(u uint32) (uint32, []uint32, error) {
			if u == 0 {
				return 0, nil, nil
			}
			return db(u)
		}, CodeGroupsDB},
		"one Gid field outside both sets, the Groups exact": {root("1000\t0\t0\t0", "1000\t1000\t999\t1000", "1000 4 27"), db, CodeGroupsDiffer},
		"one Gid field outside both sets, root's Groups":    {root("1000\t0\t0\t0", "0\t0\t0\t999", "0 5"), db, CodeGroupsDiffer},
		"a root thread named (sd-pam) with no groups":       {strings.Replace(root("1000\t0\t0\t0", "1000\t1000\t1000\t1000", ""), "Name:\ta", "Name:\t(sd-pam)", 1), db, CodeGroupsDiffer},
		// "su - other" run by the member: the parent keeps the member's real
		// uid and root's others, and holds the target's groups, so it is
		// refused for as long as the session lasts (a known refusal).
		"su for another account: the target's groups":             {root("1000\t0\t0\t0", "1000\t1000\t1000\t1000", "2000 2001"), db, CodeGroupsDiffer},
		"a non-root thread of the member's keeps the subset rule": {root("1000\t1000\t1000\t1000", "1000\t1000\t1000\t1000", "1000"), db, CodeGroupsDiffer},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeProc(t)
			f.proc(10, c.status)
			if got := f.scan(c.db); got != c.want {
				t.Errorf("%q, want %q", got, c.want)
			}
		})
	}
	// Outside the first user namespace a non-root thread may hold a subset; a
	// root thread may not.
	for name, c := range map[string]struct {
		uids string
		want string
	}{
		"non-root": {"1000\t1000\t1000\t1000", ""}, "root": {"1000\t0\t0\t0", CodeGroupsDiffer},
		// Root's uid in one position only, the others the member's: the
		// subset a non-root thread may hold there is refused, so each
		// position is looked at.
		"root's uid in the real position only":      {"0\t1000\t1000\t1000", CodeGroupsDiffer},
		"root's uid in the effective position only": {"1000\t0\t1000\t1000", CodeGroupsDiffer},
		"root's uid in the saved position only":     {"1000\t1000\t0\t1000", CodeGroupsDiffer},
		"root's uid in the fs position only":        {"1000\t1000\t1000\t0", CodeGroupsDiffer},
	} {
		f := newFakeProc(t)
		f.proc(10, root(c.uids, "1000\t1000\t1000\t1000", "1000"))
		f.write("10/task/10/uid_map", "         0       1000          1\n")
		if got := f.scan(db); got != c.want {
			t.Errorf("subset in a user namespace of its own, %s: %q, want %q", name, got, c.want)
		}
	}
}

// A root-uid thread that is refused names the gid at fault by the rule that
// refused it: a Gid field or a group outside both sets, never a gid of root's
// set that the rule allows; and no gid when every gid is in one of the sets.
func TestScanRootUidThreadDetail(t *testing.T) {
	db := func(uid uint32) (uint32, []uint32, error) {
		if uid == 0 {
			return 0, []uint32{0, 5}, nil
		}
		return 1000, []uint32{1000, 4, 27}, nil
	}
	root := func(gid, groups string) string {
		s := strings.Replace(statusText("a", 1, 7, 7), "Uid:\t7\t7\t7\t7", "Uid:\t1000\t0\t0\t0", 1)
		s = strings.Replace(s, "Gid:\t7\t7\t7\t7", "Gid:\t"+gid, 1)
		return strings.Replace(s, "Groups:\t\n", "Groups:\t"+groups+"\n", 1)
	}
	for name, c := range map[string]struct {
		status, want string
	}{
		"a foreign gid in the real Gid field only":      {root("999\t1000\t1000\t1000", "1000 4 27"), "pid 10 (a) gid 999"},
		"a foreign gid in the effective Gid field only": {root("1000\t999\t1000\t1000", "1000 4 27"), "pid 10 (a) gid 999"},
		"root's gid in the Gid fields, a foreign group": {root("0\t0\t0\t0", "0 5 99"), "pid 10 (a) gid 99"},
		"the member's groups with gid 0 names gid 0":    {root("0\t0\t0\t0", "1000 4 27"), "pid 10 (a) gid 0"},
		"a mix of the two sets names no gid":            {root("0\t0\t0\t0", "0 5 4"), "pid 10 (a)"},
		"a set short of a group names no gid":           {root("0\t0\t0\t0", "0"), "pid 10 (a)"},
	} {
		f := newFakeProc(t)
		f.proc(10, c.status)
		code, detail := f.scanDetail(db, nil)
		if code != CodeGroupsDiffer || detail != c.want {
			t.Errorf("%s: %q (%s), want %q (%s)", name, code, detail, CodeGroupsDiffer, c.want)
		}
	}
}

func TestSafeDetail(t *testing.T) {
	for in, want := range map[string]string{
		"pid 7 (sleep)":          "pid 7 (sleep)",
		"a\nb":                   "a?b",
		"\x00\xff\"'`$;<>":       "?????????",
		"ünï":                    "??n??",
		strings.Repeat("a", 500): strings.Repeat("a", MaxDetail),
	} {
		if got := SafeDetail(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// scanWith runs the scan over the fake /proc with a listing hook.
func (f *fakeProc) scanWith(ctx context.Context, list func(fd int, name string) ([]string, error)) (string, string) {
	g := &ProcGroups{GroupsRoot: passRoot(f.t), Proc: f.root, listDir: list, statOwner: f.statOwner, fstatOwner: f.fstatOwner, DB: func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil }}
	return g.Scan(ctx, 1000)
}

// A process that is born after the listing is read by a later listing; a
// listing that never settles ends with the budget; the same for threads.
func TestScanListsAgainUntilNothingIsNew(t *testing.T) {
	const m = 1000
	good := statusText("a", 1, m, 1000, 1000, 4, 27)
	bad := statusText("hop", 1, m, 1000, 1000, 4, 27, 99)

	// A pid added right after the first listing of /proc is found.
	f := newFakeProc(t)
	f.proc(10, good)
	lists := 0
	code, detail := f.scanWith(context.Background(), func(fd int, name string) ([]string, error) {
		names, err := dirNames(fd, name)
		if name == "." {
			if lists++; lists == 1 {
				f.proc(11, bad) // born after this listing
			}
		}
		return names, err
	})
	if code != CodeGroupsDiffer || !strings.HasPrefix(detail, "pid 11 (hop)") || lists < 2 {
		t.Errorf("%q %q after %d listings of /proc", code, detail, lists)
	}

	// A thread added right after the first listing of a task folder is found.
	f = newFakeProc(t)
	f.proc(10, good)
	tl := 0
	code, detail = f.scanWith(context.Background(), func(fd int, name string) ([]string, error) {
		names, err := dirNames(fd, name)
		if name == "task" {
			if tl++; tl == 1 {
				f.thread(10, 12, bad)
			}
		}
		return names, err
	})
	if code != CodeGroupsDiffer || !strings.HasPrefix(detail, "pid 10 thread 12") {
		t.Errorf("%q %q", code, detail)
	}

	// A walk whose second listing is quiet is followed by the pass over
	// everything read and a last quiet listing: /proc is listed four times,
	// each process's task folder twice.
	f = newFakeProc(t)
	f.proc(10, good)
	f.thread(10, 11, good)
	var calls []string
	if code, _ := f.scanWith(context.Background(), func(fd int, name string) ([]string, error) {
		calls = append(calls, name)
		return dirNames(fd, name)
	}); code != "" {
		t.Errorf("%q", code)
	}
	if n := strings.Count(strings.Join(calls, ","), "."); n != 4 {
		t.Errorf("/proc listed %d times: %v", n, calls)
	}

	// A /proc that always has a new pid never settles: not checked, the
	// budget's code.
	f = newFakeProc(t)
	f.proc(10, good)
	next := 100
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	code, _ = f.scanWith(ctx, func(fd int, name string) ([]string, error) {
		names, err := dirNames(fd, name)
		if name == "." {
			next++
			f.proc(next, good)
		}
		return names, err
	})
	if code != CodeBudget {
		t.Errorf("a listing that never settles: %q", code)
	}
	// A thread that appears in every listing of a task folder of a process
	// read before is read when the folder is listed again, and judged.
	f = newFakeProc(t)
	f.proc(10, good)
	next = 100
	code, detail = f.scanWith(context.Background(), func(fd int, name string) ([]string, error) {
		names, err := dirNames(fd, name)
		if name == "task" {
			next++
			f.thread(10, next, bad)
		}
		return names, err
	})
	if code != CodeGroupsDiffer || !strings.Contains(detail, "thread") {
		t.Errorf("a thread that is new in every listing: %q %q", code, detail)
	}
}

// The deadline is looked at between the threads of one process, too: a
// thread that is not read in time is not checked, whatever it would give.
func TestScanChecksTheDeadlineBetweenThreads(t *testing.T) {
	f := newFakeProc(t)
	good := statusText("a", 1, 1000, 1000, 1000, 4, 27)
	f.proc(10, good)
	ctx, cancel := context.WithCancel(context.Background())
	f.thread(10, 11, good)
	f.thread(10, 12, statusText("a", 1, 1000, 1000, 1000, 4, 27, 99))
	code, _ := f.scanWith(ctx, func(fd int, name string) ([]string, error) {
		names, err := dirNames(fd, name)
		if name == "task" {
			cancel() // the pass's time ends while the threads are walked
		}
		return names, err
	})
	if code != CodeBudget {
		t.Errorf("%q", code)
	}
}

// What can't be read, other than a process that is gone, is not checked.
func TestScanFailsClosedOnReadErrors(t *testing.T) {
	good := statusText("a", 1, 1000, 1000, 1000, 4, 27)
	for name, c := range map[string]struct {
		set  func(f *fakeProc)
		list func(fd int, name string) ([]string, error)
		want string
	}{
		"/proc can't be listed": {func(f *fakeProc) { f.proc(10, good) },
			func(fd int, name string) ([]string, error) { return nil, errors.New("EIO") }, CodeGroupsProc},
		"a pid that can't be opened": {func(f *fakeProc) { f.write("10", "not a folder") }, nil, CodeGroupsProc},
		"a task folder that can't be listed": {func(f *fakeProc) {
			f.proc(10, good)
			os.RemoveAll(filepath.Join(f.root, "10", "task"))
			f.write("10/task", "not a folder")
		}, nil, CodeGroupsProc},
		"a task folder whose listing fails": {func(f *fakeProc) { f.proc(10, good) },
			func(fd int, name string) ([]string, error) {
				if name == "task" {
					return nil, errors.New("EIO")
				}
				return dirNames(fd, name)
			}, CodeGroupsProc},
		"a task that can't be opened": {func(f *fakeProc) {
			f.proc(10, good)
			f.write("10/task/11", "not a folder")
		}, nil, CodeGroupsProc},
	} {
		f := newFakeProc(t)
		c.set(f)
		code, detail := f.scanWith(context.Background(), c.list)
		if code != c.want {
			t.Errorf("%s: %q %q, want %q", name, code, detail, c.want)
		}
		if c.want == CodeGroupsProc && strings.Contains(detail, "\n") {
			t.Errorf("%s: %q", name, detail)
		}
	}
}

// Each of the four gids of a process, alone, outside the database's set is a
// difference, and the detail names it; a gid that is another of the
// database's groups is not one.
func TestScanEachGidOnItsOwn(t *testing.T) {
	const m = 1000
	for i, name := range []string{"real", "effective", "saved", "file-system"} {
		gids := []string{"1000", "1000", "1000", "1000"}
		gids[i] = "555"
		f := newFakeProc(t)
		f.proc(10, strings.Replace(statusText("a", 1, m, 1000, 1000, 4, 27), "Gid:\t1000\t1000\t1000\t1000", "Gid:\t"+strings.Join(gids, "\t"), 1))
		code, detail := f.scanDetail(nil, nil)
		if code != CodeGroupsDiffer || !strings.HasSuffix(detail, " gid 555") {
			t.Errorf("%s gid: %q %q", name, code, detail)
		}
		gids[i] = "27" // another group of the database's
		f = newFakeProc(t)
		f.proc(10, strings.Replace(statusText("a", 1, m, 1000, 1000, 4, 27), "Gid:\t1000\t1000\t1000\t1000", "Gid:\t"+strings.Join(gids, "\t"), 1))
		if code, _ := f.scanDetail(nil, nil); code != "" {
			t.Errorf("%s gid in the database: %q", name, code)
		}
	}
}

// The Groups line is the database's list exactly (the primary gid may or may
// not be in it); the detail names the first group that differs.
func TestScanNamesTheDifferingGroup(t *testing.T) {
	const m = 1000
	for name, c := range map[string]struct {
		groups []uint32
		want   string
	}{
		"exact, with the primary":    {[]uint32{1000, 4, 27}, ""},
		"exact, without the primary": {[]uint32{4, 27}, " gid 1000"},
		"the primary alone":          {[]uint32{1000}, " gid 4"},
		"one missing":                {[]uint32{1000, 27}, " gid 4"},
		"an extra one":               {[]uint32{1000, 4, 27, 60}, " gid 60"},
		"an extra and a missing one": {[]uint32{27, 60, 70}, " gid 60"},
		"none":                       {nil, " gid 4"},
	} {
		f := newFakeProc(t)
		f.proc(10, statusText("a", 1, m, 1000, c.groups...))
		code, detail := f.scanDetail(nil, nil)
		if c.want == "" {
			if code != "" {
				t.Errorf("%s: %q %q", name, code, detail)
			}
			continue
		}
		if code != CodeGroupsDiffer || !strings.HasSuffix(detail, c.want) {
			t.Errorf("%s: %q %q", name, code, detail)
		}
	}
}

// The checker's own effective and file-system uid are root's, as its gids.
func TestScanOwnUids(t *testing.T) {
	for name, repl := range map[string]string{
		"effective uid":   "Uid:\t0\t5\t0\t0",
		"file-system uid": "Uid:\t0\t0\t0\t7",
	} {
		f := newFakeProc(t)
		f.write("self/status", strings.Replace(statusText("c", 1, 0, 0), "Uid:\t0\t0\t0\t0", repl, 1))
		if got := f.scan(nil); got != CodeGroupsProc {
			t.Errorf("%s: %q", name, got)
		}
	}
	f := newFakeProc(t)
	f.write("self/status", strings.Replace(statusText("c", 1, 0, 0), "Uid:\t0\t0\t0\t0", "Uid:\t9\t0\t9\t0", 1))
	if got := f.scan(nil); got != "" {
		t.Errorf("real and saved uid: %q", got)
	}
}

func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{
		"sleep":       "sleep",
		"a (pid 1) b": "a ?pid 1? b",
		"x:y/z":       "x?y?z",
		"ok_name-1.2": "ok_name-1.2",
	} {
		if got := SafeName(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// A pid that is reused (its start time is another) is read again; a thread
// added to a process read in an earlier round is read in the next; a context
// that ends during the last listing is the budget's end; the threads
// remembered are bounded.
func TestScanThreadIdentity(t *testing.T) {
	const m = 1000
	good := statusText("a", 1, m, 1000, 1000, 4, 27)
	bad := statusText("hop", 1, m, 1000, 1000, 4, 27, 99)

	f := newFakeProc(t)
	f.proc(10, good)
	lists := 0
	code, detail := f.scanWith(context.Background(), func(fd int, name string) ([]string, error) {
		if name == "." {
			if lists++; lists == 2 {
				// The pid is the same, the process another (a new start time).
				f.proc(10, bad)
				f.setStart(10, 10, 777777)
			}
		}
		return dirNames(fd, name)
	})
	if code != CodeGroupsDiffer || !strings.HasPrefix(detail, "pid 10 (hop)") {
		t.Errorf("a reused pid: %q %q", code, detail)
	}
	// With the same start time it is the same thread, read once.
	f = newFakeProc(t)
	f.proc(10, good)
	lists = 0
	if code, detail := f.scanWith(context.Background(), func(fd int, name string) ([]string, error) {
		if name == "." {
			if lists++; lists == 2 {
				f.proc(10, bad)
			}
		}
		return dirNames(fd, name)
	}); code != "" {
		t.Errorf("the same start time is the same thread: %q %q", code, detail)
	}

	f = newFakeProc(t)
	f.proc(10, good)
	lists = 0
	code, detail = f.scanWith(context.Background(), func(fd int, name string) ([]string, error) {
		if name == "." {
			if lists++; lists == 2 {
				f.thread(10, 12, bad) // the process was read in round 1
			}
		}
		return dirNames(fd, name)
	})
	if code != CodeGroupsDiffer || !strings.HasPrefix(detail, "pid 10 thread 12") {
		t.Errorf("a thread added to a process read before: %q %q", code, detail)
	}

	// The context ends while the last listing is made: the walk is not done.
	f = newFakeProc(t)
	f.proc(10, good)
	ctx, cancel := context.WithCancel(context.Background())
	lists = 0
	code, _ = f.scanWith(ctx, func(fd int, name string) ([]string, error) {
		names, err := dirNames(fd, name)
		if name == "." {
			if lists++; lists == 2 {
				cancel()
			}
		}
		return names, err
	})
	if code != CodeBudget {
		t.Errorf("a context that ends in the last listing: %q", code)
	}
	// ...also when the listing is empty and nothing is left to look at.
	f = newFakeProc(t)
	f.proc(10, good)
	ctx, cancel = context.WithCancel(context.Background())
	lists = 0
	code, _ = f.scanWith(ctx, func(fd int, name string) ([]string, error) {
		if name == "." {
			if lists++; lists == 2 {
				cancel()
				return nil, nil
			}
		}
		return dirNames(fd, name)
	})
	if code != CodeBudget {
		t.Errorf("a context that ends in an empty last listing: %q", code)
	}

	// Too many threads to remember is the budget's end.
	f = newFakeProc(t)
	for i := 10; i < 15; i++ {
		f.proc(i, good)
	}
	g := &ProcGroups{GroupsRoot: passRoot(f.t), Proc: f.root, maxSeen: 3, DB: func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil }}
	if code, _ := g.Scan(context.Background(), 1000); code != CodeBudget {
		t.Errorf("more threads than the bound: %q", code)
	}
	g.maxSeen = 5
	if code, _ := g.Scan(context.Background(), 1000); code != "" {
		t.Errorf("as many as the bound: %q", code)
	}
}

// A name that is listed every time and gone at every visit is never taken
// for nothing: the scan goes on until the budget ends. A pid, a task folder
// or a thread that is gone for good, each of them, in a fake /proc that
// lists it again.
func TestScanNeverClearOnWhatIsGoneAtEveryVisit(t *testing.T) {
	good := statusText("a", 1, 1000, 1000, 1000, 4, 27)
	for name, set := range map[string]func(f *fakeProc){
		"a pid with no folder":       func(f *fakeProc) { f.proc(10, good); os.MkdirAll(filepath.Join(f.root, "11"), 0o755) },
		"a pid with no task folder":  func(f *fakeProc) { f.proc(10, good); os.MkdirAll(filepath.Join(f.root, "11", "x"), 0o755) },
		"a thread with no stat file": func(f *fakeProc) { f.proc(10, good); os.MkdirAll(filepath.Join(f.root, "10", "task", "11"), 0o755) },
	} {
		f := newFakeProc(t)
		set(f)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		code, _ := f.scanWith(ctx, nil)
		cancel()
		if code != CodeBudget {
			t.Errorf("%s: %q", name, code)
		}
	}
	// A pid in every listing that is another one each time, and gone at
	// every visit.
	f := newFakeProc(t)
	f.proc(10, good)
	n := 100
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	code, _ := f.scanWith(ctx, func(fd int, name string) ([]string, error) {
		names, err := dirNames(fd, name)
		if name == "." {
			n++
			names = append(names, strconv.Itoa(n))
		}
		return names, err
	})
	if code != CodeBudget {
		t.Errorf("a phantom pid that changes: %q", code)
	}
	// One that is alive at its second visit is read and judged.
	f = newFakeProc(t)
	f.proc(10, good)
	lists := 0
	code, detail := f.scanWith(context.Background(), func(fd int, name string) ([]string, error) {
		names, err := dirNames(fd, name)
		if name == "." {
			lists++
			if lists == 1 {
				names = append(names, "55") // gone at its first visit
			}
			if lists == 2 {
				names = append(names, "56")
				f.proc(56, statusText("hop", 1, 1000, 1000, 1000, 4, 27, 99))
			}
		}
		return names, err
	})
	if code != CodeGroupsDiffer || !strings.HasPrefix(detail, "pid 56 (hop)") {
		t.Errorf("a pid that is alive at a later visit: %q %q", code, detail)
	}
}

// A stat file that can't be parsed is not checked: no start time, no
// identity for the thread.
func TestScanStatThatCannotBeParsed(t *testing.T) {
	good := statusText("a", 1, 1000, 1000, 1000, 4, 27)
	for name, stat := range map[string]string{
		"no program name":    "10 S 1 1\n",
		"too few fields":     "10 (a) S 1 1 1\n",
		"start not a number": "10 (a) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 xx 0 0\n",
		"empty":              "",
	} {
		f := newFakeProc(t)
		f.proc(10, good)
		f.write("10/task/10/stat", stat)
		if got := f.scan(nil); got != CodeGroupsProc {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// A name that is listed and gone before it is read is a finding unless it was
// owned, when listed, by an account that is neither the member nor root.
func TestScanVanishedNamesByOwner(t *testing.T) {
	good := statusText("a", 1, 1000, 1000, 1000, 4, 27)
	phantom := func(f *fakeProc, owner func(string) (uint32, error)) (string, string) {
		f.proc(10, good)
		f.owner = func(fd int, name string) (uint32, error) {
			if name == "99" || name == "task/99" {
				return owner(name)
			}
			return 1000, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		return f.scanWith(ctx, func(fd int, name string) ([]string, error) {
			names, err := dirNames(fd, name)
			if name == "." {
				names = append(names, "99") // listed in every listing, never there
			}
			return names, err
		})
	}
	for name, c := range map[string]struct {
		owner func(string) (uint32, error)
		want  string
	}{
		"another account's":           {func(string) (uint32, error) { return 2000, nil }, ""},
		"the member's":                {func(string) (uint32, error) { return 1000, nil }, CodeBudget},
		"root's":                      {func(string) (uint32, error) { return 0, nil }, CodeBudget},
		"an owner that can't be read": {func(string) (uint32, error) { return 2000, errors.New("ENOENT") }, CodeBudget},
	} {
		f := newFakeProc(t)
		if got, _ := phantom(f, c.owner); got != c.want {
			t.Errorf("a vanished name owned by %s: %q, want %q", name, got, c.want)
		}
	}
	// A thread, the same way.
	for name, c := range map[string]struct {
		owner uint32
		want  string
	}{
		"another account's": {2000, ""},
		"the member's":      {1000, CodeBudget},
		"root's":            {0, CodeBudget},
	} {
		f := newFakeProc(t)
		f.proc(10, good)
		f.owner = func(fd int, n string) (uint32, error) {
			if n == "task/77" {
				return c.owner, nil
			}
			return 1000, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		got, _ := f.scanWith(ctx, func(fd int, n string) ([]string, error) {
			names, err := dirNames(fd, n)
			if n == "task" {
				names = append(names, "77")
			}
			return names, err
		})
		cancel()
		if got != c.want {
			t.Errorf("a vanished thread owned by %s: %q, want %q", name, got, c.want)
		}
	}
	// Owned by another account when listed, and by the time it is read the
	// pid is a process of the member's, whose groups differ: what it is when
	// it is read decides.
	f := newFakeProc(t)
	f.proc(10, good)
	f.owner = func(fd int, name string) (uint32, error) {
		if name == "56" {
			return 2000, nil
		}
		return 1000, nil
	}
	lists := 0
	code, detail := f.scanWith(context.Background(), func(fd int, name string) ([]string, error) {
		names, err := dirNames(fd, name)
		if name == "." {
			if lists++; lists == 1 {
				names = append(names, "56")
				f.proc(56, statusText("hop", 1, 1000, 1000, 1000, 4, 27, 99)) // reused by now
			}
		}
		return names, err
	})
	if code != CodeGroupsDiffer || !strings.HasPrefix(detail, "pid 56 (hop)") {
		t.Errorf("a pid reused by the member's process: %q %q", code, detail)
	}
	// An owner that was another account's in one listing is not carried to
	// the next: the same name, owned by the member then, is a finding.
	f = newFakeProc(t)
	f.proc(10, good)
	lists = 0
	f.owner = func(fd int, name string) (uint32, error) {
		if name == "99" {
			if lists <= 1 {
				return 2000, nil
			}
			return 1000, nil
		}
		return 1000, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	code, _ = f.scanWith(ctx, func(fd int, name string) ([]string, error) {
		names, err := dirNames(fd, name)
		if name == "." {
			lists++
			names = append(names, "99")
		}
		return names, err
	})
	if code != CodeBudget {
		t.Errorf("an owner carried to a later listing: %q", code)
	}
}

// A verifying pass that found anything is followed by another verifying pass:
// the walk is done after a pass that found nothing, and the quiet cheap round
// that follows it.
func TestScanRepeatsAVerifyingPassThatFoundSomething(t *testing.T) {
	good := statusText("a", 1, 1000, 1000, 1000, 4, 27)
	bad := statusText("late", 1, 1000, 1000, 1000, 4, 27, 99)
	for name, c := range map[string]struct {
		thread string
		want   string
		lists  int
	}{
		// round 1, quiet round 2, verifying pass 3 (finds the thread), quiet
		// round 4, verifying pass 5 (nothing), quiet round 6.
		"a thread found by the pass": {good, "", 6},
		"a differing thread":         {bad, CodeGroupsDiffer, 3},
		// the same without a thread: 1, 2, pass 3, quiet round 4.
		"nothing found": {"", "", 4},
		// a process born during the pass is read, and is not a finding of
		// the pass (a busy machine always has one): 1, 2, pass 3, round 4.
		"a new process in the pass": {"process", "", 4},
	} {
		f := newFakeProc(t)
		f.proc(10, good)
		lists, added := 0, false
		code, _ := f.scanWith(context.Background(), func(fd int, n string) ([]string, error) {
			if n == "." {
				lists++
				if lists == 3 && c.thread == "process" {
					f.proc(60, good) // there when the pass lists /proc
				}
			}
			if n == "task" && lists == 3 && !added && c.thread != "" && c.thread != "process" {
				added = true
				f.thread(10, 12, c.thread)
			}
			return dirNames(fd, n)
		})
		if code != c.want || lists != c.lists {
			t.Errorf("%s: %q after %d listings of /proc, want %q after %d", name, code, lists, c.want, c.lists)
		}
	}
}

// What was opened and is gone before it is read is judged by the owner of
// the open folder, not by the listing: another account's is not a finding,
// the member's, root's, an owner that can't be read are. The owner is given
// through the seam; on Linux the folder of a reaped task reports root, so
// the "another account's" row tests the code path, which in practice always
// counts.
func TestScanOpenedThenGoneByOwner(t *testing.T) {
	good := statusText("a", 1, 1000, 1000, 1000, 4, 27)
	owners := map[string]func() (uint32, error){
		"another account's": func() (uint32, error) { return 2000, nil },
		"the member's":      func() (uint32, error) { return 1000, nil },
		"root's":            func() (uint32, error) { return 0, nil },
		"unreadable":        func() (uint32, error) { return 2000, errors.New("EIO") },
	}
	for name, owner := range owners {
		want := CodeBudget
		if name == "another account's" {
			want = ""
		}
		// A thread whose folder opens and whose stat file is gone; the
		// listing says it was the member's, so only the open folder (here
		// through the seam) can tell it was another account's.
		f := newFakeProc(t)
		f.proc(10, good)
		os.MkdirAll(filepath.Join(f.root, "10", "task", "11"), 0o755)
		f.fowner = func(int) (uint32, error) { return owner() }
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		got, _ := f.scanWith(ctx, nil)
		cancel()
		if got != want {
			t.Errorf("a thread opened and gone, %s: %q, want %q", name, got, want)
		}
		// A process whose folder opens and whose task listing is gone.
		f = newFakeProc(t)
		f.proc(10, good)
		os.MkdirAll(filepath.Join(f.root, "11"), 0o755)
		f.fowner = func(int) (uint32, error) { return owner() }
		ctx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
		got, _ = f.scanWith(ctx, nil)
		cancel()
		if got != want {
			t.Errorf("a process opened and gone, %s: %q, want %q", name, got, want)
		}
	}
}

// The scan says which user manager it read, with the start time of the
// process at that pid: only when it read one, and only with a start time.
func TestScanManagerNamesWhatItRead(t *testing.T) {
	const m = 1000
	const cg = "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n"
	build := func(f *fakeProc) {
		f.proc(20, statusText("systemd", 1, m, 1000, 1000, 4, 27))
		f.write("20/cgroup", cg)
		f.write("20/stat", "20 (sys (temd) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 7777 0 0\n")
		f.proc(21, statusText("(sd-pam)", 20, m, 1000))
		f.write("21/task/21/cgroup", cg)
	}
	run := func(f *fakeProc, mgr func(context.Context, uint32) (int, error)) (string, Manager) {
		g := &ProcGroups{GroupsRoot: passRoot(f.t), Proc: f.root, ManagerPID: mgr,
			DB: func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil }}
		code, _, got := g.ScanManager(context.Background(), 1000)
		return code, got
	}
	ok := func(context.Context, uint32) (int, error) { return 20, nil }
	f := newFakeProc(t)
	build(f)
	if code, got := run(f, ok); code != "" || got != (Manager{PID: 20, Start: 7777}) {
		t.Errorf("read: %q %+v", code, got)
	}
	// No stat file for the manager: nothing is named, the exemption stands.
	f = newFakeProc(t)
	build(f)
	os.Remove(filepath.Join(f.root, "20", "stat"))
	if code, got := run(f, ok); code != "" || got != (Manager{}) {
		t.Errorf("no start time: %q %+v", code, got)
	}
	// No (sd-pam) to judge: the manager was never read.
	f = newFakeProc(t)
	f.proc(20, statusText("systemd", 1, m, 1000, 1000, 4, 27))
	f.write("20/stat", "20 (systemd) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 7777 0 0\n")
	calls := 0
	if code, got := run(f, func(context.Context, uint32) (int, error) { calls++; return 20, nil }); code != "" || got != (Manager{}) || calls != 0 {
		t.Errorf("not read: %q %+v %d", code, got, calls)
	}
	// A manager that could not be read is named by nothing.
	f = newFakeProc(t)
	build(f)
	if code, got := run(f, func(context.Context, uint32) (int, error) { return 0, errors.New("no bus") }); code != CodeGroupsProc || got != (Manager{}) {
		t.Errorf("an error: %q %+v", code, got)
	}
	// A differing process still names the manager it read (the pass drops it).
	f = newFakeProc(t)
	build(f)
	f.proc(30, statusText("x", 1, m, 1000, 1000, 99))
	if code, got := run(f, ok); code != CodeGroupsDiffer {
		t.Errorf("differing: %q %+v", code, got)
	}
}

// With the subset rule the (sd-pam) child is accepted as a subset, and the
// scan still reads and names the manager, as the helper's exact scan needs it;
// a manager that can't be read leaves the answer clean and names nothing.
func TestScanSubsetStillNamesTheManager(t *testing.T) {
	const m = 1000
	const cg = "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n"
	f := newFakeProc(t)
	f.proc(20, statusText("systemd", 1, m, 1000, 1000, 4, 27))
	f.write("20/cgroup", cg)
	f.write("20/stat", "20 (systemd) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 7777 0 0\n")
	f.proc(21, statusText("(sd-pam)", 20, m, 1000))
	f.write("21/task/21/cgroup", cg)
	run := func(mgr func(context.Context, uint32) (int, error)) (string, Manager) {
		g := &ProcGroups{GroupsRoot: passRoot(f.t), Proc: f.root, ManagerPID: mgr, statOwner: f.statOwner, fstatOwner: f.fstatOwner,
			DB: func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil }}
		code, _, got := g.ScanSubsetManager(context.Background(), 1000, true)
		return code, got
	}
	if code, got := run(func(context.Context, uint32) (int, error) { return 20, nil }); code != "" || got != (Manager{PID: 20, Start: 7777}) {
		t.Errorf("read: %q %+v", code, got)
	}
	if code, got := run(func(context.Context, uint32) (int, error) { return 0, errors.New("no bus") }); code != "" || got != (Manager{}) {
		t.Errorf("an error: %q %+v", code, got)
	}
}

// The exemption is for the process the manager's pid was read for: the parent
// opened at judge time must have the start time read next to the pid, and a
// start time the caller accepted (ManagerStart) must be that one. A pid that
// matches with another start time (the manager's pid reused in between) is no
// exemption.
func TestScanSdPamExemptionBindsTheManagerStart(t *testing.T) {
	const m = 1000
	const cg = "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n"
	const stat = "20 (systemd) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 %d 0 0\n"
	build := func(f *fakeProc) {
		f.proc(20, statusText("systemd", 1, m, 1000, 1000, 4, 27))
		f.write("20/cgroup", cg)
		f.write("20/stat", fmt.Sprintf(stat, 7777))
		f.proc(21, statusText("(sd-pam)", 20, m, 1000))
		f.write("21/task/21/cgroup", cg)
	}
	mgr := func(context.Context, uint32) (int, error) { return 20, nil }
	run := func(f *fakeProc, bound uint64, after func()) string {
		g := &ProcGroups{GroupsRoot: passRoot(f.t), Proc: f.root, ManagerPID: mgr, ManagerStart: bound, afterManager: after,
			DB: func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil }}
		code, _ := g.Scan(context.Background(), 1000)
		return code
	}
	f := newFakeProc(t)
	build(f)
	if got := run(f, 0, nil); got != "" {
		t.Errorf("control, no bound start: %q", got)
	}
	if got := run(f, 7777, nil); got != "" {
		t.Errorf("control, the bound start is the manager's: %q", got)
	}
	if got := run(f, 7778, nil); got != CodeGroupsDiffer {
		t.Errorf("a bound start that is not the manager's: %q", got)
	}
	// The same pid, and the start time read next to it, but another process
	// by the time the parent is opened and judged.
	swap := func() { f.write("20/stat", fmt.Sprintf(stat, 8888)) }
	if got := run(f, 0, swap); got != CodeGroupsDiffer {
		t.Errorf("a parent with another start time at judge time: %q", got)
	}
	f = newFakeProc(t)
	build(f)
	if got := run(f, 7777, swap); got != CodeGroupsDiffer {
		t.Errorf("a parent with another start time at judge time, start bound: %q", got)
	}
	f = newFakeProc(t)
	build(f)
	gone := func() { os.Remove(filepath.Join(f.root, "20", "stat")) }
	if got := run(f, 0, gone); got != CodeGroupsDiffer {
		t.Errorf("a parent whose start time can't be read at judge time: %q", got)
	}
}

// A run helper's access probe thread (AGENT-LINUX-RUNTIME §11.5) has root's
// real, effective and saved uids and the member's file-system uid, and runs in
// the helper's unit: it is outside the scan. The same shape anywhere else, and
// every other thread in the unit, is judged.
func TestScanSkipsARunHelperProbeThread(t *testing.T) {
	const m = 1000
	probe := func(uids string) string {
		return strings.Replace(statusText("probe", 1, 0, 0), "Uid:\t0\t0\t0\t0", "Uid:\t"+uids, 1)
	}
	helperCg := "0::/system.slice/vettid-runhelper-lab.service/supervisor\n"
	for name, c := range map[string]struct {
		status, cgroup string
		want           string
	}{
		"probe shape in the helper's leaf":                  {probe("0\t0\t0\t1000"), helperCg, ""},
		"probe shape in the helper's unit":                  {probe("0\t0\t0\t1000"), "0::/system.slice/vettid-runhelper-lab.service\n", ""},
		"probe shape in another cgroup":                     {probe("0\t0\t0\t1000"), "0::/system.slice/other.service\n", CodeGroupsDiffer},
		"probe shape in a user's cgroup":                    {probe("0\t0\t0\t1000"), "0::/user.slice/user-1000.slice/session-3.scope\n", CodeGroupsDiffer},
		"probe shape with no cgroup readable":               {probe("0\t0\t0\t1000"), "", CodeGroupsDiffer},
		"a lookalike unit name":                             {probe("0\t0\t0\t1000"), "0::/system.slice/vettid-runhelper-lab.servicex/a\n", CodeGroupsDiffer},
		"an invalid pairing name":                           {probe("0\t0\t0\t1000"), "0::/system.slice/vettid-runhelper-A B.service\n", CodeGroupsDiffer},
		"another slice":                                     {probe("0\t0\t0\t1000"), "0::/user.slice/vettid-runhelper-lab.service\n", CodeGroupsDiffer},
		"the member's real uid in the helper's cgroup":      {probe("1000\t0\t0\t1000"), helperCg, CodeGroupsDiffer},
		"the member's effective uid in the helper's cgroup": {probe("0\t1000\t0\t1000"), helperCg, CodeGroupsDiffer},
		"the member's saved uid in the helper's cgroup":     {probe("0\t0\t1000\t1000"), helperCg, CodeGroupsDiffer},
		"a member process in the helper's cgroup":           {statusText("run", 1, m, 1000, 1000, 4, 27, 99), helperCg, CodeGroupsDiffer},
	} {
		f := newFakeProc(t)
		f.proc(30, c.status)
		if c.cgroup != "" {
			f.write("30/cgroup", c.cgroup)
		}
		if got := f.scan(nil); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestRunHelperCgroup(t *testing.T) {
	for p, want := range map[string]bool{
		"/system.slice/vettid-runhelper-lab.service":              true,
		"/system.slice/vettid-runhelper-lab.service/supervisor":   true,
		"/system.slice/vettid-runhelper-lab.service/run-1/x":      false,
		"/system.slice/vettid-runhelper-lab.service/supervisor/x": false,
		"/system.slice/vettid-runhelper-lab.service-evil":         false,
		"/x/system.slice/vettid-runhelper-lab.service":            false,
		"/system.slice/vettid-runhelper-.service":                 false,
		"/system.slice/vettid-runhelper-lab":                      false,
		"/system.slice/vettid-runhelper-lab.socket":               false,
		"/system.slice/vettid-service-lab.service":                false,
		"vettid-runhelper-lab.service":                            false,
		"":                                                        false,
	} {
		if got := RunHelperCgroup(p); got != want {
			t.Errorf("%q: %v", p, got)
		}
	}
}
