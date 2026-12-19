//go:build linux

package checker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const identity = "         0          0 4294967295\n"

// fakeProc is a /proc folder of files: the scan's own maps and mount, and
// the processes put in it.
type fakeProc struct {
	t    *testing.T
	root string
}

func newFakeProc(t *testing.T) *fakeProc {
	t.Helper()
	f := &fakeProc{t: t, root: t.TempDir()}
	f.write("self/uid_map", identity)
	f.write("self/gid_map", identity)
	f.write("self/mountinfo", "29 23 0:26 / /proc rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw\n")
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

func statusText(name string, ppid int, uid uint32, gid uint32, groups ...uint32) string {
	var g []string
	for _, v := range groups {
		g = append(g, fmt.Sprint(v))
	}
	return fmt.Sprintf("Name:\t%s\nUmask:\t0022\nState:\tS (sleeping)\nPid:\t1\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nGroups:\t%s\nNStgid:\t1\n",
		name, ppid, uid, uid, uid, uid, gid, gid, gid, gid, strings.Join(g, " "))
}

// proc puts a process of the member's in the folder.
func (f *fakeProc) proc(pid int, status string) {
	f.write(fmt.Sprintf("%d/status", pid), status)
	f.write(fmt.Sprintf("%d/uid_map", pid), identity)
	f.write(fmt.Sprintf("%d/gid_map", pid), identity)
}

func (f *fakeProc) scan(db func(uint32) (uint32, []uint32, error)) string {
	if db == nil {
		db = func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil }
	}
	return (&ProcGroups{Proc: f.root, DB: db}).Scan(context.Background(), 1000)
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
		"exactly the database's, the primary only in Gid:": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 27, 4))
		}, ""},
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
		"a primary gid that is not the database's": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 4, 1000, 4, 27))
		}, ""},
		"a gid of the process that is outside the database's": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 999, 1000, 4, 27))
		}, CodeGroupsDiffer},
		"another account's process with other groups": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, 1001, 1001))
		}, ""},
		"a process whose uids are not all the member's": {func(f *fakeProc) {
			f.proc(10, strings.Replace(statusText("a", 1, m, 1000), "Uid:\t1000\t1000\t1000\t1000", "Uid:\t1000\t0\t1000\t1000", 1))
		}, ""},
		"a process that is gone": {func(f *fakeProc) {
			if err := os.MkdirAll(filepath.Join(f.root, "10"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, ""},
		"entries that are not pids": {func(f *fakeProc) {
			f.write("sys/status", "garbage")
			f.write("0/status", "garbage")
			f.write("1x/status", "garbage")
			f.write("-5/status", "garbage")
		}, ""},
		"a status that can't be read": {func(f *fakeProc) {
			if err := os.MkdirAll(filepath.Join(f.root, "10", "status"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, CodeGroupsProc},
		"a status that is garbage": {func(f *fakeProc) { f.write("10/status", "hello\n") }, CodeGroupsProc},
		"a status with no Groups line": {func(f *fakeProc) {
			f.proc(10, strings.Replace(statusText("a", 1, m, 1000, 4), "Groups:\t4\n", "", 1))
		}, CodeGroupsProc},
		"a gid beyond the database's, in a user namespace of its own": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4, 27, 100000))
			f.write("10/gid_map", "         0     100000      65536\n")
		}, CodeGroupsDiffer},
		"fewer groups in a user namespace of its own": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000))
			f.write("10/uid_map", "         0       1000          1\n         1     100000      65536\n")
		}, ""},
		"fewer groups when only the gid map is not the identity": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000))
			f.write("10/gid_map", "         0       1000          1\n")
		}, ""},
		"maps that can't be read are the first namespace, compared exactly": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4))
			os.Remove(filepath.Join(f.root, "10", "uid_map"))
			os.Remove(filepath.Join(f.root, "10", "gid_map"))
			os.MkdirAll(filepath.Join(f.root, "10", "uid_map"), 0o755)
			os.MkdirAll(filepath.Join(f.root, "10", "gid_map"), 0o755)
		}, CodeGroupsDiffer},
		"a map that is the identity but not over every id is not the first namespace": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000))
			f.write("10/uid_map", "         0          0       4294\n")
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
	// The database is asked about the member of the scan.
	var asked uint32
	(&ProcGroups{Proc: f.root, DB: func(u uint32) (uint32, []uint32, error) { asked = u; return 1000, []uint32{1000}, nil }}).Scan(context.Background(), 4242)
	if asked != 4242 {
		t.Errorf("asked for %d", asked)
	}
}

func TestScanEndsWithItsContext(t *testing.T) {
	f := newFakeProc(t)
	f.proc(10, statusText("a", 1, 1000, 1000, 1000, 4, 27))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := (&ProcGroups{Proc: f.root, DB: func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil }}).Scan(ctx, 1000); got != CodeBudget {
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
	}
	for name, c := range map[string]struct {
		mod  func(f *fakeProc)
		want string
	}{
		"as measured":                     {func(*fakeProc) {}, ""},
		"another name":                    {func(f *fakeProc) { f.proc(21, statusText("sd-pam", 20, m, 1000)) }, CodeGroupsDiffer},
		"it holds a group":                {func(f *fakeProc) { f.proc(21, statusText("(sd-pam)", 20, m, 1000, 4)) }, CodeGroupsDiffer},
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
		"another unit's cgroup": {func(f *fakeProc) {
			f.write("20/cgroup", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n")
		}, CodeGroupsDiffer},
	} {
		f := newFakeProc(t)
		build(f)
		c.mod(f)
		if got := f.scan(nil); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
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
		identity:                        true,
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
