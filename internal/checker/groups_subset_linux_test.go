//go:build linux

package checker

// The subset rule in the groups scan (AGENT-LINUX-RUNTIME §11.4
// "Groups"; AGENT-LINUX-CHECKER §3.2 step 3): with no polkit rule that
// grants on a group's absence, a thread of the member's with no uid of
// root's, in the first user namespace, may hold a strict subset of the
// database's set (chosen; not in the spec).

import (
	"context"
	"testing"
)

func (f *fakeProc) scanSubset(subset bool) (string, string) {
	db := func(uint32) (uint32, []uint32, error) { return 1000, []uint32{1000, 4, 27}, nil }
	return (&ProcGroups{GroupsRoot: passRoot(f.t), Proc: f.root, DB: db, statOwner: f.statOwner, fstatOwner: f.fstatOwner}).ScanSubset(context.Background(), 1000, subset)
}

func TestScanSubsetRule(t *testing.T) {
	const m = 1000
	for name, c := range map[string]struct {
		set    func(f *fakeProc)
		subset string // the code with the subset rule allowed
		exact  string // the code without it
	}{
		"a strict subset": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 27))
		}, "", CodeGroupsDiffer},
		"the empty set": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000))
		}, "", CodeGroupsDiffer},
		"exactly the set": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4, 27))
		}, "", ""},
		"a subset and an extra group": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 54321))
		}, CodeGroupsDiffer, CodeGroupsDiffer},
		"all of the set and an extra group": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4, 27, 54321))
		}, CodeGroupsDiffer, CodeGroupsDiffer},
		"a subset with a Gid outside the set": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 54321, 1000))
		}, CodeGroupsDiffer, CodeGroupsDiffer},
		"a subset in a thread beside a good one": {func(f *fakeProc) {
			f.proc(10, statusText("a", 1, m, 1000, 1000, 4, 27))
			f.thread(10, 11, statusText("a", 1, m, 1000, 4))
		}, "", CodeGroupsDiffer},
		"a root-uid thread with a subset": {func(f *fakeProc) {
			// the member's real uid, root's effective uid (a setuid program)
			f.proc(10, "Name:\ta\nPPid:\t1\nUid:\t1000\t0\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t1000 27\nNSpid:\t1\n")
		}, CodeGroupsDiffer, CodeGroupsDiffer},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeProc(t)
			c.set(f)
			if got, d := f.scanSubset(true); got != c.subset {
				t.Errorf("subset allowed: %q (%s), want %q", got, d, c.subset)
			}
			if got, d := f.scanSubset(false); got != c.exact {
				t.Errorf("exact: %q (%s), want %q", got, d, c.exact)
			}
			if got := f.scan(nil); got != c.exact {
				t.Errorf("Scan: %q, want %q", got, c.exact)
			}
		})
	}
}

// A thread outside the first user namespace is judged as before: a subset is
// accepted with or without the rule.
func TestScanSubsetLeavesOtherUserNamespacesAlone(t *testing.T) {
	f := newFakeProc(t)
	f.proc(10, statusText("a", 1, 1000, 1000, 1000, 27))
	f.write("10/task/10/uid_map", "         0       1000          1\n")
	for _, subset := range []bool{false, true} {
		if got, d := f.scanSubset(subset); got != "" {
			t.Errorf("subset=%v: %q (%s)", subset, got, d)
		}
	}
	f.proc(11, statusText("b", 1, 1000, 1000, 1000, 54321))
	f.write("11/task/11/uid_map", "         0       1000          1\n")
	for _, subset := range []bool{false, true} {
		if got, _ := f.scanSubset(subset); got != CodeGroupsDiffer {
			t.Errorf("subset=%v, an extra group: %q", subset, got)
		}
	}
}

// The "(sd-pam)" exemption is unchanged: without the manager's proof an
// exact-rule scan still refuses it, and the subset rule makes no exception
// by program name.
func TestScanSubsetMakesNoExceptionByName(t *testing.T) {
	f := newFakeProc(t)
	f.proc(10, statusText("anything", 1, 1000, 1000, 1000, 4))
	if got, _ := f.scanSubset(true); got != "" {
		t.Errorf("%q", got)
	}
	f.proc(11, statusText("anything", 1, 1000, 1000, 1000, 4, 54321))
	if got, _ := f.scanSubset(true); got != CodeGroupsDiffer {
		t.Errorf("%q", got)
	}
}
