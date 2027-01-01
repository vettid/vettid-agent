//go:build linux

package busask

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
)

// The waiting program outlives the whole pass, so it can't end on its own
// while it is asked about.
func TestWaitBoundOutlivesThePass(t *testing.T) {
	if WaitBound <= time.Duration(checker.DefaultBudget) {
		t.Errorf("WaitBound %v, budget %v", WaitBound, time.Duration(checker.DefaultBudget))
	}
}

func TestCgroupSession(t *testing.T) {
	for cg, want := range map[string]string{
		"0::/user.slice/user-1000.slice/session-3.scope\n":                       "3",
		"0::/user.slice/user-1000.slice/session-c12.scope/sub/leaf\n":            "c12",
		"0::/session-7.scope\n":                                                  "7",
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n": "",
		"0::/system.slice/session-3.scope.d/x\n":                                 "",
		"0::/user.slice/user-1000.slice/session-3.service\n":                     "",
		"0::/user.slice/session-a/b.scope\n":                                     "",
		"0::/session-3x/.scope\n":                                                "",
		"1:name=systemd:/user.slice/session-3.scope\n":                           "", // v1 only: none
		"0::/user.slice/session-.scope\n":                                        "",
		"0::/user.slice/session-a b.scope\n":                                     "",
		"":                                                                       "",
		"0::/user.slice/x.service/session-3.scope\n":                             "", // only leading slices are skipped
	} {
		if got := cgroupSession(cg); got != want {
			t.Errorf("%q: %q, want %q", cg, got, want)
		}
	}
}

// The cgroup puts a process in a session, in the member's user slice (the
// service manager's processes), or nowhere (AGENT-LINUX-RUNTIME §11.4 "One
// polkit question for each kind of subject", point 1).
func TestCgroupPlace(t *testing.T) {
	for cg, want := range map[string]Place{
		"0::/user.slice/user-1000.slice/session-3.scope\n":                       {Session: "3"},
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n": {UserSlice: true, UID: 1000},
		"0::/user.slice/user-1001.slice/user@1001.service/x.service\n":           {UserSlice: true, UID: 1001},
		"0::/system.slice/vettid-checker.service\n":                              {},
		"0::/\n": {},
		"0::/user.slice/user-01000.slice/x.service\n":        {}, // not a uid as systemd writes it
		"0::/user.slice/user-99999999999.slice/x.service\n":  {}, // past a uid
		"0::/user.slice/user-.slice/x.service\n":             {},
		"0::/user.slice/user-1000.scope/x.service\n":         {},
		"0::/user.slice/user-1000.slice/session-3x/.scope\n": {UserSlice: true, UID: 1000},
	} {
		got, ok := cgroupPlace(cg)
		if !ok || got != want {
			t.Errorf("%q: %+v %v, want %+v", cg, got, ok, want)
		}
	}
	for _, cg := range []string{"", "1:name=systemd:/user.slice/session-3.scope\n"} {
		if got, ok := cgroupPlace(cg); ok {
			t.Errorf("%q: %+v, want no unified line", cg, got)
		}
	}
}

func TestSubjectPlace(t *testing.T) {
	h := fakeProcFS(t, map[int]fakeProc{
		5: {"1000\t1000\t1000\t1000", "", "0::/user.slice/user-1000.slice/session-3.scope\n", 100},
		6: {"1000\t1000\t1000\t1000", "", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n", 101},
		7: {"1000\t1000\t1000\t1000", "", "0::/system.slice/vettid-checker.service\n", 102},
		8: {"1000\t1000\t1000\t1000", "", "1:name=systemd:/x\n", 103},
	})
	for _, c := range []struct {
		p    Proc
		want Place
	}{
		{Proc{PID: 5, Start: 100}, Place{Session: "3"}},
		{Proc{PID: 6, Start: 101}, Place{UserSlice: true, UID: 1000}},
		{Proc{PID: 7, Start: 102}, Place{}},
	} {
		if got, err := h.SubjectPlace(c.p); err != nil || got != c.want {
			t.Errorf("%+v: %+v %v, want %+v", c.p, got, err, c.want)
		}
	}
	for name, p := range map[string]Proc{
		"a pid that is another process now": {PID: 5, Start: 999},
		"no such process":                   {PID: 99, Start: 1},
		"no unified cgroup line":            {PID: 8, Start: 103},
	} {
		if got, err := h.SubjectPlace(p); err == nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

type fakeProc struct {
	uids, state, cgroup string
	start               int
}

// testWaitCmdline is the waiting program's command line as the rig's hop
// starts it: the program, then its arguments, each ended by NUL.
const testWaitCmdline = "/usr/local/bin/vettid-agent\x00checker\x00--hop-wait\x00"

func fakeProcFS(t *testing.T, procs map[int]fakeProc) *SysHost {
	t.Helper()
	root := t.TempDir()
	for pid, p := range procs {
		d := filepath.Join(root, fmt.Sprint(pid))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		state := p.state
		if state == "" {
			state = "S"
		}
		files := map[string]string{
			"status": "Name:\tx\nUid:\t" + p.uids + "\nGid:\t1\t1\t1\t1\n",
			"stat":   fmt.Sprintf("%d (a) b) %s 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 1 1", pid, state, p.start),
			"cgroup": p.cgroup,
			// the waiting program once it is executed
			"cmdline": testWaitCmdline,
		}
		for n, c := range files {
			if err := os.WriteFile(filepath.Join(d, n), []byte(c), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &SysHost{Proc: root}
}

func TestSessionProcess(t *testing.T) {
	sc := func(id string) string { return "0::/user.slice/user-1000.slice/session-" + id + ".scope\n" }
	h := fakeProcFS(t, map[int]fakeProc{
		5:  {"1000\t1000\t1000\t1000", "", sc("4"), 100},  // another session
		6:  {"1000\t0\t1000\t1000", "", sc("3"), 101},     // a saved or effective uid that isn't the member's
		7:  {"0\t0\t0\t0", "", sc("3"), 102},              // root's, the session's leader perhaps
		8:  {"1000\t1000\t1000\t1000", "Z", sc("3"), 103}, // a zombie
		9:  {"1001\t1001\t1001\t1001", "", sc("3"), 104},  // another member
		10: {"1000\t1000\t1000\t1000", "", sc("3"), 105},  // the one
		11: {"1000\t1000\t1000\t1000", "", sc("3"), 106},  // later: the lowest pid is taken
		12: {"1000\t1000\t1000\t1000", "", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n", 107},
	})
	p, err := h.SessionProcess(context.Background(), 1000, "3", 0)
	if err != nil || p != (Proc{PID: 10, Start: 105}) {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := h.SessionProcess(context.Background(), 1000, "9", 0); !errors.Is(err, ErrNoProcess) {
		t.Errorf("a session with no process: %v", err)
	}
	if _, err := h.SessionProcess(context.Background(), 1002, "3", 0); !errors.Is(err, ErrNoProcess) {
		t.Errorf("another uid: %v", err)
	}
	// the leader is skipped: the next one is taken, and with it the only
	// one left, none
	if q, err := h.SessionProcess(context.Background(), 1000, "3", 10); err != nil || q.PID != 11 {
		t.Errorf("leader 10: %+v %v", q, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.SessionProcess(ctx, 1000, "3", 0); err == nil || errors.Is(err, ErrNoProcess) {
		t.Errorf("a search past the budget: %v", err)
	}
	if !h.InSession(p, 1000, "3") || h.InSession(p, 1000, "4") || h.InSession(Proc{PID: 10, Start: 999}, 1000, "3") || h.InSession(Proc{PID: 99, Start: 1}, 1000, "3") {
		t.Error("InSession")
	}
	if got, err := h.ProcStartTicks(10); err != nil || got != 105 {
		t.Errorf("%d %v", got, err)
	}
	if _, err := h.ProcStartTicks(99); err == nil {
		t.Error("a missing process has a start time")
	}
}

func TestOpenPidfdConfirmsTheProcess(t *testing.T) {
	// a real pid of ours, with the real start time, then a wrong one
	h := NewHost()
	pid := os.Getpid()
	start, err := h.ProcStartTicks(pid)
	if err != nil {
		t.Fatal(err)
	}
	f, err := h.OpenPidfd(Proc{PID: pid, Start: start})
	if err != nil {
		t.Skipf("pidfd_open: %v", err)
	}
	f.Close()
	if f, err := h.OpenPidfd(Proc{PID: pid, Start: start + 1}); err == nil {
		f.Close()
		t.Error("a pidfd for another start time was accepted")
	}
}

func TestStartWaiterRefusesRoot(t *testing.T) {
	if _, err := NewHost().StartWaiter(0, time.Second); err == nil {
		t.Error("the waiting program as root")
	}
}

// waiterFS is a /proc with the waiting child as pid 40 and the checker as
// "self"; each part is replaced to make one thing wrong.
type waiterFS struct {
	uids, nnp, capEff, capBnd string
	childCgroup, selfCgroup   string
	exeIsOther                bool
}

func goodWaiterFS() waiterFS {
	return waiterFS{uids: "1000\t1000\t1000\t1000", nnp: "1", capEff: "0000000000000000", capBnd: "000001ffffffffff",
		childCgroup: "0::/system.slice/vettid-checker.service\n", selfCgroup: "0::/system.slice/vettid-checker.service\n"}
}

func (w waiterFS) host(t *testing.T) *SysHost {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	other := filepath.Join(root, "other")
	for _, f := range []string{bin, other} {
		if err := os.WriteFile(f, []byte(f), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	status := "Name:\tx\nUid:\t" + w.uids + "\nGid:\t1\t1\t1\t1\n"
	if w.nnp != "" {
		status += "NoNewPrivs:\t" + w.nnp + "\n"
	}
	status += "CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t" + w.capEff +
		"\nCapBnd:\t" + w.capBnd + "\nCapAmb:\t0000000000000000\n"
	for dir, files := range map[string]map[string]string{"40": {"status": status, "cgroup": w.childCgroup}, "self": {"cgroup": w.selfCgroup}} {
		d := filepath.Join(root, dir)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		for n, c := range files {
			if err := os.WriteFile(filepath.Join(d, n), []byte(c), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		target := bin
		if dir == "40" && w.exeIsOther {
			target = other
		}
		if err := os.Symlink(target, filepath.Join(d, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	return &SysHost{Proc: root}
}

func TestWaiterOK(t *testing.T) {
	if !goodWaiterFS().host(t).waiterOK(40, 1000) {
		t.Fatal("the control child is refused")
	}
	for name, f := range map[string]func(*waiterFS){
		"NoNewPrivs 0":       func(w *waiterFS) { w.nnp = "0" },
		"NoNewPrivs missing": func(w *waiterFS) { w.nnp = "" },
		"a capability":       func(w *waiterFS) { w.capEff = "0000000000000001" },
		"another uid":        func(w *waiterFS) { w.uids = "1000\t1000\t0\t1000" },
		"in a session":       func(w *waiterFS) { w.childCgroup = "0::/user.slice/user-1000.slice/session-3.scope\n" },
		"in the user manager": func(w *waiterFS) {
			w.childCgroup = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n"
		},
		"in another cgroup":      func(w *waiterFS) { w.childCgroup = "0::/system.slice/other.service\n" },
		"in a deeper cgroup":     func(w *waiterFS) { w.childCgroup = "0::/system.slice/vettid-checker.service/sub\n" },
		"the child has no 0:: ":  func(w *waiterFS) { w.childCgroup = "1:name=systemd:/x\n" },
		"neither has a 0:: line": func(w *waiterFS) { w.childCgroup, w.selfCgroup = "1:name=systemd:/x\n", "1:name=systemd:/x\n" },
	} {
		w := goodWaiterFS()
		f(&w)
		if w.host(t).waiterOK(40, 1000) {
			t.Errorf("%s: the child is accepted", name)
		}
	}
	// the program is not compared: another program in the same place is
	// accepted (it would need CAP_SYS_PTRACE; see waiterOK)
	other := goodWaiterFS()
	other.exeIsOther = true
	if !other.host(t).waiterOK(40, 1000) {
		t.Error("a child running another program is refused")
	}
	// the child's cgroup read later, as Placed does it
	h := goodWaiterFS().host(t)
	cw := &childWaiter{h: h, proc: Proc{PID: 40}}
	if !cw.Placed() {
		t.Error("Placed: the control")
	}
	if err := os.WriteFile(filepath.Join(h.Proc, "40", "cgroup"), []byte("0::/user.slice/user-1000.slice/user@1000.service/x.scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if cw.Placed() {
		t.Error("Placed: the child was moved")
	}
}
