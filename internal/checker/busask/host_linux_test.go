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
)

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

type fakeProc struct {
	uids, state, cgroup string
	start               int
}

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
