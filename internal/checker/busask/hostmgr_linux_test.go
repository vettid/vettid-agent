//go:build linux

package busask

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// errSD is a Systemd whose State gives what the test says.
type errSD struct {
	fakeSD
	st  UnitState
	err error
}

func (e *errSD) State(context.Context, string) (UnitState, error) { return e.st, e.err }

func mgrHost(sd *errSD) *SysHost {
	return &SysHost{Proc: "/proc", Hop: &Hop{Open: func(context.Context) (Systemd, error) { return sd, nil }}}
}

// The manager's state: no such unit is the zero state (the manager does not
// run: not asked), and every other failure, a bus error included, is an
// error (could not check), never "no such unit".
func TestSysHostManagerState(t *testing.T) {
	st, err := mgrHost(&errSD{err: ErrNoUnit}).ManagerState(context.Background(), 1001)
	if err != nil || st != (ManagerState{}) {
		t.Errorf("no such unit: %+v %v", st, err)
	}
	for name, e := range map[string]error{
		"a bus error":      errors.New("connection reset"),
		"access denied":    dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied"},
		"no reply":         dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply"},
		"a timeout":        context.DeadlineExceeded,
		"a bad reply":      ErrBadReply,
		"unknown property": dbus.Error{Name: "org.freedesktop.DBus.Error.InvalidArgs"},
	} {
		st, err := mgrHost(&errSD{err: e}).ManagerState(context.Background(), 1001)
		if err == nil || st.Loaded {
			t.Errorf("%s read as: %+v %v", name, st, err)
		}
	}
	st, err = mgrHost(&errSD{st: UnitState{Active: "active", MainPID: 700}}).ManagerState(context.Background(), 1001)
	if err != nil || st != (ManagerState{Loaded: true, Active: "active", MainPID: 700}) {
		t.Errorf("active: %+v %v", st, err)
	}
}

// Only a unit the manager has not got is "no such unit" (isNoUnit), not any
// other error of the bus.
func TestNoSuchUnitIsOnlyNoSuchUnit(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"NoSuchUnit":     {dbus.Error{Name: sdName + ".NoSuchUnit"}, true},
		"UnknownObject":  {dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownObject"}, true},
		"AccessDenied":   {dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied"}, false},
		"NoReply":        {dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply"}, false},
		"ServiceUnknown": {dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"}, false},
		"a plain error":  {errors.New("x"), false},
	} {
		if isNoUnit(tc.err) != tc.want {
			t.Errorf("%s: isNoUnit %v", name, !tc.want)
		}
		if got := errors.Is(vanishedUnit(tc.err), ErrNoUnit); got != tc.want {
			t.Errorf("%s: vanishedUnit gives no unit: %v", name, got)
		}
	}
}

// ReadHop reads the start time twice, and a pid that has become another
// process between the two is an error, not a reading.
func TestReadHopStartTimeReadTwice(t *testing.T) {
	pid := os.Getpid()
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	mk := func(second string) *SysHost {
		n := 0
		return &SysHost{ReadFile: func(p string) ([]byte, error) {
			switch {
			case strings.HasSuffix(p, "/stat"):
				n++
				if n == 2 {
					return []byte(second), nil
				}
				return []byte(statLine(pid, 555)), nil
			case strings.HasSuffix(p, "/status"):
				return []byte("Uid:\t1001\t1001\t1001\t1001\nNoNewPrivs:\t0\n"), nil
			}
			return []byte("0::/x\n"), nil
		}}
	}
	hop := &ManagerHop{Proc: Proc{PID: pid, Start: 555}, Pidfd: f}
	if _, err := mk(statLine(pid, 555)).ReadHop(hop, 1001); err != nil {
		t.Fatalf("the same start time twice: %v", err)
	}
	if got, err := mk(statLine(pid, 556)).ReadHop(hop, 1001); err == nil {
		t.Errorf("another start time at the second reading: %+v", got)
	}
}

func statLine(pid int, start uint64) string {
	return fmt.Sprintf("%d (a) b) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 1 1", pid, start)
}

// Restored from before the manager subject was reworked: what ReadHop reads
// through the pidfd.
func selfPidfd(t *testing.T, pid int) *os.File {
	t.Helper()
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Skipf("pidfd_open: %v", err)
	}
	f := os.NewFile(uintptr(fd), "pidfd")
	t.Cleanup(func() { f.Close() })
	return f
}

// ReadHop gives what the process's own files say, and refuses a process
// whose start time changed between its two readings.
func TestReadHop(t *testing.T) {
	pid := os.Getpid()
	cg := "0::" + hopCgroup + "\n"
	h := fakeProcFS(t, map[int]fakeProc{pid: {uids: "1000\t1000\t1000\t1000", cgroup: cg, start: 777}})
	setStatus := func(extra string) {
		st := "Name:\tx\nUid:\t1000\t1000\t1000\t1000\nGid:\t1\t1\t1\t1\n" + extra
		if err := os.WriteFile(filepath.Join(h.Proc, fmt.Sprint(pid), "status"), []byte(st), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	hop := &ManagerHop{Proc: Proc{PID: pid, Start: 777}, Pidfd: selfPidfd(t, pid), Cgroup: hopCgroup}

	setStatus("NoNewPrivs:\t0\n")
	f, err := h.ReadHop(hop, 1000)
	want := HopFacts{Start: 777, Cgroup: hopCgroup, Uids: true, Known: true}
	if err != nil || f != want {
		t.Fatalf("%+v %v", f, err)
	}
	setStatus("NoNewPrivs:\t1\n")
	if f, err := h.ReadHop(hop, 1000); err != nil || !f.NoNewPrivs || !f.Known {
		t.Errorf("NoNewPrivs 1: %+v %v", f, err)
	}
	setStatus("")
	if f, err := h.ReadHop(hop, 1000); err != nil || f.Known {
		t.Errorf("no NoNewPrivs line: %+v %v", f, err)
	}
	if f, err := h.ReadHop(hop, 1001); err != nil || f.Uids {
		t.Errorf("another member: %+v %v", f, err)
	}
	// in a session
	sess := "0::/user.slice/user-1000.slice/session-3.scope\n"
	if err := os.WriteFile(filepath.Join(h.Proc, fmt.Sprint(pid), "cgroup"), []byte(sess), 0o644); err != nil {
		t.Fatal(err)
	}
	if f, err := h.ReadHop(hop, 1000); err != nil || f.Session != "3" {
		t.Errorf("session: %+v %v", f, err)
	}
	// a zombie, and a process that is gone
	z := fakeProcFS(t, map[int]fakeProc{pid: {uids: "1000\t1000\t1000\t1000", cgroup: cg, start: 777, state: "Z"}})
	if f, err := z.ReadHop(hop, 1000); err != nil || !f.Ended {
		t.Errorf("zombie: %+v %v", f, err)
	}
	gone := fakeProcFS(t, nil)
	if _, err := gone.ReadHop(hop, 1000); err == nil {
		t.Error("a process with no files was read")
	}
	if _, err := h.ReadHop(&ManagerHop{Proc: hop.Proc}, 1000); err == nil {
		t.Error("no pidfd was read")
	}
}

// The pidfd says the process ended, though its files still read.
func TestReadHopPidfdEnded(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	pid := cmd.Process.Pid
	pfd := selfPidfd(t, pid)
	h := fakeProcFS(t, map[int]fakeProc{pid: {uids: "1000\t1000\t1000\t1000", cgroup: "0::/x\n", start: 5}})
	hop := &ManagerHop{Proc: Proc{PID: pid, Start: 5}, Pidfd: pfd}
	if f, err := h.ReadHop(hop, 1000); err != nil || f.Ended {
		t.Fatalf("alive: %+v %v", f, err)
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
	if f, err := h.ReadHop(hop, 1000); err != nil || !f.Ended {
		t.Errorf("ended: %+v %v", f, err)
	}
}

// A start that finds the manager gone (ErrNoManager) still returns what it
// opened, for the caller to end after its result: the connection to systemd
// stays open until that Close.
func TestStartManagerHopNoManagerLeavesItsConnection(t *testing.T) {
	sd := &errSD{err: ErrNoUnit}
	h := mgrHost(sd)
	hop, err := h.StartManagerHop(1001, 5*time.Second)
	if !errors.Is(err, ErrNoManager) {
		t.Fatalf("%v", err)
	}
	if hop == nil || hop.Close == nil {
		t.Fatal("nothing to end after the result: the connection would be left")
	}
	if sd.closed {
		t.Error("the connection was closed before the caller's cleanup")
	}
	hop.Close()
	if !sd.closed {
		t.Error("the cleanup did not close the connection")
	}
}
