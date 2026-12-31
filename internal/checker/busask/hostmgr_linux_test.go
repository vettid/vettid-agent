//go:build linux

package busask

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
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
