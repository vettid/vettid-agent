//go:build linux

package busask

import (
	"errors"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestUserBusPath(t *testing.T) {
	if p := userBusPath(1001); p != "/run/user/1001/bus" {
		t.Error(p)
	}
}

// StartTransientUnit's and StopUnit's reply is exactly one job path.
func TestDecodeJob(t *testing.T) {
	if err := decodeJob([]any{dbus.ObjectPath("/org/freedesktop/systemd1/job/12")}); err != nil {
		t.Error(err)
	}
	for _, body := range [][]any{
		nil, {}, {"/org/freedesktop/systemd1/job/12"}, {dbus.ObjectPath("/org/freedesktop/systemd1/unit/x")},
		{dbus.ObjectPath("/org/freedesktop/systemd1/job/1"), dbus.ObjectPath("/org/freedesktop/systemd1/job/2")},
		{uint32(5)}, {dbus.ObjectPath("/")},
	} {
		if err := decodeJob(body); !errors.Is(err, ErrBadReply) {
			t.Errorf("%#v: %v", body, err)
		}
	}
}

// The bounds nest: the units outlive the whole pass and the waiting
// program's own end, and the waiting unit's start fits in the hop's time.
func TestHopBoundsNest(t *testing.T) {
	if UnitRunMax <= WaitBound || UnitRunMax <= HopBound || WaitStartBound >= HopBound || HopBound != 10*time.Second ||
		WaitStartBound != 5*time.Second {
		t.Errorf("%v %v %v %v", UnitRunMax, WaitBound, HopBound, WaitStartBound)
	}
}
