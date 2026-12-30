//go:build linux

package busask

import (
	"testing"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// Every unix fd in a message's body is closed, in whatever shape it comes.
func TestCloseIncomingFDs(t *testing.T) {
	open := func() int {
		fd, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		return fd
	}
	isOpen := func(fd int) bool { _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); return err == nil }
	a, b, c, d, e := open(), open(), open(), open(), open()
	msg := &dbus.Message{Body: []any{
		dbus.UnixFD(a),
		[]dbus.UnixFD{dbus.UnixFD(b)},
		dbus.MakeVariant(dbus.UnixFD(c)),
		map[string]dbus.Variant{"k": dbus.MakeVariant([]any{dbus.UnixFD(d)})},
		"text", uint32(5), []byte("bytes"), []string{"s"},
		[]any{[]any{dbus.MakeVariant(dbus.UnixFD(e))}},
	}}
	closeIncomingFDs(msg)
	for i, fd := range []int{a, b, c, d, e} {
		if isOpen(fd) {
			t.Errorf("fd %d is open", i)
			unix.Close(fd)
		}
	}
	closeIncomingFDs(&dbus.Message{})
	closeIncomingFDs(&dbus.Message{Body: []any{nil}})
	// A deep nesting is bounded, not followed forever.
	var deep any = dbus.UnixFD(-1)
	for i := 0; i < 100; i++ {
		deep = []any{deep}
	}
	closeIncomingFDs(&dbus.Message{Body: []any{deep}})
}
