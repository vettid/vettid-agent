//go:build windows

package access

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procQueryUnbiasedInterruptTime = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryUnbiasedInterruptTime")

// monoNow is a monotonic clock that stops while the computer sleeps:
// QueryUnbiasedInterruptTime, in 100 ns units. Go's own monotonic clock
// on Windows (the interrupt time) counts the sleep too, so it would never
// move apart from the wall clock across one. If the call fails, Go's
// clock is used, and a sleep is then caught by the service's power event
// only.
func monoNow() time.Duration {
	var t uint64
	if r, _, _ := procQueryUnbiasedInterruptTime.Call(uintptr(unsafe.Pointer(&t))); r != 0 {
		return time.Duration(t) * 100
	}
	return time.Since(monoStart)
}

var monoStart = time.Now()

// ClockJump and clockEvery (access.go) on Windows: 10 s, looked at every
// 5 s (chosen; not in the spec). The unbiased interrupt time keeps
// counting for part of a standby (its entry and exit: a standby of 66 s
// showed less than 60 s apart), and the display's notice that catches a
// standby comes only to the Windows service. So this catches a standby
// whose uncounted part is over 10 s; how long a standby that takes is
// measured on the PR, not assumed here. The comparison is against the
// base reading, so the tick's period decides only how soon a jump is
// noticed between tool calls (and by the grants' work), not what is.
const (
	ClockJump  = 10 * time.Second
	clockEvery = 5 * time.Second
)
