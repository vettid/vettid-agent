//go:build windows && launchertest

package launcher

import (
	"fmt"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The launcher's test hooks, built only with the launchertest tag, which
// no release build uses. The elevated tests build a second launcher with
// the tag and name the hooks in HookEnv:
//   - readback-fail: the program token's read-back fails, so the failure
//     path runs;
//   - hold: the launcher waits 5 s after its final report, so the test
//     can look at it from outside;
//   - leak: the launcher makes an inheritable named event before the
//     start and gives the program its handle value and name in LeakEnv,
//     so the program can show the handle list kept it out.

// HookEnv names the hooks, comma-separated, in the launcher's environment.
const HookEnv = "VETTID_LAUNCHER_TEST_HOOK"

// LeakEnv is "<handle value> <event name>", for the program.
const LeakEnv = "VETTID_LAUNCHER_TEST_LEAK"

func hook(name string) bool {
	for _, h := range strings.Split(os.Getenv(HookEnv), ",") {
		if h == name {
			return true
		}
	}
	return false
}

func hookStart() {
	if !hook("leak") {
		return
	}
	name := fmt.Sprintf("vettid-lt-leak-%d", os.Getpid())
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	h, err := windows.CreateEvent(sa, 0, 0, n)
	if err != nil {
		return
	}
	_ = os.Setenv(LeakEnv, fmt.Sprintf("%d %s", h, name))
}

func hookBeforeExit() {
	if hook("hold") {
		time.Sleep(5 * time.Second)
	}
}
