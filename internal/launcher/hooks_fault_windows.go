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
//   - image-mismatch: the started image reads as another file than the
//     one checked before the start;
//   - cwd-handle-fail: the held folder's duplicate into the program
//     fails, so the program is ended and not reported;
//   - cwd-list-fail: listing the working folder to choose the entry to
//     hold fails;
//   - list-not-found: the listing's first query finds nothing at all,
//     as only an empty volume root does;
//   - entry-access-fail: the AccessCheck of an entry fails rather than
//     answers;
//   - final-report-fail: sending the final report fails, so the program
//     is ended and the reason said on standard error;
//   - hold: the launcher waits 5 s after its final report, so the test
//     can look at it from outside;
//   - leak: the launcher opens its own image with an inheritable handle
//     before the start and gives the program the handle's value and the
//     image's path in LeakEnv, so the program can show the handle list
//     kept it out;
//   - sentinel: the launcher looks at the handle value the starting
//     service names in SentinelEnv, a handle the service held open and
//     inheritable while it created the launcher, and gives the program
//     what it found in SentinelLauncherEnv ("held" when the value names
//     the sentinel's file here).

// HookEnv names the hooks, comma-separated, in the launcher's environment.
const HookEnv = "VETTID_LAUNCHER_TEST_HOOK"

// LeakEnv is "<handle value> <image path>", or "0 <error>", for the
// program.
const LeakEnv = "VETTID_LAUNCHER_TEST_LEAK"

// SentinelEnv is "<handle value> <final path>": a handle the starting
// service holds, inheritable, through the launcher's create (set by the
// runstart tests). SentinelLauncherEnv is what the launcher found at
// that value, for the program to report.
const (
	SentinelEnv         = "VETTID_LAUNCHER_TEST_SENTINEL"
	SentinelLauncherEnv = "VETTID_LAUNCHER_TEST_SENTINEL_LAUNCHER"
)

// HeldHere says whether v's handle value ("<value> <final path>") names
// that file in this process: "held" if so, otherwise why not.
func HeldHere(v string) string {
	val, path, ok := strings.Cut(v, " ")
	if !ok {
		return "unreadable: " + v
	}
	var h uintptr
	if _, err := fmt.Sscanf(val, "%d", &h); err != nil || h == 0 {
		return "unreadable: " + v
	}
	got, err := finalPath(windows.Handle(h))
	if err != nil {
		return fmt.Sprintf("not held (%v)", err)
	}
	if strings.EqualFold(got, path) {
		return "held"
	}
	return fmt.Sprintf("not held (the value names %q)", got)
}

func hook(name string) bool {
	for _, h := range strings.Split(os.Getenv(HookEnv), ",") {
		if h == name {
			return true
		}
	}
	return false
}

func hookStart() {
	if hook("sentinel") {
		_ = os.Setenv(SentinelLauncherEnv, HeldHere(os.Getenv(SentinelEnv)))
	}
	if !hook("leak") {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		_ = os.Setenv(LeakEnv, "0 error: "+err.Error())
		return
	}
	n, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	h, err := windows.CreateFile(n, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, sa, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		_ = os.Setenv(LeakEnv, "0 error: "+err.Error())
		return
	}
	_ = os.Setenv(LeakEnv, fmt.Sprintf("%d %s", h, exe))
}

func hookBeforeExit() {
	if hook("hold") {
		time.Sleep(5 * time.Second)
	}
}
