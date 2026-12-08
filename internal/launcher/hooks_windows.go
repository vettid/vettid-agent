//go:build windows && !launchertest

package launcher

// A default build (which release builds are) has no test hook: these do
// nothing, and TestHooksOnlyWithTag checks that the built launcher holds
// none of the hooks' text. The tests' faults are in hooks_fault_windows.go,
// built only with the launchertest tag.

func hook(string) bool { return false }
func hookStart()       {}
func hookBeforeExit()  {}
