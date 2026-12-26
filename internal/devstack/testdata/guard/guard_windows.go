//go:build devstack && windows

package guard

import (
	"fmt"
	"syscall"
)

func printwindows() { fmt.Println("x") }

func stdHandle() {
	_, _ = syscall.GetStdHandle(syscall.STD_ERROR_HANDLE)
	_, _, _ = syscall.NewLazyDLL("kernel32.dll").NewProc("WriteFile").Call()
}
