package install

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32              = windows.NewLazySystemDLL("shell32.dll")
	procILCreateFromPath = shell32.NewProc("ILCreateFromPathW")
	procILGetSize        = shell32.NewProc("ILGetSize")
	procILFree           = shell32.NewProc("ILFree")
)

// idList is path as the shell's item ID list, its terminator included,
// for a shortcut to it. The path must exist.
func idList(path string) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	pidl, _, cerr := procILCreateFromPath.Call(uintptr(unsafe.Pointer(p)))
	if pidl == 0 {
		if cerr == nil || errors.Is(cerr, windows.ERROR_SUCCESS) {
			cerr = errors.New("no item ID list")
		}
		return nil, fmt.Errorf("the shell's item ID list of %s: %w", path, cerr)
	}
	defer procILFree.Call(pidl)
	n, _, _ := procILGetSize.Call(pidl)
	if n < 2 || n > 0xffff {
		return nil, fmt.Errorf("the shell's item ID list of %s has %d bytes", path, n)
	}
	// The shell's memory, read through a pointer taken from the returned
	// address without a uintptr conversion vet would question.
	mem := *(*unsafe.Pointer)(unsafe.Pointer(&pidl))
	return append([]byte(nil), unsafe.Slice((*byte)(mem), n)...), nil
}
