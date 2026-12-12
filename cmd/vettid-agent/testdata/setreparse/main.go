//go:build windows

// Command setreparse is a test helper for the end-to-end tests of the
// copy-back (AGENT-PLAN A3.10d): run as a slot's runner, it tries to turn
// an existing empty folder into a mount point (a junction) to another
// folder, with FSCTL_SET_REPARSE_POINT, and prints REPARSE-SET or
// REPARSE-REFUSED with the reason. It is built only by the test.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

const (
	fsctlSetReparsePoint   = 0x000900A4
	ioReparseTagMountPoint = 0xA0000003
)

func main() {
	if len(os.Args) != 3 {
		fmt.Println("REPARSE-REFUSED: usage: setreparse <folder> <target>")
		os.Exit(2)
	}
	if err := set(os.Args[1], os.Args[2]); err != nil {
		fmt.Printf("REPARSE-REFUSED: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("REPARSE-SET")
}

func set(folder, target string) error {
	u, err := windows.UTF16PtrFromString(folder)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(u, windows.FILE_WRITE_DATA|windows.FILE_WRITE_ATTRIBUTES, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("opening %s: %w", folder, err)
	}
	defer windows.CloseHandle(h)
	sub := utf16.Encode([]rune(`\??\` + target))
	prn := utf16.Encode([]rune(target))
	var path []uint16
	path = append(path, sub...)
	path = append(path, 0)
	path = append(path, prn...)
	path = append(path, 0)
	data := make([]byte, 8+2*len(path))
	binary.LittleEndian.PutUint16(data[0:], 0)                      // SubstituteNameOffset
	binary.LittleEndian.PutUint16(data[2:], uint16(2*len(sub)))     // SubstituteNameLength
	binary.LittleEndian.PutUint16(data[4:], uint16(2*(len(sub)+1))) // PrintNameOffset
	binary.LittleEndian.PutUint16(data[6:], uint16(2*len(prn)))     // PrintNameLength
	for i, c := range path {
		binary.LittleEndian.PutUint16(data[8+2*i:], c)
	}
	buf := make([]byte, 8+len(data))
	binary.LittleEndian.PutUint32(buf[0:], ioReparseTagMountPoint)
	binary.LittleEndian.PutUint16(buf[4:], uint16(len(data)))
	copy(buf[8:], data)
	var n uint32
	if err := windows.DeviceIoControl(h, fsctlSetReparsePoint, &buf[0], uint32(len(buf)), nil, 0, &n, nil); err != nil {
		return fmt.Errorf("FSCTL_SET_REPARSE_POINT: %w", err)
	}
	return nil
}
