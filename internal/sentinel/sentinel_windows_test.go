//go:build windows

package sentinel

import (
	"errors"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// byType's answers, including a failure of the type query other than
// STATUS_INVALID_HANDLE, which Check cannot reach.
func TestByType(t *testing.T) {
	for _, c := range []struct {
		typ  string
		err  error
		want string
		done bool
	}{
		{"", windows.STATUS_INVALID_HANDLE, NotHeld + " (no such handle here)", true},
		{"", windows.STATUS_ACCESS_DENIED, Unknown + " (the handle's type", true},
		{"", errors.New("another failure"), Unknown + " (the handle's type", true},
		{"Event", nil, NotHeld + " (the value names an object of type Event)", true},
		{"File", nil, "", false},
	} {
		got, done := byType(c.typ, c.err)
		if done != c.done || !strings.HasPrefix(got, c.want) {
			t.Errorf("byType(%q, %v): %q, %v; want %q, %v", c.typ, c.err, got, done, c.want, c.done)
		}
	}
}

// byFileType's answers: not held only for a pipe or a character device,
// on for a file on disk, unknown for a failed query and for any other
// type.
func TestByFileType(t *testing.T) {
	for _, c := range []struct {
		ft   uint32
		err  error
		want string
		done bool
	}{
		{windows.FILE_TYPE_DISK, nil, "", false},
		{windows.FILE_TYPE_PIPE, nil, NotHeld + " (a pipe or character device", true},
		{windows.FILE_TYPE_CHAR, nil, NotHeld + " (a pipe or character device", true},
		{windows.FILE_TYPE_UNKNOWN, windows.ERROR_INVALID_HANDLE, Unknown + " (the file's type: ", true},
		{windows.FILE_TYPE_UNKNOWN, syscall.EINVAL, Unknown + " (the file's type is not known)", true},
		{windows.FILE_TYPE_UNKNOWN, nil, Unknown + " (the file's type is not known)", true},
		{windows.FILE_TYPE_REMOTE, nil, Unknown + " (the file's type 0x8000", true},
		{0x7, nil, Unknown + " (the file's type 0x7", true},
	} {
		got, done := byFileType(c.ft, c.err)
		if done != c.done || !strings.HasPrefix(got, c.want) {
			t.Errorf("byFileType(%#x, %v): %q, %v; want %q, %v", c.ft, c.err, got, done, c.want, c.done)
		}
	}
}
