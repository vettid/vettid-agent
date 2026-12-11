//go:build windows

package sentinel

import (
	"errors"
	"strings"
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
