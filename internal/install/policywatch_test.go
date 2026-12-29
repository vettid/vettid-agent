//go:build !windows

package install

import (
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/checker"
)

// Every allowed helper program is watched by the path unit, written as the
// unit file needs.
func TestPolicyCheckWatchHasTheHelpers(t *testing.T) {
	text := PolicyCheckWatchText(true)
	helpers := checker.HelperPrograms()
	if len(helpers) == 0 {
		t.Fatal("no helper programs")
	}
	for _, p := range helpers {
		if !strings.Contains(text, "\nPathChanged="+p+"\n") {
			t.Errorf("helper %s is not watched", p)
		}
	}
	if got := policyCheckWatchText([]string{"/a b/h%x", `/c\d`, "/bad\\"}, false); !strings.Contains(got, "PathChanged=/a b/h%%x\n") || !strings.Contains(got, `PathChanged=/c\d`+"\n") || strings.Contains(got, "/bad") {
		t.Errorf("escaping:\n%s", got)
	}
}

// What a unit file can't hold is refused: a path that ends in a backslash
// (it would continue the line), white space at an end, a relative or
// unclean path, a control character.
func TestUnitPathValue(t *testing.T) {
	for _, p := range []string{`/opt/x\`, "/opt/x ", " /opt/x", "/opt/x\t", "rel/x", "/opt//x", "/opt/../x", "/opt/new\nline", "/", "/opt/\x01"} {
		if _, ok := unitPathValue(p); ok {
			t.Errorf("%q was accepted", p)
		}
	}
	if v, ok := unitPathValue("/opt/50%/with space"); !ok || v != "/opt/50%%/with space" {
		t.Errorf("%q %v", v, ok)
	}
}
