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
	text := PolicyCheckWatchText()
	helpers := checker.HelperPrograms()
	if len(helpers) == 0 {
		t.Fatal("no helper programs")
	}
	for _, p := range helpers {
		if !strings.Contains(text, "\nPathChanged="+p+"\n") {
			t.Errorf("helper %s is not watched", p)
		}
	}
	if text == "" {
		t.Error("the fixed helper list can't be held by the unit")
	}
	if got, err := policyCheckWatchUnit(); err != nil || got != text {
		t.Errorf("the unit for writing: %v", err)
	}
	got, err := policyCheckWatchText([]string{"/a b/h%x", `/c\d`})
	if err != nil || !strings.Contains(got, "PathChanged=/a b/h%%x\n") || !strings.Contains(got, `PathChanged=/c\d`+"\n") {
		t.Errorf("escaping: %v\n%s", err, got)
	}
	// a path the unit can't hold is an error, not a line left out
	for _, bad := range []string{"/bad\\", "rel", "/x\ny"} {
		if got, err := policyCheckWatchText([]string{"/ok/h", bad}); err == nil || got != "" {
			t.Errorf("%q: %v %q", bad, err, got)
		}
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
