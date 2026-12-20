//go:build linux

package checker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// Wherever polkit's own logic (testdata/policy_diff/polkit_logic.py, a port of
// its parser run over the corpus; expected.json is its output) loads an
// action that has a yes and doesn't refuse whatever its defaults, policyHasYes
// must say yes. It may say yes more often, never less. No Python runs here.
func TestPolicyHasYesNeverSaysLessThanPolkit(t *testing.T) {
	dir := filepath.Join("testdata", "policy_diff")
	b, err := os.ReadFile(filepath.Join(dir, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var expected map[string][]struct {
		ID, Any, Inactive, Active string
		ExecPath                  string `json:"exec_path"`
		ExecArgv1                 string `json:"exec_argv1"`
	}
	if err := json.Unmarshal(b, &expected); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "corpus", "*.policy"))
	if len(files) < 20 || len(files) != len(expected) {
		t.Fatalf("%d files, %d expected", len(files), len(expected))
	}
	polkitYes := 0
	for _, f := range files {
		name := filepath.Base(f)
		content, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		want := false
		for _, a := range expected[name] {
			act := admincheck.Action{ID: a.ID, Any: admincheck.Default(a.Any), Inactive: admincheck.Default(a.Inactive),
				Active: admincheck.Default(a.Active), ExecPath: a.ExecPath, ExecArgv1: a.ExecArgv1}
			if (act.Any == admincheck.Yes || act.Inactive == admincheck.Yes || act.Active == admincheck.Yes) && !admincheck.AlwaysRefuses(act) {
				want = true
			}
		}
		if want {
			polkitYes++
		}
		if got := policyHasYes(content); want && !got {
			t.Errorf("%s: polkit loads a yes, policyHasYes says no", name)
		}
	}
	if polkitYes < 12 {
		t.Fatalf("only %d corpus files have a yes for polkit", polkitYes)
	}
}

// The three shapes that differ between polkitd's reading and a whole-text one.
func TestPolicyHasYesUnusualShapes(t *testing.T) {
	for name, xml := range map[string]string{
		"a comment inside a default":     policyXML("a.b", "no<!-- -->yes", "no", "no"),
		"CDATA inside a default":         policyXML("a.b", "no", "no", "auth_admin<![CDATA[yes]]>"),
		"a prefixed annotate":            policyXML("a.b", "no", "no", "yes", `<x:annotate xmlns:x="u" key="org.freedesktop.policykit.exec.path">/bin/sh</x:annotate>`),
		"an element polkit doesn't know": policyXML("a.b", "no", "no", "auth_admin", `<foo/>`),
		"an entity in a default":         policyXML("a.b", "no", "no", "no&#32;"),
	} {
		if !policyHasYes([]byte(xml)) {
			t.Errorf("%s: says no", name)
		}
	}
	// A comment outside every action, as licenses have it, is nothing.
	if policyHasYes([]byte(`<!-- license --><policyconfig><action id="a.b"><defaults><allow_active>auth_admin</allow_active></defaults></action></policyconfig>`)) {
		t.Error("a comment outside the actions counted")
	}
}
