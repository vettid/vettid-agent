//go:build windows

package channel

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const runVal = "value-never-shown"

// The run configuration sits beside the configuration file, under the
// same name with .run.json.
func TestRunConfigPath(t *testing.T) {
	c, err := ConfigPath("work")
	if err != nil {
		t.Fatal(err)
	}
	r, err := RunConfigPath("work")
	if err != nil || filepath.Dir(r) != filepath.Dir(c) || filepath.Base(r) != "work.run.json" {
		t.Fatalf("%q, %v (configuration %q)", r, err, c)
	}
	if _, err := RunConfigPath("Not-A-Name"); err == nil {
		t.Error("a bad name accepted")
	}
}

func TestParseRunConfig(t *testing.T) {
	good := `{"run_path":["C:/tools"],"run_env":[{"name":"NODE_ENV","value":"` + runVal + `"}]}`
	c, err := parseRunConfig([]byte(good), "p")
	if err != nil || len(c.RunPath) != 1 || c.RunPath[0] != "C:/tools" || len(c.RunEnv) != 1 || c.RunEnv[0].Name != "NODE_ENV" || c.RunEnv[0].Value != runVal {
		t.Fatalf("%v, %v", c.Names(), err)
	}
	if c, err := parseRunConfig([]byte(`{}`), "p"); err != nil || len(c.RunPath)+len(c.RunEnv) != 0 {
		t.Fatalf("empty: %v", err)
	}
	for name, b := range map[string]string{
		"an unknown field":       `{"run_pth":["C:/tools"]}`,
		"an unknown var field":   `{"run_env":[{"name":"A","value":"` + runVal + `","x":1}]}`,
		"data after it":          `{} {}`,
		"not JSON":               `{"run_env":[{"name":"A","value":"` + runVal + `"`,
		"a value of a bad type":  `{"run_env":[{"name":"A","value":["` + runVal + `"]}]}`,
		"a run path not strings": `{"run_path":"` + runVal + `"}`,
	} {
		_, err := parseRunConfig([]byte(b), "p")
		if !errors.Is(err, ErrRunConfig) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.Contains(err.Error(), runVal) {
			t.Errorf("%s: the error shows the value: %v", name, err)
		}
	}
}

// Printed or logged, a run variable is its name alone.
func TestRunVarNeverShowsValue(t *testing.T) {
	v := RunVar{Name: "NODE_ENV", Value: runVal}
	c := RunConfig{RunEnv: []RunVar{v}}
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		if s := fmt.Sprintf(f, v); strings.Contains(s, runVal) || !strings.Contains(s, "NODE_ENV") {
			t.Errorf("%s of the variable: %q", f, s)
		}
		if s := fmt.Sprintf(f, c); strings.Contains(s, runVal) {
			t.Errorf("%s of the configuration: %q", f, s)
		}
	}
	var b bytes.Buffer
	l := slog.New(slog.NewTextHandler(&b, nil))
	l.Info("x", "var", v, "config", c, "vars", c.RunEnv)
	l.Info("x", slog.Any("var", v))
	if strings.Contains(b.String(), runVal) || !strings.Contains(b.String(), "NODE_ENV") {
		t.Errorf("logged %q", b.String())
	}
}

// A missing file is no run path and no variables; a file this user can
// change is refused, as the configuration file is.
func TestReadRunConfigAt(t *testing.T) {
	dir := t.TempDir()
	if c, err := readRunConfigAt(filepath.Join(dir, "none.run.json")); err != nil || len(c.RunPath)+len(c.RunEnv) != 0 {
		t.Fatalf("missing: %+v, %v", c.Names(), err)
	}
	p := filepath.Join(dir, "work.run.json")
	if err := os.WriteFile(p, []byte(`{"run_env":[{"name":"A","value":"`+runVal+`"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := readRunConfigAt(p)
	if !errors.Is(err, ErrRunConfig) || strings.Contains(err.Error(), runVal) ||
		!(strings.Contains(err.Error(), "not owned by Administrators or SYSTEM") || strings.Contains(err.Error(), "can be changed by ")) {
		t.Fatalf("a file this user can change: %v", err)
	}
	// A folder in its place is refused, not read.
	d := filepath.Join(dir, "folder.run.json")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := readRunConfigAt(d); !errors.Is(err, ErrRunConfig) {
		t.Fatalf("a folder: %v", err)
	}
}

// An administrator-owned file with the install's list is read; one the
// member could change is refused (elevated only, as TestReadPipeAdminOnly).
func TestReadRunConfigAdminOnly(t *testing.T) {
	member := newTestUser(t)
	m := member.sid.String()
	content := `{"run_env":[{"name":"A","value":"` + runVal + `"}]}`
	ok := adminFile(t, content, "(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;"+m+")")
	if c, err := readRunConfigAt(ok); err != nil || len(c.RunEnv) != 1 || c.RunEnv[0].Value != runVal {
		t.Fatalf("an administrator-only file: %v", err)
	}
	p := adminFile(t, content, "(A;;FA;;;BA)(A;;FW;;;"+m+")")
	if _, err := readRunConfigAt(p); !errors.Is(err, ErrRunConfig) || !strings.Contains(err.Error(), "can be changed") {
		t.Fatalf("one the member can change: %v", err)
	}
}
