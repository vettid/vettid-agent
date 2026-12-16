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

	"golang.org/x/sys/windows"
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

// testServiceSID is the service SID the reader's tests allow to read.
func testServiceSID(t *testing.T) *windows.SID {
	t.Helper()
	s, err := windows.StringToSid(ServiceSID(ServiceName("work")))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A file this user can change is refused, as the configuration file is,
// and so is a folder in its place. A missing file is refused too when its
// folder is one this user could have removed it from.
func TestReadRunConfigAt(t *testing.T) {
	svc := testServiceSID(t)
	dir := t.TempDir()
	_, err := readRunConfigAt(filepath.Join(dir, "none.run.json"), svc)
	if !errors.Is(err, ErrRunConfig) || !strings.Contains(err.Error(), "is missing, and its folder") {
		t.Fatalf("missing, in a folder this user can change: %v", err)
	}
	p := filepath.Join(dir, "work.run.json")
	if err := os.WriteFile(p, []byte(`{"run_env":[{"name":"A","value":"`+runVal+`"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = readRunConfigAt(p, svc)
	if !errors.Is(err, ErrRunConfig) || strings.Contains(err.Error(), runVal) ||
		!(strings.Contains(err.Error(), "not owned by Administrators or SYSTEM") || strings.Contains(err.Error(), "can be changed by ")) {
		t.Fatalf("a file this user can change: %v", err)
	}
	d := filepath.Join(dir, "folder.run.json")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := readRunConfigAt(d, svc); !errors.Is(err, ErrRunConfig) {
		t.Fatalf("a folder: %v", err)
	}
}

// One JSON object, nothing after it, and never null.
func TestParseRunConfigOneObject(t *testing.T) {
	for _, ok := range []string{`{}`, ` {} `, "{}" + string(rune(10))} {
		if c, err := parseRunConfig([]byte(ok), "p"); err != nil || c.Found {
			t.Errorf("%q: %v (found %v: only the reader sets it)", ok, err, c.Found)
		}
	}
	for _, bad := range []string{`null`, ` null`, `{} }`, `{} {}`, `{}x`, `[]`, `""`, ``, `  `} {
		if _, err := parseRunConfig([]byte(bad), "p"); !errors.Is(err, ErrRunConfig) {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
}

// The largest configuration install can be given fits; a larger file is
// refused before it is written.
func TestMarshalRunConfigSize(t *testing.T) {
	// 32 variables of 4,096 control bytes, each escaped to six bytes.
	var c RunConfig
	for i := 0; i < 32; i++ {
		c.RunEnv = append(c.RunEnv, RunVar{Name: fmt.Sprintf("VAR_%02d", i), Value: strings.Repeat(string(rune(1)), 4096)})
	}
	for i := 0; i < 16; i++ {
		c.RunPath = append(c.RunPath, "C:/Program Files/tools/"+strings.Repeat("d", 200))
	}
	b, err := MarshalRunConfig(c)
	if err != nil || len(b) > MaxRunConfig {
		t.Fatalf("the largest: %d bytes, %v", len(b), err)
	}
	if got, err := parseRunConfig(b, "p"); err != nil || len(got.RunEnv) != 32 || got.RunEnv[31].Value != c.RunEnv[31].Value {
		t.Fatalf("read back: %v", err)
	}
	c.RunPath = append(c.RunPath, strings.Repeat("x", MaxRunConfig))
	if _, err := MarshalRunConfig(c); err == nil {
		t.Fatal("a file over the bound written")
	}
}

// adminFolder makes a folder owned by Administrators with the protected
// list given (elevated only).
func adminFolder(t *testing.T, dacl string) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "agent")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P" + dacl)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _ := sd.Owner()
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(d, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	return d
}

// An administrator-owned file with the install's list is read; one the
// member may change or read is refused. A missing file is no run path and
// no variables only in a folder only administrators and the service may
// change (elevated only, as TestReadPipeAdminOnly).
func TestReadRunConfigAdminOnly(t *testing.T) {
	member := newTestUser(t)
	m := member.sid.String()
	svc := testServiceSID(t)
	content := `{"run_env":[{"name":"A","value":"` + runVal + `"}]}`
	ok := adminFile(t, content, "(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;"+svc.String()+")")
	if c, err := readRunConfigAt(ok, svc); err != nil || !c.Found || len(c.RunEnv) != 1 || c.RunEnv[0].Value != runVal {
		t.Fatalf("an administrator-only file: %v", err)
	}
	for what, dacl := range map[string]string{
		"the member can change it":  "(A;;FA;;;BA)(A;;FW;;;" + m + ")",
		"the member can read it":    "(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;" + svc.String() + ")(A;;FR;;;" + m + ")",
		"Users can read it":         "(A;;FA;;;BA)(A;;FR;;;BU)",
		"another service can read":  "(A;;FA;;;BA)(A;;FR;;;" + ServiceSID(ServiceName("other")) + ")",
		"generic read for everyone": "(A;;FA;;;BA)(A;;GR;;;WD)",
	} {
		p := adminFile(t, content, dacl)
		_, err := readRunConfigAt(p, svc)
		if !errors.Is(err, ErrRunConfig) || strings.Contains(err.Error(), runVal) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// Missing: accepted in a folder as install makes it (the service may
	// make its state folder there), refused where Users may add files.
	good := adminFolder(t, "(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;;0x1200ad;;;"+svc.String()+")")
	if c, err := readRunConfigAt(filepath.Join(good, "work.run.json"), svc); err != nil || c.Found || len(c.RunPath)+len(c.RunEnv) != 0 {
		t.Fatalf("missing, in an administrator-only folder: %v (found %v)", err, c.Found)
	}
	open := adminFolder(t, "(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BU)")
	if _, err := readRunConfigAt(filepath.Join(open, "work.run.json"), svc); !errors.Is(err, ErrRunConfig) {
		t.Fatalf("missing, in a folder Users may change: %v", err)
	}
}
