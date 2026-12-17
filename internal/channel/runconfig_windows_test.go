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
	if !errors.Is(err, ErrRunConfig) || !strings.Contains(err.Error(), "is missing, and the folder") {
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

// sharedFolderDACL is the installer's list for the VettID folder.
const sharedFolderDACL = "(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"

// adminFolder makes an agent folder owned by Administrators with the
// protected list given, in a VettID folder with the list above it given
// (elevated only).
func adminFolder(t *testing.T, above, dacl string) string {
	t.Helper()
	v := filepath.Join(t.TempDir(), "VettID")
	d := filepath.Join(v, "agent")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	setFolderList(t, v, above)
	setFolderList(t, d, dacl)
	return d
}

func setFolderList(t *testing.T, d, dacl string) {
	t.Helper()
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
	// Missing: accepted in folders as install makes them, where this
	// pairing's service and another's may each make a state folder;
	// refused where Users may add files, where a service holds more than
	// that, or where the folder above may be changed.
	other := ServiceSID(ServiceName("other"))
	for _, c := range []struct {
		what, above, agent string
		ok                 bool
	}{
		{"as install makes them, two pairings", sharedFolderDACL, sharedFolderDACL + "(A;;0x1200ad;;;" + svc.String() + ")(A;;0x1200ad;;;" + other + ")", true},
		{"Users may add files", sharedFolderDACL, "(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BU)", false},
		{"a service may add files", sharedFolderDACL, sharedFolderDACL + "(A;;0x1200af;;;" + other + ")", false},
		{"this service may add files", sharedFolderDACL, sharedFolderDACL + "(A;;0x1200af;;;" + svc.String() + ")", false},
		{"a service's entry is inherited", sharedFolderDACL, sharedFolderDACL + "(A;CI;0x1200ad;;;" + other + ")", false},
		{"Users may change the folder above", "(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BU)", sharedFolderDACL, false},
	} {
		d := adminFolder(t, c.above, c.agent)
		got, err := readRunConfigAt(filepath.Join(d, "work.run.json"), svc)
		if c.ok && (err != nil || got.Found || len(got.RunPath)+len(got.RunEnv) != 0) {
			t.Errorf("missing, %s: %v (found %v)", c.what, err, got.Found)
		}
		if !c.ok && !errors.Is(err, ErrRunConfig) {
			t.Errorf("missing, %s: accepted (%v)", c.what, err)
		}
	}
}
