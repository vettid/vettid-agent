//go:build linux

package install

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The run variables and the run path of CheckLinux.
func TestCheckLinuxRunEnvAndRunPath(t *testing.T) {
	f := goodSys()
	f.runPathReal = map[string]string{"/opt/link": "/opt/real"}
	plan, code, _, errOut := check(f, "", append(base, "--run-path", "/opt/link", "--run-path", "/opt/b", "--run-env", "A_B=1", "--run-env", "C=x=y", "--run-env", "EMPTY=")...)
	if plan == nil || code != 0 {
		t.Fatalf("%d %q", code, errOut)
	}
	if !slices.Equal(plan.RunPath, []string{"/opt/real", "/opt/b"}) {
		t.Errorf("run path %v", plan.RunPath)
	}
	if len(plan.RunEnv) != 3 || plan.RunEnv["A_B"] != "1" || plan.RunEnv["C"] != "x=y" || plan.RunEnv["EMPTY"] != "" {
		t.Errorf("run env %v", plan.RunEnv)
	}
	if plan.MemberName != "alice" {
		t.Errorf("member name %q", plan.MemberName)
	}
	if len(f.runPathCall) != 1 || !slices.Equal(f.runPathCall[0], []string{"/opt/link", "/opt/b"}) {
		t.Errorf("checked %v", f.runPathCall)
	}
	// None given: nothing is checked.
	f = goodSys()
	if plan, _, _, _ := check(f, "", base...); plan == nil || len(f.runPathCall) != 0 || plan.RunPath != nil || plan.RunEnv != nil {
		t.Errorf("none given: %+v %v", plan, f.runPathCall)
	}
	// A run path that is refused, or a variable that is, ends with exit 2
	// before anything else is read, and a value is never printed.
	f = goodSys()
	f.runPathErr = errors.New(`--run-path "/home/alice/bin": its folder /home can be changed by this connector's user, or by others; it must be one only an administrator can change`)
	if plan, code, out, errOut := check(f, "", append(base, "--run-path", "/home/alice/bin")...); plan != nil || code != 2 || out != "" ||
		errOut != "vettid-agent install: "+f.runPathErr.Error()+"\n" || len(f.ran) != 0 {
		t.Errorf("refused run path: %d %q %q %v", code, out, errOut, f.ran)
	}
	for name, tc := range map[string]struct{ arg, want string }{
		"no equals":  {"NOEQUALS", "--run-env: give each as NAME=VALUE, with a name"},
		"no name":    {"=v", "--run-env: give each as NAME=VALUE, with a name"},
		"twice":      {"A=1 A=2", "--run-env A: named twice"},
		"bad name":   {"1BAD=x", `--run-env "1BAD": not an allowed variable name`},
		"long value": {"A=" + strings.Repeat("x", 4097), "--run-env A: its value is longer than 4096 bytes"},
		"nul value":  {"A=s3cr3t\x00", "--run-env A: its value holds a NUL byte"},
	} {
		args := base
		for _, a := range strings.Split(tc.arg, " ") {
			args = append(args[:len(args):len(args)], "--run-env", a)
		}
		f := goodSys()
		plan, code, _, errOut := check(f, "", args...)
		if plan != nil || code != 2 || errOut != "vettid-agent install: "+tc.want+"\n" || len(f.ran) != 0 {
			t.Errorf("%s: %d %q", name, code, errOut)
		}
		if strings.Contains(errOut, "s3cr3t") {
			t.Errorf("%s: a value was printed", name)
		}
	}
	f = goodSys()
	var many []string
	for i := 0; i < 33; i++ {
		many = append(many, "--run-env", fmt.Sprintf("V%d=1", i))
	}
	if plan, code, _, errOut := check(f, "", append(append([]string{}, base...), many...)...); plan != nil || code != 2 || !strings.Contains(errOut, "at most 32") {
		t.Errorf("33 variables: %d %q", code, errOut)
	}
	// --upgrade takes neither.
	f = goodSys()
	if _, code, _, _ := check(f, "", "--upgrade", "--name", "work", "--run-path", "/x"); code != 2 || len(f.runPathCall) != 0 {
		t.Errorf("upgrade with a run path: %d", code)
	}
}

// Bytes that are not UTF-8 in --run-path or --run-env would be stored changed:
// they are refused before anything is checked or made, and never printed.
func TestCheckLinuxRefusesBytesThatAreNotUTF8(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"run path":       {[]string{"--run-path", "/opt/b\xffin"}, "--run-path: give each folder as text in UTF-8"},
		"second path":    {[]string{"--run-path", "/opt/ok", "--run-path", "/opt/\xc0"}, "--run-path: give each folder as text in UTF-8"},
		"run env value":  {[]string{"--run-env", "A=s3cr3t\xff"}, "--run-env: give each as text in UTF-8"},
		"run env name":   {[]string{"--run-env", "A\xfe=1"}, "--run-env: give each as text in UTF-8"},
		"a cut sequence": {[]string{"--run-env", "A=\xe2\x82"}, "--run-env: give each as text in UTF-8"},
	} {
		f := goodSys()
		plan, code, out, errOut := check(f, "", append(append([]string{}, base...), tc.args...)...)
		if plan != nil || code != 2 || out != "" || errOut != "vettid-agent install: "+tc.want+"\n" {
			t.Errorf("%s: %d %q %q", name, code, out, errOut)
		}
		if len(f.ran) != 0 || len(f.runPathCall) != 0 {
			t.Errorf("%s: something was looked at: %v %v", name, f.ran, f.runPathCall)
		}
		if strings.Contains(errOut, "s3cr3t") || strings.ContainsAny(errOut, "\xff\xfe\xc0") {
			t.Errorf("%s: the value was printed: %q", name, errOut)
		}
	}
	// Text that is valid, multi-byte included, is kept as it is.
	f := goodSys()
	plan, code, _, errOut := check(f, "", append(append([]string{}, base...), "--run-env", "A=héllo ✓")...)
	if plan == nil || code != 0 || plan.RunEnv["A"] != "héllo ✓" {
		t.Errorf("valid UTF-8: %d %q %+v", code, errOut, plan)
	}
}

// A run path whose link leads to a name that is not UTF-8 is refused too: the
// path with its links resolved is what is stored. Nothing is made, and the
// value is not printed.
func TestCheckLinuxRefusesAResolvedRunPathThatIsNotUTF8(t *testing.T) {
	f := goodSys()
	f.runPathReal = map[string]string{"/opt/link": "/opt/re\xffal"}
	plan, code, out, errOut := check(f, "", append(append([]string{}, base...), "--run-path", "/opt/ok", "--run-path", "/opt/link")...)
	if plan != nil || code != 2 || out != "" || errOut != "vettid-agent install: --run-path: give each folder as text in UTF-8\n" {
		t.Errorf("%d %q %q", code, out, errOut)
	}
	if strings.ContainsAny(errOut, "\xff") || strings.Contains(errOut, "real") {
		t.Errorf("the value was printed: %q", errOut)
	}
	if len(f.runPathCall) != 1 || len(f.ran) != 0 {
		t.Errorf("checked %v, ran %v", f.runPathCall, f.ran)
	}
}
